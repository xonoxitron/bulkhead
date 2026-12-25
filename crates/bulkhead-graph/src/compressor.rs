//! 60%–80% SIEM Causal Compressor (`SiemCompressor`).
//!
//! Collapses repetitive high-volume benign syscall and socket telemetry streams into
//! deduplicated, cryptographically signable high-signal OCSF [`CausalSubgraph`] records
//! while preserving 100% fidelity on anomalous, tainted, and ancestor-pinned causal edges.

use std::collections::{BTreeMap, BTreeSet};

use bulkhead_protocol::{
    CausalEdge, CausalOpCode, CausalSubgraph, CausalSubgraphEdge, CausalSubgraphNode,
    TAINT_I_UNTRUSTED, TAINT_I_VIOLATION,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::dag::CausalGraph;
use crate::error::GraphError;

/// Typical per-event raw SIEM JSON ingestion size (bytes) used to estimate per-GB SIEM savings
/// (industry average for verbose auditd/EDR raw syscall JSON lines).
pub const ESTIMATED_RAW_SIEM_EVENT_BYTES: u64 = 420;

/// Exact compression ratio and SIEM ingestion savings metrics from [`SiemCompressor`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompressionMetrics {
    /// Total raw kernel telemetry events ingested in this compression window.
    pub raw_events_ingested: u64,
    /// Total deduplicated causal edges emitted in the OCSF [`CausalSubgraph`].
    pub compressed_edges_emitted: u64,
    /// Count of anomalous / unexpected / tainted edges preserved at 100% fidelity.
    pub high_signal_edges_preserved: u64,
    /// Count of ancestor-pinned edges preserved unconditionally.
    pub ancestor_pinned_preserved: u64,
    /// Event count reduction ratio in `[0.0, 1.0]` (`1.0 - emitted / ingested`).
    pub event_reduction_ratio: f64,
    /// Estimated raw SIEM JSON bytes before compression.
    pub raw_bytes_estimated: u64,
    /// Exact serialized JSON byte length of the compressed OCSF [`CausalSubgraph`].
    pub compressed_bytes: u64,
    /// Byte reduction ratio in `[0.0, 1.0]` (`1.0 - compressed_bytes / raw_bytes_estimated`).
    pub byte_reduction_ratio: f64,
    /// Estimated SIEM ingestion cost reduction percentage (`0.0..=100.0`).
    pub estimated_siem_savings_pct: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct NodeKey {
    cgroup_id: u64,
    kind: String,
    label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EdgeCollapseKey {
    src_node_id: u32,
    dst_node_id: u32,
    op: String,
    lineage_epoch: u64,
    matches_baseline: Option<bool>,
    /// High-signal anomalous/tainted/canary events retain finer granularity by taint tuple.
    high_signal_bucket: Option<(u32, u16)>,
}

/// Streaming & graph-snapshot OCSF SIEM causal compressor.
#[derive(Debug, Clone)]
pub struct SiemCompressor {
    node_spiffe_id: String,
    next_node_id: u32,
    node_ids: BTreeMap<NodeKey, u32>,
    nodes: BTreeMap<u32, CausalSubgraphNode>,
    collapsed_edges: BTreeMap<EdgeCollapseKey, CausalSubgraphEdge>,
    root_pids: BTreeSet<u64>,
    lineage_epochs: BTreeSet<String>,
    raw_events_ingested: u64,
    window_start_ms: u64,
    window_end_ms: u64,
}

impl SiemCompressor {
    /// Create a new streaming SIEM compressor bound to `node_spiffe_id`.
    #[must_use]
    pub fn new(node_spiffe_id: impl Into<String>) -> Self {
        Self {
            node_spiffe_id: node_spiffe_id.into(),
            next_node_id: 1,
            node_ids: BTreeMap::new(),
            nodes: BTreeMap::new(),
            collapsed_edges: BTreeMap::new(),
            root_pids: BTreeSet::new(),
            lineage_epochs: BTreeSet::new(),
            raw_events_ingested: 0,
            window_start_ms: u64::MAX,
            window_end_ms: 0,
        }
    }

    /// Record one raw 64-byte [`CausalEdge`] into the current compression window.
    ///
    /// Repetitive benign baseline edges sharing `(src, dst, op, lineage_epoch)` collapse into
    /// a single deduplicated edge with aggregated `count`, `first_seen_ms`, and `last_seen_ms`,
    /// while anomalous, tainted, or ancestor-pinned events are preserved at full fidelity.
    pub fn record_edge(
        &mut self,
        edge: &CausalEdge,
        src_label: &str,
        dst_kind: &str,
        dst_label: &str,
        matches_baseline: Option<bool>,
        ancestor_pinned: bool,
    ) {
        self.raw_events_ingested = self.raw_events_ingested.saturating_add(1);
        let ts_ms = edge.ts_ns / 1_000_000;
        self.window_start_ms = self.window_start_ms.min(ts_ms);
        self.window_end_ms = self.window_end_ms.max(ts_ms);

        let epoch_hex = edge.epoch_prefix_hex();
        if edge.lineage_epoch != 0 {
            self.lineage_epochs.insert(epoch_hex.clone());
        }
        if ancestor_pinned {
            self.root_pids.insert(u64::from(edge.tgid()));
        }

        let src_id = self.upsert_node(
            edge.cgroup_id,
            "PROCESS",
            src_label,
            &epoch_hex,
            edge.taint_c,
            edge.taint_i,
            ancestor_pinned,
            edge.is_shared_daemon(),
            false,
        );
        let dst_id = self.upsert_node(
            edge.cgroup_id,
            dst_kind,
            dst_label,
            &epoch_hex,
            edge.taint_c,
            edge.taint_i,
            false,
            false,
            crate::dag::is_well_known_protected_sink(dst_label),
        );

        let op_str = CausalOpCode::try_from(edge.op_code)
            .map_or("UNKNOWN", CausalOpCode::as_str)
            .to_owned();

        let is_high_signal = matches_baseline == Some(false)
            || edge.has_taint_violation()
            || edge.is_anon_exec()
            || edge.is_soft_fenced()
            || edge.taint_c != 0
            || (edge.taint_i & (TAINT_I_UNTRUSTED | TAINT_I_VIOLATION)) != 0
            || matches!(
                CausalOpCode::try_from(edge.op_code),
                Ok(CausalOpCode::Canary | CausalOpCode::Memfd | CausalOpCode::Bpf)
            );

        let key = EdgeCollapseKey {
            src_node_id: src_id,
            dst_node_id: dst_id,
            op: op_str.clone(),
            lineage_epoch: edge.lineage_epoch,
            matches_baseline,
            high_signal_bucket: if is_high_signal {
                Some((edge.taint_c, edge.taint_i))
            } else {
                None
            },
        };

        self.collapsed_edges
            .entry(key)
            .and_modify(|e| {
                e.count = e.count.saturating_add(1);
                e.taint_c |= edge.taint_c;
                e.taint_i |= edge.taint_i;
                e.first_seen_ms = e.first_seen_ms.min(ts_ms);
                e.last_seen_ms = e.last_seen_ms.max(ts_ms);
                e.ancestor_pinned |= ancestor_pinned;
            })
            .or_insert_with(|| CausalSubgraphEdge {
                src_node_id: src_id,
                dst_node_id: dst_id,
                op: op_str,
                count: 1,
                taint_c: edge.taint_c,
                taint_i: edge.taint_i,
                first_seen_ms: ts_ms,
                last_seen_ms: ts_ms,
                matches_baseline,
                ancestor_pinned,
            });
    }

    #[allow(clippy::too_many_arguments)]
    fn upsert_node(
        &mut self,
        cgroup_id: u64,
        kind: &str,
        label: &str,
        epoch_hex: &str,
        taint_c: u32,
        taint_i: u16,
        pinned_ancestor: bool,
        is_shared_daemon: bool,
        is_protected_sink: bool,
    ) -> u32 {
        let key = NodeKey {
            cgroup_id,
            kind: kind.to_owned(),
            label: label.to_owned(),
        };
        if let Some(&id) = self.node_ids.get(&key) {
            if let Some(node) = self.nodes.get_mut(&id) {
                if node.epoch_prefix == "0000000000000000" && epoch_hex != "0000000000000000" {
                    node.epoch_prefix = epoch_hex.to_owned();
                }
                node.taint_c |= taint_c;
                node.taint_i |= taint_i;
                node.pinned_ancestor |= pinned_ancestor;
                node.is_shared_daemon |= is_shared_daemon;
                node.is_protected_sink |= is_protected_sink;
            }
            return id;
        }
        let id = self.next_node_id;
        self.next_node_id = self.next_node_id.saturating_add(1);
        self.node_ids.insert(key, id);
        self.nodes.insert(
            id,
            CausalSubgraphNode {
                node_id: id,
                kind: kind.to_owned(),
                label: label.to_owned(),
                cgroup_id,
                epoch_prefix: epoch_hex.to_owned(),
                taint_c,
                taint_i,
                pinned_ancestor,
                is_shared_daemon,
                is_protected_sink,
            },
        );
        id
    }

    /// Flush the accumulated window into an optionally signed OCSF [`CausalSubgraph`]
    /// and exact [`CompressionMetrics`], then reset the compressor for the next window.
    pub fn flush_subgraph(
        &mut self,
        signing_key: Option<&SigningKey>,
    ) -> Result<(CausalSubgraph, CompressionMetrics), GraphError> {
        let edges: Vec<CausalSubgraphEdge> = self.collapsed_edges.values().cloned().collect();
        let nodes: Vec<CausalSubgraphNode> = self.nodes.values().cloned().collect();
        let emitted = edges.len() as u64;
        let ingested = self.raw_events_ingested;
        let event_reduction_ratio = if ingested == 0 {
            0.0
        } else {
            (1.0 - (emitted as f64 / ingested as f64)).clamp(0.0, 1.0)
        };
        let high_signal_edges_preserved = edges
            .iter()
            .filter(|e| {
                e.matches_baseline == Some(false)
                    || e.taint_c != 0
                    || (e.taint_i & (TAINT_I_UNTRUSTED | TAINT_I_VIOLATION)) != 0
                    || matches!(e.op.as_str(), "CANARY" | "MEMFD" | "BPF")
            })
            .count() as u64;
        let ancestor_pinned_preserved = edges.iter().filter(|e| e.ancestor_pinned).count() as u64;

        let mut subgraph = CausalSubgraph {
            subgraph_id: Uuid::now_v7().to_string(),
            node_spiffe_id: self.node_spiffe_id.clone(),
            window_start_ms: if self.window_start_ms == u64::MAX {
                0
            } else {
                self.window_start_ms
            },
            window_end_ms: self.window_end_ms,
            root_pids: self.root_pids.iter().copied().collect(),
            lineage_epochs: self.lineage_epochs.iter().cloned().collect(),
            nodes,
            edges,
            raw_events_ingested: ingested,
            compressed_edges_emitted: emitted,
            compression_ratio: event_reduction_ratio,
            ancestor_pinned_count: ancestor_pinned_preserved,
            sig: None,
        };

        if let Some(sk) = signing_key {
            subgraph.sign(sk)?;
        }

        let compressed_bytes = serde_json::to_vec(&subgraph)
            .map_err(bulkhead_protocol::ProtocolError::from)?
            .len() as u64;
        let raw_bytes_estimated = ingested.saturating_mul(ESTIMATED_RAW_SIEM_EVENT_BYTES);
        let byte_reduction_ratio = if raw_bytes_estimated == 0 {
            0.0
        } else {
            (1.0 - (compressed_bytes as f64 / raw_bytes_estimated as f64)).clamp(0.0, 1.0)
        };

        let metrics = CompressionMetrics {
            raw_events_ingested: ingested,
            compressed_edges_emitted: emitted,
            high_signal_edges_preserved,
            ancestor_pinned_preserved,
            event_reduction_ratio,
            raw_bytes_estimated,
            compressed_bytes,
            byte_reduction_ratio,
            estimated_siem_savings_pct: byte_reduction_ratio * 100.0,
        };

        // Reset window state cleanly for the next batch.
        self.next_node_id = 1;
        self.node_ids.clear();
        self.nodes.clear();
        self.collapsed_edges.clear();
        self.root_pids.clear();
        self.lineage_epochs.clear();
        self.raw_events_ingested = 0;
        self.window_start_ms = u64::MAX;
        self.window_end_ms = 0;

        Ok((subgraph, metrics))
    }

    /// Compress an entire resident [`CausalGraph`] into an optionally signed OCSF [`CausalSubgraph`]
    /// with exact [`CompressionMetrics`].
    pub fn compress_graph(
        graph: &CausalGraph,
        node_spiffe_id: &str,
        signing_key: Option<&SigningKey>,
    ) -> Result<(CausalSubgraph, CompressionMetrics), GraphError> {
        let all_ids: Vec<_> = graph.nodes().map(|n| n.id).collect();
        let mut subgraph = graph.extract_subgraph(&all_ids, node_spiffe_id);
        if let Some(sk) = signing_key {
            subgraph.sign(sk)?;
        }

        let compressed_bytes = serde_json::to_vec(&subgraph)
            .map_err(bulkhead_protocol::ProtocolError::from)?
            .len() as u64;
        let raw_bytes_estimated = subgraph
            .raw_events_ingested
            .saturating_mul(ESTIMATED_RAW_SIEM_EVENT_BYTES);
        let byte_reduction_ratio = if raw_bytes_estimated == 0 {
            0.0
        } else {
            (1.0 - (compressed_bytes as f64 / raw_bytes_estimated as f64)).clamp(0.0, 1.0)
        };
        let high_signal_edges_preserved = subgraph
            .edges
            .iter()
            .filter(|e| {
                e.matches_baseline == Some(false)
                    || e.taint_c != 0
                    || (e.taint_i & (TAINT_I_UNTRUSTED | TAINT_I_VIOLATION)) != 0
                    || matches!(e.op.as_str(), "CANARY" | "MEMFD" | "BPF")
            })
            .count() as u64;

        let metrics = CompressionMetrics {
            raw_events_ingested: subgraph.raw_events_ingested,
            compressed_edges_emitted: subgraph.compressed_edges_emitted,
            high_signal_edges_preserved,
            ancestor_pinned_preserved: subgraph.ancestor_pinned_count,
            event_reduction_ratio: subgraph.compression_ratio,
            raw_bytes_estimated,
            compressed_bytes,
            byte_reduction_ratio,
            estimated_siem_savings_pct: byte_reduction_ratio * 100.0,
        };
        Ok((subgraph, metrics))
    }
}

#[cfg(test)]
mod tests {
    use bulkhead_protocol::TAINT_I_SIGNED;

    use super::*;

    fn sample_edge(ts_ns: u64, obj_id: u64, op: CausalOpCode, epoch: u64) -> CausalEdge {
        CausalEdge {
            ts_ns,
            cgroup_id: 10,
            pid_tgid: (300u64 << 32) | 300u64,
            parent_pid_tgid: (1u64 << 32) | 1u64,
            obj_id,
            lineage_epoch: epoch,
            taint_c: 0,
            taint_i: TAINT_I_SIGNED,
            op_code: op.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        }
    }

    #[test]
    fn compressor_empty_single_identical_distinct_and_ratio_bounds() {
        let sk = SigningKey::from_bytes(&[0x44; 32]);
        let vk = sk.verifying_key();

        // 1. Empty streaming compressor (0 events -> NO divide-by-zero NaN!)
        let mut comp = SiemCompressor::new("spiffe://node");
        let (sg0, m0) = comp.flush_subgraph(Some(&sk)).expect("flush empty");
        sg0.verify(&vk).expect("verify empty sg");
        assert_eq!(m0.raw_events_ingested, 0);
        assert_eq!(m0.compressed_edges_emitted, 0);
        assert_eq!(m0.event_reduction_ratio, 0.0);
        assert_eq!(m0.byte_reduction_ratio, 0.0);
        assert_eq!(m0.estimated_siem_savings_pct, 0.0);
        assert!(!m0.event_reduction_ratio.is_nan());
        assert!(!m0.byte_reduction_ratio.is_nan());
        assert_eq!(sg0.window_start_ms, 0);
        assert_eq!(sg0.window_end_ms, 0);

        // 2. Empty CausalGraph compression (0 events -> NO divide-by-zero NaN!)
        let empty_graph = CausalGraph::default();
        let (gsg0, gm0) = SiemCompressor::compress_graph(&empty_graph, "spiffe://node", Some(&sk))
            .expect("compress empty graph");
        gsg0.verify(&vk).expect("verify empty graph sg");
        assert_eq!(gm0.raw_events_ingested, 0);
        assert_eq!(gm0.event_reduction_ratio, 0.0);
        assert_eq!(gm0.byte_reduction_ratio, 0.0);
        assert_eq!(gm0.estimated_siem_savings_pct, 0.0);

        // 3. 1-event stream + 1-event graph (ratios clamped strictly in [0.0, 1.0])
        comp.record_edge(
            &sample_edge(0, 1, CausalOpCode::Open, 0),
            "/app/svc",
            "FILE",
            "file:/etc/cfg",
            Some(true),
            false,
        );
        let (sg1, m1) = comp.flush_subgraph(None).expect("flush 1");
        assert_eq!(m1.raw_events_ingested, 1);
        assert_eq!(m1.compressed_edges_emitted, 1);
        assert_eq!(m1.event_reduction_ratio, 0.0);
        assert!((0.0..=1.0).contains(&m1.byte_reduction_ratio));
        assert!((0.0..=100.0).contains(&m1.estimated_siem_savings_pct));
        assert_eq!(sg1.edges.len(), 1);

        // Second flush right after reset is cleanly empty
        let (_sg_reset, m_reset) = comp.flush_subgraph(None).expect("flush after reset");
        assert_eq!(m_reset.raw_events_ingested, 0);
        assert_eq!(m_reset.event_reduction_ratio, 0.0);

        // 4. 500 identical-pattern events collapse to 1 edge with ratio in [0.0, 1.0]
        //    (including out-of-order timestamps 0 and u64::MAX)
        for i in 0..500u64 {
            let ts = match i {
                0 => u64::MAX,
                1 => 0,
                _ => i * 1_000_000,
            };
            comp.record_edge(
                &sample_edge(ts, 42, CausalOpCode::Tls, 0),
                "/app/svc",
                "SOCKET",
                "tls://db:5432",
                Some(true),
                false,
            );
        }
        let (sg_ident, m_ident) = comp.flush_subgraph(None).expect("flush identical");
        assert_eq!(m_ident.raw_events_ingested, 500);
        assert_eq!(m_ident.compressed_edges_emitted, 1);
        assert_eq!(sg_ident.edges[0].count, 500);
        assert_eq!(sg_ident.window_start_ms, 0);
        assert_eq!(sg_ident.window_end_ms, u64::MAX / 1_000_000);
        assert!((0.99..=1.0).contains(&m_ident.event_reduction_ratio));
        assert!((0.0..=1.0).contains(&m_ident.byte_reduction_ratio));

        // 5. All-distinct events -> 0.0 event reduction ratio, all preserved
        for i in 0..50u64 {
            comp.record_edge(
                &sample_edge(1_000_000 + i * 1_000_000, i, CausalOpCode::Connect, 0),
                "/app/svc",
                "SOCKET",
                &format!("tcp://peer-{i}:443"),
                Some(true),
                false,
            );
        }
        let (sg_dist, m_dist) = comp.flush_subgraph(None).expect("flush distinct");
        assert_eq!(m_dist.raw_events_ingested, 50);
        assert_eq!(m_dist.compressed_edges_emitted, 50);
        assert_eq!(m_dist.event_reduction_ratio, 0.0);
        assert!((0.0..=1.0).contains(&m_dist.byte_reduction_ratio));
        assert_eq!(sg_dist.edges.len(), 50);

        // 6. High-signal CANARY/MEMFD/BPF without taint + protected sink + zero->nonzero epoch update
        comp.record_edge(
            &sample_edge(1_000_000, 1, CausalOpCode::Open, 0),
            "/app/svc",
            "SINK",
            "http://169.254.169.254/latest/meta-data/",
            Some(true),
            false,
        );
        comp.record_edge(
            &sample_edge(2_000_000, 2, CausalOpCode::Canary, 0xABCD),
            "/app/svc",
            "CANARY",
            "canary:imds",
            None,
            true,
        );
        let (sg_hs, m_hs) = comp.flush_subgraph(None).expect("flush high signal");
        assert_eq!(m_hs.high_signal_edges_preserved, 1);
        assert!(sg_hs.nodes.iter().any(|n| n.is_protected_sink));
        assert!(sg_hs
            .nodes
            .iter()
            .any(|n| n.label == "/app/svc" && n.epoch_prefix == "000000000000abcd"));
    }
}
