//! 60%–80% SIEM Causal Compressor (`SiemCompressor`).
//!
//! Collapses repetitive high-volume benign syscall and socket telemetry streams into
//! deduplicated, cryptographically signable high-signal OCSF [`CausalSubgraph`] records
//! while preserving 100% fidelity on anomalous, tainted, and ancestor-pinned causal edges.

use std::hash::{Hash, Hasher};

use bulkhead_protocol::{
    CausalEdge, CausalOpCode, CausalSubgraph, CausalSubgraphEdge, CausalSubgraphNode,
    TAINT_I_UNTRUSTED, TAINT_I_VIOLATION,
};
use ed25519_dalek::SigningKey;
use rustc_hash::{FxHashMap, FxHashSet, FxHasher};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::dag::CausalGraph;
use crate::error::GraphError;

/// Typical per-event raw SIEM JSON ingestion size (bytes) used to estimate per-GB SIEM savings
/// (industry average for verbose auditd/EDR raw syscall JSON lines).
pub const ESTIMATED_RAW_SIEM_EVENT_BYTES: u64 = 420;

const ZERO_EPOCH_HEX: &str = "0000000000000000";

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

#[inline]
fn hash_node_key(cgroup_id: u64, kind: &str, label: &str) -> u64 {
    let mut hasher = FxHasher::default();
    cgroup_id.hash(&mut hasher);
    kind.hash(&mut hasher);
    label.hash(&mut hasher);
    hasher.finish()
}

/// Compact 24-byte bit-packed deduplication key for [`SiemCompressor`] edges.
///
/// Layout:
/// - `src_dst`: `(src_node_id << 32) | dst_node_id`
/// - `lineage_epoch`: 64-bit `X-Caplock-Lineage` epoch prefix
/// - `meta_bits`:
///   - `0..8`: normalized `op_code`
///   - `8..10`: `matches_baseline` (`0 = None`, `1 = Some(false)`, `2 = Some(true)`)
///   - `10`: `has_high_signal_bucket`
///   - `16..32`: `taint_i` (when `has_high_signal_bucket`)
///   - `32..64`: `taint_c` (when `has_high_signal_bucket`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct EdgeCollapseKey {
    src_dst: u64,
    lineage_epoch: u64,
    meta_bits: u64,
}

impl EdgeCollapseKey {
    #[inline]
    fn new(
        src_node_id: u32,
        dst_node_id: u32,
        op_code: u8,
        lineage_epoch: u64,
        matches_baseline: Option<bool>,
        high_signal_bucket: Option<(u32, u16)>,
    ) -> Self {
        let baseline_bits: u64 = match matches_baseline {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        };
        let signal_bits: u64 = match high_signal_bucket {
            None => 0,
            Some((taint_c, taint_i)) => {
                (1u64 << 10) | (u64::from(taint_i) << 16) | (u64::from(taint_c) << 32)
            }
        };
        Self {
            src_dst: (u64::from(src_node_id) << 32) | u64::from(dst_node_id),
            lineage_epoch,
            meta_bits: u64::from(op_code) | (baseline_bits << 8) | signal_bits,
        }
    }

    #[inline]
    fn src_node_id(self) -> u32 {
        (self.src_dst >> 32) as u32
    }

    #[inline]
    fn dst_node_id(self) -> u32 {
        self.src_dst as u32
    }

    #[inline]
    fn matches_baseline_ord(self) -> u8 {
        ((self.meta_bits >> 8) & 0b11) as u8
    }

    #[inline]
    fn high_signal_bucket(self) -> Option<(u32, u16)> {
        if ((self.meta_bits >> 10) & 1) != 0 {
            let taint_c = (self.meta_bits >> 32) as u32;
            let taint_i = ((self.meta_bits >> 16) & 0xFFFF) as u16;
            Some((taint_c, taint_i))
        } else {
            None
        }
    }
}

/// Streaming & graph-snapshot OCSF SIEM causal compressor.
#[derive(Debug, Clone)]
pub struct SiemCompressor {
    node_spiffe_id: String,
    next_node_id: u32,
    /// Flat 64-bit hash -> 1-based node ID index into `self.nodes` (zero `Box<str>` key copies).
    node_index: FxHashMap<u64, u32>,
    /// Overflow bucket for mathematically collision-safe resolution if two distinct keys share a hash.
    node_hash_collisions: FxHashMap<u64, Vec<u32>>,
    nodes: Vec<CausalSubgraphNode>,
    /// Parallel numeric lineage epochs (`0` = unset), avoiding `ZERO_EPOCH_HEX` string comparisons.
    node_epochs: Vec<u64>,
    /// Parallel flag recording whether `is_well_known_protected_sink` has already been evaluated
    /// for this node as a destination (ensures zero extra scans on steady-state `dst` hits while
    /// preserving promotion if a node first seen as `src` later appears as `dst`).
    node_sink_checked: Vec<bool>,
    collapsed_edges: FxHashMap<EdgeCollapseKey, CausalSubgraphEdge>,
    root_pids: FxHashSet<u64>,
    lineage_epochs: FxHashSet<u64>,
    raw_events_ingested: u64,
    window_start_ms: u64,
    window_end_ms: u64,
    last_flush_ratio: f64,
}

impl SiemCompressor {
    /// Create a new streaming SIEM compressor bound to `node_spiffe_id`.
    #[must_use]
    pub fn new(node_spiffe_id: impl Into<String>) -> Self {
        Self {
            node_spiffe_id: node_spiffe_id.into(),
            next_node_id: 1,
            node_index: FxHashMap::default(),
            node_hash_collisions: FxHashMap::default(),
            nodes: Vec::new(),
            node_epochs: Vec::new(),
            node_sink_checked: Vec::new(),
            collapsed_edges: FxHashMap::default(),
            root_pids: FxHashSet::default(),
            lineage_epochs: FxHashSet::default(),
            raw_events_ingested: 0,
            window_start_ms: u64::MAX,
            window_end_ms: 0,
            last_flush_ratio: 0.0,
        }
    }

    /// Return the live O(1) event compression ratio in `[0.0, 1.0]` for the current window,
    /// or the most recent flushed window's ratio when no events are currently buffered.
    #[must_use]
    pub fn current_compression_ratio(&self) -> f64 {
        if self.raw_events_ingested == 0 {
            return self.last_flush_ratio;
        }
        let collapsed = self.collapsed_edges.len() as f64;
        let raw = self.raw_events_ingested as f64;
        (1.0 - (collapsed / raw)).clamp(0.0, 1.0)
    }

    /// Record one raw 64-byte [`CausalEdge`] into the current compression window.
    ///
    /// Repetitive benign baseline edges sharing `(src, dst, op, lineage_epoch)` collapse into
    /// a single deduplicated edge with aggregated `count`, `first_seen_ms`, and `last_seen_ms`
    /// with **zero heap allocations** on dedup hits, while anomalous, tainted, or
    /// ancestor-pinned events are preserved at full fidelity.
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

        if edge.lineage_epoch != 0 {
            self.lineage_epochs.insert(edge.lineage_epoch);
        }
        if ancestor_pinned {
            self.root_pids.insert(u64::from(edge.tgid()));
        }

        let src_id = self.upsert_node(
            edge.cgroup_id,
            "PROCESS",
            src_label,
            edge.lineage_epoch,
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
            edge.lineage_epoch,
            edge.taint_c,
            edge.taint_i,
            false,
            false,
            true,
        );

        let parsed_op = CausalOpCode::try_from(edge.op_code).ok();
        let norm_op_code = parsed_op.map_or(0, CausalOpCode::as_u8);

        let is_high_signal = matches_baseline == Some(false)
            || edge.has_taint_violation()
            || edge.is_anon_exec()
            || edge.is_soft_fenced()
            || edge.taint_c != 0
            || (edge.taint_i & (TAINT_I_UNTRUSTED | TAINT_I_VIOLATION)) != 0
            || matches!(
                parsed_op,
                Some(CausalOpCode::Canary | CausalOpCode::Memfd | CausalOpCode::Bpf)
            );

        let key = EdgeCollapseKey::new(
            src_id,
            dst_id,
            norm_op_code,
            edge.lineage_epoch,
            matches_baseline,
            if is_high_signal {
                Some((edge.taint_c, edge.taint_i))
            } else {
                None
            },
        );

        if let Some(existing) = self.collapsed_edges.get_mut(&key) {
            existing.count = existing.count.saturating_add(1);
            existing.taint_c |= edge.taint_c;
            existing.taint_i |= edge.taint_i;
            existing.first_seen_ms = existing.first_seen_ms.min(ts_ms);
            existing.last_seen_ms = existing.last_seen_ms.max(ts_ms);
            existing.ancestor_pinned |= ancestor_pinned;
        } else {
            let op_str = parsed_op.map_or("UNKNOWN", CausalOpCode::as_str).to_owned();
            self.collapsed_edges.insert(
                key,
                CausalSubgraphEdge {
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
                },
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn update_existing_node(
        node: &mut CausalSubgraphNode,
        epoch_slot: Option<&mut u64>,
        sink_checked_slot: Option<&mut bool>,
        label: &str,
        lineage_epoch: u64,
        taint_c: u32,
        taint_i: u16,
        pinned_ancestor: bool,
        is_shared_daemon: bool,
        check_protected_sink: bool,
    ) {
        if lineage_epoch != 0 {
            if let Some(slot) = epoch_slot.filter(|s| **s == 0) {
                *slot = lineage_epoch;
                node.epoch_prefix = format!("{lineage_epoch:016x}");
            }
        }
        if check_protected_sink {
            if let Some(checked) = sink_checked_slot.filter(|c| !**c) {
                *checked = true;
                if crate::dag::is_well_known_protected_sink(label) {
                    node.is_protected_sink = true;
                }
            }
        }
        node.taint_c |= taint_c;
        node.taint_i |= taint_i;
        node.pinned_ancestor |= pinned_ancestor;
        node.is_shared_daemon |= is_shared_daemon;
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn upsert_node(
        &mut self,
        cgroup_id: u64,
        kind: &str,
        label: &str,
        lineage_epoch: u64,
        taint_c: u32,
        taint_i: u16,
        pinned_ancestor: bool,
        is_shared_daemon: bool,
        check_protected_sink: bool,
    ) -> u32 {
        let hash = hash_node_key(cgroup_id, kind, label);
        self.upsert_node_with_hash(
            hash,
            cgroup_id,
            kind,
            label,
            lineage_epoch,
            taint_c,
            taint_i,
            pinned_ancestor,
            is_shared_daemon,
            check_protected_sink,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn upsert_node_with_hash(
        &mut self,
        hash: u64,
        cgroup_id: u64,
        kind: &str,
        label: &str,
        lineage_epoch: u64,
        taint_c: u32,
        taint_i: u16,
        pinned_ancestor: bool,
        is_shared_daemon: bool,
        check_protected_sink: bool,
    ) -> u32 {
        let mut is_collision = false;
        if let Some(&primary_id) = self.node_index.get(&hash) {
            let primary_idx = (primary_id as usize).saturating_sub(1);
            if let Some(node) = self.nodes.get_mut(primary_idx) {
                if node.cgroup_id == cgroup_id && node.label == label && node.kind == kind {
                    Self::update_existing_node(
                        node,
                        self.node_epochs.get_mut(primary_idx),
                        self.node_sink_checked.get_mut(primary_idx),
                        label,
                        lineage_epoch,
                        taint_c,
                        taint_i,
                        pinned_ancestor,
                        is_shared_daemon,
                        check_protected_sink,
                    );
                    return primary_id;
                }
            }
            is_collision = true;
            if let Some(bucket) = self.node_hash_collisions.get(&hash) {
                for &cid in bucket {
                    let c_idx = (cid as usize).saturating_sub(1);
                    if let Some(node) = self.nodes.get_mut(c_idx) {
                        if node.cgroup_id == cgroup_id && node.label == label && node.kind == kind {
                            Self::update_existing_node(
                                node,
                                self.node_epochs.get_mut(c_idx),
                                self.node_sink_checked.get_mut(c_idx),
                                label,
                                lineage_epoch,
                                taint_c,
                                taint_i,
                                pinned_ancestor,
                                is_shared_daemon,
                                check_protected_sink,
                            );
                            return cid;
                        }
                    }
                }
            }
        }

        // Miss branch: allocate new node and evaluate `is_well_known_protected_sink` ONCE.
        let id = self.next_node_id;
        self.next_node_id = self.next_node_id.saturating_add(1);
        let is_protected_sink =
            check_protected_sink && crate::dag::is_well_known_protected_sink(label);
        let epoch_prefix = if lineage_epoch == 0 {
            ZERO_EPOCH_HEX.to_owned()
        } else {
            format!("{lineage_epoch:016x}")
        };
        if is_collision {
            self.node_hash_collisions.entry(hash).or_default().push(id);
        } else {
            self.node_index.insert(hash, id);
        }
        self.node_epochs.push(lineage_epoch);
        self.node_sink_checked.push(check_protected_sink);
        self.nodes.push(CausalSubgraphNode {
            node_id: id,
            kind: kind.to_owned(),
            label: label.to_owned(),
            cgroup_id,
            epoch_prefix,
            taint_c,
            taint_i,
            pinned_ancestor,
            is_shared_daemon,
            is_protected_sink,
        });
        id
    }

    /// Flush the accumulated window into an optionally signed OCSF [`CausalSubgraph`]
    /// and exact [`CompressionMetrics`], then reset the compressor for the next window.
    pub fn flush_subgraph(
        &mut self,
        signing_key: Option<&SigningKey>,
    ) -> Result<(CausalSubgraph, CompressionMetrics), GraphError> {
        let mut keyed_edges: Vec<(EdgeCollapseKey, CausalSubgraphEdge)> =
            self.collapsed_edges.drain().collect();
        keyed_edges.sort_by(|(ka, ea), (kb, eb)| {
            (
                ka.src_node_id(),
                ka.dst_node_id(),
                ea.op.as_str(),
                ka.lineage_epoch,
                ka.matches_baseline_ord(),
                ka.high_signal_bucket(),
            )
                .cmp(&(
                    kb.src_node_id(),
                    kb.dst_node_id(),
                    eb.op.as_str(),
                    kb.lineage_epoch,
                    kb.matches_baseline_ord(),
                    kb.high_signal_bucket(),
                ))
        });
        let edges: Vec<CausalSubgraphEdge> = keyed_edges.into_iter().map(|(_, e)| e).collect();
        let nodes: Vec<CausalSubgraphNode> = core::mem::take(&mut self.nodes);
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

        let mut root_pids: Vec<u64> = self.root_pids.iter().copied().collect();
        root_pids.sort_unstable();
        let mut sorted_epochs: Vec<u64> = self.lineage_epochs.iter().copied().collect();
        sorted_epochs.sort_unstable();
        let lineage_epochs: Vec<String> = sorted_epochs
            .into_iter()
            .map(|ep| format!("{ep:016x}"))
            .collect();

        let mut subgraph = CausalSubgraph {
            subgraph_id: Uuid::now_v7().to_string(),
            node_spiffe_id: self.node_spiffe_id.clone(),
            window_start_ms: if self.window_start_ms == u64::MAX {
                0
            } else {
                self.window_start_ms
            },
            window_end_ms: self.window_end_ms,
            root_pids,
            lineage_epochs,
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

        // Reset window state cleanly for the next batch while retaining the last flushed ratio.
        self.last_flush_ratio = event_reduction_ratio;
        self.next_node_id = 1;
        self.node_index.clear();
        self.node_hash_collisions.clear();
        self.nodes.clear();
        self.node_epochs.clear();
        self.node_sink_checked.clear();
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

    #[test]
    fn forced_hash_collision_safety_multi_way_and_flush_reset() {
        let mut comp = SiemCompressor::new("spiffe://node-collision");
        let forced_hash = 0xDEAD_BEEF_CAFE_BABE_u64;

        // Insert 4 distinct (cgroup_id, kind, label) nodes all forced onto the EXACT same 64-bit hash.
        let id1 = comp.upsert_node_with_hash(
            forced_hash,
            10,
            "PROCESS",
            "/app/alpha",
            0,
            0,
            TAINT_I_SIGNED,
            false,
            false,
            false,
        );
        let id2 = comp.upsert_node_with_hash(
            forced_hash,
            10,
            "SOCKET",
            "tls://db:5432",
            0,
            0,
            TAINT_I_SIGNED,
            false,
            false,
            true,
        );
        let id3 = comp.upsert_node_with_hash(
            forced_hash,
            20,
            "SOCKET",
            "tls://db:5432",
            0x1234,
            0x02,
            TAINT_I_UNTRUSTED,
            false,
            false,
            true,
        );
        let id4 = comp.upsert_node_with_hash(
            forced_hash,
            10,
            "SINK",
            "http://169.254.169.254/latest/meta-data/",
            0,
            0,
            TAINT_I_SIGNED,
            false,
            false,
            true,
        );

        assert_eq!((id1, id2, id3, id4), (1, 2, 3, 4));
        assert_eq!(comp.node_index.get(&forced_hash), Some(&1));
        assert_eq!(
            comp.node_hash_collisions.get(&forced_hash),
            Some(&vec![2, 3, 4])
        );
        assert_eq!(comp.nodes.len(), 4);
        assert_eq!(comp.node_epochs, vec![0, 0, 0x1234, 0]);

        // Re-hitting each colliding key MUST update ONLY that exact node without cross-contamination!
        assert_eq!(
            comp.upsert_node_with_hash(
                forced_hash,
                10,
                "PROCESS",
                "/app/alpha",
                0xAAAA,
                0x01,
                0,
                true,
                true,
                false,
            ),
            id1
        );
        assert_eq!(
            comp.upsert_node_with_hash(
                forced_hash,
                10,
                "SOCKET",
                "tls://db:5432",
                0xBBBB,
                0x04,
                0,
                false,
                false,
                true,
            ),
            id2
        );
        assert_eq!(
            comp.upsert_node_with_hash(
                forced_hash,
                20,
                "SOCKET",
                "tls://db:5432",
                0xCCCC, // must NOT overwrite existing non-zero 0x1234!
                0x08,
                TAINT_I_VIOLATION,
                false,
                false,
                true,
            ),
            id3
        );
        assert_eq!(
            comp.upsert_node_with_hash(
                forced_hash,
                10,
                "SINK",
                "http://169.254.169.254/latest/meta-data/",
                0xDDDD,
                0x10,
                0,
                false,
                false,
                true,
            ),
            id4
        );

        // No duplicate nodes created; each colliding key preserved exact independent state!
        assert_eq!(comp.nodes.len(), 4);
        assert_eq!(comp.nodes[0].epoch_prefix, "000000000000aaaa");
        assert_eq!(comp.nodes[0].taint_c, 0x01);
        assert!(comp.nodes[0].pinned_ancestor);
        assert!(comp.nodes[0].is_shared_daemon);
        assert!(!comp.nodes[0].is_protected_sink);

        assert_eq!(comp.nodes[1].epoch_prefix, "000000000000bbbb");
        assert_eq!(comp.nodes[1].taint_c, 0x04);
        assert!(!comp.nodes[1].is_protected_sink);

        assert_eq!(comp.nodes[2].epoch_prefix, "0000000000001234");
        assert_eq!(comp.nodes[2].taint_c, 0x0A);
        assert_eq!(comp.nodes[2].taint_i, TAINT_I_UNTRUSTED | TAINT_I_VIOLATION);
        assert!(!comp.nodes[2].is_protected_sink);

        assert_eq!(comp.nodes[3].epoch_prefix, "000000000000dddd");
        assert_eq!(comp.nodes[3].taint_c, 0x10);
        assert!(comp.nodes[3].is_protected_sink);

        // Flush MUST cleanly reset collision map, primary index, and parallel epochs vec!
        let (sg, _) = comp.flush_subgraph(None).expect("flush collision window");
        assert_eq!(sg.nodes.len(), 4);
        assert!(comp.node_index.is_empty());
        assert!(comp.node_hash_collisions.is_empty());
        assert!(comp.node_epochs.is_empty());
    }

    #[test]
    fn protected_sink_checked_once_on_miss_and_preserved_across_hits() {
        let mut comp = SiemCompressor::new("spiffe://node-sink");
        let protected = [
            "http://169.254.169.254/latest/meta-data/",
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
            "/etc/shadow",
            "https://kms.us-east-1.amazonaws.com/",
        ];
        let benign = ["tls://postgres-ledger:5432", "file:/etc/app/cfg.yaml"];

        for i in 0..200u64 {
            let sink = protected[(i as usize) % protected.len()];
            comp.record_edge(
                &sample_edge(i * 1_000_000, i % 4, CausalOpCode::Connect, 0),
                "/app/worker",
                "SINK",
                sink,
                Some(false),
                false,
            );
            let b = benign[(i as usize) % benign.len()];
            comp.record_edge(
                &sample_edge(i * 1_000_000, 100 + (i % 2), CausalOpCode::Tls, 0),
                "/app/worker",
                "SOCKET",
                b,
                Some(true),
                false,
            );
        }

        let (sg, metrics) = comp.flush_subgraph(None).expect("flush");
        assert_eq!(metrics.raw_events_ingested, 400);
        assert_eq!(sg.nodes.len(), 1 + protected.len() + benign.len());
        for node in &sg.nodes {
            if node.kind == "PROCESS" {
                assert!(!node.is_protected_sink);
            } else if protected.contains(&node.label.as_str()) {
                assert!(
                    node.is_protected_sink,
                    "protected sink {} missing flag",
                    node.label
                );
            } else {
                assert!(
                    !node.is_protected_sink,
                    "benign sink {} falsely flagged",
                    node.label
                );
            }
        }
    }

    #[test]
    fn node_epochs_u64_tracking_zero_to_nonzero_and_immutable_first_nonzero() {
        let mut comp = SiemCompressor::new("spiffe://node-epoch");
        comp.record_edge(
            &sample_edge(1_000_000, 1, CausalOpCode::Open, 0),
            "/app/svc",
            "FILE",
            "file:/tmp/a",
            Some(true),
            false,
        );
        assert_eq!(comp.node_epochs, vec![0, 0]);
        assert_eq!(comp.nodes[0].epoch_prefix, ZERO_EPOCH_HEX);

        // Transition 0 -> first nonzero epoch
        comp.record_edge(
            &sample_edge(2_000_000, 1, CausalOpCode::Open, 0x0194_b8f2_7c41_7e20),
            "/app/svc",
            "FILE",
            "file:/tmp/a",
            Some(true),
            false,
        );
        assert_eq!(
            comp.node_epochs,
            vec![0x0194_b8f2_7c41_7e20, 0x0194_b8f2_7c41_7e20]
        );
        assert_eq!(comp.nodes[0].epoch_prefix, "0194b8f27c417e20");

        // Second distinct nonzero epoch MUST NOT overwrite node's first nonzero epoch,
        // yet MUST appear in sorted subgraph.lineage_epochs!
        comp.record_edge(
            &sample_edge(3_000_000, 1, CausalOpCode::Open, 0x0000_0000_0000_0042),
            "/app/svc",
            "FILE",
            "file:/tmp/a",
            Some(true),
            false,
        );
        assert_eq!(comp.nodes[0].epoch_prefix, "0194b8f27c417e20");

        let (sg, _) = comp.flush_subgraph(None).expect("flush");
        assert_eq!(
            sg.lineage_epochs,
            vec!["0000000000000042".to_owned(), "0194b8f27c417e20".to_owned(),]
        );
    }

    #[test]
    fn fxhashset_root_pids_and_lineage_epochs_deterministic_sorted_output_under_reverse_and_shuffled_order(
    ) {
        let mut comp = SiemCompressor::new("spiffe://node-sort");
        let pids_and_epochs = [
            (9999u32, 0xFFFF_0000_0000_0009u64),
            (102u32, 0x0000_0000_0000_0001u64),
            (4096u32, 0x8000_0000_0000_0005u64),
            (500u32, 0x0000_0000_0000_00FFu64),
            (102u32, 0x0000_0000_0000_0001u64), // duplicate
        ];
        for (i, &(pid, ep)) in pids_and_epochs.iter().enumerate() {
            let mut edge = sample_edge((i as u64 + 1) * 1_000_000, 1, CausalOpCode::Exec, ep);
            edge.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
            comp.record_edge(&edge, "/app/svc", "FILE", "/bin/sh", Some(false), true);
        }

        let (sg, _) = comp.flush_subgraph(None).expect("flush");
        assert_eq!(sg.root_pids, vec![102, 500, 4096, 9999]);
        assert_eq!(
            sg.lineage_epochs,
            vec![
                "0000000000000001".to_owned(),
                "00000000000000ff".to_owned(),
                "8000000000000005".to_owned(),
                "ffff000000000009".to_owned(),
            ]
        );
    }

    #[test]
    fn edge_collapse_key_packing_preserves_all_taint_baseline_and_op_buckets() {
        let baselines = [None, Some(false), Some(true)];
        let buckets = [
            None,
            Some((0u32, 0u16)),
            Some((0u32, u16::MAX)),
            Some((u32::MAX, 0u16)),
            Some((u32::MAX, u16::MAX)),
        ];
        let mut keys = Vec::new();
        for &op in &[0u8, 1, 9, 255] {
            for &bl in &baselines {
                for &bkt in &buckets {
                    let k = EdgeCollapseKey::new(u32::MAX, 42, op, u64::MAX, bl, bkt);
                    assert_eq!(k.src_node_id(), u32::MAX);
                    assert_eq!(k.dst_node_id(), 42);
                    assert_eq!(k.lineage_epoch, u64::MAX);
                    assert_eq!(k.high_signal_bucket(), bkt);
                    let expected_bl_ord = match bl {
                        None => 0,
                        Some(false) => 1,
                        Some(true) => 2,
                    };
                    assert_eq!(k.matches_baseline_ord(), expected_bl_ord);
                    keys.push(k);
                }
            }
        }
        // Every combination produces a strictly unique packed key (zero bit overlap!)
        let unique: FxHashSet<EdgeCollapseKey> = keys.iter().copied().collect();
        assert_eq!(unique.len(), keys.len());
    }

    mod prop_tests {
        use std::collections::{BTreeMap, BTreeSet};

        use proptest::prelude::*;

        use super::*;

        type OracleEdgeKey = (u32, u32, u8, u64, Option<bool>, Option<(u32, u16)>);

        /// Independent reference oracle mirroring exact v0.2.0 `SiemCompressor` semantics
        /// using `BTreeMap` / `BTreeSet` (no hashing, no bit-packing).
        struct ReferenceCompressorOracle {
            next_node_id: u32,
            node_ids: BTreeMap<(u64, String, String), u32>,
            nodes: Vec<CausalSubgraphNode>,
            edges: BTreeMap<OracleEdgeKey, CausalSubgraphEdge>,
            root_pids: BTreeSet<u64>,
            lineage_epochs: BTreeSet<u64>,
            raw_events_ingested: u64,
            window_start_ms: u64,
            window_end_ms: u64,
        }

        impl ReferenceCompressorOracle {
            fn new() -> Self {
                Self {
                    next_node_id: 1,
                    node_ids: BTreeMap::new(),
                    nodes: Vec::new(),
                    edges: BTreeMap::new(),
                    root_pids: BTreeSet::new(),
                    lineage_epochs: BTreeSet::new(),
                    raw_events_ingested: 0,
                    window_start_ms: u64::MAX,
                    window_end_ms: 0,
                }
            }

            #[allow(clippy::too_many_arguments)]
            fn upsert_node(
                &mut self,
                cgroup_id: u64,
                kind: &str,
                label: &str,
                lineage_epoch: u64,
                taint_c: u32,
                taint_i: u16,
                pinned_ancestor: bool,
                is_shared_daemon: bool,
                is_protected_sink: bool,
            ) -> u32 {
                let key = (cgroup_id, kind.to_owned(), label.to_owned());
                if let Some(&id) = self.node_ids.get(&key) {
                    let node = &mut self.nodes[(id as usize) - 1];
                    if lineage_epoch != 0 && node.epoch_prefix == ZERO_EPOCH_HEX {
                        node.epoch_prefix = format!("{lineage_epoch:016x}");
                    }
                    node.taint_c |= taint_c;
                    node.taint_i |= taint_i;
                    node.pinned_ancestor |= pinned_ancestor;
                    node.is_shared_daemon |= is_shared_daemon;
                    node.is_protected_sink |= is_protected_sink;
                    return id;
                }
                let id = self.next_node_id;
                self.next_node_id += 1;
                let epoch_prefix = if lineage_epoch == 0 {
                    ZERO_EPOCH_HEX.to_owned()
                } else {
                    format!("{lineage_epoch:016x}")
                };
                self.node_ids.insert(key, id);
                self.nodes.push(CausalSubgraphNode {
                    node_id: id,
                    kind: kind.to_owned(),
                    label: label.to_owned(),
                    cgroup_id,
                    epoch_prefix,
                    taint_c,
                    taint_i,
                    pinned_ancestor,
                    is_shared_daemon,
                    is_protected_sink,
                });
                id
            }

            fn record_edge(
                &mut self,
                edge: &CausalEdge,
                src_label: &str,
                dst_kind: &str,
                dst_label: &str,
                matches_baseline: Option<bool>,
                ancestor_pinned: bool,
            ) {
                self.raw_events_ingested += 1;
                let ts_ms = edge.ts_ns / 1_000_000;
                self.window_start_ms = self.window_start_ms.min(ts_ms);
                self.window_end_ms = self.window_end_ms.max(ts_ms);
                if edge.lineage_epoch != 0 {
                    self.lineage_epochs.insert(edge.lineage_epoch);
                }
                if ancestor_pinned {
                    self.root_pids.insert(u64::from(edge.tgid()));
                }
                let src_id = self.upsert_node(
                    edge.cgroup_id,
                    "PROCESS",
                    src_label,
                    edge.lineage_epoch,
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
                    edge.lineage_epoch,
                    edge.taint_c,
                    edge.taint_i,
                    false,
                    false,
                    crate::dag::is_well_known_protected_sink(dst_label),
                );
                let parsed_op = CausalOpCode::try_from(edge.op_code).ok();
                let norm_op_code = parsed_op.map_or(0, CausalOpCode::as_u8);
                let is_high_signal = matches_baseline == Some(false)
                    || edge.has_taint_violation()
                    || edge.is_anon_exec()
                    || edge.is_soft_fenced()
                    || edge.taint_c != 0
                    || (edge.taint_i & (TAINT_I_UNTRUSTED | TAINT_I_VIOLATION)) != 0
                    || matches!(
                        parsed_op,
                        Some(CausalOpCode::Canary | CausalOpCode::Memfd | CausalOpCode::Bpf)
                    );
                let bucket = if is_high_signal {
                    Some((edge.taint_c, edge.taint_i))
                } else {
                    None
                };
                let key = (
                    src_id,
                    dst_id,
                    norm_op_code,
                    edge.lineage_epoch,
                    matches_baseline,
                    bucket,
                );
                if let Some(existing) = self.edges.get_mut(&key) {
                    existing.count += 1;
                    existing.taint_c |= edge.taint_c;
                    existing.taint_i |= edge.taint_i;
                    existing.first_seen_ms = existing.first_seen_ms.min(ts_ms);
                    existing.last_seen_ms = existing.last_seen_ms.max(ts_ms);
                    existing.ancestor_pinned |= ancestor_pinned;
                } else {
                    let op_str = parsed_op.map_or("UNKNOWN", CausalOpCode::as_str).to_owned();
                    self.edges.insert(
                        key,
                        CausalSubgraphEdge {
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
                        },
                    );
                }
            }

            fn finish(
                self,
            ) -> (
                Vec<CausalSubgraphNode>,
                Vec<CausalSubgraphEdge>,
                Vec<u64>,
                Vec<String>,
                u64,
                u64,
            ) {
                let mut keyed: Vec<_> = self.edges.into_iter().collect();
                keyed.sort_by(|(ka, ea), (kb, eb)| {
                    (ka.0, ka.1, ea.op.as_str(), ka.3, ka.4, ka.5).cmp(&(
                        kb.0,
                        kb.1,
                        eb.op.as_str(),
                        kb.3,
                        kb.4,
                        kb.5,
                    ))
                });
                let edges = keyed.into_iter().map(|(_, e)| e).collect();
                let root_pids = self.root_pids.into_iter().collect();
                let epochs = self
                    .lineage_epochs
                    .into_iter()
                    .map(|ep| format!("{ep:016x}"))
                    .collect();
                let start = if self.window_start_ms == u64::MAX {
                    0
                } else {
                    self.window_start_ms
                };
                (
                    self.nodes,
                    edges,
                    root_pids,
                    epochs,
                    start,
                    self.window_end_ms,
                )
            }
        }

        fn arb_sink_idx() -> impl Strategy<Value = usize> {
            0usize..6
        }

        fn arb_op() -> impl Strategy<Value = u8> {
            1u8..=9
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 128,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            #[test]
            fn prop_differential_parity_flat_hash_compressor_vs_reference_oracle(
                events in proptest::collection::vec(
                    (
                        (
                            0u64..100_000,
                            1u64..=5,
                            100u32..120,
                            0usize..4,
                            0usize..4,
                            0usize..7,
                            0u8..=10,
                        ),
                        (
                            prop_oneof![Just(0u64), 1u64..=5],
                            prop_oneof![Just(0u32), Just(0x01u32), Just(0x04u32)],
                            prop_oneof![
                                Just(TAINT_I_SIGNED),
                                Just(TAINT_I_UNTRUSTED),
                                Just(TAINT_I_UNTRUSTED | TAINT_I_VIOLATION),
                            ],
                            prop_oneof![Just(0u8), Just(0x01u8), Just(0x02u8), Just(0x04u8)],
                            prop_oneof![Just(None), Just(Some(true)), Just(Some(false))],
                            any::<bool>(),
                        ),
                    ),
                    0..96,
                ),
            ) {
                let procs = [
                    "/app/payments-api",
                    "/app/worker",
                    "/bin/sh",
                    "/app/kms.vault-proxy",
                ];
                let dst_kinds = ["SOCKET", "FILE", "SINK", "PROCESS"];
                let sinks = [
                    "tls://postgres-ledger:5432",
                    "file:/etc/app/cfg.yaml",
                    "http://169.254.169.254/latest/meta-data/",
                    "/var/run/secrets/kubernetes.io/serviceaccount/token",
                    "https://kms.us-east-1.amazonaws.com/",
                    "tls://exfil.invalid:443",
                    "/app/kms.vault-proxy",
                ];

                let mut comp = SiemCompressor::new("spiffe://acme/ns/sec/sa/bh-diff");
                let mut oracle = ReferenceCompressorOracle::new();

                for (
                    (ts_ms, cg, pid, proc_idx, kind_idx, sink_idx, op_code),
                    (epoch, taint_c, taint_i, flags, baseline, pinned),
                ) in events
                {
                    let edge = CausalEdge {
                        ts_ns: ts_ms.saturating_mul(1_000_000),
                        cgroup_id: cg,
                        pid_tgid: (u64::from(pid) << 32) | u64::from(pid),
                        parent_pid_tgid: (1u64 << 32) | 1u64,
                        obj_id: sink_idx as u64,
                        lineage_epoch: epoch,
                        taint_c,
                        taint_i,
                        op_code,
                        flags,
                        lineage_flags: 0,
                        _reserved: [0; 6],
                    };
                    comp.record_edge(
                        &edge,
                        procs[proc_idx],
                        dst_kinds[kind_idx],
                        sinks[sink_idx],
                        baseline,
                        pinned,
                    );
                    oracle.record_edge(
                        &edge,
                        procs[proc_idx],
                        dst_kinds[kind_idx],
                        sinks[sink_idx],
                        baseline,
                        pinned,
                    );
                }

                let (sg, metrics) = comp.flush_subgraph(None).expect("flush");
                let (o_nodes, o_edges, o_pids, o_epochs, o_start, o_end) = oracle.finish();

                prop_assert_eq!(sg.nodes, o_nodes);
                prop_assert_eq!(&sg.edges, &o_edges);
                prop_assert_eq!(sg.root_pids, o_pids);
                prop_assert_eq!(sg.lineage_epochs, o_epochs);
                prop_assert_eq!(sg.window_start_ms, o_start);
                prop_assert_eq!(sg.window_end_ms, o_end);
                prop_assert_eq!(metrics.compressed_edges_emitted, sg.edges.len() as u64);
            }

            #[test]
            fn prop_compressor_exact_event_conservation_and_ratio_bounds(
                events in proptest::collection::vec(
                    (
                        0u64..100_000,
                        1u64..=4,
                        arb_sink_idx(),
                        arb_op(),
                        prop_oneof![Just(0u64), 1u64..=3],
                        prop_oneof![Just(0u32), Just(0x01u32)],
                        prop_oneof![Just(TAINT_I_SIGNED), Just(TAINT_I_UNTRUSTED)],
                        prop_oneof![Just(None), Just(Some(true)), Just(Some(false))],
                        any::<bool>(),
                    ),
                    1..80,
                ),
            ) {
                let sinks = [
                    "tls://db-0:5432",
                    "tls://db-1:5432",
                    "file:/etc/app/cfg.yaml",
                    "tcp://redis:6379",
                    "http://169.254.169.254/latest/meta-data/",
                    "tls://evil.invalid:443",
                ];
                let mut comp = SiemCompressor::new("spiffe://acme/ns/sec/sa/bh-prop");
                let total = events.len() as u64;

                for (ts_ms, cg, sink_idx, op_code, epoch, taint_c, taint_i, baseline, pinned) in
                    events
                {
                    let edge = CausalEdge {
                        ts_ns: ts_ms.saturating_mul(1_000_000),
                        cgroup_id: cg,
                        pid_tgid: (300u64 << 32) | 300u64,
                        parent_pid_tgid: (1u64 << 32) | 1u64,
                        obj_id: sink_idx as u64,
                        lineage_epoch: epoch,
                        taint_c,
                        taint_i,
                        op_code,
                        flags: 0,
                        lineage_flags: 0,
                        _reserved: [0; 6],
                    };
                    comp.record_edge(
                        &edge,
                        "/app/svc",
                        "SOCKET",
                        sinks[sink_idx],
                        baseline,
                        pinned,
                    );
                }

                let live_ratio = comp.current_compression_ratio();
                prop_assert!((0.0..=1.0).contains(&live_ratio));

                let (sg, metrics) = comp.flush_subgraph(None).expect("flush");
                // Exact raw-event conservation: sum of all collapsed edge counts == raw_events_ingested!
                let sum_counts: u64 = sg.edges.iter().map(|e| e.count).sum();
                prop_assert_eq!(sum_counts, total);
                prop_assert_eq!(metrics.raw_events_ingested, total);
                prop_assert_eq!(metrics.compressed_edges_emitted, sg.edges.len() as u64);
                prop_assert!(metrics.compressed_edges_emitted <= metrics.raw_events_ingested);
                prop_assert!((0.0..=1.0).contains(&metrics.event_reduction_ratio));
                prop_assert!((0.0..=1.0).contains(&metrics.byte_reduction_ratio));
                prop_assert!((live_ratio - metrics.event_reduction_ratio).abs() < 1e-12);
                // After flush (0 buffered events), O(1) current_compression_ratio retains last flush ratio!
                prop_assert!((comp.current_compression_ratio() - metrics.event_reduction_ratio).abs() < 1e-12);
            }

            #[test]
            fn prop_compressor_live_and_post_flush_compression_ratio(
                repeat_count in 1usize..=100,
                distinct_sinks in 1usize..=8,
            ) {
                let mut comp = SiemCompressor::new("spiffe://acme/ns/sec/sa/bh-ratio");
                prop_assert_eq!(comp.current_compression_ratio(), 0.0);

                for i in 0..repeat_count {
                    let sink = format!("tls://db-{}:5432", i % distinct_sinks);
                    let edge = sample_edge((i as u64) * 1_000_000, (i % distinct_sinks) as u64, CausalOpCode::Tls, 0);
                    comp.record_edge(&edge, "/app/svc", "SOCKET", &sink, Some(true), false);
                }

                let expected_collapsed = repeat_count.min(distinct_sinks) as f64;
                let expected_ratio = (1.0 - (expected_collapsed / repeat_count as f64)).clamp(0.0, 1.0);
                prop_assert!((comp.current_compression_ratio() - expected_ratio).abs() < 1e-12);

                let (_, metrics) = comp.flush_subgraph(None).expect("flush");
                prop_assert!((metrics.event_reduction_ratio - expected_ratio).abs() < 1e-12);
                prop_assert!((comp.current_compression_ratio() - expected_ratio).abs() < 1e-12);
            }

            #[test]
            fn prop_compressor_deterministic_flush_order_and_signature(
                events in proptest::collection::vec(
                    (0usize..4, 1u8..=9, 0u64..=3, any::<bool>()),
                    1..32,
                ),
            ) {
                let sk = SigningKey::from_bytes(&[0x44; 32]);
                let vk = sk.verifying_key();
                let sinks = ["tls://a:443", "tls://b:443", "file:/etc/cfg", "tcp://c:6379"];

                let run = |order: &[(usize, u8, u64, bool)]| {
                    let mut comp = SiemCompressor::new("spiffe://node");
                    for &(s_idx, op, ep, pin) in order {
                        let edge = CausalEdge {
                            ts_ns: 10_000_000,
                            cgroup_id: 1,
                            pid_tgid: (100u64 << 32) | 100u64,
                            parent_pid_tgid: (1u64 << 32) | 1u64,
                            obj_id: s_idx as u64,
                            lineage_epoch: ep,
                            taint_c: 0,
                            taint_i: TAINT_I_SIGNED,
                            op_code: op,
                            flags: 0,
                            lineage_flags: 0,
                            _reserved: [0; 6],
                        };
                        comp.record_edge(&edge, "/app/svc", "SOCKET", sinks[s_idx], Some(true), pin);
                    }
                    comp.flush_subgraph(Some(&sk)).expect("signed flush")
                };

                let (sg1, _) = run(&events);
                let (sg2, _) = run(&events);
                sg1.verify(&vk).expect("verify sg1");
                sg2.verify(&vk).expect("verify sg2");
                // Identical event streams MUST produce bit-identical nodes, edges, root_pids, and epochs!
                prop_assert_eq!(sg1.nodes, sg2.nodes);
                prop_assert_eq!(sg1.edges, sg2.edges);
                prop_assert_eq!(sg1.root_pids, sg2.root_pids);
                prop_assert_eq!(sg1.lineage_epochs, sg2.lineage_epochs);
            }
        }

        #[test]
        fn src_first_then_dst_process_node_promotes_is_protected_sink_matching_oracle() {
            let mut comp = SiemCompressor::new("spiffe://acme/ns/sec/sa/node-src-dst");
            let mut oracle = ReferenceCompressorOracle::new();

            // Event 1: PROCESS node with protected-sink substring (`kms.`) appears FIRST as `src`.
            let e1 = sample_edge(1_000_000, 10, CausalOpCode::Tls, 0);
            comp.record_edge(
                &e1,
                "/app/kms.vault-proxy",
                "SOCKET",
                "tls://healthy.internal:443",
                Some(true),
                false,
            );
            oracle.record_edge(
                &e1,
                "/app/kms.vault-proxy",
                "SOCKET",
                "tls://healthy.internal:443",
                Some(true),
                false,
            );

            // Event 2: Same PROCESS node later appears as `dst` (e.g., FORK/EXEC target).
            let e2 = sample_edge(2_000_000, 11, CausalOpCode::Exec, 0xABCD);
            comp.record_edge(
                &e2,
                "/bin/sh",
                "PROCESS",
                "/app/kms.vault-proxy",
                Some(false),
                true,
            );
            oracle.record_edge(
                &e2,
                "/bin/sh",
                "PROCESS",
                "/app/kms.vault-proxy",
                Some(false),
                true,
            );

            let (sg, _) = comp.flush_subgraph(None).expect("flush");
            let (o_nodes, o_edges, _, _, _, _) = oracle.finish();

            assert_eq!(sg.nodes, o_nodes);
            assert_eq!(sg.edges, o_edges);
            let promoted = sg
                .nodes
                .iter()
                .find(|n| n.label == "/app/kms.vault-proxy")
                .expect("target node present");
            assert!(
                promoted.is_protected_sink,
                "node seen first as src then as dst must promote is_protected_sink"
            );
        }
    }
}
