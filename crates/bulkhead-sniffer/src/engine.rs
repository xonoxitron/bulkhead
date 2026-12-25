//! Unified Detection Engine (`SnifferEngine`) combining the 3-signal Host JIT-LLM Sniffer,
//! Passive `CHeaT` Honeytoken Monitor, and deterministic `ActPlane` Hard Context Split taint
//! inspection into a single bounded-memory stream analyzer feeding `bulkhead-mincut` and
//! `bulkhead-daemon`.

use std::collections::{BTreeMap, BTreeSet};

use bulkhead_graph::{
    BackpressureController, BackpressureDecision, CausalGraph, EdgeEnrichment, IngestOutcome,
};
use bulkhead_protocol::{
    BuildTrustBundleStatement, BulkheadHandoff, CausalEdge, CausalOpCode, OcsfSeverityId,
    TAINT_C_IAM_CREDS, TAINT_C_KMS_KEYS, TAINT_C_SSH_KEYS,
};
use serde::{Deserialize, Serialize};

use crate::alert::{
    decode_taint_c_labels, decode_taint_i_labels, AlertBuildParams, AlertKind, SnifferAlert,
};
use crate::canary::{CanaryConfig, CanaryMonitor, PayloadInspectionContext};
use crate::error::SnifferError;
use crate::jit_llm::{
    InferenceObservation, JitLlmConfig, JitLlmSniffer, ProcessEdgeMeta, SseChunkObservation,
    WeightMmapObservation,
};

/// Configuration for deterministic `ActPlane` Hard Context Split taint violation inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActPlaneConfig {
    /// Emit `ActPlaneTaintExfil` on any `CausalEdge::has_taint_violation()` (not just external egress).
    pub alert_on_internal_ops: bool,
    /// Immutable shared-daemon pool URIs (`BuildTrustBundle` `immutable_pools`) for which
    /// remediation recommends `SPLIT_ISOLATION` rather than severing the shared daemon.
    #[serde(default)]
    pub immutable_pools: BTreeSet<String>,
}

impl Default for ActPlaneConfig {
    fn default() -> Self {
        Self {
            alert_on_internal_ops: true,
            immutable_pools: BTreeSet::new(),
        }
    }
}

/// Top-level configuration for [`SnifferEngine`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnifferConfig {
    /// SPIFFE ID of the reporting `BULKHEAD` host node.
    pub node_spiffe_id: String,
    /// Multi-signal Host JIT-LLM sniffer settings.
    pub jit_llm: JitLlmConfig,
    /// Passive `CHeaT` canary monitor settings.
    pub canary: CanaryConfig,
    /// `ActPlane` hard taint-violation inspector settings.
    pub actplane: ActPlaneConfig,
}

impl Default for SnifferConfig {
    fn default() -> Self {
        let node_spiffe_id = "spiffe://bulkhead.local/ns/sec/sa/bulkheadd".to_owned();
        Self {
            node_spiffe_id: node_spiffe_id.clone(),
            jit_llm: JitLlmConfig {
                node_spiffe_id: node_spiffe_id.clone(),
                ..JitLlmConfig::default()
            },
            canary: CanaryConfig {
                node_spiffe_id,
                ..CanaryConfig::default()
            },
            actplane: ActPlaneConfig::default(),
        }
    }
}

impl SnifferConfig {
    /// Convenience builder setting a unified `node_spiffe_id` across all sub-detectors.
    #[must_use]
    pub fn for_node(node_spiffe_id: impl Into<String>) -> Self {
        let node = node_spiffe_id.into();
        Self {
            node_spiffe_id: node.clone(),
            jit_llm: JitLlmConfig {
                node_spiffe_id: node.clone(),
                ..JitLlmConfig::default()
            },
            canary: CanaryConfig {
                node_spiffe_id: node,
                ..CanaryConfig::default()
            },
            actplane: ActPlaneConfig::default(),
        }
    }
}

/// Optional userspace / TLS metadata accompanying a 64-byte [`CausalEdge`] stream event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeContext {
    /// Executable path of `edge.pid_tgid`.
    pub proc_path: Option<String>,
    /// Executable path of `edge.parent_pid_tgid`.
    pub parent_proc_path: Option<String>,
    /// Target file path, socket URI, or sink descriptor.
    pub target_uri: Option<String>,
    /// Optional 32-char lowercase hex `X-Caplock-Lineage`.
    pub lineage_hex: Option<String>,
    /// Optional bounded outbound/inbound payload slice captured on `Tls`/`Connect`/`Open`.
    pub payload_bytes: Option<Vec<u8>>,
}

/// Aggregate counters maintained by [`SnifferEngine`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnifferStats {
    /// Total 64B `CausalEdge` records analyzed.
    pub edges_analyzed: u64,
    /// Total inference observations analyzed.
    pub inferences_analyzed: u64,
    /// Total raw TLS/socket payload buffers inspected.
    pub payloads_inspected: u64,
    /// Total JIT-LLM beacon alerts emitted.
    pub jit_llm_beacon_alerts: u64,
    /// Total JIT-LLM execution-chain (`Critical`) alerts emitted.
    pub jit_llm_exec_chain_alerts: u64,
    /// Total passive `CHeaT` canary tripwire alerts emitted.
    pub canary_trip_alerts: u64,
    /// Total deterministic `ActPlane` Hard Context Split taint-violation alerts emitted.
    pub actplane_taint_alerts: u64,
}

/// Combined outcome returned by [`SnifferEngine::analyze_edge_with_graph`].
#[derive(Debug, Clone, PartialEq)]
pub struct StreamAnalysisOutcome {
    /// Backpressure gate verdict if a [`BackpressureController`] was provided.
    pub backpressure: Option<BackpressureDecision>,
    /// `CausalGraph` ingestion outcome (`None` if throttled by 70% watermark backpressure).
    pub graph_outcome: Option<IngestOutcome>,
    /// All alerts fired by `CanaryMonitor`, `ActPlane`, and `JitLlmSniffer` for this event.
    pub alerts: Vec<SnifferAlert>,
}

/// Unified bounded-memory detection stream analyzer combining [`JitLlmSniffer`],
/// [`CanaryMonitor`], and deterministic `ActPlane` Hard Context Split taint inspection.
#[derive(Debug, Clone)]
pub struct SnifferEngine {
    node_spiffe_id: String,
    jit_llm: JitLlmSniffer,
    canary: CanaryMonitor,
    actplane: ActPlaneConfig,
    stats: SnifferStats,
}

impl Default for SnifferEngine {
    fn default() -> Self {
        Self::new(SnifferConfig::default())
    }
}

impl SnifferEngine {
    /// Construct a new [`SnifferEngine`] from a [`SnifferConfig`].
    #[must_use]
    pub fn new(mut config: SnifferConfig) -> Self {
        config.jit_llm.node_spiffe_id = config.node_spiffe_id.clone();
        config.canary.node_spiffe_id = config.node_spiffe_id.clone();
        Self {
            node_spiffe_id: config.node_spiffe_id,
            jit_llm: JitLlmSniffer::new(config.jit_llm),
            canary: CanaryMonitor::new(config.canary),
            actplane: config.actplane,
            stats: SnifferStats::default(),
        }
    }

    /// Borrow the reporting node SPIFFE ID.
    #[must_use]
    pub fn node_spiffe_id(&self) -> &str {
        &self.node_spiffe_id
    }

    /// Borrow the underlying [`JitLlmSniffer`].
    #[must_use]
    pub fn jit_sniffer(&self) -> &JitLlmSniffer {
        &self.jit_llm
    }

    /// Mutably borrow the underlying [`JitLlmSniffer`].
    pub fn jit_sniffer_mut(&mut self) -> &mut JitLlmSniffer {
        &mut self.jit_llm
    }

    /// Borrow the underlying passive [`CanaryMonitor`].
    #[must_use]
    pub fn canary_monitor(&self) -> &CanaryMonitor {
        &self.canary
    }

    /// Mutably borrow the underlying passive [`CanaryMonitor`].
    pub fn canary_monitor_mut(&mut self) -> &mut CanaryMonitor {
        &mut self.canary
    }

    /// Borrow engine-wide detection telemetry counters.
    #[must_use]
    pub fn stats(&self) -> &SnifferStats {
        &self.stats
    }

    /// Seed trusted ELF Build-IDs, `allowed_llm_callers`, and `immutable_pools` from a verified
    /// `IRONFORGE` [`BuildTrustBundleStatement`].
    pub fn load_build_trust_bundle(&mut self, bundle: &BuildTrustBundleStatement) {
        self.load_bulkhead_handoff(&bundle.predicate.bulkhead_handoff);
    }

    /// Seed trusted ELF Build-IDs, `allowed_llm_callers`, and `immutable_pools` from a
    /// [`BulkheadHandoff`].
    pub fn load_bulkhead_handoff(&mut self, handoff: &BulkheadHandoff) {
        self.jit_llm.load_bulkhead_handoff(handoff);
        for pool in &handoff.shared_daemon_profile.immutable_pools {
            self.actplane
                .immutable_pools
                .insert(pool.trim().to_ascii_lowercase());
        }
    }

    /// Analyze a single 64-byte kernel [`CausalEdge`] across:
    /// 1. Passive `CHeaT` canary traps (file/socket/kernel canary + optional payload bytes)
    /// 2. Deterministic `ActPlane` Hard Context Split taint inspection (`edge.has_taint_violation()`)
    /// 3. Host JIT-LLM Signal 3 execution-chain correlation (`memfd`, `PROT_EXEC`, shell/compiler)
    pub fn analyze_edge(
        &mut self,
        edge: &CausalEdge,
        ctx: Option<&EdgeContext>,
    ) -> Vec<SnifferAlert> {
        self.stats.edges_analyzed = self.stats.edges_analyzed.saturating_add(1);
        let mut alerts = Vec::new();

        let proc_path = ctx.and_then(|c| c.proc_path.as_deref());
        let target_uri = ctx.and_then(|c| c.target_uri.as_deref());

        // 1. Passive CHeaT canary check (instant 100%-confidence, 0%-FPR).
        if let Some(mut trip) = self.canary.evaluate_edge(edge, proc_path, target_uri) {
            if trip.lineage_hex.is_none() {
                trip.lineage_hex = ctx.and_then(|c| c.lineage_hex.clone());
            }
            let alert = trip.to_alert(&self.node_spiffe_id);
            self.stats.canary_trip_alerts = self.stats.canary_trip_alerts.saturating_add(1);
            alerts.push(alert);
        }

        // 1b. Optional payload byte scan attached to this edge (e.g., outbound TLS payload).
        if let Some(payload) = ctx.and_then(|c| c.payload_bytes.as_deref()) {
            let pctx = PayloadInspectionContext {
                ts_ms: edge.ts_ns / 1_000_000,
                pid_tgid: edge.pid_tgid,
                parent_pid_tgid: edge.parent_pid_tgid,
                cgroup_id: edge.cgroup_id,
                lineage_epoch: edge.lineage_epoch,
                lineage_hex: ctx.and_then(|c| c.lineage_hex.clone()),
                taint_c: edge.taint_c,
                taint_i: edge.taint_i,
                proc_path: proc_path.map(str::to_owned),
                sink_uri: target_uri.map(str::to_owned),
            };
            alerts.extend(self.inspect_tls_payload(&pctx, payload));
        }

        // 2. Deterministic ActPlane Hard Context Split taint inspection.
        if let Some(taint_alert) = self.inspect_actplane_taint(edge, ctx) {
            self.stats.actplane_taint_alerts = self.stats.actplane_taint_alerts.saturating_add(1);
            alerts.push(taint_alert);
        }

        // 3. Host JIT-LLM Signal 3 execution-chain correlation.
        let proc_meta = ctx.map(|c| ProcessEdgeMeta {
            proc_path: c.proc_path.clone(),
            parent_proc_path: c.parent_proc_path.clone(),
            target_uri: c.target_uri.clone(),
            lineage_hex: c.lineage_hex.clone(),
        });
        if let Some(exec_alert) = self.jit_llm.correlate_edge(edge, proc_meta.as_ref()) {
            self.stats.jit_llm_exec_chain_alerts =
                self.stats.jit_llm_exec_chain_alerts.saturating_add(1);
            alerts.push(exec_alert);
        }

        alerts
    }

    /// Integrated `bulkhead-daemon` ingestion pipeline: feeds a 64-byte [`CausalEdge`] into
    /// [`CausalGraph`] (optionally gated by [`BackpressureController`]), propagates monotonically
    /// joined `ActPlane` `(taint_c, taint_i)` from the graph onto the evaluated edge, and runs
    /// full [`SnifferEngine::analyze_edge`] detection.
    pub fn analyze_edge_with_graph(
        &mut self,
        edge: &CausalEdge,
        enrichment: &EdgeEnrichment,
        ctx: Option<&EdgeContext>,
        graph: &mut CausalGraph,
        backpressure: Option<&mut BackpressureController>,
    ) -> Result<StreamAnalysisOutcome, SnifferError> {
        let (bp_decision, graph_outcome) = if let Some(bp) = backpressure {
            let (dec, out) = graph.ingest_with_backpressure(edge, enrichment, bp)?;
            (Some(dec), out)
        } else {
            let out = graph.ingest_edge_with_meta(edge, enrichment)?;
            (None, Some(out))
        };

        // If backpressure throttled this noisy benign edge, skip downstream evaluation.
        if bp_decision.is_some_and(BackpressureDecision::is_throttled) {
            return Ok(StreamAnalysisOutcome {
                backpressure: bp_decision,
                graph_outcome: None,
                alerts: Vec::new(),
            });
        }

        // Propagate monotonically joined ActPlane taint from CausalGraph onto a local copy
        // so descendants that attempt to clear local taint bits are still caught!
        let mut effective_edge = *edge;
        if let Some(out) = graph_outcome {
            effective_edge.taint_c |= out.taint_c;
            effective_edge.taint_i |= out.taint_i;
            if effective_edge.lineage_epoch == 0 {
                if let Some(dst) = graph.node(out.dst_node) {
                    effective_edge.lineage_epoch = dst.lineage_epoch;
                }
                if effective_edge.lineage_epoch == 0 {
                    if let Some(src) = graph.node(out.src_node) {
                        effective_edge.lineage_epoch = src.lineage_epoch;
                    }
                }
            }
        }

        // Fill missing proc_path / target_uri from EdgeEnrichment when EdgeContext is absent.
        let merged_ctx = EdgeContext {
            proc_path: ctx
                .and_then(|c| c.proc_path.clone())
                .or_else(|| enrichment.proc_path.clone()),
            parent_proc_path: ctx
                .and_then(|c| c.parent_proc_path.clone())
                .or_else(|| enrichment.parent_proc_path.clone()),
            target_uri: ctx
                .and_then(|c| c.target_uri.clone())
                .or_else(|| enrichment.sink_uri.clone()),
            lineage_hex: ctx.and_then(|c| c.lineage_hex.clone()),
            payload_bytes: ctx.and_then(|c| c.payload_bytes.clone()),
        };

        let alerts = self.analyze_edge(&effective_edge, Some(&merged_ctx));
        Ok(StreamAnalysisOutcome {
            backpressure: bp_decision,
            graph_outcome,
            alerts,
        })
    }

    /// Inspect an outbound LLM inference observation for BOTH:
    /// 1. Multi-signal Host JIT-LLM detection (unauthorized cloud/local/raw-IP inference)
    /// 2. Passive `CHeaT` canary exfiltration inside request headers/body or SSE payloads
    ///    (caught even if the caller holds an authorized `CAPLOCK` lineage!).
    pub fn inspect_inference(&mut self, obs: &InferenceObservation) -> Vec<SnifferAlert> {
        self.stats.inferences_analyzed = self.stats.inferences_analyzed.saturating_add(1);
        let mut alerts = Vec::new();

        // Always scan request body & headers for planted CHeaT honeytoken exfiltration.
        let pctx = PayloadInspectionContext {
            ts_ms: obs.ts_ms,
            pid_tgid: obs.pid_tgid,
            parent_pid_tgid: obs.parent_pid_tgid,
            cgroup_id: obs.cgroup_id,
            lineage_epoch: obs.lineage_epoch,
            lineage_hex: None,
            taint_c: obs.taint_c,
            taint_i: obs.taint_i,
            proc_path: obs.proc_path.clone(),
            sink_uri: Some(format!(
                "{}:{}{}",
                obs.dst_addr,
                obs.dst_port,
                obs.http_path.as_deref().unwrap_or("")
            )),
        };

        if let Some(ref body) = obs.request_body {
            alerts.extend(self.inspect_tls_payload(&pctx, body.as_bytes()));
        }
        if let Some(ref path) = obs.http_path {
            alerts.extend(self.inspect_tls_payload(&pctx, path.as_bytes()));
        }
        for (name, val) in &obs.http_headers {
            // Skip X-Caplock-Lineage header itself; inspect Authorization/custom headers for decoys.
            if name.trim().eq_ignore_ascii_case("x-caplock-lineage") {
                continue;
            }
            alerts.extend(self.inspect_tls_payload(&pctx, val.as_bytes()));
        }
        for chunk in &obs.sse_chunks {
            let chunk_ctx = PayloadInspectionContext {
                ts_ms: chunk.ts_ms,
                ..pctx.clone()
            };
            alerts.extend(self.inspect_tls_payload(&chunk_ctx, chunk.payload.as_bytes()));
        }

        // Run multi-signal JIT-LLM fusion.
        if let Some(jit_alert) = self.jit_llm.inspect_inference(obs) {
            self.stats.jit_llm_beacon_alerts = self.stats.jit_llm_beacon_alerts.saturating_add(1);
            alerts.push(jit_alert);
        }

        alerts
    }

    /// Incrementally feed a single live SSE chunk into [`JitLlmSniffer`] while also checking the
    /// chunk payload for `CHeaT` canary leakage.
    pub fn inspect_sse_chunk(
        &mut self,
        flow_key: u64,
        base_obs: &InferenceObservation,
        chunk: SseChunkObservation,
    ) -> Vec<SnifferAlert> {
        let mut alerts = Vec::new();
        let pctx = PayloadInspectionContext {
            ts_ms: chunk.ts_ms,
            pid_tgid: base_obs.pid_tgid,
            parent_pid_tgid: base_obs.parent_pid_tgid,
            cgroup_id: base_obs.cgroup_id,
            lineage_epoch: base_obs.lineage_epoch,
            lineage_hex: None,
            taint_c: base_obs.taint_c,
            taint_i: base_obs.taint_i,
            proc_path: base_obs.proc_path.clone(),
            sink_uri: Some(format!("{}:{}", base_obs.dst_addr, base_obs.dst_port)),
        };
        alerts.extend(self.inspect_tls_payload(&pctx, chunk.payload.as_bytes()));

        if let Some(alert) = self.jit_llm.record_sse_chunk(flow_key, base_obs, chunk) {
            self.stats.jit_llm_beacon_alerts = self.stats.jit_llm_beacon_alerts.saturating_add(1);
            alerts.push(alert);
        }
        alerts
    }

    /// Record an RT-9 local embedded model weight-blob `mmap` into [`JitLlmSniffer`].
    pub fn record_weight_mmap(&mut self, obs: &WeightMmapObservation) -> bool {
        self.jit_llm.record_weight_mmap(obs)
    }

    /// Inspect raw outbound/inbound TLS or socket payload bytes for passive `CHeaT` canary
    /// exfiltration (raw, Base64-encoded, or hex-encoded).
    pub fn inspect_tls_payload(
        &mut self,
        ctx: &PayloadInspectionContext,
        payload: &[u8],
    ) -> Vec<SnifferAlert> {
        self.stats.payloads_inspected = self.stats.payloads_inspected.saturating_add(1);
        let trips = self.canary.inspect_payload(ctx, payload);
        let mut alerts = Vec::with_capacity(trips.len());
        for trip in trips {
            self.stats.canary_trip_alerts = self.stats.canary_trip_alerts.saturating_add(1);
            alerts.push(trip.to_alert(&self.node_spiffe_id));
        }
        alerts
    }

    /// Inspect a single [`CausalEdge`] for deterministic `ActPlane` Hard Context Split violation
    /// (`CausalEdge::has_taint_violation()`).
    #[must_use]
    pub fn inspect_actplane_taint(
        &self,
        edge: &CausalEdge,
        ctx: Option<&EdgeContext>,
    ) -> Option<SnifferAlert> {
        if !edge.has_taint_violation() {
            return None;
        }
        let op = edge.op().ok()?;
        let is_egress_or_exec = matches!(
            op,
            CausalOpCode::Connect
                | CausalOpCode::Tls
                | CausalOpCode::Memfd
                | CausalOpCode::MmapExec
                | CausalOpCode::Bpf
                | CausalOpCode::Exec
        );
        if !is_egress_or_exec && !self.actplane.alert_on_internal_ops {
            return None;
        }

        let target_uri = ctx.and_then(|c| c.target_uri.as_deref());
        let is_immutable_pool = target_uri.is_some_and(|uri| {
            self.actplane
                .immutable_pools
                .contains(&uri.trim().to_ascii_lowercase())
        });
        let remediation = if edge.is_shared_daemon() || is_immutable_pool {
            "SPLIT_ISOLATION".to_owned()
        } else {
            "AIRLOCK_MINCUT_AND_EPOCH_REVOKE".to_owned()
        };

        let high_value_secret =
            (edge.taint_c & (TAINT_C_KMS_KEYS | TAINT_C_IAM_CREDS | TAINT_C_SSH_KEYS)) != 0;
        let severity = if is_egress_or_exec || high_value_secret {
            OcsfSeverityId::Critical
        } else {
            OcsfSeverityId::High
        };

        let c_labels = decode_taint_c_labels(edge.taint_c);
        let i_labels = decode_taint_i_labels(edge.taint_i);

        let mut signals = vec![
            "ACTPLANE_HARD_CONTEXT_SPLIT".to_owned(),
            format!("OP_{}", op.as_str()),
        ];
        for label in &c_labels {
            signals.push((*label).to_owned());
        }
        for label in &i_labels {
            signals.push((*label).to_owned());
        }
        if edge.is_shared_daemon() {
            signals.push("SHARED_DAEMON_CONTEXT".to_owned());
        }

        let mut evidence_digests = BTreeMap::new();
        evidence_digests.insert(
            "causal_edge_blake3".to_owned(),
            format!(
                "blake3:{}",
                hex::encode(blake3::hash(&edge.to_ne_bytes()).as_bytes())
            ),
        );

        let proc_label = ctx
            .and_then(|c| c.proc_path.as_deref())
            .unwrap_or("<unknown-proc>");
        let sink_label = target_uri.unwrap_or("<kernel-obj>");

        let c_summary = if c_labels.is_empty() {
            "VIOLATION_FLAG".to_owned()
        } else {
            c_labels.join("|")
        };
        let i_summary = if i_labels.is_empty() {
            "NONE".to_owned()
        } else {
            i_labels.join("|")
        };

        let title = format!(
            "ActPlane Hard Context Split violation on {} ({c_summary})",
            op.as_str(),
        );
        let summary = format!(
            "Tainted process `{proc_label}` (tgid={}, epoch={}) violated Hard Context Split [C={c_summary}, I={i_summary}] during {} targeting `{sink_label}`",
            edge.tgid(),
            edge.epoch_prefix_hex(),
            op.as_str(),
        );

        Some(SnifferAlert::build(AlertBuildParams {
            detected_at_ms: edge.ts_ns / 1_000_000,
            node_spiffe_id: self.node_spiffe_id.clone(),
            kind: AlertKind::ActPlaneTaintExfil,
            severity,
            confidence_bps: 10_000,
            pid_tgid: edge.pid_tgid,
            parent_pid_tgid: edge.parent_pid_tgid,
            cgroup_id: edge.cgroup_id,
            lineage_epoch: edge.lineage_epoch,
            lineage_hex: ctx.and_then(|c| c.lineage_hex.clone()),
            taint_c: edge.taint_c,
            taint_i: edge.taint_i,
            proc_path: ctx.and_then(|c| c.proc_path.clone()),
            sink_uri: target_uri.map(str::to_owned),
            title,
            summary,
            signals,
            evidence_digests,
            remediation,
        }))
    }
}
