//! Collateral-capped **Airlock** surgical containment planner.
//!
//! Translates a live [`CausalGraph`], a set of compromised source vertices, and protected
//! high-value sinks (`IMDS`, `KMS`, secrets, databases, external C2 sinks) into a super-source
//! $S^* \to \text{sources}$, $\text{sinks} \to T^*$ Dinic flow network enforcing:
//!
//! 1. **Stage 1 (`<5 ms` Soft-Fence):** Immediately emits [`SoftFenceAction`] rate-limiting or
//!    suspending outbound connections on compromised non-shared PIDs and lineage epochs (plus
//!    a [`UdsAck`] acknowledging an incoming [`ContainmentTriggerV1`]) without severing
//!    multi-tenant shared daemons.
//! 2. **Stage 2 (`<180 ms` Collateral-Capped Surgical Min-Cut):** Extracts the exact
//!    forward-backward induced active subgraph between compromised sources and protected sinks
//!    (preserving vertex-split semantics when $S_0 \cap T_0 \neq \emptyset$), builds the flat CSR
//!    directly into [`DinicWorkspace`], and computes the minimum cut enforcing the hard collateral
//!    blast cap (`max_collateral_ratio`, default `0.05` = `<=5%` of healthy graph edges) and
//!    protecting `is_immutable_pool` ($w = \infty$) edges. Whenever an attacker tries to
//!    weaponize containment into self-DoS by tainting a shared Nginx/Envoy/DB pool, Airlock
//!    automatically invokes **Shared-Daemon Split-Isolation** (cutting only tainted client
//!    lineage sub-edges + emitting a signed [`KillSignalV1`] for `<50 ms` `CAPLOCK` Epoch-Tree
//!    revocation rather than killing the shared daemon).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

use bulkhead_graph::{CausalGraph, EdgeId, GraphEdge, NodeId, NodeKind};
use bulkhead_protocol::{
    sha256_digest_str, CausalEdgeFlags, CausalOpCode, ContainmentTriggerReason,
    ContainmentTriggerV1, KillSignalV1, KillTriggerReason, NdjsonCodec, UdsAck,
    DEFAULT_CONTROL_FRESHNESS_MS, TAINT_I_UNTRUSTED, TAINT_I_VIOLATION,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[cfg(test)]
use crate::dinic::DinicNetwork;
use crate::dinic::DinicWorkspace;
use crate::error::MincutError;
use crate::{DEFAULT_MAX_COLLATERAL_RATIO, DEFAULT_MINCUT_SLA_MS, DEFAULT_SOFT_FENCE_SLA_MS};

/// Upper bound on dense direct-indexed `NodeId` slots in [`NodeStampSet`] / [`NodeStampMap`].
/// Larger IDs fall back transparently to a hash container so memory stays strictly bounded.
const MAX_DENSE_NODE_ID: usize = 262_144;

/// Generation-stamped O(1)-reset node membership set with safe sparse overflow.
#[derive(Debug, Clone, Default)]
pub(crate) struct NodeStampSet {
    epoch: u32,
    stamps: Vec<u32>,
    overflow: FxHashSet<NodeId>,
}

impl NodeStampSet {
    #[inline]
    pub(crate) fn reset(&mut self) {
        if self.epoch == u32::MAX {
            self.stamps.fill(0);
            self.epoch = 1;
        } else {
            self.epoch += 1;
        }
        if !self.overflow.is_empty() {
            self.overflow.clear();
        }
    }

    #[inline]
    pub(crate) fn insert(&mut self, id: NodeId) -> bool {
        let idx = id.0 as usize;
        if idx < MAX_DENSE_NODE_ID {
            if idx >= self.stamps.len() {
                self.stamps.resize(idx + 1, 0);
            }
            if self.stamps[idx] == self.epoch {
                false
            } else {
                self.stamps[idx] = self.epoch;
                true
            }
        } else {
            self.overflow.insert(id)
        }
    }

    #[inline]
    pub(crate) fn contains(&self, id: NodeId) -> bool {
        let idx = id.0 as usize;
        if idx < MAX_DENSE_NODE_ID {
            self.stamps.get(idx).copied().unwrap_or(0) == self.epoch
        } else {
            self.overflow.contains(&id)
        }
    }

    #[cfg(test)]
    pub(crate) fn test_set_epoch(&mut self, epoch: u32) {
        self.epoch = epoch;
    }

    #[cfg(test)]
    pub(crate) const fn test_epoch(&self) -> u32 {
        self.epoch
    }
}

/// Generation-stamped O(1)-reset `NodeId -> usize` map with safe sparse overflow.
#[derive(Debug, Clone, Default)]
pub(crate) struct NodeStampMap {
    epoch: u32,
    entries: Vec<(u32, usize)>,
    overflow: FxHashMap<NodeId, usize>,
}

impl NodeStampMap {
    #[inline]
    pub(crate) fn reset(&mut self) {
        if self.epoch == u32::MAX {
            self.entries.fill((0, 0));
            self.epoch = 1;
        } else {
            self.epoch += 1;
        }
        if !self.overflow.is_empty() {
            self.overflow.clear();
        }
    }

    #[inline]
    pub(crate) fn insert(&mut self, id: NodeId, value: usize) {
        let idx = id.0 as usize;
        if idx < MAX_DENSE_NODE_ID {
            if idx >= self.entries.len() {
                self.entries.resize(idx + 1, (0, 0));
            }
            self.entries[idx] = (self.epoch, value);
        } else {
            self.overflow.insert(id, value);
        }
    }

    #[inline]
    pub(crate) fn get(&self, id: NodeId) -> Option<usize> {
        let idx = id.0 as usize;
        if idx < MAX_DENSE_NODE_ID {
            self.entries
                .get(idx)
                .and_then(|&(stamp, val)| (stamp == self.epoch).then_some(val))
        } else {
            self.overflow.get(&id).copied()
        }
    }

    #[cfg(test)]
    pub(crate) fn test_set_epoch(&mut self, epoch: u32) {
        self.epoch = epoch;
    }

    #[cfg(test)]
    pub(crate) const fn test_epoch(&self) -> u32 {
        self.epoch
    }
}

/// Reusable zero-allocation scratch buffers embedded inside [`DinicWorkspace`] for
/// [`AirlockPlanner::plan_containment_with_workspace`].
#[derive(Debug, Clone, Default)]
pub(crate) struct PlannerScratch {
    pub(crate) soft_fence_visited: NodeStampSet,
    pub(crate) sink_set: NodeStampSet,
    pub(crate) overlap_set: NodeStampSet,
    pub(crate) fwd_out: NodeStampSet,
    pub(crate) fwd_in: NodeStampSet,
    pub(crate) bwd_in: NodeStampSet,
    pub(crate) verify_visited: NodeStampSet,
    pub(crate) bfs_queue: Vec<NodeId>,
    pub(crate) active_edge_ids: Vec<EdgeId>,
    pub(crate) active_nodes: Vec<NodeId>,
    pub(crate) node_to_idx: NodeStampMap,
    pub(crate) overlap_out_idx: NodeStampMap,
    pub(crate) edge_id_to_net_idx: FxHashMap<EdgeId, u32>,
    pub(crate) disabled_net_indices: Vec<u32>,
    pub(crate) cut_tags: Vec<EdgeId>,
    pub(crate) witness_tags: Vec<EdgeId>,
    pub(crate) blocked_edges: FxHashSet<EdgeId>,
}

/// Returns `true` if `edge` represents healthy, untainted, non-fenced business traffic,
/// matching [`CausalGraph::stats`] `healthy_edge_count`.
#[must_use]
pub fn is_edge_healthy(edge: &GraphEdge) -> bool {
    edge.taint_c == 0
        && (edge.taint_i & (TAINT_I_UNTRUSTED | TAINT_I_VIOLATION)) == 0
        && (edge.flags & CausalEdgeFlags::SOFT_FENCED.bits()) == 0
}

/// Returns `true` if cutting `edge` physically would disrupt innocent healthy business traffic.
#[must_use]
pub(crate) fn is_collateral_healthy_edge(
    edge: &GraphEdge,
    compromised_epochs: &BTreeSet<u64>,
) -> bool {
    if !is_edge_healthy(edge) {
        return false;
    }
    if edge.matches_baseline == Some(false) {
        return false;
    }
    if edge.lineage_epoch != 0 && compromised_epochs.contains(&edge.lineage_epoch) {
        return false;
    }
    true
}

/// Configuration for [`AirlockPlanner`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AirlockConfig {
    /// Hard collateral blast-radius cap as a fraction of healthy graph edges (`0.0..=1.0`).
    /// Defaults to `0.05` (`<= 5%` of healthy edges).
    pub max_collateral_ratio: f64,
    /// Stage 1 Soft-Fence SLA target in milliseconds (default `5`).
    pub soft_fence_sla_ms: u64,
    /// Stage 2 Surgical Min-Cut SLA target in milliseconds (default `180`).
    pub mincut_sla_ms: u64,
    /// Local node SPIFFE ID stamped into emitted [`KillSignalV1`] messages.
    pub node_spiffe_id: String,
    /// Fallback target workload SPIFFE ID when not provided by a trigger or request.
    pub default_target_spiffe_id: String,
    /// Maximum allowed clock skew (ms) when verifying incoming [`ContainmentTriggerV1`].
    pub trigger_freshness_ms: u64,
    /// Outbound connection rate limit (connections/sec) for Stage 1 Soft-Fence (`0` = suspend).
    pub soft_fence_rate_limit_cps: u32,
}

impl Default for AirlockConfig {
    fn default() -> Self {
        Self {
            max_collateral_ratio: DEFAULT_MAX_COLLATERAL_RATIO,
            soft_fence_sla_ms: DEFAULT_SOFT_FENCE_SLA_MS,
            mincut_sla_ms: DEFAULT_MINCUT_SLA_MS,
            node_spiffe_id: "spiffe://bulkhead.local/ns/sec/sa/bulkheadd".to_owned(),
            default_target_spiffe_id: "spiffe://bulkhead.local/ns/workloads/sa/workload".to_owned(),
            trigger_freshness_ms: DEFAULT_CONTROL_FRESHNESS_MS,
            soft_fence_rate_limit_cps: 0,
        }
    }
}

impl AirlockConfig {
    /// Validate configuration invariants without panicking.
    pub fn validate(&self) -> Result<(), MincutError> {
        if !self.max_collateral_ratio.is_finite()
            || self.max_collateral_ratio.is_sign_negative()
            || self.max_collateral_ratio > 1.0
        {
            return Err(MincutError::InvalidConfig(format!(
                "max_collateral_ratio must be finite, non-negative, and in 0.0..=1.0, got {}",
                self.max_collateral_ratio
            )));
        }
        if self.node_spiffe_id.trim().is_empty() {
            return Err(MincutError::InvalidConfig(
                "node_spiffe_id must be non-empty".to_owned(),
            ));
        }
        if self.default_target_spiffe_id.trim().is_empty() {
            return Err(MincutError::InvalidConfig(
                "default_target_spiffe_id must be non-empty".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Input specification for Two-Stage Fence-Then-Prune containment planning.
#[derive(Debug, Clone, Default)]
pub struct ContainmentRequest {
    /// Compromised source nodes in [`CausalGraph`]. May be empty if resolvable from `trigger`.
    pub compromised_sources: Vec<NodeId>,
    /// Protected sink nodes (`T`: DBs, KMS, secrets, IMDS, C2). If empty, defaults to
    /// [`CausalGraph::protected_sinks`].
    pub protected_sinks: Vec<NodeId>,
    /// Optional explicit compromised `X-Caplock-Lineage` epochs (`u64`).
    pub compromised_epochs: Vec<u64>,
    /// Optional incoming `CAPLOCK` → `BULKHEAD` [`ContainmentTriggerV1`] initiating containment.
    pub trigger: Option<ContainmentTriggerV1>,
    /// Optional explicit [`KillTriggerReason`] override (defaults from trigger or `AirlockMincut`).
    pub kill_reason: Option<KillTriggerReason>,
    /// Optional target workload SPIFFE ID override for [`KillSignalV1`].
    pub target_spiffe_id: Option<String>,
    /// Optional canonical `"sha256:<64-hex>"` OCSF finding digest. Computed deterministically if `None`.
    pub ocsf_sha256: Option<String>,
    /// Current Unix timestamp in milliseconds (used for trigger freshness & signing `KillSignalV1`).
    pub now_ms: u64,
}

/// Stage 1 (`<5 ms`) immediate soft-fence action emitted prior to surgical graph pruning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftFenceAction {
    /// Non-shared compromised process PIDs (`tgid`) immediately soft-fenced (`TASK_STORAGE`).
    pub soft_fenced_pids: Vec<u32>,
    /// Full kernel `pid_tgid` keys for eBPF `TASK_STORAGE` soft-fence map updates.
    pub soft_fenced_pid_tgids: Vec<u64>,
    /// Compromised `X-Caplock-Lineage` epochs (`16-char lowercase hex`) rate-limited/suspended.
    pub fenced_lineage_epochs: Vec<String>,
    /// Multi-tenant shared daemon PIDs explicitly SPARED from PID-level soft-fencing.
    pub spared_shared_daemon_pids: Vec<u32>,
    /// Outbound rate limit applied (`0` = immediate outbound connection suspend).
    pub outbound_rate_limit_cps: u32,
    /// Optional [`UdsAck`] acknowledging an incoming [`ContainmentTriggerV1`].
    pub trigger_ack: Option<UdsAck>,
    /// Stage 1 execution runtime in microseconds (`< 5,000 us` SLA).
    pub latency_us: u64,
}

/// Surgical hard-cut edge descriptor emitted by Stage 2 Dinic min-cut.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlannedCutEdge {
    /// Edge handle inside [`CausalGraph`].
    pub edge_id: EdgeId,
    /// Source node ID.
    pub src: NodeId,
    /// Destination node ID.
    pub dst: NodeId,
    /// Human-readable source label.
    pub src_label: String,
    /// Human-readable destination label.
    pub dst_label: String,
    /// Kernel `CausalOpCode` raw value.
    pub op_code: u8,
    /// Correlated `X-Caplock-Lineage` epoch (`0` if unattributed).
    pub lineage_epoch: u64,
    /// Business availability weight `w(e)` of this edge.
    pub weight: f64,
    /// Whether this edge was classified as innocent healthy traffic (`collateral`).
    pub is_healthy: bool,
    /// Always `false` for hard-cut edges (`is_immutable_pool` edges are never hard-cut).
    pub is_immutable_pool: bool,
}

/// Reason why Airlock invoked Shared-Daemon Split-Isolation instead of hard-cutting/killing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SplitIsolationReason {
    /// An uncuttable immutable shared pool edge (`w = ∞`) lay on an attacker-to-sink path.
    ImmutablePoolProtected,
    /// Hard-cutting edges would breach the hard collateral blast cap (`max_collateral_ratio`).
    CollateralCapEnforced,
    /// A compromised source or surgical cut touched a declared multi-tenant shared daemon.
    SharedDaemonContagion,
}

/// Per-daemon Split-Isolation directive preserving healthy multi-tenant pools while severing
/// tainted client lineages via `BPF_SOCK_OPS` stream reset + `<50 ms` `KillSignalV1` revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitIsolationAction {
    /// Shared daemon (or collateral-protected hub) node ID in [`CausalGraph`].
    pub daemon_node_id: NodeId,
    /// Process TGID if this node is a [`NodeKind::Process`].
    pub daemon_pid: Option<u32>,
    /// Human-readable daemon/service label.
    pub daemon_label: String,
    /// Compromised `X-Caplock-Lineage` epochs isolated via L7 stream reset + `KillSignalV1`.
    pub isolated_epochs: Vec<String>,
    /// Tainted client-lineage sub-edges explicitly severed.
    pub severed_client_edges: Vec<EdgeId>,
    /// Healthy / immutable pool edges preserved uninterrupted for innocent tenants.
    pub preserved_pool_edges: Vec<EdgeId>,
    /// Primary reason Split-Isolation was triggered.
    pub reason: SplitIsolationReason,
}

/// Complete Two-Stage Fence-Then-Prune containment plan produced by [`AirlockPlanner`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContainmentPlan {
    /// Unique UUIDv7 identifier correlated across `KillSignalV1`, BPF maps, and OCSF findings.
    pub causal_cut_id: String,
    /// Stage 1 `<5 ms` Soft-Fence directive.
    pub soft_fence: SoftFenceAction,
    /// Non-shared compromised PIDs (`tgid`) soft-fenced in Stage 1 (excludes shared daemons).
    pub soft_fenced_pids: Vec<u32>,
    /// Stage 2 surgical edges to hard-cut in BPF LSM / socket filters.
    pub cut_edges: Vec<PlannedCutEdge>,
    /// Shared multi-tenant daemons isolated via Split-Isolation instead of process-kill.
    pub split_isolated_shared_daemons: Vec<SplitIsolationAction>,
    /// Total availability weight of hard-cut edges.
    pub total_cut_weight: f64,
    /// Independently verified remaining reachable attacker sinks (`0` = zero-leak guarantee).
    pub leaks_remaining: usize,
    /// Total healthy edges present in [`CausalGraph`] before containment.
    pub total_healthy_edges: usize,
    /// Healthy edges severed by `cut_edges` (excludes healthy traffic preserved by Split-Isolation).
    pub healthy_edges_cut: usize,
    /// Fraction of healthy graph edges disrupted (`healthy_edges_cut / total_healthy_edges`).
    pub collateral_ratio: f64,
    /// Percentage of healthy business traffic preserved (`0.0..=100.0`).
    pub healthy_work_preserved_pct: f64,
    /// True if Shared-Daemon Split-Isolation was invoked.
    pub split_isolation_triggered: bool,
    /// True if the initial unrestricted cut hit an immutable pool or exceeded `max_collateral_ratio`.
    pub naive_cut_exceeded_cap: bool,
    /// Exact Stage 2 Dinic + Split-Isolation solve latency in microseconds (`< 180,000 us` SLA).
    pub solve_time_us: u64,
    /// Total end-to-end Stage 1 + Stage 2 planning latency in microseconds.
    pub total_time_us: u64,
    /// Primary signed [`KillSignalV1`] payload ready for `/run/caplock/control.sock`.
    pub kill_signal: Option<KillSignalV1>,
    /// Additional signed [`KillSignalV1`] payloads when multiple compromised epochs must be revoked.
    ///
    /// Each additional signal carries its own fresh unique UUIDv7 `causal_cut_id` so replay-guarded
    /// `CAPLOCK` receivers accept every epoch revocation in a multi-epoch containment plan without
    /// triggering `DuplicateCausalCutId` (`REPLAY_DETECTED`).
    pub additional_kill_signals: Vec<KillSignalV1>,
}

impl ContainmentPlan {
    /// Encode the primary [`KillSignalV1`] as a bounded 64 KiB NDJSON frame ready to write to
    /// `/run/caplock/control.sock`.
    pub fn encode_kill_signal_ndjson(&self) -> Result<Option<Vec<u8>>, MincutError> {
        match self.kill_signal {
            Some(ref ks) => Ok(Some(NdjsonCodec::encode_frame(ks)?)),
            None => Ok(None),
        }
    }

    /// Encode all emitted [`KillSignalV1`] payloads (primary + additional epochs) as bounded
    /// NDJSON frames ready to stream to `/run/caplock/control.sock`.
    pub fn encode_all_kill_signals_ndjson(&self) -> Result<Vec<Vec<u8>>, MincutError> {
        let mut frames = Vec::new();
        if let Some(ref ks) = self.kill_signal {
            frames.push(NdjsonCodec::encode_frame(ks)?);
        }
        for ks in &self.additional_kill_signals {
            frames.push(NdjsonCodec::encode_frame(ks)?);
        }
        Ok(frames)
    }

    /// Return all emitted [`KillSignalV1`] payloads in deterministic order.
    #[must_use]
    pub fn all_kill_signals(&self) -> Vec<&KillSignalV1> {
        let mut out = Vec::new();
        if let Some(ref ks) = self.kill_signal {
            out.push(ks);
        }
        for ks in &self.additional_kill_signals {
            out.push(ks);
        }
        out
    }
}

/// Collateral-capped **Airlock** Two-Stage Fence-Then-Prune containment planner.
#[derive(Debug, Clone)]
pub struct AirlockPlanner {
    config: AirlockConfig,
}

impl AirlockPlanner {
    /// Construct a new [`AirlockPlanner`] after validating `config`.
    pub fn new(config: AirlockConfig) -> Result<Self, MincutError> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Construct an [`AirlockPlanner`] with default production SLAs (`max_collateral_ratio = 0.05`,
    /// `<5 ms` soft-fence, `<180 ms` min-cut).
    #[must_use]
    pub fn with_default_config() -> Self {
        Self {
            config: AirlockConfig::default(),
        }
    }

    /// Inspect the active planner configuration.
    #[must_use]
    pub const fn config(&self) -> &AirlockConfig {
        &self.config
    }

    /// Execute **Stage 1 (`<5 ms` Soft-Fence)** only, immediately resolving compromised non-shared
    /// PIDs and lineage epochs while sparing multi-tenant shared daemons and acknowledging any
    /// incoming [`ContainmentTriggerV1`].
    pub fn plan_soft_fence(
        &self,
        graph: &CausalGraph,
        request: &ContainmentRequest,
        trigger_verifying_key: Option<&VerifyingKey>,
    ) -> Result<SoftFenceAction, MincutError> {
        let resolved = self.resolve_inputs(graph, request, trigger_verifying_key)?;
        let mut visited = NodeStampSet::default();
        let mut queue = Vec::new();
        Ok(self.build_soft_fence_with_scratch(graph, request, &resolved, &mut visited, &mut queue))
    }

    /// Execute full **Two-Stage Fence-Then-Prune** containment planning (Stage 1 `<5 ms` Soft-Fence,
    /// Stage 2 `<180 ms` Collateral-Capped Dinic Min-Cut, Shared-Daemon Split-Isolation, and
    /// signed [`KillSignalV1`]).
    pub fn plan_containment(
        &self,
        graph: &CausalGraph,
        request: &ContainmentRequest,
        signing_key: Option<&SigningKey>,
    ) -> Result<ContainmentPlan, MincutError> {
        let mut ws = DinicWorkspace::new();
        self.plan_containment_verified_with_workspace(graph, request, signing_key, None, &mut ws)
    }

    /// Execute full **Two-Stage Fence-Then-Prune** containment planning reusing a caller-supplied
    /// [`DinicWorkspace`] across induced-subgraph extraction, direct CSR construction, Dinic,
    /// and Split-Isolation iterations to minimize heap allocations.
    pub fn plan_containment_with_workspace(
        &self,
        graph: &CausalGraph,
        request: &ContainmentRequest,
        signing_key: Option<&SigningKey>,
        ws: &mut DinicWorkspace,
    ) -> Result<ContainmentPlan, MincutError> {
        self.plan_containment_verified_with_workspace(graph, request, signing_key, None, ws)
    }

    /// Execute full Two-Stage Fence-Then-Prune containment planning while cryptographically
    /// verifying any incoming [`ContainmentTriggerV1`] against `trigger_verifying_key`.
    pub fn plan_containment_verified(
        &self,
        graph: &CausalGraph,
        request: &ContainmentRequest,
        signing_key: Option<&SigningKey>,
        trigger_verifying_key: Option<&VerifyingKey>,
    ) -> Result<ContainmentPlan, MincutError> {
        let mut ws = DinicWorkspace::new();
        self.plan_containment_verified_with_workspace(
            graph,
            request,
            signing_key,
            trigger_verifying_key,
            &mut ws,
        )
    }

    /// Execute full Two-Stage Fence-Then-Prune containment planning with trigger verification and
    /// reusable [`DinicWorkspace`] scratch buffers.
    pub fn plan_containment_verified_with_workspace(
        &self,
        graph: &CausalGraph,
        request: &ContainmentRequest,
        signing_key: Option<&SigningKey>,
        trigger_verifying_key: Option<&VerifyingKey>,
        ws: &mut DinicWorkspace,
    ) -> Result<ContainmentPlan, MincutError> {
        let total_start = Instant::now();
        let resolved = self.resolve_inputs(graph, request, trigger_verifying_key)?;

        // === Stage 1: <5 ms Soft-Fence ===
        let soft_fence = {
            let p = &mut ws.planner;
            self.build_soft_fence_with_scratch(
                graph,
                request,
                &resolved,
                &mut p.soft_fence_visited,
                &mut p.bfs_queue,
            )
        };

        // === Stage 2: <180 ms Collateral-Capped Surgical Min-Cut ===
        let stage2_start = Instant::now();
        let causal_cut_id = Uuid::now_v7().to_string();

        let total_healthy_edges = graph.stats().healthy_edge_count;
        let max_healthy_cuts =
            compute_max_healthy_cuts(total_healthy_edges, self.config.max_collateral_ratio);

        let mut split_builders: BTreeMap<NodeId, SplitBuilder> = BTreeMap::new();
        let mut epoch_isolated_edges: BTreeSet<EdgeId> = BTreeSet::new();
        let mut directly_isolated_overlap_sources: BTreeSet<NodeId> = BTreeSet::new();
        let mut naive_cut_exceeded_cap = false;

        // Handle direct overlap where a compromised source is itself marked as a protected sink.
        // We vertex-split overlapping nodes (`nid_in -> super_sink`, `super_src -> nid_out`) so
        // outgoing exfiltration edges from `nid` to OTHER sinks and incoming edges from OTHER
        // sources into `nid` are still surgically cut without creating a 0-edge infinite path.
        ws.planner.sink_set.reset();
        for &sink in &resolved.sinks {
            ws.planner.sink_set.insert(sink);
        }
        ws.planner.overlap_set.reset();
        for &src in &resolved.sources {
            if ws.planner.sink_set.contains(src) {
                directly_isolated_overlap_sources.insert(src);
                ws.planner.overlap_set.insert(src);
                if let Some(node) = graph.node(src) {
                    if node.is_shared_daemon {
                        naive_cut_exceeded_cap = true;
                        let reason = SplitIsolationReason::SharedDaemonContagion;
                        let b = split_builders
                            .entry(src)
                            .or_insert_with(|| SplitBuilder::new(src, reason));
                        b.upgrade_reason(reason);
                    }
                }
            }
        }

        let effective_sources: Vec<NodeId> = resolved.sources.iter().copied().collect();
        let effective_sinks: Vec<NodeId> = resolved.sinks.iter().copied().collect();
        let mut hard_cut_edge_ids: BTreeSet<EdgeId> = BTreeSet::new();

        if !effective_sources.is_empty() && !effective_sinks.is_empty() {
            // Exact Forward-Backward Induced-Subgraph Pruning preserving vertex-split equivalence:
            //
            // 1. Forward BFS from `effective_sources` via `outgoing_edges_iter`:
            //    - `fwd_out` holds every node whose outgoing endpoint (`u_out` if `u ∈ O`, else
            //      `u_in`) is reachable from `super_src`.
            //    - `fwd_in` holds every node whose incoming endpoint (`v_in`) is reached via at
            //      least one directed edge from `fwd_out`.
            //    - When reaching an overlap node `v ∈ O`, its `v_in` has no outgoing graph edges
            //      in the vertex-split graph, while `v_out` is already seeded from `effective_sources`.
            {
                let p = &mut ws.planner;
                p.fwd_out.reset();
                p.fwd_in.reset();
                p.bfs_queue.clear();
                for &src in &effective_sources {
                    if p.fwd_out.insert(src) {
                        p.bfs_queue.push(src);
                    }
                }
                let mut q_head = 0_usize;
                while q_head < p.bfs_queue.len() {
                    let u = p.bfs_queue[q_head];
                    q_head += 1;
                    for edge in graph.outgoing_edges_iter(u) {
                        let v = edge.dst;
                        p.fwd_in.insert(v);
                        if !p.overlap_set.contains(v) && p.fwd_out.insert(v) {
                            p.bfs_queue.push(v);
                        }
                    }
                }

                // 2. Backward BFS from `effective_sinks ∩ fwd_in` via `incoming_edges_iter`,
                //    restricted to edges `(u -> v)` with `u ∈ fwd_out`:
                //    - Every edge `(u -> v)` popped here lies on a valid `super_src ~> super_sink`
                //      directed path in the vertex-split flow network (and is visited once).
                //    - Non-active edges carry identically 0 flow and never cross a minimum (S, T) cut.
                p.bwd_in.reset();
                p.bfs_queue.clear();
                p.active_edge_ids.clear();
                for &sink in &effective_sinks {
                    if p.fwd_in.contains(sink) && p.bwd_in.insert(sink) {
                        p.bfs_queue.push(sink);
                    }
                }
                let mut b_head = 0_usize;
                while b_head < p.bfs_queue.len() {
                    let v = p.bfs_queue[b_head];
                    b_head += 1;
                    for edge in graph.incoming_edges_iter(v) {
                        let u = edge.src;
                        if p.fwd_out.contains(u) {
                            p.active_edge_ids.push(edge.id);
                            if !p.overlap_set.contains(u) && p.bwd_in.insert(u) {
                                p.bfs_queue.push(u);
                            }
                        }
                    }
                }
            }

            if !ws.planner.active_edge_ids.is_empty() {
                // Sort ONLY active edges and active nodes for exact deterministic parity with
                // full-graph solving.
                let mut min_pos_weight = f64::INFINITY;
                let mut zero_weight_count = 0_usize;
                let mut has_infinite_graph_edge = false;

                {
                    let p = &mut ws.planner;
                    p.active_edge_ids.sort_unstable();
                    p.active_nodes.clear();
                    p.active_nodes
                        .reserve(p.active_edge_ids.len().saturating_mul(2));

                    for &eid in &p.active_edge_ids {
                        if let Some(edge) = graph.edge(eid) {
                            if edge.weight.is_nan() || edge.weight.is_sign_negative() {
                                return Err(MincutError::InvalidCapacity {
                                    from: edge.src.0 as usize,
                                    to: edge.dst.0 as usize,
                                    capacity: edge.weight,
                                });
                            }
                            if edge.is_immutable_pool || edge.weight.is_infinite() {
                                has_infinite_graph_edge = true;
                            } else if edge.weight == 0.0 {
                                zero_weight_count = zero_weight_count.saturating_add(1);
                            } else if edge.weight < min_pos_weight {
                                min_pos_weight = edge.weight;
                            }
                            p.active_nodes.push(edge.src);
                            p.active_nodes.push(edge.dst);
                        }
                    }

                    p.active_nodes.sort_unstable();
                    p.active_nodes.dedup();
                }

                let zero_weight_proxy_cap =
                    compute_zero_weight_proxy_cap(min_pos_weight, zero_weight_count);

                let (super_src, super_sink, active_edge_count) = {
                    let p = &mut ws.planner;
                    p.node_to_idx.reset();
                    for (idx, &nid) in p.active_nodes.iter().enumerate() {
                        p.node_to_idx.insert(nid, idx);
                    }
                    p.overlap_out_idx.reset();
                    let mut next_idx = p.active_nodes.len();
                    for &nid in &directly_isolated_overlap_sources {
                        if p.node_to_idx.get(nid).is_some() {
                            p.overlap_out_idx.insert(nid, next_idx);
                            next_idx = next_idx.saturating_add(1);
                        }
                    }
                    let super_src = next_idx;
                    let super_sink = super_src.saturating_add(1);
                    (super_src, super_sink, p.active_edge_ids.len())
                };

                // Build the flat CSR directly inside `ws` (zero throwaway `DinicNetwork` allocs).
                ws.begin_direct_csr(super_sink.saturating_add(1));

                for &src in &effective_sources {
                    let target_opt = ws
                        .planner
                        .overlap_out_idx
                        .get(src)
                        .or_else(|| ws.planner.node_to_idx.get(src));
                    if let Some(target_idx) = target_opt {
                        ws.push_direct_edge(super_src, target_idx, f64::INFINITY, None)?;
                    }
                }
                for &sink in &effective_sinks {
                    if let Some(idx) = ws.planner.node_to_idx.get(sink) {
                        ws.push_direct_edge(idx, super_sink, f64::INFINITY, None)?;
                    }
                }

                ws.planner.edge_id_to_net_idx.clear();
                for i in 0..active_edge_count {
                    let edge_id = ws.planner.active_edge_ids[i];
                    if let Some(edge) = graph.edge(edge_id) {
                        let u_opt = ws
                            .planner
                            .overlap_out_idx
                            .get(edge.src)
                            .or_else(|| ws.planner.node_to_idx.get(edge.src));
                        let v_opt = ws.planner.node_to_idx.get(edge.dst);
                        if let (Some(u), Some(v)) = (u_opt, v_opt) {
                            let cap = if edge.is_immutable_pool || edge.weight == f64::INFINITY {
                                f64::INFINITY
                            } else if edge.weight == 0.0 {
                                zero_weight_proxy_cap
                            } else {
                                edge.weight
                            };
                            let net_idx = ws.push_direct_edge(u, v, cap, Some(edge.id))?;
                            if let Ok(net_idx_u32) = u32::try_from(net_idx) {
                                ws.planner.edge_id_to_net_idx.insert(edge.id, net_idx_u32);
                            }
                        }
                    }
                }

                // Every super_src -> super_sink path traverses at least one active graph edge
                // because overlapping sources/sinks are vertex-split, so an all-infinite path can
                // exist only if at least one active graph edge has infinite capacity.
                ws.finalize_direct_csr(has_infinite_graph_edge);
                ws.planner.disabled_net_indices.clear();

                let max_iters = active_edge_count.saturating_add(4);
                for _iter in 0..max_iters {
                    let has_finite_cut = ws.solve_direct_csr_from_planner(super_src, super_sink)?;

                    if !has_finite_cut {
                        naive_cut_exceeded_cap = true;
                        let mut protected_any = false;
                        let witness_len = ws.planner.witness_tags.len();
                        for idx in 0..witness_len {
                            let edge_id = ws.planner.witness_tags[idx];
                            if epoch_isolated_edges.insert(edge_id) {
                                if let Some(&net_idx) = ws.planner.edge_id_to_net_idx.get(&edge_id)
                                {
                                    ws.planner.disabled_net_indices.push(net_idx);
                                }
                                protected_any = true;
                                if let Some(ge) = graph.edge(edge_id) {
                                    let daemon_id = select_split_daemon_node(graph, ge);
                                    let b = split_builders.entry(daemon_id).or_insert_with(|| {
                                        SplitBuilder::new(
                                            daemon_id,
                                            SplitIsolationReason::ImmutablePoolProtected,
                                        )
                                    });
                                    b.upgrade_reason(SplitIsolationReason::ImmutablePoolProtected);
                                    b.preserved_pool_edges.insert(edge_id);
                                }
                            }
                        }
                        if !protected_any {
                            break;
                        }
                        continue;
                    }

                    // Check 1: Never sever a healthy downstream edge leaving a declared shared daemon.
                    // Scan `ws.planner.cut_tags` directly without allocating intermediate Vecs on
                    // the fast path.
                    let cut_len = ws.planner.cut_tags.len();
                    let mut shared_daemon_moved = false;
                    let mut collateral_count = 0_usize;
                    for idx in 0..cut_len {
                        let edge_id = ws.planner.cut_tags[idx];
                        if let Some(ge) = graph.edge(edge_id) {
                            if is_collateral_healthy_edge(ge, &resolved.epochs) {
                                collateral_count = collateral_count.saturating_add(1);
                                if graph.node(ge.src).is_some_and(|n| n.is_shared_daemon) {
                                    naive_cut_exceeded_cap = true;
                                    if epoch_isolated_edges.insert(ge.id) {
                                        if let Some(&net_idx) =
                                            ws.planner.edge_id_to_net_idx.get(&ge.id)
                                        {
                                            ws.planner.disabled_net_indices.push(net_idx);
                                        }
                                        shared_daemon_moved = true;
                                        let b = split_builders.entry(ge.src).or_insert_with(|| {
                                            SplitBuilder::new(
                                                ge.src,
                                                SplitIsolationReason::SharedDaemonContagion,
                                            )
                                        });
                                        b.upgrade_reason(
                                            SplitIsolationReason::SharedDaemonContagion,
                                        );
                                        b.preserved_pool_edges.insert(ge.id);
                                    }
                                }
                            }
                        }
                    }

                    if shared_daemon_moved {
                        continue;
                    }

                    // Check 2: Enforce hard collateral blast cap (`healthy_edges_cut <= max_healthy_cuts`).
                    if collateral_count > max_healthy_cuts {
                        naive_cut_exceeded_cap = true;
                        let mut collateral_in_cut: Vec<&GraphEdge> =
                            Vec::with_capacity(collateral_count);
                        for &edge_id in &ws.planner.cut_tags {
                            if let Some(ge) = graph.edge(edge_id) {
                                if is_collateral_healthy_edge(ge, &resolved.epochs) {
                                    collateral_in_cut.push(ge);
                                }
                            }
                        }
                        // Prioritize protecting edges incident to shared daemons and highest traffic weight.
                        collateral_in_cut.sort_by(|a, b| {
                            let a_shared = is_edge_incident_to_shared_daemon(graph, a);
                            let b_shared = is_edge_incident_to_shared_daemon(graph, b);
                            b_shared
                                .cmp(&a_shared)
                                .then_with(|| b.weight.total_cmp(&a.weight))
                                .then_with(|| a.id.cmp(&b.id))
                        });

                        let excess = collateral_in_cut
                            .len()
                            .saturating_sub(max_healthy_cuts)
                            .max(1);
                        let mut moved = false;
                        for ge in collateral_in_cut.into_iter().take(excess) {
                            if epoch_isolated_edges.insert(ge.id) {
                                if let Some(&net_idx) = ws.planner.edge_id_to_net_idx.get(&ge.id) {
                                    ws.planner.disabled_net_indices.push(net_idx);
                                }
                                moved = true;
                                let daemon_id = select_split_daemon_node(graph, ge);
                                let b = split_builders.entry(daemon_id).or_insert_with(|| {
                                    SplitBuilder::new(
                                        daemon_id,
                                        SplitIsolationReason::CollateralCapEnforced,
                                    )
                                });
                                b.upgrade_reason(SplitIsolationReason::CollateralCapEnforced);
                                b.preserved_pool_edges.insert(ge.id);
                            }
                        }
                        if moved {
                            continue;
                        }
                    }

                    // Converged: all hard-cut edges respect immutable pools and the collateral cap!
                    hard_cut_edge_ids.clear();
                    for &edge_id in &ws.planner.cut_tags {
                        if graph.edge(edge_id).is_some() {
                            hard_cut_edge_ids.insert(edge_id);
                        }
                    }
                    break;
                }
            }
        }

        // Annotate shared daemons touched by client-side surgical cuts (e.g., `BadClient -> Envoy`)
        // so operators and `bulkheadd` see both the severed client stream and preserved pool edges.
        let initial_hard_cuts: Vec<EdgeId> = hard_cut_edge_ids.iter().copied().collect();
        for edge_id in initial_hard_cuts {
            if let Some(ge) = graph.edge(edge_id) {
                if graph.node(ge.dst).is_some_and(|n| n.is_shared_daemon) {
                    let b = split_builders.entry(ge.dst).or_insert_with(|| {
                        SplitBuilder::new(ge.dst, SplitIsolationReason::SharedDaemonContagion)
                    });
                    b.severed_client_edges.insert(edge_id);
                    for out_edge in graph.outgoing_edges_iter(ge.dst) {
                        if out_edge.is_immutable_pool
                            || is_collateral_healthy_edge(out_edge, &resolved.epochs)
                        {
                            b.preserved_pool_edges.insert(out_edge.id);
                        }
                    }
                }
            }
        }

        // For every split-isolated daemon, surgically sever any explicitly tainted / compromised-epoch
        // non-immutable client sub-edges while preserving all healthy & immutable pool edges.
        let split_daemon_ids: Vec<NodeId> = split_builders.keys().copied().collect();
        for daemon_id in split_daemon_ids {
            if let Some(b) = split_builders.get_mut(&daemon_id) {
                for ge in graph
                    .incoming_edges_iter(daemon_id)
                    .chain(graph.outgoing_edges_iter(daemon_id))
                {
                    if ge.is_immutable_pool || ge.weight.is_infinite() {
                        b.preserved_pool_edges.insert(ge.id);
                    } else if !is_collateral_healthy_edge(ge, &resolved.epochs) {
                        if !epoch_isolated_edges.contains(&ge.id) {
                            hard_cut_edge_ids.insert(ge.id);
                            b.severed_client_edges.insert(ge.id);
                        }
                    } else if epoch_isolated_edges.contains(&ge.id) {
                        b.preserved_pool_edges.insert(ge.id);
                    }
                }
            }
        }

        // Build deterministic `cut_edges` list & weights.
        let mut cut_edges = Vec::with_capacity(hard_cut_edge_ids.len());
        let mut total_cut_weight = 0.0_f64;
        let mut healthy_edges_cut = 0_usize;

        for edge_id in &hard_cut_edge_ids {
            if let Some(ge) = graph.edge(*edge_id) {
                let is_healthy = is_collateral_healthy_edge(ge, &resolved.epochs);
                if is_healthy {
                    healthy_edges_cut = healthy_edges_cut.saturating_add(1);
                }
                if ge.weight.is_finite() {
                    total_cut_weight += ge.weight;
                }
                let src_label = graph
                    .node(ge.src)
                    .map(|n| n.label.clone())
                    .unwrap_or_else(|| format!("node:{}", ge.src.0));
                let dst_label = graph
                    .node(ge.dst)
                    .map(|n| n.label.clone())
                    .unwrap_or_else(|| format!("node:{}", ge.dst.0));
                cut_edges.push(PlannedCutEdge {
                    edge_id: ge.id,
                    src: ge.src,
                    dst: ge.dst,
                    src_label,
                    dst_label,
                    op_code: ge.op_code,
                    lineage_epoch: ge.lineage_epoch,
                    weight: ge.weight,
                    is_healthy,
                    is_immutable_pool: ge.is_immutable_pool,
                });
            }
        }

        // Build deterministic `split_isolated_shared_daemons` list.
        let epoch_hex_list: Vec<String> = resolved
            .epochs
            .iter()
            .map(|e| format!("{e:016x}"))
            .collect();
        let split_isolated_shared_daemons: Vec<SplitIsolationAction> = split_builders
            .into_values()
            .map(|b| {
                let (daemon_pid, daemon_label) = match graph.node(b.daemon_node_id) {
                    Some(n) => {
                        let pid = match n.kind {
                            NodeKind::Process { pid_tgid } => Some((pid_tgid >> 32) as u32),
                            _ => None,
                        };
                        (pid, n.label.clone())
                    }
                    None => (None, format!("node:{}", b.daemon_node_id.0)),
                };
                SplitIsolationAction {
                    daemon_node_id: b.daemon_node_id,
                    daemon_pid,
                    daemon_label,
                    isolated_epochs: epoch_hex_list.clone(),
                    severed_client_edges: b.severed_client_edges.into_iter().collect(),
                    preserved_pool_edges: b.preserved_pool_edges.into_iter().collect(),
                    reason: b.reason,
                }
            })
            .collect();

        let split_isolation_triggered = !split_isolated_shared_daemons.is_empty();

        // Independent BFS proof that ZERO attacker exfiltration paths survive containment.
        let leaks_remaining = if effective_sinks.is_empty() {
            0
        } else {
            let p = &mut ws.planner;
            p.blocked_edges.clear();
            p.blocked_edges.extend(hard_cut_edge_ids.iter().copied());
            p.blocked_edges.extend(epoch_isolated_edges.iter().copied());
            count_reachable_sinks_via_edges_stamp(
                graph,
                &effective_sources,
                &p.sink_set,
                &p.blocked_edges,
                &mut p.verify_visited,
                &mut p.bfs_queue,
            )
        };

        let collateral_ratio = if total_healthy_edges == 0 {
            0.0
        } else {
            (healthy_edges_cut as f64) / (total_healthy_edges as f64)
        };
        let healthy_work_preserved_pct = (1.0 - collateral_ratio).clamp(0.0, 1.0) * 100.0;

        let solve_time_us = u64::try_from(stage2_start.elapsed().as_micros()).unwrap_or(u64::MAX);

        // Emit signed `KillSignalV1` payload(s) for `<50 ms` CAPLOCK Epoch-Tree revocation.
        let (kill_signal, additional_kill_signals) = match signing_key {
            Some(sk) => {
                let ocsf_sha256 = match request.ocsf_sha256 {
                    Some(ref digest) => digest.clone(),
                    None => compute_plan_ocsf_digest(
                        &causal_cut_id,
                        &cut_edges,
                        &split_isolated_shared_daemons,
                        &resolved.epochs,
                        request.now_ms,
                    ),
                };
                let target_spiffe = request
                    .target_spiffe_id
                    .clone()
                    .or_else(|| request.trigger.as_ref().map(|t| t.spiffe_id.clone()))
                    .unwrap_or_else(|| self.config.default_target_spiffe_id.clone());
                let kill_reason = request.kill_reason.unwrap_or_else(|| {
                    request
                        .trigger
                        .as_ref()
                        .map_or(KillTriggerReason::AirlockMincut, |t| {
                            map_trigger_reason(t.trigger_reason)
                        })
                });

                let mut epochs_to_sign: Vec<u64> = resolved.epochs.iter().copied().collect();
                if epochs_to_sign.is_empty()
                    && (!cut_edges.is_empty()
                        || split_isolation_triggered
                        || !soft_fence.soft_fenced_pids.is_empty())
                {
                    epochs_to_sign.push(0);
                }

                let mut signed_signals = Vec::with_capacity(epochs_to_sign.len());
                let mut seen_cut_ids: FxHashSet<String> =
                    FxHashSet::with_capacity_and_hasher(epochs_to_sign.len(), Default::default());
                for (idx, epoch) in epochs_to_sign.into_iter().enumerate() {
                    let signal_cut_id = if idx == 0 {
                        seen_cut_ids.insert(causal_cut_id.clone());
                        causal_cut_id.clone()
                    } else {
                        let mut candidate = Uuid::now_v7().to_string();
                        while !seen_cut_ids.insert(candidate.clone()) {
                            candidate = Uuid::now_v7().to_string();
                        }
                        candidate
                    };
                    let ks = KillSignalV1::new_signed(
                        &self.config.node_spiffe_id,
                        format!("{epoch:016x}"),
                        &target_spiffe,
                        signal_cut_id,
                        kill_reason,
                        &ocsf_sha256,
                        request.now_ms,
                        sk,
                    )?;
                    signed_signals.push(ks);
                }

                let mut iter = signed_signals.into_iter();
                let primary = iter.next();
                let rest: Vec<KillSignalV1> = iter.collect();
                (primary, rest)
            }
            None => (None, Vec::new()),
        };

        let total_time_us = u64::try_from(total_start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let soft_fenced_pids = soft_fence.soft_fenced_pids.clone();

        tracing::debug!(
            causal_cut_id = %causal_cut_id,
            cut_count = cut_edges.len(),
            split_daemons = split_isolated_shared_daemons.len(),
            leaks_remaining,
            collateral_ratio,
            healthy_work_preserved_pct,
            solve_time_us,
            "airlock containment plan computed"
        );

        Ok(ContainmentPlan {
            causal_cut_id,
            soft_fence,
            soft_fenced_pids,
            cut_edges,
            split_isolated_shared_daemons,
            total_cut_weight,
            leaks_remaining,
            total_healthy_edges,
            healthy_edges_cut,
            collateral_ratio,
            healthy_work_preserved_pct,
            split_isolation_triggered,
            naive_cut_exceeded_cap,
            solve_time_us,
            total_time_us,
            kill_signal,
            additional_kill_signals,
        })
    }

    /// Unpruned full-graph reference implementation used exclusively in unit/proptest parity
    /// verification to prove 100% identical containment outputs against induced-subgraph pruning.
    #[cfg(test)]
    pub(crate) fn plan_containment_full_graph_reference(
        &self,
        graph: &CausalGraph,
        request: &ContainmentRequest,
    ) -> Result<ContainmentPlan, MincutError> {
        let total_start = Instant::now();
        let resolved = self.resolve_inputs(graph, request, None)?;
        let mut sf_visited = NodeStampSet::default();
        let mut sf_queue = Vec::new();
        let soft_fence = self.build_soft_fence_with_scratch(
            graph,
            request,
            &resolved,
            &mut sf_visited,
            &mut sf_queue,
        );

        let stage2_start = Instant::now();
        let causal_cut_id = Uuid::now_v7().to_string();
        let total_healthy_edges = graph.stats().healthy_edge_count;
        let max_healthy_cuts =
            compute_max_healthy_cuts(total_healthy_edges, self.config.max_collateral_ratio);

        let mut split_builders: BTreeMap<NodeId, SplitBuilder> = BTreeMap::new();
        let mut epoch_isolated_edges: BTreeSet<EdgeId> = BTreeSet::new();
        let mut directly_isolated_overlap_sources: BTreeSet<NodeId> = BTreeSet::new();
        let mut naive_cut_exceeded_cap = false;

        let mut all_edges: Vec<&GraphEdge> = graph.edges().collect();
        all_edges.sort_unstable_by_key(|e| e.id);
        let mut min_pos_weight = f64::INFINITY;
        let mut zero_weight_count = 0_usize;
        for &edge in &all_edges {
            if edge.weight.is_nan() || edge.weight.is_sign_negative() {
                return Err(MincutError::InvalidCapacity {
                    from: edge.src.0 as usize,
                    to: edge.dst.0 as usize,
                    capacity: edge.weight,
                });
            }
            if !edge.is_immutable_pool && edge.weight.is_finite() {
                if edge.weight == 0.0 {
                    zero_weight_count = zero_weight_count.saturating_add(1);
                } else if edge.weight < min_pos_weight {
                    min_pos_weight = edge.weight;
                }
            }
        }
        let zero_weight_proxy_cap =
            compute_zero_weight_proxy_cap(min_pos_weight, zero_weight_count);

        for &src in &resolved.sources {
            if resolved.sinks.contains(&src) {
                directly_isolated_overlap_sources.insert(src);
                if let Some(node) = graph.node(src) {
                    if node.is_shared_daemon {
                        naive_cut_exceeded_cap = true;
                        let reason = SplitIsolationReason::SharedDaemonContagion;
                        let b = split_builders
                            .entry(src)
                            .or_insert_with(|| SplitBuilder::new(src, reason));
                        b.upgrade_reason(reason);
                    }
                }
            }
        }

        let effective_sources: Vec<NodeId> = resolved.sources.iter().copied().collect();
        let effective_sinks: Vec<NodeId> = resolved.sinks.iter().copied().collect();
        let mut hard_cut_edge_ids: BTreeSet<EdgeId> = BTreeSet::new();

        if !effective_sources.is_empty() && !effective_sinks.is_empty() {
            let mut all_node_ids: Vec<NodeId> = graph.nodes().map(|n| n.id).collect();
            all_node_ids.sort_unstable();
            let mut node_to_idx: FxHashMap<NodeId, usize> =
                FxHashMap::with_capacity_and_hasher(all_node_ids.len(), Default::default());
            for (idx, &nid) in all_node_ids.iter().enumerate() {
                node_to_idx.insert(nid, idx);
            }
            let mut overlap_out_idx: FxHashMap<NodeId, usize> = FxHashMap::with_capacity_and_hasher(
                directly_isolated_overlap_sources.len(),
                Default::default(),
            );
            let mut next_idx = all_node_ids.len();
            for &nid in &directly_isolated_overlap_sources {
                overlap_out_idx.insert(nid, next_idx);
                next_idx = next_idx.saturating_add(1);
            }
            let super_src = next_idx;
            let super_sink = super_src.saturating_add(1);

            let estimated_edges = effective_sources
                .len()
                .saturating_add(effective_sinks.len())
                .saturating_add(all_edges.len());
            let mut net: DinicNetwork<Option<EdgeId>> =
                DinicNetwork::with_edge_capacity(super_sink + 1, estimated_edges);

            for &src in &effective_sources {
                if let Some(&out_idx) = overlap_out_idx.get(&src) {
                    net.add_immutable_edge(super_src, out_idx, None)?;
                } else if let Some(&idx) = node_to_idx.get(&src) {
                    net.add_immutable_edge(super_src, idx, None)?;
                }
            }
            for &sink in &effective_sinks {
                if let Some(&idx) = node_to_idx.get(&sink) {
                    net.add_immutable_edge(idx, super_sink, None)?;
                }
            }

            let mut edge_id_to_net_idx: FxHashMap<EdgeId, usize> =
                FxHashMap::with_capacity_and_hasher(all_edges.len(), Default::default());
            for &edge in &all_edges {
                let u_opt = overlap_out_idx
                    .get(&edge.src)
                    .copied()
                    .or_else(|| node_to_idx.get(&edge.src).copied());
                if let (Some(u), Some(&v)) = (u_opt, node_to_idx.get(&edge.dst)) {
                    let cap = if edge.is_immutable_pool || edge.weight == f64::INFINITY {
                        f64::INFINITY
                    } else if edge.weight == 0.0 {
                        zero_weight_proxy_cap
                    } else {
                        edge.weight
                    };
                    let net_idx = net.add_edge(u, v, cap, Some(edge.id))?;
                    edge_id_to_net_idx.insert(edge.id, net_idx);
                }
            }

            let mut ws = DinicWorkspace::new();
            let mut disabled_mask = vec![false; net.edge_count()];
            let max_iters = all_edges.len().saturating_add(4);
            for _iter in 0..max_iters {
                let dinic_res =
                    net.solve_with_disabled_mask(super_src, super_sink, &disabled_mask, &mut ws)?;

                if !dinic_res.has_finite_cut {
                    naive_cut_exceeded_cap = true;
                    let mut protected_any = false;
                    for witness in &dinic_res.infinite_witness_edges {
                        if let Some(edge_id) = witness.tag {
                            if epoch_isolated_edges.insert(edge_id) {
                                if let Some(&net_idx) = edge_id_to_net_idx.get(&edge_id) {
                                    disabled_mask[net_idx] = true;
                                }
                                protected_any = true;
                                if let Some(ge) = graph.edge(edge_id) {
                                    let daemon_id = select_split_daemon_node(graph, ge);
                                    let b = split_builders.entry(daemon_id).or_insert_with(|| {
                                        SplitBuilder::new(
                                            daemon_id,
                                            SplitIsolationReason::ImmutablePoolProtected,
                                        )
                                    });
                                    b.upgrade_reason(SplitIsolationReason::ImmutablePoolProtected);
                                    b.preserved_pool_edges.insert(edge_id);
                                }
                            }
                        }
                    }
                    if !protected_any {
                        break;
                    }
                    continue;
                }

                let mut cut_graph_edges: Vec<&GraphEdge> =
                    Vec::with_capacity(dinic_res.cut_edges.len());
                for ce in &dinic_res.cut_edges {
                    if let Some(edge_id) = ce.tag {
                        if let Some(ge) = graph.edge(edge_id) {
                            cut_graph_edges.push(ge);
                        }
                    }
                }

                let shared_daemon_healthy: Vec<&GraphEdge> = cut_graph_edges
                    .iter()
                    .copied()
                    .filter(|ge| {
                        is_collateral_healthy_edge(ge, &resolved.epochs)
                            && graph.node(ge.src).is_some_and(|n| n.is_shared_daemon)
                    })
                    .collect();

                if !shared_daemon_healthy.is_empty() {
                    naive_cut_exceeded_cap = true;
                    let mut moved = false;
                    for ge in shared_daemon_healthy {
                        if epoch_isolated_edges.insert(ge.id) {
                            if let Some(&net_idx) = edge_id_to_net_idx.get(&ge.id) {
                                disabled_mask[net_idx] = true;
                            }
                            moved = true;
                            let b = split_builders.entry(ge.src).or_insert_with(|| {
                                SplitBuilder::new(
                                    ge.src,
                                    SplitIsolationReason::SharedDaemonContagion,
                                )
                            });
                            b.upgrade_reason(SplitIsolationReason::SharedDaemonContagion);
                            b.preserved_pool_edges.insert(ge.id);
                        }
                    }
                    if moved {
                        continue;
                    }
                }

                let mut collateral_in_cut: Vec<&GraphEdge> = cut_graph_edges
                    .iter()
                    .copied()
                    .filter(|ge| is_collateral_healthy_edge(ge, &resolved.epochs))
                    .collect();

                if collateral_in_cut.len() > max_healthy_cuts {
                    naive_cut_exceeded_cap = true;
                    collateral_in_cut.sort_by(|a, b| {
                        let a_shared = is_edge_incident_to_shared_daemon(graph, a);
                        let b_shared = is_edge_incident_to_shared_daemon(graph, b);
                        b_shared
                            .cmp(&a_shared)
                            .then_with(|| b.weight.total_cmp(&a.weight))
                            .then_with(|| a.id.cmp(&b.id))
                    });

                    let excess = collateral_in_cut
                        .len()
                        .saturating_sub(max_healthy_cuts)
                        .max(1);
                    let mut moved = false;
                    for ge in collateral_in_cut.into_iter().take(excess) {
                        if epoch_isolated_edges.insert(ge.id) {
                            if let Some(&net_idx) = edge_id_to_net_idx.get(&ge.id) {
                                disabled_mask[net_idx] = true;
                            }
                            moved = true;
                            let daemon_id = select_split_daemon_node(graph, ge);
                            let b = split_builders.entry(daemon_id).or_insert_with(|| {
                                SplitBuilder::new(
                                    daemon_id,
                                    SplitIsolationReason::CollateralCapEnforced,
                                )
                            });
                            b.upgrade_reason(SplitIsolationReason::CollateralCapEnforced);
                            b.preserved_pool_edges.insert(ge.id);
                        }
                    }
                    if moved {
                        continue;
                    }
                }

                hard_cut_edge_ids = cut_graph_edges.into_iter().map(|ge| ge.id).collect();
                break;
            }
        }

        let initial_hard_cuts: Vec<EdgeId> = hard_cut_edge_ids.iter().copied().collect();
        for edge_id in initial_hard_cuts {
            if let Some(ge) = graph.edge(edge_id) {
                if graph.node(ge.dst).is_some_and(|n| n.is_shared_daemon) {
                    let b = split_builders.entry(ge.dst).or_insert_with(|| {
                        SplitBuilder::new(ge.dst, SplitIsolationReason::SharedDaemonContagion)
                    });
                    b.severed_client_edges.insert(edge_id);
                    for out_edge in graph.outgoing_edges_iter(ge.dst) {
                        if out_edge.is_immutable_pool
                            || is_collateral_healthy_edge(out_edge, &resolved.epochs)
                        {
                            b.preserved_pool_edges.insert(out_edge.id);
                        }
                    }
                }
            }
        }

        let split_daemon_ids: Vec<NodeId> = split_builders.keys().copied().collect();
        for daemon_id in split_daemon_ids {
            if let Some(b) = split_builders.get_mut(&daemon_id) {
                for ge in graph
                    .incoming_edges_iter(daemon_id)
                    .chain(graph.outgoing_edges_iter(daemon_id))
                {
                    if ge.is_immutable_pool || ge.weight.is_infinite() {
                        b.preserved_pool_edges.insert(ge.id);
                    } else if !is_collateral_healthy_edge(ge, &resolved.epochs) {
                        if !epoch_isolated_edges.contains(&ge.id) {
                            hard_cut_edge_ids.insert(ge.id);
                            b.severed_client_edges.insert(ge.id);
                        }
                    } else if epoch_isolated_edges.contains(&ge.id) {
                        b.preserved_pool_edges.insert(ge.id);
                    }
                }
            }
        }

        let mut cut_edges = Vec::with_capacity(hard_cut_edge_ids.len());
        let mut total_cut_weight = 0.0_f64;
        let mut healthy_edges_cut = 0_usize;

        for edge_id in &hard_cut_edge_ids {
            if let Some(ge) = graph.edge(*edge_id) {
                let is_healthy = is_collateral_healthy_edge(ge, &resolved.epochs);
                if is_healthy {
                    healthy_edges_cut = healthy_edges_cut.saturating_add(1);
                }
                if ge.weight.is_finite() {
                    total_cut_weight += ge.weight;
                }
                let src_label = graph
                    .node(ge.src)
                    .map(|n| n.label.clone())
                    .unwrap_or_else(|| format!("node:{}", ge.src.0));
                let dst_label = graph
                    .node(ge.dst)
                    .map(|n| n.label.clone())
                    .unwrap_or_else(|| format!("node:{}", ge.dst.0));
                cut_edges.push(PlannedCutEdge {
                    edge_id: ge.id,
                    src: ge.src,
                    dst: ge.dst,
                    src_label,
                    dst_label,
                    op_code: ge.op_code,
                    lineage_epoch: ge.lineage_epoch,
                    weight: ge.weight,
                    is_healthy,
                    is_immutable_pool: ge.is_immutable_pool,
                });
            }
        }

        let epoch_hex_list: Vec<String> = resolved
            .epochs
            .iter()
            .map(|e| format!("{e:016x}"))
            .collect();
        let split_isolated_shared_daemons: Vec<SplitIsolationAction> = split_builders
            .into_values()
            .map(|b| {
                let (daemon_pid, daemon_label) = match graph.node(b.daemon_node_id) {
                    Some(n) => {
                        let pid = match n.kind {
                            NodeKind::Process { pid_tgid } => Some((pid_tgid >> 32) as u32),
                            _ => None,
                        };
                        (pid, n.label.clone())
                    }
                    None => (None, format!("node:{}", b.daemon_node_id.0)),
                };
                SplitIsolationAction {
                    daemon_node_id: b.daemon_node_id,
                    daemon_pid,
                    daemon_label,
                    isolated_epochs: epoch_hex_list.clone(),
                    severed_client_edges: b.severed_client_edges.into_iter().collect(),
                    preserved_pool_edges: b.preserved_pool_edges.into_iter().collect(),
                    reason: b.reason,
                }
            })
            .collect();

        let split_isolation_triggered = !split_isolated_shared_daemons.is_empty();
        let mut blocked_for_attacker: FxHashSet<EdgeId> = FxHashSet::with_capacity_and_hasher(
            hard_cut_edge_ids.len() + epoch_isolated_edges.len(),
            Default::default(),
        );
        blocked_for_attacker.extend(hard_cut_edge_ids.iter().copied());
        blocked_for_attacker.extend(epoch_isolated_edges.iter().copied());

        let mut verify_visited = NodeStampSet::default();
        let mut verify_queue = Vec::new();
        let leaks_remaining = count_reachable_sinks_via_edges_with_scratch(
            graph,
            &effective_sources,
            &resolved.sinks,
            &blocked_for_attacker,
            &mut verify_visited,
            &mut verify_queue,
        );

        let collateral_ratio = if total_healthy_edges == 0 {
            0.0
        } else {
            (healthy_edges_cut as f64) / (total_healthy_edges as f64)
        };
        let healthy_work_preserved_pct = (1.0 - collateral_ratio).clamp(0.0, 1.0) * 100.0;
        let solve_time_us = u64::try_from(stage2_start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let total_time_us = u64::try_from(total_start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let soft_fenced_pids = soft_fence.soft_fenced_pids.clone();

        Ok(ContainmentPlan {
            causal_cut_id,
            soft_fence,
            soft_fenced_pids,
            cut_edges,
            split_isolated_shared_daemons,
            total_cut_weight,
            leaks_remaining,
            total_healthy_edges,
            healthy_edges_cut,
            collateral_ratio,
            healthy_work_preserved_pct,
            split_isolation_triggered,
            naive_cut_exceeded_cap,
            solve_time_us,
            total_time_us,
            kill_signal: None,
            additional_kill_signals: Vec::new(),
        })
    }

    fn resolve_inputs(
        &self,
        graph: &CausalGraph,
        request: &ContainmentRequest,
        trigger_verifying_key: Option<&VerifyingKey>,
    ) -> Result<ResolvedInputs, MincutError> {
        let mut sources: BTreeSet<NodeId> = BTreeSet::new();
        let mut epochs: BTreeSet<u64> = BTreeSet::new();

        for &ep in &request.compromised_epochs {
            if ep != 0 {
                epochs.insert(ep);
            }
        }

        if let Some(ref trig) = request.trigger {
            trig.validate_fields()?;
            if let Some(vk) = trigger_verifying_key {
                let now_opt = if request.now_ms > 0 {
                    Some(request.now_ms)
                } else {
                    None
                };
                trig.verify(vk, now_opt, self.config.trigger_freshness_ms)?;
            }
            let trig_epoch = trig.epoch_prefix_u64()?;
            if trig_epoch != 0 {
                epochs.insert(trig_epoch);
                if request.compromised_sources.is_empty() {
                    for nid in graph.nodes_for_epoch(trig_epoch) {
                        sources.insert(nid);
                    }
                }
            }
            if request.compromised_sources.is_empty() {
                if let Some(pid_node) =
                    resolve_trigger_pid_or_socket(graph, trig.pid_or_sock_cookie)
                {
                    sources.insert(pid_node);
                }
            }
        }

        for &nid in &request.compromised_sources {
            if graph.node(nid).is_none() {
                return Err(MincutError::UnknownNode(nid.0));
            }
            sources.insert(nid);
        }

        if sources.is_empty() {
            return Err(MincutError::NoCompromisedSources);
        }

        // Gather compromised lineage epochs from sources and their tainted/anomalous incident edges,
        // taking care NEVER to scoop an innocent tenant's epoch off a multi-tenant shared daemon.
        collect_compromised_epochs(graph, &sources, &mut epochs);

        // Resolve protected sinks (`T`): explicit list or auto-discovered from `CausalGraph`.
        let mut sinks: BTreeSet<NodeId> = BTreeSet::new();
        if request.protected_sinks.is_empty() {
            for sid in graph.protected_sinks() {
                sinks.insert(sid);
            }
        } else {
            for &sid in &request.protected_sinks {
                if graph.node(sid).is_none() {
                    return Err(MincutError::UnknownNode(sid.0));
                }
                sinks.insert(sid);
            }
        }

        Ok(ResolvedInputs {
            sources,
            sinks,
            epochs,
        })
    }

    fn build_soft_fence_with_scratch(
        &self,
        graph: &CausalGraph,
        request: &ContainmentRequest,
        resolved: &ResolvedInputs,
        visited: &mut NodeStampSet,
        queue: &mut Vec<NodeId>,
    ) -> SoftFenceAction {
        let start = Instant::now();
        let mut fenced_pids = BTreeSet::new();
        let mut fenced_pid_tgids = BTreeSet::new();
        let mut spared_shared_pids = BTreeSet::new();

        // Walk compromised sources + non-shared Fork/Exec descendants; strictly spare shared daemons.
        visited.reset();
        queue.clear();
        for &src in &resolved.sources {
            if visited.insert(src) {
                queue.push(src);
            }
        }

        let mut q_head = 0_usize;
        while q_head < queue.len() {
            let curr = queue[q_head];
            q_head += 1;
            let Some(node) = graph.node(curr) else {
                continue;
            };
            if let NodeKind::Process { pid_tgid } = node.kind {
                let tgid = (pid_tgid >> 32) as u32;
                if node.is_shared_daemon {
                    spared_shared_pids.insert(tgid);
                    // Do NOT traverse into or soft-fence a shared daemon's worker pool!
                    continue;
                }
                fenced_pids.insert(tgid);
                fenced_pid_tgids.insert(pid_tgid);
            }

            // Soft-fence spawned non-shared Fork/Exec child processes of compromised sources.
            for edge in graph.outgoing_edges_iter(curr) {
                if matches!(
                    CausalOpCode::try_from(edge.op_code),
                    Ok(CausalOpCode::Fork | CausalOpCode::Exec)
                ) && visited.insert(edge.dst)
                {
                    queue.push(edge.dst);
                }
            }
        }

        let fenced_lineage_epochs: Vec<String> = resolved
            .epochs
            .iter()
            .map(|e| format!("{e:016x}"))
            .collect();

        let latency_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let trigger_ack = request
            .trigger
            .as_ref()
            .map(|trig| UdsAck::ok(trig.epoch_prefix.clone(), latency_us));

        SoftFenceAction {
            soft_fenced_pids: fenced_pids.into_iter().collect(),
            soft_fenced_pid_tgids: fenced_pid_tgids.into_iter().collect(),
            fenced_lineage_epochs,
            spared_shared_daemon_pids: spared_shared_pids.into_iter().collect(),
            outbound_rate_limit_cps: self.config.soft_fence_rate_limit_cps,
            trigger_ack,
            latency_us,
        }
    }
}

#[inline]
fn compute_max_healthy_cuts(total_healthy_edges: usize, max_collateral_ratio: f64) -> usize {
    if total_healthy_edges == 0 {
        return 0;
    }
    let mut max_healthy_cuts = (((total_healthy_edges as f64) * max_collateral_ratio).floor()
        as usize)
        .min(total_healthy_edges);
    // Adjust for IEEE-754 rounding (e.g. `100.0 * 0.29 == 28.999999999999996`) so
    // `healthy_edges_cut <= max_healthy_cuts` matches `collateral_ratio <= max_collateral_ratio`
    // exactly at the boundary.
    while max_healthy_cuts < total_healthy_edges
        && ((max_healthy_cuts + 1) as f64) / (total_healthy_edges as f64) <= max_collateral_ratio
    {
        max_healthy_cuts += 1;
    }
    while max_healthy_cuts > 0
        && (max_healthy_cuts as f64) / (total_healthy_edges as f64) > max_collateral_ratio
    {
        max_healthy_cuts -= 1;
    }
    max_healthy_cuts
}

#[inline]
fn compute_zero_weight_proxy_cap(min_pos_weight: f64, zero_weight_count: usize) -> f64 {
    if zero_weight_count == 0 {
        0.0
    } else {
        let base = if min_pos_weight.is_finite() {
            min_pos_weight
        } else {
            1.0
        };
        (base / ((zero_weight_count as f64) * 16.0)).max(f64::MIN_POSITIVE * 1024.0)
    }
}

struct ResolvedInputs {
    sources: BTreeSet<NodeId>,
    sinks: BTreeSet<NodeId>,
    epochs: BTreeSet<u64>,
}

struct SplitBuilder {
    daemon_node_id: NodeId,
    reason: SplitIsolationReason,
    severed_client_edges: BTreeSet<EdgeId>,
    preserved_pool_edges: BTreeSet<EdgeId>,
}

impl SplitBuilder {
    fn new(daemon_node_id: NodeId, reason: SplitIsolationReason) -> Self {
        Self {
            daemon_node_id,
            reason,
            severed_client_edges: BTreeSet::new(),
            preserved_pool_edges: BTreeSet::new(),
        }
    }

    fn upgrade_reason(&mut self, next: SplitIsolationReason) {
        // Prefer the most specific reason: ImmutablePoolProtected > CollateralCapEnforced > SharedDaemonContagion.
        let rank = |r: SplitIsolationReason| match r {
            SplitIsolationReason::ImmutablePoolProtected => 3,
            SplitIsolationReason::CollateralCapEnforced => 2,
            SplitIsolationReason::SharedDaemonContagion => 1,
        };
        if rank(next) > rank(self.reason) {
            self.reason = next;
        }
    }
}

fn select_split_daemon_node(graph: &CausalGraph, edge: &GraphEdge) -> NodeId {
    if graph.node(edge.src).is_some_and(|n| n.is_shared_daemon) {
        edge.src
    } else if graph.node(edge.dst).is_some_and(|n| n.is_shared_daemon) {
        edge.dst
    } else {
        edge.src
    }
}

fn is_edge_incident_to_shared_daemon(graph: &CausalGraph, edge: &GraphEdge) -> bool {
    graph.node(edge.src).is_some_and(|n| n.is_shared_daemon)
        || graph.node(edge.dst).is_some_and(|n| n.is_shared_daemon)
}

pub(crate) fn resolve_trigger_pid_or_socket(
    graph: &CausalGraph,
    pid_or_sock: u64,
) -> Option<NodeId> {
    if pid_or_sock == 0 {
        return None;
    }
    if let Some(nid) = graph.process_node_id(pid_or_sock) {
        return Some(nid);
    }
    for node in graph.nodes() {
        match node.kind {
            NodeKind::Process { pid_tgid } if (pid_tgid >> 32) == pid_or_sock => {
                return Some(node.id);
            }
            NodeKind::Socket { sock_cookie } if sock_cookie == pid_or_sock => {
                return Some(node.id);
            }
            _ => {}
        }
    }
    None
}

fn map_trigger_reason(reason: ContainmentTriggerReason) -> KillTriggerReason {
    match reason {
        ContainmentTriggerReason::CheatCanaryHit => KillTriggerReason::CheatCanary,
        ContainmentTriggerReason::TaintViolation => KillTriggerReason::ActplaneTaintExfil,
        ContainmentTriggerReason::EbdpSubstitution
        | ContainmentTriggerReason::ManifestDrift
        | ContainmentTriggerReason::SpendCapBreach => KillTriggerReason::AirlockMincut,
    }
}

fn compute_plan_ocsf_digest(
    causal_cut_id: &str,
    cut_edges: &[PlannedCutEdge],
    split_daemons: &[SplitIsolationAction],
    epochs: &BTreeSet<u64>,
    now_ms: u64,
) -> String {
    let summary = serde_json::json!({
        "causal_cut_id": causal_cut_id,
        "cut_edge_ids": cut_edges.iter().map(|e| e.edge_id.0).collect::<Vec<_>>(),
        "split_daemon_ids": split_daemons.iter().map(|d| d.daemon_node_id.0).collect::<Vec<_>>(),
        "epochs": epochs.iter().map(|e| format!("{e:016x}")).collect::<Vec<_>>(),
        "now_ms": now_ms,
    });
    sha256_digest_str(summary.to_string().as_bytes())
}

/// Collect compromised lineage epochs associated with `sources` without falsely attributing an
/// innocent tenant's epoch stamped onto a multi-tenant shared daemon node.
pub(crate) fn collect_compromised_epochs(
    graph: &CausalGraph,
    sources: &BTreeSet<NodeId>,
    epochs: &mut BTreeSet<u64>,
) {
    for &src in sources {
        for edge in graph
            .incoming_edges_iter(src)
            .chain(graph.outgoing_edges_iter(src))
        {
            if edge.lineage_epoch != 0
                && (!is_edge_healthy(edge) || edge.matches_baseline == Some(false))
            {
                epochs.insert(edge.lineage_epoch);
            }
        }
        if let Some(node) = graph.node(src) {
            if node.lineage_epoch != 0 && !node.is_shared_daemon {
                epochs.insert(node.lineage_epoch);
            }
        }
    }

    // Fallback for a shared daemon compromised directly when no tainted edge carried an epoch:
    // adopt its node epoch only if no healthy incident edge shares that epoch.
    if epochs.is_empty() {
        for &src in sources {
            if let Some(node) = graph.node(src) {
                if node.is_shared_daemon && node.lineage_epoch != 0 {
                    let used_by_healthy = graph
                        .incoming_edges_iter(src)
                        .chain(graph.outgoing_edges_iter(src))
                        .any(|e| e.lineage_epoch == node.lineage_epoch && is_edge_healthy(e));
                    if !used_by_healthy {
                        epochs.insert(node.lineage_epoch);
                    }
                }
            }
        }
    }
}

/// Independent BFS counting how many distinct `protected_sinks` remain reachable from `sources`
/// in `graph` via at least one unblocked edge (matching vertex-split semantics for `source ∩ sink`).
/// Independent BFS counting how many distinct `protected_sinks` remain reachable from `sources`
/// in `graph` via at least one unblocked edge (matching vertex-split semantics for `source ∩ sink`),
/// using generation-stamped [`NodeStampSet`] buffers for O(1) sink checks and zero allocations.
fn count_reachable_sinks_via_edges_stamp(
    graph: &CausalGraph,
    sources: &[NodeId],
    sinks: &NodeStampSet,
    blocked_edges: &FxHashSet<EdgeId>,
    visited: &mut NodeStampSet,
    queue: &mut Vec<NodeId>,
) -> usize {
    if sources.is_empty() {
        return 0;
    }
    visited.reset();
    queue.clear();
    let has_blocked = !blocked_edges.is_empty();
    for &s in sources {
        for edge in graph.outgoing_edges_iter(s) {
            if has_blocked && blocked_edges.contains(&edge.id) {
                continue;
            }
            if visited.insert(edge.dst) {
                queue.push(edge.dst);
            }
        }
    }

    let mut reached_sinks = 0_usize;
    let mut q_head = 0_usize;
    while q_head < queue.len() {
        let u = queue[q_head];
        q_head += 1;
        if sinks.contains(u) {
            reached_sinks = reached_sinks.saturating_add(1);
        }
        for edge in graph.outgoing_edges_iter(u) {
            if has_blocked && blocked_edges.contains(&edge.id) {
                continue;
            }
            if visited.insert(edge.dst) {
                queue.push(edge.dst);
            }
        }
    }
    reached_sinks
}

#[cfg(test)]
fn count_reachable_sinks_via_edges_with_scratch(
    graph: &CausalGraph,
    sources: &[NodeId],
    sinks: &BTreeSet<NodeId>,
    blocked_edges: &FxHashSet<EdgeId>,
    visited: &mut NodeStampSet,
    queue: &mut Vec<NodeId>,
) -> usize {
    if sources.is_empty() || sinks.is_empty() {
        return 0;
    }
    visited.reset();
    queue.clear();
    for &s in sources {
        for edge in graph.outgoing_edges_iter(s) {
            if blocked_edges.contains(&edge.id) {
                continue;
            }
            if visited.insert(edge.dst) {
                queue.push(edge.dst);
            }
        }
    }

    let mut reached_sinks = 0_usize;
    let mut q_head = 0_usize;
    while q_head < queue.len() {
        let u = queue[q_head];
        q_head += 1;
        if sinks.contains(&u) {
            reached_sinks = reached_sinks.saturating_add(1);
        }
        for edge in graph.outgoing_edges_iter(u) {
            if blocked_edges.contains(&edge.id) {
                continue;
            }
            if visited.insert(edge.dst) {
                queue.push(edge.dst);
            }
        }
    }
    reached_sinks
}

/// Independent BFS counting how many distinct `protected_sinks` remain reachable from `sources`
/// in `graph` when `blocked_edges` are removed.
pub(crate) fn count_reachable_sinks(
    graph: &CausalGraph,
    sources: &[NodeId],
    sinks: &BTreeSet<NodeId>,
    blocked_edges: &FxHashSet<EdgeId>,
) -> usize {
    if sources.is_empty() || sinks.is_empty() {
        return 0;
    }
    let mut visited = FxHashSet::default();
    let mut queue = VecDeque::new();
    for &s in sources {
        if visited.insert(s) {
            queue.push_back(s);
        }
    }

    let mut reached_sinks = 0_usize;
    while let Some(u) = queue.pop_front() {
        if sinks.contains(&u) {
            reached_sinks = reached_sinks.saturating_add(1);
        }
        for edge in graph.outgoing_edges_iter(u) {
            if blocked_edges.contains(&edge.id) {
                continue;
            }
            if visited.insert(edge.dst) {
                queue.push_back(edge.dst);
            }
        }
    }
    reached_sinks
}
