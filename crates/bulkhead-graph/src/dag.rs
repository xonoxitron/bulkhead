//! Real-time bounded (`<= 80 MB`) in-memory Causal Provenance DAG (`CausalGraph`).
//!
//! Indexes processes, sockets, files, `memfd`s, eBPF programs, passive `CHeaT` canaries,
//! lineage epochs, and `ActPlane` `(C, I)` taint propagation rules with:
//! - Monotonic `(C, I)` taint propagation across `FORK`, `EXEC`, `OPEN`, `CONNECT`, `TLS`, `MEMFD`
//! - Hard Context Split violation detection (`taint_c != 0 && (taint_i & TAINT_I_UNTRUSTED) != 0`)
//! - Shared-daemon & immutable-pool annotations (`w = ∞`) avoiding RT-8 label creep
//! - Unconditional **Ancestor-Pinning** while any descendant node remains alive
//! - O(1) adjacency & BFS lineage/descendant queries tailored for `bh-mincut`, `bh-sniffer`,
//!   `bh-forensics`, and `bh-kev`.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;

use bulkhead_protocol::{
    BulkheadHandoff, CausalEdge, CausalEdgeFlags, CausalOpCode, CausalSubgraph, CausalSubgraphEdge,
    CausalSubgraphNode, TAINT_I_UNTRUSTED, TAINT_I_VIOLATION,
};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::backpressure::{BackpressureController, BackpressureDecision};
use crate::error::GraphError;

/// Default upper bound on causal DAG arena memory in megabytes.
pub const DEFAULT_ARENA_MAX_MB: usize = 80;

/// Approximate memory accounting per graph node entry (struct + label + index overhead).
const ESTIMATED_BYTES_PER_NODE: usize = 256;
/// Approximate memory accounting per graph edge entry (struct + adjacency slots).
const ESTIMATED_BYTES_PER_EDGE: usize = 128;
/// Worst-case arena byte footprint added by a single ingested edge (2 new nodes + 1 new edge).
const WORST_CASE_EDGE_ARENA_BYTES: usize = 2 * ESTIMATED_BYTES_PER_NODE + ESTIMATED_BYTES_PER_EDGE;

const KIND_TAG_PROCESS: u8 = 1;
const KIND_TAG_SOCKET: u8 = 2;
const KIND_TAG_FILE: u8 = 3;
const KIND_TAG_MEMFD: u8 = 4;
const KIND_TAG_BPF_PROG: u8 = 5;
const KIND_TAG_CANARY: u8 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct EdgeDedupKey {
    src_dst: u64,
    lineage_epoch: u64,
    op_code: u8,
}

impl EdgeDedupKey {
    #[inline]
    fn new(src: NodeId, dst: NodeId, op_code: u8, lineage_epoch: u64) -> Self {
        Self {
            src_dst: (u64::from(src.0) << 32) | u64::from(dst.0),
            lineage_epoch,
            op_code,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointLookup<'a> {
    Kernel(u8, u64),
    ExternalSink(&'a str),
}

/// Stack-backed visited set for short ancestor-chain walks (zero heap allocations for depth <= 16).
struct SmallVisited {
    inline: [NodeId; 16],
    len: usize,
    overflow: Option<FxHashSet<NodeId>>,
}

impl SmallVisited {
    #[inline]
    fn new() -> Self {
        Self {
            inline: [NodeId(0); 16],
            len: 0,
            overflow: None,
        }
    }

    #[inline]
    fn insert(&mut self, id: NodeId) -> bool {
        if let Some(ref mut set) = self.overflow {
            return set.insert(id);
        }
        if self.inline[..self.len].contains(&id) {
            return false;
        }
        if self.len < self.inline.len() {
            self.inline[self.len] = id;
            self.len += 1;
            true
        } else {
            let mut set = FxHashSet::with_capacity_and_hasher(32, Default::default());
            for &existing in &self.inline {
                set.insert(existing);
            }
            let inserted = set.insert(id);
            self.overflow = Some(set);
            inserted
        }
    }
}

#[inline]
const fn is_graph_edge_healthy(edge: &GraphEdge) -> bool {
    edge.taint_c == 0
        && (edge.taint_i & (TAINT_I_UNTRUSTED | TAINT_I_VIOLATION)) == 0
        && (edge.flags & CausalEdgeFlags::SOFT_FENCED.bits()) == 0
}

/// Strongly typed node handle inside [`CausalGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeId(pub u32);

/// Strongly typed edge handle inside [`CausalGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EdgeId(pub u32);

/// Entity category indexed in [`CausalGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeKind {
    /// OS task / process identified by `pid_tgid` (`tgid << 32 | tid`).
    Process {
        /// Kernel `pid_tgid`.
        pid_tgid: u64,
    },
    /// Network socket identified by kernel `sock_cookie`.
    Socket {
        /// Kernel `sock_cookie`.
        sock_cookie: u64,
    },
    /// Filesystem object identified by `(dev << 32 | ino)`.
    File {
        /// Kernel device+inode identifier.
        dev_ino: u64,
    },
    /// Anonymous in-memory file (`memfd_create` / anonymous `PROT_EXEC`).
    Memfd {
        /// Kernel `memfd` identifier.
        memfd_id: u64,
    },
    /// Loaded eBPF program object.
    BpfProg {
        /// Kernel eBPF program ID.
        prog_id: u64,
    },
    /// Passive 200-LoC `CHeaT` host canary sensor object.
    Canary {
        /// Canary object identifier.
        canary_id: u64,
    },
    /// Named external sink / pool URI (e.g., `tls://169.254.169.254:443`, `tcp://postgres:5432`).
    ExternalSink {
        /// Canonical sink URI.
        uri: String,
    },
}

impl NodeKind {
    /// Canonical uppercase category string for OCSF exports.
    #[must_use]
    pub const fn as_ocsf_kind(&self) -> &'static str {
        match self {
            Self::Process { .. } => "PROCESS",
            Self::Socket { .. } => "SOCKET",
            Self::File { .. } => "FILE",
            Self::Memfd { .. } => "MEMFD",
            Self::BpfProg { .. } => "BPF_PROG",
            Self::Canary { .. } => "CANARY",
            Self::ExternalSink { .. } => "SINK",
        }
    }
}

/// Configuration parameters bounding [`CausalGraph`] memory and eviction behavior.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphConfig {
    /// Hard memory budget ceiling in bytes (default: `80 MiB`).
    pub max_arena_bytes: usize,
    /// Optional explicit cap on resident nodes (default derived from `max_arena_bytes`).
    pub max_nodes: usize,
    /// Number of oldest unpinned benign nodes to evict when pressure occurs.
    pub evict_batch_size: usize,
    /// Default positive availability cost `w(e)` assigned to normal cuttable edges.
    pub default_edge_weight: f64,
}

impl Default for GraphConfig {
    fn default() -> Self {
        let max_arena_bytes = DEFAULT_ARENA_MAX_MB * 1024 * 1024;
        Self {
            max_arena_bytes,
            max_nodes: 200_000,
            evict_batch_size: 64,
            default_edge_weight: 1.0,
        }
    }
}

/// Optional user-space / `BuildTrustBundle/v1` enrichment attached when ingesting a 64B [`CausalEdge`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EdgeEnrichment {
    /// Executable path or process name for `pid_tgid` (e.g., `/app/payments-api`).
    pub proc_path: Option<String>,
    /// Parent executable path if known.
    pub parent_proc_path: Option<String>,
    /// Verified ELF `NT_GNU_BUILD_ID` of `pid_tgid`.
    pub elf_build_id: Option<String>,
    /// Canonical target URI (e.g., `tls://postgres-ledger:5432`, `file:/etc/app/cfg.yaml`).
    pub sink_uri: Option<String>,
    /// Marks the destination node as a protected high-value sink (`T` in Airlock min-cut).
    pub is_protected_sink: bool,
    /// Marks the subject process as a multi-tenant shared daemon (NGINX/Envoy/JVM/Redis).
    pub is_shared_daemon: bool,
    /// Marks the destination edge/pool as an immutable shared pool (`w(e) = f64::INFINITY`).
    pub is_immutable_pool: bool,
    /// Optional `BuildTrustBundle/v1` baseline classification.
    pub matches_baseline: Option<bool>,
    /// Optional explicit availability weight `w(e)` override.
    pub weight_override: Option<f64>,
}

/// Vertex stored in [`CausalGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphNode {
    /// Stable node identifier.
    pub id: NodeId,
    /// Entity category and kernel/URI key.
    pub kind: NodeKind,
    /// Human-readable label (executable path, sink URI, or kernel descriptor).
    pub label: String,
    /// Container/pod cgroup v2 ID.
    pub cgroup_id: u64,
    /// Correlated `X-Caplock-Lineage` 64-bit `epoch_prefix`.
    pub lineage_epoch: u64,
    /// Confidentiality taint compartment bitmask (`u32`).
    pub taint_c: u32,
    /// Integrity lattice taint bitmask (`u16`).
    pub taint_i: u16,
    /// Packed `X-Caplock-Lineage` flags (`mac12 << 4 | cap_bits`).
    pub lineage_flags: u16,
    /// Latest kernel `CausalEdge::flags` observed on this node.
    pub edge_flags: u8,
    /// Optional ELF `NT_GNU_BUILD_ID` hex for process nodes.
    pub elf_build_id: Option<String>,
    /// True if this node belongs to a declared multi-tenant shared daemon.
    pub is_shared_daemon: bool,
    /// True if this node is a protected sink (`T`: IMDS, K8s token, KMS, secrets, etc.).
    pub is_protected_sink: bool,
    /// Cached flag indicating whether this node's label matches any declared immutable pool pattern.
    #[serde(default)]
    pub is_immutable_pool_node: bool,
    /// True if this node is an ancestor-pinned root (immune to sliding-window eviction).
    pub pinned_ancestor: bool,
    /// Reference count of live descendant nodes pinning this ancestor.
    pub active_descendants: u32,
    /// True while the process/resource is still active.
    pub alive: bool,
    /// First-seen kernel monotonic timestamp (`ns`).
    pub first_seen_ns: u64,
    /// Last-seen kernel monotonic timestamp (`ns`).
    pub last_seen_ns: u64,
}

impl GraphNode {
    /// Returns `true` if this node violates the Hard Context Split invariant or sets `TAINT_I_VIOLATION`.
    #[must_use]
    pub const fn has_taint_violation(&self) -> bool {
        (self.taint_c != 0 && (self.taint_i & TAINT_I_UNTRUSTED) != 0)
            || (self.taint_i & TAINT_I_VIOLATION) != 0
    }

    /// Returns `true` if this node is protected from sliding-window arena eviction.
    #[must_use]
    pub const fn is_eviction_protected(&self) -> bool {
        self.pinned_ancestor
            || self.active_descendants > 0
            || self.is_protected_sink
            || self.is_shared_daemon
            || self.is_immutable_pool_node
    }
}

/// Directed causal edge stored in [`CausalGraph`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphEdge {
    /// Stable edge identifier.
    pub id: EdgeId,
    /// Source vertex.
    pub src: NodeId,
    /// Destination vertex.
    pub dst: NodeId,
    /// Kernel `CausalOpCode` raw value (`1..=9`).
    pub op_code: u8,
    /// Joined `CausalEdge::flags`.
    pub flags: u8,
    /// Lineage epoch (`0` if unattributed).
    pub lineage_epoch: u64,
    /// Monotonically joined confidentiality taint bitmask.
    pub taint_c: u32,
    /// Monotonically joined integrity taint bitmask.
    pub taint_i: u16,
    /// Deduplicated event count collapsed onto this `(src, dst, op_code, lineage_epoch)` edge.
    pub count: u64,
    /// First-seen kernel timestamp (`ns`).
    pub first_seen_ns: u64,
    /// Last-seen kernel timestamp (`ns`).
    pub last_seen_ns: u64,
    /// Min-cut availability weight (`f64::INFINITY` for immutable shared-daemon pools).
    pub weight: f64,
    /// True if this edge traverses an immutable multi-tenant pool (`w = ∞`).
    pub is_immutable_pool: bool,
    /// Optional `BuildTrustBundle/v1` baseline classification.
    pub matches_baseline: Option<bool>,
    /// True if this edge is ancestor-pinned.
    pub pinned: bool,
}

/// Result returned when ingesting a 64-byte [`CausalEdge`] into [`CausalGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IngestOutcome {
    /// Source node ID created or updated.
    pub src_node: NodeId,
    /// Destination node ID created or updated.
    pub dst_node: NodeId,
    /// Directed edge ID created or incremented.
    pub edge_id: EdgeId,
    /// Effective joined confidentiality taint bitmask on the destination/subject.
    pub taint_c: u32,
    /// Effective joined integrity taint bitmask on the destination/subject.
    pub taint_i: u16,
    /// True if this edge tripped the Hard Context Split invariant (`TAINT_I_VIOLATION`).
    pub taint_violation: bool,
    /// True if this edge established or preserved an ancestor-pinned causal root.
    pub ancestor_pinned: bool,
    /// Number of unpinned benign nodes evicted to stay inside `max_arena_bytes`.
    pub evicted_nodes: usize,
}

/// Operational statistics snapshot of [`CausalGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphStats {
    /// Active resident node count.
    pub node_count: usize,
    /// Active resident deduplicated edge count.
    pub edge_count: usize,
    /// Total raw kernel events ingested (prior to edge deduplication).
    pub raw_events_ingested: u64,
    /// Count of resident ancestor-pinned nodes.
    pub pinned_ancestor_count: usize,
    /// Cumulative unpinned benign nodes evicted under memory pressure.
    pub evicted_node_count: u64,
    /// Total Hard Context Split taint violations detected.
    pub taint_violations: u64,
    /// Estimated current arena memory usage in bytes.
    pub estimated_memory_bytes: usize,
    /// Count of healthy, non-tainted, non-fenced edges (denominator for `BlastRadius(C)`).
    pub healthy_edge_count: usize,
    /// Count of immutable shared-daemon pool edges (`w = ∞`).
    pub immutable_pool_edge_count: usize,
}

/// Well-known protected sink URI/path substrings automatically tagged as `is_protected_sink` (`T`).
const WELL_KNOWN_PROTECTED_SINKS: &[&str] = &[
    "169.254.169.254",
    "metadata.google.internal",
    "169.254.170.2",
    "/var/run/secrets/kubernetes.io",
    "/etc/shadow",
    "/.aws/credentials",
    "/.ssh/",
    "kms.",
    "sts.",
];

/// Returns `true` if `uri` matches a well-known protected high-value sink (`T`).
#[must_use]
pub fn is_well_known_protected_sink(uri: &str) -> bool {
    WELL_KNOWN_PROTECTED_SINKS
        .iter()
        .any(|needle| uri.contains(needle))
}

/// Bounded (`<= 80 MB`) real-time in-memory Causal Provenance DAG.
#[derive(Debug, Clone)]
pub struct CausalGraph {
    config: GraphConfig,
    /// Dense 1-based slot arena (`slot = id.0 as usize`; index `0` is an unused sentinel).
    nodes: Vec<Option<GraphNode>>,
    free_node_slots: Vec<u32>,
    live_node_count: usize,
    /// Dense 1-based edge slot arena (`slot = id.0 as usize`; index `0` is an unused sentinel).
    edges: Vec<Option<GraphEdge>>,
    free_edge_slots: Vec<u32>,
    live_edge_count: usize,
    nodes_by_kernel_key: FxHashMap<(u8, u64), NodeId>,
    external_sinks_by_uri: FxHashMap<Arc<str>, NodeId>,
    processes_by_pid: FxHashMap<u64, NodeId>,
    /// Parent lineage slot array parallel to `nodes` (O(1) direct indexing).
    parent_of: Vec<Option<NodeId>>,
    nodes_by_cgroup: FxHashMap<u64, FxHashSet<NodeId>>,
    nodes_by_epoch: FxHashMap<u64, FxHashSet<NodeId>>,
    epochs_of_node: FxHashMap<NodeId, FxHashSet<u64>>,
    /// Outgoing adjacency list parallel to `nodes` (O(1) direct indexing).
    outgoing: Vec<Vec<EdgeId>>,
    /// Incoming adjacency list parallel to `nodes` (O(1) direct indexing).
    incoming: Vec<Vec<EdgeId>>,
    edge_dedup: FxHashMap<EdgeDedupKey, EdgeId>,
    immutable_pools: FxHashSet<String>,
    shared_daemon_procs: FxHashSet<String>,
    raw_events_ingested: u64,
    evicted_node_count: u64,
    taint_violations: u64,
    pinned_ancestor_count: usize,
    healthy_edge_count: usize,
    immutable_pool_edge_count: usize,
}

impl CausalGraph {
    /// Construct a new bounded [`CausalGraph`] with the given configuration.
    #[must_use]
    pub fn new(config: GraphConfig) -> Self {
        Self {
            config,
            nodes: vec![None],
            free_node_slots: Vec::new(),
            live_node_count: 0,
            edges: vec![None],
            free_edge_slots: Vec::new(),
            live_edge_count: 0,
            nodes_by_kernel_key: FxHashMap::default(),
            external_sinks_by_uri: FxHashMap::default(),
            processes_by_pid: FxHashMap::default(),
            parent_of: vec![None],
            nodes_by_cgroup: FxHashMap::default(),
            nodes_by_epoch: FxHashMap::default(),
            epochs_of_node: FxHashMap::default(),
            outgoing: vec![Vec::new()],
            incoming: vec![Vec::new()],
            edge_dedup: FxHashMap::default(),
            immutable_pools: FxHashSet::default(),
            shared_daemon_procs: FxHashSet::default(),
            raw_events_ingested: 0,
            evicted_node_count: 0,
            taint_violations: 0,
            pinned_ancestor_count: 0,
            healthy_edge_count: 0,
            immutable_pool_edge_count: 0,
        }
    }

    #[inline]
    fn node_ref(&self, id: NodeId) -> Option<&GraphNode> {
        self.nodes.get(id.0 as usize).and_then(Option::as_ref)
    }

    #[inline]
    fn node_mut(&mut self, id: NodeId) -> Option<&mut GraphNode> {
        self.nodes.get_mut(id.0 as usize).and_then(Option::as_mut)
    }

    #[inline]
    fn edge_ref(&self, id: EdgeId) -> Option<&GraphEdge> {
        self.edges.get(id.0 as usize).and_then(Option::as_ref)
    }

    /// Access graph configuration.
    #[must_use]
    pub const fn config(&self) -> &GraphConfig {
        &self.config
    }

    /// Estimated current arena memory footprint in bytes.
    #[must_use]
    pub fn estimated_memory_bytes(&self) -> usize {
        self.live_node_count
            .saturating_mul(ESTIMATED_BYTES_PER_NODE)
            .saturating_add(
                self.live_edge_count
                    .saturating_mul(ESTIMATED_BYTES_PER_EDGE),
            )
    }

    /// Register an additional immutable shared-daemon pool pattern (`w = ∞`),
    /// retroactively updating cached `is_immutable_pool_node` flags and resident edges.
    pub fn add_immutable_pool(&mut self, pool_pattern: impl Into<String>) {
        let pool = pool_pattern.into();
        if !self.immutable_pools.insert(pool.clone()) {
            return;
        }
        let mut newly_immutable: FxHashSet<NodeId> = FxHashSet::default();
        for node in self.nodes.iter_mut().flatten() {
            if !node.is_immutable_pool_node
                && crate::matcher::sink_matches_pattern(&node.label, &pool)
            {
                node.is_immutable_pool_node = true;
                newly_immutable.insert(node.id);
            }
        }
        if newly_immutable.is_empty() {
            return;
        }
        for edge in self.edges.iter_mut().flatten() {
            if newly_immutable.contains(&edge.dst) {
                if !edge.is_immutable_pool {
                    edge.is_immutable_pool = true;
                    self.immutable_pool_edge_count =
                        self.immutable_pool_edge_count.saturating_add(1);
                }
                edge.weight = f64::INFINITY;
            }
        }
    }

    /// Apply a verified `BuildTrustBundle/v1` [`BulkheadHandoff`] to seed shared-daemon
    /// immutable pools (`w = ∞`) and baseline annotations across existing and future nodes/edges.
    pub fn apply_bundle_handoff(&mut self, handoff: &BulkheadHandoff) {
        for pool in &handoff.shared_daemon_profile.immutable_pools {
            self.immutable_pools.insert(pool.clone());
        }
        if handoff.shared_daemon_profile.is_multitenant {
            for expected in &handoff.expected_service_edges {
                self.shared_daemon_procs.insert(expected.proc.clone());
            }
        }

        // Retroactively recompute cached node flags and annotate already-resident edges.
        let mut immutable_node_ids: FxHashSet<NodeId> = FxHashSet::default();
        for node in self.nodes.iter_mut().flatten() {
            if self.shared_daemon_procs.contains(&node.label) {
                node.is_shared_daemon = true;
            }
            let is_pool = self
                .immutable_pools
                .iter()
                .any(|pool| crate::matcher::sink_matches_pattern(&node.label, pool));
            node.is_immutable_pool_node = is_pool;
            if is_pool {
                immutable_node_ids.insert(node.id);
            }
        }
        let nodes = &self.nodes;
        for edge in self.edges.iter_mut().flatten() {
            if immutable_node_ids.contains(&edge.dst) {
                if !edge.is_immutable_pool {
                    edge.is_immutable_pool = true;
                    self.immutable_pool_edge_count =
                        self.immutable_pool_edge_count.saturating_add(1);
                }
                edge.weight = f64::INFINITY;
            }
            if let (Some(src_n), Some(dst_n)) = (
                nodes.get(edge.src.0 as usize).and_then(Option::as_ref),
                nodes.get(edge.dst.0 as usize).and_then(Option::as_ref),
            ) {
                let matched = handoff.expected_service_edges.iter().any(|rule| {
                    rule.proc == src_n.label
                        && rule
                            .allow_sinks
                            .iter()
                            .any(|pat| crate::matcher::sink_matches_pattern(&dst_n.label, pat))
                });
                if matched {
                    edge.matches_baseline = Some(true);
                }
            }
        }
    }

    /// Ingest a raw 64-byte [`CausalEdge`] with default enrichment metadata.
    pub fn ingest_edge(&mut self, edge: &CausalEdge) -> Result<IngestOutcome, GraphError> {
        self.ingest_edge_with_meta(edge, &EdgeEnrichment::default())
    }

    /// Gate a raw 64-byte [`CausalEdge`] through [`BackpressureController`] (70% watermark)
    /// before admitting it into the causal DAG.
    pub fn ingest_with_backpressure(
        &mut self,
        edge: &CausalEdge,
        meta: &EdgeEnrichment,
        controller: &mut BackpressureController,
    ) -> Result<(BackpressureDecision, Option<IngestOutcome>), GraphError> {
        let decision = controller.evaluate(edge);
        if decision.is_accepted() {
            let outcome = self.ingest_edge_with_meta(edge, meta)?;
            Ok((decision, Some(outcome)))
        } else {
            Ok((decision, None))
        }
    }

    /// Ingest a 64-byte [`CausalEdge`] with optional enrichment metadata, enforcing `ActPlane`
    /// monotonic `(C, I)` taint propagation, Hard Context Split violation detection, and
    /// ancestor-pinning within the bounded memory arena.
    pub fn ingest_edge_with_meta(
        &mut self,
        edge: &CausalEdge,
        meta: &EdgeEnrichment,
    ) -> Result<IngestOutcome, GraphError> {
        let op = CausalOpCode::try_from(edge.op_code)?;

        // Zero-allocation endpoint lookup BEFORE any `format!()` or `.clone()`.
        let (src_lookup, dst_lookup, is_process_lineage_op) = match op {
            CausalOpCode::Fork | CausalOpCode::Exec => {
                let parent_pid = if edge.parent_pid_tgid != 0 {
                    edge.parent_pid_tgid
                } else {
                    edge.pid_tgid
                };
                (
                    EndpointLookup::Kernel(KIND_TAG_PROCESS, parent_pid),
                    EndpointLookup::Kernel(KIND_TAG_PROCESS, edge.pid_tgid),
                    true,
                )
            }
            _ => (
                EndpointLookup::Kernel(KIND_TAG_PROCESS, edge.pid_tgid),
                Self::target_endpoint_lookup(op, edge, meta),
                false,
            ),
        };

        let existing_src_id = self.lookup_node_id(src_lookup);
        let existing_dst_id = self.lookup_node_id(dst_lookup);

        let existing_dst_node = existing_dst_id.and_then(|id| self.node_ref(id));
        let is_immutable_pool = if meta.is_immutable_pool {
            true
        } else if self.immutable_pools.is_empty() {
            false
        } else if is_process_lineage_op {
            if let Some(ref proc_path) = meta.proc_path {
                match existing_dst_node {
                    Some(n) if n.label.as_str() == proc_path.as_str() => n.is_immutable_pool_node,
                    _ => self.matches_immutable_pool(proc_path),
                }
            } else if let Some(n) = existing_dst_node {
                n.is_immutable_pool_node
            } else {
                let tmp_label = format!("pid:{}", edge.tgid());
                self.matches_immutable_pool(&tmp_label)
            }
        } else if let Some(ref uri) = meta.sink_uri {
            match existing_dst_node {
                Some(n) if n.label.as_str() == uri.as_str() => n.is_immutable_pool_node,
                _ => self.matches_immutable_pool(uri),
            }
        } else if let Some(n) = existing_dst_node {
            n.is_immutable_pool_node
        } else {
            let tmp_label = Self::format_default_target_label(op, edge);
            self.matches_immutable_pool(&tmp_label)
        };

        // Reject NaN and negative weights (including -Infinity) cleanly before mutating state;
        // normalize 0.0 / -0.0 to positive `f64::MIN_POSITIVE`; permit `+f64::INFINITY`.
        if let Some(w) = meta.weight_override {
            if w.is_nan() || w < 0.0 {
                return Err(GraphError::InvalidEdge(format!(
                    "edge weight_override must be non-negative and non-NaN, got {w}"
                )));
            }
        }
        let edge_weight = if is_immutable_pool {
            f64::INFINITY
        } else {
            let raw_w = meta
                .weight_override
                .unwrap_or(self.config.default_edge_weight);
            if raw_w.is_nan() || raw_w < 0.0 {
                return Err(GraphError::InvalidEdge(format!(
                    "edge weight must be non-negative and non-NaN, got {raw_w}"
                )));
            }
            if raw_w == 0.0 {
                f64::MIN_POSITIVE
            } else {
                raw_w
            }
        };

        // Fast-path arena budget check: skip speculative `edge_dedup.contains_key` pre-check
        // whenever worst-case growth (+2 nodes, +1 edge = +640B) fits within configured bounds.
        let evicted_nodes = if self.live_node_count.saturating_add(2) <= self.config.max_nodes
            && self
                .estimated_memory_bytes()
                .saturating_add(WORST_CASE_EDGE_ARENA_BYTES)
                <= self.config.max_arena_bytes
        {
            0
        } else {
            let new_nodes = usize::from(existing_src_id.is_none())
                + usize::from(existing_dst_id.is_none() && dst_lookup != src_lookup);
            let preview_src_epoch = existing_src_id
                .and_then(|id| self.node_ref(id))
                .map_or(0, |n| n.lineage_epoch);
            let preview_dst_epoch = existing_dst_id
                .and_then(|id| self.node_ref(id))
                .map_or(0, |n| n.lineage_epoch);
            let preview_epoch = if edge.lineage_epoch != 0 {
                edge.lineage_epoch
            } else if preview_src_epoch != 0 {
                preview_src_epoch
            } else {
                preview_dst_epoch
            };
            let edge_exists = match (existing_src_id, existing_dst_id) {
                (Some(s), Some(d)) => self.edge_dedup.contains_key(&EdgeDedupKey::new(
                    s,
                    d,
                    edge.op_code,
                    preview_epoch,
                )),
                _ => false,
            };
            let needed_bytes = new_nodes
                .saturating_mul(ESTIMATED_BYTES_PER_NODE)
                .saturating_add(usize::from(!edge_exists).saturating_mul(ESTIMATED_BYTES_PER_EDGE));

            self.enforce_arena_budget_for(
                new_nodes,
                needed_bytes,
                existing_src_id,
                existing_dst_id,
            )?
        };
        self.raw_events_ingested = self.raw_events_ingested.saturating_add(1);

        let (src_id, dst_id) = if is_process_lineage_op {
            let parent_id = if let Some(id) = existing_src_id {
                id
            } else {
                let parent_pid = if edge.parent_pid_tgid != 0 {
                    edge.parent_pid_tgid
                } else {
                    edge.pid_tgid
                };
                let parent_label = meta
                    .parent_proc_path
                    .clone()
                    .unwrap_or_else(|| format!("pid:{}", parent_pid >> 32));
                self.create_node(
                    NodeKind::Process {
                        pid_tgid: parent_pid,
                    },
                    parent_label,
                    edge.cgroup_id,
                    edge.ts_ns,
                )?
            };

            let child_id = if let Some(id) = existing_dst_id {
                id
            } else if dst_lookup == src_lookup {
                parent_id
            } else {
                let child_label = meta
                    .proc_path
                    .clone()
                    .unwrap_or_else(|| format!("pid:{}", edge.tgid()));
                self.create_node(
                    NodeKind::Process {
                        pid_tgid: edge.pid_tgid,
                    },
                    child_label,
                    edge.cgroup_id,
                    edge.ts_ns,
                )?
            };

            // Update child metadata only when actually changed (zero-alloc on steady-state hits).
            let label_change = if let Some(ref p) = meta.proc_path {
                if self
                    .node_ref(child_id)
                    .is_some_and(|n| n.label.as_str() != p.as_str())
                {
                    let is_shared = self.shared_daemon_procs.contains(p.as_str());
                    let is_pool =
                        !self.immutable_pools.is_empty() && self.matches_immutable_pool(p);
                    Some((p, is_shared, is_pool))
                } else {
                    None
                }
            } else {
                None
            };
            let mut child_alive = false;
            if let Some(child) = self.node_mut(child_id) {
                if let Some((p, is_shared, is_pool)) = label_change {
                    child.label = p.clone();
                    child.is_immutable_pool_node = is_pool;
                    if is_shared {
                        child.is_shared_daemon = true;
                    }
                }
                if let Some(ref bid) = meta.elf_build_id {
                    if child.elf_build_id.as_deref() != Some(bid.as_str()) {
                        child.elf_build_id = Some(bid.clone());
                    }
                }
                if meta.is_shared_daemon || edge.is_shared_daemon() {
                    child.is_shared_daemon = true;
                }
                child_alive = child.alive;
            }

            // Register parent -> child lineage (preventing parent_of cycles on reused PIDs)
            // and pin ancestors while child is alive.
            if parent_id != child_id
                && self
                    .parent_of
                    .get(child_id.0 as usize)
                    .copied()
                    .flatten()
                    .is_none()
                && !self.is_ancestor_in_parent_tree(child_id, parent_id)
            {
                if let Some(parent_slot) = self.parent_of.get_mut(child_id.0 as usize) {
                    *parent_slot = Some(parent_id);
                }
                if child_alive {
                    self.increment_ancestor_descendants(parent_id);
                }
            }

            (parent_id, child_id)
        } else {
            let src_id = if let Some(id) = existing_src_id {
                id
            } else {
                let proc_label = meta
                    .proc_path
                    .clone()
                    .unwrap_or_else(|| format!("pid:{}", edge.tgid()));
                self.create_node(
                    NodeKind::Process {
                        pid_tgid: edge.pid_tgid,
                    },
                    proc_label,
                    edge.cgroup_id,
                    edge.ts_ns,
                )?
            };

            let label_change = if let Some(ref p) = meta.proc_path {
                if self
                    .node_ref(src_id)
                    .is_some_and(|n| n.label.as_str() != p.as_str())
                {
                    let is_shared = self.shared_daemon_procs.contains(p.as_str());
                    let is_pool =
                        !self.immutable_pools.is_empty() && self.matches_immutable_pool(p);
                    Some((p, is_shared, is_pool))
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(src) = self.node_mut(src_id) {
                if let Some((p, is_shared, is_pool)) = label_change {
                    src.label = p.clone();
                    src.is_immutable_pool_node = is_pool;
                    if is_shared {
                        src.is_shared_daemon = true;
                    }
                }
                if let Some(ref bid) = meta.elf_build_id {
                    if src.elf_build_id.as_deref() != Some(bid.as_str()) {
                        src.elf_build_id = Some(bid.clone());
                    }
                }
                if meta.is_shared_daemon || edge.is_shared_daemon() {
                    src.is_shared_daemon = true;
                }
            }

            let dst_id = if let Some(id) = existing_dst_id {
                id
            } else if dst_lookup == src_lookup {
                src_id
            } else {
                let (dst_kind, dst_label) = Self::target_node_kind_and_label(op, edge, meta);
                self.create_node(dst_kind, dst_label, edge.cgroup_id, edge.ts_ns)?
            };

            if let Some(dst) = self.node_mut(dst_id) {
                if !dst.is_protected_sink
                    && (meta.is_protected_sink
                        || meta.sink_uri.as_deref().is_some_and(|uri| {
                            dst.label.as_str() != uri && is_well_known_protected_sink(uri)
                        }))
                {
                    dst.is_protected_sink = true;
                }
            }
            (src_id, dst_id)
        };

        // === ActPlane Monotonic (C, I) Taint Propagation ===
        let (src_c, src_i, src_prev_epoch) = self
            .node_ref(src_id)
            .map_or((0, 0, 0), |n| (n.taint_c, n.taint_i, n.lineage_epoch));
        let (dst_c, dst_i, dst_prev_epoch) = self
            .node_ref(dst_id)
            .map_or((0, 0, 0), |n| (n.taint_c, n.taint_i, n.lineage_epoch));

        let effective_epoch = if edge.lineage_epoch != 0 {
            edge.lineage_epoch
        } else if src_prev_epoch != 0 {
            src_prev_epoch
        } else {
            dst_prev_epoch
        };

        // Monotonic lattice join (bitwise OR): child/target cannot clear parent/subject taint.
        let mut joined_c = src_c | edge.taint_c;
        let mut joined_i = src_i | edge.taint_i;

        // If interacting with an already-tainted non-immutable object (or process lineage),
        // absorb destination taint monotonically without poisoning shared immutable pools (RT-8).
        if is_process_lineage_op || !is_immutable_pool {
            joined_c |= dst_c;
            joined_i |= dst_i;
        }

        let taint_violation = (joined_c != 0 && (joined_i & TAINT_I_UNTRUSTED) != 0)
            || (joined_i & TAINT_I_VIOLATION) != 0;
        if taint_violation {
            joined_i |= TAINT_I_VIOLATION;
            self.taint_violations = self.taint_violations.saturating_add(1);
        }

        // Ancestor-pinning rule: pin untrusted/tainted roots and lineage-establishing roots.
        let should_pin_root = op.is_causal_root_or_critical()
            || taint_violation
            || (joined_i & TAINT_I_UNTRUSTED) != 0
            || joined_c != 0
            || effective_epoch != 0;

        // Update source node state via direct O(1) slot indexing.
        if let Some(src) = self.node_mut(src_id) {
            src.first_seen_ns = src.first_seen_ns.min(edge.ts_ns);
            src.last_seen_ns = src.last_seen_ns.max(edge.ts_ns);
            src.edge_flags |= edge.flags;
            if effective_epoch != 0 && src.lineage_epoch == 0 {
                src.lineage_epoch = effective_epoch;
            }
            if edge.lineage_flags != 0 {
                src.lineage_flags = edge.lineage_flags;
            }
            if !is_process_lineage_op {
                src.taint_c |= joined_c;
                src.taint_i |= joined_i;
            } else {
                src.taint_c |= edge.taint_c;
                src.taint_i |= edge.taint_i;
            }
            if should_pin_root && !src.pinned_ancestor {
                src.pinned_ancestor = true;
                self.pinned_ancestor_count = self.pinned_ancestor_count.saturating_add(1);
            }
        }

        // Update destination node state (skipping global taint write on immutable shared pools per RT-8).
        if let Some(dst) = self.node_mut(dst_id) {
            dst.first_seen_ns = dst.first_seen_ns.min(edge.ts_ns);
            dst.last_seen_ns = dst.last_seen_ns.max(edge.ts_ns);
            dst.edge_flags |= edge.flags;
            if !is_immutable_pool {
                dst.taint_c |= joined_c;
                dst.taint_i |= joined_i;
                if effective_epoch != 0 && dst.lineage_epoch == 0 {
                    dst.lineage_epoch = effective_epoch;
                }
                if edge.lineage_flags != 0 {
                    dst.lineage_flags = edge.lineage_flags;
                }
            }
            if should_pin_root && is_process_lineage_op && !dst.pinned_ancestor {
                dst.pinned_ancestor = true;
                self.pinned_ancestor_count = self.pinned_ancestor_count.saturating_add(1);
            }
        }

        // Index epoch membership for fast O(1) subtree/epoch lookups and exact cleanup on eviction.
        // Fast-skip when endpoints already had `effective_epoch` indexed as their primary epoch.
        if effective_epoch != 0 {
            let need_src = src_prev_epoch != effective_epoch;
            let need_dst =
                !is_immutable_pool && dst_id != src_id && dst_prev_epoch != effective_epoch;
            if need_src || need_dst {
                let epoch_set = self.nodes_by_epoch.entry(effective_epoch).or_default();
                if need_src && epoch_set.insert(src_id) {
                    self.epochs_of_node
                        .entry(src_id)
                        .or_default()
                        .insert(effective_epoch);
                }
                if need_dst && epoch_set.insert(dst_id) {
                    self.epochs_of_node
                        .entry(dst_id)
                        .or_default()
                        .insert(effective_epoch);
                }
            }
        }

        // Create or collapse deduplicated directed edge.
        let dedup_key = EdgeDedupKey::new(src_id, dst_id, edge.op_code, effective_epoch);
        let edge_id = if let Some(&existing_id) = self.edge_dedup.get(&dedup_key) {
            if let Some(existing) = self
                .edges
                .get_mut(existing_id.0 as usize)
                .and_then(Option::as_mut)
            {
                let was_healthy = is_graph_edge_healthy(existing);
                existing.count = existing.count.saturating_add(1);
                existing.first_seen_ns = existing.first_seen_ns.min(edge.ts_ns);
                existing.last_seen_ns = existing.last_seen_ns.max(edge.ts_ns);
                existing.flags |= edge.flags;
                existing.taint_c |= joined_c;
                existing.taint_i |= joined_i;
                let now_healthy = is_graph_edge_healthy(existing);
                if was_healthy && !now_healthy {
                    self.healthy_edge_count = self.healthy_edge_count.saturating_sub(1);
                } else if !was_healthy && now_healthy {
                    self.healthy_edge_count = self.healthy_edge_count.saturating_add(1);
                }
                if is_immutable_pool {
                    if !existing.is_immutable_pool {
                        existing.is_immutable_pool = true;
                        self.immutable_pool_edge_count =
                            self.immutable_pool_edge_count.saturating_add(1);
                    }
                    existing.weight = f64::INFINITY;
                }
                if meta.matches_baseline.is_some() {
                    existing.matches_baseline = meta.matches_baseline;
                }
                if should_pin_root {
                    existing.pinned = true;
                }
            }
            existing_id
        } else {
            let id = if let Some(slot_u32) = self.free_edge_slots.pop() {
                EdgeId(slot_u32)
            } else {
                let slot = self.edges.len();
                let slot_u32 =
                    u32::try_from(slot).map_err(|_| GraphError::ArenaBudgetExhausted {
                        budget_bytes: self.config.max_arena_bytes,
                    })?;
                self.edges.push(None);
                EdgeId(slot_u32)
            };
            let ge = GraphEdge {
                id,
                src: src_id,
                dst: dst_id,
                op_code: edge.op_code,
                flags: edge.flags,
                lineage_epoch: effective_epoch,
                taint_c: joined_c,
                taint_i: joined_i,
                count: 1,
                first_seen_ns: edge.ts_ns,
                last_seen_ns: edge.ts_ns,
                weight: edge_weight,
                is_immutable_pool,
                matches_baseline: meta.matches_baseline,
                pinned: should_pin_root,
            };
            if is_graph_edge_healthy(&ge) {
                self.healthy_edge_count = self.healthy_edge_count.saturating_add(1);
            }
            if ge.is_immutable_pool {
                self.immutable_pool_edge_count = self.immutable_pool_edge_count.saturating_add(1);
            }
            if let Some(entry) = self.edges.get_mut(id.0 as usize) {
                *entry = Some(ge);
            }
            self.live_edge_count = self.live_edge_count.saturating_add(1);
            self.edge_dedup.insert(dedup_key, id);
            if let Some(out) = self.outgoing.get_mut(src_id.0 as usize) {
                out.push(id);
            }
            if let Some(inc) = self.incoming.get_mut(dst_id.0 as usize) {
                inc.push(id);
            }
            id
        };

        Ok(IngestOutcome {
            src_node: src_id,
            dst_node: dst_id,
            edge_id,
            taint_c: joined_c,
            taint_i: joined_i,
            taint_violation,
            ancestor_pinned: should_pin_root,
            evicted_nodes,
        })
    }

    #[inline]
    fn lookup_node_id(&self, key: EndpointLookup<'_>) -> Option<NodeId> {
        match key {
            EndpointLookup::Kernel(KIND_TAG_PROCESS, pid) => {
                self.processes_by_pid.get(&pid).copied()
            }
            EndpointLookup::Kernel(tag, id) => self.nodes_by_kernel_key.get(&(tag, id)).copied(),
            EndpointLookup::ExternalSink(uri) => self.external_sinks_by_uri.get(uri).copied(),
        }
    }

    #[inline]
    fn target_endpoint_lookup<'a>(
        op: CausalOpCode,
        edge: &CausalEdge,
        meta: &'a EdgeEnrichment,
    ) -> EndpointLookup<'a> {
        if let Some(ref uri) = meta.sink_uri {
            return match op {
                CausalOpCode::Open => EndpointLookup::Kernel(KIND_TAG_FILE, edge.obj_id),
                CausalOpCode::Memfd | CausalOpCode::MmapExec => {
                    EndpointLookup::Kernel(KIND_TAG_MEMFD, edge.obj_id)
                }
                CausalOpCode::Bpf => EndpointLookup::Kernel(KIND_TAG_BPF_PROG, edge.obj_id),
                CausalOpCode::Canary => EndpointLookup::Kernel(KIND_TAG_CANARY, edge.obj_id),
                CausalOpCode::Connect | CausalOpCode::Tls if edge.obj_id == 0 => {
                    EndpointLookup::ExternalSink(uri.as_str())
                }
                CausalOpCode::Connect | CausalOpCode::Tls => {
                    EndpointLookup::Kernel(KIND_TAG_SOCKET, edge.obj_id)
                }
                CausalOpCode::Fork | CausalOpCode::Exec => {
                    EndpointLookup::Kernel(KIND_TAG_PROCESS, edge.pid_tgid)
                }
            };
        }

        match op {
            CausalOpCode::Open => EndpointLookup::Kernel(KIND_TAG_FILE, edge.obj_id),
            CausalOpCode::MmapExec | CausalOpCode::Memfd => {
                EndpointLookup::Kernel(KIND_TAG_MEMFD, edge.obj_id)
            }
            CausalOpCode::Connect | CausalOpCode::Tls => {
                EndpointLookup::Kernel(KIND_TAG_SOCKET, edge.obj_id)
            }
            CausalOpCode::Bpf => EndpointLookup::Kernel(KIND_TAG_BPF_PROG, edge.obj_id),
            CausalOpCode::Canary => EndpointLookup::Kernel(KIND_TAG_CANARY, edge.obj_id),
            CausalOpCode::Fork | CausalOpCode::Exec => {
                EndpointLookup::Kernel(KIND_TAG_PROCESS, edge.pid_tgid)
            }
        }
    }

    fn format_default_target_label(op: CausalOpCode, edge: &CausalEdge) -> String {
        match op {
            CausalOpCode::Open => format!("file:ino:{:x}", edge.obj_id),
            CausalOpCode::MmapExec | CausalOpCode::Memfd => format!("memfd:{:x}", edge.obj_id),
            CausalOpCode::Connect | CausalOpCode::Tls => format!("sock:{:x}", edge.obj_id),
            CausalOpCode::Bpf => format!("bpf:{:x}", edge.obj_id),
            CausalOpCode::Canary => format!("canary:{:x}", edge.obj_id),
            CausalOpCode::Fork | CausalOpCode::Exec => format!("pid:{}", edge.tgid()),
        }
    }

    fn matches_immutable_pool(&self, label: &str) -> bool {
        self.immutable_pools
            .iter()
            .any(|pool| crate::matcher::sink_matches_pattern(label, pool))
    }

    fn is_ancestor_in_parent_tree(&self, candidate_ancestor: NodeId, mut curr: NodeId) -> bool {
        let mut visited = SmallVisited::new();
        while visited.insert(curr) {
            if curr == candidate_ancestor {
                return true;
            }
            if let Some(parent) = self.parent_of.get(curr.0 as usize).copied().flatten() {
                curr = parent;
            } else {
                break;
            }
        }
        false
    }

    fn target_node_kind_and_label(
        op: CausalOpCode,
        edge: &CausalEdge,
        meta: &EdgeEnrichment,
    ) -> (NodeKind, String) {
        if let Some(ref uri) = meta.sink_uri {
            let kind = match op {
                CausalOpCode::Open => NodeKind::File {
                    dev_ino: edge.obj_id,
                },
                CausalOpCode::Memfd | CausalOpCode::MmapExec => NodeKind::Memfd {
                    memfd_id: edge.obj_id,
                },
                CausalOpCode::Bpf => NodeKind::BpfProg {
                    prog_id: edge.obj_id,
                },
                CausalOpCode::Canary => NodeKind::Canary {
                    canary_id: edge.obj_id,
                },
                CausalOpCode::Connect | CausalOpCode::Tls if edge.obj_id == 0 => {
                    NodeKind::ExternalSink { uri: uri.clone() }
                }
                CausalOpCode::Connect | CausalOpCode::Tls => NodeKind::Socket {
                    sock_cookie: edge.obj_id,
                },
                CausalOpCode::Fork | CausalOpCode::Exec => NodeKind::Process {
                    pid_tgid: edge.pid_tgid,
                },
            };
            return (kind, uri.clone());
        }

        match op {
            CausalOpCode::Open => (
                NodeKind::File {
                    dev_ino: edge.obj_id,
                },
                format!("file:ino:{:x}", edge.obj_id),
            ),
            CausalOpCode::MmapExec | CausalOpCode::Memfd => (
                NodeKind::Memfd {
                    memfd_id: edge.obj_id,
                },
                format!("memfd:{:x}", edge.obj_id),
            ),
            CausalOpCode::Connect | CausalOpCode::Tls => (
                NodeKind::Socket {
                    sock_cookie: edge.obj_id,
                },
                format!("sock:{:x}", edge.obj_id),
            ),
            CausalOpCode::Bpf => (
                NodeKind::BpfProg {
                    prog_id: edge.obj_id,
                },
                format!("bpf:{:x}", edge.obj_id),
            ),
            CausalOpCode::Canary => (
                NodeKind::Canary {
                    canary_id: edge.obj_id,
                },
                format!("canary:{:x}", edge.obj_id),
            ),
            CausalOpCode::Fork | CausalOpCode::Exec => (
                NodeKind::Process {
                    pid_tgid: edge.pid_tgid,
                },
                format!("pid:{}", edge.tgid()),
            ),
        }
    }

    fn create_node(
        &mut self,
        kind: NodeKind,
        label: String,
        cgroup_id: u64,
        ts_ns: u64,
    ) -> Result<NodeId, GraphError> {
        let id = if let Some(slot_u32) = self.free_node_slots.pop() {
            NodeId(slot_u32)
        } else {
            let slot = self.nodes.len();
            let slot_u32 = u32::try_from(slot).map_err(|_| GraphError::ArenaBudgetExhausted {
                budget_bytes: self.config.max_arena_bytes,
            })?;
            self.nodes.push(None);
            self.outgoing.push(Vec::new());
            self.incoming.push(Vec::new());
            self.parent_of.push(None);
            NodeId(slot_u32)
        };
        let is_shared_daemon = self.shared_daemon_procs.contains(&label);
        let is_protected_sink = is_well_known_protected_sink(&label);
        let is_immutable_pool_node =
            !self.immutable_pools.is_empty() && self.matches_immutable_pool(&label);

        match &kind {
            NodeKind::Process { pid_tgid } => {
                self.processes_by_pid.insert(*pid_tgid, id);
            }
            NodeKind::Socket { sock_cookie } => {
                self.nodes_by_kernel_key
                    .insert((KIND_TAG_SOCKET, *sock_cookie), id);
            }
            NodeKind::File { dev_ino } => {
                self.nodes_by_kernel_key
                    .insert((KIND_TAG_FILE, *dev_ino), id);
            }
            NodeKind::Memfd { memfd_id } => {
                self.nodes_by_kernel_key
                    .insert((KIND_TAG_MEMFD, *memfd_id), id);
            }
            NodeKind::BpfProg { prog_id } => {
                self.nodes_by_kernel_key
                    .insert((KIND_TAG_BPF_PROG, *prog_id), id);
            }
            NodeKind::Canary { canary_id } => {
                self.nodes_by_kernel_key
                    .insert((KIND_TAG_CANARY, *canary_id), id);
            }
            NodeKind::ExternalSink { uri } => {
                self.external_sinks_by_uri
                    .insert(Arc::from(uri.as_str()), id);
            }
        }

        let node = GraphNode {
            id,
            kind,
            label,
            cgroup_id,
            lineage_epoch: 0,
            taint_c: 0,
            taint_i: 0,
            lineage_flags: 0,
            edge_flags: 0,
            elf_build_id: None,
            is_shared_daemon,
            is_protected_sink,
            is_immutable_pool_node,
            pinned_ancestor: false,
            active_descendants: 0,
            alive: true,
            first_seen_ns: ts_ns,
            last_seen_ns: ts_ns,
        };
        self.nodes_by_cgroup
            .entry(cgroup_id)
            .or_default()
            .insert(id);
        if let Some(entry) = self.nodes.get_mut(id.0 as usize) {
            *entry = Some(node);
        }
        self.live_node_count = self.live_node_count.saturating_add(1);
        Ok(id)
    }

    fn increment_ancestor_descendants(&mut self, mut curr: NodeId) {
        let mut visited = SmallVisited::new();
        while visited.insert(curr) {
            if let Some(node) = self.node_mut(curr) {
                node.active_descendants = node.active_descendants.saturating_add(1);
            }
            if let Some(parent) = self.parent_of.get(curr.0 as usize).copied().flatten() {
                curr = parent;
            } else {
                break;
            }
        }
    }

    /// Mark a process as exited, decrementing `active_descendants` up its ancestor chain so
    /// benign completed process trees can be reclaimed safely while pinned roots remain protected.
    pub fn mark_process_exited(&mut self, pid_tgid: u64) {
        let Some(&node_id) = self.processes_by_pid.get(&pid_tgid) else {
            return;
        };
        let was_alive = if let Some(node) = self.node_mut(node_id) {
            let prev = node.alive;
            node.alive = false;
            prev
        } else {
            false
        };
        if !was_alive {
            return;
        }
        let mut visited = SmallVisited::new();
        let mut curr = self.parent_of.get(node_id.0 as usize).copied().flatten();
        while let Some(ancestor) = curr {
            if !visited.insert(ancestor) {
                break;
            }
            if let Some(node) = self.node_mut(ancestor) {
                node.active_descendants = node.active_descendants.saturating_sub(1);
            }
            curr = self.parent_of.get(ancestor.0 as usize).copied().flatten();
        }
    }

    /// Explicitly mark a node as a protected high-value sink (`T` in Airlock min-cut).
    pub fn mark_protected_sink(&mut self, node_id: NodeId) -> Result<(), GraphError> {
        let node = self
            .node_mut(node_id)
            .ok_or(GraphError::UnknownNode(node_id.0))?;
        node.is_protected_sink = true;
        Ok(())
    }

    /// Explicitly pin a node as an eviction-proof causal ancestor.
    pub fn pin_node(&mut self, node_id: NodeId) -> Result<(), GraphError> {
        let node = self
            .node_mut(node_id)
            .ok_or(GraphError::UnknownNode(node_id.0))?;
        if !node.pinned_ancestor {
            node.pinned_ancestor = true;
            self.pinned_ancestor_count = self.pinned_ancestor_count.saturating_add(1);
        }
        Ok(())
    }

    fn enforce_arena_budget_for(
        &mut self,
        new_nodes: usize,
        needed_bytes: usize,
        keep_src: Option<NodeId>,
        keep_dst: Option<NodeId>,
    ) -> Result<usize, GraphError> {
        let fits = |g: &Self| {
            g.live_node_count.saturating_add(new_nodes) <= g.config.max_nodes
                && g.estimated_memory_bytes().saturating_add(needed_bytes)
                    <= g.config.max_arena_bytes
        };
        if fits(self) {
            return Ok(0);
        }
        if new_nodes > self.config.max_nodes || needed_bytes > self.config.max_arena_bytes {
            return Err(GraphError::ArenaBudgetExhausted {
                budget_bytes: self.config.max_arena_bytes,
            });
        }

        // Collect unpinned benign eviction candidates excluding endpoints of the incoming edge.
        let mut candidates: Vec<(u64, NodeId)> = self
            .nodes
            .iter()
            .flatten()
            .filter(|n| {
                !n.is_eviction_protected() && Some(n.id) != keep_src && Some(n.id) != keep_dst
            })
            .map(|n| (n.last_seen_ns, n.id))
            .collect();

        if candidates.is_empty() {
            return Err(GraphError::ArenaBudgetExhausted {
                budget_bytes: self.config.max_arena_bytes,
            });
        }

        // Amortized O(1) batched eviction: partition the `batch_target` oldest candidates via
        // linear-time quickselect (`select_nth_unstable_by_key`), then sort ONLY that evicted
        // prefix for deterministic `(last_seen_ns, id.0)` eviction order.
        let node_deficit = self
            .live_node_count
            .saturating_add(new_nodes)
            .saturating_sub(self.config.max_nodes);
        let byte_deficit = self
            .estimated_memory_bytes()
            .saturating_add(needed_bytes)
            .saturating_sub(self.config.max_arena_bytes);
        let min_nodes_for_bytes = byte_deficit.div_ceil(ESTIMATED_BYTES_PER_NODE);
        let batch_goal = self.config.evict_batch_size.max(1);
        let batch_target = batch_goal
            .max(node_deficit)
            .max(min_nodes_for_bytes)
            .min(candidates.len());

        if batch_target < candidates.len() {
            candidates.select_nth_unstable_by_key(batch_target - 1, |&(ts, id)| (ts, id.0));
        }
        candidates[..batch_target].sort_unstable_by_key(|&(ts, id)| (ts, id.0));

        let mut evicted = 0usize;
        let min_batch = batch_goal.min(batch_target);
        for &(_, node_id) in &candidates[..batch_target] {
            self.remove_node_and_incident_edges(node_id);
            evicted += 1;
            if evicted >= min_batch && fits(self) {
                break;
            }
        }
        if !fits(self) && batch_target < candidates.len() {
            let rest = &mut candidates[batch_target..];
            rest.sort_unstable_by_key(|&(ts, id)| (ts, id.0));
            for &(_, node_id) in rest.iter() {
                self.remove_node_and_incident_edges(node_id);
                evicted += 1;
                if fits(self) {
                    break;
                }
            }
        }
        self.evicted_node_count = self.evicted_node_count.saturating_add(evicted as u64);

        if !fits(self) {
            return Err(GraphError::ArenaBudgetExhausted {
                budget_bytes: self.config.max_arena_bytes,
            });
        }
        Ok(evicted)
    }

    fn remove_node_and_incident_edges(&mut self, node_id: NodeId) {
        let slot = node_id.0 as usize;
        let Some(node) = self.nodes.get_mut(slot).and_then(Option::take) else {
            return;
        };
        self.live_node_count = self.live_node_count.saturating_sub(1);
        if node.pinned_ancestor {
            self.pinned_ancestor_count = self.pinned_ancestor_count.saturating_sub(1);
        }
        match &node.kind {
            NodeKind::Process { pid_tgid } => {
                self.processes_by_pid.remove(pid_tgid);
            }
            NodeKind::Socket { sock_cookie } => {
                self.nodes_by_kernel_key
                    .remove(&(KIND_TAG_SOCKET, *sock_cookie));
            }
            NodeKind::File { dev_ino } => {
                self.nodes_by_kernel_key.remove(&(KIND_TAG_FILE, *dev_ino));
            }
            NodeKind::Memfd { memfd_id } => {
                self.nodes_by_kernel_key
                    .remove(&(KIND_TAG_MEMFD, *memfd_id));
            }
            NodeKind::BpfProg { prog_id } => {
                self.nodes_by_kernel_key
                    .remove(&(KIND_TAG_BPF_PROG, *prog_id));
            }
            NodeKind::Canary { canary_id } => {
                self.nodes_by_kernel_key
                    .remove(&(KIND_TAG_CANARY, *canary_id));
            }
            NodeKind::ExternalSink { uri } => {
                self.external_sinks_by_uri.remove(uri.as_str());
            }
        }
        if let Some(parent) = self.parent_of.get_mut(slot).and_then(Option::take) {
            if node.alive {
                let mut visited = SmallVisited::new();
                let mut curr = Some(parent);
                while let Some(ancestor) = curr {
                    if !visited.insert(ancestor) {
                        break;
                    }
                    if let Some(anc) = self.node_mut(ancestor) {
                        anc.active_descendants = anc.active_descendants.saturating_sub(1);
                    }
                    curr = self.parent_of.get(ancestor.0 as usize).copied().flatten();
                }
            }
        }
        if let Some(set) = self.nodes_by_cgroup.get_mut(&node.cgroup_id) {
            set.remove(&node_id);
            if set.is_empty() {
                self.nodes_by_cgroup.remove(&node.cgroup_id);
            }
        }
        if let Some(epochs) = self.epochs_of_node.remove(&node_id) {
            for ep in epochs {
                if let Some(set) = self.nodes_by_epoch.get_mut(&ep) {
                    set.remove(&node_id);
                    if set.is_empty() {
                        self.nodes_by_epoch.remove(&ep);
                    }
                }
            }
        }
        if node.lineage_epoch != 0 {
            if let Some(set) = self.nodes_by_epoch.get_mut(&node.lineage_epoch) {
                set.remove(&node_id);
                if set.is_empty() {
                    self.nodes_by_epoch.remove(&node.lineage_epoch);
                }
            }
        }

        let out_edges = self
            .outgoing
            .get_mut(slot)
            .map(core::mem::take)
            .unwrap_or_default();
        let in_edges = self
            .incoming
            .get_mut(slot)
            .map(core::mem::take)
            .unwrap_or_default();

        for edge_id in out_edges {
            let e_slot = edge_id.0 as usize;
            if let Some(edge) = self.edges.get_mut(e_slot).and_then(Option::take) {
                self.live_edge_count = self.live_edge_count.saturating_sub(1);
                self.free_edge_slots.push(edge_id.0);
                if is_graph_edge_healthy(&edge) {
                    self.healthy_edge_count = self.healthy_edge_count.saturating_sub(1);
                }
                if edge.is_immutable_pool {
                    self.immutable_pool_edge_count =
                        self.immutable_pool_edge_count.saturating_sub(1);
                }
                self.edge_dedup.remove(&EdgeDedupKey::new(
                    edge.src,
                    edge.dst,
                    edge.op_code,
                    edge.lineage_epoch,
                ));
                if edge.dst != node_id {
                    let dst_slot = edge.dst.0 as usize;
                    if let Some(inc) = self.incoming.get_mut(dst_slot) {
                        inc.retain(|&e| e != edge_id);
                    }
                    if let Some(parent_slot) = self
                        .parent_of
                        .get_mut(dst_slot)
                        .filter(|p| **p == Some(node_id))
                    {
                        *parent_slot = None;
                    }
                }
            }
        }

        for edge_id in in_edges {
            let e_slot = edge_id.0 as usize;
            if let Some(edge) = self.edges.get_mut(e_slot).and_then(Option::take) {
                self.live_edge_count = self.live_edge_count.saturating_sub(1);
                self.free_edge_slots.push(edge_id.0);
                if is_graph_edge_healthy(&edge) {
                    self.healthy_edge_count = self.healthy_edge_count.saturating_sub(1);
                }
                if edge.is_immutable_pool {
                    self.immutable_pool_edge_count =
                        self.immutable_pool_edge_count.saturating_sub(1);
                }
                self.edge_dedup.remove(&EdgeDedupKey::new(
                    edge.src,
                    edge.dst,
                    edge.op_code,
                    edge.lineage_epoch,
                ));
                if edge.src != node_id {
                    if let Some(out) = self.outgoing.get_mut(edge.src.0 as usize) {
                        out.retain(|&e| e != edge_id);
                    }
                }
            }
        }

        self.free_node_slots.push(node_id.0);
    }

    // === Query & Traversal APIs for `bh-mincut`, `bh-sniffer`, `bh-forensics`, `bh-kev` ===

    /// Fetch a node by ID.
    #[must_use]
    pub fn node(&self, id: NodeId) -> Option<&GraphNode> {
        self.node_ref(id)
    }

    /// Fetch an edge by ID.
    #[must_use]
    pub fn edge(&self, id: EdgeId) -> Option<&GraphEdge> {
        self.edge_ref(id)
    }

    /// Iterate over all resident nodes.
    pub fn nodes(&self) -> impl Iterator<Item = &GraphNode> {
        self.nodes.iter().filter_map(Option::as_ref)
    }

    /// Iterate over all resident edges.
    pub fn edges(&self) -> impl Iterator<Item = &GraphEdge> {
        self.edges.iter().filter_map(Option::as_ref)
    }

    /// Look up a process node ID by kernel `pid_tgid`.
    #[must_use]
    pub fn process_node_id(&self, pid_tgid: u64) -> Option<NodeId> {
        self.processes_by_pid.get(&pid_tgid).copied()
    }

    /// Look up a process node by kernel `pid_tgid`.
    #[must_use]
    pub fn process_node(&self, pid_tgid: u64) -> Option<&GraphNode> {
        self.process_node_id(pid_tgid).and_then(|id| self.node(id))
    }

    /// Iterate over outgoing directed edges from `node_id` without allocating.
    pub fn outgoing_edges_iter(&self, node_id: NodeId) -> impl Iterator<Item = &GraphEdge> {
        let ids = self
            .outgoing
            .get(node_id.0 as usize)
            .map_or(&[][..], Vec::as_slice);
        ids.iter().filter_map(|&id| self.edge_ref(id))
    }

    /// Iterate over incoming directed edges into `node_id` without allocating.
    pub fn incoming_edges_iter(&self, node_id: NodeId) -> impl Iterator<Item = &GraphEdge> {
        let ids = self
            .incoming
            .get(node_id.0 as usize)
            .map_or(&[][..], Vec::as_slice);
        ids.iter().filter_map(|&id| self.edge_ref(id))
    }

    /// Return outgoing directed edges from `node_id`.
    #[must_use]
    pub fn outgoing_edges(&self, node_id: NodeId) -> Vec<&GraphEdge> {
        self.outgoing_edges_iter(node_id).collect()
    }

    /// Return incoming directed edges into `node_id`.
    #[must_use]
    pub fn incoming_edges(&self, node_id: NodeId) -> Vec<&GraphEdge> {
        self.incoming_edges_iter(node_id).collect()
    }

    /// Return all nodes associated with a specific `X-Caplock-Lineage` `epoch_prefix`.
    #[must_use]
    pub fn nodes_for_epoch(&self, lineage_epoch: u64) -> Vec<NodeId> {
        let mut out: Vec<NodeId> = self
            .nodes_by_epoch
            .get(&lineage_epoch)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();
        out.sort_unstable();
        out
    }

    /// Return all nodes belonging to a specific container/pod `cgroup_id`.
    #[must_use]
    pub fn nodes_for_cgroup(&self, cgroup_id: u64) -> Vec<NodeId> {
        let mut out: Vec<NodeId> = self
            .nodes_by_cgroup
            .get(&cgroup_id)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();
        out.sort_unstable();
        out
    }

    /// Return all protected high-value sink node IDs (`T` in Airlock min-cut).
    #[must_use]
    pub fn protected_sinks(&self) -> Vec<NodeId> {
        let mut out: Vec<NodeId> = self
            .nodes
            .iter()
            .flatten()
            .filter(|n| n.is_protected_sink)
            .map(|n| n.id)
            .collect();
        out.sort_unstable();
        out
    }

    /// Return all declared multi-tenant shared daemon node IDs.
    #[must_use]
    pub fn shared_daemon_nodes(&self) -> Vec<NodeId> {
        let mut out: Vec<NodeId> = self
            .nodes
            .iter()
            .flatten()
            .filter(|n| n.is_shared_daemon)
            .map(|n| n.id)
            .collect();
        out.sort_unstable();
        out
    }

    /// Traverse upstream causal ancestors of `start` via BFS over incoming edges.
    #[must_use]
    pub fn ancestors_of(&self, start: NodeId) -> Vec<NodeId> {
        let mut visited = SmallVisited::new();
        let mut queue = VecDeque::new();
        let mut result = Vec::new();
        visited.insert(start);
        queue.push_back(start);

        while let Some(curr) = queue.pop_front() {
            for edge in self.incoming_edges_iter(curr) {
                if visited.insert(edge.src) {
                    result.push(edge.src);
                    queue.push_back(edge.src);
                }
            }
        }
        result
    }

    /// Traverse downstream causal descendants of `start` via BFS over outgoing edges.
    #[must_use]
    pub fn descendants_of(&self, start: NodeId) -> Vec<NodeId> {
        let mut visited = SmallVisited::new();
        let mut queue = VecDeque::new();
        let mut result = Vec::new();
        visited.insert(start);
        queue.push_back(start);

        while let Some(curr) = queue.pop_front() {
            for edge in self.outgoing_edges_iter(curr) {
                if visited.insert(edge.dst) {
                    result.push(edge.dst);
                    queue.push_back(edge.dst);
                }
            }
        }
        result
    }

    /// Returns `true` if there is a directed causal path from `src` to `dst` (early-exit BFS).
    #[must_use]
    pub fn has_path(&self, src: NodeId, dst: NodeId) -> bool {
        if self.node_ref(src).is_none() || self.node_ref(dst).is_none() {
            return false;
        }
        if src == dst {
            return true;
        }
        let mut visited = SmallVisited::new();
        let mut queue = VecDeque::new();
        visited.insert(src);
        queue.push_back(src);

        while let Some(curr) = queue.pop_front() {
            for edge in self.outgoing_edges_iter(curr) {
                if edge.dst == dst {
                    return true;
                }
                if visited.insert(edge.dst) {
                    queue.push_back(edge.dst);
                }
            }
        }
        false
    }

    /// Extract a self-contained OCSF [`CausalSubgraph`] rooted at `seed_nodes` (including all
    /// upstream pinned ancestors and downstream causal descendants) for DFIR, SIEM, or EU CRA export.
    #[must_use]
    pub fn extract_subgraph(&self, seed_nodes: &[NodeId], node_spiffe_id: &str) -> CausalSubgraph {
        let mut selected: BTreeSet<NodeId> = BTreeSet::new();
        for &seed in seed_nodes {
            if self.node_ref(seed).is_some() {
                selected.insert(seed);
                for a in self.ancestors_of(seed) {
                    selected.insert(a);
                }
                for d in self.descendants_of(seed) {
                    selected.insert(d);
                }
            }
        }

        let mut window_start_ms = u64::MAX;
        let mut window_end_ms = 0u64;
        let mut root_pids = BTreeSet::new();
        let mut epochs = BTreeSet::new();
        let mut subgraph_nodes = Vec::with_capacity(selected.len());
        let mut ancestor_pinned_count = 0u64;

        for &nid in &selected {
            if let Some(n) = self.node_ref(nid) {
                let first_ms = n.first_seen_ns / 1_000_000;
                let last_ms = n.last_seen_ns / 1_000_000;
                window_start_ms = window_start_ms.min(first_ms);
                window_end_ms = window_end_ms.max(last_ms);
                if n.pinned_ancestor {
                    ancestor_pinned_count = ancestor_pinned_count.saturating_add(1);
                    if let NodeKind::Process { pid_tgid } = n.kind {
                        root_pids.insert(pid_tgid >> 32);
                    }
                }
                if n.lineage_epoch != 0 {
                    epochs.insert(format!("{:016x}", n.lineage_epoch));
                }
                subgraph_nodes.push(CausalSubgraphNode {
                    node_id: n.id.0,
                    kind: n.kind.as_ocsf_kind().to_owned(),
                    label: n.label.clone(),
                    cgroup_id: n.cgroup_id,
                    epoch_prefix: format!("{:016x}", n.lineage_epoch),
                    taint_c: n.taint_c,
                    taint_i: n.taint_i,
                    pinned_ancestor: n.pinned_ancestor,
                    is_shared_daemon: n.is_shared_daemon,
                    is_protected_sink: n.is_protected_sink,
                });
            }
        }

        let mut subgraph_edges = Vec::new();
        let mut raw_events = 0u64;
        for &nid in &selected {
            for edge in self.outgoing_edges_iter(nid) {
                if selected.contains(&edge.dst) {
                    raw_events = raw_events.saturating_add(edge.count);
                    let first_ms = edge.first_seen_ns / 1_000_000;
                    let last_ms = edge.last_seen_ns / 1_000_000;
                    window_start_ms = window_start_ms.min(first_ms);
                    window_end_ms = window_end_ms.max(last_ms);
                    let op_label = CausalOpCode::try_from(edge.op_code)
                        .map_or("UNKNOWN", CausalOpCode::as_str)
                        .to_owned();
                    subgraph_edges.push(CausalSubgraphEdge {
                        src_node_id: edge.src.0,
                        dst_node_id: edge.dst.0,
                        op: op_label,
                        count: edge.count,
                        taint_c: edge.taint_c,
                        taint_i: edge.taint_i,
                        first_seen_ms: first_ms,
                        last_seen_ms: last_ms,
                        matches_baseline: edge.matches_baseline,
                        ancestor_pinned: edge.pinned,
                    });
                }
            }
        }
        subgraph_edges.sort_by(|a, b| {
            (
                a.src_node_id,
                a.dst_node_id,
                a.first_seen_ms,
                a.last_seen_ms,
                a.op.as_str(),
                a.taint_c,
                a.taint_i,
            )
                .cmp(&(
                    b.src_node_id,
                    b.dst_node_id,
                    b.first_seen_ms,
                    b.last_seen_ms,
                    b.op.as_str(),
                    b.taint_c,
                    b.taint_i,
                ))
        });

        if window_start_ms == u64::MAX {
            window_start_ms = 0;
        }
        let emitted = subgraph_edges.len() as u64;
        let compression_ratio = if raw_events == 0 {
            0.0
        } else {
            (1.0 - (emitted as f64 / raw_events as f64)).clamp(0.0, 1.0)
        };

        CausalSubgraph {
            subgraph_id: Uuid::now_v7().to_string(),
            node_spiffe_id: node_spiffe_id.to_owned(),
            window_start_ms,
            window_end_ms,
            root_pids: root_pids.into_iter().collect(),
            lineage_epochs: epochs.into_iter().collect(),
            nodes: subgraph_nodes,
            edges: subgraph_edges,
            raw_events_ingested: raw_events,
            compressed_edges_emitted: emitted,
            compression_ratio,
            ancestor_pinned_count,
            sig: None,
        }
    }

    /// Return current operational statistics snapshot of the causal DAG in O(1) time.
    #[must_use]
    pub fn stats(&self) -> GraphStats {
        GraphStats {
            node_count: self.live_node_count,
            edge_count: self.live_edge_count,
            raw_events_ingested: self.raw_events_ingested,
            pinned_ancestor_count: self.pinned_ancestor_count,
            evicted_node_count: self.evicted_node_count,
            taint_violations: self.taint_violations,
            estimated_memory_bytes: self.estimated_memory_bytes(),
            healthy_edge_count: self.healthy_edge_count,
            immutable_pool_edge_count: self.immutable_pool_edge_count,
        }
    }
}

impl Default for CausalGraph {
    fn default() -> Self {
        Self::new(GraphConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use bulkhead_protocol::{
        ExpectedServiceEdge, SharedDaemonProfile, TAINT_C_PII, TAINT_I_ROOT, TAINT_I_SIGNED,
    };

    use super::*;

    fn pt(pid: u32) -> u64 {
        (u64::from(pid) << 32) | u64::from(pid)
    }

    fn fork_edge(parent: u32, child: u32, ts_ns: u64, cgroup_id: u64) -> CausalEdge {
        CausalEdge {
            ts_ns,
            cgroup_id,
            pid_tgid: pt(child),
            parent_pid_tgid: pt(parent),
            obj_id: 0,
            lineage_epoch: 0,
            taint_c: 0,
            taint_i: TAINT_I_ROOT,
            op_code: CausalOpCode::Fork.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        }
    }

    fn open_edge(
        pid: u32,
        obj_id: u64,
        ts_ns: u64,
        cgroup_id: u64,
        lineage_epoch: u64,
    ) -> CausalEdge {
        CausalEdge {
            ts_ns,
            cgroup_id,
            pid_tgid: pt(pid),
            parent_pid_tgid: 0,
            obj_id,
            lineage_epoch,
            taint_c: 0,
            taint_i: TAINT_I_SIGNED,
            op_code: CausalOpCode::Open.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        }
    }

    #[test]
    fn cyclic_graphs_self_loops_duplicates_and_disconnected_components() {
        let mut graph = CausalGraph::default();

        // 1. Self-loop A -> A (parent_pid_tgid == pid_tgid)
        let sl = graph
            .ingest_edge(&fork_edge(10, 10, 1_000, 1))
            .expect("self-loop");
        assert_eq!(sl.src_node, sl.dst_node);
        assert!(graph.ancestors_of(sl.src_node).is_empty());
        assert!(graph.descendants_of(sl.src_node).is_empty());
        assert!(graph.has_path(sl.src_node, sl.src_node));
        assert!(!graph.has_path(NodeId(999_999), NodeId(999_999)));

        // 2. 2-node cycle (20 -> 21 -> 20) & 3-node cycle (30 -> 31 -> 32 -> 30)
        let ab = graph
            .ingest_edge(&fork_edge(20, 21, 2_000, 1))
            .expect("20->21");
        let _ba = graph
            .ingest_edge(&fork_edge(21, 20, 2_100, 1))
            .expect("21->20");
        assert!(graph.has_path(ab.src_node, ab.dst_node));
        assert!(graph.has_path(ab.dst_node, ab.src_node));
        assert_eq!(graph.ancestors_of(ab.src_node), vec![ab.dst_node]);
        assert_eq!(graph.descendants_of(ab.src_node), vec![ab.dst_node]);
        // parent_of must remain acyclic so active_descendants is uncorrupted
        assert_eq!(graph.node(ab.src_node).expect("20").active_descendants, 1);
        assert_eq!(graph.node(ab.dst_node).expect("21").active_descendants, 0);

        let c1 = graph
            .ingest_edge(&fork_edge(30, 31, 3_000, 2))
            .expect("30->31");
        let c2 = graph
            .ingest_edge(&fork_edge(31, 32, 3_100, 2))
            .expect("31->32");
        let _c3 = graph
            .ingest_edge(&fork_edge(32, 30, 3_200, 2))
            .expect("32->30");
        assert!(graph.has_path(c1.src_node, c2.dst_node));
        assert!(graph.has_path(c2.dst_node, c1.src_node));
        assert_eq!(graph.node(c1.src_node).expect("30").active_descendants, 2);
        assert_eq!(graph.node(c1.dst_node).expect("31").active_descendants, 1);
        assert_eq!(graph.node(c2.dst_node).expect("32").active_descendants, 0);
        graph.mark_process_exited(pt(32));
        assert_eq!(graph.node(c1.src_node).expect("30").active_descendants, 1);
        assert_eq!(graph.node(c1.dst_node).expect("31").active_descendants, 0);
        // Double exit is a safe idempotent no-op
        graph.mark_process_exited(pt(32));
        assert_eq!(graph.node(c1.src_node).expect("30").active_descendants, 1);

        // 3. Disconnected components stay isolated
        assert!(!graph.has_path(ab.src_node, c1.src_node));
        assert!(!graph.has_path(c1.src_node, ab.src_node));
        let sg_cycle = graph.extract_subgraph(&[c1.src_node], "spiffe://node");
        assert_eq!(sg_cycle.nodes.len(), 3);
        assert_eq!(sg_cycle.edges.len(), 3);

        // 4. Duplicate edges collapse with min first_seen_ns and max last_seen_ns
        let d1 = graph
            .ingest_edge(&open_edge(40, 500, 10_000, 3, 0))
            .expect("dup1");
        let d2 = graph
            .ingest_edge(&open_edge(40, 500, 5_000, 3, 0)) // out-of-order earlier timestamp
            .expect("dup2");
        let d3 = graph
            .ingest_edge(&open_edge(40, 500, 20_000, 3, 0))
            .expect("dup3");
        assert_eq!(d1.edge_id, d2.edge_id);
        assert_eq!(d2.edge_id, d3.edge_id);
        let dedup_edge = graph.edge(d1.edge_id).expect("edge");
        assert_eq!(dedup_edge.count, 3);
        assert_eq!(dedup_edge.first_seen_ns, 5_000);
        assert_eq!(dedup_edge.last_seen_ns, 20_000);

        // Unknown node errors
        assert!(matches!(
            graph.mark_protected_sink(NodeId(999_999)),
            Err(GraphError::UnknownNode(999_999))
        ));
        assert!(matches!(
            graph.pin_node(NodeId(999_999)),
            Err(GraphError::UnknownNode(999_999))
        ));
    }

    #[test]
    fn weight_validation_zero_neg_zero_negative_nan_and_infinities() {
        let mut graph = CausalGraph::default();
        let edge = open_edge(100, 1, 1_000, 1, 0);

        // Reject NaN, negative finite, and -Infinity without mutating graph state
        for bad_w in [f64::NAN, -0.0001, -1.0, f64::NEG_INFINITY] {
            let err = graph
                .ingest_edge_with_meta(
                    &edge,
                    &EdgeEnrichment {
                        weight_override: Some(bad_w),
                        ..Default::default()
                    },
                )
                .expect_err("invalid weight must error");
            assert!(matches!(err, GraphError::InvalidEdge(_)));
            assert_eq!(graph.stats().raw_events_ingested, 0);
            assert_eq!(graph.stats().node_count, 0);
        }

        // Invalid default_edge_weight in GraphConfig also rejected cleanly
        for bad_def in [f64::NAN, -5.0, f64::NEG_INFINITY] {
            let mut bad_cfg_graph = CausalGraph::new(GraphConfig {
                default_edge_weight: bad_def,
                ..Default::default()
            });
            assert!(matches!(
                bad_cfg_graph.ingest_edge(&edge),
                Err(GraphError::InvalidEdge(_))
            ));
            assert_eq!(bad_cfg_graph.stats().node_count, 0);
        }

        // 0.0 and -0.0 safely normalized to strictly positive f64::MIN_POSITIVE
        let o_zero = graph
            .ingest_edge_with_meta(
                &open_edge(100, 2, 1_000, 1, 0),
                &EdgeEnrichment {
                    weight_override: Some(0.0),
                    ..Default::default()
                },
            )
            .expect("0.0 weight");
        let w_zero = graph.edge(o_zero.edge_id).expect("edge").weight;
        assert_eq!(w_zero, f64::MIN_POSITIVE);
        assert!(w_zero.is_finite() && w_zero > 0.0 && !w_zero.is_sign_negative());

        let o_neg_zero = graph
            .ingest_edge_with_meta(
                &open_edge(100, 3, 2_000, 1, 0),
                &EdgeEnrichment {
                    weight_override: Some(-0.0),
                    ..Default::default()
                },
            )
            .expect("-0.0 weight");
        let w_neg_zero = graph.edge(o_neg_zero.edge_id).expect("edge").weight;
        assert_eq!(w_neg_zero, f64::MIN_POSITIVE);
        assert!(w_neg_zero.is_finite() && w_neg_zero > 0.0 && !w_neg_zero.is_sign_negative());

        // +f64::INFINITY accepted cleanly
        let o_inf = graph
            .ingest_edge_with_meta(
                &open_edge(100, 4, 3_000, 1, 0),
                &EdgeEnrichment {
                    weight_override: Some(f64::INFINITY),
                    ..Default::default()
                },
            )
            .expect("+inf weight");
        let w_inf = graph.edge(o_inf.edge_id).expect("edge").weight;
        assert!(w_inf.is_infinite() && w_inf.is_sign_positive());

        // Wildcard immutable pool and allow_sinks in apply_bundle_handoff (+ traversal rejection)
        let o_pool = graph
            .ingest_edge_with_meta(
                &open_edge(101, 5, 4_000, 1, 0),
                &EdgeEnrichment {
                    proc_path: Some("/app/svc".to_owned()),
                    sink_uri: Some("tcp://postgres-primary:5432".to_owned()),
                    ..Default::default()
                },
            )
            .expect("pool edge");
        let o_trav = graph
            .ingest_edge_with_meta(
                &open_edge(101, 6, 4_100, 1, 0),
                &EdgeEnrichment {
                    proc_path: Some("/app/svc".to_owned()),
                    sink_uri: Some("file:/etc/app/../../etc/shadow".to_owned()),
                    ..Default::default()
                },
            )
            .expect("traversal edge");
        let o_ok_wild = graph
            .ingest_edge_with_meta(
                &open_edge(101, 7, 4_200, 1, 0),
                &EdgeEnrichment {
                    proc_path: Some("/app/svc".to_owned()),
                    sink_uri: Some("file:/etc/app/cfg.yaml".to_owned()),
                    ..Default::default()
                },
            )
            .expect("wildcard edge");
        graph.apply_bundle_handoff(&BulkheadHandoff {
            elf_build_ids: vec![],
            shared_daemon_profile: SharedDaemonProfile {
                is_multitenant: true,
                immutable_pools: vec!["tcp://postgres-*".to_owned()],
            },
            expected_service_edges: vec![ExpectedServiceEdge {
                proc: "/app/svc".to_owned(),
                allow_sinks: vec!["file:/etc/app/*".to_owned()],
            }],
            kev_symbol_map: vec![],
            symbol_digest_map_oci: None,
        });
        assert!(graph.edge(o_pool.edge_id).expect("pool").is_immutable_pool);
        assert!(graph
            .edge(o_pool.edge_id)
            .expect("pool")
            .weight
            .is_infinite());
        assert_eq!(
            graph.edge(o_ok_wild.edge_id).expect("ok").matches_baseline,
            Some(true)
        );
        // Traversal path must NOT match `file:/etc/app/*`!
        assert_eq!(
            graph.edge(o_trav.edge_id).expect("trav").matches_baseline,
            None
        );
    }

    #[test]
    fn arena_eviction_strict_bounds_pinned_preservation_and_cgroup_reentry() {
        // Default arena cap matches <= 80 MB architectural guardrail
        assert_eq!(GraphConfig::default().max_arena_bytes, 80 * 1024 * 1024);

        let cfg = GraphConfig {
            max_arena_bytes: 10 * ESTIMATED_BYTES_PER_NODE + 6 * ESTIMATED_BYTES_PER_EDGE,
            max_nodes: 10,
            evict_batch_size: 1, // deliberately tiny to test strict multi-node eviction
            default_edge_weight: 1.0,
        };
        let mut graph = CausalGraph::new(cfg.clone());

        // 1. Pinned untrusted root (2 nodes + 1 edge)
        let pinned = graph
            .ingest_edge(&CausalEdge {
                ts_ns: 1_000,
                cgroup_id: 1,
                pid_tgid: pt(20),
                parent_pid_tgid: pt(10),
                obj_id: 0,
                lineage_epoch: 0x1111,
                taint_c: TAINT_C_PII,
                taint_i: TAINT_I_UNTRUSTED,
                op_code: CausalOpCode::Fork.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            })
            .expect("pinned root");

        // 2. Ephemeral cgroup 500 enters with benign unpinned nodes
        let cg500 = graph
            .ingest_edge(&open_edge(500, 500, 2_000, 500, 0))
            .expect("cg500");
        assert_eq!(graph.nodes_for_cgroup(500).len(), 2);

        // 3. Multi-epoch unpinned destination node (touched under epoch 0xAAA1 then 0xAAA2)
        let _ep1 = graph
            .ingest_edge(&open_edge(600, 999, 2_500, 600, 0xAAA1))
            .expect("ep1");
        let ep2 = graph
            .ingest_edge(&open_edge(600, 999, 2_600, 600, 0xAAA2))
            .expect("ep2");
        let shared_file_node = ep2.dst_node;
        assert!(graph.nodes_for_epoch(0xAAA1).contains(&shared_file_node));
        assert!(graph.nodes_for_epoch(0xAAA2).contains(&shared_file_node));

        // 4. Heavy flood of benign opens in other cgroups forces complete eviction of cg500 & shared_file_node
        for i in 1..=25u64 {
            graph
                .ingest_edge(&open_edge(
                    1000 + i as u32,
                    10_000 + i,
                    5_000 + i * 100,
                    700 + i,
                    0,
                ))
                .expect("benign flood");
            // Strict invariants MUST hold after EVERY single ingestion
            assert!(graph.stats().node_count <= cfg.max_nodes);
            assert!(graph.estimated_memory_bytes() <= cfg.max_arena_bytes);
        }

        // Pinned root & descendant survived heavy eviction intact!
        assert!(graph.node(pinned.src_node).is_some());
        assert!(graph.node(pinned.dst_node).is_some());

        // Cgroup 500 was completely evicted AND leaked empty map entry was removed!
        // Note: dense slot-arena reuses freed slot IDs, so verify by kernel key & cgroup ownership.
        assert!(graph.process_node(pt(500)).is_none());
        assert!(graph
            .node(cg500.src_node)
            .is_none_or(|n| n.cgroup_id != 500));
        assert!(graph.nodes_for_cgroup(500).is_empty());
        assert!(!graph.nodes_by_cgroup.contains_key(&500));

        // Multi-epoch dst node eviction left ZERO dangling NodeIds in nodes_by_epoch!
        assert!(!graph
            .nodes_by_kernel_key
            .contains_key(&(KIND_TAG_FILE, 999)));
        assert!(graph
            .node(shared_file_node)
            .is_none_or(|n| n.kind != NodeKind::File { dev_ino: 999 }));
        assert!(!graph.nodes_for_epoch(0xAAA1).contains(&shared_file_node));
        assert!(!graph.nodes_for_epoch(0xAAA2).contains(&shared_file_node));
        assert!(!graph.epochs_of_node.contains_key(&shared_file_node));

        // Cgroup 500 re-entry works cleanly after eviction!
        let reentry = graph
            .ingest_edge(&open_edge(501, 501, 50_000, 500, 0))
            .expect("cg500 reentry");
        assert_eq!(graph.nodes_for_cgroup(500).len(), 2);
        assert!(graph.node(reentry.src_node).is_some());
        assert!(graph.node(reentry.dst_node).is_some());

        // 5. All-pinned budget exhaustion: new node fails with ArenaBudgetExhausted,
        //    yet updating an existing deduplicated edge between resident pinned nodes SUCCEEDS!
        let mut tiny = CausalGraph::new(GraphConfig {
            max_arena_bytes: 2 * ESTIMATED_BYTES_PER_NODE + ESTIMATED_BYTES_PER_EDGE,
            max_nodes: 2,
            evict_batch_size: 2,
            default_edge_weight: 1.0,
        });
        let p_edge = fork_edge(1, 2, 100, 1);
        let first = tiny.ingest_edge(&p_edge).expect("fits 2 pinned nodes");
        // Updating the exact same deduplicated edge succeeds without ArenaBudgetExhausted
        let second = tiny
            .ingest_edge(&p_edge)
            .expect("update existing pinned edge");
        assert_eq!(first.edge_id, second.edge_id);
        assert_eq!(tiny.edge(first.edge_id).expect("edge").count, 2);
        // Adding a 3rd new node fails cleanly with ArenaBudgetExhausted
        assert!(matches!(
            tiny.ingest_edge(&fork_edge(2, 3, 200, 1)),
            Err(GraphError::ArenaBudgetExhausted { .. })
        ));
        assert_eq!(tiny.stats().node_count, 2);
    }

    fn assert_o1_stats_exact_parity(graph: &CausalGraph) {
        let stats = graph.stats();
        let expected_pinned = graph.nodes().filter(|n| n.pinned_ancestor).count();
        let expected_healthy = graph.edges().filter(|e| is_graph_edge_healthy(e)).count();
        let expected_immutable = graph.edges().filter(|e| e.is_immutable_pool).count();
        assert_eq!(
            stats.pinned_ancestor_count, expected_pinned,
            "O(1) pinned_ancestor_count diverged from full scan"
        );
        assert_eq!(
            stats.healthy_edge_count, expected_healthy,
            "O(1) healthy_edge_count diverged from full scan"
        );
        assert_eq!(
            stats.immutable_pool_edge_count, expected_immutable,
            "O(1) immutable_pool_edge_count diverged from full scan"
        );
    }

    #[test]
    fn arena_scale_50k_edges_memory_bound_pinned_survival_and_o1_stats_parity() {
        // Tight arena budget (~1 MB) under 50,000 ingested edges: forces hundreds of batched
        // evictions while preserving 100% of pinned causal roots and exact O(1) stats parity!
        let cfg = GraphConfig {
            max_arena_bytes: 1024 * 1024,
            max_nodes: 2_048,
            evict_batch_size: 64,
            default_edge_weight: 1.0,
        };
        let mut graph = CausalGraph::new(cfg.clone());
        graph.add_immutable_pool("tcp://postgres-ledger:*");

        // Plant 32 ancestor-pinned causal roots + immutable pool edges that MUST survive all 50k edges.
        let mut pinned_roots = Vec::with_capacity(32);
        for r in 0..32u32 {
            let root = graph
                .ingest_edge_with_meta(
                    &CausalEdge {
                        ts_ns: 1_000 + u64::from(r),
                        cgroup_id: 10,
                        pid_tgid: pt(100 + r),
                        parent_pid_tgid: pt(50 + r),
                        obj_id: 0,
                        lineage_epoch: 0xABCD_0000_0000_0000 | u64::from(r + 1),
                        taint_c: if r % 4 == 0 { TAINT_C_PII } else { 0 },
                        taint_i: TAINT_I_UNTRUSTED,
                        op_code: CausalOpCode::Fork.as_u8(),
                        flags: 0,
                        lineage_flags: 0,
                        _reserved: [0; 6],
                    },
                    &EdgeEnrichment {
                        parent_proc_path: Some(format!("/app/pinned-root-{r}")),
                        proc_path: Some(format!("/app/pinned-child-{r}")),
                        ..Default::default()
                    },
                )
                .expect("pinned root");
            pinned_roots.push((root.src_node, root.dst_node));
        }

        // Plant 4 immutable pool edges (cached `is_immutable_pool_node = true`).
        for p in 0..4u32 {
            graph
                .ingest_edge_with_meta(
                    &CausalEdge {
                        ts_ns: 2_000 + u64::from(p),
                        cgroup_id: 20,
                        pid_tgid: pt(500 + p),
                        parent_pid_tgid: pt(1),
                        obj_id: 0,
                        lineage_epoch: 0,
                        taint_c: 0,
                        taint_i: TAINT_I_SIGNED,
                        op_code: CausalOpCode::Connect.as_u8(),
                        flags: CausalEdgeFlags::SHARED_DAEMON.bits(),
                        lineage_flags: 0,
                        _reserved: [0; 6],
                    },
                    &EdgeEnrichment {
                        proc_path: Some(format!("/usr/sbin/shared-daemon-{p}")),
                        sink_uri: Some(format!("tcp://postgres-ledger:543{p}")),
                        is_shared_daemon: true,
                        ..Default::default()
                    },
                )
                .expect("pool edge");
        }

        // Stream 50,000 edges (mix of new ephemeral benign nodes + steady-state dedup hits + soft-fenced transitions)
        for i in 0..50_000u64 {
            let (pid, obj_id, flags) = if i % 5 == 0 {
                // Ephemeral new unpinned benign process/file to saturate arena & trigger batched eviction
                let p = 10_000 + (i as u32);
                (p, 100_000 + i, 0u8)
            } else {
                // Steady-state dedup hit on resident benign nodes (zero-alloc hot path!)
                let slot = (i % 64) as u32;
                let f = if i % 97 == 0 {
                    CausalEdgeFlags::SOFT_FENCED.bits()
                } else {
                    0
                };
                (2_000 + slot, 50_000 + u64::from(slot), f)
            };
            let edge = CausalEdge {
                ts_ns: 10_000 + i * 10,
                cgroup_id: 100 + (i % 32),
                pid_tgid: pt(pid),
                parent_pid_tgid: 0,
                obj_id,
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: TAINT_I_SIGNED,
                op_code: CausalOpCode::Open.as_u8(),
                flags,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            graph.ingest_edge(&edge).expect("50k ingest");

            // Check strict arena memory/node ceilings continuously, and full O(1) stats parity periodically.
            assert!(graph.estimated_memory_bytes() <= cfg.max_arena_bytes);
            assert!(graph.stats().node_count <= cfg.max_nodes);
            if i % 5_000 == 0 {
                assert_o1_stats_exact_parity(&graph);
            }
        }

        // Final exhaustive invariant check
        let stats = graph.stats();
        assert_eq!(stats.raw_events_ingested, 50_036);
        assert!(stats.estimated_memory_bytes <= cfg.max_arena_bytes);
        assert!(stats.node_count <= cfg.max_nodes);
        assert!(stats.evicted_node_count > 10_000);
        assert_eq!(stats.immutable_pool_edge_count, 4);
        assert_o1_stats_exact_parity(&graph);

        // 100% pinned-root survival across 50,000 edges!
        for (src, dst) in pinned_roots {
            assert!(
                graph.node(src).is_some(),
                "pinned root {src:?} was evicted!"
            );
            assert!(
                graph.node(dst).is_some(),
                "pinned child {dst:?} was evicted!"
            );
            assert!(graph.has_path(src, dst));
        }
    }

    #[test]
    fn small_visited_depth_gt_16_overflow_and_exit_refcount_parity() {
        // Build a 24-deep process fork chain (exceeds inline SmallVisited capacity of 16)
        // and verify parent-tree cycle prevention + active_descendants increment/decrement.
        let mut graph = CausalGraph::default();
        let depth = 24u32;
        for i in 1..depth {
            graph
                .ingest_edge(&fork_edge(i, i + 1, u64::from(i) * 100, 1))
                .expect("chain fork");
        }
        // Attempting to close a cycle from leaf -> root MUST be blocked by SmallVisited overflow!
        graph
            .ingest_edge(&fork_edge(depth, 1, 99_999, 1))
            .expect("cycle edge ingested without corrupting parent_of");
        assert_eq!(
            graph.process_node(pt(1)).expect("root").active_descendants,
            depth - 1
        );
        assert_eq!(
            graph
                .process_node(pt(depth))
                .expect("leaf")
                .active_descendants,
            0
        );

        // Exit leaf and verify active_descendants decrements all 23 ancestors cleanly!
        graph.mark_process_exited(pt(depth));
        assert_eq!(
            graph.process_node(pt(1)).expect("root").active_descendants,
            depth - 2
        );
        assert_eq!(
            graph
                .process_node(pt(depth - 1))
                .expect("parent of leaf")
                .active_descendants,
            0
        );
        assert_o1_stats_exact_parity(&graph);
    }

    #[test]
    fn edge_iterators_and_early_exit_has_path_equivalence() {
        let mut graph = CausalGraph::default();
        let mut nodes = Vec::new();
        for i in 1..=10u32 {
            let out = graph
                .ingest_edge(&fork_edge(i, i + 1, u64::from(i) * 10, 1))
                .expect("fork");
            if i == 1 {
                nodes.push(out.src_node);
            }
            nodes.push(out.dst_node);
        }
        // Add a disconnected component
        let disc = graph
            .ingest_edge(&fork_edge(900, 901, 500, 2))
            .expect("disc");

        for &u in &nodes {
            let out_vec: Vec<EdgeId> = graph.outgoing_edges(u).into_iter().map(|e| e.id).collect();
            let out_iter: Vec<EdgeId> = graph.outgoing_edges_iter(u).map(|e| e.id).collect();
            assert_eq!(out_vec, out_iter);

            let in_vec: Vec<EdgeId> = graph.incoming_edges(u).into_iter().map(|e| e.id).collect();
            let in_iter: Vec<EdgeId> = graph.incoming_edges_iter(u).map(|e| e.id).collect();
            assert_eq!(in_vec, in_iter);
        }

        for (i, &u) in nodes.iter().enumerate() {
            for (j, &v) in nodes.iter().enumerate() {
                assert_eq!(graph.has_path(u, v), i <= j);
            }
            assert!(!graph.has_path(u, disc.src_node));
            assert!(!graph.has_path(disc.src_node, u));
        }
        assert!(graph.has_path(disc.src_node, disc.dst_node));
        assert!(!graph.has_path(NodeId(777_777), nodes[0]));
        assert!(!graph.has_path(nodes[0], NodeId(777_777)));
    }

    #[test]
    fn cached_immutable_pool_invalidation_on_add_and_handoff() {
        let mut graph = CausalGraph::default();
        let o1 = graph
            .ingest_edge_with_meta(
                &CausalEdge {
                    ts_ns: 1_000,
                    cgroup_id: 1,
                    pid_tgid: pt(10),
                    parent_pid_tgid: pt(1),
                    obj_id: 0,
                    lineage_epoch: 0,
                    taint_c: 0,
                    taint_i: TAINT_I_SIGNED,
                    op_code: CausalOpCode::Connect.as_u8(),
                    flags: 0,
                    lineage_flags: 0,
                    _reserved: [0; 6],
                },
                &EdgeEnrichment {
                    proc_path: Some("/app/api".to_owned()),
                    sink_uri: Some("tcp://redis-primary:6379".to_owned()),
                    ..Default::default()
                },
            )
            .expect("before pool");
        assert!(!graph.node(o1.dst_node).expect("dst").is_immutable_pool_node);
        assert!(!graph.edge(o1.edge_id).expect("edge").is_immutable_pool);
        assert_eq!(graph.stats().immutable_pool_edge_count, 0);

        // Retroactive invalidation via `add_immutable_pool`
        graph.add_immutable_pool("tcp://redis-*");
        assert!(graph.node(o1.dst_node).expect("dst").is_immutable_pool_node);
        assert!(graph.edge(o1.edge_id).expect("edge").is_immutable_pool);
        assert!(graph.edge(o1.edge_id).expect("edge").weight.is_infinite());
        assert_eq!(graph.stats().immutable_pool_edge_count, 1);

        // Subsequent dedup hit uses cached `is_immutable_pool_node` cleanly and keeps counter exact
        let o2 = graph
            .ingest_edge_with_meta(
                &CausalEdge {
                    ts_ns: 2_000,
                    cgroup_id: 1,
                    pid_tgid: pt(10),
                    parent_pid_tgid: pt(1),
                    obj_id: 0,
                    lineage_epoch: 0,
                    taint_c: 0,
                    taint_i: TAINT_I_SIGNED,
                    op_code: CausalOpCode::Connect.as_u8(),
                    flags: 0,
                    lineage_flags: 0,
                    _reserved: [0; 6],
                },
                &EdgeEnrichment {
                    proc_path: Some("/app/api".to_owned()),
                    sink_uri: Some("tcp://redis-primary:6379".to_owned()),
                    ..Default::default()
                },
            )
            .expect("dedup hit");
        assert_eq!(o1.edge_id, o2.edge_id);
        assert_eq!(graph.stats().immutable_pool_edge_count, 1);

        // Retroactive invalidation via `apply_bundle_handoff` on another node
        let o3 = graph
            .ingest_edge_with_meta(
                &CausalEdge {
                    ts_ns: 3_000,
                    cgroup_id: 1,
                    pid_tgid: pt(11),
                    parent_pid_tgid: pt(1),
                    obj_id: 0,
                    lineage_epoch: 0,
                    taint_c: 0,
                    taint_i: TAINT_I_SIGNED,
                    op_code: CausalOpCode::Connect.as_u8(),
                    flags: 0,
                    lineage_flags: 0,
                    _reserved: [0; 6],
                },
                &EdgeEnrichment {
                    proc_path: Some("/app/worker".to_owned()),
                    sink_uri: Some("tcp://pg-ledger:5432".to_owned()),
                    ..Default::default()
                },
            )
            .expect("before handoff");
        assert!(!graph.node(o3.dst_node).expect("pg").is_immutable_pool_node);
        graph.apply_bundle_handoff(&BulkheadHandoff {
            elf_build_ids: vec![],
            shared_daemon_profile: SharedDaemonProfile {
                is_multitenant: true,
                immutable_pools: vec!["tcp://pg-*".to_owned()],
            },
            expected_service_edges: vec![],
            kev_symbol_map: vec![],
            symbol_digest_map_oci: None,
        });
        assert!(graph.node(o3.dst_node).expect("pg").is_immutable_pool_node);
        assert!(graph.edge(o3.edge_id).expect("pg edge").is_immutable_pool);
        assert_eq!(graph.stats().immutable_pool_edge_count, 2);
        assert_o1_stats_exact_parity(&graph);
    }

    fn assert_slot_arena_integrity(graph: &CausalGraph) {
        // Index 0 sentinel invariants
        assert!(graph.nodes.first().is_some_and(Option::is_none));
        assert!(graph.edges.first().is_some_and(Option::is_none));
        assert_eq!(graph.outgoing.len(), graph.nodes.len());
        assert_eq!(graph.incoming.len(), graph.nodes.len());
        assert_eq!(graph.parent_of.len(), graph.nodes.len());
        assert!(graph.outgoing[0].is_empty());
        assert!(graph.incoming[0].is_empty());
        assert!(graph.parent_of[0].is_none());

        // Exact free-list & live slot accounting (zero leaks, zero duplicate free slots)
        assert_eq!(graph.live_node_count, graph.nodes().count());
        assert_eq!(graph.live_edge_count, graph.edges().count());
        assert_eq!(
            graph.live_node_count + graph.free_node_slots.len() + 1,
            graph.nodes.len(),
            "node slot accounting diverged"
        );
        assert_eq!(
            graph.live_edge_count + graph.free_edge_slots.len() + 1,
            graph.edges.len(),
            "edge slot accounting diverged"
        );

        let mut seen_free_nodes = FxHashSet::default();
        for &slot_u32 in &graph.free_node_slots {
            assert_ne!(slot_u32, 0, "sentinel slot 0 must never enter free list");
            assert!(
                seen_free_nodes.insert(slot_u32),
                "duplicate slot {slot_u32} in free_node_slots"
            );
            let slot = slot_u32 as usize;
            assert!(graph.nodes[slot].is_none());
            assert!(graph.outgoing[slot].is_empty());
            assert!(graph.incoming[slot].is_empty());
            assert!(graph.parent_of[slot].is_none());
        }

        let mut seen_free_edges = FxHashSet::default();
        for &slot_u32 in &graph.free_edge_slots {
            assert_ne!(
                slot_u32, 0,
                "sentinel edge slot 0 must never enter free list"
            );
            assert!(
                seen_free_edges.insert(slot_u32),
                "duplicate edge slot {slot_u32} in free_edge_slots"
            );
            assert!(graph.edges[slot_u32 as usize].is_none());
        }

        // Adjacency, parent_of, and edge_dedup orphan-freedom checks
        let mut total_out_refs = 0usize;
        let mut total_in_refs = 0usize;
        for (slot, maybe_node) in graph.nodes.iter().enumerate().skip(1) {
            if let Some(node) = maybe_node {
                assert_eq!(node.id.0 as usize, slot);
                if let Some(parent) = graph.parent_of[slot] {
                    assert_ne!(parent, node.id, "parent_of self-cycle at slot {slot}");
                    assert!(
                        graph.node(parent).is_some(),
                        "dangling parent_of {parent:?} on node {:?}",
                        node.id
                    );
                }
                for &eid in &graph.outgoing[slot] {
                    let e = graph.edge(eid).expect("orphaned outgoing EdgeId reference");
                    assert_eq!(e.src, node.id);
                    total_out_refs += 1;
                }
                for &eid in &graph.incoming[slot] {
                    let e = graph.edge(eid).expect("orphaned incoming EdgeId reference");
                    assert_eq!(e.dst, node.id);
                    total_in_refs += 1;
                }
            } else {
                assert!(graph.outgoing[slot].is_empty());
                assert!(graph.incoming[slot].is_empty());
                assert!(graph.parent_of[slot].is_none());
            }
        }
        assert_eq!(total_out_refs, graph.live_edge_count);
        assert_eq!(total_in_refs, graph.live_edge_count);

        assert_eq!(graph.edge_dedup.len(), graph.live_edge_count);
        for (e_slot, maybe_edge) in graph.edges.iter().enumerate().skip(1) {
            if let Some(edge) = maybe_edge {
                assert_eq!(edge.id.0 as usize, e_slot);
                assert!(graph.node(edge.src).is_some());
                assert!(graph.node(edge.dst).is_some());
                let key = EdgeDedupKey::new(edge.src, edge.dst, edge.op_code, edge.lineage_epoch);
                assert_eq!(graph.edge_dedup.get(&key), Some(&edge.id));
            }
        }

        // Secondary index orphan-freedom checks
        for &nid in graph.processes_by_pid.values() {
            assert!(graph.node(nid).is_some());
        }
        for &nid in graph.nodes_by_kernel_key.values() {
            assert!(graph.node(nid).is_some());
        }
        for &nid in graph.external_sinks_by_uri.values() {
            assert!(graph.node(nid).is_some());
        }
        for set in graph.nodes_by_cgroup.values() {
            assert!(!set.is_empty());
            for &nid in set {
                assert!(graph.node(nid).is_some());
            }
        }
        for set in graph.nodes_by_epoch.values() {
            assert!(!set.is_empty());
            for &nid in set {
                assert!(graph.node(nid).is_some());
            }
        }
        for (&nid, eps) in &graph.epochs_of_node {
            assert!(graph.node(nid).is_some());
            assert!(!eps.is_empty());
            for &ep in eps {
                assert!(graph
                    .nodes_by_epoch
                    .get(&ep)
                    .is_some_and(|s| s.contains(&nid)));
            }
        }

        assert_o1_stats_exact_parity(graph);
    }

    #[test]
    fn arena_stress_100k_edges_memory_cap_pinned_survival_freelist_reuse_and_zero_orphans() {
        let cfg = GraphConfig {
            max_arena_bytes: 1024 * 1024,
            max_nodes: 1_024,
            evict_batch_size: 64,
            default_edge_weight: 1.0,
        };
        let mut graph = CausalGraph::new(cfg.clone());
        graph.add_immutable_pool("tcp://postgres-ledger:*");

        // Plant 32 ancestor-pinned causal roots + 4 immutable shared-daemon pools.
        let mut pinned_roots = Vec::with_capacity(32);
        for r in 0..32u32 {
            let root = graph
                .ingest_edge_with_meta(
                    &CausalEdge {
                        ts_ns: 1_000 + u64::from(r),
                        cgroup_id: 10,
                        pid_tgid: pt(100 + r),
                        parent_pid_tgid: pt(50 + r),
                        obj_id: 0,
                        lineage_epoch: 0xBEEF_0000_0000_0000 | u64::from(r + 1),
                        taint_c: if r % 4 == 0 { TAINT_C_PII } else { 0 },
                        taint_i: TAINT_I_UNTRUSTED,
                        op_code: CausalOpCode::Fork.as_u8(),
                        flags: 0,
                        lineage_flags: 0,
                        _reserved: [0; 6],
                    },
                    &EdgeEnrichment {
                        parent_proc_path: Some(format!("/app/root-{r}")),
                        proc_path: Some(format!("/app/child-{r}")),
                        ..Default::default()
                    },
                )
                .expect("pinned root");
            pinned_roots.push((root.src_node, root.dst_node));
        }

        for p in 0..4u32 {
            graph
                .ingest_edge_with_meta(
                    &CausalEdge {
                        ts_ns: 2_000 + u64::from(p),
                        cgroup_id: 20,
                        pid_tgid: pt(500 + p),
                        parent_pid_tgid: pt(1),
                        obj_id: 0,
                        lineage_epoch: 0,
                        taint_c: 0,
                        taint_i: TAINT_I_SIGNED,
                        op_code: CausalOpCode::Connect.as_u8(),
                        flags: CausalEdgeFlags::SHARED_DAEMON.bits(),
                        lineage_flags: 0,
                        _reserved: [0; 6],
                    },
                    &EdgeEnrichment {
                        proc_path: Some(format!("/usr/sbin/daemon-{p}")),
                        sink_uri: Some(format!("tcp://postgres-ledger:543{p}")),
                        is_shared_daemon: true,
                        ..Default::default()
                    },
                )
                .expect("pool edge");
        }

        // Stream 100,000 edges with intense churn + dedup + soft-fencing + exits.
        for i in 0..100_000u64 {
            let (pid, obj_id, flags, op_code) = if i % 4 == 0 {
                let p = 10_000 + (i as u32);
                (p, 200_000 + i, 0u8, CausalOpCode::Open.as_u8())
            } else if i % 4 == 1 {
                let slot = (i % 64) as u32;
                let f = if i % 101 == 0 {
                    CausalEdgeFlags::SOFT_FENCED.bits()
                } else {
                    0
                };
                (
                    2_000 + slot,
                    60_000 + u64::from(slot),
                    f,
                    CausalOpCode::Tls.as_u8(),
                )
            } else if i % 4 == 2 {
                let p = 500_000 + (i as u32);
                (p, 700_000 + i, 0u8, CausalOpCode::Connect.as_u8())
            } else {
                let slot = (i % 32) as u32;
                (
                    3_000 + slot,
                    80_000 + u64::from(slot),
                    0u8,
                    CausalOpCode::Open.as_u8(),
                )
            };

            let edge = CausalEdge {
                ts_ns: 10_000 + i * 10,
                cgroup_id: 100 + (i % 48),
                pid_tgid: pt(pid),
                parent_pid_tgid: 0,
                obj_id,
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: TAINT_I_SIGNED,
                op_code,
                flags,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            graph.ingest_edge(&edge).expect("100k ingest");

            assert!(graph.estimated_memory_bytes() <= cfg.max_arena_bytes);
            assert!(graph.stats().node_count <= cfg.max_nodes);
            if i % 20_000 == 0 {
                assert_slot_arena_integrity(&graph);
            }
        }

        // Strict backing Vec length caps proving free-list slot reuse prevented unbounded growth!
        assert!(
            graph.nodes.len() <= cfg.max_nodes + 1,
            "nodes Vec grew beyond max_nodes + 1: {} > {}",
            graph.nodes.len(),
            cfg.max_nodes + 1
        );
        let max_possible_edges = cfg.max_arena_bytes / ESTIMATED_BYTES_PER_EDGE;
        assert!(
            graph.edges.len() <= max_possible_edges + 1,
            "edges Vec grew unboundedly: {} > {}",
            graph.edges.len(),
            max_possible_edges + 1
        );

        let stats = graph.stats();
        assert_eq!(stats.raw_events_ingested, 100_036);
        assert!(stats.evicted_node_count > 40_000);
        assert_eq!(stats.immutable_pool_edge_count, 4);
        assert_slot_arena_integrity(&graph);

        for (src, dst) in pinned_roots {
            assert!(graph.node(src).is_some());
            assert!(graph.node(dst).is_some());
            assert!(graph.has_path(src, dst));
        }
    }

    #[test]
    fn slot_reuse_clears_dangling_parent_of_when_exited_child_survives_parent_eviction() {
        let mut graph = CausalGraph::new(GraphConfig {
            max_arena_bytes: 8 * ESTIMATED_BYTES_PER_NODE + 8 * ESTIMATED_BYTES_PER_EDGE,
            max_nodes: 8,
            evict_batch_size: 1,
            default_edge_weight: 1.0,
        });

        // Create parent P -> child C, then manually unpin both so P can be evicted after C exits.
        let fork = graph
            .ingest_edge(&fork_edge(10, 20, 100, 1))
            .expect("fork 10->20");
        let parent_id = fork.src_node;
        let child_id = fork.dst_node;
        assert_eq!(graph.parent_of[child_id.0 as usize], Some(parent_id));

        // Child exits -> parent.active_descendants drops to 0.
        graph.mark_process_exited(pt(20));
        assert_eq!(graph.node(parent_id).expect("parent").active_descendants, 0);

        // Give child a newer timestamp than parent and clear pinned flags to simulate benign eviction.
        if let Some(p) = graph
            .nodes
            .get_mut(parent_id.0 as usize)
            .and_then(Option::as_mut)
        {
            if p.pinned_ancestor {
                p.pinned_ancestor = false;
                graph.pinned_ancestor_count -= 1;
            }
            p.last_seen_ns = 100;
        }
        if let Some(c) = graph
            .nodes
            .get_mut(child_id.0 as usize)
            .and_then(Option::as_mut)
        {
            if c.pinned_ancestor {
                c.pinned_ancestor = false;
                graph.pinned_ancestor_count -= 1;
            }
            c.last_seen_ns = 999_999;
        }

        // Evict parent directly and verify child's `parent_of` was scrubbed to None BEFORE slot reuse!
        graph.remove_node_and_incident_edges(parent_id);
        assert_eq!(graph.parent_of[child_id.0 as usize], None);
        assert!(graph.free_node_slots.contains(&parent_id.0));

        // Reuse parent's freed slot with an unrelated process X; child must NOT point to X!
        let reused = graph
            .ingest_edge(&open_edge(999, 888, 500, 2, 0))
            .expect("reuse slot");
        assert_eq!(reused.src_node, parent_id);
        assert_eq!(graph.parent_of[child_id.0 as usize], None);
        assert_slot_arena_integrity(&graph);
    }

    #[test]
    fn self_loop_eviction_does_not_double_free_edge_slot() {
        let mut graph = CausalGraph::default();
        let sl = graph
            .ingest_edge(&fork_edge(77, 77, 1_000, 1))
            .expect("self loop");
        assert_eq!(sl.src_node, sl.dst_node);
        assert_eq!(graph.live_node_count, 1);
        assert_eq!(graph.live_edge_count, 1);

        graph.remove_node_and_incident_edges(sl.src_node);
        assert_eq!(graph.live_node_count, 0);
        assert_eq!(graph.live_edge_count, 0);
        assert_eq!(graph.free_node_slots, vec![sl.src_node.0]);
        assert_eq!(graph.free_edge_slots, vec![sl.edge_id.0]);
        assert_slot_arena_integrity(&graph);

        // Next node and edge cleanly reuse slot 1 without corruption.
        let next = graph
            .ingest_edge(&open_edge(88, 123, 2_000, 1, 0))
            .expect("reuse after self loop");
        assert_eq!(next.src_node, sl.src_node);
        assert_eq!(next.edge_id, sl.edge_id);
        assert_slot_arena_integrity(&graph);
    }

    #[test]
    fn fast_path_budget_skip_matches_cold_path_near_ceiling_deterministically() {
        // Budget allows exactly 6 nodes and 4 edges; tie-break eviction order by (last_seen_ns, id.0).
        let cfg = GraphConfig {
            max_arena_bytes: 6 * ESTIMATED_BYTES_PER_NODE + 4 * ESTIMATED_BYTES_PER_EDGE,
            max_nodes: 6,
            evict_batch_size: 2,
            default_edge_weight: 1.0,
        };
        let mut graph = CausalGraph::new(cfg.clone());

        // Insert 3 pairs with identical timestamp ts=1_000 -> fills all 6 node slots (IDs 1..=6).
        let o1 = graph
            .ingest_edge(&open_edge(1, 101, 1_000, 1, 0))
            .expect("p1");
        let o2 = graph
            .ingest_edge(&open_edge(2, 102, 1_000, 1, 0))
            .expect("p2");
        let o3 = graph
            .ingest_edge(&open_edge(3, 103, 1_000, 1, 0))
            .expect("p3");
        assert_eq!(graph.stats().node_count, 6);
        assert_eq!(graph.stats().evicted_node_count, 0);

        // Dedup hit on existing edge at full ceiling MUST succeed with 0 evictions!
        let hit = graph
            .ingest_edge(&open_edge(2, 102, 1_000, 1, 0))
            .expect("dedup hit at ceiling");
        assert_eq!(hit.evicted_nodes, 0);
        assert_eq!(hit.edge_id, o2.edge_id);

        // Adding a 4th pair crosses ceiling -> deterministic (last_seen_ns, id.0) evicts smallest IDs (o1.src=1, o1.dst=2)!
        let o4 = graph
            .ingest_edge(&open_edge(4, 104, 2_000, 1, 0))
            .expect("p4");
        assert_eq!(o4.evicted_nodes, 2);
        assert!(
            graph.process_node(pt(1)).is_none(),
            "oldest ID 1 evicted first"
        );
        assert!(graph.process_node(pt(2)).is_some(), "newer ID preserved");
        assert!(graph.process_node(pt(3)).is_some(), "newer ID preserved");
        assert!(graph.process_node(pt(4)).is_some(), "new node admitted");
        assert_eq!(o1.src_node.0, 1);
        assert_eq!(o3.src_node.0, 5);
        assert!(graph.nodes.len() <= cfg.max_nodes + 1);
        assert_slot_arena_integrity(&graph);
    }

    #[test]
    fn protected_sink_detection_on_late_uri_enrichment_vs_steady_state_skip() {
        let mut graph = CausalGraph::default();
        let sock_edge = CausalEdge {
            ts_ns: 1_000,
            cgroup_id: 1,
            pid_tgid: pt(50),
            parent_pid_tgid: pt(1),
            obj_id: 0xDEAD,
            lineage_epoch: 0,
            taint_c: 0,
            taint_i: TAINT_I_SIGNED,
            op_code: CausalOpCode::Connect.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };

        // First seen WITHOUT sink_uri -> default label "sock:dead", not protected yet.
        let o1 = graph.ingest_edge(&sock_edge).expect("initial sock");
        assert!(!graph.node(o1.dst_node).expect("dst").is_protected_sink);

        // Second hit on SAME socket WITH late IMDS URI enrichment (dst.label != uri) -> MUST detect!
        let o2 = graph
            .ingest_edge_with_meta(
                &sock_edge,
                &EdgeEnrichment {
                    sink_uri: Some("http://169.254.169.254/latest/meta-data/".to_owned()),
                    ..Default::default()
                },
            )
            .expect("late imds");
        assert_eq!(o1.dst_node, o2.dst_node);
        assert!(graph.node(o2.dst_node).expect("dst").is_protected_sink);

        // Steady-state hit where dst.label == uri (both protected and benign) remains exact.
        let benign_edge = CausalEdge {
            obj_id: 0xBEEF,
            ..sock_edge
        };
        let b1 = graph
            .ingest_edge_with_meta(
                &benign_edge,
                &EdgeEnrichment {
                    sink_uri: Some("tls://payments.internal:443".to_owned()),
                    ..Default::default()
                },
            )
            .expect("benign 1");
        assert!(!graph.node(b1.dst_node).expect("b1").is_protected_sink);
        let b2 = graph
            .ingest_edge_with_meta(
                &benign_edge,
                &EdgeEnrichment {
                    sink_uri: Some("tls://payments.internal:443".to_owned()),
                    ..Default::default()
                },
            )
            .expect("benign 2");
        assert_eq!(b1.dst_node, b2.dst_node);
        assert!(!graph.node(b2.dst_node).expect("b2").is_protected_sink);
        assert_slot_arena_integrity(&graph);
    }

    #[test]
    fn epoch_index_fast_skip_preserves_multi_epoch_membership_and_immutable_pool_isolation() {
        let mut graph = CausalGraph::default();
        graph.add_immutable_pool("tcp://postgres-ledger:*");

        let e1 = open_edge(70, 700, 1_000, 1, 0x1111_0000_0000_0001);
        let o1 = graph.ingest_edge(&e1).expect("epoch 1 first");
        // Repeat same epoch -> exercises fast-skip when src_prev_epoch == effective_epoch!
        let o1_dup = graph
            .ingest_edge(&open_edge(70, 700, 2_000, 1, 0x1111_0000_0000_0001))
            .expect("epoch 1 repeat");
        assert_eq!(o1.edge_id, o1_dup.edge_id);

        // Secondary epoch on same src & dst -> MUST still be indexed in both epochs!
        let o2 = graph
            .ingest_edge(&open_edge(70, 700, 3_000, 1, 0x2222_0000_0000_0002))
            .expect("epoch 2");
        assert_eq!(o1.src_node, o2.src_node);
        assert_eq!(o1.dst_node, o2.dst_node);

        assert_eq!(
            graph.nodes_for_epoch(0x1111_0000_0000_0001),
            vec![o1.src_node, o1.dst_node]
        );
        assert_eq!(
            graph.nodes_for_epoch(0x2222_0000_0000_0002),
            vec![o1.src_node, o1.dst_node]
        );

        // Edge carrying an epoch to an immutable pool MUST index src but NOT pool dst!
        let pool_out = graph
            .ingest_edge_with_meta(
                &CausalEdge {
                    ts_ns: 4_000,
                    cgroup_id: 1,
                    pid_tgid: pt(70),
                    parent_pid_tgid: pt(1),
                    obj_id: 0,
                    lineage_epoch: 0x3333_0000_0000_0003,
                    taint_c: 0,
                    taint_i: TAINT_I_SIGNED,
                    op_code: CausalOpCode::Connect.as_u8(),
                    flags: 0,
                    lineage_flags: 0,
                    _reserved: [0; 6],
                },
                &EdgeEnrichment {
                    sink_uri: Some("tcp://postgres-ledger:5432".to_owned()),
                    ..Default::default()
                },
            )
            .expect("pool epoch edge");
        assert_eq!(
            graph.nodes_for_epoch(0x3333_0000_0000_0003),
            vec![o1.src_node]
        );
        assert_eq!(
            graph.node(pool_out.dst_node).expect("pool").lineage_epoch,
            0
        );
        assert_slot_arena_integrity(&graph);
    }

    #[test]
    fn slot_zero_sentinel_and_oob_id_queries_are_safe_noops() {
        let mut graph = CausalGraph::default();
        for bad_node in [NodeId(0), NodeId(1), NodeId(u32::MAX)] {
            assert!(graph.node(bad_node).is_none());
            assert_eq!(graph.outgoing_edges_iter(bad_node).count(), 0);
            assert_eq!(graph.incoming_edges_iter(bad_node).count(), 0);
            assert!(graph.ancestors_of(bad_node).is_empty());
            assert!(graph.descendants_of(bad_node).is_empty());
            assert!(!graph.has_path(bad_node, bad_node));
            assert!(matches!(
                graph.mark_protected_sink(bad_node),
                Err(GraphError::UnknownNode(_))
            ));
            assert!(matches!(
                graph.pin_node(bad_node),
                Err(GraphError::UnknownNode(_))
            ));
        }
        for bad_edge in [EdgeId(0), EdgeId(1), EdgeId(u32::MAX)] {
            assert!(graph.edge(bad_edge).is_none());
        }
        assert_slot_arena_integrity(&graph);
    }

    #[test]
    fn extract_subgraph_dense_slot_arena_matches_full_edge_filter_on_disconnected_and_cyclic_graphs(
    ) {
        let mut graph = CausalGraph::default();
        // Component 1: cycle + self-loop + pinned lineage
        let c1 = graph
            .ingest_edge(&CausalEdge {
                ts_ns: 1_000_000,
                cgroup_id: 1,
                pid_tgid: pt(11),
                parent_pid_tgid: pt(10),
                obj_id: 0,
                lineage_epoch: 0xAA01,
                taint_c: TAINT_C_PII,
                taint_i: TAINT_I_UNTRUSTED,
                op_code: CausalOpCode::Fork.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            })
            .expect("10->11");
        let _c2 = graph
            .ingest_edge(&fork_edge(11, 10, 2_000_000, 1))
            .expect("11->10");
        let _c3 = graph
            .ingest_edge(&fork_edge(11, 11, 3_000_000, 1))
            .expect("11->11");
        // Duplicate an edge to verify raw_events_ingested accounting
        let _c1_dup = graph
            .ingest_edge(&CausalEdge {
                ts_ns: 4_000_000,
                cgroup_id: 1,
                pid_tgid: pt(11),
                parent_pid_tgid: pt(10),
                obj_id: 0,
                lineage_epoch: 0xAA01,
                taint_c: TAINT_C_PII,
                taint_i: TAINT_I_UNTRUSTED,
                op_code: CausalOpCode::Fork.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            })
            .expect("dup 10->11");

        // Component 2: disconnected benign open (later evicted so slot reuse is active)
        let _other = graph
            .ingest_edge(&open_edge(900, 900, 5_000_000, 2, 0))
            .expect("other");

        let sg = graph.extract_subgraph(&[c1.src_node], "spiffe://node");
        assert_eq!(sg.nodes.len(), 2);
        assert_eq!(sg.edges.len(), 3);
        assert_eq!(sg.raw_events_ingested, 4);
        assert_eq!(sg.compressed_edges_emitted, 3);
        assert_eq!(sg.root_pids, vec![10, 11]);
        assert_eq!(sg.lineage_epochs, vec!["000000000000aa01".to_owned()]);
        assert_slot_arena_integrity(&graph);
    }
}
