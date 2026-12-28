//! Pure-Rust, exact, iterative Dinic maximum-flow / minimum $s$–$t$ cut solver backed by a
//! flat Structure-of-Arrays Compressed Sparse Row (CSR) representation and reusable
//! generation-stamped, touch-logged [`DinicWorkspace`] scratch buffers.
//!
//! Features:
//! - `#![forbid(unsafe_code)]`, zero recursion (explicit DFS stack - immune to stack overflow),
//!   and zero panics on adversarial inputs.
//! - Flat SoA CSR (`head`, `to`, `rev`, `initial_caps`, `edge_flags`, `tags`) keeping hot BFS/DFS
//!   arrays tightly cache-packed and never touching or cloning edge metadata tags during solving.
//! - Generation-stamped BFS level graph (`level_epoch`, `level_stamp`) initializing current-arc
//!   pointers `cur[v] = head[v]` lazily on first discovery - eliminating O(V) `level.fill(-1)` and
//!   `cur.copy_from_slice` clears.
//! - Generation-stamped reachability (`reach_epoch`, `reach_stamp`) eliminating O(V) clears in
//!   infinite-path pre-check and `(S, T)` cut recovery, plus O(1) infinite-path skip when
//!   `!has_infinite_edges`.
//! - O(k) touch-logged residual reset (`loaded_csr_id`, `dirty_epoch`, `edge_dirty_stamp`,
//!   `dirty_edges`, `prev_disabled_csr`) across repeated solves and Split-Isolation iterations on
//!   the same CSR.
//! - Internal `DirectCsrScratch` inside [`DinicWorkspace`] enabling
//!   [`crate::AirlockPlanner::plan_containment_with_workspace`] to build flat CSRs directly into
//!   the workspace with zero per-solve heap allocations once warmed up.
//! - Native support for uncuttable infinite-capacity edges (`f64::INFINITY` and `u64::MAX`)
//!   without IEEE-754 `inf - inf = NaN` corruption.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

use bulkhead_graph::EdgeId;
use serde::{Deserialize, Serialize};

use crate::error::MincutError;
use crate::planner::PlannerScratch;

/// Relative floating-point dust snap tolerance during residual subtraction.
/// Eliminates sub-ULP rounding residue (e.g. `0.3 - 0.1 - 0.2`) without blocking
/// small legitimate capacities or reverse-edge backflow across huge-capacity edges.
const SUB_SNAP_REL_EPS: f64 = 8.0 * f64::EPSILON;

/// Bit 0 in `edge_flags` / `active_flags`: uncuttable infinite-capacity forward edge.
const EDGE_FLAG_IS_INFINITE: u8 = 0x01;
/// Bit 1 in `edge_flags` / `active_flags`: original caller-inserted directed forward edge.
const EDGE_FLAG_IS_ORIGINAL: u8 = 0x02;

/// Global monotonic generator for unique CSR topology identifiers (`0` reserved as unloaded).
static NEXT_CSR_ID: AtomicU64 = AtomicU64::new(1);

#[inline]
fn next_csr_id() -> u64 {
    let id = NEXT_CSR_ID.fetch_add(1, Ordering::Relaxed);
    if id == 0 {
        NEXT_CSR_ID.fetch_add(1, Ordering::Relaxed)
    } else {
        id
    }
}

#[inline]
fn is_usable(flags: u8, residual: f64) -> bool {
    (flags & EDGE_FLAG_IS_INFINITE) != 0 || residual > 0.0
}

#[derive(Debug, Clone)]
struct StagedEdge<T> {
    from: u32,
    to: u32,
    capacity: f64,
    is_infinite: bool,
    tag: T,
}

/// Flat Structure-of-Arrays Compressed Sparse Row (CSR) representation of a flow network.
#[derive(Debug, Clone)]
struct CompiledCsr<T> {
    /// Globally unique monotonic identifier for O(k) touch-logged workspace reuse.
    csr_id: u64,
    /// `true` iff at least one edge has infinite capacity (`EDGE_FLAG_IS_INFINITE`).
    has_infinite_edges: bool,
    /// Vertex prefix offsets, length `num_nodes + 1`.
    head: Vec<u32>,
    /// Destination vertex index per half-edge, length `2 * E`.
    to: Vec<u32>,
    /// Flat CSR index of reverse half-edge, length `2 * E`.
    rev: Vec<u32>,
    /// Initial residual capacity (`original_cap` for forward, `0.0` for reverse), length `2 * E`.
    initial_caps: Vec<f64>,
    /// Bit 0 = `IS_INFINITE`, Bit 1 = `IS_ORIGINAL`, length `2 * E`.
    edge_flags: Vec<u8>,
    /// Flat CSR forward half-edge position for each original edge handle `0..E`.
    orig_to_fwd_csr: Vec<u32>,
    /// Cold metadata tags aligned with `0..2*E` (never read or cloned during BFS/DFS).
    tags: Vec<Option<T>>,
}

impl<T> CompiledCsr<T> {
    #[inline]
    fn as_view(&self, num_nodes: usize) -> CsrView<'_, T> {
        CsrView {
            csr_id: self.csr_id,
            num_nodes,
            has_infinite_edges: self.has_infinite_edges,
            head: &self.head,
            to: &self.to,
            rev: &self.rev,
            initial_caps: &self.initial_caps,
            edge_flags: &self.edge_flags,
            orig_to_fwd_csr: &self.orig_to_fwd_csr,
            tags: &self.tags,
        }
    }
}

/// Zero-copy borrowed SoA CSR topology view shared by [`CompiledCsr`] and [`DirectCsrScratch`].
struct CsrView<'a, T> {
    csr_id: u64,
    num_nodes: usize,
    has_infinite_edges: bool,
    head: &'a [u32],
    to: &'a [u32],
    rev: &'a [u32],
    initial_caps: &'a [f64],
    edge_flags: &'a [u8],
    orig_to_fwd_csr: &'a [u32],
    tags: &'a [Option<T>],
}

/// Disabled-edge specification passed to the shared Dinic core.
enum DisabledSpec<'a> {
    None,
    Mask(&'a [bool]),
    Indices(&'a [u32]),
}

/// Core solver scratch state separated from [`DirectCsrScratch`] and [`PlannerScratch`] so
/// [`DinicWorkspace`] can borrow CSR topology immutably while mutating solver buffers.
#[derive(Debug, Clone, Default)]
struct DinicScratch {
    loaded_csr_id: u64,
    residuals: Vec<f64>,
    active_flags: Vec<u8>,
    dirty_epoch: u32,
    edge_dirty_stamp: Vec<u32>,
    dirty_edges: Vec<u32>,
    prev_disabled_csr: Vec<u32>,
    level_epoch: u32,
    level_stamp: Vec<u32>,
    level: Vec<i32>,
    cur: Vec<u32>,
    queue: Vec<u32>,
    stack_nodes: Vec<u32>,
    stack_edges: Vec<u32>,
    reach_epoch: u32,
    reach_stamp: Vec<u32>,
    parent_node: Vec<u32>,
    parent_edge: Vec<u32>,
}

impl DinicScratch {
    fn with_capacity(num_nodes: usize, num_edges: usize) -> Self {
        let half_edges = num_edges.saturating_mul(2);
        Self {
            loaded_csr_id: 0,
            residuals: Vec::with_capacity(half_edges),
            active_flags: Vec::with_capacity(half_edges),
            dirty_epoch: 0,
            edge_dirty_stamp: Vec::with_capacity(half_edges),
            dirty_edges: Vec::with_capacity(half_edges.min(256)),
            prev_disabled_csr: Vec::new(),
            level_epoch: 0,
            level_stamp: Vec::with_capacity(num_nodes),
            level: Vec::with_capacity(num_nodes),
            cur: Vec::with_capacity(num_nodes),
            queue: Vec::with_capacity(num_nodes),
            stack_nodes: Vec::with_capacity(num_nodes),
            stack_edges: Vec::with_capacity(num_nodes),
            reach_epoch: 0,
            reach_stamp: Vec::with_capacity(num_nodes),
            parent_node: Vec::with_capacity(num_nodes),
            parent_edge: Vec::with_capacity(num_nodes),
        }
    }

    #[inline]
    fn ensure_node_buffers(&mut self, n: usize) {
        if self.level_stamp.len() < n {
            self.level_stamp.resize(n, 0);
            self.level.resize(n, -1);
            self.cur.resize(n, 0);
            self.queue.resize(n, 0);
            self.reach_stamp.resize(n, 0);
            self.parent_node.resize(n, 0);
            self.parent_edge.resize(n, 0);
        }
    }

    #[inline]
    fn next_level_epoch(&mut self) -> u32 {
        if self.level_epoch == u32::MAX {
            self.level_stamp.fill(0);
            self.level_epoch = 1;
        } else {
            self.level_epoch += 1;
        }
        self.level_epoch
    }

    #[inline]
    fn next_reach_epoch(&mut self) -> u32 {
        if self.reach_epoch == u32::MAX {
            self.reach_stamp.fill(0);
            self.reach_epoch = 1;
        } else {
            self.reach_epoch += 1;
        }
        self.reach_epoch
    }

    #[inline]
    fn next_dirty_epoch(&mut self) -> u32 {
        if self.dirty_epoch == u32::MAX {
            self.edge_dirty_stamp.fill(0);
            self.dirty_epoch = 1;
        } else {
            self.dirty_epoch += 1;
        }
        self.dirty_epoch
    }

    #[inline]
    fn mark_edge_dirty(&mut self, idx: usize, dirty_epoch: u32) {
        if self.edge_dirty_stamp[idx] != dirty_epoch {
            self.edge_dirty_stamp[idx] = dirty_epoch;
            self.dirty_edges.push(idx as u32);
        }
    }
}

/// Reusable direct flat-CSR builder embedded inside [`DinicWorkspace`] so
/// [`crate::AirlockPlanner::plan_containment_with_workspace`] constructs the induced flow
/// network directly into workspace buffers with zero per-solve heap allocations once warmed up.
#[derive(Debug, Clone, Default)]
pub(crate) struct DirectCsrScratch {
    csr_id: u64,
    num_nodes: usize,
    has_infinite_edges: bool,
    head: Vec<u32>,
    to: Vec<u32>,
    rev: Vec<u32>,
    initial_caps: Vec<f64>,
    edge_flags: Vec<u8>,
    orig_to_fwd_csr: Vec<u32>,
    tags: Vec<Option<EdgeId>>,
    deg: Vec<u32>,
    cursor: Vec<u32>,
    staged_from: Vec<u32>,
    staged_to: Vec<u32>,
    staged_cap: Vec<f64>,
    staged_inf: Vec<bool>,
    staged_tag: Vec<Option<EdgeId>>,
}

impl DirectCsrScratch {
    fn begin(&mut self, num_nodes: usize) {
        self.num_nodes = num_nodes;
        self.has_infinite_edges = false;
        self.staged_from.clear();
        self.staged_to.clear();
        self.staged_cap.clear();
        self.staged_inf.clear();
        self.staged_tag.clear();
    }

    fn push_edge(
        &mut self,
        from: usize,
        to: usize,
        capacity: f64,
        tag: Option<EdgeId>,
    ) -> Result<usize, MincutError> {
        let n = self.num_nodes;
        if from >= n {
            return Err(MincutError::InvalidNodeIndex {
                index: from,
                node_count: n,
            });
        }
        if to >= n {
            return Err(MincutError::InvalidNodeIndex {
                index: to,
                node_count: n,
            });
        }
        if capacity.is_nan() || capacity.is_sign_negative() {
            return Err(MincutError::InvalidCapacity { from, to, capacity });
        }

        let from_u32 = u32::try_from(from).map_err(|_| MincutError::InvalidNodeIndex {
            index: from,
            node_count: n,
        })?;
        let to_u32 = u32::try_from(to).map_err(|_| MincutError::InvalidNodeIndex {
            index: to,
            node_count: n,
        })?;

        let idx = self.staged_from.len();
        self.staged_from.push(from_u32);
        self.staged_to.push(to_u32);
        self.staged_cap.push(capacity);
        self.staged_inf.push(capacity.is_infinite());
        self.staged_tag.push(tag);
        Ok(idx)
    }

    fn finalize(&mut self, can_have_infinite_path: bool) {
        let n = self.num_nodes;
        let e_cnt = self.staged_from.len();
        let m2 = e_cnt.saturating_mul(2);

        self.deg.clear();
        self.deg.resize(n, 0);
        for i in 0..e_cnt {
            let u = self.staged_from[i] as usize;
            let v = self.staged_to[i] as usize;
            if let Some(d) = self.deg.get_mut(u) {
                *d = d.saturating_add(1);
            }
            if let Some(d) = self.deg.get_mut(v) {
                *d = d.saturating_add(1);
            }
        }

        self.head.clear();
        self.head.reserve(n.saturating_add(1));
        let mut acc = 0u32;
        self.head.push(0);
        for &d in &self.deg {
            acc = acc.saturating_add(d);
            self.head.push(acc);
        }

        self.cursor.clear();
        self.cursor.extend_from_slice(&self.head[..n]);

        self.to.resize(m2, 0);
        self.rev.resize(m2, 0);
        self.initial_caps.resize(m2, 0.0);
        self.edge_flags.resize(m2, 0);
        self.orig_to_fwd_csr.resize(e_cnt, 0);
        self.tags.resize(m2, None);

        for orig_idx in 0..e_cnt {
            let u_u32 = self.staged_from[orig_idx];
            let v_u32 = self.staged_to[orig_idx];
            let u = u_u32 as usize;
            let v = v_u32 as usize;

            let fwd_pos = self.cursor[u] as usize;
            self.cursor[u] = self.cursor[u].saturating_add(1);
            // Incrementing `cursor[u]` before reading `cursor[v]` guarantees self-loops (`u == v`)
            // receive distinct consecutive CSR slots (`rev_pos == fwd_pos + 1`).
            let rev_pos = self.cursor[v] as usize;
            self.cursor[v] = self.cursor[v].saturating_add(1);

            self.to[fwd_pos] = v_u32;
            self.rev[fwd_pos] = rev_pos as u32;
            self.initial_caps[fwd_pos] = self.staged_cap[orig_idx];
            self.edge_flags[fwd_pos] = EDGE_FLAG_IS_ORIGINAL
                | if self.staged_inf[orig_idx] {
                    EDGE_FLAG_IS_INFINITE
                } else {
                    0
                };
            self.orig_to_fwd_csr[orig_idx] = fwd_pos as u32;
            self.tags[fwd_pos] = self.staged_tag[orig_idx];

            self.to[rev_pos] = u_u32;
            self.rev[rev_pos] = fwd_pos as u32;
            self.initial_caps[rev_pos] = 0.0;
            self.edge_flags[rev_pos] = 0;
            self.tags[rev_pos] = None;
        }

        self.csr_id = next_csr_id();
        self.has_infinite_edges = can_have_infinite_path;
    }

    #[inline]
    fn as_view(&self) -> CsrView<'_, EdgeId> {
        CsrView {
            csr_id: self.csr_id,
            num_nodes: self.num_nodes,
            has_infinite_edges: self.has_infinite_edges,
            head: &self.head,
            to: &self.to,
            rev: &self.rev,
            initial_caps: &self.initial_caps,
            edge_flags: &self.edge_flags,
            orig_to_fwd_csr: &self.orig_to_fwd_csr,
            tags: &self.tags,
        }
    }
}

/// Reusable zero-allocation scratch workspace for [`DinicNetwork::solve_with_workspace`],
/// [`DinicNetwork::solve_with_disabled_mask`], and
/// [`crate::AirlockPlanner::plan_containment_with_workspace`].
///
/// Buffers grow on demand to match the largest network solved and are reused without
/// reallocating across subsequent solves and Split-Isolation iterations via generation-stamped
/// BFS/reachability arrays and O(k) touch-logged residual resets.
#[derive(Debug, Clone, Default)]
pub struct DinicWorkspace {
    scratch: DinicScratch,
    direct_csr: DirectCsrScratch,
    pub(crate) planner: PlannerScratch,
}

impl DinicWorkspace {
    /// Create an empty reusable workspace (buffers grow on demand and are reused across solves).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a workspace pre-allocated for a network of approximately `num_nodes` vertices
    /// and `num_edges` directed edges.
    #[must_use]
    pub fn with_capacity(num_nodes: usize, num_edges: usize) -> Self {
        Self {
            scratch: DinicScratch::with_capacity(num_nodes, num_edges),
            direct_csr: DirectCsrScratch::default(),
            planner: PlannerScratch::default(),
        }
    }

    pub(crate) fn begin_direct_csr(&mut self, num_nodes: usize) {
        self.direct_csr.begin(num_nodes);
    }

    pub(crate) fn push_direct_edge(
        &mut self,
        from: usize,
        to: usize,
        capacity: f64,
        tag: Option<EdgeId>,
    ) -> Result<usize, MincutError> {
        self.direct_csr.push_edge(from, to, capacity, tag)
    }

    pub(crate) fn finalize_direct_csr(&mut self, can_have_infinite_path: bool) {
        self.direct_csr.finalize(can_have_infinite_path);
    }

    /// Solve the direct CSR currently staged in `self.direct_csr`, reading disabled original
    /// edge indices from `self.planner.disabled_net_indices` and populating either
    /// `self.planner.cut_tags` (returns `Ok(true)`) or `self.planner.witness_tags` (returns
    /// `Ok(false)`) with zero per-iteration heap allocations.
    pub(crate) fn solve_direct_csr_from_planner(
        &mut self,
        source: usize,
        sink: usize,
    ) -> Result<bool, MincutError> {
        let csr = self.direct_csr.as_view();
        let scratch = &mut self.scratch;
        let planner = &mut self.planner;

        planner.cut_tags.clear();
        planner.witness_tags.clear();

        match run_dinic_core(
            &csr,
            source,
            sink,
            DisabledSpec::Indices(&planner.disabled_net_indices),
            scratch,
        )? {
            CoreOutcome::InfiniteFromPrecheck => {
                let mut curr = sink;
                while curr != source {
                    let prev = scratch.parent_node[curr] as usize;
                    let e = scratch.parent_edge[curr] as usize;
                    if (scratch.active_flags[e] & EDGE_FLAG_IS_ORIGINAL) != 0 {
                        if let Some(tag) = csr.tags[e] {
                            planner.witness_tags.push(tag);
                        }
                    }
                    curr = prev;
                }
                planner.witness_tags.reverse();
                Ok(false)
            }
            CoreOutcome::InfiniteFromDfs { .. } => {
                for &e_u32 in &scratch.stack_edges {
                    let e = e_u32 as usize;
                    if (scratch.active_flags[e] & EDGE_FLAG_IS_ORIGINAL) != 0 {
                        if let Some(tag) = csr.tags[e] {
                            planner.witness_tags.push(tag);
                        }
                    }
                }
                Ok(false)
            }
            CoreOutcome::Finite {
                cut_epoch,
                source_count,
                ..
            } => {
                for &u_u32 in &scratch.queue[..source_count] {
                    let u = u_u32 as usize;
                    let row_start = csr.head[u] as usize;
                    let row_end = csr.head[u + 1] as usize;
                    for e in row_start..row_end {
                        let flags = scratch.active_flags[e];
                        if (flags & EDGE_FLAG_IS_ORIGINAL) != 0 {
                            let cap = csr.initial_caps[e];
                            let is_inf = (flags & EDGE_FLAG_IS_INFINITE) != 0;
                            let v = csr.to[e] as usize;
                            if (is_inf || cap > 0.0) && scratch.reach_stamp[v] != cut_epoch {
                                if let Some(tag) = csr.tags[e] {
                                    planner.cut_tags.push(tag);
                                }
                            }
                        }
                    }
                }
                Ok(true)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn test_set_level_epoch(&mut self, level_epoch: u32) {
        self.scratch.level_epoch = level_epoch;
    }

    #[cfg(test)]
    pub(crate) fn test_set_reach_epoch(&mut self, reach_epoch: u32) {
        self.scratch.reach_epoch = reach_epoch;
    }

    #[cfg(test)]
    pub(crate) fn test_set_dirty_epoch(&mut self, dirty_epoch: u32) {
        self.scratch.dirty_epoch = dirty_epoch;
    }

    #[cfg(test)]
    pub(crate) const fn test_epochs(&self) -> (u32, u32, u32) {
        (
            self.scratch.level_epoch,
            self.scratch.reach_epoch,
            self.scratch.dirty_epoch,
        )
    }

    #[cfg(test)]
    pub(crate) fn test_dirty_edge_count(&self) -> usize {
        self.scratch.dirty_edges.len()
    }

    #[cfg(test)]
    pub(crate) const fn test_loaded_csr_id(&self) -> u64 {
        self.scratch.loaded_csr_id
    }

    #[cfg(test)]
    pub(crate) const fn test_direct_csr_id(&self) -> u64 {
        self.direct_csr.csr_id
    }
}

/// Directed edge recovered in a minimum $s$–$t$ cut or infinite-capacity witness path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CutEdge<T> {
    /// Source vertex index in [`DinicNetwork`].
    pub from: usize,
    /// Destination vertex index in [`DinicNetwork`].
    pub to: usize,
    /// Original edge capacity (`f64::INFINITY` for uncuttable edges).
    pub capacity: f64,
    /// Caller-supplied edge metadata tag (e.g., `bulkhead_graph::EdgeId`).
    pub tag: T,
}

/// Exact output of [`DinicNetwork::solve`] and [`DinicNetwork::solve_with_workspace`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DinicResult<T> {
    /// Maximum $s$–$t$ flow value (`f64::INFINITY` if an all-infinite $s \leadsto t$ path exists).
    pub max_flow: f64,
    /// Sum of original capacities of all edges in `cut_edges` (`f64::INFINITY` if uncuttable).
    pub total_cut_weight: f64,
    /// Exact minimum cut edge set: every original forward edge crossing from $S$ to $T$.
    pub cut_edges: Vec<CutEdge<T>>,
    /// Vertex indices in the source-reachable residual partition $S$.
    pub source_partition: Vec<usize>,
    /// Vertex indices in the sink partition $T = V \setminus S$.
    pub sink_partition: Vec<usize>,
    /// `true` iff a finite cut separates `source` from `sink`.
    pub has_finite_cut: bool,
    /// When `has_finite_cut == false`, original edges along a witness all-infinite $s \leadsto t$ path.
    pub infinite_witness_edges: Vec<CutEdge<T>>,
    /// Number of BFS level-graph phases executed.
    pub phases: usize,
    /// Exact solver wall-clock runtime in microseconds.
    pub solve_time_us: u64,
}

/// Directed capacitated flow network supporting exact flat-CSR Dinic max-flow / min-cut queries.
#[derive(Debug, Clone)]
pub struct DinicNetwork<T = ()> {
    num_nodes: usize,
    staged: Vec<StagedEdge<T>>,
    csr: OnceLock<CompiledCsr<T>>,
}

impl<T: Clone> DinicNetwork<T> {
    /// Create a new directed flow network with `num_nodes` vertices indexed `0..num_nodes`.
    #[must_use]
    pub fn new(num_nodes: usize) -> Self {
        Self {
            num_nodes,
            staged: Vec::new(),
            csr: OnceLock::new(),
        }
    }

    /// Create a new directed flow network pre-allocating edge capacity for `edge_capacity` edges.
    #[must_use]
    pub fn with_edge_capacity(num_nodes: usize, edge_capacity: usize) -> Self {
        Self {
            num_nodes,
            staged: Vec::with_capacity(edge_capacity),
            csr: OnceLock::new(),
        }
    }

    /// Number of vertices currently in the network.
    #[must_use]
    pub const fn node_count(&self) -> usize {
        self.num_nodes
    }

    /// Number of directed original edges inserted into the network.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.staged.len()
    }

    /// Append a new vertex and return its index.
    pub fn add_node(&mut self) -> usize {
        let id = self.num_nodes;
        self.num_nodes = self.num_nodes.saturating_add(1);
        self.csr = OnceLock::new();
        id
    }

    /// Add a directed edge `from -> to` with capacity `capacity` (`f64::INFINITY` = uncuttable),
    /// returning its stable original edge handle `0..edge_count()` (usable with
    /// [`Self::solve_with_disabled_mask`]).
    ///
    /// Rejects out-of-bounds vertices, `NaN`, and negative capacities without panicking.
    pub fn add_edge(
        &mut self,
        from: usize,
        to: usize,
        capacity: f64,
        tag: T,
    ) -> Result<usize, MincutError> {
        let n = self.num_nodes;
        if from >= n {
            return Err(MincutError::InvalidNodeIndex {
                index: from,
                node_count: n,
            });
        }
        if to >= n {
            return Err(MincutError::InvalidNodeIndex {
                index: to,
                node_count: n,
            });
        }
        if capacity.is_nan() || capacity.is_sign_negative() {
            return Err(MincutError::InvalidCapacity { from, to, capacity });
        }

        let from_u32 = u32::try_from(from).map_err(|_| MincutError::InvalidNodeIndex {
            index: from,
            node_count: n,
        })?;
        let to_u32 = u32::try_from(to).map_err(|_| MincutError::InvalidNodeIndex {
            index: to,
            node_count: n,
        })?;

        let edge_idx = self.staged.len();
        self.staged.push(StagedEdge {
            from: from_u32,
            to: to_u32,
            capacity,
            is_infinite: capacity.is_infinite(),
            tag,
        });
        self.csr = OnceLock::new();
        Ok(edge_idx)
    }

    /// Add a directed edge with an integer `u64` capacity, mapping `u64::MAX` to uncuttable
    /// infinite capacity (`f64::INFINITY`).
    pub fn add_edge_u64(
        &mut self,
        from: usize,
        to: usize,
        capacity: u64,
        tag: T,
    ) -> Result<usize, MincutError> {
        let cap = if capacity == u64::MAX {
            f64::INFINITY
        } else {
            capacity as f64
        };
        self.add_edge(from, to, cap, tag)
    }

    /// Convenience helper to add an uncuttable infinite-capacity edge (`f64::INFINITY`).
    pub fn add_immutable_edge(
        &mut self,
        from: usize,
        to: usize,
        tag: T,
    ) -> Result<usize, MincutError> {
        self.add_edge(from, to, f64::INFINITY, tag)
    }

    /// Solve maximum flow and exact minimum $s$–$t$ cut from `source` to `sink`.
    ///
    /// Operates on a local [`DinicWorkspace`] so the caller's network remains immutable and
    /// reusable across repeated queries.
    pub fn solve(&self, source: usize, sink: usize) -> Result<DinicResult<T>, MincutError> {
        let mut ws = DinicWorkspace::with_capacity(self.num_nodes, self.staged.len());
        self.solve_internal(source, sink, DisabledSpec::None, &mut ws)
    }

    /// Solve maximum flow and exact minimum $s$–$t$ cut reusing caller-supplied scratch buffers
    /// in `ws` (zero per-solve heap allocations once `ws` has been sized).
    pub fn solve_with_workspace(
        &self,
        source: usize,
        sink: usize,
        ws: &mut DinicWorkspace,
    ) -> Result<DinicResult<T>, MincutError> {
        self.solve_internal(source, sink, DisabledSpec::None, ws)
    }

    /// Solve maximum flow and exact minimum $s$–$t$ cut while logically disabling any original
    /// edge `i` for which `disabled.get(i) == Some(&true)`.
    ///
    /// Reuses both the compiled flat CSR adjacency structure and `ws` via O(k) touch-logged
    /// residual resets, avoiding full network rebuilds across multi-iteration Shared-Daemon
    /// Split-Isolation convergence loops.
    pub fn solve_with_disabled_mask(
        &self,
        source: usize,
        sink: usize,
        disabled: &[bool],
        ws: &mut DinicWorkspace,
    ) -> Result<DinicResult<T>, MincutError> {
        self.solve_internal(source, sink, DisabledSpec::Mask(disabled), ws)
    }

    fn compiled_csr(&self) -> &CompiledCsr<T> {
        self.csr.get_or_init(|| self.build_csr())
    }

    #[cfg(test)]
    pub(crate) fn test_csr_id(&self) -> u64 {
        self.compiled_csr().csr_id
    }

    #[cfg(test)]
    pub(crate) fn test_has_infinite_edges(&self) -> bool {
        self.compiled_csr().has_infinite_edges
    }

    fn build_csr(&self) -> CompiledCsr<T> {
        let n = self.num_nodes;
        let e_cnt = self.staged.len();
        let m2 = e_cnt.saturating_mul(2);

        let mut deg = vec![0u32; n];
        let mut has_infinite_edges = false;
        for e in &self.staged {
            if e.is_infinite {
                has_infinite_edges = true;
            }
            let u = e.from as usize;
            let v = e.to as usize;
            if let Some(d) = deg.get_mut(u) {
                *d = d.saturating_add(1);
            }
            if let Some(d) = deg.get_mut(v) {
                *d = d.saturating_add(1);
            }
        }

        let mut head = Vec::with_capacity(n.saturating_add(1));
        let mut acc = 0u32;
        head.push(0);
        for d in deg {
            acc = acc.saturating_add(d);
            head.push(acc);
        }

        let mut cursor = head[..n].to_vec();
        let mut to = vec![0u32; m2];
        let mut rev = vec![0u32; m2];
        let mut initial_caps = vec![0.0_f64; m2];
        let mut edge_flags = vec![0u8; m2];
        let mut orig_to_fwd_csr = vec![0u32; e_cnt];
        let mut tags: Vec<Option<T>> = vec![None; m2];

        for (orig_idx, e) in self.staged.iter().enumerate() {
            let u = e.from as usize;
            let v = e.to as usize;

            let fwd_pos = cursor[u] as usize;
            cursor[u] = cursor[u].saturating_add(1);
            // Incrementing `cursor[u]` before reading `cursor[v]` guarantees self-loops (`u == v`)
            // receive distinct consecutive CSR slots (`rev_pos == fwd_pos + 1`).
            let rev_pos = cursor[v] as usize;
            cursor[v] = cursor[v].saturating_add(1);

            to[fwd_pos] = e.to;
            rev[fwd_pos] = rev_pos as u32;
            initial_caps[fwd_pos] = e.capacity;
            edge_flags[fwd_pos] = EDGE_FLAG_IS_ORIGINAL
                | if e.is_infinite {
                    EDGE_FLAG_IS_INFINITE
                } else {
                    0
                };
            orig_to_fwd_csr[orig_idx] = fwd_pos as u32;
            tags[fwd_pos] = Some(e.tag.clone());

            to[rev_pos] = e.from;
            rev[rev_pos] = fwd_pos as u32;
            initial_caps[rev_pos] = 0.0;
            edge_flags[rev_pos] = 0;
            tags[rev_pos] = None;
        }

        CompiledCsr {
            csr_id: next_csr_id(),
            has_infinite_edges,
            head,
            to,
            rev,
            initial_caps,
            edge_flags,
            orig_to_fwd_csr,
            tags,
        }
    }

    fn solve_internal(
        &self,
        source: usize,
        sink: usize,
        disabled: DisabledSpec<'_>,
        ws: &mut DinicWorkspace,
    ) -> Result<DinicResult<T>, MincutError> {
        let start = Instant::now();
        let n = self.num_nodes;
        let csr = self.compiled_csr().as_view(n);
        let scratch = &mut ws.scratch;

        match run_dinic_core(&csr, source, sink, disabled, scratch)? {
            CoreOutcome::InfiniteFromPrecheck => {
                let mut witness = Vec::new();
                let mut curr = sink;
                while curr != source {
                    let prev = scratch.parent_node[curr] as usize;
                    let e = scratch.parent_edge[curr] as usize;
                    if (scratch.active_flags[e] & EDGE_FLAG_IS_ORIGINAL) != 0 {
                        if let Some(ref tag) = csr.tags[e] {
                            witness.push(CutEdge {
                                from: prev,
                                to: csr.to[e] as usize,
                                capacity: csr.initial_caps[e],
                                tag: tag.clone(),
                            });
                        }
                    }
                    curr = prev;
                }
                witness.reverse();
                let solve_time_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                Ok(DinicResult {
                    max_flow: f64::INFINITY,
                    total_cut_weight: f64::INFINITY,
                    cut_edges: Vec::new(),
                    source_partition: (0..n).collect(),
                    sink_partition: Vec::new(),
                    has_finite_cut: false,
                    infinite_witness_edges: witness,
                    phases: 0,
                    solve_time_us,
                })
            }
            CoreOutcome::InfiniteFromDfs { phases } => {
                let mut witness = Vec::new();
                for (idx, &e_u32) in scratch.stack_edges.iter().enumerate() {
                    let e = e_u32 as usize;
                    if (scratch.active_flags[e] & EDGE_FLAG_IS_ORIGINAL) != 0 {
                        if let Some(ref tag) = csr.tags[e] {
                            witness.push(CutEdge {
                                from: scratch.stack_nodes[idx] as usize,
                                to: csr.to[e] as usize,
                                capacity: csr.initial_caps[e],
                                tag: tag.clone(),
                            });
                        }
                    }
                }
                let solve_time_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                Ok(DinicResult {
                    max_flow: f64::INFINITY,
                    total_cut_weight: f64::INFINITY,
                    cut_edges: Vec::new(),
                    source_partition: (0..n).collect(),
                    sink_partition: Vec::new(),
                    has_finite_cut: false,
                    infinite_witness_edges: witness,
                    phases,
                    solve_time_us,
                })
            }
            CoreOutcome::Finite {
                max_flow,
                phases,
                cut_epoch,
                source_count,
            } => {
                let mut source_partition = Vec::with_capacity(source_count);
                let mut sink_partition = Vec::with_capacity(n.saturating_sub(source_count));
                for (v, &stamp) in scratch.reach_stamp[..n].iter().enumerate() {
                    if stamp == cut_epoch {
                        source_partition.push(v);
                    } else {
                        sink_partition.push(v);
                    }
                }

                let mut cut_edges = Vec::new();
                let mut total_cut_weight = 0.0_f64;
                for &u in &source_partition {
                    let row_start = csr.head[u] as usize;
                    let row_end = csr.head[u + 1] as usize;
                    for e in row_start..row_end {
                        let flags = scratch.active_flags[e];
                        if (flags & EDGE_FLAG_IS_ORIGINAL) != 0 {
                            let cap = csr.initial_caps[e];
                            let is_inf = (flags & EDGE_FLAG_IS_INFINITE) != 0;
                            let v = csr.to[e] as usize;
                            if (is_inf || cap > 0.0) && scratch.reach_stamp[v] != cut_epoch {
                                if let Some(ref tag) = csr.tags[e] {
                                    total_cut_weight += cap;
                                    cut_edges.push(CutEdge {
                                        from: u,
                                        to: v,
                                        capacity: cap,
                                        tag: tag.clone(),
                                    });
                                }
                            }
                        }
                    }
                }

                let solve_time_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                Ok(DinicResult {
                    max_flow,
                    total_cut_weight,
                    cut_edges,
                    source_partition,
                    sink_partition,
                    has_finite_cut: true,
                    infinite_witness_edges: Vec::new(),
                    phases,
                    solve_time_us,
                })
            }
        }
    }
}

enum CoreOutcome {
    Finite {
        max_flow: f64,
        phases: usize,
        cut_epoch: u32,
        source_count: usize,
    },
    InfiniteFromPrecheck,
    InfiniteFromDfs {
        phases: usize,
    },
}

fn prepare_csr_state<T>(
    csr: &CsrView<'_, T>,
    disabled: DisabledSpec<'_>,
    scratch: &mut DinicScratch,
) {
    let n = csr.num_nodes;
    let m2 = csr.initial_caps.len();

    scratch.ensure_node_buffers(n);

    if scratch.loaded_csr_id != csr.csr_id {
        scratch.residuals.clear();
        scratch.residuals.extend_from_slice(csr.initial_caps);
        scratch.active_flags.clear();
        scratch.active_flags.extend_from_slice(csr.edge_flags);
        scratch.dirty_edges.clear();
        scratch.prev_disabled_csr.clear();
        if scratch.edge_dirty_stamp.len() < m2 {
            scratch.edge_dirty_stamp.resize(m2, 0);
        }
        scratch.loaded_csr_id = csr.csr_id;
    } else {
        // O(k) touch-logged restore of only the half-edges augmented or disabled in the prior solve.
        for &e_u32 in &scratch.dirty_edges {
            let e = e_u32 as usize;
            scratch.residuals[e] = csr.initial_caps[e];
        }
        scratch.dirty_edges.clear();

        for &e_u32 in &scratch.prev_disabled_csr {
            let e = e_u32 as usize;
            scratch.residuals[e] = csr.initial_caps[e];
            scratch.active_flags[e] = csr.edge_flags[e];
        }
        scratch.prev_disabled_csr.clear();
    }

    match disabled {
        DisabledSpec::None => {}
        DisabledSpec::Mask(mask) => {
            let limit = mask.len().min(csr.orig_to_fwd_csr.len());
            for (orig_idx, &is_disabled) in mask[..limit].iter().enumerate() {
                if is_disabled {
                    let fwd_u32 = csr.orig_to_fwd_csr[orig_idx];
                    let fwd = fwd_u32 as usize;
                    let rev_u32 = csr.rev[fwd];
                    let rev = rev_u32 as usize;
                    scratch.residuals[fwd] = 0.0;
                    scratch.active_flags[fwd] = 0;
                    scratch.residuals[rev] = 0.0;
                    scratch.active_flags[rev] = 0;
                    scratch.prev_disabled_csr.push(fwd_u32);
                    scratch.prev_disabled_csr.push(rev_u32);
                }
            }
        }
        DisabledSpec::Indices(indices) => {
            for &orig_idx_u32 in indices {
                let orig_idx = orig_idx_u32 as usize;
                if let Some(&fwd_u32) = csr.orig_to_fwd_csr.get(orig_idx) {
                    let fwd = fwd_u32 as usize;
                    let rev_u32 = csr.rev[fwd];
                    let rev = rev_u32 as usize;
                    scratch.residuals[fwd] = 0.0;
                    scratch.active_flags[fwd] = 0;
                    scratch.residuals[rev] = 0.0;
                    scratch.active_flags[rev] = 0;
                    scratch.prev_disabled_csr.push(fwd_u32);
                    scratch.prev_disabled_csr.push(rev_u32);
                }
            }
        }
    }

    scratch.stack_nodes.clear();
    scratch.stack_edges.clear();
}

fn run_dinic_core<T>(
    csr: &CsrView<'_, T>,
    source: usize,
    sink: usize,
    disabled: DisabledSpec<'_>,
    scratch: &mut DinicScratch,
) -> Result<CoreOutcome, MincutError> {
    let n = csr.num_nodes;
    if source >= n {
        return Err(MincutError::InvalidNodeIndex {
            index: source,
            node_count: n,
        });
    }
    if sink >= n {
        return Err(MincutError::InvalidNodeIndex {
            index: sink,
            node_count: n,
        });
    }
    if source == sink {
        return Err(MincutError::SourceEqualsSink(source));
    }

    prepare_csr_state(csr, disabled, scratch);

    // O(1) skip when the network contains no infinite-capacity edges; otherwise run
    // generation-stamped infinite-path pre-check.
    if csr.has_infinite_edges && find_infinite_path_csr(csr, source, sink, scratch) {
        return Ok(CoreOutcome::InfiniteFromPrecheck);
    }

    let dirty_epoch = scratch.next_dirty_epoch();
    let mut max_flow = 0.0_f64;
    let mut phases = 0_usize;

    while let Some(level_epoch) = build_level_graph_csr(csr, source, sink, scratch) {
        phases = phases.saturating_add(1);
        scratch.stack_nodes.clear();
        scratch.stack_edges.clear();
        scratch.stack_nodes.push(source as u32);

        while let Some(&u_u32) = scratch.stack_nodes.last() {
            let u = u_u32 as usize;
            if u == sink {
                // Find bottleneck capacity along the current level-graph path.
                let mut bottleneck = f64::INFINITY;
                for &e_u32 in &scratch.stack_edges {
                    let e = e_u32 as usize;
                    if (scratch.active_flags[e] & EDGE_FLAG_IS_INFINITE) == 0
                        && scratch.residuals[e] < bottleneck
                    {
                        bottleneck = scratch.residuals[e];
                    }
                }

                // Zero-panic defense if an all-infinite path appears during DFS.
                if bottleneck.is_infinite() {
                    return Ok(CoreOutcome::InfiniteFromDfs { phases });
                }

                if bottleneck <= 0.0 {
                    scratch.stack_nodes.pop();
                    if let Some(prev_edge) = scratch.stack_edges.pop() {
                        if let Some(&parent) = scratch.stack_nodes.last() {
                            let p = parent as usize;
                            if scratch.cur[p] == prev_edge {
                                scratch.cur[p] = scratch.cur[p].saturating_add(1);
                            }
                        }
                    }
                    continue;
                }

                // Augment flow along the path, touch-logging modified half-edges, and locate
                // the shallowest saturated edge.
                let mut first_saturated: Option<usize> = None;
                let path_len = scratch.stack_edges.len();
                for idx in 0..path_len {
                    let e = scratch.stack_edges[idx] as usize;
                    let fwd_flags = scratch.active_flags[e];
                    let fwd_is_inf = (fwd_flags & EDGE_FLAG_IS_INFINITE) != 0;
                    if !fwd_is_inf {
                        let before = scratch.residuals[e];
                        let after = (before - bottleneck).max(0.0);
                        let snap_tol = before * SUB_SNAP_REL_EPS;
                        scratch.residuals[e] = if after <= snap_tol { 0.0 } else { after };
                        scratch.mark_edge_dirty(e, dirty_epoch);
                    }
                    if !is_usable(fwd_flags, scratch.residuals[e]) && first_saturated.is_none() {
                        first_saturated = Some(idx);
                    }

                    let rev_e = csr.rev[e] as usize;
                    let rev_flags = scratch.active_flags[rev_e];
                    if (rev_flags & EDGE_FLAG_IS_INFINITE) == 0 {
                        let updated = scratch.residuals[rev_e] + bottleneck;
                        let fwd_orig_cap = csr.initial_caps[e];
                        scratch.residuals[rev_e] = if (rev_flags & EDGE_FLAG_IS_ORIGINAL) != 0 {
                            updated.min(csr.initial_caps[rev_e])
                        } else if !fwd_is_inf && fwd_orig_cap > 0.0 {
                            updated.min(fwd_orig_cap)
                        } else {
                            updated.min(f64::MAX)
                        };
                        scratch.mark_edge_dirty(rev_e, dirty_epoch);
                    }
                }

                max_flow += bottleneck;

                // Rewind stack to the source side of the shallowest saturated edge.
                let rewind_to = first_saturated.unwrap_or(0);
                scratch.stack_nodes.truncate(rewind_to.saturating_add(1));
                scratch.stack_edges.truncate(rewind_to);
                if let Some(&rnode_u32) = scratch.stack_nodes.get(rewind_to) {
                    let rnode = rnode_u32 as usize;
                    let c = scratch.cur[rnode] as usize;
                    let row_end = csr.head[rnode + 1] as usize;
                    if c < row_end && !is_usable(scratch.active_flags[c], scratch.residuals[c]) {
                        scratch.cur[rnode] = scratch.cur[rnode].saturating_add(1);
                    }
                }
                continue;
            }

            // Current-arc pointer scan over flat CSR row `cur[u]..head[u + 1]`.
            let row_end = csr.head[u + 1];
            let next_lvl = scratch.level[u] + 1;
            let mut advanced = false;
            while scratch.cur[u] < row_end {
                let e = scratch.cur[u] as usize;
                if is_usable(scratch.active_flags[e], scratch.residuals[e]) {
                    let v = csr.to[e] as usize;
                    if scratch.level_stamp[v] == level_epoch && scratch.level[v] == next_lvl {
                        scratch.stack_edges.push(e as u32);
                        scratch.stack_nodes.push(v as u32);
                        advanced = true;
                        break;
                    }
                }
                scratch.cur[u] = scratch.cur[u].saturating_add(1);
            }

            if !advanced {
                // Dead end in this BFS level graph: prune vertex and backtrack.
                scratch.level_stamp[u] = 0;
                scratch.stack_nodes.pop();
                if let Some(prev_edge) = scratch.stack_edges.pop() {
                    if let Some(&parent) = scratch.stack_nodes.last() {
                        let p = parent as usize;
                        if scratch.cur[p] == prev_edge {
                            scratch.cur[p] = scratch.cur[p].saturating_add(1);
                        }
                    }
                }
            }
        }
    }

    // Recover exact (S, T) residual cut partition via generation-stamped flat-queue BFS.
    let cut_epoch = scratch.next_reach_epoch();
    let mut q_head = 0_usize;
    let mut q_tail = 0_usize;
    scratch.reach_stamp[source] = cut_epoch;
    scratch.queue[q_tail] = source as u32;
    q_tail += 1;

    while q_head < q_tail {
        let u = scratch.queue[q_head] as usize;
        q_head += 1;
        let row_start = csr.head[u] as usize;
        let row_end = csr.head[u + 1] as usize;
        for e in row_start..row_end {
            if is_usable(scratch.active_flags[e], scratch.residuals[e]) {
                let v = csr.to[e] as usize;
                if scratch.reach_stamp[v] != cut_epoch {
                    scratch.reach_stamp[v] = cut_epoch;
                    scratch.queue[q_tail] = v as u32;
                    q_tail += 1;
                }
            }
        }
    }

    Ok(CoreOutcome::Finite {
        max_flow,
        phases,
        cut_epoch,
        source_count: q_tail,
    })
}

fn find_infinite_path_csr<T>(
    csr: &CsrView<'_, T>,
    source: usize,
    sink: usize,
    scratch: &mut DinicScratch,
) -> bool {
    let epoch = scratch.next_reach_epoch();
    let mut q_head = 0_usize;
    let mut q_tail = 0_usize;
    scratch.reach_stamp[source] = epoch;
    scratch.queue[q_tail] = source as u32;
    q_tail += 1;

    while q_head < q_tail {
        let u = scratch.queue[q_head] as usize;
        q_head += 1;
        if u == sink {
            return true;
        }
        let row_start = csr.head[u] as usize;
        let row_end = csr.head[u + 1] as usize;
        for e in row_start..row_end {
            if (scratch.active_flags[e] & EDGE_FLAG_IS_INFINITE) != 0 {
                let v = csr.to[e] as usize;
                if scratch.reach_stamp[v] != epoch {
                    scratch.reach_stamp[v] = epoch;
                    scratch.parent_node[v] = u as u32;
                    scratch.parent_edge[v] = e as u32;
                    scratch.queue[q_tail] = v as u32;
                    q_tail += 1;
                }
            }
        }
    }

    false
}

fn build_level_graph_csr<T>(
    csr: &CsrView<'_, T>,
    source: usize,
    sink: usize,
    scratch: &mut DinicScratch,
) -> Option<u32> {
    let epoch = scratch.next_level_epoch();
    let mut q_head = 0_usize;
    let mut q_tail = 0_usize;

    scratch.level_stamp[source] = epoch;
    scratch.level[source] = 0;
    scratch.cur[source] = csr.head[source];
    scratch.queue[q_tail] = source as u32;
    q_tail += 1;

    while q_head < q_tail {
        let u = scratch.queue[q_head] as usize;
        q_head += 1;
        let u_lvl = scratch.level[u];
        if scratch.level_stamp[sink] == epoch && u_lvl >= scratch.level[sink] {
            break;
        }
        let next_lvl = u_lvl + 1;
        let row_start = csr.head[u] as usize;
        let row_end = csr.head[u + 1] as usize;
        for e in row_start..row_end {
            if is_usable(scratch.active_flags[e], scratch.residuals[e]) {
                let v = csr.to[e] as usize;
                if scratch.level_stamp[v] != epoch {
                    scratch.level_stamp[v] = epoch;
                    scratch.level[v] = next_lvl;
                    scratch.cur[v] = csr.head[v];
                    if v != sink {
                        scratch.queue[q_tail] = v as u32;
                        q_tail += 1;
                    }
                }
            }
        }
    }

    if scratch.level_stamp[sink] == epoch {
        Some(epoch)
    } else {
        None
    }
}
