//! Pure-Rust, exact, iterative Dinic maximum-flow / minimum $s$–$t$ cut solver backed by a
//! flat Structure-of-Arrays Compressed Sparse Row (CSR) representation and reusable zero-allocation
//! [`DinicWorkspace`] scratch buffers.
//!
//! Features:
//! - `#![forbid(unsafe_code)]`, zero recursion (explicit DFS stack — immune to stack overflow),
//!   and zero panics on adversarial inputs.
//! - Flat SoA CSR (`head`, `to`, `rev`, `initial_caps`, `edge_flags`, `tags`) keeping hot BFS/DFS
//!   arrays tightly cache-packed and never touching or cloning edge metadata tags during solving.
//! - Reusable [`DinicWorkspace`] eliminating per-solve heap allocations (`solve_with_workspace`
//!   and `solve_with_disabled_mask` for zero-rebuild Split-Isolation convergence).
//! - Native support for uncuttable infinite-capacity edges (`f64::INFINITY` and `u64::MAX`)
//!   without IEEE-754 `inf - inf = NaN` corruption.
//! - Exact minimum $s$–$t$ cut edge recovery across the residual $(S, T)$ partition, plus exact
//!   infinite-path witness edge recovery when no finite cut exists.

use std::sync::OnceLock;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::error::MincutError;

/// Relative floating-point dust snap tolerance during residual subtraction.
/// Eliminates sub-ULP rounding residue (e.g. `0.3 - 0.1 - 0.2`) without blocking
/// small legitimate capacities or reverse-edge backflow across huge-capacity edges.
const SUB_SNAP_REL_EPS: f64 = 8.0 * f64::EPSILON;

/// Bit 0 in `edge_flags` / `active_flags`: uncuttable infinite-capacity forward edge.
const EDGE_FLAG_IS_INFINITE: u8 = 0x01;
/// Bit 1 in `edge_flags` / `active_flags`: original caller-inserted directed forward edge.
const EDGE_FLAG_IS_ORIGINAL: u8 = 0x02;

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

/// Reusable zero-allocation scratch workspace for [`DinicNetwork::solve_with_workspace`],
/// [`DinicNetwork::solve_with_disabled_mask`], and
/// [`crate::AirlockPlanner::plan_containment_with_workspace`].
///
/// Buffers grow on demand to match the largest network solved and are reused without
/// reallocating across subsequent solves and Split-Isolation iterations.
#[derive(Debug, Clone, Default)]
pub struct DinicWorkspace {
    residuals: Vec<f64>,
    active_flags: Vec<u8>,
    level: Vec<i32>,
    cur: Vec<u32>,
    queue: Vec<u32>,
    stack_nodes: Vec<u32>,
    stack_edges: Vec<u32>,
    reachable: Vec<u8>,
    parent_node: Vec<u32>,
    parent_edge: Vec<u32>,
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
        let half_edges = num_edges.saturating_mul(2);
        Self {
            residuals: Vec::with_capacity(half_edges),
            active_flags: Vec::with_capacity(half_edges),
            level: Vec::with_capacity(num_nodes),
            cur: Vec::with_capacity(num_nodes),
            queue: Vec::with_capacity(num_nodes),
            stack_nodes: Vec::with_capacity(num_nodes),
            stack_edges: Vec::with_capacity(num_nodes),
            reachable: Vec::with_capacity(num_nodes),
            parent_node: Vec::with_capacity(num_nodes),
            parent_edge: Vec::with_capacity(num_nodes),
        }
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
        self.solve_internal(source, sink, None, &mut ws)
    }

    /// Solve maximum flow and exact minimum $s$–$t$ cut reusing caller-supplied scratch buffers
    /// in `ws` (zero per-solve heap allocations once `ws` has been sized).
    pub fn solve_with_workspace(
        &self,
        source: usize,
        sink: usize,
        ws: &mut DinicWorkspace,
    ) -> Result<DinicResult<T>, MincutError> {
        self.solve_internal(source, sink, None, ws)
    }

    /// Solve maximum flow and exact minimum $s$–$t$ cut while logically disabling any original
    /// edge `i` for which `disabled.get(i) == Some(&true)`.
    ///
    /// Reuses both the compiled flat CSR adjacency structure and `ws`, avoiding full network
    /// rebuilds across multi-iteration Shared-Daemon Split-Isolation convergence loops.
    pub fn solve_with_disabled_mask(
        &self,
        source: usize,
        sink: usize,
        disabled: &[bool],
        ws: &mut DinicWorkspace,
    ) -> Result<DinicResult<T>, MincutError> {
        self.solve_internal(source, sink, Some(disabled), ws)
    }

    fn compiled_csr(&self) -> &CompiledCsr<T> {
        self.csr.get_or_init(|| self.build_csr())
    }

    fn build_csr(&self) -> CompiledCsr<T> {
        let n = self.num_nodes;
        let e_cnt = self.staged.len();
        let m2 = e_cnt.saturating_mul(2);

        let mut deg = vec![0u32; n];
        for e in &self.staged {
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
        disabled: Option<&[bool]>,
        ws: &mut DinicWorkspace,
    ) -> Result<DinicResult<T>, MincutError> {
        let n = self.num_nodes;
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

        let start = Instant::now();
        let csr = self.compiled_csr();

        // Initialize workspace buffers without heap allocations when capacity is already sufficient.
        ws.residuals.clear();
        ws.residuals.extend_from_slice(&csr.initial_caps);
        ws.active_flags.clear();
        ws.active_flags.extend_from_slice(&csr.edge_flags);

        if let Some(mask) = disabled {
            let limit = mask.len().min(csr.orig_to_fwd_csr.len());
            for (orig_idx, &is_disabled) in mask[..limit].iter().enumerate() {
                if is_disabled {
                    let fwd = csr.orig_to_fwd_csr[orig_idx] as usize;
                    ws.residuals[fwd] = 0.0;
                    ws.active_flags[fwd] = 0;
                    let rev = csr.rev[fwd] as usize;
                    ws.residuals[rev] = 0.0;
                    ws.active_flags[rev] = 0;
                }
            }
        }

        ws.level.resize(n, -1);
        ws.cur.resize(n, 0);
        ws.queue.resize(n, 0);
        ws.stack_nodes.clear();
        ws.stack_edges.clear();
        ws.reachable.resize(n, 0);
        ws.parent_node.resize(n, 0);
        ws.parent_edge.resize(n, 0);

        // Fast pre-check: if an all-infinite path exists from source to sink, no finite cut
        // can separate them. Return immediately with the exact witness edge path.
        if let Some(witness) = find_infinite_path_csr(csr, source, sink, ws) {
            let solve_time_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
            return Ok(DinicResult {
                max_flow: f64::INFINITY,
                total_cut_weight: f64::INFINITY,
                cut_edges: Vec::new(),
                source_partition: (0..n).collect(),
                sink_partition: Vec::new(),
                has_finite_cut: false,
                infinite_witness_edges: witness,
                phases: 0,
                solve_time_us,
            });
        }

        let mut max_flow = 0.0_f64;
        let mut phases = 0_usize;

        while build_level_graph_csr(csr, source, sink, ws) {
            phases = phases.saturating_add(1);
            ws.cur.copy_from_slice(&csr.head[..n]);
            ws.stack_nodes.clear();
            ws.stack_edges.clear();
            ws.stack_nodes.push(source as u32);

            while let Some(&u_u32) = ws.stack_nodes.last() {
                let u = u_u32 as usize;
                if u == sink {
                    // Find bottleneck capacity along the current level-graph path.
                    let mut bottleneck = f64::INFINITY;
                    for &e_u32 in &ws.stack_edges {
                        let e = e_u32 as usize;
                        if (ws.active_flags[e] & EDGE_FLAG_IS_INFINITE) == 0
                            && ws.residuals[e] < bottleneck
                        {
                            bottleneck = ws.residuals[e];
                        }
                    }

                    // Zero-panic defense if an all-infinite path appears during DFS.
                    if bottleneck.is_infinite() {
                        let mut witness = Vec::new();
                        for (idx, &e_u32) in ws.stack_edges.iter().enumerate() {
                            let e = e_u32 as usize;
                            if (ws.active_flags[e] & EDGE_FLAG_IS_ORIGINAL) != 0 {
                                if let Some(ref tag) = csr.tags[e] {
                                    witness.push(CutEdge {
                                        from: ws.stack_nodes[idx] as usize,
                                        to: csr.to[e] as usize,
                                        capacity: csr.initial_caps[e],
                                        tag: tag.clone(),
                                    });
                                }
                            }
                        }
                        let solve_time_us =
                            u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                        return Ok(DinicResult {
                            max_flow: f64::INFINITY,
                            total_cut_weight: f64::INFINITY,
                            cut_edges: Vec::new(),
                            source_partition: (0..n).collect(),
                            sink_partition: Vec::new(),
                            has_finite_cut: false,
                            infinite_witness_edges: witness,
                            phases,
                            solve_time_us,
                        });
                    }

                    if bottleneck <= 0.0 {
                        ws.stack_nodes.pop();
                        if let Some(prev_edge) = ws.stack_edges.pop() {
                            if let Some(&parent) = ws.stack_nodes.last() {
                                let p = parent as usize;
                                if ws.cur[p] == prev_edge {
                                    ws.cur[p] = ws.cur[p].saturating_add(1);
                                }
                            }
                        }
                        continue;
                    }

                    // Augment flow along the path and locate the shallowest saturated edge.
                    let mut first_saturated: Option<usize> = None;
                    for (idx, &e_u32) in ws.stack_edges.iter().enumerate() {
                        let e = e_u32 as usize;
                        let fwd_flags = ws.active_flags[e];
                        let fwd_is_inf = (fwd_flags & EDGE_FLAG_IS_INFINITE) != 0;
                        if !fwd_is_inf {
                            let before = ws.residuals[e];
                            let after = (before - bottleneck).max(0.0);
                            let snap_tol = before * SUB_SNAP_REL_EPS;
                            ws.residuals[e] = if after <= snap_tol { 0.0 } else { after };
                        }
                        if !is_usable(fwd_flags, ws.residuals[e]) && first_saturated.is_none() {
                            first_saturated = Some(idx);
                        }

                        let rev_e = csr.rev[e] as usize;
                        let rev_flags = ws.active_flags[rev_e];
                        if (rev_flags & EDGE_FLAG_IS_INFINITE) == 0 {
                            let updated = ws.residuals[rev_e] + bottleneck;
                            let fwd_orig_cap = csr.initial_caps[e];
                            ws.residuals[rev_e] = if (rev_flags & EDGE_FLAG_IS_ORIGINAL) != 0 {
                                updated.min(csr.initial_caps[rev_e])
                            } else if !fwd_is_inf && fwd_orig_cap > 0.0 {
                                updated.min(fwd_orig_cap)
                            } else {
                                updated.min(f64::MAX)
                            };
                        }
                    }

                    max_flow += bottleneck;

                    // Rewind stack to the source side of the shallowest saturated edge.
                    let rewind_to = first_saturated.unwrap_or(0);
                    ws.stack_nodes.truncate(rewind_to.saturating_add(1));
                    ws.stack_edges.truncate(rewind_to);
                    if let Some(&rnode_u32) = ws.stack_nodes.get(rewind_to) {
                        let rnode = rnode_u32 as usize;
                        let c = ws.cur[rnode] as usize;
                        let row_end = csr.head[rnode + 1] as usize;
                        if c < row_end && !is_usable(ws.active_flags[c], ws.residuals[c]) {
                            ws.cur[rnode] = ws.cur[rnode].saturating_add(1);
                        }
                    }
                    continue;
                }

                // Current-arc pointer scan over flat CSR row `cur[u]..head[u + 1]`.
                let row_end = csr.head[u + 1];
                let next_lvl = ws.level[u] + 1;
                let mut advanced = false;
                while ws.cur[u] < row_end {
                    let e = ws.cur[u] as usize;
                    if is_usable(ws.active_flags[e], ws.residuals[e]) {
                        let v = csr.to[e] as usize;
                        if ws.level[v] == next_lvl {
                            ws.stack_edges.push(e as u32);
                            ws.stack_nodes.push(v as u32);
                            advanced = true;
                            break;
                        }
                    }
                    ws.cur[u] = ws.cur[u].saturating_add(1);
                }

                if !advanced {
                    // Dead end in this BFS level graph: prune vertex and backtrack.
                    ws.level[u] = -1;
                    ws.stack_nodes.pop();
                    if let Some(prev_edge) = ws.stack_edges.pop() {
                        if let Some(&parent) = ws.stack_nodes.last() {
                            let p = parent as usize;
                            if ws.cur[p] == prev_edge {
                                ws.cur[p] = ws.cur[p].saturating_add(1);
                            }
                        }
                    }
                }
            }
        }

        // Recover exact (S, T) residual cut partition via flat-queue BFS from `source`.
        ws.reachable.fill(0);
        let mut q_head = 0_usize;
        let mut q_tail = 0_usize;
        ws.reachable[source] = 1;
        ws.queue[q_tail] = source as u32;
        q_tail += 1;

        while q_head < q_tail {
            let u = ws.queue[q_head] as usize;
            q_head += 1;
            let row_start = csr.head[u] as usize;
            let row_end = csr.head[u + 1] as usize;
            for e in row_start..row_end {
                if is_usable(ws.active_flags[e], ws.residuals[e]) {
                    let v = csr.to[e] as usize;
                    if ws.reachable[v] == 0 {
                        ws.reachable[v] = 1;
                        ws.queue[q_tail] = v as u32;
                        q_tail += 1;
                    }
                }
            }
        }

        let mut source_partition = Vec::with_capacity(q_tail);
        let mut sink_partition = Vec::with_capacity(n.saturating_sub(q_tail));
        for (v, &in_s) in ws.reachable.iter().enumerate() {
            if in_s != 0 {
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
                let flags = ws.active_flags[e];
                if (flags & EDGE_FLAG_IS_ORIGINAL) != 0 {
                    let cap = csr.initial_caps[e];
                    let is_inf = (flags & EDGE_FLAG_IS_INFINITE) != 0;
                    let v = csr.to[e] as usize;
                    if (is_inf || cap > 0.0) && ws.reachable[v] == 0 {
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

fn find_infinite_path_csr<T: Clone>(
    csr: &CompiledCsr<T>,
    source: usize,
    sink: usize,
    ws: &mut DinicWorkspace,
) -> Option<Vec<CutEdge<T>>> {
    ws.reachable.fill(0);
    let mut q_head = 0_usize;
    let mut q_tail = 0_usize;
    ws.reachable[source] = 1;
    ws.queue[q_tail] = source as u32;
    q_tail += 1;

    let mut found = false;
    while q_head < q_tail {
        let u = ws.queue[q_head] as usize;
        q_head += 1;
        if u == sink {
            found = true;
            break;
        }
        let row_start = csr.head[u] as usize;
        let row_end = csr.head[u + 1] as usize;
        for e in row_start..row_end {
            if (ws.active_flags[e] & EDGE_FLAG_IS_INFINITE) != 0 {
                let v = csr.to[e] as usize;
                if ws.reachable[v] == 0 {
                    ws.reachable[v] = 1;
                    ws.parent_node[v] = u as u32;
                    ws.parent_edge[v] = e as u32;
                    ws.queue[q_tail] = v as u32;
                    q_tail += 1;
                }
            }
        }
    }

    if !found {
        return None;
    }

    let mut path = Vec::new();
    let mut curr = sink;
    while curr != source {
        let prev = ws.parent_node[curr] as usize;
        let e = ws.parent_edge[curr] as usize;
        if (ws.active_flags[e] & EDGE_FLAG_IS_ORIGINAL) != 0 {
            if let Some(ref tag) = csr.tags[e] {
                path.push(CutEdge {
                    from: prev,
                    to: csr.to[e] as usize,
                    capacity: csr.initial_caps[e],
                    tag: tag.clone(),
                });
            }
        }
        curr = prev;
    }
    path.reverse();
    Some(path)
}

fn build_level_graph_csr<T>(
    csr: &CompiledCsr<T>,
    source: usize,
    sink: usize,
    ws: &mut DinicWorkspace,
) -> bool {
    ws.level.fill(-1);
    let mut q_head = 0_usize;
    let mut q_tail = 0_usize;
    ws.level[source] = 0;
    ws.queue[q_tail] = source as u32;
    q_tail += 1;

    while q_head < q_tail {
        let u = ws.queue[q_head] as usize;
        q_head += 1;
        let next_lvl = ws.level[u] + 1;
        let row_start = csr.head[u] as usize;
        let row_end = csr.head[u + 1] as usize;
        for e in row_start..row_end {
            if is_usable(ws.active_flags[e], ws.residuals[e]) {
                let v = csr.to[e] as usize;
                if ws.level[v] == -1 {
                    ws.level[v] = next_lvl;
                    if v != sink {
                        ws.queue[q_tail] = v as u32;
                        q_tail += 1;
                    }
                }
            }
        }
    }

    ws.level[sink] != -1
}
