//! Pure-Rust, exact, iterative Dinic maximum-flow / minimum $s$–$t$ cut solver.
//!
//! Features:
//! - `#![forbid(unsafe_code)]`, zero recursion (explicit DFS stack — immune to stack overflow),
//!   and zero panics on adversarial inputs.
//! - BFS level-graph construction + iterative blocking-flow DFS with current-arc pointer
//!   optimization (`O(V^2 E)` worst case, `O(E sqrt(V))` on unit networks).
//! - Native support for uncuttable infinite-capacity edges (`f64::INFINITY` and `u64::MAX`)
//!   without IEEE-754 `inf - inf = NaN` corruption.
//! - Exact minimum $s$–$t$ cut edge recovery across the residual $(S, T)$ partition, plus exact
//!   infinite-path witness edge recovery when no finite cut exists.

use std::collections::VecDeque;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::error::MincutError;

/// Relative floating-point dust snap tolerance during residual subtraction.
/// Eliminates sub-ULP rounding residue (e.g. `0.3 - 0.1 - 0.2`) without blocking
/// small legitimate capacities or reverse-edge backflow across huge-capacity edges.
const SUB_SNAP_REL_EPS: f64 = 8.0 * f64::EPSILON;

/// Directed edge stored inside [`DinicNetwork`]'s residual adjacency list.
#[derive(Debug, Clone)]
struct ResidualEdge<T> {
    to: usize,
    rev: usize,
    residual: f64,
    original_cap: f64,
    is_infinite: bool,
    is_original: bool,
    tag: Option<T>,
}

impl<T> ResidualEdge<T> {
    #[inline]
    fn is_usable(&self) -> bool {
        self.is_infinite || self.residual > 0.0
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

/// Exact output of [`DinicNetwork::solve`].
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

/// Directed capacitated flow network supporting exact Dinic max-flow / min-cut queries.
#[derive(Debug, Clone)]
pub struct DinicNetwork<T = ()> {
    adj: Vec<Vec<ResidualEdge<T>>>,
    original_edge_count: usize,
}

impl<T: Clone> DinicNetwork<T> {
    /// Create a new directed flow network with `num_nodes` vertices indexed `0..num_nodes`.
    #[must_use]
    pub fn new(num_nodes: usize) -> Self {
        Self {
            adj: vec![Vec::new(); num_nodes],
            original_edge_count: 0,
        }
    }

    /// Number of vertices currently in the network.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.adj.len()
    }

    /// Number of directed original edges inserted into the network.
    #[must_use]
    pub const fn edge_count(&self) -> usize {
        self.original_edge_count
    }

    /// Append a new vertex and return its index.
    pub fn add_node(&mut self) -> usize {
        let id = self.adj.len();
        self.adj.push(Vec::new());
        id
    }

    /// Add a directed edge `from -> to` with capacity `capacity` (`f64::INFINITY` = uncuttable).
    ///
    /// Rejects out-of-bounds vertices, `NaN`, and negative capacities without panicking.
    pub fn add_edge(
        &mut self,
        from: usize,
        to: usize,
        capacity: f64,
        tag: T,
    ) -> Result<usize, MincutError> {
        let n = self.adj.len();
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

        let is_infinite = capacity.is_infinite();

        let fwd_idx = self.adj[from].len();
        let rev_idx = if from == to {
            fwd_idx + 1
        } else {
            self.adj[to].len()
        };

        self.adj[from].push(ResidualEdge {
            to,
            rev: rev_idx,
            residual: capacity,
            original_cap: capacity,
            is_infinite,
            is_original: true,
            tag: Some(tag),
        });
        self.adj[to].push(ResidualEdge {
            to: from,
            rev: fwd_idx,
            residual: 0.0,
            original_cap: 0.0,
            is_infinite: false,
            is_original: false,
            tag: None,
        });

        self.original_edge_count = self.original_edge_count.saturating_add(1);
        Ok(fwd_idx)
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
    /// Operates on a working copy of the residual graph so the caller's network remains
    /// immutable and reusable across repeated queries.
    pub fn solve(&self, source: usize, sink: usize) -> Result<DinicResult<T>, MincutError> {
        let n = self.adj.len();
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

        // Fast pre-check: if an all-infinite path exists from source to sink, no finite cut
        // can separate them. Return immediately with the exact witness edge path.
        if let Some(witness) = self.find_infinite_path(source, sink) {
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

        let mut work = self.adj.clone();
        let mut level = vec![-1_i32; n];
        let mut cur = vec![0_usize; n];
        let mut queue = VecDeque::with_capacity(n);
        let mut stack_nodes: Vec<usize> = Vec::with_capacity(n);
        let mut stack_edges: Vec<usize> = Vec::with_capacity(n);

        let mut max_flow = 0.0_f64;
        let mut phases = 0_usize;

        while build_level_graph(&work, source, sink, &mut level, &mut queue) {
            phases = phases.saturating_add(1);
            cur.fill(0);
            stack_nodes.clear();
            stack_edges.clear();
            stack_nodes.push(source);

            while let Some(&u) = stack_nodes.last() {
                if u == sink {
                    // Find bottleneck capacity along the current level-graph path.
                    let mut bottleneck = f64::INFINITY;
                    for (idx, &edge_pos) in stack_edges.iter().enumerate() {
                        let from = stack_nodes[idx];
                        let edge = &work[from][edge_pos];
                        if !edge.is_infinite && edge.residual < bottleneck {
                            bottleneck = edge.residual;
                        }
                    }

                    // Guard against an all-infinite residual path (should already be caught
                    // by the pre-check, but handled cleanly here as a zero-panic defense).
                    if bottleneck.is_infinite() {
                        let mut witness = Vec::new();
                        for (idx, &edge_pos) in stack_edges.iter().enumerate() {
                            let from = stack_nodes[idx];
                            let edge = &work[from][edge_pos];
                            if edge.is_original {
                                if let Some(ref tag) = edge.tag {
                                    witness.push(CutEdge {
                                        from,
                                        to: edge.to,
                                        capacity: edge.original_cap,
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
                        // Edge became unusable; rewind one step and advance current-arc.
                        stack_nodes.pop();
                        if let Some(prev_edge_pos) = stack_edges.pop() {
                            if let Some(&parent) = stack_nodes.last() {
                                if cur[parent] == prev_edge_pos {
                                    cur[parent] += 1;
                                }
                            }
                        }
                        continue;
                    }

                    // Augment flow along the path and locate the shallowest saturated edge.
                    let mut first_saturated: Option<usize> = None;
                    for (idx, &edge_pos) in stack_edges.iter().enumerate() {
                        let from = stack_nodes[idx];
                        let (to, rev_pos, fwd_is_infinite, fwd_original_cap) = {
                            let edge = &mut work[from][edge_pos];
                            if !edge.is_infinite {
                                let before = edge.residual;
                                let after = (before - bottleneck).max(0.0);
                                let snap_tol = before * SUB_SNAP_REL_EPS;
                                edge.residual = if after <= snap_tol { 0.0 } else { after };
                            }
                            if !edge.is_usable() && first_saturated.is_none() {
                                first_saturated = Some(idx);
                            }
                            (edge.to, edge.rev, edge.is_infinite, edge.original_cap)
                        };
                        let rev = &mut work[to][rev_pos];
                        if !rev.is_infinite {
                            let updated = rev.residual + bottleneck;
                            rev.residual = if rev.is_original {
                                updated.min(rev.original_cap)
                            } else if !fwd_is_infinite && fwd_original_cap > 0.0 {
                                updated.min(fwd_original_cap)
                            } else {
                                updated.min(f64::MAX)
                            };
                        }
                    }

                    max_flow += bottleneck;

                    // Rewind stack to the source side of the shallowest saturated edge.
                    let rewind_to = first_saturated.unwrap_or(0);
                    stack_nodes.truncate(rewind_to + 1);
                    stack_edges.truncate(rewind_to);
                    let rnode = stack_nodes[rewind_to];
                    if cur[rnode] < work[rnode].len() && !work[rnode][cur[rnode]].is_usable() {
                        cur[rnode] += 1;
                    }
                    continue;
                }

                // Current-arc pointer scan for next admissible level-graph edge.
                let mut advanced = false;
                while cur[u] < work[u].len() {
                    let edge_pos = cur[u];
                    let edge = &work[u][edge_pos];
                    if edge.is_usable() && level[edge.to] == level[u] + 1 {
                        stack_edges.push(edge_pos);
                        stack_nodes.push(edge.to);
                        advanced = true;
                        break;
                    }
                    cur[u] += 1;
                }

                if !advanced {
                    // Dead end in this BFS level graph: prune vertex and backtrack.
                    level[u] = -1;
                    stack_nodes.pop();
                    if let Some(prev_edge_pos) = stack_edges.pop() {
                        if let Some(&parent) = stack_nodes.last() {
                            if cur[parent] == prev_edge_pos {
                                cur[parent] += 1;
                            }
                        }
                    }
                }
            }
        }

        // Recover exact (S, T) residual cut partition via BFS from `source`.
        let mut reachable = vec![false; n];
        queue.clear();
        reachable[source] = true;
        queue.push_back(source);
        while let Some(u) = queue.pop_front() {
            for edge in &work[u] {
                if edge.is_usable() && !reachable[edge.to] {
                    reachable[edge.to] = true;
                    queue.push_back(edge.to);
                }
            }
        }

        let mut source_partition = Vec::new();
        let mut sink_partition = Vec::new();
        for (v, &in_s) in reachable.iter().enumerate() {
            if in_s {
                source_partition.push(v);
            } else {
                sink_partition.push(v);
            }
        }

        let mut cut_edges = Vec::new();
        let mut total_cut_weight = 0.0_f64;
        for &u in &source_partition {
            for edge in &work[u] {
                if edge.is_original
                    && (edge.is_infinite || edge.original_cap > 0.0)
                    && !reachable[edge.to]
                {
                    if let Some(ref tag) = edge.tag {
                        total_cut_weight += edge.original_cap;
                        cut_edges.push(CutEdge {
                            from: u,
                            to: edge.to,
                            capacity: edge.original_cap,
                            tag: tag.clone(),
                        });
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

    /// Shortest-path BFS over strictly infinite-capacity forward edges from `source` to `sink`.
    fn find_infinite_path(&self, source: usize, sink: usize) -> Option<Vec<CutEdge<T>>> {
        let n = self.adj.len();
        let mut visited = vec![false; n];
        let mut parent: Vec<Option<(usize, usize)>> = vec![None; n];
        let mut queue = VecDeque::new();

        visited[source] = true;
        queue.push_back(source);

        while let Some(u) = queue.pop_front() {
            if u == sink {
                break;
            }
            for (edge_pos, edge) in self.adj[u].iter().enumerate() {
                if edge.is_infinite && !visited[edge.to] {
                    visited[edge.to] = true;
                    parent[edge.to] = Some((u, edge_pos));
                    queue.push_back(edge.to);
                }
            }
        }

        if !visited[sink] {
            return None;
        }

        let mut path = Vec::new();
        let mut curr = sink;
        while let Some((prev, edge_pos)) = parent[curr] {
            let edge = &self.adj[prev][edge_pos];
            if edge.is_original {
                if let Some(ref tag) = edge.tag {
                    path.push(CutEdge {
                        from: prev,
                        to: edge.to,
                        capacity: edge.original_cap,
                        tag: tag.clone(),
                    });
                }
            }
            curr = prev;
        }
        path.reverse();
        Some(path)
    }
}

fn build_level_graph<T>(
    work: &[Vec<ResidualEdge<T>>],
    source: usize,
    sink: usize,
    level: &mut [i32],
    queue: &mut VecDeque<usize>,
) -> bool {
    level.fill(-1);
    queue.clear();
    level[source] = 0;
    queue.push_back(source);

    while let Some(u) = queue.pop_front() {
        let next_lvl = level[u] + 1;
        for edge in &work[u] {
            if edge.is_usable() && level[edge.to] == -1 {
                level[edge.to] = next_lvl;
                if edge.to != sink {
                    queue.push_back(edge.to);
                }
            }
        }
    }

    level[sink] != -1
}
