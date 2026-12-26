//! Shadow-mode dry-run min-cut containment simulator for `bulkhead watch --shadow-sim`
//! and `bulkhead mincut-sim`.
//!
//! Evaluates **Airlock** collateral-capped surgical min-cut side-by-side against:
//! - **Naive Process-Kill** (terminating compromised/tainted processes and fork descendants,
//!   demonstrating shared-daemon self-DoS blast radius), and
//! - **Naive Host-Quarantine** (isolating host network egress and freezing affected cgroups,
//!   demonstrating catastrophic healthy-work destruction).

use std::collections::{BTreeSet, VecDeque};
use std::time::Instant;

use bulkhead_graph::{CausalGraph, EdgeId, NodeId, NodeKind};
use bulkhead_protocol::{CausalEdgeFlags, CausalOpCode, TAINT_I_UNTRUSTED, TAINT_I_VIOLATION};
use ed25519_dalek::SigningKey;
use rustc_hash::FxHashSet;
use serde::{Deserialize, Serialize};

use crate::error::MincutError;
use crate::planner::{
    collect_compromised_epochs, count_reachable_sinks, is_collateral_healthy_edge, is_edge_healthy,
    resolve_trigger_pid_or_socket, AirlockConfig, AirlockPlanner, ContainmentPlan,
    ContainmentRequest,
};

/// Containment strategy compared in [`ShadowSimulationReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ContainmentStrategy {
    /// BULKHEAD Airlock Two-Stage Fence-Then-Prune + Collateral-Capped Dinic Min-Cut + Split-Isolation.
    AirlockSurgicalMincut,
    /// Legacy EDR naive process-tree termination (kills compromised & tainted processes including shared daemons).
    NaiveProcessKill,
    /// Legacy EDR full host network quarantine + compromised cgroup freeze.
    NaiveHostQuarantine,
}

/// Quantitative effectiveness and business-availability metrics for a single strategy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StrategyEvaluation {
    /// Strategy identifier.
    pub strategy: ContainmentStrategy,
    /// Total edges severed (hard-cut / closed).
    pub edges_severed: usize,
    /// Total process nodes killed, frozen, or network-isolated.
    pub processes_disrupted: usize,
    /// Multi-tenant shared daemons killed or disconnected (`0` for Airlock!).
    pub shared_daemons_killed: usize,
    /// Multi-tenant shared daemons preserved alive via Split-Isolation.
    pub shared_daemons_split_isolated: usize,
    /// Remaining reachable protected sinks (`0` = zero-leak guarantee met).
    pub leaks_remaining: usize,
    /// `true` iff `leaks_remaining == 0`.
    pub zero_leak_achieved: bool,
    /// Healthy business edges lost to containment collateral.
    pub healthy_edges_lost: usize,
    /// Total healthy business edges present in the graph.
    pub total_healthy_edges: usize,
    /// Collateral blast ratio (`healthy_edges_lost / total_healthy_edges`).
    pub collateral_ratio: f64,
    /// Percentage of healthy business work preserved (`0.0..=100.0`).
    pub healthy_work_preserved_pct: f64,
    /// Evaluation / solver wall-clock time in microseconds.
    pub eval_time_us: u64,
}

/// Side-by-side shadow-mode dry-run report comparing Airlock vs. Naive Process-Kill vs.
/// Naive Host-Quarantine without mutating kernel state or the input [`CausalGraph`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowSimulationReport {
    /// Full dry-run Airlock containment plan (including cut edges, Split-Isolation, and signed `KillSignalV1`).
    pub airlock_plan: ContainmentPlan,
    /// Metrics for Airlock Surgical Min-Cut.
    pub airlock: StrategyEvaluation,
    /// Metrics for Naive Process-Kill baseline.
    pub naive_process_kill: StrategyEvaluation,
    /// Metrics for Naive Host-Quarantine baseline.
    pub naive_host_quarantine: StrategyEvaluation,
    /// Percentage-point retention gain of Airlock over Naive Host-Quarantine.
    pub retention_gain_vs_quarantine_pp: f64,
    /// Percentage-point retention gain of Airlock over Naive Process-Kill.
    pub retention_gain_vs_process_kill_pp: f64,
    /// Compact operator summary line for `bulkhead watch --shadow-sim` / `bulkhead mincut-sim`.
    pub summary_line: String,
}

/// Run a zero-mutation shadow-mode containment simulation on `graph`, comparing **Airlock**
/// surgical min-cut against **Naive Process-Kill** and **Naive Host-Quarantine**.
pub fn simulate_shadow_containment(
    graph: &CausalGraph,
    request: &ContainmentRequest,
    config: &AirlockConfig,
    signing_key: Option<&SigningKey>,
) -> Result<ShadowSimulationReport, MincutError> {
    let planner = AirlockPlanner::new(config.clone())?;
    let airlock_plan = planner.plan_containment(graph, request, signing_key)?;

    // Reconstruct effective source, sink, and epoch sets for baseline comparisons.
    let mut sources: BTreeSet<NodeId> = request.compromised_sources.iter().copied().collect();
    let mut epochs: BTreeSet<u64> = request
        .compromised_epochs
        .iter()
        .copied()
        .filter(|&e| e != 0)
        .collect();

    if let Some(ref trig) = request.trigger {
        if let Ok(ep) = trig.epoch_prefix_u64() {
            if ep != 0 {
                epochs.insert(ep);
                if request.compromised_sources.is_empty() {
                    for nid in graph.nodes_for_epoch(ep) {
                        sources.insert(nid);
                    }
                }
            }
        }
        if request.compromised_sources.is_empty() {
            if let Some(nid) = resolve_trigger_pid_or_socket(graph, trig.pid_or_sock_cookie) {
                sources.insert(nid);
            }
        }
    }
    collect_compromised_epochs(graph, &sources, &mut epochs);

    let sinks: BTreeSet<NodeId> = if request.protected_sinks.is_empty() {
        graph.protected_sinks().into_iter().collect()
    } else {
        request.protected_sinks.iter().copied().collect()
    };

    let source_vec: Vec<NodeId> = sources.iter().copied().collect();
    let total_healthy_edges = airlock_plan.total_healthy_edges;

    let airlock = StrategyEvaluation {
        strategy: ContainmentStrategy::AirlockSurgicalMincut,
        edges_severed: airlock_plan.cut_edges.len(),
        processes_disrupted: airlock_plan.soft_fenced_pids.len(),
        shared_daemons_killed: 0,
        shared_daemons_split_isolated: airlock_plan.split_isolated_shared_daemons.len(),
        leaks_remaining: airlock_plan.leaks_remaining,
        zero_leak_achieved: airlock_plan.leaks_remaining == 0,
        healthy_edges_lost: airlock_plan.healthy_edges_cut,
        total_healthy_edges,
        collateral_ratio: airlock_plan.collateral_ratio,
        healthy_work_preserved_pct: airlock_plan.healthy_work_preserved_pct,
        eval_time_us: airlock_plan.solve_time_us,
    };

    let naive_process_kill =
        evaluate_naive_process_kill(graph, &source_vec, &sinks, &epochs, total_healthy_edges);
    let naive_host_quarantine =
        evaluate_naive_host_quarantine(graph, &source_vec, &sinks, &epochs, total_healthy_edges);

    let retention_gain_vs_quarantine_pp =
        airlock.healthy_work_preserved_pct - naive_host_quarantine.healthy_work_preserved_pct;
    let retention_gain_vs_process_kill_pp =
        airlock.healthy_work_preserved_pct - naive_process_kill.healthy_work_preserved_pct;

    let summary_line = format!(
        "Airlock: {:.1}% healthy retained ({} leaks, {}us, {} split-isolated) | \
         vs Process-Kill: {:.1}% ({:+.1}pp, {} shared daemons killed) | \
         vs Host-Quarantine: {:.1}% ({:+.1}pp)",
        airlock.healthy_work_preserved_pct,
        airlock.leaks_remaining,
        airlock.eval_time_us,
        airlock.shared_daemons_split_isolated,
        naive_process_kill.healthy_work_preserved_pct,
        retention_gain_vs_process_kill_pp,
        naive_process_kill.shared_daemons_killed,
        naive_host_quarantine.healthy_work_preserved_pct,
        retention_gain_vs_quarantine_pp,
    );

    Ok(ShadowSimulationReport {
        airlock_plan,
        airlock,
        naive_process_kill,
        naive_host_quarantine,
        retention_gain_vs_quarantine_pp,
        retention_gain_vs_process_kill_pp,
        summary_line,
    })
}

/// Automatically discover compromised source nodes in a live [`CausalGraph`] that pose an active
/// taint, canary, or anonymous-execution threat with a reachable path to any protected sink.
#[must_use]
pub fn discover_compromised_sources(graph: &CausalGraph) -> Vec<NodeId> {
    let sinks = graph.protected_sinks();
    if sinks.is_empty() {
        return Vec::new();
    }

    let mut candidates: Vec<NodeId> = graph
        .nodes()
        .filter(|n| {
            !n.is_protected_sink
                && (n.has_taint_violation()
                    || (n.taint_i & TAINT_I_UNTRUSTED) != 0
                    || (n.edge_flags & CausalEdgeFlags::ANON_EXEC.bits()) != 0
                    || matches!(n.kind, NodeKind::Canary { .. }))
        })
        .filter(|n| sinks.iter().any(|&sink| graph.has_path(n.id, sink)))
        .map(|n| n.id)
        .collect();
    candidates.sort_unstable();
    candidates
}

/// Convenience dry-run entrypoint for `bulkhead watch --shadow-sim`: auto-discovers active
/// threat sources and protected sinks on `graph`. Returns `Ok(None)` when the graph has no
/// active exfiltration paths.
pub fn simulate_shadow_auto(
    graph: &CausalGraph,
    config: &AirlockConfig,
    now_ms: u64,
    signing_key: Option<&SigningKey>,
) -> Result<Option<ShadowSimulationReport>, MincutError> {
    config.validate()?;
    let compromised_sources = discover_compromised_sources(graph);
    if compromised_sources.is_empty() {
        return Ok(None);
    }
    let request = ContainmentRequest {
        compromised_sources,
        protected_sinks: graph.protected_sinks(),
        now_ms,
        ..Default::default()
    };
    simulate_shadow_containment(graph, &request, config, signing_key).map(Some)
}

fn evaluate_naive_process_kill(
    graph: &CausalGraph,
    sources: &[NodeId],
    sinks: &BTreeSet<NodeId>,
    compromised_epochs: &BTreeSet<u64>,
    total_healthy_edges: usize,
) -> StrategyEvaluation {
    let start = Instant::now();
    let mut killed_procs: FxHashSet<NodeId> = FxHashSet::default();
    let mut queue: VecDeque<NodeId> = VecDeque::new();

    for &src in sources {
        if let Some(node) = graph.node(src) {
            if matches!(node.kind, NodeKind::Process { .. }) && killed_procs.insert(src) {
                queue.push_back(src);
            }
        }
    }

    // Naive EDR process-kill terminates the compromised process tree plus any downstream
    // process tainted by the incident (including shared multi-tenant daemons!).
    while let Some(u) = queue.pop_front() {
        for edge in graph.outgoing_edges_iter(u) {
            let Some(dst_node) = graph.node(edge.dst) else {
                continue;
            };
            if !matches!(dst_node.kind, NodeKind::Process { .. }) {
                continue;
            }
            let is_spawn = matches!(
                CausalOpCode::try_from(edge.op_code),
                Ok(CausalOpCode::Fork | CausalOpCode::Exec)
            );
            let is_tainted_hop = !is_edge_healthy(edge)
                || dst_node.has_taint_violation()
                || (dst_node.taint_i & (TAINT_I_UNTRUSTED | TAINT_I_VIOLATION)) != 0
                || (dst_node.lineage_epoch != 0
                    && compromised_epochs.contains(&dst_node.lineage_epoch));
            if (is_spawn || is_tainted_hop) && killed_procs.insert(edge.dst) {
                queue.push_back(edge.dst);
            }
        }
    }

    // Killing a process terminates every incoming and outgoing edge incident to it.
    let mut severed_edges: FxHashSet<EdgeId> = FxHashSet::default();
    let mut healthy_edges_lost = 0_usize;
    for edge in graph.edges() {
        if killed_procs.contains(&edge.src) || killed_procs.contains(&edge.dst) {
            severed_edges.insert(edge.id);
            if is_collateral_healthy_edge(edge, compromised_epochs) {
                healthy_edges_lost = healthy_edges_lost.saturating_add(1);
            }
        }
    }

    let shared_daemons_killed = killed_procs
        .iter()
        .filter(|&&nid| graph.node(nid).is_some_and(|n| n.is_shared_daemon))
        .count();

    let surviving_sources: Vec<NodeId> = sources
        .iter()
        .copied()
        .filter(|s| !killed_procs.contains(s))
        .collect();
    let leaks_remaining = count_reachable_sinks(graph, &surviving_sources, sinks, &severed_edges);

    let collateral_ratio = if total_healthy_edges == 0 {
        0.0
    } else {
        (healthy_edges_lost as f64) / (total_healthy_edges as f64)
    };
    let healthy_work_preserved_pct = (1.0 - collateral_ratio).clamp(0.0, 1.0) * 100.0;
    let eval_time_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);

    StrategyEvaluation {
        strategy: ContainmentStrategy::NaiveProcessKill,
        edges_severed: severed_edges.len(),
        processes_disrupted: killed_procs.len(),
        shared_daemons_killed,
        shared_daemons_split_isolated: 0,
        leaks_remaining,
        zero_leak_achieved: leaks_remaining == 0,
        healthy_edges_lost,
        total_healthy_edges,
        collateral_ratio,
        healthy_work_preserved_pct,
        eval_time_us,
    }
}

fn evaluate_naive_host_quarantine(
    graph: &CausalGraph,
    sources: &[NodeId],
    sinks: &BTreeSet<NodeId>,
    compromised_epochs: &BTreeSet<u64>,
    total_healthy_edges: usize,
) -> StrategyEvaluation {
    let start = Instant::now();

    let affected_cgroups: FxHashSet<u64> = sources
        .iter()
        .filter_map(|&nid| graph.node(nid).map(|n| n.cgroup_id))
        .collect();

    // Full host network quarantine drops all network/socket/TLS/external-sink edges across
    // the node, freezes processes in affected cgroups, and blocks access to protected sinks.
    let mut severed_edges: FxHashSet<EdgeId> = FxHashSet::default();
    let mut disrupted_procs: FxHashSet<NodeId> = FxHashSet::default();
    let mut healthy_edges_lost = 0_usize;

    for edge in graph.edges() {
        let src_node = graph.node(edge.src);
        let dst_node = graph.node(edge.dst);

        let is_network_edge = matches!(
            CausalOpCode::try_from(edge.op_code),
            Ok(CausalOpCode::Connect | CausalOpCode::Tls)
        ) || src_node.is_some_and(|n| {
            matches!(
                n.kind,
                NodeKind::Socket { .. } | NodeKind::ExternalSink { .. }
            )
        }) || dst_node.is_some_and(|n| {
            matches!(
                n.kind,
                NodeKind::Socket { .. } | NodeKind::ExternalSink { .. }
            )
        });

        let in_frozen_cgroup = src_node.is_some_and(|n| affected_cgroups.contains(&n.cgroup_id))
            || dst_node.is_some_and(|n| affected_cgroups.contains(&n.cgroup_id));

        let touches_protected_sink = sinks.contains(&edge.dst);

        if is_network_edge || in_frozen_cgroup || touches_protected_sink {
            severed_edges.insert(edge.id);
            if is_collateral_healthy_edge(edge, compromised_epochs) {
                healthy_edges_lost = healthy_edges_lost.saturating_add(1);
            }
            if let Some(sn) = src_node {
                if matches!(sn.kind, NodeKind::Process { .. }) {
                    disrupted_procs.insert(sn.id);
                }
            }
            if let Some(dn) = dst_node {
                if matches!(dn.kind, NodeKind::Process { .. }) {
                    disrupted_procs.insert(dn.id);
                }
            }
        }
    }

    let shared_daemons_killed = disrupted_procs
        .iter()
        .filter(|&&nid| graph.node(nid).is_some_and(|n| n.is_shared_daemon))
        .count();

    let surviving_sources: Vec<NodeId> = sources
        .iter()
        .copied()
        .filter(|s| {
            !graph
                .node(*s)
                .is_some_and(|n| affected_cgroups.contains(&n.cgroup_id))
        })
        .collect();
    let leaks_remaining = count_reachable_sinks(graph, &surviving_sources, sinks, &severed_edges);

    let collateral_ratio = if total_healthy_edges == 0 {
        0.0
    } else {
        (healthy_edges_lost as f64) / (total_healthy_edges as f64)
    };
    let healthy_work_preserved_pct = (1.0 - collateral_ratio).clamp(0.0, 1.0) * 100.0;
    let eval_time_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);

    StrategyEvaluation {
        strategy: ContainmentStrategy::NaiveHostQuarantine,
        edges_severed: severed_edges.len(),
        processes_disrupted: disrupted_procs.len(),
        shared_daemons_killed,
        shared_daemons_split_isolated: 0,
        leaks_remaining,
        zero_leak_achieved: leaks_remaining == 0,
        healthy_edges_lost,
        total_healthy_edges,
        collateral_ratio,
        healthy_work_preserved_pct,
        eval_time_us,
    }
}
