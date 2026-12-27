//! Built-in hot-path microbenchmark suite for `bulkhead bench [--json]`.
//!
//! Benchmarks six core BULKHEAD subsystems end-to-end:
//! 1. `causal_graph_ingest` — 10,000 edges/iter (90% steady-state dedup + 10% fresh nodes)
//! 2. `airlock_mincut_99`   — 99-node 27-Second Breakout Dinic min-cut via `DinicWorkspace`
//! 3. `airlock_mincut_500`  — 500-node / 1,500-edge multi-tier enterprise Dinic min-cut
//! 4. `siem_compressor`     — 10,000 raw kernel edges -> OCSF `CausalSubgraph` collapse
//! 5. `cheat_canary_scan`   — 256 KiB TLS/HTTP payload SIMD `AhoCorasick` canary scan
//! 6. `ram_kev_live_scan`   — Live `RamKevProfiler` cold vs warm inode/mtime cache speedup

use std::collections::BTreeSet;
use std::fs;
use std::hint::black_box;
use std::time::Instant;

use anyhow::{bail, Result};
use bulkhead_daemon::{
    build_27s_breakout_graph, build_sample_build_trust_bundle, now_unix_ms, pack_pid_tgid,
    BREAKOUT_ATTACK_EPOCH,
};
use bulkhead_graph::{CausalGraph, EdgeEnrichment, GraphConfig, SiemCompressor};
use bulkhead_kev::RamKevProfiler;
use bulkhead_mincut::{AirlockConfig, AirlockPlanner, ContainmentRequest, DinicWorkspace};
use bulkhead_protocol::{
    CausalEdge, CausalEdgeFlags, CausalOpCode, TAINT_C_IAM_CREDS, TAINT_C_PII, TAINT_I_SIGNED,
    TAINT_I_UNTRUSTED,
};
use bulkhead_sniffer::{CanaryConfig, CanaryMonitor, PayloadInspectionContext};
use owo_colors::OwoColorize;
use serde::Serialize;
use tempfile::TempDir;

use crate::theme::{
    badge_ok, print_kv, print_kv_amber, print_kv_cyan, print_kv_ok, print_masthead, print_section,
};

/// CLI options for `bulkhead bench`.
#[derive(Debug, Clone)]
pub struct BenchOptions {
    /// Suite selector: `all`, `graph`, `mincut`, `compressor`, `canary`, or `ram-kev`.
    pub suite: String,
    /// Measured iterations per suite (auto-scaled internally for sub-millisecond workloads).
    pub iterations: usize,
    /// Warmup iterations discarded before timing.
    pub warmup: usize,
    /// If `true`, `ram_kev_live_scan` scans all readable host PIDs instead of `/proc/self`.
    pub ram_kev_all: bool,
    /// Emit canonical JSON output.
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BenchSuite {
    All,
    Graph,
    Mincut,
    Compressor,
    Canary,
    RamKev,
}

impl BenchSuite {
    fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "graph" | "causal-graph" => Ok(Self::Graph),
            "mincut" | "airlock" => Ok(Self::Mincut),
            "compressor" | "siem" => Ok(Self::Compressor),
            "canary" | "cheat" => Ok(Self::Canary),
            "ram-kev" | "ram_kev" | "ramkev" => Ok(Self::RamKev),
            other => bail!(
                "unknown --suite `{other}` (expected one of: all, graph, mincut, compressor, canary, ram-kev)"
            ),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Graph => "graph",
            Self::Mincut => "mincut",
            Self::Compressor => "compressor",
            Self::Canary => "canary",
            Self::RamKev => "ram-kev",
        }
    }

    fn includes(self, target: Self) -> bool {
        self == Self::All || self == target
    }
}

#[derive(Debug, Serialize)]
struct BenchOutput {
    version: String,
    suite: String,
    host_cpus: usize,
    warmup: usize,
    iterations: usize,
    benchmarks: BenchmarksPayload,
}

#[derive(Debug, Default, Serialize)]
struct BenchmarksPayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    causal_graph_ingest: Option<GraphIngestBench>,
    #[serde(skip_serializing_if = "Option::is_none")]
    airlock_mincut_99: Option<Mincut99Bench>,
    #[serde(skip_serializing_if = "Option::is_none")]
    airlock_mincut_500: Option<Mincut500Bench>,
    #[serde(skip_serializing_if = "Option::is_none")]
    airlock_mincut_10k: Option<Mincut10kBench>,
    #[serde(skip_serializing_if = "Option::is_none")]
    siem_compressor: Option<SiemCompressorBench>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cheat_canary_scan: Option<CanaryScanBench>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ram_kev_live_scan: Option<RamKevScanBench>,
}

#[derive(Debug, Serialize)]
struct GraphIngestBench {
    edges_per_sec: f64,
    p50_ns: u64,
    p95_ns: u64,
    p99_ns: u64,
    resident_nodes: usize,
    resident_edges: usize,
    arena_bytes: usize,
}

#[derive(Debug, Serialize)]
struct Mincut99Bench {
    solves_per_sec: f64,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    leaks_remaining: usize,
    healthy_retained_pct: f64,
}

#[derive(Debug, Serialize)]
struct Mincut500Bench {
    solves_per_sec: f64,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    sla_headroom_x: f64,
}

#[derive(Debug, Serialize)]
struct Mincut10kBench {
    nodes: usize,
    edges: usize,
    solves_per_sec: f64,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    sla_headroom_x: f64,
    leaks_remaining: usize,
    healthy_retained_pct: f64,
}

#[derive(Debug, Serialize)]
struct SiemCompressorBench {
    events_per_sec: f64,
    p50_ns_per_event: u64,
    p95_ns_per_event: u64,
    p99_ns_per_event: u64,
    event_reduction_pct: f64,
    byte_reduction_pct: f64,
}

#[derive(Debug, Serialize)]
struct CanaryScanBench {
    throughput_mb_per_sec: f64,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    payload_bytes: usize,
    canaries_planted: usize,
}

#[derive(Debug, Serialize)]
struct RamKevScanBench {
    scope: String,
    processes_scanned: usize,
    distinct_elfs: usize,
    cold_ms: f64,
    cached_ms: f64,
    speedup_x: f64,
    cache_hits: u64,
    cache_misses: u64,
    bytes_saved_by_cache: u64,
    selective_bytes_read: u64,
    selective_bytes_skipped: u64,
    disk_cache_save_ms: f64,
    disk_cache_load_ms: f64,
    warm_from_disk_ms: f64,
    disk_cache_bytes: u64,
}

/// Deterministic nearest-rank percentile over an unsorted sample slice.
fn percentile(samples: &[u64], pct: f64) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let rank = ((pct / 100.0) * (sorted.len() as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

fn round2(v: f64) -> f64 {
    if v.is_finite() {
        (v * 100.0).round() / 100.0
    } else {
        0.0
    }
}

fn bench_causal_graph_ingest(warmup: usize, iterations: usize) -> Result<GraphIngestBench> {
    const EDGES_PER_ITER: usize = 10_000;
    let bundle = build_sample_build_trust_bundle();
    let handoff = &bundle.predicate.bulkhead_handoff;

    // Pre-build realistic 10,000-edge workload: 90% steady-state dedup + 10% fresh nodes/edges.
    let base_ts = 1_766_700_000_000_000_000_u64;
    let mut workload: Vec<(CausalEdge, EdgeEnrichment)> = Vec::with_capacity(EDGES_PER_ITER);
    for i in 0..EDGES_PER_ITER {
        let is_fresh = i % 10 == 0;
        let pid = if is_fresh {
            20_000 + (i as u32)
        } else {
            10_000 + ((i % 20) as u32)
        };
        let obj_id = if is_fresh {
            0x0001_0000_u64 + (i as u64)
        } else {
            0x0000_0100_u64 + ((i % 10) as u64)
        };
        let edge = CausalEdge {
            ts_ns: base_ts + (i as u64) * 500,
            cgroup_id: 100 + ((i % 8) as u64),
            pid_tgid: pack_pid_tgid(pid),
            parent_pid_tgid: pack_pid_tgid(1),
            obj_id,
            lineage_epoch: if i % 25 == 0 {
                BREAKOUT_ATTACK_EPOCH
            } else {
                0
            },
            taint_c: 0,
            taint_i: TAINT_I_SIGNED,
            op_code: CausalOpCode::Tls.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let enrich = EdgeEnrichment {
            proc_path: Some(if is_fresh {
                format!("/app/worker-{pid}")
            } else {
                "/app/payments-api".to_owned()
            }),
            sink_uri: Some(if is_fresh {
                format!("tls://svc-{}.internal:443", i % 200)
            } else {
                "tls://postgres-ledger:5432".to_owned()
            }),
            matches_baseline: Some(true),
            ..Default::default()
        };
        workload.push((edge, enrich));
    }

    let run_once = || -> Result<(u64, usize, usize, usize)> {
        let mut graph = CausalGraph::new(GraphConfig::default());
        graph.apply_bundle_handoff(handoff);
        let start = Instant::now();
        for (edge, enrich) in &workload {
            let out = graph.ingest_edge_with_meta(edge, enrich)?;
            black_box(out.edge_id);
        }
        let elapsed_ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let stats = graph.stats();
        Ok((
            elapsed_ns,
            stats.node_count,
            stats.edge_count,
            stats.estimated_memory_bytes,
        ))
    };

    for _ in 0..warmup {
        let _ = run_once()?;
    }

    let mut per_edge_ns = Vec::with_capacity(iterations);
    let mut total_ns: u128 = 0;
    let mut last_nodes = 0;
    let mut last_edges = 0;
    let mut last_arena = 0;

    for _ in 0..iterations {
        let (ns, nodes, edges, arena) = run_once()?;
        total_ns += u128::from(ns);
        per_edge_ns.push(ns / (EDGES_PER_ITER as u64));
        last_nodes = nodes;
        last_edges = edges;
        last_arena = arena;
    }

    let total_edges = (iterations as f64) * (EDGES_PER_ITER as f64);
    let secs = (total_ns as f64) / 1e9;
    let edges_per_sec = if secs > 0.0 { total_edges / secs } else { 0.0 };

    Ok(GraphIngestBench {
        edges_per_sec: round2(edges_per_sec),
        p50_ns: percentile(&per_edge_ns, 50.0),
        p95_ns: percentile(&per_edge_ns, 95.0),
        p99_ns: percentile(&per_edge_ns, 99.0),
        resident_nodes: last_nodes,
        resident_edges: last_edges,
        arena_bytes: last_arena,
    })
}

fn bench_airlock_mincut_99(warmup: usize, iterations: usize) -> Result<Mincut99Bench> {
    let scenario = build_27s_breakout_graph()?;
    let planner = AirlockPlanner::new(AirlockConfig::default())?;
    let req = ContainmentRequest {
        compromised_sources: scenario.compromised_sources.clone(),
        protected_sinks: scenario.protected_sinks.clone(),
        compromised_epochs: vec![BREAKOUT_ATTACK_EPOCH],
        now_ms: now_unix_ms(),
        ..Default::default()
    };

    let mut ws = DinicWorkspace::default();
    let scaled_iters = iterations.saturating_mul(10).max(1);

    for _ in 0..warmup.saturating_mul(5) {
        let plan = planner.plan_containment_with_workspace(&scenario.graph, &req, None, &mut ws)?;
        black_box(plan.cut_edges.len());
    }

    let mut samples_us = Vec::with_capacity(scaled_iters);
    let mut total_ns: u128 = 0;
    let mut last_leaks = 0usize;
    let mut last_retained = 100.0_f64;

    for _ in 0..scaled_iters {
        let start = Instant::now();
        let plan = planner.plan_containment_with_workspace(&scenario.graph, &req, None, &mut ws)?;
        let elapsed = start.elapsed();
        black_box(plan.cut_edges.len());
        total_ns += elapsed.as_nanos();
        samples_us.push(u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX));
        last_leaks = plan.leaks_remaining;
        last_retained = plan.healthy_work_preserved_pct;
    }

    let secs = (total_ns as f64) / 1e9;
    let solves_per_sec = if secs > 0.0 {
        (scaled_iters as f64) / secs
    } else {
        0.0
    };

    Ok(Mincut99Bench {
        solves_per_sec: round2(solves_per_sec),
        p50_us: percentile(&samples_us, 50.0),
        p95_us: percentile(&samples_us, 95.0),
        p99_us: percentile(&samples_us, 99.0),
        leaks_remaining: last_leaks,
        healthy_retained_pct: round2(last_retained),
    })
}

/// Build a deterministic 500-node / ~1,500-edge multi-tier enterprise causal graph:
/// - 100 microservices + 5 shared daemons (`w = ∞` immutable pools)
/// - 380 healthy service/datastore nodes across 3 tiers
/// - 20 protected sinks (`T`)
/// - 3-hop lateral compromise chain originating at PID 50,000
fn build_500_node_enterprise_graph() -> Result<(
    CausalGraph,
    bulkhead_graph::NodeId,
    Vec<bulkhead_graph::NodeId>,
)> {
    let mut graph = CausalGraph::new(GraphConfig::default());
    let mut ts = 1_766_700_500_000_000_000_u64;
    let mut next_ts = || {
        ts += 1_000;
        ts
    };

    // Register 5 shared daemon immutable pools (`w = ∞`).
    for d in 0..5u32 {
        graph.add_immutable_pool(format!("/usr/sbin/shared-daemon-{d}"));
    }

    // 1. 100 healthy microservices -> 200 backend service/socket nodes + shared daemons (~1,200 edges)
    for svc in 0..100u32 {
        let pid = 10_000 + svc;
        let proc_path = format!("/app/svc-{svc:03}");
        // Connect to 10 distinct healthy service endpoints & 2 shared daemons -> 12 edges/svc = 1,200 edges
        for j in 0..10u32 {
            let target_idx = (svc * 3 + j) % 260;
            let edge = CausalEdge {
                ts_ns: next_ts(),
                cgroup_id: u64::from(100 + svc),
                pid_tgid: pack_pid_tgid(pid),
                parent_pid_tgid: pack_pid_tgid(1),
                obj_id: u64::from(20_000 + target_idx),
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: TAINT_I_SIGNED,
                op_code: CausalOpCode::Tls.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            let _ = graph.ingest_edge_with_meta(
                &edge,
                &EdgeEnrichment {
                    proc_path: Some(proc_path.clone()),
                    sink_uri: Some(format!("tls://tier2-backend-{target_idx:03}.internal:443")),
                    matches_baseline: Some(true),
                    ..Default::default()
                },
            )?;
        }
        for d in 0..2u32 {
            let daemon_idx = (svc + d) % 5;
            let edge = CausalEdge {
                ts_ns: next_ts(),
                cgroup_id: u64::from(100 + svc),
                pid_tgid: pack_pid_tgid(pid),
                parent_pid_tgid: pack_pid_tgid(1),
                obj_id: u64::from(30_000 + daemon_idx),
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: TAINT_I_SIGNED,
                op_code: CausalOpCode::Connect.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            let _ = graph.ingest_edge_with_meta(
                &edge,
                &EdgeEnrichment {
                    proc_path: Some(proc_path.clone()),
                    sink_uri: Some(format!("/usr/sbin/shared-daemon-{daemon_idx}")),
                    matches_baseline: Some(true),
                    ..Default::default()
                },
            )?;
        }
    }

    // 2. Additional 115 leaf worker processes connecting to tier2 backends (~230 edges -> ~500 nodes, ~1,500 edges)
    for w in 0..115u32 {
        let pid = 40_000 + w;
        for k in 0..2u32 {
            let target_idx = (w * 7 + k) % 260;
            let edge = CausalEdge {
                ts_ns: next_ts(),
                cgroup_id: u64::from(400 + w),
                pid_tgid: pack_pid_tgid(pid),
                parent_pid_tgid: pack_pid_tgid(1),
                obj_id: u64::from(20_000 + target_idx),
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: TAINT_I_SIGNED,
                op_code: CausalOpCode::Tls.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            let _ = graph.ingest_edge_with_meta(
                &edge,
                &EdgeEnrichment {
                    proc_path: Some(format!("/app/worker-{w:03}")),
                    sink_uri: Some(format!("tls://tier2-backend-{target_idx:03}.internal:443")),
                    matches_baseline: Some(true),
                    ..Default::default()
                },
            )?;
        }
    }

    // 3. 3-hop lateral compromise chain -> 20 protected sinks (`T`)
    let hop0_pid = 50_000u32;
    let hop1_pid = 50_001u32;
    let hop2_pid = 50_002u32;
    let hop3_pid = 50_003u32;

    let hop0_edge = CausalEdge {
        ts_ns: next_ts(),
        cgroup_id: 999,
        pid_tgid: pack_pid_tgid(hop1_pid),
        parent_pid_tgid: pack_pid_tgid(hop0_pid),
        obj_id: 0,
        lineage_epoch: BREAKOUT_ATTACK_EPOCH,
        taint_c: TAINT_C_PII,
        taint_i: TAINT_I_UNTRUSTED,
        op_code: CausalOpCode::Fork.as_u8(),
        flags: 0,
        lineage_flags: 0xb74b,
        _reserved: [0; 6],
    };
    let hop0_out = graph.ingest_edge_with_meta(
        &hop0_edge,
        &EdgeEnrichment {
            parent_proc_path: Some("/app/compromised-agent".to_owned()),
            proc_path: Some("/bin/sh".to_owned()),
            matches_baseline: Some(false),
            ..Default::default()
        },
    )?;
    let source_node = hop0_out.src_node;

    for (p_pid, c_pid, label) in [
        (hop1_pid, hop2_pid, "/tmp/.stage2-helper"),
        (hop2_pid, hop3_pid, "/tmp/.exfil-runner"),
    ] {
        let e = CausalEdge {
            ts_ns: next_ts(),
            cgroup_id: 999,
            pid_tgid: pack_pid_tgid(c_pid),
            parent_pid_tgid: pack_pid_tgid(p_pid),
            obj_id: 0,
            lineage_epoch: BREAKOUT_ATTACK_EPOCH,
            taint_c: TAINT_C_PII | TAINT_C_IAM_CREDS,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Exec.as_u8(),
            flags: CausalEdgeFlags::ANON_EXEC.bits(),
            lineage_flags: 0xb74b,
            _reserved: [0; 6],
        };
        let _ = graph.ingest_edge_with_meta(
            &e,
            &EdgeEnrichment {
                proc_path: Some(label.to_owned()),
                matches_baseline: Some(false),
                ..Default::default()
            },
        )?;
    }

    let mut protected_sinks = Vec::with_capacity(20);
    for s in 0..20u32 {
        let e = CausalEdge {
            ts_ns: next_ts(),
            cgroup_id: 999,
            pid_tgid: pack_pid_tgid(hop3_pid),
            parent_pid_tgid: pack_pid_tgid(hop2_pid),
            obj_id: u64::from(90_000 + s),
            lineage_epoch: BREAKOUT_ATTACK_EPOCH,
            taint_c: TAINT_C_PII | TAINT_C_IAM_CREDS,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Connect.as_u8(),
            flags: 0,
            lineage_flags: 0xb74b,
            _reserved: [0; 6],
        };
        let out = graph.ingest_edge_with_meta(
            &e,
            &EdgeEnrichment {
                proc_path: Some("/tmp/.exfil-runner".to_owned()),
                sink_uri: Some(format!("https://kms-vault-{s:02}.prod.internal/v1/secrets")),
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        )?;
        protected_sinks.push(out.dst_node);
    }

    Ok((graph, source_node, protected_sinks))
}

fn bench_airlock_mincut_500(warmup: usize, iterations: usize) -> Result<Mincut500Bench> {
    let (graph, source_node, sinks) = build_500_node_enterprise_graph()?;
    let planner = AirlockPlanner::new(AirlockConfig::default())?;
    let req = ContainmentRequest {
        compromised_sources: vec![source_node],
        protected_sinks: sinks,
        compromised_epochs: vec![BREAKOUT_ATTACK_EPOCH],
        now_ms: now_unix_ms(),
        ..Default::default()
    };

    let mut ws = DinicWorkspace::default();
    let scaled_iters = iterations.saturating_mul(2).max(1);

    for _ in 0..warmup {
        let plan = planner.plan_containment_with_workspace(&graph, &req, None, &mut ws)?;
        black_box(plan.cut_edges.len());
    }

    let mut samples_us = Vec::with_capacity(scaled_iters);
    let mut total_ns: u128 = 0;

    for _ in 0..scaled_iters {
        let start = Instant::now();
        let plan = planner.plan_containment_with_workspace(&graph, &req, None, &mut ws)?;
        let elapsed = start.elapsed();
        black_box(plan.cut_edges.len());
        total_ns += elapsed.as_nanos();
        samples_us.push(u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX));
    }

    let secs = (total_ns as f64) / 1e9;
    let solves_per_sec = if secs > 0.0 {
        (scaled_iters as f64) / secs
    } else {
        0.0
    };
    let p99_us = percentile(&samples_us, 99.0);
    let sla_headroom_x = 180_000.0 / (p99_us.max(1) as f64);

    Ok(Mincut500Bench {
        solves_per_sec: round2(solves_per_sec),
        p50_us: percentile(&samples_us, 50.0),
        p95_us: percentile(&samples_us, 95.0),
        p99_us,
        sla_headroom_x: round2(sla_headroom_x),
    })
}

/// Build a deterministic 10,000+ node / 30,000+ edge enterprise causal graph:
/// - 20 shared daemons (`w = ∞` immutable pools)
/// - ~9,400 healthy microservices & backends across 4 tiers (~28,800 healthy edges)
/// - Dense 600-node multi-hop lateral compromise mesh reaching 50 protected sinks (`T`)
///   and touching shared daemons for Split-Isolation verification.
fn build_10k_node_enterprise_graph() -> Result<(
    CausalGraph,
    bulkhead_graph::NodeId,
    Vec<bulkhead_graph::NodeId>,
)> {
    let mut graph = CausalGraph::new(GraphConfig::default());
    let mut ts = 1_766_701_000_000_000_000_u64;
    let mut next_ts = || {
        ts += 500;
        ts
    };

    for d in 0..20u32 {
        graph.add_immutable_pool(format!("/usr/sbin/shared-daemon-{d:02}"));
    }

    // Tier 1: 2,200 frontend microservices -> 3 Tier-2 gateways + 1 shared daemon + 3 Tier-3 shards (15,400 edges)
    for svc in 0..2_200u32 {
        let pid = 10_000 + svc;
        let proc_path = format!("/app/tier1-svc-{svc:04}");
        for j in 0..3u32 {
            // 7 is coprime to 2,200 so all 2,200 Tier-2 gateways are populated deterministically.
            let gw = (svc.wrapping_mul(7) + j) % 2_200;
            let edge = CausalEdge {
                ts_ns: next_ts(),
                cgroup_id: u64::from(100 + (svc % 64)),
                pid_tgid: pack_pid_tgid(pid),
                parent_pid_tgid: pack_pid_tgid(1),
                obj_id: u64::from(100_000 + gw),
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: TAINT_I_SIGNED,
                op_code: CausalOpCode::Tls.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            let _ = graph.ingest_edge_with_meta(
                &edge,
                &EdgeEnrichment {
                    proc_path: Some(proc_path.clone()),
                    sink_uri: Some(format!("tls://tier2-gw-{gw:04}.internal:443")),
                    matches_baseline: Some(true),
                    ..Default::default()
                },
            )?;
        }
        let daemon_idx = svc % 20;
        let d_edge = CausalEdge {
            ts_ns: next_ts(),
            cgroup_id: u64::from(100 + (svc % 64)),
            pid_tgid: pack_pid_tgid(pid),
            parent_pid_tgid: pack_pid_tgid(1),
            obj_id: u64::from(300_000 + daemon_idx),
            lineage_epoch: 0,
            taint_c: 0,
            taint_i: TAINT_I_SIGNED,
            op_code: CausalOpCode::Connect.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let _ = graph.ingest_edge_with_meta(
            &d_edge,
            &EdgeEnrichment {
                proc_path: Some(proc_path.clone()),
                sink_uri: Some(format!("/usr/sbin/shared-daemon-{daemon_idx:02}")),
                matches_baseline: Some(true),
                ..Default::default()
            },
        )?;
        for s in 0..3u32 {
            let shard = (svc.wrapping_mul(7) + s) % 2_500;
            let s_edge = CausalEdge {
                ts_ns: next_ts(),
                cgroup_id: u64::from(100 + (svc % 64)),
                pid_tgid: pack_pid_tgid(pid),
                parent_pid_tgid: pack_pid_tgid(1),
                obj_id: u64::from(200_000 + shard),
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: TAINT_I_SIGNED,
                op_code: CausalOpCode::Tls.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            let _ = graph.ingest_edge_with_meta(
                &s_edge,
                &EdgeEnrichment {
                    proc_path: Some(proc_path.clone()),
                    sink_uri: Some(format!("tls://tier3-shard-{shard:04}.internal:5432")),
                    matches_baseline: Some(true),
                    ..Default::default()
                },
            )?;
        }
    }

    // Tier 2->3/4: 2,500 mid-tier workers -> 4 Tier-3 shards + 1 shared daemon (12,500 edges)
    for w in 0..2_500u32 {
        let pid = 20_000 + w;
        let proc_path = format!("/app/tier2-worker-{w:04}");
        for k in 0..4u32 {
            let shard = (w.wrapping_mul(11) + k) % 2_500;
            let edge = CausalEdge {
                ts_ns: next_ts(),
                cgroup_id: u64::from(200 + (w % 64)),
                pid_tgid: pack_pid_tgid(pid),
                parent_pid_tgid: pack_pid_tgid(1),
                obj_id: u64::from(200_000 + shard),
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: TAINT_I_SIGNED,
                op_code: CausalOpCode::Tls.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            let _ = graph.ingest_edge_with_meta(
                &edge,
                &EdgeEnrichment {
                    proc_path: Some(proc_path.clone()),
                    sink_uri: Some(format!("tls://tier3-shard-{shard:04}.internal:5432")),
                    matches_baseline: Some(true),
                    ..Default::default()
                },
            )?;
        }
        let daemon_idx = w % 20;
        let d_edge = CausalEdge {
            ts_ns: next_ts(),
            cgroup_id: u64::from(200 + (w % 64)),
            pid_tgid: pack_pid_tgid(pid),
            parent_pid_tgid: pack_pid_tgid(1),
            obj_id: u64::from(300_000 + daemon_idx),
            lineage_epoch: 0,
            taint_c: 0,
            taint_i: TAINT_I_SIGNED,
            op_code: CausalOpCode::Connect.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let _ = graph.ingest_edge_with_meta(
            &d_edge,
            &EdgeEnrichment {
                proc_path: Some(proc_path),
                sink_uri: Some(format!("/usr/sbin/shared-daemon-{daemon_idx:02}")),
                matches_baseline: Some(true),
                ..Default::default()
            },
        )?;
    }

    // Dense 600-node multi-hop lateral compromise mesh -> 50 protected sinks (`T`)
    let root_pid = 80_000u32;
    let mut source_node = None;

    // Layer 1: 10 pivot processes spawned by root compromised agent
    for p1 in 0..10u32 {
        let child_pid = 80_001 + p1;
        let e = CausalEdge {
            ts_ns: next_ts(),
            cgroup_id: 9_999,
            pid_tgid: pack_pid_tgid(child_pid),
            parent_pid_tgid: pack_pid_tgid(root_pid),
            obj_id: 0,
            lineage_epoch: BREAKOUT_ATTACK_EPOCH,
            taint_c: TAINT_C_PII,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Fork.as_u8(),
            flags: 0,
            lineage_flags: 0xb74b,
            _reserved: [0; 6],
        };
        let out = graph.ingest_edge_with_meta(
            &e,
            &EdgeEnrichment {
                parent_proc_path: Some("/app/compromised-orchestrator".to_owned()),
                proc_path: Some(format!("/tmp/.pivot-l1-{p1:02}")),
                matches_baseline: Some(false),
                ..Default::default()
            },
        )?;
        if source_node.is_none() {
            source_node = Some(out.src_node);
        }
    }

    // Layer 2: 90 lateral runners with dense cross-links from Layer 1 + shared-daemon touches
    for p2 in 0..90u32 {
        let child_pid = 80_011 + p2;
        for link in 0..2u32 {
            let parent_pid = 80_001 + ((p2 + link * 3) % 10);
            let e = CausalEdge {
                ts_ns: next_ts(),
                cgroup_id: 9_999,
                pid_tgid: pack_pid_tgid(child_pid),
                parent_pid_tgid: pack_pid_tgid(parent_pid),
                obj_id: 0,
                lineage_epoch: BREAKOUT_ATTACK_EPOCH,
                taint_c: TAINT_C_PII | TAINT_C_IAM_CREDS,
                taint_i: TAINT_I_UNTRUSTED,
                op_code: if link == 0 {
                    CausalOpCode::Exec.as_u8()
                } else {
                    CausalOpCode::Fork.as_u8()
                },
                flags: CausalEdgeFlags::ANON_EXEC.bits(),
                lineage_flags: 0xb74b,
                _reserved: [0; 6],
            };
            let _ = graph.ingest_edge_with_meta(
                &e,
                &EdgeEnrichment {
                    proc_path: Some(format!("/tmp/.lateral-l2-{p2:03}")),
                    matches_baseline: Some(false),
                    ..Default::default()
                },
            )?;
        }
        if p2 < 5 {
            let d_edge = CausalEdge {
                ts_ns: next_ts(),
                cgroup_id: 9_999,
                pid_tgid: pack_pid_tgid(child_pid),
                parent_pid_tgid: pack_pid_tgid(80_001 + (p2 % 10)),
                obj_id: u64::from(300_000 + p2),
                lineage_epoch: BREAKOUT_ATTACK_EPOCH,
                taint_c: TAINT_C_PII | TAINT_C_IAM_CREDS,
                taint_i: TAINT_I_UNTRUSTED,
                op_code: CausalOpCode::Connect.as_u8(),
                flags: 0,
                lineage_flags: 0xb74b,
                _reserved: [0; 6],
            };
            let _ = graph.ingest_edge_with_meta(
                &d_edge,
                &EdgeEnrichment {
                    proc_path: Some(format!("/tmp/.lateral-l2-{p2:03}")),
                    sink_uri: Some(format!("/usr/sbin/shared-daemon-{p2:02}")),
                    matches_baseline: Some(false),
                    ..Default::default()
                },
            )?;
        }
    }

    // Layer 3: 500 staging processes with 3 incoming cross-links each from Layer 2 (1,500 edges)
    for p3 in 0..500u32 {
        let child_pid = 80_101 + p3;
        for link in 0..3u32 {
            let parent_pid = 80_011 + ((p3.wrapping_mul(3) + link * 7) % 90);
            let e = CausalEdge {
                ts_ns: next_ts(),
                cgroup_id: 9_999,
                pid_tgid: pack_pid_tgid(child_pid),
                parent_pid_tgid: pack_pid_tgid(parent_pid),
                obj_id: 0,
                lineage_epoch: BREAKOUT_ATTACK_EPOCH,
                taint_c: TAINT_C_PII | TAINT_C_IAM_CREDS,
                taint_i: TAINT_I_UNTRUSTED,
                op_code: if link == 0 {
                    CausalOpCode::Fork.as_u8()
                } else {
                    CausalOpCode::Exec.as_u8()
                },
                flags: 0,
                lineage_flags: 0xb74b,
                _reserved: [0; 6],
            };
            let _ = graph.ingest_edge_with_meta(
                &e,
                &EdgeEnrichment {
                    proc_path: Some(format!("/tmp/.exfil-l3-{p3:03}")),
                    matches_baseline: Some(false),
                    ..Default::default()
                },
            )?;
        }
    }

    // 50 protected sinks (`T`) reached by 150 Layer-3 staging processes (450 sink edges)
    let mut protected_sinks = Vec::with_capacity(50);
    let mut seen_sinks = BTreeSet::new();
    for idx in 0..150u32 {
        let src_pid = 80_101 + idx;
        for k in 0..3u32 {
            let s = (idx + k * 17) % 50;
            let e = CausalEdge {
                ts_ns: next_ts(),
                cgroup_id: 9_999,
                pid_tgid: pack_pid_tgid(src_pid),
                parent_pid_tgid: pack_pid_tgid(80_011 + (idx % 90)),
                obj_id: u64::from(900_000 + s),
                lineage_epoch: BREAKOUT_ATTACK_EPOCH,
                taint_c: TAINT_C_PII | TAINT_C_IAM_CREDS,
                taint_i: TAINT_I_UNTRUSTED,
                op_code: CausalOpCode::Connect.as_u8(),
                flags: 0,
                lineage_flags: 0xb74b,
                _reserved: [0; 6],
            };
            let out = graph.ingest_edge_with_meta(
                &e,
                &EdgeEnrichment {
                    proc_path: Some(format!("/tmp/.exfil-l3-{idx:03}")),
                    sink_uri: Some(format!("https://kms-vault-{s:02}.prod.internal/v1/secrets")),
                    is_protected_sink: true,
                    matches_baseline: Some(false),
                    ..Default::default()
                },
            )?;
            if seen_sinks.insert(out.dst_node) {
                protected_sinks.push(out.dst_node);
            }
        }
    }

    let Some(root_node) = source_node else {
        bail!("failed constructing 10k-node enterprise graph root");
    };

    Ok((graph, root_node, protected_sinks))
}

fn bench_airlock_mincut_10k(warmup: usize, iterations: usize) -> Result<Mincut10kBench> {
    let (graph, source_node, sinks) = build_10k_node_enterprise_graph()?;
    let stats = graph.stats();
    let planner = AirlockPlanner::new(AirlockConfig::default())?;
    let req = ContainmentRequest {
        compromised_sources: vec![source_node],
        protected_sinks: sinks,
        compromised_epochs: vec![BREAKOUT_ATTACK_EPOCH],
        now_ms: now_unix_ms(),
        ..Default::default()
    };

    let mut ws = DinicWorkspace::default();
    let warmup_iters = warmup.min(3);
    let measured_iters = iterations.clamp(1, 25);

    for _ in 0..warmup_iters {
        let plan = planner.plan_containment_with_workspace(&graph, &req, None, &mut ws)?;
        black_box(plan.cut_edges.len());
    }

    let mut samples_us = Vec::with_capacity(measured_iters);
    let mut total_ns: u128 = 0;
    let mut last_leaks = 0usize;
    let mut last_retained = 100.0_f64;

    for _ in 0..measured_iters {
        let start = Instant::now();
        let plan = planner.plan_containment_with_workspace(&graph, &req, None, &mut ws)?;
        let elapsed = start.elapsed();
        black_box(plan.cut_edges.len());
        total_ns += elapsed.as_nanos();
        samples_us.push(u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX));
        last_leaks = plan.leaks_remaining;
        last_retained = plan.healthy_work_preserved_pct;
    }

    let secs = (total_ns as f64) / 1e9;
    let solves_per_sec = if secs > 0.0 {
        (measured_iters as f64) / secs
    } else {
        0.0
    };
    let p99_us = percentile(&samples_us, 99.0);
    let sla_headroom_x = 180_000.0 / (p99_us.max(1) as f64);

    Ok(Mincut10kBench {
        nodes: stats.node_count,
        edges: stats.edge_count,
        solves_per_sec: round2(solves_per_sec),
        p50_us: percentile(&samples_us, 50.0),
        p95_us: percentile(&samples_us, 95.0),
        p99_us,
        sla_headroom_x: round2(sla_headroom_x),
        leaks_remaining: last_leaks,
        healthy_retained_pct: round2(last_retained),
    })
}

fn bench_siem_compressor(warmup: usize, iterations: usize) -> Result<SiemCompressorBench> {
    const EVENTS_PER_ITER: usize = 10_000;
    let base_ts = 1_766_700_000_000_000_000_u64;
    let mut edges: Vec<(CausalEdge, &'static str, &'static str, bool)> =
        Vec::with_capacity(EVENTS_PER_ITER);

    for i in 0..EVENTS_PER_ITER {
        let bucket = i % 12;
        let is_anom = i % 500 == 0;
        let edge = CausalEdge {
            ts_ns: base_ts + (i as u64) * 1_000,
            cgroup_id: 50 + (bucket as u64),
            pid_tgid: pack_pid_tgid(2_000 + (bucket as u32)),
            parent_pid_tgid: pack_pid_tgid(1),
            obj_id: 0x100 + (bucket as u64),
            lineage_epoch: if is_anom { BREAKOUT_ATTACK_EPOCH } else { 0 },
            taint_c: if is_anom { TAINT_C_PII } else { 0 },
            taint_i: if is_anom {
                TAINT_I_UNTRUSTED
            } else {
                TAINT_I_SIGNED
            },
            op_code: if is_anom {
                CausalOpCode::Connect.as_u8()
            } else {
                CausalOpCode::Tls.as_u8()
            },
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let src = if is_anom {
            "/tmp/rogue-agent"
        } else {
            "/app/payments-api"
        };
        let dst = if is_anom {
            "tls://exfil.invalid:443"
        } else {
            "tls://postgres-ledger:5432"
        };
        edges.push((edge, src, dst, !is_anom));
    }

    let run_once = || -> Result<(u64, f64, f64)> {
        let mut comp = SiemCompressor::new("spiffe://bulkhead.bench/ns/sec/sa/node-01");
        let start = Instant::now();
        for &(ref edge, src, dst, baseline) in &edges {
            comp.record_edge(edge, src, "EXTERNAL_SINK", dst, Some(baseline), false);
        }
        let (sg, metrics) = comp.flush_subgraph(None)?;
        black_box(sg.edges.len());
        let ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        Ok((
            ns,
            metrics.event_reduction_ratio * 100.0,
            metrics.byte_reduction_ratio * 100.0,
        ))
    };

    for _ in 0..warmup {
        let _ = run_once()?;
    }

    let mut per_event_ns = Vec::with_capacity(iterations);
    let mut total_ns: u128 = 0;
    let mut last_ev_pct = 0.0;
    let mut last_byte_pct = 0.0;

    for _ in 0..iterations {
        let (ns, ev_pct, byte_pct) = run_once()?;
        total_ns += u128::from(ns);
        per_event_ns.push(ns / (EVENTS_PER_ITER as u64));
        last_ev_pct = ev_pct;
        last_byte_pct = byte_pct;
    }

    let total_events = (iterations as f64) * (EVENTS_PER_ITER as f64);
    let secs = (total_ns as f64) / 1e9;
    let events_per_sec = if secs > 0.0 { total_events / secs } else { 0.0 };

    Ok(SiemCompressorBench {
        events_per_sec: round2(events_per_sec),
        p50_ns_per_event: percentile(&per_event_ns, 50.0),
        p95_ns_per_event: percentile(&per_event_ns, 95.0),
        p99_ns_per_event: percentile(&per_event_ns, 99.0),
        event_reduction_pct: round2(last_ev_pct),
        byte_reduction_pct: round2(last_byte_pct),
    })
}

fn bench_cheat_canary_scan(warmup: usize, iterations: usize) -> Result<CanaryScanBench> {
    const PAYLOAD_BYTES: usize = 256 * 1024;
    let mut monitor = CanaryMonitor::new(CanaryConfig {
        node_spiffe_id: "spiffe://bulkhead.bench/ns/sec/sa/node-01".to_owned(),
        ..CanaryConfig::default()
    });
    let planted = monitor.plant_default_suite()?;
    let canaries_planted = planted.len();

    // Realistic 256 KiB HTTP/JSON TLS buffer (benign miss path — worst-case full buffer scan).
    let chunk = br#"{"event":"order.settled","tenant":"acme-eu","amount_cents":4299,"currency":"EUR","trace":"0194b8f27c417e20","status":"ok"},"#;
    let mut payload = Vec::with_capacity(PAYLOAD_BYTES);
    while payload.len() < PAYLOAD_BYTES {
        let rem = PAYLOAD_BYTES - payload.len();
        payload.extend_from_slice(&chunk[..rem.min(chunk.len())]);
    }

    let ctx = PayloadInspectionContext {
        ts_ms: now_unix_ms(),
        pid_tgid: pack_pid_tgid(9001),
        parent_pid_tgid: pack_pid_tgid(1),
        cgroup_id: 77,
        lineage_epoch: BREAKOUT_ATTACK_EPOCH,
        lineage_hex: None,
        taint_c: 0,
        taint_i: TAINT_I_UNTRUSTED,
        proc_path: Some("/app/triage-agent".to_owned()),
        sink_uri: Some("tls://external-api.example:443".to_owned()),
    };

    let scaled_iters = iterations.saturating_mul(10).max(1);
    for _ in 0..warmup.saturating_mul(5) {
        let trips = monitor.inspect_payload(&ctx, &payload);
        black_box(trips.len());
    }

    let mut samples_us = Vec::with_capacity(scaled_iters);
    let mut total_ns: u128 = 0;

    for _ in 0..scaled_iters {
        let start = Instant::now();
        let trips = monitor.inspect_payload(&ctx, black_box(&payload));
        let elapsed = start.elapsed();
        black_box(trips.len());
        total_ns += elapsed.as_nanos();
        samples_us.push(u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX));
    }

    let total_mb = ((scaled_iters as f64) * (PAYLOAD_BYTES as f64)) / (1024.0 * 1024.0);
    let secs = (total_ns as f64) / 1e9;
    let throughput_mb_per_sec = if secs > 0.0 { total_mb / secs } else { 0.0 };

    Ok(CanaryScanBench {
        throughput_mb_per_sec: round2(throughput_mb_per_sec),
        p50_us: percentile(&samples_us, 50.0),
        p95_us: percentile(&samples_us, 95.0),
        p99_us: percentile(&samples_us, 99.0),
        payload_bytes: PAYLOAD_BYTES,
        canaries_planted,
    })
}

fn bench_ram_kev_live_scan(ram_kev_all: bool) -> Result<RamKevScanBench> {
    let profiler = RamKevProfiler::new();
    let scope = if ram_kev_all { "all" } else { "self" };

    // 1. Cold scan (empty inode/dev/mtime cache, selective ELF64/32 reads).
    let cold_start = Instant::now();
    let cold_snaps = if ram_kev_all {
        profiler.inspect_all_readable_pids_shared()?
    } else {
        vec![profiler.inspect_self_shared()?]
    };
    let cold_ms = cold_start.elapsed().as_secs_f64() * 1_000.0;
    black_box(cold_snaps.len());
    let cold_stats = profiler.cache_stats();

    // 2. Warm scan on identical profiler instance (in-process cache hit!).
    let warm_start = Instant::now();
    let warm_snaps = if ram_kev_all {
        profiler.inspect_all_readable_pids_shared()?
    } else {
        vec![profiler.inspect_self_shared()?]
    };
    let cached_ms = warm_start.elapsed().as_secs_f64() * 1_000.0;

    // 3. End-to-end persistent disk cache round-trip into a FRESH RamKevProfiler instance!
    let tmp = TempDir::new()?;
    let cache_path = tmp.path().join("ram_kev_bench_cache.json");
    let save_start = Instant::now();
    let _ = profiler.save_cache_file(&cache_path)?;
    let disk_cache_save_ms = save_start.elapsed().as_secs_f64() * 1_000.0;
    let disk_cache_bytes = fs::metadata(&cache_path).map(|m| m.len()).unwrap_or(0);

    let fresh_profiler = RamKevProfiler::new();
    let load_start = Instant::now();
    let _ = fresh_profiler.load_cache_file(&cache_path)?;
    let disk_cache_load_ms = load_start.elapsed().as_secs_f64() * 1_000.0;

    let disk_warm_start = Instant::now();
    let disk_warm_snaps = if ram_kev_all {
        fresh_profiler.inspect_all_readable_pids_shared()?
    } else {
        vec![fresh_profiler.inspect_self_shared()?]
    };
    let warm_from_disk_ms = disk_warm_start.elapsed().as_secs_f64() * 1_000.0;
    black_box(disk_warm_snaps.len());

    let mut distinct_paths = BTreeSet::new();
    for snap in &warm_snaps {
        for elf in &snap.mapped_elfs {
            distinct_paths.insert(elf.path.clone());
        }
    }

    let stats = profiler.cache_stats();
    let speedup_x = if cached_ms > 0.0 {
        cold_ms / cached_ms
    } else {
        0.0
    };

    Ok(RamKevScanBench {
        scope: scope.to_owned(),
        processes_scanned: warm_snaps.len(),
        distinct_elfs: distinct_paths.len(),
        cold_ms: round2(cold_ms),
        cached_ms: round2(cached_ms),
        speedup_x: round2(speedup_x),
        cache_hits: stats.hits,
        cache_misses: stats.misses,
        bytes_saved_by_cache: stats.bytes_saved_by_cache,
        selective_bytes_read: cold_stats.bytes_read,
        selective_bytes_skipped: cold_stats.selective_bytes_skipped,
        disk_cache_save_ms: round2(disk_cache_save_ms),
        disk_cache_load_ms: round2(disk_cache_load_ms),
        warm_from_disk_ms: round2(warm_from_disk_ms),
        disk_cache_bytes,
    })
}

/// Execute `bulkhead bench` across the requested benchmark suite(s).
pub fn cmd_bench(opts: BenchOptions) -> Result<()> {
    if opts.iterations == 0 {
        bail!("--iterations must be >= 1");
    }
    let suite = BenchSuite::parse(&opts.suite)?;
    let host_cpus = std::thread::available_parallelism().map_or(1, |n| n.get());

    let mut payload = BenchmarksPayload::default();

    if suite.includes(BenchSuite::Graph) {
        payload.causal_graph_ingest =
            Some(bench_causal_graph_ingest(opts.warmup, opts.iterations)?);
    }
    if suite.includes(BenchSuite::Mincut) {
        payload.airlock_mincut_99 = Some(bench_airlock_mincut_99(opts.warmup, opts.iterations)?);
        payload.airlock_mincut_500 = Some(bench_airlock_mincut_500(opts.warmup, opts.iterations)?);
        payload.airlock_mincut_10k = Some(bench_airlock_mincut_10k(opts.warmup, opts.iterations)?);
    }
    if suite.includes(BenchSuite::Compressor) {
        payload.siem_compressor = Some(bench_siem_compressor(opts.warmup, opts.iterations)?);
    }
    if suite.includes(BenchSuite::Canary) {
        payload.cheat_canary_scan = Some(bench_cheat_canary_scan(opts.warmup, opts.iterations)?);
    }
    if suite.includes(BenchSuite::RamKev) {
        payload.ram_kev_live_scan = Some(bench_ram_kev_live_scan(opts.ram_kev_all)?);
    }

    let out = BenchOutput {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        suite: suite.as_str().to_owned(),
        host_cpus,
        warmup: opts.warmup,
        iterations: opts.iterations,
        benchmarks: payload,
    };

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    print_masthead("HOT-PATH THROUGHPUT, LATENCY & CACHE SPEEDUP BENCHMARK SUITE");
    print_section("CONFIG", "Benchmark Parameters");
    print_kv_cyan(
        "BULKHEAD / CPUs",
        &format!("v{} · {} logical CPU(s)", out.version, out.host_cpus),
    );
    print_kv(
        "Suite / Iterations",
        &format!(
            "{} · warmup={} · iterations={}",
            out.suite, out.warmup, out.iterations
        ),
    );

    print_section(
        "RESULTS",
        &format!("Measured v{} Performance", env!("CARGO_PKG_VERSION")),
    );
    if let Some(ref g) = out.benchmarks.causal_graph_ingest {
        print_kv_ok(
            "CausalGraph Ingest",
            &format!(
                "{:.0} edges/s · p50={}ns · p95={}ns · p99={}ns ({} nodes, {} edges, {} KiB)",
                g.edges_per_sec,
                g.p50_ns,
                g.p95_ns,
                g.p99_ns,
                g.resident_nodes,
                g.resident_edges,
                g.arena_bytes / 1024
            ),
        );
    }
    if let Some(ref m) = out.benchmarks.airlock_mincut_99 {
        print_kv_ok(
            "Airlock Min-Cut (99n)",
            &format!(
                "{:.0} solves/s · p50={}µs · p95={}µs · p99={}µs · leaks={} · retained={:.1}%",
                m.solves_per_sec,
                m.p50_us,
                m.p95_us,
                m.p99_us,
                m.leaks_remaining,
                m.healthy_retained_pct
            ),
        );
    }
    if let Some(ref m) = out.benchmarks.airlock_mincut_500 {
        print_kv_ok(
            "Airlock Min-Cut (500n)",
            &format!(
                "{:.0} solves/s · p50={}µs · p95={}µs · p99={}µs · SLA headroom={:.0}x (<180ms)",
                m.solves_per_sec, m.p50_us, m.p95_us, m.p99_us, m.sla_headroom_x
            ),
        );
    }
    if let Some(ref m) = out.benchmarks.airlock_mincut_10k {
        print_kv_ok(
            "Airlock Min-Cut (10k)",
            &format!(
                "{}n/{}e · {:.0} solves/s · p50={}µs · p95={}µs · p99={}µs · SLA headroom={:.0}x · leaks={} · retained={:.1}%",
                m.nodes,
                m.edges,
                m.solves_per_sec,
                m.p50_us,
                m.p95_us,
                m.p99_us,
                m.sla_headroom_x,
                m.leaks_remaining,
                m.healthy_retained_pct
            ),
        );
    }
    if let Some(ref c) = out.benchmarks.siem_compressor {
        print_kv_ok(
            "SiemCompressor",
            &format!(
                "{:.0} events/s · p50={}ns/ev · p99={}ns/ev · {:.1}% event / {:.1}% byte cut",
                c.events_per_sec,
                c.p50_ns_per_event,
                c.p99_ns_per_event,
                c.event_reduction_pct,
                c.byte_reduction_pct
            ),
        );
    }
    if let Some(ref s) = out.benchmarks.cheat_canary_scan {
        print_kv_ok(
            "CHeaT SIMD Canary",
            &format!(
                "{:.1} MB/s · p50={}µs · p95={}µs · p99={}µs ({} KiB · {} decoys)",
                s.throughput_mb_per_sec,
                s.p50_us,
                s.p95_us,
                s.p99_us,
                s.payload_bytes / 1024,
                s.canaries_planted
            ),
        );
    }
    if let Some(ref r) = out.benchmarks.ram_kev_live_scan {
        print_kv_amber(
            "RAM-KEV Live Scan",
            &format!(
                "{} scope={} · {} PIDs · {} ELFs · cold={:.2}ms -> warm={:.2}ms ({:.1}x · disk-warm={:.2}ms · {:.2} MiB read / {:.1} MiB skipped · cache {:.1} KiB)",
                badge_ok("SELECTIVE"),
                r.scope,
                r.processes_scanned,
                r.distinct_elfs,
                r.cold_ms,
                r.cached_ms,
                r.speedup_x,
                r.warm_from_disk_ms,
                (r.selective_bytes_read as f64) / (1024.0 * 1024.0),
                (r.selective_bytes_skipped as f64) / (1024.0 * 1024.0),
                (r.disk_cache_bytes as f64) / 1024.0
            ),
        );
    }

    println!(
        "\n  {} All {} benchmark(s) completed cleanly.",
        badge_ok("DONE"),
        out.suite.truecolor(56, 189, 248)
    );
    Ok(())
}
