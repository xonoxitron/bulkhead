//! Collateral-capped **Airlock** Dinic max-flow / min-cut containment engine for **BULKHEAD**.
//!
//! Implements pure-Rust, `#![forbid(unsafe_code)]`, zero-panic surgical containment over
//! [`bulkhead_graph::CausalGraph`]:
//! - **Exact Iterative Dinic Max-Flow / Min $s$–$t$ Cut Solver (`dinic`):** BFS level graph +
//!   iterative DFS blocking flow with current-arc pointer optimization and `f64::INFINITY` /
//!   `u64::MAX` uncuttable immutable-pool edge support.
//! - **Two-Stage Fence-Then-Prune Airlock Planner (`planner`):**
//!   - **Stage 1 (`<5 ms` Soft-Fence):** Rate-limits/suspends compromised non-shared PIDs and
//!     lineage epochs while sparing multi-tenant shared daemons and acknowledging incoming
//!     `ContainmentTriggerV1` messages.
//!   - **Stage 2 (`<180 ms` Collateral-Capped Surgical Min-Cut):** Computes the minimum cut
//!     separating compromised sources from protected sinks under a hard collateral blast cap
//!     (`DEFAULT_MAX_COLLATERAL_RATIO = 0.05` = `<=5%` of healthy edges). Automatically invokes
//!     **Shared-Daemon Split-Isolation** + signed `KillSignalV1` (`<50 ms` `CAPLOCK` Epoch-Tree
//!     revocation) whenever an attacker tries to trigger self-DoS via shared Nginx/Envoy/DB pools.
//! - **Shadow-Mode Min-Cut Simulator (`simulator`):** Dry-run evaluation for
//!   `bulkhead watch --shadow-sim` and `bulkhead mincut-sim`, comparing Airlock surgical min-cut
//!   against naive host quarantine and naive process-kill.

#![forbid(unsafe_code)]

pub mod dinic;
pub mod error;
pub mod planner;
pub mod simulator;

pub use dinic::{CutEdge, DinicNetwork, DinicResult};
pub use error::MincutError;
pub use planner::{
    is_edge_healthy, AirlockConfig, AirlockPlanner, ContainmentPlan, ContainmentRequest,
    PlannedCutEdge, SoftFenceAction, SplitIsolationAction, SplitIsolationReason,
};
pub use simulator::{
    discover_compromised_sources, simulate_shadow_auto, simulate_shadow_containment,
    ContainmentStrategy, ShadowSimulationReport, StrategyEvaluation,
};

/// Default hard collateral blast-radius cap as a ratio of healthy graph edges (`0.05` = `<= 5%`).
pub const DEFAULT_MAX_COLLATERAL_RATIO: f64 = 0.05;

/// Default hard collateral blast-radius cap expressed as a percentage (`5.0%`).
pub const DEFAULT_MAX_BLAST_PCT: f64 = 5.0;

/// Stage 1 Soft-Fence latency SLA target in milliseconds (`<5 ms`).
pub const DEFAULT_SOFT_FENCE_SLA_MS: u64 = 5;

/// Stage 2 Surgical Min-Cut latency SLA target in milliseconds (`<180 ms`).
pub const DEFAULT_MINCUT_SLA_MS: u64 = 180;

/// Global `CAPLOCK` Epoch-Tree revocation SLA target in milliseconds (`<50 ms`).
pub const DEFAULT_KILLSIGNAL_SLA_MS: u64 = 50;

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use bulkhead_graph::{CausalGraph, EdgeEnrichment, NodeId};
    use bulkhead_protocol::{
        BulkheadHandoff, CausalEdge, CausalEdgeFlags, CausalOpCode, ContainmentTriggerReason,
        ContainmentTriggerV1, ExpectedServiceEdge, KillSignalV1, KillTriggerReason, NdjsonCodec,
        SharedDaemonProfile, DEFAULT_CONTROL_FRESHNESS_MS, TAINT_C_IAM_CREDS, TAINT_C_KMS_KEYS,
        TAINT_C_PII, TAINT_I_SIGNED, TAINT_I_UNTRUSTED,
    };
    use ed25519_dalek::SigningKey;

    use super::*;

    fn pid_tgid(pid: u32) -> u64 {
        (u64::from(pid) << 32) | u64::from(pid)
    }

    fn test_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[allow(clippy::too_many_arguments)]
    fn ingest_connect(
        graph: &mut CausalGraph,
        ts_ns: u64,
        cgroup_id: u64,
        pid: u32,
        obj_id: u64,
        epoch: u64,
        taint_c: u32,
        taint_i: u16,
        flags: u8,
        meta: EdgeEnrichment,
    ) -> bulkhead_graph::IngestOutcome {
        let edge = CausalEdge {
            ts_ns,
            cgroup_id,
            pid_tgid: pid_tgid(pid),
            parent_pid_tgid: pid_tgid(1),
            obj_id,
            lineage_epoch: epoch,
            taint_c,
            taint_i,
            op_code: CausalOpCode::Connect.as_u8(),
            flags,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        graph
            .ingest_edge_with_meta(&edge, &meta)
            .expect("ingest connect")
    }

    #[allow(clippy::too_many_arguments)]
    fn ingest_fork(
        graph: &mut CausalGraph,
        ts_ns: u64,
        cgroup_id: u64,
        parent_pid: u32,
        child_pid: u32,
        epoch: u64,
        taint_c: u32,
        taint_i: u16,
        flags: u8,
        meta: EdgeEnrichment,
    ) -> bulkhead_graph::IngestOutcome {
        let edge = CausalEdge {
            ts_ns,
            cgroup_id,
            pid_tgid: pid_tgid(child_pid),
            parent_pid_tgid: pid_tgid(parent_pid),
            obj_id: 0,
            lineage_epoch: epoch,
            taint_c,
            taint_i,
            op_code: CausalOpCode::Fork.as_u8(),
            flags,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        graph
            .ingest_edge_with_meta(&edge, &meta)
            .expect("ingest fork")
    }

    #[allow(clippy::too_many_arguments)]
    fn ingest_open(
        graph: &mut CausalGraph,
        ts_ns: u64,
        cgroup_id: u64,
        pid: u32,
        ino: u64,
        epoch: u64,
        taint_c: u32,
        taint_i: u16,
        meta: EdgeEnrichment,
    ) -> bulkhead_graph::IngestOutcome {
        let edge = CausalEdge {
            ts_ns,
            cgroup_id,
            pid_tgid: pid_tgid(pid),
            parent_pid_tgid: pid_tgid(1),
            obj_id: ino,
            lineage_epoch: epoch,
            taint_c,
            taint_i,
            op_code: CausalOpCode::Open.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        graph
            .ingest_edge_with_meta(&edge, &meta)
            .expect("ingest open")
    }

    // === 1. Constants & SLA Verification ===

    #[test]
    fn mincut_default_constants_match_sla_spec() {
        assert!((DEFAULT_MAX_COLLATERAL_RATIO - 0.05).abs() < f64::EPSILON);
        assert!((DEFAULT_MAX_BLAST_PCT - 5.0).abs() < f64::EPSILON);
        assert_eq!(DEFAULT_SOFT_FENCE_SLA_MS, 5);
        assert_eq!(DEFAULT_MINCUT_SLA_MS, 180);
        assert_eq!(DEFAULT_KILLSIGNAL_SLA_MS, 50);
    }

    // === 2–10. Exact Dinic Max-Flow / Min-Cut Correctness Tests ===

    #[test]
    fn dinic_classic_clrs_flow_network_exact_max_flow_and_min_cut() {
        // CLRS Chapter 26 classic 6-vertex network (s=0, v1=1, v2=2, v3=3, v4=4, t=5), max flow = 23.
        let mut net = DinicNetwork::new(6);
        net.add_edge(0, 1, 16.0, "s->v1").expect("e");
        net.add_edge(0, 2, 13.0, "s->v2").expect("e");
        net.add_edge(1, 2, 10.0, "v1->v2").expect("e");
        net.add_edge(2, 1, 4.0, "v2->v1").expect("e");
        net.add_edge(1, 3, 12.0, "v1->v3").expect("e");
        net.add_edge(3, 2, 9.0, "v3->v2").expect("e");
        net.add_edge(2, 4, 14.0, "v2->v4").expect("e");
        net.add_edge(4, 3, 7.0, "v4->v3").expect("e");
        net.add_edge(3, 5, 20.0, "v3->t").expect("e");
        net.add_edge(4, 5, 4.0, "v4->t").expect("e");

        let res = net.solve(0, 5).expect("solve");
        assert!(res.has_finite_cut);
        assert!((res.max_flow - 23.0).abs() < 1e-9);
        assert!((res.total_cut_weight - 23.0).abs() < 1e-9);
        assert_eq!(res.source_partition, vec![0, 1, 2, 4]);
        assert_eq!(res.sink_partition, vec![3, 5]);

        let mut tags: Vec<&str> = res.cut_edges.iter().map(|e| e.tag).collect();
        tags.sort_unstable();
        assert_eq!(tags, vec!["v1->v3", "v4->t", "v4->v3"]);
    }

    #[test]
    fn dinic_diamond_network_with_bottleneck_and_residual_backflow() {
        // Diamond where greedy path s->a->b->t must be cancelled via reverse edge b->a
        // to achieve global max flow = 20.
        let mut net = DinicNetwork::new(4);
        net.add_edge(0, 1, 10.0, "s->a").expect("e");
        net.add_edge(0, 2, 10.0, "s->b").expect("e");
        net.add_edge(1, 2, 1.0, "a->b").expect("e");
        net.add_edge(1, 3, 10.0, "a->t").expect("e");
        net.add_edge(2, 3, 10.0, "b->t").expect("e");

        let res = net.solve(0, 3).expect("solve");
        assert!(res.has_finite_cut);
        assert!((res.max_flow - 20.0).abs() < 1e-9);
        assert!((res.total_cut_weight - 20.0).abs() < 1e-9);
        assert_eq!(res.source_partition, vec![0]);
        assert_eq!(res.cut_edges.len(), 2);
    }

    #[test]
    fn dinic_parallel_edges_between_same_vertices_all_recovered() {
        let mut net = DinicNetwork::new(3);
        net.add_edge(0, 1, 2.5, "p1").expect("e");
        net.add_edge(0, 1, 3.5, "p2").expect("e");
        net.add_edge(0, 1, 4.0, "p3").expect("e");
        net.add_edge(1, 2, 100.0, "mid->t").expect("e");

        let res = net.solve(0, 2).expect("solve");
        assert!(res.has_finite_cut);
        assert!((res.max_flow - 10.0).abs() < 1e-9);
        assert!((res.total_cut_weight - 10.0).abs() < 1e-9);
        let mut tags: Vec<&str> = res.cut_edges.iter().map(|e| e.tag).collect();
        tags.sort_unstable();
        assert_eq!(tags, vec!["p1", "p2", "p3"]);
    }

    #[test]
    fn dinic_disconnected_source_and_sink_returns_zero_flow_empty_cut() {
        let mut net = DinicNetwork::new(4);
        net.add_edge(0, 1, 10.0, "a").expect("e");
        net.add_edge(2, 3, 10.0, "b").expect("e");

        let res = net.solve(0, 3).expect("solve");
        assert!(res.has_finite_cut);
        assert_eq!(res.max_flow, 0.0);
        assert_eq!(res.total_cut_weight, 0.0);
        assert!(res.cut_edges.is_empty());
        assert_eq!(res.source_partition, vec![0, 1]);
        assert_eq!(res.sink_partition, vec![2, 3]);
    }

    #[test]
    fn dinic_infinite_capacity_f64_and_u64_max_avoids_immutable_edges() {
        // Path 1: 0 --(5.0)--> 1 --(f64::INFINITY)--> 3
        // Path 2: 0 --(u64::MAX)--> 2 --(7.0)--> 3
        // Must cut 0->1 (5.0) and 2->3 (7.0) and NEVER touch either infinite edge.
        let mut net = DinicNetwork::new(4);
        net.add_edge(0, 1, 5.0, "cut_a").expect("e");
        net.add_immutable_edge(1, 3, "immutable_f64").expect("e");
        net.add_edge_u64(0, 2, u64::MAX, "immutable_u64max")
            .expect("e");
        net.add_edge_u64(2, 3, 7, "cut_b").expect("e");

        let res = net.solve(0, 3).expect("solve");
        assert!(res.has_finite_cut);
        assert!((res.max_flow - 12.0).abs() < 1e-9);
        assert!((res.total_cut_weight - 12.0).abs() < 1e-9);

        let mut tags: Vec<&str> = res.cut_edges.iter().map(|e| e.tag).collect();
        tags.sort_unstable();
        assert_eq!(tags, vec!["cut_a", "cut_b"]);
    }

    #[test]
    fn dinic_all_infinite_path_reports_infeasible_cut_with_witness() {
        let mut net = DinicNetwork::new(4);
        net.add_immutable_edge(0, 1, "inf_1").expect("e");
        net.add_edge_u64(1, 2, u64::MAX, "inf_2").expect("e");
        net.add_immutable_edge(2, 3, "inf_3").expect("e");
        net.add_edge(0, 3, 5.0, "finite_side").expect("e");

        let res = net.solve(0, 3).expect("solve");
        assert!(!res.has_finite_cut);
        assert!(res.max_flow.is_infinite());
        assert!(res.total_cut_weight.is_infinite());
        assert!(res.cut_edges.is_empty());
        let witness_tags: Vec<&str> = res.infinite_witness_edges.iter().map(|e| e.tag).collect();
        assert_eq!(witness_tags, vec!["inf_1", "inf_2", "inf_3"]);
    }

    #[test]
    fn dinic_floating_point_fractional_weights_no_drift_or_loop() {
        let mut net = DinicNetwork::new(4);
        net.add_edge(0, 1, 0.1, "e1").expect("e");
        net.add_edge(0, 2, 0.2, "e2").expect("e");
        net.add_edge(1, 3, 0.3, "e3").expect("e");
        net.add_edge(2, 3, 0.3, "e4").expect("e");
        net.add_edge(1, 2, 1e-6, "cross").expect("e");

        let res = net.solve(0, 3).expect("solve");
        assert!(res.has_finite_cut);
        assert!((res.max_flow - 0.3).abs() < 1e-12);
        assert!((res.total_cut_weight - 0.3).abs() < 1e-12);
        assert_eq!(res.cut_edges.len(), 2);
    }

    #[test]
    fn dinic_deep_chain_no_stack_overflow_iterative_dfs() {
        let n = 5_000;
        let mut net = DinicNetwork::new(n);
        for i in 0..(n - 1) {
            let cap = if i == 2_500 { 3.5 } else { 100.0 };
            net.add_edge(i, i + 1, cap, i).expect("edge");
        }
        let res = net.solve(0, n - 1).expect("solve deep chain");
        assert!(res.has_finite_cut);
        assert!((res.max_flow - 3.5).abs() < 1e-9);
        assert_eq!(res.cut_edges.len(), 1);
        assert_eq!(res.cut_edges[0].tag, 2_500);
    }

    #[test]
    fn dinic_rejects_invalid_inputs_without_panicking() {
        let mut net: DinicNetwork<&str> = DinicNetwork::new(3);
        assert!(matches!(
            net.add_edge(0, 1, f64::NAN, "nan"),
            Err(MincutError::InvalidCapacity { .. })
        ));
        assert!(matches!(
            net.add_edge(0, 1, -1.0, "neg"),
            Err(MincutError::InvalidCapacity { .. })
        ));
        assert!(matches!(
            net.add_edge(0, 99, 1.0, "oob"),
            Err(MincutError::InvalidNodeIndex { index: 99, .. })
        ));
        assert!(matches!(
            net.solve(1, 1),
            Err(MincutError::SourceEqualsSink(1))
        ));
        assert!(matches!(
            net.solve(0, 5),
            Err(MincutError::InvalidNodeIndex { index: 5, .. })
        ));
    }

    // === 11–19. Collateral-Capped Airlock Containment Planner Tests ===

    #[test]
    fn planner_stage1_soft_fence_sub_5ms_and_acknowledges_containment_trigger() {
        let mut graph = CausalGraph::default();
        let cl_sk = test_key(0x55);
        let cl_vk = cl_sk.verifying_key();

        let bad_epoch = 0x0194_b8f2_7c41_7e20_u64;
        let f1 = ingest_fork(
            &mut graph,
            1_000_000,
            10,
            200,
            201,
            bad_epoch,
            0,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                parent_proc_path: Some("/app/agent-worker".to_owned()),
                proc_path: Some("/bin/sh".to_owned()),
                ..Default::default()
            },
        );
        // Also create a shared daemon node to prove Stage 1 spares its PID.
        let shared = ingest_connect(
            &mut graph,
            1_001_000,
            20,
            50,
            500,
            0,
            0,
            TAINT_I_SIGNED,
            CausalEdgeFlags::SHARED_DAEMON.bits(),
            EdgeEnrichment {
                proc_path: Some("/usr/sbin/nginx".to_owned()),
                sink_uri: Some("tcp://postgres-ledger:5432".to_owned()),
                is_shared_daemon: true,
                is_immutable_pool: true,
                ..Default::default()
            },
        );

        let now_ms = 1_798_234_810_200_u64;
        let trig = ContainmentTriggerV1::new_signed(
            "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07",
            format!("{bad_epoch:016x}"),
            "spiffe://acme.prod/ns/agents/sa/issue-triage",
            pid_tgid(200),
            ContainmentTriggerReason::CheatCanaryHit,
            "sha256:9b12c40000000000000000000000000000000000000000000000000000000002",
            1_798_234_810_105,
            &cl_sk,
        )
        .expect("sign trigger");

        let planner = AirlockPlanner::with_default_config();
        let req = ContainmentRequest {
            compromised_sources: vec![f1.src_node, shared.src_node],
            trigger: Some(trig.clone()),
            now_ms,
            ..Default::default()
        };

        let sf = planner
            .plan_soft_fence(&graph, &req, Some(&cl_vk))
            .expect("soft fence");
        assert!(
            sf.latency_us < DEFAULT_SOFT_FENCE_SLA_MS * 1_000,
            "Stage 1 soft-fence exceeded 5ms SLA: {}us",
            sf.latency_us
        );
        // Both parent agent (200) and forked shell (201) are soft-fenced; Nginx (50) is SPARED!
        assert_eq!(sf.soft_fenced_pids, vec![200, 201]);
        assert_eq!(sf.spared_shared_daemon_pids, vec![50]);
        assert!(!sf.soft_fenced_pids.contains(&50));
        assert_eq!(sf.fenced_lineage_epochs, vec![format!("{bad_epoch:016x}")]);
        let ack = sf.trigger_ack.expect("trigger ack");
        assert_eq!(ack.status, "ok");
        assert_eq!(ack.ack_id, format!("{bad_epoch:016x}"));

        // Stale or tampered ContainmentTriggerV1 MUST be rejected.
        let stale_req = ContainmentRequest {
            compromised_sources: vec![f1.src_node],
            trigger: Some(trig.clone()),
            now_ms: 1_798_234_900_000,
            ..Default::default()
        };
        assert!(planner
            .plan_soft_fence(&graph, &stale_req, Some(&cl_vk))
            .is_err());

        let wrong_vk = test_key(0x99).verifying_key();
        assert!(planner
            .plan_soft_fence(&graph, &req, Some(&wrong_vk))
            .is_err());
    }

    #[test]
    fn planner_simple_exfiltration_surgical_mincut_and_signed_killsignal() {
        let mut graph = CausalGraph::default();
        let bh_sk = test_key(0x44);
        let bh_vk = bh_sk.verifying_key();

        // 25 healthy baseline service edges
        for i in 1..=25_u32 {
            ingest_connect(
                &mut graph,
                1_000_000 + u64::from(i),
                100 + u64::from(i),
                1000 + i,
                2000 + u64::from(i),
                0x1000_u64 + u64::from(i),
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    proc_path: Some(format!("/app/svc-{i}")),
                    sink_uri: Some(format!("tls://internal-svc-{i}:8443")),
                    matches_baseline: Some(true),
                    ..Default::default()
                },
            );
        }

        // Compromised worker -> child -> AWS IMDS
        let bad_epoch = 0x0194_b8f2_7c41_7e20_u64;
        let fork = ingest_fork(
            &mut graph,
            2_000_000,
            900,
            300,
            301,
            bad_epoch,
            0,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                parent_proc_path: Some("/app/triage-agent".to_owned()),
                proc_path: Some("/usr/bin/curl".to_owned()),
                ..Default::default()
            },
        );
        let exfil = ingest_connect(
            &mut graph,
            2_001_000,
            900,
            301,
            0,
            bad_epoch,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                proc_path: Some("/usr/bin/curl".to_owned()),
                sink_uri: Some("http://169.254.169.254/latest/meta-data/".to_owned()),
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );

        let planner = AirlockPlanner::with_default_config();
        let req = ContainmentRequest {
            compromised_sources: vec![fork.src_node],
            protected_sinks: vec![exfil.dst_node],
            now_ms: 1_798_234_810_412,
            target_spiffe_id: Some("spiffe://acme.prod/ns/agents/sa/issue-triage".to_owned()),
            ..Default::default()
        };

        let plan = planner
            .plan_containment(&graph, &req, Some(&bh_sk))
            .expect("plan");

        assert_eq!(plan.leaks_remaining, 0);
        assert_eq!(plan.cut_edges.len(), 1);
        assert_eq!(plan.healthy_edges_cut, 0);
        assert_eq!(plan.collateral_ratio, 0.0);
        assert!((plan.healthy_work_preserved_pct - 100.0).abs() < 1e-9);
        assert_eq!(plan.soft_fenced_pids, vec![300, 301]);
        assert!(plan.solve_time_us < DEFAULT_MINCUT_SLA_MS * 1_000);

        // Verify signed KillSignalV1 & bounded NDJSON UDS framing ready for /run/caplock/control.sock
        let ks = plan.kill_signal.as_ref().expect("signed killsignal");
        ks.verify(
            &bh_vk,
            Some(1_798_234_810_500),
            DEFAULT_CONTROL_FRESHNESS_MS,
        )
        .expect("killsignal signature valid");
        assert_eq!(ks.epoch_prefix, format!("{bad_epoch:016x}"));
        assert_eq!(ks.causal_cut_id, plan.causal_cut_id);
        assert_eq!(ks.trigger_reason, KillTriggerReason::AirlockMincut);

        let wire = plan
            .encode_kill_signal_ndjson()
            .expect("ndjson")
            .expect("some frame");
        let mut cursor = Cursor::new(wire);
        let decoded: KillSignalV1 = NdjsonCodec::read_frame_bounded(&mut cursor)
            .expect("read frame")
            .expect("decoded");
        assert_eq!(&decoded, ks);
    }

    #[test]
    fn planner_multi_source_multi_sink_super_source_super_sink_cut() {
        let mut graph = CausalGraph::default();
        let ep_a = 0xAAAA_0000_0000_0001_u64;
        let ep_b = 0xBBBB_0000_0000_0002_u64;

        // 20 healthy background edges
        for i in 1..=20_u32 {
            ingest_connect(
                &mut graph,
                1_000 + u64::from(i),
                10,
                1000 + i,
                3000 + u64::from(i),
                0,
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    proc_path: Some(format!("/app/healthy-{i}")),
                    sink_uri: Some(format!("tls://db-{i}:5432")),
                    ..Default::default()
                },
            );
        }

        // Source A -> Relay -> IMDS and KMS
        let f_a = ingest_fork(
            &mut graph,
            5_000,
            50,
            400,
            410,
            ep_a,
            0,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                parent_proc_path: Some("/app/src-a".to_owned()),
                proc_path: Some("/app/relay-a".to_owned()),
                weight_override: Some(1.0),
                ..Default::default()
            },
        );
        let s_imds = ingest_connect(
            &mut graph,
            5_001,
            50,
            410,
            0,
            ep_a,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                sink_uri: Some("http://169.254.169.254/latest/meta-data/".to_owned()),
                is_protected_sink: true,
                weight_override: Some(5.0),
                ..Default::default()
            },
        );
        let s_kms = ingest_connect(
            &mut graph,
            5_002,
            50,
            410,
            0,
            ep_a,
            TAINT_C_KMS_KEYS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                sink_uri: Some("tls://kms.us-east-1.amazonaws.com:443".to_owned()),
                is_protected_sink: true,
                weight_override: Some(5.0),
                ..Default::default()
            },
        );

        // Source B -> /etc/shadow and external C2
        let s_shadow = ingest_open(
            &mut graph,
            5_003,
            51,
            401,
            99_001,
            ep_b,
            TAINT_C_PII,
            TAINT_I_UNTRUSTED,
            EdgeEnrichment {
                proc_path: Some("/app/src-b".to_owned()),
                sink_uri: Some("/etc/shadow".to_owned()),
                is_protected_sink: true,
                weight_override: Some(2.0),
                ..Default::default()
            },
        );
        let s_c2 = ingest_connect(
            &mut graph,
            5_004,
            51,
            401,
            0,
            ep_b,
            TAINT_C_PII,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                proc_path: Some("/app/src-b".to_owned()),
                sink_uri: Some("tls://evil-c2.attacker.invalid:443".to_owned()),
                is_protected_sink: true,
                weight_override: Some(2.0),
                ..Default::default()
            },
        );

        let planner = AirlockPlanner::with_default_config();
        let plan = planner
            .plan_containment(
                &graph,
                &ContainmentRequest {
                    compromised_sources: vec![f_a.src_node, s_shadow.src_node],
                    protected_sinks: vec![
                        s_imds.dst_node,
                        s_kms.dst_node,
                        s_shadow.dst_node,
                        s_c2.dst_node,
                    ],
                    now_ms: 1_798_234_810_412,
                    ..Default::default()
                },
                None,
            )
            .expect("multi-source multi-sink plan");

        assert_eq!(plan.leaks_remaining, 0);
        // Min cut picks bottleneck SrcA->RelayA (1.0 instead of 5.0+5.0=10.0) + SrcB->shadow (2.0) + SrcB->c2 (2.0) = 5.0!
        assert!((plan.total_cut_weight - 5.0).abs() < 1e-9);
        assert_eq!(plan.cut_edges.len(), 3);
        assert_eq!(plan.healthy_edges_cut, 0);
    }

    #[test]
    fn planner_adversarial_self_dos_shared_immutable_pool_split_isolation() {
        // ADVERSARIAL RED-TEAM TEST:
        // Attacker deliberately taints a multi-tenant shared Nginx/Envoy ingress daemon connected
        // to an immutable Postgres ledger pool (w = inf) serving 50 healthy customer tenants,
        // trying to trick BULKHEAD into killing Nginx or cutting the DB pool (self-DoS!).
        let mut graph = CausalGraph::default();
        graph.apply_bundle_handoff(&BulkheadHandoff {
            elf_build_ids: vec![],
            shared_daemon_profile: SharedDaemonProfile {
                is_multitenant: true,
                immutable_pools: vec!["tcp://postgres-ledger:5432".to_owned()],
            },
            expected_service_edges: vec![ExpectedServiceEdge {
                proc: "/usr/sbin/nginx-ingress".to_owned(),
                allow_sinks: vec!["tcp://postgres-ledger:5432".to_owned()],
            }],
            kev_symbol_map: vec![],
            symbol_digest_map_oci: None,
        });

        let bh_sk = test_key(0x44);
        let bh_vk = bh_sk.verifying_key();

        // Shared Nginx (PID 50) -> Immutable Postgres Ledger Pool (protected sink, w = inf)
        let pool_edge = ingest_connect(
            &mut graph,
            1_000_000,
            10,
            50,
            7001,
            0,
            0,
            TAINT_I_SIGNED,
            CausalEdgeFlags::SHARED_DAEMON.bits(),
            EdgeEnrichment {
                proc_path: Some("/usr/sbin/nginx-ingress".to_owned()),
                sink_uri: Some("tcp://postgres-ledger:5432".to_owned()),
                is_shared_daemon: true,
                is_immutable_pool: true,
                is_protected_sink: true,
                matches_baseline: Some(true),
                ..Default::default()
            },
        );
        let nginx_node = pool_edge.src_node;
        let db_sink = pool_edge.dst_node;

        // 50 innocent healthy tenants routed through Shared Nginx
        for i in 1..=50_u32 {
            ingest_fork(
                &mut graph,
                1_000_100 + u64::from(i),
                100 + u64::from(i),
                1000 + i,
                50,
                0x2000_u64 + u64::from(i),
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    parent_proc_path: Some(format!("/app/healthy-tenant-{i}")),
                    proc_path: Some("/usr/sbin/nginx-ingress".to_owned()),
                    is_shared_daemon: true,
                    matches_baseline: Some(true),
                    ..Default::default()
                },
            );
        }

        // Attacker client (PID 9001, epoch 0xDEAD_BEEF_CAFE_0001) injects tainted traffic into Shared Nginx
        let attacker_epoch = 0xDEAD_BEEF_CAFE_0001_u64;
        let attacker_edge = ingest_fork(
            &mut graph,
            2_000_000,
            999,
            9001,
            50,
            attacker_epoch,
            TAINT_C_PII,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                parent_proc_path: Some("/tmp/rogue-client".to_owned()),
                proc_path: Some("/usr/sbin/nginx-ingress".to_owned()),
                is_shared_daemon: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );

        // Even if the alert fires directly on Shared Nginx itself:
        let planner = AirlockPlanner::with_default_config();
        let plan = planner
            .plan_containment(
                &graph,
                &ContainmentRequest {
                    compromised_sources: vec![nginx_node],
                    protected_sinks: vec![db_sink],
                    now_ms: 1_798_234_810_412,
                    ..Default::default()
                },
                Some(&bh_sk),
            )
            .expect("split-isolation plan");

        // MUST NOT kill/soft-fence shared Nginx PID 50!
        assert!(!plan.soft_fenced_pids.contains(&50));
        assert_eq!(plan.soft_fence.spared_shared_daemon_pids, vec![50]);
        // MUST trigger Shared-Daemon Split-Isolation and preserve immutable Postgres pool!
        assert!(plan.split_isolation_triggered);
        assert!(plan.naive_cut_exceeded_cap);
        assert_eq!(plan.split_isolated_shared_daemons.len(), 1);
        let split = &plan.split_isolated_shared_daemons[0];
        assert_eq!(split.daemon_node_id, nginx_node);
        assert_eq!(split.daemon_pid, Some(50));
        assert_eq!(split.reason, SplitIsolationReason::ImmutablePoolProtected);
        assert!(split.preserved_pool_edges.contains(&pool_edge.edge_id));
        assert!(split.severed_client_edges.contains(&attacker_edge.edge_id));
        // Only attacker's epoch is isolated — NEVER an innocent tenant's epoch!
        assert_eq!(
            split.isolated_epochs,
            vec![format!("{attacker_epoch:016x}")]
        );
        // Hard-cut list must NEVER include the immutable pool edge!
        assert!(plan.cut_edges.iter().all(|e| !e.is_immutable_pool));
        // Zero leaks & >90% (in fact 100%) healthy traffic preserved!
        assert_eq!(plan.leaks_remaining, 0);
        assert!(plan.collateral_ratio <= DEFAULT_MAX_COLLATERAL_RATIO);
        assert!(plan.healthy_work_preserved_pct > 90.0);
        assert!((plan.healthy_work_preserved_pct - 100.0).abs() < 1e-9);

        // Signed KillSignalV1 ready for <50ms CAPLOCK Epoch-Tree revocation!
        let ks = plan.kill_signal.as_ref().expect("killsignal emitted");
        ks.verify(
            &bh_vk,
            Some(1_798_234_810_500),
            DEFAULT_CONTROL_FRESHNESS_MS,
        )
        .expect("valid killsignal");
        assert_eq!(ks.epoch_prefix, format!("{attacker_epoch:016x}"));
    }

    #[test]
    fn planner_adversarial_self_dos_finite_hub_collateral_cap_enforcement() {
        // ADVERSARIAL RED-TEAM TEST 2:
        // Attacker taints a finite-weight API hub (NOT marked is_immutable_pool) with 25 healthy
        // connections to protected services out of 50 total healthy edges. Naive min-cut would
        // sever 25/50 = 50% of healthy edges (10x over the 5% cap!). Collateral-capped Airlock
        // MUST enforce <= 5% collateral via Split-Isolation + signed KillSignalV1.
        let mut graph = CausalGraph::default();
        let bh_sk = test_key(0x44);
        let bh_vk = bh_sk.verifying_key();
        let bad_epoch = 0xCAFE_BABE_0000_0042_u64;

        // 25 background healthy edges on other services
        for i in 1..=25_u32 {
            ingest_connect(
                &mut graph,
                1_000 + u64::from(i),
                200 + u64::from(i),
                2000 + i,
                8000 + u64::from(i),
                0x3000 + u64::from(i),
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    proc_path: Some(format!("/app/bg-svc-{i}")),
                    sink_uri: Some(format!("tls://bg-db-{i}:5432")),
                    ..Default::default()
                },
            );
        }

        // Hub service (PID 80) has 25 finite healthy edges to protected sinks
        let mut hub_node = None;
        let mut sinks = Vec::new();
        for i in 1..=25_u32 {
            let out = ingest_connect(
                &mut graph,
                2_000 + u64::from(i),
                80,
                80,
                9000 + u64::from(i),
                0,
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    proc_path: Some("/app/api-hub".to_owned()),
                    sink_uri: Some(format!("tls://kms.shard-{i}.internal:443")),
                    is_protected_sink: true,
                    weight_override: Some(10.0),
                    ..Default::default()
                },
            );
            hub_node = Some(out.src_node);
            sinks.push(out.dst_node);
        }

        let planner = AirlockPlanner::with_default_config();
        let plan = planner
            .plan_containment(
                &graph,
                &ContainmentRequest {
                    compromised_sources: vec![hub_node.expect("hub")],
                    protected_sinks: sinks,
                    compromised_epochs: vec![bad_epoch],
                    now_ms: 1_798_234_810_412,
                    ..Default::default()
                },
                Some(&bh_sk),
            )
            .expect("collateral-capped plan");

        assert!(plan.naive_cut_exceeded_cap);
        assert!(plan.split_isolation_triggered);
        assert_eq!(plan.leaks_remaining, 0);
        assert!(
            plan.collateral_ratio <= DEFAULT_MAX_COLLATERAL_RATIO + 1e-12,
            "collateral_ratio {} exceeded 0.05 cap",
            plan.collateral_ratio
        );
        assert!(
            plan.healthy_work_preserved_pct >= 95.0 - 1e-9,
            "expected >=95% healthy work preserved, got {}%",
            plan.healthy_work_preserved_pct
        );
        let ks = plan.kill_signal.as_ref().expect("killsignal");
        ks.verify(
            &bh_vk,
            Some(1_798_234_810_500),
            DEFAULT_CONTROL_FRESHNESS_MS,
        )
        .expect("valid killsignal");
    }

    #[test]
    fn planner_adversarial_hybrid_shared_pool_plus_rogue_c2_escape() {
        // Hybrid attack: attacker rides an immutable shared DB pool AND simultaneously opens
        // a direct covert socket to an external C2 server. Airlock must split-isolate the pool
        // AND hard-cut the C2 socket in one plan -> 0 leaks, 100% healthy traffic preserved.
        let mut graph = CausalGraph::default();
        let bh_sk = test_key(0x44);
        let bad_epoch = 0x9999_8888_7777_6666_u64;

        // Shared Envoy (PID 60) -> Immutable DB pool
        let pool = ingest_connect(
            &mut graph,
            1_000,
            60,
            60,
            6001,
            0,
            0,
            TAINT_I_SIGNED,
            CausalEdgeFlags::SHARED_DAEMON.bits(),
            EdgeEnrichment {
                proc_path: Some("/usr/bin/envoy".to_owned()),
                sink_uri: Some("tcp://postgres-ledger:5432".to_owned()),
                is_shared_daemon: true,
                is_immutable_pool: true,
                is_protected_sink: true,
                ..Default::default()
            },
        );
        // 30 healthy clients -> Envoy
        for i in 1..=30_u32 {
            ingest_fork(
                &mut graph,
                1_100 + u64::from(i),
                100 + u64::from(i),
                1000 + i,
                60,
                0x4000 + u64::from(i),
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    parent_proc_path: Some(format!("/app/client-{i}")),
                    proc_path: Some("/usr/bin/envoy".to_owned()),
                    is_shared_daemon: true,
                    ..Default::default()
                },
            );
        }

        // Compromised Worker (PID 777) -> Envoy AND -> External C2 directly
        let c2 = ingest_connect(
            &mut graph,
            2_000,
            777,
            777,
            0,
            bad_epoch,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                proc_path: Some("/app/compromised-worker".to_owned()),
                sink_uri: Some("tls://c2.badguy.invalid:443".to_owned()),
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );

        let planner = AirlockPlanner::with_default_config();
        let plan = planner
            .plan_containment(
                &graph,
                &ContainmentRequest {
                    compromised_sources: vec![c2.src_node, pool.src_node],
                    protected_sinks: vec![pool.dst_node, c2.dst_node],
                    compromised_epochs: vec![bad_epoch],
                    now_ms: 1_798_234_810_412,
                    ..Default::default()
                },
                Some(&bh_sk),
            )
            .expect("hybrid plan");

        assert_eq!(plan.leaks_remaining, 0);
        assert!(plan.split_isolation_triggered);
        assert!(!plan.soft_fenced_pids.contains(&60));
        assert!(plan.soft_fenced_pids.contains(&777));
        assert!(plan.cut_edges.iter().any(|e| e.edge_id == c2.edge_id));
        assert!(plan.cut_edges.iter().all(|e| e.edge_id != pool.edge_id));
        assert!((plan.healthy_work_preserved_pct - 100.0).abs() < 1e-9);
    }

    #[test]
    fn planner_compromised_client_through_shared_daemon_cuts_client_only() {
        let mut graph = CausalGraph::default();
        let bad_epoch = 0x5555_4444_3333_2222_u64;

        let pool = ingest_connect(
            &mut graph,
            1_000,
            50,
            50,
            5001,
            0,
            0,
            TAINT_I_SIGNED,
            CausalEdgeFlags::SHARED_DAEMON.bits(),
            EdgeEnrichment {
                proc_path: Some("/usr/bin/envoy".to_owned()),
                sink_uri: Some("tcp://postgres-ledger:5432".to_owned()),
                is_shared_daemon: true,
                is_immutable_pool: true,
                is_protected_sink: true,
                ..Default::default()
            },
        );
        for i in 1..=40_u32 {
            ingest_fork(
                &mut graph,
                1_100 + u64::from(i),
                100 + u64::from(i),
                2000 + i,
                50,
                0x6000 + u64::from(i),
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    parent_proc_path: Some(format!("/app/good-{i}")),
                    proc_path: Some("/usr/bin/envoy".to_owned()),
                    is_shared_daemon: true,
                    ..Default::default()
                },
            );
        }
        let bad_client = ingest_fork(
            &mut graph,
            2_000,
            900,
            900,
            50,
            bad_epoch,
            TAINT_C_PII,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                parent_proc_path: Some("/app/bad-client".to_owned()),
                proc_path: Some("/usr/bin/envoy".to_owned()),
                is_shared_daemon: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );

        let planner = AirlockPlanner::with_default_config();
        let plan = planner
            .plan_containment(
                &graph,
                &ContainmentRequest {
                    compromised_sources: vec![bad_client.src_node],
                    protected_sinks: vec![pool.dst_node],
                    now_ms: 1_798_234_810_412,
                    ..Default::default()
                },
                None,
            )
            .expect("client-side cut plan");

        assert_eq!(plan.leaks_remaining, 0);
        assert_eq!(plan.cut_edges.len(), 1);
        assert_eq!(plan.cut_edges[0].edge_id, bad_client.edge_id);
        assert_eq!(plan.soft_fenced_pids, vec![900]);
        assert!(plan.split_isolation_triggered);
        assert_eq!(plan.split_isolated_shared_daemons[0].daemon_pid, Some(50));
        assert!((plan.healthy_work_preserved_pct - 100.0).abs() < 1e-9);
    }

    #[test]
    fn planner_handles_disconnected_empty_sinks_and_source_sink_overlap() {
        let mut graph = CausalGraph::default();
        let o1 = ingest_open(
            &mut graph,
            1_000,
            10,
            101,
            500,
            0,
            0,
            TAINT_I_SIGNED,
            EdgeEnrichment {
                proc_path: Some("/app/isolated".to_owned()),
                sink_uri: Some("file:/etc/app/cfg.yaml".to_owned()),
                ..Default::default()
            },
        );

        let planner = AirlockPlanner::with_default_config();

        // 1. Empty compromised sources -> typed error, no panic
        assert!(matches!(
            planner.plan_containment(&graph, &ContainmentRequest::default(), None),
            Err(MincutError::NoCompromisedSources)
        ));

        // 2. Unknown node -> typed error, no panic
        assert!(matches!(
            planner.plan_containment(
                &graph,
                &ContainmentRequest {
                    compromised_sources: vec![NodeId(99_999)],
                    ..Default::default()
                },
                None,
            ),
            Err(MincutError::UnknownNode(99_999))
        ));

        // 3. No protected sinks in graph -> 0 cuts, 0 leaks, 100% preserved
        let no_sinks = planner
            .plan_containment(
                &graph,
                &ContainmentRequest {
                    compromised_sources: vec![o1.src_node],
                    ..Default::default()
                },
                None,
            )
            .expect("no sinks");
        assert_eq!(no_sinks.leaks_remaining, 0);
        assert!(no_sinks.cut_edges.is_empty());
        assert!((no_sinks.healthy_work_preserved_pct - 100.0).abs() < 1e-9);

        // 4. Direct source == sink overlap handled without panicking or infinite loop
        let overlap = planner
            .plan_containment(
                &graph,
                &ContainmentRequest {
                    compromised_sources: vec![o1.src_node],
                    protected_sinks: vec![o1.src_node],
                    ..Default::default()
                },
                None,
            )
            .expect("overlap");
        assert_eq!(overlap.leaks_remaining, 0);

        // 5. Invalid config rejected
        let bad_cfg = AirlockConfig {
            max_collateral_ratio: 1.5,
            ..Default::default()
        };
        assert!(matches!(
            AirlockPlanner::new(bad_cfg),
            Err(MincutError::InvalidConfig(_))
        ));
    }

    #[test]
    fn planner_multiple_compromised_epochs_emits_all_signed_killsignals() {
        let mut graph = CausalGraph::default();
        let bh_sk = test_key(0x44);
        let bh_vk = bh_sk.verifying_key();
        let ep1 = 0x1111_2222_3333_4444_u64;
        let ep2 = 0x5555_6666_7777_8888_u64;

        let e1 = ingest_connect(
            &mut graph,
            1_000,
            10,
            201,
            0,
            ep1,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                proc_path: Some("/app/a1".to_owned()),
                sink_uri: Some("http://169.254.169.254/latest/meta-data/".to_owned()),
                is_protected_sink: true,
                ..Default::default()
            },
        );
        let e2 = ingest_connect(
            &mut graph,
            1_001,
            11,
            202,
            0,
            ep2,
            TAINT_C_KMS_KEYS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                proc_path: Some("/app/a2".to_owned()),
                sink_uri: Some("tls://kms.us-east-1.amazonaws.com:443".to_owned()),
                is_protected_sink: true,
                ..Default::default()
            },
        );

        let planner = AirlockPlanner::with_default_config();
        let plan = planner
            .plan_containment(
                &graph,
                &ContainmentRequest {
                    compromised_sources: vec![e1.src_node, e2.src_node],
                    now_ms: 1_798_234_810_412,
                    ..Default::default()
                },
                Some(&bh_sk),
            )
            .expect("multi-epoch plan");

        let all = plan.all_kill_signals();
        assert_eq!(all.len(), 2);
        for ks in &all {
            ks.verify(
                &bh_vk,
                Some(1_798_234_810_500),
                DEFAULT_CONTROL_FRESHNESS_MS,
            )
            .expect("verify multi-epoch killsignal");
        }
        let frames = plan.encode_all_kill_signals_ndjson().expect("frames");
        assert_eq!(frames.len(), 2);
    }

    // === 20–22. Shadow-Mode Simulator & 27-Second Breakout 50+ Node Replay Tests ===

    /// Build a realistic 64+ node enterprise microservice graph experiencing a 27-second
    /// autonomous lateral breakout alongside healthy multi-tenant production traffic.
    fn build_enterprise_27s_breakout_graph() -> (CausalGraph, Vec<NodeId>, Vec<NodeId>) {
        let mut graph = CausalGraph::default();
        let mut ts = 1_798_234_800_000_000_000_u64;

        // 1. 28 healthy microservices across 28 cgroups, each talking to internal TLS backends
        //    (56+ healthy network edges + 8 local healthy config file opens -> 64+ healthy edges, 60+ nodes!)
        for svc_idx in 1..=28_u32 {
            let pid = 1000 + svc_idx;
            let cgroup = 100 + u64::from(svc_idx);
            let epoch = 0x1000_0000_0000_0000_u64 + u64::from(svc_idx);
            ts += 1_000;
            // Service -> primary backend socket (network)
            ingest_connect(
                &mut graph,
                ts,
                cgroup,
                pid,
                10_000 + u64::from(svc_idx),
                epoch,
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    proc_path: Some(format!("/app/microservice-{svc_idx}")),
                    sink_uri: Some(format!("tls://backend-pool-{}:8443", (svc_idx % 14) + 1)),
                    matches_baseline: Some(true),
                    weight_override: Some(2.0),
                    ..Default::default()
                },
            );
            ts += 1_000;
            // Service -> shared telemetry / cache socket (network)
            ingest_connect(
                &mut graph,
                ts,
                cgroup,
                pid,
                20_000 + u64::from((svc_idx % 7) + 1),
                epoch,
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    proc_path: Some(format!("/app/microservice-{svc_idx}")),
                    sink_uri: Some(format!("tls://redis-shard-{}:6379", (svc_idx % 7) + 1)),
                    matches_baseline: Some(true),
                    weight_override: Some(1.5),
                    ..Default::default()
                },
            );
            // A few services (6 out of 28) also have purely local config file reads (<10% of edges)
            if svc_idx <= 6 {
                ts += 1_000;
                ingest_open(
                    &mut graph,
                    ts,
                    cgroup,
                    pid,
                    30_000 + u64::from(svc_idx),
                    epoch,
                    0,
                    TAINT_I_SIGNED,
                    EdgeEnrichment {
                        proc_path: Some(format!("/app/microservice-{svc_idx}")),
                        sink_uri: Some(format!("file:/etc/app/svc-{svc_idx}.yaml")),
                        matches_baseline: Some(true),
                        weight_override: Some(1.0),
                        ..Default::default()
                    },
                );
            }
        }

        // 2. Shared multi-tenant Envoy gateway (PID 500) -> immutable Postgres ledger pool
        let shared_pool = ingest_connect(
            &mut graph,
            ts + 1_000,
            50,
            500,
            40_001,
            0,
            0,
            TAINT_I_SIGNED,
            CausalEdgeFlags::SHARED_DAEMON.bits(),
            EdgeEnrichment {
                proc_path: Some("/usr/bin/envoy-gateway".to_owned()),
                sink_uri: Some("tcp://postgres-ledger:5432".to_owned()),
                is_shared_daemon: true,
                is_immutable_pool: true,
                is_protected_sink: true,
                matches_baseline: Some(true),
                ..Default::default()
            },
        );
        // 10 healthy frontend pods -> Envoy gateway
        for fe in 1..=10_u32 {
            ts += 1_000;
            ingest_connect(
                &mut graph,
                ts,
                300 + u64::from(fe),
                3000 + fe,
                40_100 + u64::from(fe),
                0x2000_0000_0000_0000_u64 + u64::from(fe),
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    proc_path: Some(format!("/app/frontend-{fe}")),
                    sink_uri: Some("tls://envoy-gateway:8080".to_owned()),
                    matches_baseline: Some(true),
                    ..Default::default()
                },
            );
        }

        // 3. 27-Second Autonomous Breakout Attack Chain (cgroup 999, epoch 0xBAD2_7SEC_0000_0001):
        //    Compromised AI Triage Agent (PID 9000)
        //      -> forks /bin/sh (PID 9001)
        //      -> forks reconnaissance helper (PID 9002) -> reads K8s SA token & AWS IMDS
        //      -> forks exfil stager (PID 9003) -> connects to KMS & external C2
        let attack_epoch = 0xBAD2_75EC_0000_0001_u64;
        let hop1 = ingest_fork(
            &mut graph,
            ts + 10_000,
            999,
            9000,
            9001,
            attack_epoch,
            0,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                parent_proc_path: Some("/app/ai-issue-triage".to_owned()),
                proc_path: Some("/bin/sh".to_owned()),
                matches_baseline: Some(false),
                ..Default::default()
            },
        );
        let _hop2 = ingest_fork(
            &mut graph,
            ts + 11_000,
            999,
            9001,
            9002,
            attack_epoch,
            0,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                parent_proc_path: Some("/bin/sh".to_owned()),
                proc_path: Some("/usr/bin/python3".to_owned()),
                matches_baseline: Some(false),
                ..Default::default()
            },
        );
        let _hop3 = ingest_fork(
            &mut graph,
            ts + 12_000,
            999,
            9001,
            9003,
            attack_epoch,
            0,
            TAINT_I_UNTRUSTED,
            CausalEdgeFlags::ANON_EXEC.bits(),
            EdgeEnrichment {
                parent_proc_path: Some("/bin/sh".to_owned()),
                proc_path: Some("memfd:jit_exfil".to_owned()),
                matches_baseline: Some(false),
                ..Default::default()
            },
        );
        let sink_imds = ingest_connect(
            &mut graph,
            ts + 13_000,
            999,
            9002,
            0,
            attack_epoch,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                sink_uri: Some("http://169.254.169.254/latest/meta-data/iam/".to_owned()),
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );
        let sink_k8s = ingest_open(
            &mut graph,
            ts + 14_000,
            999,
            9002,
            99_999,
            attack_epoch,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            EdgeEnrichment {
                sink_uri: Some("/var/run/secrets/kubernetes.io/serviceaccount/token".to_owned()),
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );
        let sink_kms = ingest_connect(
            &mut graph,
            ts + 15_000,
            999,
            9003,
            0,
            attack_epoch,
            TAINT_C_KMS_KEYS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                sink_uri: Some("tls://kms.us-east-1.amazonaws.com:443".to_owned()),
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );
        let sink_c2 = ingest_connect(
            &mut graph,
            ts + 16_000,
            999,
            9003,
            0,
            attack_epoch,
            TAINT_C_IAM_CREDS | TAINT_C_KMS_KEYS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                sink_uri: Some("tls://exfil.27sec-c2.invalid:443".to_owned()),
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );

        assert!(
            graph.stats().node_count >= 55,
            "enterprise replay graph must have 50+ nodes, got {}",
            graph.stats().node_count
        );

        let sources = vec![hop1.src_node];
        let sinks = vec![
            shared_pool.dst_node,
            sink_imds.dst_node,
            sink_k8s.dst_node,
            sink_kms.dst_node,
            sink_c2.dst_node,
        ];
        (graph, sources, sinks)
    }

    #[test]
    fn simulator_27_second_breakout_replay_50plus_node_enterprise_graph() {
        let (graph, sources, sinks) = build_enterprise_27s_breakout_graph();
        let bh_sk = test_key(0x44);

        let report = simulate_shadow_containment(
            &graph,
            &ContainmentRequest {
                compromised_sources: sources,
                protected_sinks: sinks,
                now_ms: 1_798_234_810_412,
                ..Default::default()
            },
            &AirlockConfig::default(),
            Some(&bh_sk),
        )
        .expect("shadow simulation");

        // Solve completes well inside <10 ms (10,000 us) — 18x faster than the 180 ms SLA!
        assert!(
            report.airlock.eval_time_us < 10_000,
            "27s breakout 50+ node solve took {}us (limit <10,000us)",
            report.airlock.eval_time_us
        );
        // Blocks 100% of exfiltration paths (0 leaks remaining!)
        assert_eq!(report.airlock.leaks_remaining, 0);
        assert!(report.airlock.zero_leak_achieved);
        assert_eq!(report.airlock.shared_daemons_killed, 0);

        // Retains >80% (in fact 100%) healthy edges vs <20% under full host quarantine!
        assert!(
            report.airlock.healthy_work_preserved_pct > 80.0,
            "Airlock preserved only {}%",
            report.airlock.healthy_work_preserved_pct
        );
        assert!(
            report.naive_host_quarantine.healthy_work_preserved_pct < 20.0,
            "expected full quarantine <20% healthy retention, got {}%",
            report.naive_host_quarantine.healthy_work_preserved_pct
        );
        // Proves +46pp to +96pp healthy-work retention gain over full quarantine!
        assert!(
            report.retention_gain_vs_quarantine_pp >= 60.0,
            "expected >= +60pp gain over quarantine, got {:+.1}pp",
            report.retention_gain_vs_quarantine_pp
        );
        assert!(!report.summary_line.is_empty());
    }

    #[test]
    fn simulator_adversarial_self_dos_comparison_airlock_vs_process_kill_vs_quarantine() {
        let mut graph = CausalGraph::default();
        let bh_sk = test_key(0x44);
        let bad_epoch = 0xDEAD_0000_0000_0099_u64;

        // Shared Nginx daemon (PID 70) -> Immutable DB pool
        let pool = ingest_connect(
            &mut graph,
            1_000,
            70,
            70,
            7001,
            0,
            0,
            TAINT_I_SIGNED,
            CausalEdgeFlags::SHARED_DAEMON.bits(),
            EdgeEnrichment {
                proc_path: Some("/usr/sbin/nginx".to_owned()),
                sink_uri: Some("tcp://postgres-ledger:5432".to_owned()),
                is_shared_daemon: true,
                is_immutable_pool: true,
                is_protected_sink: true,
                ..Default::default()
            },
        );
        // 40 healthy tenant processes routed through Shared Nginx
        for i in 1..=40_u32 {
            ingest_fork(
                &mut graph,
                1_100 + u64::from(i),
                100 + u64::from(i),
                5000 + i,
                70,
                0x7000 + u64::from(i),
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    parent_proc_path: Some(format!("/app/tenant-{i}")),
                    proc_path: Some("/usr/sbin/nginx".to_owned()),
                    is_shared_daemon: true,
                    ..Default::default()
                },
            );
        }
        // 5 healthy unrelated background services
        for i in 1..=5_u32 {
            ingest_connect(
                &mut graph,
                1_500 + u64::from(i),
                200 + u64::from(i),
                6000 + i,
                8000 + u64::from(i),
                0x8000 + u64::from(i),
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    proc_path: Some(format!("/app/bg-{i}")),
                    sink_uri: Some(format!("tls://metrics-{i}:9090")),
                    ..Default::default()
                },
            );
        }
        // Attacker client injects tainted payload into Shared Nginx
        let bad_in = ingest_fork(
            &mut graph,
            2_000,
            999,
            9999,
            70,
            bad_epoch,
            TAINT_C_PII,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                parent_proc_path: Some("/tmp/attacker".to_owned()),
                proc_path: Some("/usr/sbin/nginx".to_owned()),
                is_shared_daemon: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );

        let report = simulate_shadow_containment(
            &graph,
            &ContainmentRequest {
                compromised_sources: vec![bad_in.src_node, pool.src_node],
                protected_sinks: vec![pool.dst_node],
                now_ms: 1_798_234_810_412,
                ..Default::default()
            },
            &AirlockConfig::default(),
            Some(&bh_sk),
        )
        .expect("self-dos shadow sim");

        // Airlock: 0 shared daemons killed, 1 split-isolated, 0 leaks, >95% (100%) healthy preserved!
        assert_eq!(report.airlock.shared_daemons_killed, 0);
        assert_eq!(report.airlock.shared_daemons_split_isolated, 1);
        assert_eq!(report.airlock.leaks_remaining, 0);
        assert!(report.airlock.healthy_work_preserved_pct > 95.0);

        // Naive Process-Kill: kills Shared Nginx -> destroys >80% of healthy traffic (self-DoS!)
        assert_eq!(report.naive_process_kill.shared_daemons_killed, 1);
        assert!(
            report.naive_process_kill.healthy_work_preserved_pct < 20.0,
            "expected naive process-kill self-DoS <20%, got {}%",
            report.naive_process_kill.healthy_work_preserved_pct
        );
        assert!(report.retention_gain_vs_process_kill_pp > 80.0);
    }

    #[test]
    fn simulator_shadow_auto_discovery_clean_vs_attacked_graph() {
        let mut graph = CausalGraph::default();
        let cfg = AirlockConfig::default();

        // Clean healthy graph -> auto simulator reports None (no active exfil threat)
        for i in 1..=10_u32 {
            ingest_connect(
                &mut graph,
                1_000 + u64::from(i),
                10 + u64::from(i),
                100 + i,
                500 + u64::from(i),
                0x100 + u64::from(i),
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    proc_path: Some(format!("/app/svc-{i}")),
                    sink_uri: Some(format!("tls://db-{i}:5432")),
                    ..Default::default()
                },
            );
        }
        assert!(simulate_shadow_auto(&graph, &cfg, 1_798_234_810_000, None)
            .expect("clean auto sim")
            .is_none());

        // Inject untrusted process reaching IMDS -> auto simulator immediately discovers & plans 0-leak cut!
        ingest_connect(
            &mut graph,
            2_000,
            99,
            900,
            0,
            0xABCD_EF01_2345_6789,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                proc_path: Some("/app/hijacked-agent".to_owned()),
                sink_uri: Some("http://169.254.169.254/latest/meta-data/".to_owned()),
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );
        let nodes_before = graph.stats().node_count;
        let edges_before = graph.stats().edge_count;

        let report = simulate_shadow_auto(&graph, &cfg, 1_798_234_810_500, None)
            .expect("attacked auto sim")
            .expect("threat detected");
        assert_eq!(report.airlock.leaks_remaining, 0);
        assert!((report.airlock.healthy_work_preserved_pct - 100.0).abs() < 1e-9);
        // Zero-mutation dry-run guarantee
        assert_eq!(graph.stats().node_count, nodes_before);
        assert_eq!(graph.stats().edge_count, edges_before);
    }

    #[test]
    fn planner_resolves_compromised_sources_solely_from_verified_containment_trigger() {
        let mut graph = CausalGraph::default();
        let cl_sk = test_key(0x55);
        let cl_vk = cl_sk.verifying_key();
        let bh_sk = test_key(0x44);
        let bh_vk = bh_sk.verifying_key();

        let bad_epoch = 0x0194_b8f2_7c41_7e20_u64;
        // 15 healthy edges
        for i in 1..=15_u32 {
            ingest_connect(
                &mut graph,
                1_000 + u64::from(i),
                10 + u64::from(i),
                100 + i,
                1000 + u64::from(i),
                0x3000 + u64::from(i),
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    proc_path: Some(format!("/app/healthy-{i}")),
                    sink_uri: Some(format!("tls://svc-{i}:8443")),
                    ..Default::default()
                },
            );
        }
        // Compromised agent connecting to IMDS under `bad_epoch`
        ingest_connect(
            &mut graph,
            2_000,
            99,
            404,
            0,
            bad_epoch,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                proc_path: Some("/app/triage-bot".to_owned()),
                sink_uri: Some("http://169.254.169.254/latest/meta-data/".to_owned()),
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );

        let trigger = ContainmentTriggerV1::new_signed(
            "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07",
            format!("{bad_epoch:016x}"),
            "spiffe://acme.prod/ns/agents/sa/triage-bot",
            404, // TGID-only anchor (tests TGID fallback resolution too!)
            ContainmentTriggerReason::CheatCanaryHit,
            "sha256:9b12c40000000000000000000000000000000000000000000000000000000002",
            1_798_234_810_105,
            &cl_sk,
        )
        .expect("sign trigger");

        // Leave `compromised_sources` and `protected_sinks` empty — planner auto-resolves both!
        let planner = AirlockPlanner::with_default_config();
        let plan = planner
            .plan_containment_verified(
                &graph,
                &ContainmentRequest {
                    trigger: Some(trigger),
                    now_ms: 1_798_234_810_200,
                    ..Default::default()
                },
                Some(&bh_sk),
                Some(&cl_vk),
            )
            .expect("trigger-driven containment plan");

        assert_eq!(plan.leaks_remaining, 0);
        assert_eq!(plan.soft_fenced_pids, vec![404]);
        assert_eq!(plan.cut_edges.len(), 1);
        assert_eq!(
            plan.soft_fence
                .trigger_ack
                .as_ref()
                .map(|a| a.status.as_str()),
            Some("ok")
        );
        let ks = plan.kill_signal.as_ref().expect("killsignal");
        ks.verify(
            &bh_vk,
            Some(1_798_234_810_250),
            DEFAULT_CONTROL_FRESHNESS_MS,
        )
        .expect("valid killsignal");
        assert_eq!(ks.trigger_reason, KillTriggerReason::CheatCanary);
        assert_eq!(ks.spiffe_id, "spiffe://acme.prod/ns/agents/sa/triage-bot");
    }

    #[test]
    fn benchmark_dinic_and_airlock_latency_enterprise_and_dense_200node_graphs() {
        // 1. 100-iteration latency benchmark on 64-node 27-second breakout enterprise graph
        let (graph, sources, sinks) = build_enterprise_27s_breakout_graph();
        let planner = AirlockPlanner::with_default_config();
        let req = ContainmentRequest {
            compromised_sources: sources,
            protected_sinks: sinks,
            now_ms: 1_798_234_810_412,
            ..Default::default()
        };

        let mut airlock_us = Vec::with_capacity(100);
        for _ in 0..100 {
            let plan = planner.plan_containment(&graph, &req, None).expect("plan");
            assert_eq!(plan.leaks_remaining, 0);
            airlock_us.push(plan.solve_time_us);
        }
        airlock_us.sort_unstable();
        let p50_enterprise = airlock_us[50];
        let p95_enterprise = airlock_us[95];
        let max_enterprise = *airlock_us.last().expect("non-empty");

        // 2. 25-iteration latency benchmark on a dense 200-node, ~1,000-edge layered Dinic graph
        //    (source -> 6 layers of 33 nodes -> sink; 5 edges/node + 1 bottleneck layer)
        let layers = 6_usize;
        let width = 33_usize;
        let n = 2 + layers * width; // 200 nodes
        let src = 0_usize;
        let dst = n - 1;
        let mut net = DinicNetwork::new(n);
        for j in 0..width {
            net.add_immutable_edge(src, 1 + j, (src, 1 + j)).expect("s");
            net.add_immutable_edge(1 + (layers - 1) * width + j, dst, (0, dst))
                .expect("t");
        }
        for l in 0..(layers - 1) {
            for j in 0..width {
                let u = 1 + l * width + j;
                for off in 0..5_usize {
                    let v = 1 + (l + 1) * width + ((j + off * 7) % width);
                    let cap = if l == 2 { 1.0 } else { 10.0 };
                    net.add_edge(u, v, cap, (u, v)).expect("layer edge");
                }
            }
        }
        assert_eq!(net.node_count(), 200);
        assert!(net.edge_count() >= 850);

        let mut dinic_200_us = Vec::with_capacity(25);
        for _ in 0..25 {
            let res = net.solve(src, dst).expect("200-node dinic");
            assert!(res.has_finite_cut);
            assert!((res.max_flow - (width * 5) as f64).abs() < 1e-9);
            assert!((res.total_cut_weight - res.max_flow).abs() < 1e-9);
            dinic_200_us.push(res.solve_time_us);
        }
        dinic_200_us.sort_unstable();
        let p50_dense = dinic_200_us[12];
        let p95_dense = dinic_200_us[23];
        let max_dense = *dinic_200_us.last().expect("non-empty");

        eprintln!(
            "[BENCH] Enterprise 27s breakout ({} nodes, {} edges): p50={}us p95={}us max={}us | \
             Dense Dinic ({} nodes, {} edges): p50={}us p95={}us max={}us",
            graph.stats().node_count,
            graph.stats().edge_count,
            p50_enterprise,
            p95_enterprise,
            max_enterprise,
            net.node_count(),
            net.edge_count(),
            p50_dense,
            p95_dense,
            max_dense
        );

        assert!(
            p95_enterprise < 10_000,
            "enterprise p95 {}us exceeded 10ms",
            p95_enterprise
        );
        assert!(
            p95_dense < 50_000,
            "dense 200-node p95 {}us exceeded 50ms",
            p95_dense
        );
    }
}
