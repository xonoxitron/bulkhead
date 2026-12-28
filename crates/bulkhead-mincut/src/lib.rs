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

pub use dinic::{CutEdge, DinicNetwork, DinicResult, DinicWorkspace};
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
        // Only attacker's epoch is isolated - NEVER an innocent tenant's epoch!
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
        assert_eq!(all[0].causal_cut_id, plan.causal_cut_id);
        assert_ne!(
            all[0].causal_cut_id, all[1].causal_cut_id,
            "multi-epoch KillSignalV1 payloads must carry distinct causal_cut_ids"
        );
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

    #[test]
    fn planner_multi_epoch_3_epochs_emit_3_valid_signed_kill_signals_with_distinct_causal_cut_ids()
    {
        let mut graph = CausalGraph::default();
        let bh_sk = test_key(0x44);
        let bh_vk = bh_sk.verifying_key();

        let ep1 = 0x0001_aaaa_1111_0001_u64;
        let ep2 = 0x0001_bbbb_2222_0001_u64;
        let ep3 = 0x0001_cccc_3333_0001_u64;

        let e1 = ingest_connect(
            &mut graph,
            1_000,
            10,
            301,
            0,
            ep1,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                proc_path: Some("/app/agent-1".to_owned()),
                sink_uri: Some("http://169.254.169.254/latest/meta-data/".to_owned()),
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );
        let e2 = ingest_connect(
            &mut graph,
            1_001,
            11,
            302,
            0,
            ep2,
            TAINT_C_KMS_KEYS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                proc_path: Some("/app/agent-2".to_owned()),
                sink_uri: Some("tls://kms.us-east-1.amazonaws.com:443".to_owned()),
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );
        let e3 = ingest_connect(
            &mut graph,
            1_002,
            12,
            303,
            0,
            ep3,
            TAINT_C_PII,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                proc_path: Some("/app/agent-3".to_owned()),
                sink_uri: Some("tls://exfil.evil.invalid:443".to_owned()),
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );

        let now_ms = 1_798_234_810_412_u64;
        let planner = AirlockPlanner::with_default_config();
        let plan = planner
            .plan_containment(
                &graph,
                &ContainmentRequest {
                    compromised_sources: vec![e1.src_node, e2.src_node, e3.src_node],
                    now_ms,
                    ..Default::default()
                },
                Some(&bh_sk),
            )
            .expect("3-epoch containment plan");

        assert_eq!(plan.leaks_remaining, 0);
        assert!(plan.kill_signal.is_some());
        assert_eq!(plan.additional_kill_signals.len(), 2);

        let all = plan.all_kill_signals();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].causal_cut_id, plan.causal_cut_id);

        let mut distinct_cut_ids = std::collections::BTreeSet::new();
        let mut distinct_epochs = std::collections::BTreeSet::new();
        for ks in &all {
            ks.verify(&bh_vk, Some(now_ms + 88), DEFAULT_CONTROL_FRESHNESS_MS)
                .expect("every KillSignalV1 must pass strict Ed25519 verification");
            let parsed_uuid = uuid::Uuid::parse_str(&ks.causal_cut_id)
                .expect("causal_cut_id must be a valid UUID");
            assert_eq!(
                parsed_uuid.get_version(),
                Some(uuid::Version::SortRand),
                "causal_cut_id must be RFC 9562 UUIDv7"
            );
            assert!(
                distinct_cut_ids.insert(ks.causal_cut_id.clone()),
                "duplicate causal_cut_id `{}` emitted in multi-epoch plan",
                ks.causal_cut_id
            );
            distinct_epochs.insert(ks.epoch_prefix.clone());
        }

        assert_eq!(distinct_cut_ids.len(), 3);
        assert_eq!(
            distinct_epochs,
            std::collections::BTreeSet::from([
                format!("{ep1:016x}"),
                format!("{ep2:016x}"),
                format!("{ep3:016x}"),
            ])
        );

        let frames = plan.encode_all_kill_signals_ndjson().expect("frames");
        assert_eq!(frames.len(), 3);
        for (frame, expected) in frames.iter().zip(all.iter()) {
            let mut cursor = Cursor::new(frame);
            let decoded: KillSignalV1 = NdjsonCodec::read_frame_bounded(&mut cursor)
                .expect("read ndjson frame")
                .expect("decoded kill signal");
            assert_eq!(&decoded, *expected);
        }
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

        // Solve completes well inside <10 ms (10,000 us) - 18x faster than the 180 ms SLA!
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

        // Leave `compromised_sources` and `protected_sinks` empty - planner auto-resolves both!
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

    // === Pass 2 Deep Corner-Case & Bug-Hunt Tests ===

    #[test]
    fn dinic_empty_and_single_node_graphs_reject_cleanly() {
        let mut empty: DinicNetwork<&str> = DinicNetwork::new(0);
        assert_eq!(empty.node_count(), 0);
        assert_eq!(empty.edge_count(), 0);
        assert!(matches!(
            empty.add_edge(0, 0, 1.0, "oob"),
            Err(MincutError::InvalidNodeIndex {
                index: 0,
                node_count: 0
            })
        ));
        assert!(matches!(
            empty.add_edge_u64(0, 1, 5, "oob_u64"),
            Err(MincutError::InvalidNodeIndex {
                index: 0,
                node_count: 0
            })
        ));
        assert!(matches!(
            empty.add_immutable_edge(0, 0, "oob_inf"),
            Err(MincutError::InvalidNodeIndex {
                index: 0,
                node_count: 0
            })
        ));
        assert!(matches!(
            empty.solve(0, 0),
            Err(MincutError::InvalidNodeIndex {
                index: 0,
                node_count: 0
            })
        ));
        assert!(matches!(
            empty.solve(0, 1),
            Err(MincutError::InvalidNodeIndex {
                index: 0,
                node_count: 0
            })
        ));

        let single: DinicNetwork<&str> = DinicNetwork::new(1);
        assert!(matches!(
            single.solve(0, 0),
            Err(MincutError::SourceEqualsSink(0))
        ));
        assert!(matches!(
            single.solve(0, 1),
            Err(MincutError::InvalidNodeIndex {
                index: 1,
                node_count: 1
            })
        ));
        assert!(matches!(
            single.solve(usize::MAX, 0),
            Err(MincutError::InvalidNodeIndex {
                index: usize::MAX,
                node_count: 1
            })
        ));

        // Dynamically grow empty network with `add_node`.
        let s = empty.add_node();
        let t = empty.add_node();
        empty.add_edge(s, t, 4.25, "s->t").expect("edge");
        let res = empty.solve(s, t).expect("solve");
        assert!(res.has_finite_cut);
        assert!((res.max_flow - 4.25).abs() < 1e-12);
        assert_eq!(res.cut_edges.len(), 1);
    }

    #[test]
    fn dinic_rejects_nan_negative_neg_zero_and_neg_infinity_capacities() {
        let mut net: DinicNetwork<&str> = DinicNetwork::new(2);
        for bad in [
            f64::NAN,
            -0.0_f64,
            -f64::MIN_POSITIVE,
            -1e-18,
            -1.0,
            f64::NEG_INFINITY,
        ] {
            let err = net.add_edge(0, 1, bad, "bad");
            assert!(
                matches!(err, Err(MincutError::InvalidCapacity { .. })),
                "capacity {bad:?} must be rejected with InvalidCapacity"
            );
        }
        assert_eq!(net.edge_count(), 0);

        // +0.0 and +infinity are valid.
        net.add_edge(0, 1, 0.0, "pos_zero").expect("+0.0 ok");
        net.add_edge(1, 0, f64::INFINITY, "pos_inf")
            .expect("+inf ok");
        assert_eq!(net.edge_count(), 2);
    }

    #[test]
    fn dinic_zero_capacity_edges_self_loops_and_cycles() {
        let mut net = DinicNetwork::new(5);
        // Zero-capacity edges (both f64 and u64)
        net.add_edge(0, 4, 0.0, "zero_f64").expect("e");
        net.add_edge_u64(0, 4, 0, "zero_u64").expect("e");
        // Self-loops on source, interior, and sink (finite, 0, infinite)
        net.add_edge(0, 0, 10.0, "loop_s").expect("e");
        net.add_immutable_edge(1, 1, "loop_inf").expect("e");
        net.add_edge(4, 4, 0.0, "loop_t").expect("e");
        // Directed cycles: 1 -> 2 -> 3 -> 1 and 2 <-> 3
        net.add_edge(0, 1, 10.0, "s->1").expect("e");
        net.add_edge(1, 2, 7.0, "1->2").expect("e");
        net.add_edge(2, 3, 5.0, "2->3").expect("e");
        net.add_edge(3, 1, 9.0, "3->1").expect("e");
        net.add_edge(3, 2, 4.0, "3->2").expect("e");
        net.add_edge(2, 4, 3.0, "2->t").expect("e");
        net.add_edge(3, 4, 4.0, "3->t").expect("e");

        let res = net.solve(0, 4).expect("solve with cycles");
        assert!(res.has_finite_cut);
        // Max flow limited by 1->2 (cap 7.0), splitting 3.0 to 2->4 and 4.0 via 2->3->4.
        assert!((res.max_flow - 7.0).abs() < 1e-9);
        assert!((res.total_cut_weight - 7.0).abs() < 1e-9);
        assert!(res.cut_edges.iter().all(|e| e.from != e.to));
        assert!(res.cut_edges.iter().all(|e| e.capacity > 0.0));
        assert_eq!(res.cut_edges.len(), 1);
        assert_eq!(res.cut_edges[0].tag, "1->2");

        // Pure zero-capacity graph returns zero flow and empty cut.
        let mut zero_net = DinicNetwork::new(2);
        zero_net.add_edge(0, 1, 0.0, "z").expect("e");
        let zres = zero_net.solve(0, 1).expect("zero solve");
        assert!(zres.has_finite_cut);
        assert_eq!(zres.max_flow, 0.0);
        assert_eq!(zres.total_cut_weight, 0.0);
        assert!(zres.cut_edges.is_empty());
    }

    #[test]
    fn dinic_residual_backflow_across_huge_and_tiny_capacities_and_u64_max() {
        // Regression test: greedy path pushes 1.0 along huge edge `1->2` (1e15 or u64::MAX - 1
        // or u64::MAX). Phase 2 MUST push 1.0 backflow through reverse edge `2->1` to reach
        // true max_flow = 2.0 (previously broken by reverse edge inheriting huge `eps`!).
        for (label, huge_cap) in [
            ("1e15", 1e15_f64),
            ("u64_max_minus_1", (u64::MAX - 1) as f64),
            ("infinity", f64::INFINITY),
        ] {
            let mut net = DinicNetwork::new(6);
            net.add_edge(0, 1, 1.0, "0->1").expect("e");
            net.add_edge(1, 2, huge_cap, "1->2").expect("e");
            net.add_edge(2, 3, 1.0, "2->3").expect("e");
            net.add_edge(0, 4, 1.0, "0->4").expect("e");
            net.add_edge(4, 2, 1.0, "4->2").expect("e");
            net.add_edge(1, 5, 1.0, "1->5").expect("e");
            net.add_edge(5, 3, 1.0, "5->3").expect("e");

            let res = net.solve(0, 3).expect("solve huge backflow");
            assert!(res.has_finite_cut, "case {label}");
            assert!(
                (res.max_flow - 2.0).abs() < 1e-9,
                "case {label}: expected max_flow 2.0, got {}",
                res.max_flow
            );
            assert!(
                (res.total_cut_weight - 2.0).abs() < 1e-9,
                "case {label}: expected total_cut_weight 2.0, got {}",
                res.total_cut_weight
            );
        }

        // Parallel `u64::MAX - 1` edges: finite sum, no integer wrapping/overflow.
        let mut huge_u64 = DinicNetwork::new(2);
        huge_u64.add_edge_u64(0, 1, u64::MAX - 1, "h1").expect("h1");
        huge_u64.add_edge_u64(0, 1, u64::MAX - 1, "h2").expect("h2");
        let hres = huge_u64.solve(0, 1).expect("solve u64::MAX - 1");
        assert!(hres.has_finite_cut);
        assert!(hres.max_flow.is_finite());
        assert_eq!(hres.cut_edges.len(), 2);
        assert!((hres.max_flow - hres.total_cut_weight).abs() / hres.max_flow < 1e-12);

        // Parallel `f64::MAX * 0.75` edges: saturating finite cut, zero panic.
        let mut huge_f64 = DinicNetwork::new(2);
        huge_f64.add_edge(0, 1, f64::MAX * 0.75, "f1").expect("f1");
        huge_f64.add_edge(0, 1, f64::MAX * 0.75, "f2").expect("f2");
        let fres = huge_f64.solve(0, 1).expect("solve f64::MAX");
        assert!(fres.has_finite_cut);
        assert_eq!(fres.cut_edges.len(), 2);

        // Tiny positive finite capacities below 1e-15 (previously dropped to max_flow = 0!).
        let mut tiny = DinicNetwork::new(3);
        tiny.add_edge(0, 1, 1e-16, "t1").expect("t1");
        tiny.add_edge(1, 2, 1e-16, "t2").expect("t2");
        let tres = tiny.solve(0, 2).expect("solve tiny");
        assert!(tres.has_finite_cut);
        assert!((tres.max_flow - 1e-16).abs() < 1e-28);
        assert!((tres.total_cut_weight - 1e-16).abs() < 1e-28);
        assert_eq!(tres.cut_edges.len(), 1);
    }

    #[test]
    fn dinic_multi_source_multi_sink_and_reusable_immutable_solve() {
        // Super-source 0 -> {1, 2}, interior {3, 4}, sinks {5, 6} -> super-sink 7.
        let mut net = DinicNetwork::new(8);
        net.add_immutable_edge(0, 1, "ss->s1").expect("e");
        net.add_immutable_edge(0, 2, "ss->s2").expect("e");
        net.add_edge(1, 3, 4.0, "s1->a").expect("e");
        net.add_edge(1, 3, 2.0, "s1->a_par").expect("e");
        net.add_edge(1, 3, 0.0, "s1->a_zero").expect("e");
        net.add_edge(2, 4, 5.0, "s2->b").expect("e");
        net.add_edge(3, 4, 3.0, "a->b").expect("e");
        net.add_edge(4, 3, 3.0, "b->a").expect("e");
        net.add_edge(3, 5, 3.0, "a->t1").expect("e");
        net.add_edge(4, 6, 4.0, "b->t2").expect("e");
        net.add_immutable_edge(5, 7, "t1->tt").expect("e");
        net.add_immutable_edge(6, 7, "t2->tt").expect("e");

        let r1 = net.solve(0, 7).expect("solve 1");
        let r2 = net.solve(0, 7).expect("solve 2");
        assert!(r1.has_finite_cut);
        assert!((r1.max_flow - 7.0).abs() < 1e-9);
        assert!((r1.total_cut_weight - 7.0).abs() < 1e-9);
        assert_eq!(r1.max_flow, r2.max_flow);
        assert_eq!(r1.cut_edges, r2.cut_edges);
        assert_eq!(r1.source_partition, r2.source_partition);
        assert_eq!(r1.sink_partition, r2.sink_partition);
    }

    #[test]
    fn planner_invalid_airlock_config_variants_rejected() {
        let graph = CausalGraph::default();
        for bad_ratio in [
            f64::NAN,
            -0.0_f64,
            -0.01,
            -1.0,
            1.000_001,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::MAX,
        ] {
            let cfg = AirlockConfig {
                max_collateral_ratio: bad_ratio,
                ..Default::default()
            };
            assert!(
                matches!(
                    AirlockPlanner::new(cfg.clone()),
                    Err(MincutError::InvalidConfig(_))
                ),
                "ratio {bad_ratio:?} must be rejected by AirlockPlanner::new"
            );
            assert!(
                matches!(
                    simulate_shadow_auto(&graph, &cfg, 1_000, None),
                    Err(MincutError::InvalidConfig(_))
                ),
                "ratio {bad_ratio:?} must be rejected by simulate_shadow_auto even on empty graph"
            );
            assert!(
                matches!(
                    simulate_shadow_containment(&graph, &ContainmentRequest::default(), &cfg, None),
                    Err(MincutError::InvalidConfig(_))
                ),
                "ratio {bad_ratio:?} must be rejected by simulate_shadow_containment"
            );
        }

        for bad_spiffe in ["", "   ", "\t\n"] {
            let cfg_node = AirlockConfig {
                node_spiffe_id: bad_spiffe.to_owned(),
                ..Default::default()
            };
            assert!(matches!(
                AirlockPlanner::new(cfg_node),
                Err(MincutError::InvalidConfig(_))
            ));

            let cfg_target = AirlockConfig {
                default_target_spiffe_id: bad_spiffe.to_owned(),
                ..Default::default()
            };
            assert!(matches!(
                AirlockPlanner::new(cfg_target),
                Err(MincutError::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn planner_exact_collateral_ratio_boundary_and_zero_vs_one_caps() {
        // Build a graph with 20 total healthy edges, where a non-shared hub connects to `k`
        // protected sinks via healthy edges and `20 - k` unrelated background healthy edges.
        let build_graph = |total: u32, hub_edges: u32| -> (CausalGraph, NodeId, Vec<NodeId>) {
            let mut graph = CausalGraph::default();
            for i in 1..=(total - hub_edges) {
                ingest_connect(
                    &mut graph,
                    1_000 + u64::from(i),
                    100 + u64::from(i),
                    2000 + i,
                    5000 + u64::from(i),
                    0x1000 + u64::from(i),
                    0,
                    TAINT_I_SIGNED,
                    0,
                    EdgeEnrichment {
                        proc_path: Some(format!("/app/bg-{i}")),
                        sink_uri: Some(format!("tls://bg-db-{i}:5432")),
                        ..Default::default()
                    },
                );
            }
            let mut hub = NodeId(0);
            let mut sinks = Vec::new();
            for i in 1..=hub_edges {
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
                        proc_path: Some("/app/hub".to_owned()),
                        sink_uri: Some(format!("tls://protected-{i}:443")),
                        is_protected_sink: true,
                        ..Default::default()
                    },
                );
                hub = out.src_node;
                sinks.push(out.dst_node);
            }
            (graph, hub, sinks)
        };

        // 1. Exact boundary: 1 / 20 == 0.05 == max_collateral_ratio -> PASSES without Split-Isolation!
        let (g_exact, hub_exact, sinks_exact) = build_graph(20, 1);
        let p_default = AirlockPlanner::with_default_config();
        let plan_exact = p_default
            .plan_containment(
                &g_exact,
                &ContainmentRequest {
                    compromised_sources: vec![hub_exact],
                    protected_sinks: sinks_exact.clone(),
                    now_ms: 10_000,
                    ..Default::default()
                },
                None,
            )
            .expect("exact 0.05 boundary");
        assert!(!plan_exact.naive_cut_exceeded_cap);
        assert!(!plan_exact.split_isolation_triggered);
        assert_eq!(plan_exact.healthy_edges_cut, 1);
        assert!((plan_exact.collateral_ratio - 0.05).abs() < 1e-12);
        assert_eq!(plan_exact.leaks_remaining, 0);

        // 2. Just over boundary: 2 / 20 == 0.10 > 0.05 -> enforces cap via Split-Isolation!
        let (g_over, hub_over, sinks_over) = build_graph(20, 2);
        let plan_over = p_default
            .plan_containment(
                &g_over,
                &ContainmentRequest {
                    compromised_sources: vec![hub_over],
                    protected_sinks: sinks_over.clone(),
                    now_ms: 10_000,
                    ..Default::default()
                },
                None,
            )
            .expect("over 0.05 boundary");
        assert!(plan_over.naive_cut_exceeded_cap);
        assert!(plan_over.split_isolation_triggered);
        assert!(plan_over.healthy_edges_cut <= 1);
        assert!(plan_over.collateral_ratio <= 0.05 + 1e-12);
        assert_eq!(plan_over.leaks_remaining, 0);

        // 3. IEEE-754 floor boundary regression: 29 / 100 == 0.29 (`100.0 * 0.29 = 28.999999999999996`!)
        let (g_29, hub_29, sinks_29) = build_graph(100, 29);
        let p_29 = AirlockPlanner::new(AirlockConfig {
            max_collateral_ratio: 0.29,
            ..Default::default()
        })
        .expect("0.29 planner");
        let plan_29 = p_29
            .plan_containment(
                &g_29,
                &ContainmentRequest {
                    compromised_sources: vec![hub_29],
                    protected_sinks: sinks_29,
                    now_ms: 10_000,
                    ..Default::default()
                },
                None,
            )
            .expect("exact 29/100 boundary");
        assert!(
            !plan_29.naive_cut_exceeded_cap,
            "29/100 == 0.29 must pass exact boundary without IEEE-754 floor off-by-one"
        );
        assert_eq!(plan_29.healthy_edges_cut, 29);
        assert!((plan_29.collateral_ratio - 0.29).abs() < 1e-12);

        // 4. `max_collateral_ratio == 0.0`: even 1 healthy edge triggers Split-Isolation (0 healthy cut).
        let p_zero = AirlockPlanner::new(AirlockConfig {
            max_collateral_ratio: 0.0,
            ..Default::default()
        })
        .expect("0.0 planner");
        let plan_zero = p_zero
            .plan_containment(
                &g_exact,
                &ContainmentRequest {
                    compromised_sources: vec![hub_exact],
                    protected_sinks: sinks_exact,
                    now_ms: 10_000,
                    ..Default::default()
                },
                None,
            )
            .expect("0.0 cap plan");
        assert!(plan_zero.naive_cut_exceeded_cap);
        assert!(plan_zero.split_isolation_triggered);
        assert_eq!(plan_zero.healthy_edges_cut, 0);
        assert_eq!(plan_zero.collateral_ratio, 0.0);
        assert_eq!(plan_zero.leaks_remaining, 0);

        // 5. `max_collateral_ratio == 1.0`: allows cutting all non-shared healthy edges.
        let p_one = AirlockPlanner::new(AirlockConfig {
            max_collateral_ratio: 1.0,
            ..Default::default()
        })
        .expect("1.0 planner");
        let plan_one = p_one
            .plan_containment(
                &g_over,
                &ContainmentRequest {
                    compromised_sources: vec![hub_over],
                    protected_sinks: sinks_over,
                    now_ms: 10_000,
                    ..Default::default()
                },
                None,
            )
            .expect("1.0 cap plan");
        assert!(!plan_one.naive_cut_exceeded_cap);
        assert_eq!(plan_one.healthy_edges_cut, 2);
        assert_eq!(plan_one.leaks_remaining, 0);
    }

    #[test]
    fn planner_shared_daemon_immutable_pool_plus_direct_c2_and_unattributed_fallback() {
        let mut graph = CausalGraph::default();
        let bh_sk = test_key(0x44);
        let bh_vk = bh_sk.verifying_key();

        // Shared Nginx (PID 65) -> Immutable Postgres pool (protected, w = inf)
        let pool = ingest_connect(
            &mut graph,
            1_000,
            65,
            65,
            6501,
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
        // SAME Shared Nginx (PID 65) also opens a DIRECT malicious C2 egress edge!
        let direct_c2 = ingest_connect(
            &mut graph,
            2_000,
            65,
            65,
            0,
            0xCAFE_1111_2222_3333,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            CausalEdgeFlags::SHARED_DAEMON.bits(),
            EdgeEnrichment {
                proc_path: Some("/usr/sbin/nginx".to_owned()),
                sink_uri: Some("tls://direct-c2.attacker.invalid:443".to_owned()),
                is_shared_daemon: true,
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
                    compromised_sources: vec![pool.src_node],
                    protected_sinks: vec![pool.dst_node, direct_c2.dst_node],
                    now_ms: 1_798_234_810_412,
                    ..Default::default()
                },
                Some(&bh_sk),
            )
            .expect("shared daemon + direct C2 plan");

        // Shared daemon PID 65 CANNOT be killed/soft-fenced!
        assert!(!plan.soft_fenced_pids.contains(&65));
        assert_eq!(plan.soft_fence.spared_shared_daemon_pids, vec![65]);
        // Direct C2 edge MUST be hard-cut; immutable pool edge MUST be preserved!
        assert!(plan
            .cut_edges
            .iter()
            .any(|e| e.edge_id == direct_c2.edge_id));
        assert!(plan.cut_edges.iter().all(|e| e.edge_id != pool.edge_id));
        assert!(plan.split_isolation_triggered);
        assert_eq!(plan.split_isolated_shared_daemons.len(), 1);
        assert!(plan.split_isolated_shared_daemons[0]
            .preserved_pool_edges
            .contains(&pool.edge_id));
        assert!(plan.split_isolated_shared_daemons[0]
            .severed_client_edges
            .contains(&direct_c2.edge_id));
        assert_eq!(plan.leaks_remaining, 0);
        assert!((plan.healthy_work_preserved_pct - 100.0).abs() < 1e-9);

        // Fallback test: unattributed shared daemon with ONLY an immutable pool edge and no epoch.
        let mut fallback_graph = CausalGraph::default();
        let only_pool = ingest_connect(
            &mut fallback_graph,
            1_000,
            66,
            66,
            6601,
            0,
            0,
            TAINT_I_SIGNED,
            CausalEdgeFlags::SHARED_DAEMON.bits(),
            EdgeEnrichment {
                proc_path: Some("/usr/sbin/envoy".to_owned()),
                sink_uri: Some("tcp://postgres-ledger:5432".to_owned()),
                is_shared_daemon: true,
                is_immutable_pool: true,
                is_protected_sink: true,
                ..Default::default()
            },
        );
        let fallback_plan = planner
            .plan_containment(
                &fallback_graph,
                &ContainmentRequest {
                    compromised_sources: vec![only_pool.src_node],
                    protected_sinks: vec![only_pool.dst_node],
                    now_ms: 1_798_234_810_412,
                    ..Default::default()
                },
                Some(&bh_sk),
            )
            .expect("unattributed split fallback plan");
        assert!(!fallback_plan.soft_fenced_pids.contains(&66));
        assert!(fallback_plan.cut_edges.is_empty());
        assert!(fallback_plan.split_isolation_triggered);
        assert_eq!(fallback_plan.leaks_remaining, 0);
        let ks = fallback_plan
            .kill_signal
            .as_ref()
            .expect("fallback signed KillSignalV1 emitted");
        assert_eq!(ks.epoch_prefix, "0000000000000000");
        ks.verify(
            &bh_vk,
            Some(1_798_234_810_500),
            DEFAULT_CONTROL_FRESHNESS_MS,
        )
        .expect("fallback killsignal valid");
    }

    #[test]
    fn planner_source_sink_overlap_still_cuts_outgoing_c2_and_incoming_attacker() {
        let mut graph = CausalGraph::default();
        let bad_epoch = 0x1234_5678_9ABC_DEF0_u64;

        // X (PID 401) -> A (PID 402, marked as BOTH compromised source AND protected sink!) -> C2
        let x_to_a = ingest_fork(
            &mut graph,
            1_000,
            40,
            401,
            402,
            bad_epoch,
            TAINT_C_PII,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                parent_proc_path: Some("/tmp/attacker-x".to_owned()),
                proc_path: Some("/app/dual-node-a".to_owned()),
                matches_baseline: Some(false),
                ..Default::default()
            },
        );
        let a_to_c2 = ingest_connect(
            &mut graph,
            1_001,
            40,
            402,
            0,
            bad_epoch,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                proc_path: Some("/app/dual-node-a".to_owned()),
                sink_uri: Some("tls://exfil.evil.invalid:443".to_owned()),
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
                    compromised_sources: vec![x_to_a.src_node, x_to_a.dst_node],
                    protected_sinks: vec![x_to_a.dst_node, a_to_c2.dst_node],
                    now_ms: 10_000,
                    ..Default::default()
                },
                None,
            )
            .expect("overlap plan");

        assert_eq!(plan.leaks_remaining, 0);
        assert!(
            plan.cut_edges.iter().any(|e| e.edge_id == a_to_c2.edge_id),
            "outgoing C2 edge from overlap node A MUST be cut"
        );
        assert!(
            plan.cut_edges.iter().any(|e| e.edge_id == x_to_a.edge_id),
            "incoming edge X -> overlap node A MUST be cut"
        );
    }

    #[test]
    fn planner_zero_weight_malicious_edge_cut_with_zero_leaks() {
        let mut graph = CausalGraph::default();
        let zero_c2 = ingest_connect(
            &mut graph,
            1_000,
            50,
            501,
            0,
            0xABCD_0000_0000_0001,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                proc_path: Some("/tmp/zero-weight-exfil".to_owned()),
                sink_uri: Some("tls://c2.zero.invalid:443".to_owned()),
                is_protected_sink: true,
                weight_override: Some(0.0),
                matches_baseline: Some(false),
                ..Default::default()
            },
        );

        let planner = AirlockPlanner::with_default_config();
        let plan = planner
            .plan_containment(
                &graph,
                &ContainmentRequest {
                    compromised_sources: vec![zero_c2.src_node],
                    protected_sinks: vec![zero_c2.dst_node],
                    now_ms: 10_000,
                    ..Default::default()
                },
                None,
            )
            .expect("zero-weight plan");

        assert_eq!(plan.leaks_remaining, 0);
        assert_eq!(plan.cut_edges.len(), 1);
        assert_eq!(plan.cut_edges[0].edge_id, zero_c2.edge_id);
        assert!(plan.total_cut_weight >= 0.0 && plan.total_cut_weight <= f64::MIN_POSITIVE);
        assert_eq!(plan.total_cut_weight, plan.cut_edges[0].weight);
    }

    #[test]
    fn planner_and_simulator_empty_100pct_malicious_and_100pct_benign_no_nan() {
        let cfg = AirlockConfig::default();
        let planner = AirlockPlanner::with_default_config();

        // 1. Empty graph: no panic, typed error for planner, Ok(None) for auto-sim.
        let empty = CausalGraph::default();
        assert!(matches!(
            planner.plan_containment(&empty, &ContainmentRequest::default(), None),
            Err(MincutError::NoCompromisedSources)
        ));
        assert!(simulate_shadow_auto(&empty, &cfg, 10_000, None)
            .expect("empty auto sim")
            .is_none());

        // 2. 100% malicious graph (zero healthy edges -> NO divide-by-zero NaN!).
        let mut all_bad = CausalGraph::default();
        let bad = ingest_connect(
            &mut all_bad,
            1_000,
            99,
            999,
            0,
            0xBAD0_0000_0000_0001,
            TAINT_C_KMS_KEYS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                proc_path: Some("/tmp/pure-malware".to_owned()),
                sink_uri: Some("tls://evil.invalid:443".to_owned()),
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );
        let bad_report = simulate_shadow_containment(
            &all_bad,
            &ContainmentRequest {
                compromised_sources: vec![bad.src_node],
                protected_sinks: vec![bad.dst_node],
                now_ms: 10_000,
                ..Default::default()
            },
            &cfg,
            None,
        )
        .expect("100% malicious sim");
        assert_eq!(bad_report.airlock.total_healthy_edges, 0);
        for eval in [
            &bad_report.airlock,
            &bad_report.naive_process_kill,
            &bad_report.naive_host_quarantine,
        ] {
            assert!(eval.collateral_ratio.is_finite());
            assert_eq!(eval.collateral_ratio, 0.0);
            assert!(eval.healthy_work_preserved_pct.is_finite());
            assert!((eval.healthy_work_preserved_pct - 100.0).abs() < 1e-9);
        }
        assert_eq!(bad_report.airlock.leaks_remaining, 0);
        assert_eq!(bad_report.airlock_plan.cut_edges.len(), 1);

        // 3. 100% benign graph (with protected sinks, zero untrusted/tainted sources).
        let mut all_good = CausalGraph::default();
        let mut first_proc = NodeId(0);
        for i in 1..=25_u32 {
            let out = ingest_connect(
                &mut all_good,
                1_000 + u64::from(i),
                10 + u64::from(i),
                100 + i,
                500 + u64::from(i),
                0x5000 + u64::from(i),
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    proc_path: Some(format!("/app/good-{i}")),
                    sink_uri: Some(format!("tls://db-{i}:5432")),
                    is_protected_sink: i <= 5,
                    matches_baseline: Some(true),
                    ..Default::default()
                },
            );
            if i == 1 {
                first_proc = out.src_node;
            }
        }
        assert!(discover_compromised_sources(&all_good).is_empty());
        assert!(simulate_shadow_auto(&all_good, &cfg, 10_000, None)
            .expect("100% benign auto sim")
            .is_none());
        let benign_plan = planner
            .plan_containment(
                &all_good,
                &ContainmentRequest {
                    compromised_sources: vec![first_proc],
                    now_ms: 10_000,
                    ..Default::default()
                },
                None,
            )
            .expect("explicit benign plan");
        assert!(benign_plan.collateral_ratio <= DEFAULT_MAX_COLLATERAL_RATIO + 1e-12);
        assert!(benign_plan.healthy_work_preserved_pct >= 95.0 - 1e-9);
        assert_eq!(benign_plan.leaks_remaining, 0);
    }

    #[test]
    fn simulator_trigger_tgid_anchor_resolution_matches_planner() {
        let mut graph = CausalGraph::default();
        let cl_sk = test_key(0x55);

        for i in 1..=10_u32 {
            ingest_connect(
                &mut graph,
                1_000 + u64::from(i),
                10 + u64::from(i),
                100 + i,
                1000 + u64::from(i),
                0x100 + u64::from(i),
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    proc_path: Some(format!("/app/svc-{i}")),
                    sink_uri: Some(format!("tls://svc-{i}:8443")),
                    ..Default::default()
                },
            );
        }
        ingest_connect(
            &mut graph,
            2_000,
            99,
            777,
            0,
            0, // epoch 0: resolution MUST rely on TGID-only `pid_or_sock_cookie = 777`!
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                proc_path: Some("/app/rogue".to_owned()),
                sink_uri: Some("http://169.254.169.254/latest/meta-data/".to_owned()),
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );

        let trigger = ContainmentTriggerV1::new_signed(
            "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07",
            "0000000000000000",
            "spiffe://acme.prod/ns/agents/sa/rogue",
            777,
            ContainmentTriggerReason::TaintViolation,
            "sha256:9b12c40000000000000000000000000000000000000000000000000000000002",
            1_798_234_810_105,
            &cl_sk,
        )
        .expect("sign trigger");

        let report = simulate_shadow_containment(
            &graph,
            &ContainmentRequest {
                trigger: Some(trigger),
                now_ms: 1_798_234_810_200,
                ..Default::default()
            },
            &AirlockConfig::default(),
            None,
        )
        .expect("trigger tgid sim");

        assert_eq!(report.airlock.leaks_remaining, 0);
        assert_eq!(report.airlock_plan.soft_fenced_pids, vec![777]);
        assert!(
            report.naive_process_kill.processes_disrupted >= 1,
            "simulator must resolve TGID-only trigger anchor just like planner"
        );
    }

    // === v0.2.0 Flat CSR, DinicWorkspace, Enterprise 500-Node Scale & Algebraic Proptest Suites ===

    #[test]
    fn csr_multi_edge_parallel_capacities_and_partial_disable_mask() {
        let mut net = DinicNetwork::new(4);
        let e0 = net.add_edge(0, 1, 3.0, "p0").expect("e0");
        let e1 = net.add_edge(0, 1, 5.0, "p1").expect("e1");
        let e2 = net.add_edge(0, 1, 7.0, "p2").expect("e2");
        let _e3 = net.add_edge(1, 2, 100.0, "mid").expect("e3");
        let _e4 = net.add_edge(2, 3, 20.0, "end").expect("e4");

        let mut ws = DinicWorkspace::new();
        let r_all = net.solve_with_workspace(0, 3, &mut ws).expect("all");
        assert!((r_all.max_flow - 15.0).abs() < 1e-9);
        assert_eq!(r_all.cut_edges.len(), 3);

        // Disable middle parallel edge `e1` (cap 5.0) without rebuilding network
        let mut disabled = vec![false; net.edge_count()];
        disabled[e1] = true;
        let r_masked = net
            .solve_with_disabled_mask(0, 3, &disabled, &mut ws)
            .expect("masked");
        assert!((r_masked.max_flow - 10.0).abs() < 1e-9);
        assert!((r_masked.total_cut_weight - 10.0).abs() < 1e-9);
        let mut tags: Vec<&str> = r_masked.cut_edges.iter().map(|e| e.tag).collect();
        tags.sort_unstable();
        assert_eq!(tags, vec!["p0", "p2"]);

        // Disable all 3 parallel edges -> disconnected 0 flow
        disabled[e0] = true;
        disabled[e2] = true;
        let r_zero = net
            .solve_with_disabled_mask(0, 3, &disabled, &mut ws)
            .expect("zero");
        assert_eq!(r_zero.max_flow, 0.0);
        assert!(r_zero.cut_edges.is_empty());
    }

    #[test]
    fn csr_self_loops_finite_zero_infinite_and_workspace_shrink_grow_reuse() {
        let mut ws = DinicWorkspace::new();

        // Large graph first (120 nodes) to grow workspace buffers
        let mut big = DinicNetwork::new(120);
        for i in 0..119 {
            big.add_edge(i, i + 1, if i == 60 { 4.5 } else { 50.0 }, i)
                .expect("chain");
        }
        let r_big = big.solve_with_workspace(0, 119, &mut ws).expect("big");
        assert!((r_big.max_flow - 4.5).abs() < 1e-9);

        // Shrink to tiny 3-node graph packed with finite, zero, and infinite self-loops
        let mut small = DinicNetwork::new(3);
        small.add_edge(0, 0, 99.0, "s_loop_fin").expect("l1");
        small.add_immutable_edge(0, 0, "s_loop_inf").expect("l2");
        small.add_edge(1, 1, 0.0, "m_loop_zero").expect("l3");
        small.add_immutable_edge(1, 1, "m_loop_inf").expect("l4");
        small.add_edge(2, 2, 12.0, "t_loop_fin").expect("l5");
        small.add_edge(0, 1, 6.0, "0->1").expect("e1");
        small.add_edge(1, 2, 4.0, "1->2").expect("e2");

        let r_small_ws = small.solve_with_workspace(0, 2, &mut ws).expect("small ws");
        let r_small_fresh = small.solve(0, 2).expect("small fresh");
        assert!((r_small_ws.max_flow - 4.0).abs() < 1e-9);
        assert_eq!(r_small_ws.cut_edges, r_small_fresh.cut_edges);
        assert_eq!(r_small_ws.source_partition, r_small_fresh.source_partition);
        assert_eq!(r_small_ws.sink_partition, r_small_fresh.sink_partition);
        assert!(r_small_ws.cut_edges.iter().all(|e| e.from != e.to));

        // Grow again on the same workspace
        let r_big2 = big.solve_with_workspace(0, 119, &mut ws).expect("big2");
        assert!((r_big2.max_flow - 4.5).abs() < 1e-9);
        assert_eq!(r_big2.cut_edges, r_big.cut_edges);
    }

    #[test]
    fn csr_add_node_and_add_edge_after_solve_invalidates_cached_csr() {
        let mut net = DinicNetwork::new(2);
        net.add_edge(0, 1, 5.0, "initial").expect("e1");
        let r1 = net.solve(0, 1).expect("s1");
        assert!((r1.max_flow - 5.0).abs() < 1e-9);

        // Add parallel capacity after CSR was already compiled
        net.add_edge(0, 1, 3.0, "added").expect("e2");
        let r2 = net.solve(0, 1).expect("s2");
        assert!((r2.max_flow - 8.0).abs() < 1e-9);
        assert_eq!(r2.cut_edges.len(), 2);

        // Append a new node and reroute to it
        let t2 = net.add_node();
        assert_eq!(t2, 2);
        net.add_edge(1, t2, 2.5, "ext").expect("e3");
        let r3 = net.solve(0, t2).expect("s3");
        assert!((r3.max_flow - 2.5).abs() < 1e-9);
        assert_eq!(r3.cut_edges.len(), 1);
        assert_eq!(r3.cut_edges[0].tag, "ext");
    }

    #[test]
    fn csr_disabled_mask_shorter_and_longer_than_edge_count_safe() {
        let mut net = DinicNetwork::new(3);
        net.add_edge(0, 1, 4.0, "a").expect("a");
        net.add_edge(1, 2, 4.0, "b").expect("b");
        let mut ws = DinicWorkspace::new();

        // Empty mask (shorter than edge_count)
        let r_empty = net
            .solve_with_disabled_mask(0, 2, &[], &mut ws)
            .expect("ok");
        assert!((r_empty.max_flow - 4.0).abs() < 1e-9);

        // 1-element mask disabling only edge 0
        let r_short = net
            .solve_with_disabled_mask(0, 2, &[true], &mut ws)
            .expect("ok");
        assert_eq!(r_short.max_flow, 0.0);

        // Oversized mask (longer than edge_count) never panics
        let r_long = net
            .solve_with_disabled_mask(0, 2, &[false, true, true, true, true], &mut ws)
            .expect("ok");
        assert_eq!(r_long.max_flow, 0.0);
    }

    #[test]
    fn csr_disabled_infinite_edge_unblocks_finite_min_cut() {
        let mut net = DinicNetwork::new(4);
        let inf_edge = net.add_immutable_edge(0, 1, "inf_bridge").expect("inf");
        net.add_immutable_edge(1, 3, "inf_tail").expect("inf2");
        net.add_edge(0, 2, 3.0, "fin_a").expect("fin1");
        net.add_edge(2, 3, 5.0, "fin_b").expect("fin2");

        let mut ws = DinicWorkspace::new();
        let r_inf = net.solve_with_workspace(0, 3, &mut ws).expect("inf solve");
        assert!(!r_inf.has_finite_cut);
        assert_eq!(r_inf.infinite_witness_edges.len(), 2);

        // Disabling `inf_edge` in-place via mask must clear IS_INFINITE and expose exact finite cut (3.0)
        let mut disabled = vec![false; net.edge_count()];
        disabled[inf_edge] = true;
        let r_fin = net
            .solve_with_disabled_mask(0, 3, &disabled, &mut ws)
            .expect("fin solve");
        assert!(r_fin.has_finite_cut);
        assert!((r_fin.max_flow - 3.0).abs() < 1e-9);
        assert_eq!(r_fin.cut_edges.len(), 1);
        assert_eq!(r_fin.cut_edges[0].tag, "fin_a");
    }

    #[test]
    fn dinic_workspace_with_capacity_reused_across_heterogeneous_topologies() {
        let mut ws = DinicWorkspace::with_capacity(16, 32);

        // 1. Disconnected
        let mut g1 = DinicNetwork::new(4);
        g1.add_edge(0, 1, 5.0, 1u32).expect("e");
        let r1 = g1.solve_with_workspace(0, 3, &mut ws).expect("g1");
        assert_eq!(r1.max_flow, 0.0);

        // 2. Infinite witness
        let mut g2 = DinicNetwork::new(3);
        g2.add_immutable_edge(0, 1, 1u32).expect("e");
        g2.add_immutable_edge(1, 2, 2u32).expect("e");
        let r2 = g2.solve_with_workspace(0, 2, &mut ws).expect("g2");
        assert!(!r2.has_finite_cut);
        assert_eq!(r2.infinite_witness_edges.len(), 2);

        // 3. Bipartite matching (unit capacities)
        let mut g3 = DinicNetwork::new(8);
        for l in 1..=3 {
            g3.add_edge(0, l, 1.0, l as u32).expect("e");
        }
        for r in 4..=6 {
            g3.add_edge(r, 7, 1.0, r as u32).expect("e");
        }
        for (l, r) in [(1, 4), (1, 5), (2, 4), (3, 5), (3, 6)] {
            g3.add_edge(l, r, 1.0, (l * 10 + r) as u32).expect("e");
        }
        let r3_ws = g3.solve_with_workspace(0, 7, &mut ws).expect("g3 ws");
        let r3_ref = g3.solve(0, 7).expect("g3 ref");
        assert!((r3_ws.max_flow - 3.0).abs() < 1e-9);
        assert_eq!(r3_ws.cut_edges, r3_ref.cut_edges);
    }

    #[test]
    fn planner_with_workspace_split_isolation_multi_iteration_parity() {
        // Multi-iteration Split-Isolation: 3 shared immutable pools + collateral-capped finite hub
        let mut graph = CausalGraph::default();
        for i in 1..=20_u32 {
            ingest_connect(
                &mut graph,
                1_000 + u64::from(i),
                100 + u64::from(i),
                2000 + i,
                5000 + u64::from(i),
                0x1000 + u64::from(i),
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    proc_path: Some(format!("/app/bg-{i}")),
                    sink_uri: Some(format!("tls://bg-svc-{i}:8443")),
                    ..Default::default()
                },
            );
        }

        let mut sinks = Vec::new();
        let mut proxy_node = NodeId(0);
        for p in 1..=3_u32 {
            let out = ingest_connect(
                &mut graph,
                2_000 + u64::from(p),
                50,
                50,
                7000 + u64::from(p),
                0,
                0,
                TAINT_I_SIGNED,
                CausalEdgeFlags::SHARED_DAEMON.bits(),
                EdgeEnrichment {
                    proc_path: Some("/usr/sbin/envoy".to_owned()),
                    sink_uri: Some(format!("tcp://postgres-shard-{p}:5432")),
                    is_shared_daemon: true,
                    is_immutable_pool: true,
                    is_protected_sink: true,
                    ..Default::default()
                },
            );
            proxy_node = out.src_node;
            sinks.push(out.dst_node);
        }
        let c2 = ingest_connect(
            &mut graph,
            3_000,
            50,
            50,
            0,
            0xDEAD_0000_0000_0001,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            CausalEdgeFlags::SHARED_DAEMON.bits(),
            EdgeEnrichment {
                proc_path: Some("/usr/sbin/envoy".to_owned()),
                sink_uri: Some("tls://c2.attacker.invalid:443".to_owned()),
                is_shared_daemon: true,
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );
        sinks.push(c2.dst_node);

        let planner = AirlockPlanner::with_default_config();
        let req = ContainmentRequest {
            compromised_sources: vec![proxy_node],
            protected_sinks: sinks,
            now_ms: 1_798_234_810_412,
            ..Default::default()
        };

        let mut ws = DinicWorkspace::new();
        let p_fresh = planner.plan_containment(&graph, &req, None).expect("fresh");
        let p_ws = planner
            .plan_containment_with_workspace(&graph, &req, None, &mut ws)
            .expect("ws1");
        let p_ws2 = planner
            .plan_containment_with_workspace(&graph, &req, None, &mut ws)
            .expect("ws2");

        for plan in [&p_fresh, &p_ws, &p_ws2] {
            assert_eq!(plan.leaks_remaining, 0);
            assert!(plan.split_isolation_triggered);
            assert!(plan.cut_edges.iter().any(|e| e.edge_id == c2.edge_id));
            assert!(plan.cut_edges.iter().all(|e| !e.is_immutable_pool));
        }
        assert_eq!(p_fresh.cut_edges, p_ws.cut_edges);
        assert_eq!(p_ws.cut_edges, p_ws2.cut_edges);
        assert_eq!(
            p_fresh.split_isolated_shared_daemons,
            p_ws.split_isolated_shared_daemons
        );
    }

    #[test]
    fn planner_verified_with_workspace_acknowledges_signed_trigger() {
        let mut graph = CausalGraph::default();
        let cl_sk = test_key(0x55);
        let cl_vk = cl_sk.verifying_key();
        let bh_sk = test_key(0x44);
        let bh_vk = bh_sk.verifying_key();
        let bad_epoch = 0x0194_b8f2_7c41_7e20_u64;

        ingest_connect(
            &mut graph,
            1_000,
            10,
            808,
            0,
            bad_epoch,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                proc_path: Some("/app/agent".to_owned()),
                sink_uri: Some("http://169.254.169.254/latest/meta-data/".to_owned()),
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );
        let trig = ContainmentTriggerV1::new_signed(
            "spiffe://acme/ns/sec/sa/caplock",
            format!("{bad_epoch:016x}"),
            "spiffe://acme/ns/app/sa/agent",
            808,
            ContainmentTriggerReason::TaintViolation,
            "sha256:9b12c40000000000000000000000000000000000000000000000000000000002",
            1_798_234_810_100,
            &cl_sk,
        )
        .expect("trig");

        let planner = AirlockPlanner::with_default_config();
        let mut ws = DinicWorkspace::new();
        let plan = planner
            .plan_containment_verified_with_workspace(
                &graph,
                &ContainmentRequest {
                    trigger: Some(trig),
                    now_ms: 1_798_234_810_150,
                    ..Default::default()
                },
                Some(&bh_sk),
                Some(&cl_vk),
                &mut ws,
            )
            .expect("verified ws plan");
        assert_eq!(plan.leaks_remaining, 0);
        assert_eq!(plan.soft_fenced_pids, vec![808]);
        assert_eq!(
            plan.soft_fence
                .trigger_ack
                .as_ref()
                .map(|a| a.status.as_str()),
            Some("ok")
        );
        plan.kill_signal
            .as_ref()
            .expect("ks")
            .verify(
                &bh_vk,
                Some(1_798_234_810_200),
                DEFAULT_CONTROL_FRESHNESS_MS,
            )
            .expect("ks verifies");
    }

    #[test]
    fn dinic_csr_empty_and_isolated_vertices_workspace_reuse() {
        let net: DinicNetwork<u32> = DinicNetwork::new(10);
        let mut ws = DinicWorkspace::new();
        let res = net
            .solve_with_workspace(0, 9, &mut ws)
            .expect("empty edges");
        assert!(res.has_finite_cut);
        assert_eq!(res.max_flow, 0.0);
        assert_eq!(res.source_partition, vec![0]);
        assert_eq!(res.sink_partition.len(), 9);
        assert!(res.cut_edges.is_empty());
    }

    #[test]
    fn dinic_csr_antiparallel_edges_and_backflow_cancellation() {
        // Antiparallel edges between every interior pair verifying CSR reverse-edge pairing.
        let mut net = DinicNetwork::new(5);
        net.add_edge(0, 1, 10.0, "s->1").expect("e");
        net.add_edge(0, 2, 10.0, "s->2").expect("e");
        net.add_edge(1, 2, 5.0, "1->2").expect("e");
        net.add_edge(2, 1, 5.0, "2->1").expect("e");
        net.add_edge(1, 3, 6.0, "1->3").expect("e");
        net.add_edge(3, 1, 4.0, "3->1").expect("e");
        net.add_edge(2, 3, 7.0, "2->3").expect("e");
        net.add_edge(3, 2, 3.0, "3->2").expect("e");
        net.add_edge(3, 4, 15.0, "3->t").expect("e");
        net.add_edge(2, 4, 5.0, "2->t").expect("e");

        let mut ws = DinicWorkspace::new();
        let r1 = net.solve(0, 4).expect("solve");
        let r2 = net.solve_with_workspace(0, 4, &mut ws).expect("ws");
        assert!(r1.has_finite_cut);
        assert!((r1.max_flow - 18.0).abs() < 1e-9);
        assert!((r1.max_flow - r1.total_cut_weight).abs() < 1e-9);
        assert_eq!(r1.cut_edges, r2.cut_edges);
    }

    #[test]
    fn enterprise_scale_500_node_1500_edge_airlock_sla_and_invariants() {
        // Multi-tier enterprise graph: >=500 nodes, >=1,500 edges:
        // - 100 microservices × 4 healthy socket/service edges each (400+ nodes, ~1,200 edges)
        // - 5 shared multi-tenant daemons (Nginx/Envoy/Redis/Kafka/Postgres-Proxy) with w = inf pools
        // - 20 protected high-value sinks (IMDS, KMS, secrets, DB ledgers)
        // - 3-hop lateral compromise attempting both direct exfil & shared-daemon contagion
        let mut graph = CausalGraph::default();
        let mut ts = 1_000_000_u64;

        // 5 shared daemons (PIDs 50..=54) connected to 20 protected immutable pools (4 each)
        let mut protected_sinks = Vec::new();
        let mut shared_daemon_pids = Vec::new();
        for d in 0..5_u32 {
            let dpid = 50 + d;
            shared_daemon_pids.push(dpid);
            for k in 0..4_u32 {
                ts += 10;
                let out = ingest_connect(
                    &mut graph,
                    ts,
                    10 + u64::from(d),
                    dpid,
                    80_000 + u64::from(d * 10 + k),
                    0,
                    0,
                    TAINT_I_SIGNED,
                    CausalEdgeFlags::SHARED_DAEMON.bits(),
                    EdgeEnrichment {
                        proc_path: Some(format!("/usr/sbin/shared-daemon-{d}")),
                        sink_uri: Some(format!("tcp://immutable-ledger-{d}-{k}:5432")),
                        is_shared_daemon: true,
                        is_immutable_pool: true,
                        is_protected_sink: true,
                        matches_baseline: Some(true),
                        ..Default::default()
                    },
                );
                protected_sinks.push(out.dst_node);
            }
        }

        // 100 microservices (PIDs 1000..1100), each with 4 dedicated healthy endpoints + calls to
        // neighboring services + shared daemons -> >=500 nodes & >=1,500 edges!
        for svc in 0..100_u32 {
            let pid = 1000 + svc;
            // 4 unique healthy endpoint nodes per microservice = 400 endpoint nodes + 100 svc nodes = 500!
            for ep in 0..4_u32 {
                ts += 10;
                ingest_connect(
                    &mut graph,
                    ts,
                    100 + u64::from(svc),
                    pid,
                    100_000 + u64::from(svc * 10 + ep),
                    0x5000 + u64::from(svc),
                    0,
                    TAINT_I_SIGNED,
                    0,
                    EdgeEnrichment {
                        proc_path: Some(format!("/app/microsvc-{svc}")),
                        sink_uri: Some(format!("tls://internal-ep-{svc}-{ep}:8443")),
                        matches_baseline: Some(true),
                        ..Default::default()
                    },
                );
            }
            // 9 mesh fan-out edges per microservice (to shared endpoints & peers) -> +900 edges
            for hop in 1..=9_u32 {
                ts += 10;
                let peer_ep = (svc + hop * 7) % 100;
                ingest_connect(
                    &mut graph,
                    ts,
                    100 + u64::from(svc),
                    pid,
                    100_000 + u64::from(peer_ep * 10 + (hop % 4)),
                    0x5000 + u64::from(svc),
                    0,
                    TAINT_I_SIGNED,
                    0,
                    EdgeEnrichment {
                        proc_path: Some(format!("/app/microsvc-{svc}")),
                        sink_uri: Some(format!("tls://internal-ep-{peer_ep}-{}:8443", hop % 4)),
                        matches_baseline: Some(true),
                        ..Default::default()
                    },
                );
            }
            // 2 healthy tenant edges into shared daemons -> +200 edges
            for slot in 0..2_u32 {
                ts += 10;
                let dpid = 50 + ((svc + slot) % 5);
                ingest_fork(
                    &mut graph,
                    ts,
                    100 + u64::from(svc),
                    pid,
                    dpid,
                    0x6000 + u64::from(svc),
                    0,
                    TAINT_I_SIGNED,
                    0,
                    EdgeEnrichment {
                        parent_proc_path: Some(format!("/app/microsvc-{svc}")),
                        proc_path: Some(format!("/usr/sbin/shared-daemon-{}", (svc + slot) % 5)),
                        is_shared_daemon: true,
                        matches_baseline: Some(true),
                        ..Default::default()
                    },
                );
            }
        }

        // 3-hop lateral compromise: PID 9001 -> 9002 -> 9003 -> (IMDS + KMS + Shared Daemon 0 & 1)
        let bad_epoch = 0xDEAD_BEEF_5000_0001_u64;
        ts += 100;
        let hop1 = ingest_fork(
            &mut graph,
            ts,
            999,
            9001,
            9002,
            bad_epoch,
            0,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                parent_proc_path: Some("/app/triage-agent".to_owned()),
                proc_path: Some("/usr/bin/python3".to_owned()),
                matches_baseline: Some(false),
                ..Default::default()
            },
        );
        ts += 100;
        let _hop2 = ingest_fork(
            &mut graph,
            ts,
            999,
            9002,
            9003,
            bad_epoch,
            TAINT_C_PII,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                parent_proc_path: Some("/usr/bin/python3".to_owned()),
                proc_path: Some("/bin/sh".to_owned()),
                matches_baseline: Some(false),
                ..Default::default()
            },
        );
        ts += 100;
        let imds = ingest_connect(
            &mut graph,
            ts,
            999,
            9003,
            0,
            bad_epoch,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                proc_path: Some("/bin/sh".to_owned()),
                sink_uri: Some("http://169.254.169.254/latest/meta-data/".to_owned()),
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );
        protected_sinks.push(imds.dst_node);

        ts += 100;
        let _to_shared0 = ingest_fork(
            &mut graph,
            ts,
            999,
            9003,
            50,
            bad_epoch,
            TAINT_C_PII,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                parent_proc_path: Some("/bin/sh".to_owned()),
                proc_path: Some("/usr/sbin/shared-daemon-0".to_owned()),
                is_shared_daemon: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );

        let stats = graph.stats();
        assert!(
            stats.node_count >= 500,
            "expected >= 500 nodes, got {}",
            stats.node_count
        );
        assert!(
            stats.edge_count >= 1_500,
            "expected >= 1,500 edges, got {}",
            stats.edge_count
        );

        let planner = AirlockPlanner::with_default_config();
        let req = ContainmentRequest {
            compromised_sources: vec![hop1.src_node],
            protected_sinks,
            now_ms: 1_798_234_810_412,
            ..Default::default()
        };

        let mut ws = DinicWorkspace::with_capacity(stats.node_count + 4, stats.edge_count + 32);
        let plan_fresh = planner
            .plan_containment(&graph, &req, None)
            .expect("500-node plan");
        let plan_ws = planner
            .plan_containment_with_workspace(&graph, &req, None, &mut ws)
            .expect("500-node ws plan");

        assert_eq!(plan_ws.leaks_remaining, 0);
        assert!(plan_ws.collateral_ratio <= DEFAULT_MAX_COLLATERAL_RATIO + 1e-12);
        assert!(plan_ws.cut_edges.iter().all(|e| !e.is_immutable_pool));
        for dpid in &shared_daemon_pids {
            assert!(
                !plan_ws.soft_fenced_pids.contains(dpid),
                "shared daemon PID {dpid} must never be soft-fenced"
            );
        }
        assert!(
            plan_ws.solve_time_us < DEFAULT_MINCUT_SLA_MS * 1_000,
            "500-node solve {}us exceeded 180ms SLA",
            plan_ws.solve_time_us
        );
        assert_eq!(plan_fresh.cut_edges, plan_ws.cut_edges);
        assert_eq!(
            plan_fresh.split_isolated_shared_daemons,
            plan_ws.split_isolated_shared_daemons
        );
    }

    mod prop_tests {
        use std::collections::VecDeque;

        use proptest::prelude::*;

        use super::*;

        fn has_positive_path_excluding(
            n: usize,
            edges: &[(usize, usize, f64)],
            excluded: &[bool],
            src: usize,
            sink: usize,
        ) -> bool {
            let mut visited = vec![false; n];
            let mut q = VecDeque::new();
            visited[src] = true;
            q.push_back(src);
            while let Some(u) = q.pop_front() {
                if u == sink {
                    return true;
                }
                for (idx, &(from, to, cap)) in edges.iter().enumerate() {
                    if from == u && !excluded[idx] && cap > 0.0 && !visited[to] {
                        visited[to] = true;
                        q.push_back(to);
                    }
                }
            }
            false
        }

        fn has_infinite_path(
            n: usize,
            edges: &[(usize, usize, f64)],
            src: usize,
            sink: usize,
        ) -> bool {
            let mut visited = vec![false; n];
            let mut q = VecDeque::new();
            visited[src] = true;
            q.push_back(src);
            while let Some(u) = q.pop_front() {
                if u == sink {
                    return true;
                }
                for &(from, to, cap) in edges {
                    if from == u && cap.is_infinite() && !visited[to] {
                        visited[to] = true;
                        q.push_back(to);
                    }
                }
            }
            false
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 256,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            #[test]
            fn prop_dinic_max_flow_equals_min_cut_theorem_and_workspace_parity(
                n in 2usize..=18,
                raw_edges in proptest::collection::vec((0usize..32, 0usize..32, 0u16..=400), 0..=64),
            ) {
                let src = 0usize;
                let sink = n - 1;
                let mut net = DinicNetwork::new(n);
                let mut edges = Vec::with_capacity(raw_edges.len());

                for (idx, (u_raw, v_raw, cap_q)) in raw_edges.into_iter().enumerate() {
                    let u = u_raw % n;
                    let v = v_raw % n;
                    // Exact quarter-unit capacities (eliminates rounding noise while testing fractional floats)
                    let cap = f64::from(cap_q) / 4.0;
                    net.add_edge(u, v, cap, idx).expect("valid edge");
                    edges.push((u, v, cap));
                }

                // Pre-dirty workspace with a small dummy solve to test full scratch buffer reset!
                let mut ws = DinicWorkspace::new();
                let mut dummy = DinicNetwork::new(3);
                dummy.add_edge(0, 1, 9.0, 0usize).expect("d1");
                dummy.add_edge(1, 2, 9.0, 1usize).expect("d2");
                let _ = dummy.solve_with_workspace(0, 2, &mut ws).expect("dummy");

                let res_fresh = net.solve(src, sink).expect("fresh solve");
                let res_ws = net.solve_with_workspace(src, sink, &mut ws).expect("ws solve");

                // 1. Exact solve() == solve_with_workspace() parity
                prop_assert!(res_fresh.has_finite_cut);
                prop_assert_eq!(res_fresh.has_finite_cut, res_ws.has_finite_cut);
                prop_assert!((res_fresh.max_flow - res_ws.max_flow).abs() <= 1e-12);
                prop_assert!((res_fresh.total_cut_weight - res_ws.total_cut_weight).abs() <= 1e-12);
                prop_assert_eq!(&res_fresh.cut_edges, &res_ws.cut_edges);
                prop_assert_eq!(&res_fresh.source_partition, &res_ws.source_partition);
                prop_assert_eq!(&res_fresh.sink_partition, &res_ws.sink_partition);
                prop_assert_eq!(res_fresh.phases, res_ws.phases);

                // 2. (S, T) partition axioms: S union T == V, S intersect T == empty, s in S, t in T
                let mut in_s = vec![false; n];
                let mut in_t = vec![false; n];
                for &v in &res_ws.source_partition {
                    prop_assert!(!in_s[v]);
                    in_s[v] = true;
                }
                for &v in &res_ws.sink_partition {
                    prop_assert!(!in_t[v]);
                    prop_assert!(!in_s[v]);
                    in_t[v] = true;
                }
                prop_assert_eq!(res_ws.source_partition.len() + res_ws.sink_partition.len(), n);
                prop_assert!(in_s[src]);
                prop_assert!(in_t[sink]);

                // 3. Algebraic Max-Flow == Min-Cut theorem
                let cut_sum: f64 = res_ws.cut_edges.iter().map(|e| e.capacity).sum();
                let tol = 1e-9 * res_ws.max_flow.max(1.0);
                prop_assert!((res_ws.max_flow - cut_sum).abs() <= tol);
                prop_assert!((res_ws.total_cut_weight - cut_sum).abs() <= tol);

                // 4. Every cut edge is forward S -> T with positive capacity; EVERY S -> T positive
                //    edge is in the cut (proving saturation & minimality!)
                let mut in_cut = vec![false; edges.len()];
                for ce in &res_ws.cut_edges {
                    prop_assert!(in_s[ce.from]);
                    prop_assert!(in_t[ce.to]);
                    prop_assert!(ce.capacity > 0.0);
                    prop_assert!(!in_cut[ce.tag]);
                    in_cut[ce.tag] = true;
                    let (orig_u, orig_v, orig_cap) = edges[ce.tag];
                    prop_assert_eq!(ce.from, orig_u);
                    prop_assert_eq!(ce.to, orig_v);
                    prop_assert!((ce.capacity - orig_cap).abs() <= 1e-12);
                }
                for (idx, &(u, v, cap)) in edges.iter().enumerate() {
                    if in_s[u] && in_t[v] && cap > 0.0 {
                        prop_assert!(in_cut[idx], "positive S->T edge {idx} missing from cut");
                    }
                }

                // 5. Removing cut_edges eliminates EVERY positive-capacity s -> t path!
                prop_assert!(!has_positive_path_excluding(n, &edges, &in_cut, src, sink));
            }

            #[test]
            fn prop_dinic_disabled_mask_exact_equivalence_to_rebuilt_network(
                n in 2usize..=14,
                raw_edges in proptest::collection::vec(
                    (0usize..24, 0usize..24, 0u16..=60, any::<bool>(), any::<bool>()),
                    0..=48,
                ),
            ) {
                let src = 0usize;
                let sink = n - 1;
                let mut full_net = DinicNetwork::new(n);
                let mut rebuilt_net = DinicNetwork::new(n);
                let mut disabled = Vec::with_capacity(raw_edges.len());

                for (idx, (u_raw, v_raw, cap_q, is_inf, is_disabled)) in
                    raw_edges.into_iter().enumerate()
                {
                    let u = u_raw % n;
                    let v = v_raw % n;
                    let cap = if is_inf {
                        f64::INFINITY
                    } else {
                        f64::from(cap_q) / 2.0
                    };
                    full_net.add_edge(u, v, cap, idx).expect("full");
                    disabled.push(is_disabled);
                    if !is_disabled {
                        rebuilt_net.add_edge(u, v, cap, idx).expect("rebuilt");
                    }
                }

                let mut ws = DinicWorkspace::new();
                let r_masked = full_net
                    .solve_with_disabled_mask(src, sink, &disabled, &mut ws)
                    .expect("masked");
                let r_rebuilt = rebuilt_net.solve(src, sink).expect("rebuilt");

                prop_assert_eq!(r_masked.has_finite_cut, r_rebuilt.has_finite_cut);
                if r_masked.has_finite_cut {
                    prop_assert!((r_masked.max_flow - r_rebuilt.max_flow).abs() <= 1e-9);
                    prop_assert!(
                        (r_masked.total_cut_weight - r_rebuilt.total_cut_weight).abs() <= 1e-9
                    );
                    prop_assert_eq!(r_masked.cut_edges, r_rebuilt.cut_edges);
                    prop_assert_eq!(r_masked.source_partition, r_rebuilt.source_partition);
                    prop_assert_eq!(r_masked.sink_partition, r_rebuilt.sink_partition);
                } else {
                    prop_assert!(r_masked.max_flow.is_infinite());
                    prop_assert_eq!(
                        r_masked.infinite_witness_edges,
                        r_rebuilt.infinite_witness_edges
                    );
                }
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 128,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            #[test]
            fn prop_dinic_infinite_capacity_witness_duality(
                n in 2usize..=16,
                raw_edges in proptest::collection::vec(
                    (0usize..24, 0usize..24, 1u16..=50, 0u8..=4),
                    0..=48,
                ),
            ) {
                let src = 0usize;
                let sink = n - 1;
                let mut net = DinicNetwork::new(n);
                let mut edges = Vec::with_capacity(raw_edges.len());

                for (idx, (u_raw, v_raw, cap_q, inf_roll)) in raw_edges.into_iter().enumerate() {
                    let u = u_raw % n;
                    let v = v_raw % n;
                    let cap = if inf_roll == 0 {
                        f64::INFINITY
                    } else {
                        f64::from(cap_q)
                    };
                    net.add_edge(u, v, cap, idx).expect("edge");
                    edges.push((u, v, cap));
                }

                let mut ws = DinicWorkspace::new();
                let res = net.solve_with_workspace(src, sink, &mut ws).expect("solve");
                let expected_inf_path = has_infinite_path(n, &edges, src, sink);

                prop_assert_eq!(!res.has_finite_cut, expected_inf_path);
                if expected_inf_path {
                    prop_assert!(res.max_flow.is_infinite());
                    prop_assert!(res.total_cut_weight.is_infinite());
                    prop_assert!(res.cut_edges.is_empty());
                    prop_assert!(!res.infinite_witness_edges.is_empty());
                    prop_assert_eq!(res.infinite_witness_edges[0].from, src);
                    prop_assert_eq!(
                        res.infinite_witness_edges
                            .last()
                            .map(|e| e.to),
                        Some(sink)
                    );
                    for pair in res.infinite_witness_edges.windows(2) {
                        prop_assert_eq!(pair[0].to, pair[1].from);
                    }
                    for we in &res.infinite_witness_edges {
                        prop_assert!(we.capacity.is_infinite());
                    }
                } else {
                    prop_assert!(res.max_flow.is_finite());
                    prop_assert!(res.infinite_witness_edges.is_empty());
                    for ce in &res.cut_edges {
                        prop_assert!(ce.capacity.is_finite());
                    }
                    let tol = 1e-9 * res.max_flow.max(1.0);
                    prop_assert!((res.max_flow - res.total_cut_weight).abs() <= tol);
                }
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 64,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            #[test]
            fn prop_airlock_collateral_cap_zero_leak_and_workspace_parity(
                healthy_bg in 10u32..=30,
                hub_healthy_sinks in 1u32..=6,
                use_immutable_pool in any::<bool>(),
                include_direct_c2 in any::<bool>(),
                max_ratio_pct in 0u8..=40,
            ) {
                let mut graph = CausalGraph::default();
                let mut ts = 1_000u64;

                // Background healthy business edges
                for i in 1..=healthy_bg {
                    ts += 10;
                    ingest_connect(
                        &mut graph,
                        ts,
                        100 + u64::from(i),
                        2000 + i,
                        5000 + u64::from(i),
                        0x1000 + u64::from(i),
                        0,
                        TAINT_I_SIGNED,
                        0,
                        EdgeEnrichment {
                            proc_path: Some(format!("/app/bg-{i}")),
                            sink_uri: Some(format!("tls://bg-db-{i}:5432")),
                            matches_baseline: Some(true),
                            ..Default::default()
                        },
                    );
                }

                // Shared daemon / hub node (PID 50) serving protected sinks
                let mut sinks = Vec::new();
                let mut hub_node = NodeId(0);
                for k in 1..=hub_healthy_sinks {
                    ts += 10;
                    let is_pool = use_immutable_pool && k == 1;
                    let out = ingest_connect(
                        &mut graph,
                        ts,
                        50,
                        50,
                        7000 + u64::from(k),
                        0,
                        0,
                        TAINT_I_SIGNED,
                        if is_pool {
                            CausalEdgeFlags::SHARED_DAEMON.bits()
                        } else {
                            0
                        },
                        EdgeEnrichment {
                            proc_path: Some("/usr/sbin/shared-hub".to_owned()),
                            sink_uri: Some(format!("tcp://protected-db-{k}:5432")),
                            is_shared_daemon: use_immutable_pool,
                            is_immutable_pool: is_pool,
                            is_protected_sink: true,
                            matches_baseline: Some(true),
                            ..Default::default()
                        },
                    );
                    hub_node = out.src_node;
                    sinks.push(out.dst_node);
                }

                // Compromised client (PID 9001) -> hub_node (+ optional direct C2 egress)
                let bad_epoch = 0xCAFE_0000_0000_0001_u64;
                ts += 10;
                let atk = ingest_fork(
                    &mut graph,
                    ts,
                    999,
                    9001,
                    50,
                    bad_epoch,
                    TAINT_C_PII,
                    TAINT_I_UNTRUSTED,
                    0,
                    EdgeEnrichment {
                        parent_proc_path: Some("/tmp/rogue-client".to_owned()),
                        proc_path: Some("/usr/sbin/shared-hub".to_owned()),
                        is_shared_daemon: use_immutable_pool,
                        matches_baseline: Some(false),
                        ..Default::default()
                    },
                );

                if include_direct_c2 {
                    ts += 10;
                    let c2 = ingest_connect(
                        &mut graph,
                        ts,
                        999,
                        9001,
                        0,
                        bad_epoch,
                        TAINT_C_IAM_CREDS,
                        TAINT_I_UNTRUSTED,
                        0,
                        EdgeEnrichment {
                            proc_path: Some("/tmp/rogue-client".to_owned()),
                            sink_uri: Some("tls://c2.invalid:443".to_owned()),
                            is_protected_sink: true,
                            matches_baseline: Some(false),
                            ..Default::default()
                        },
                    );
                    sinks.push(c2.dst_node);
                }

                let max_ratio = f64::from(max_ratio_pct) / 100.0;
                let planner = AirlockPlanner::new(AirlockConfig {
                    max_collateral_ratio: max_ratio,
                    ..Default::default()
                })
                .expect("valid config");

                let req = ContainmentRequest {
                    compromised_sources: vec![atk.src_node, hub_node],
                    protected_sinks: sinks,
                    now_ms: 1_798_234_810_412,
                    ..Default::default()
                };

                let mut ws = DinicWorkspace::new();
                let plan_fresh = planner.plan_containment(&graph, &req, None).expect("plan");
                let plan_ws = planner
                    .plan_containment_with_workspace(&graph, &req, None, &mut ws)
                    .expect("ws plan");

                // Core Airlock security & availability invariants
                prop_assert_eq!(plan_ws.leaks_remaining, 0);
                prop_assert!(plan_ws.collateral_ratio <= max_ratio + 1e-12);
                prop_assert!(plan_ws.cut_edges.iter().all(|e| !e.is_immutable_pool));
                if use_immutable_pool {
                    prop_assert!(!plan_ws.soft_fenced_pids.contains(&50));
                }

                // Exact parity between fresh and workspace-reusing planning
                prop_assert_eq!(plan_fresh.leaks_remaining, plan_ws.leaks_remaining);
                prop_assert_eq!(plan_fresh.healthy_edges_cut, plan_ws.healthy_edges_cut);
                prop_assert!((plan_fresh.collateral_ratio - plan_ws.collateral_ratio).abs() <= 1e-12);
                prop_assert_eq!(plan_fresh.cut_edges, plan_ws.cut_edges);
                prop_assert_eq!(
                    plan_fresh.split_isolated_shared_daemons,
                    plan_ws.split_isolated_shared_daemons
                );
                prop_assert_eq!(plan_fresh.soft_fenced_pids, plan_ws.soft_fenced_pids);
            }
        }

        /// Independent pure-Rust reference Edmonds-Karp (BFS shortest-augmenting-path) max-flow
        /// oracle sharing zero code with flat-CSR Dinic.
        #[derive(Debug, Clone)]
        struct EkEdge {
            to: usize,
            rev: usize,
            cap: f64,
            is_inf: bool,
        }

        fn reference_edmonds_karp(
            n: usize,
            edges: &[(usize, usize, f64)],
            source: usize,
            sink: usize,
        ) -> (bool, f64) {
            let mut adj: Vec<Vec<EkEdge>> = vec![Vec::new(); n];
            for &(u, v, cap) in edges {
                let is_inf = cap.is_infinite();
                let fwd_idx = adj[u].len();
                let rev_idx = if u == v { fwd_idx + 1 } else { adj[v].len() };
                adj[u].push(EkEdge {
                    to: v,
                    rev: rev_idx,
                    cap,
                    is_inf,
                });
                adj[v].push(EkEdge {
                    to: u,
                    rev: fwd_idx,
                    cap: 0.0,
                    is_inf: false,
                });
            }

            // Check whether an all-infinite source -> sink path exists.
            let mut vis = vec![false; n];
            let mut q = VecDeque::new();
            vis[source] = true;
            q.push_back(source);
            while let Some(u) = q.pop_front() {
                if u == sink {
                    return (false, f64::INFINITY);
                }
                for e in &adj[u] {
                    if e.is_inf && !vis[e.to] {
                        vis[e.to] = true;
                        q.push_back(e.to);
                    }
                }
            }

            let mut total_flow = 0.0_f64;
            loop {
                let mut parent: Vec<Option<(usize, usize)>> = vec![None; n];
                let mut visited = vec![false; n];
                let mut bfs = VecDeque::new();
                visited[source] = true;
                bfs.push_back(source);

                while let Some(u) = bfs.pop_front() {
                    if u == sink {
                        break;
                    }
                    for (ei, e) in adj[u].iter().enumerate() {
                        if !visited[e.to] && (e.is_inf || e.cap > 0.0) {
                            visited[e.to] = true;
                            parent[e.to] = Some((u, ei));
                            bfs.push_back(e.to);
                        }
                    }
                }

                if !visited[sink] {
                    break;
                }

                let mut bottleneck = f64::INFINITY;
                let mut cur = sink;
                while cur != source {
                    let Some((prev, ei)) = parent[cur] else {
                        break;
                    };
                    let e = &adj[prev][ei];
                    if !e.is_inf && e.cap < bottleneck {
                        bottleneck = e.cap;
                    }
                    cur = prev;
                }
                if bottleneck.is_infinite() {
                    return (false, f64::INFINITY);
                }

                cur = sink;
                while cur != source {
                    let Some((prev, ei)) = parent[cur] else {
                        break;
                    };
                    let rev_idx = adj[prev][ei].rev;
                    let to = adj[prev][ei].to;
                    if !adj[prev][ei].is_inf {
                        let before = adj[prev][ei].cap;
                        let after = (before - bottleneck).max(0.0);
                        let snap = before * 8.0 * f64::EPSILON;
                        adj[prev][ei].cap = if after <= snap { 0.0 } else { after };
                    }
                    if !adj[to][rev_idx].is_inf {
                        adj[to][rev_idx].cap += bottleneck;
                    }
                    cur = prev;
                }
                total_flow += bottleneck;
            }

            (true, total_flow)
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 256,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            #[test]
            fn prop_dinic_differential_oracle_vs_edmonds_karp_256(
                n in 2usize..=20,
                raw_edges in proptest::collection::vec(
                    (0usize..32, 0usize..32, 0u16..=320, 0u8..=19),
                    0..=72,
                ),
            ) {
                let src = 0usize;
                let sink = n - 1;
                let mut net = DinicNetwork::new(n);
                let mut edges = Vec::with_capacity(raw_edges.len());

                for (idx, (u_raw, v_raw, cap_q, inf_roll)) in raw_edges.into_iter().enumerate() {
                    let u = u_raw % n;
                    let v = v_raw % n;
                    let cap = if inf_roll == 0 {
                        f64::INFINITY
                    } else {
                        f64::from(cap_q) / 8.0
                    };
                    net.add_edge(u, v, cap, idx).expect("valid edge");
                    edges.push((u, v, cap));
                }

                let mut ws = DinicWorkspace::new();
                // Solve twice on the same workspace to verify both cold CSR load and O(k) touch-log reset.
                let res_cold = net.solve_with_workspace(src, sink, &mut ws).expect("cold");
                let res_warm = net.solve_with_workspace(src, sink, &mut ws).expect("warm");
                let (ek_finite, ek_flow) = reference_edmonds_karp(n, &edges, src, sink);

                prop_assert_eq!(res_cold.has_finite_cut, ek_finite);
                prop_assert_eq!(res_warm.has_finite_cut, ek_finite);
                prop_assert_eq!(&res_cold.cut_edges, &res_warm.cut_edges);

                if ek_finite {
                    let tol = 1e-9 * ek_flow.max(1.0);
                    prop_assert!((res_cold.max_flow - ek_flow).abs() <= tol);
                    prop_assert!((res_warm.max_flow - ek_flow).abs() <= tol);
                    prop_assert!((res_warm.total_cut_weight - ek_flow).abs() <= tol);

                    let mut in_cut = vec![false; edges.len()];
                    for ce in &res_warm.cut_edges {
                        in_cut[ce.tag] = true;
                    }
                    prop_assert!(!has_positive_path_excluding(n, &edges, &in_cut, src, sink));
                } else {
                    prop_assert!(res_warm.max_flow.is_infinite());
                    prop_assert!(res_warm.cut_edges.is_empty());
                    prop_assert!(!res_warm.infinite_witness_edges.is_empty());
                }
            }

            #[test]
            fn prop_dinic_disabled_mask_differential_oracle_vs_edmonds_karp_256(
                n in 2usize..=16,
                raw_edges in proptest::collection::vec(
                    (0usize..24, 0usize..24, 0u16..=160, 0u8..=15, any::<bool>(), any::<bool>()),
                    0..=56,
                ),
            ) {
                let src = 0usize;
                let sink = n - 1;
                let mut net = DinicNetwork::new(n);
                let mut all_edges = Vec::with_capacity(raw_edges.len());
                let mut mask_a = Vec::with_capacity(raw_edges.len());
                let mut mask_b = Vec::with_capacity(raw_edges.len());

                for (idx, (u_raw, v_raw, cap_q, inf_roll, dis_a, dis_b)) in
                    raw_edges.into_iter().enumerate()
                {
                    let u = u_raw % n;
                    let v = v_raw % n;
                    let cap = if inf_roll == 0 {
                        f64::INFINITY
                    } else {
                        f64::from(cap_q) / 4.0
                    };
                    net.add_edge(u, v, cap, idx).expect("valid edge");
                    all_edges.push((u, v, cap));
                    mask_a.push(dis_a);
                    mask_b.push(dis_b);
                }

                // Exercise sequential solves on the SAME CSR & workspace:
                // mask_a -> mask_b -> unmasked -> mask_a (stressing touch-log + prev_disabled_csr).
                let mut ws = DinicWorkspace::new();
                let empty_mask: Vec<bool> = Vec::new();
                let masks: [&[bool]; 4] = [&mask_a, &mask_b, &empty_mask, &mask_a];

                for mask in masks {
                    let res = net
                        .solve_with_disabled_mask(src, sink, mask, &mut ws)
                        .expect("masked solve");
                    let active_edges: Vec<(usize, usize, f64)> = all_edges
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| !mask.get(*i).copied().unwrap_or(false))
                        .map(|(_, &e)| e)
                        .collect();
                    let (ek_finite, ek_flow) = reference_edmonds_karp(n, &active_edges, src, sink);

                    prop_assert_eq!(res.has_finite_cut, ek_finite);
                    if ek_finite {
                        let tol = 1e-9 * ek_flow.max(1.0);
                        prop_assert!((res.max_flow - ek_flow).abs() <= tol);
                        prop_assert!((res.total_cut_weight - ek_flow).abs() <= tol);

                        let mut excluded = vec![false; all_edges.len()];
                        for (i, &is_dis) in mask.iter().enumerate() {
                            if is_dis {
                                excluded[i] = true;
                            }
                        }
                        for ce in &res.cut_edges {
                            prop_assert!(!excluded[ce.tag], "disabled edge appeared in cut");
                            excluded[ce.tag] = true;
                        }
                        prop_assert!(!has_positive_path_excluding(
                            n, &all_edges, &excluded, src, sink
                        ));
                    } else {
                        prop_assert!(res.max_flow.is_infinite());
                        prop_assert!(!res.infinite_witness_edges.is_empty());
                    }
                }
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 128,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            #[test]
            fn prop_airlock_induced_subgraph_vs_full_graph_exact_parity(
                num_procs in 5u32..=14,
                raw_edges in proptest::collection::vec(
                    (0u32..24, 0u32..24, 0u8..=4, 1u8..=20, any::<bool>(), any::<bool>()),
                    1..=36,
                ),
                src_mask in 1u16..=63,
                sink_mask in 1u16..=63,
                shared_mask in 0u16..=15,
                max_ratio_pct in 0u8..=50,
                extra_bg_edges in 0u32..=15,
            ) {
                let mut graph = CausalGraph::default();
                let mut ts = 10_000_u64;
                let mut proc_nodes: Vec<NodeId> = Vec::new();

                // Materialize deterministic process nodes `100..100+num_procs` with optional shared daemon flag.
                for p in 0..num_procs {
                    ts += 10;
                    let is_shared = ((shared_mask >> (p % 16)) & 1) == 1;
                    let out = ingest_open(
                        &mut graph,
                        ts,
                        10 + u64::from(p),
                        100 + p,
                        50_000 + u64::from(p),
                        0,
                        0,
                        TAINT_I_SIGNED,
                        EdgeEnrichment {
                            proc_path: Some(format!("/app/p-{p}")),
                            sink_uri: Some(format!("/var/lib/bg-file-{p}")),
                            is_shared_daemon: is_shared,
                            matches_baseline: Some(true),
                            ..Default::default()
                        },
                    );
                    proc_nodes.push(out.src_node);
                }

                // Add unrelated healthy background components to verify pruning ignores them identically.
                for bg in 0..extra_bg_edges {
                    ts += 10;
                    ingest_connect(
                        &mut graph,
                        ts,
                        500 + u64::from(bg),
                        5000 + bg,
                        90_000 + u64::from(bg),
                        0x3000 + u64::from(bg),
                        0,
                        TAINT_I_SIGNED,
                        0,
                        EdgeEnrichment {
                            proc_path: Some(format!("/app/healthy-bg-{bg}")),
                            sink_uri: Some(format!("tls://healthy-bg-db-{bg}:5432")),
                            matches_baseline: Some(true),
                            ..Default::default()
                        },
                    );
                }

                let bad_epoch = 0xBEEF_0000_0000_0042_u64;
                for (u_raw, v_raw, w_kind, w_val, is_tainted, is_inf) in raw_edges {
                    ts += 10;
                    let u_idx = u_raw % num_procs;
                    let v_idx = v_raw % num_procs;
                    let u_pid = 100 + u_idx;
                    let v_pid = 100 + v_idx;
                    let dst_shared = ((shared_mask >> (v_idx % 16)) & 1) == 1;
                    let weight = if is_inf {
                        f64::INFINITY
                    } else if w_kind == 0 {
                        0.0
                    } else {
                        f64::from(w_val) / 2.0
                    };
                    ingest_fork(
                        &mut graph,
                        ts,
                        20 + u64::from(u_idx),
                        u_pid,
                        v_pid,
                        if is_tainted { bad_epoch } else { 0 },
                        if is_tainted { TAINT_C_PII } else { 0 },
                        if is_tainted {
                            TAINT_I_UNTRUSTED
                        } else {
                            TAINT_I_SIGNED
                        },
                        if is_inf {
                            CausalEdgeFlags::SHARED_DAEMON.bits()
                        } else {
                            0
                        },
                        EdgeEnrichment {
                            parent_proc_path: Some(format!("/app/p-{u_idx}")),
                            proc_path: Some(format!("/app/p-{v_idx}")),
                            is_shared_daemon: dst_shared,
                            is_immutable_pool: is_inf,
                            matches_baseline: Some(!is_tainted),
                            weight_override: Some(weight),
                            ..Default::default()
                        },
                    );
                }

                let mut sources = Vec::new();
                let mut sinks = Vec::new();
                for (idx, &nid) in proc_nodes.iter().enumerate() {
                    if ((src_mask >> (idx % 16)) & 1) == 1 {
                        sources.push(nid);
                    }
                    if ((sink_mask >> (idx % 16)) & 1) == 1 {
                        sinks.push(nid);
                    }
                }
                if sources.is_empty() {
                    sources.push(proc_nodes[0]);
                }
                if sinks.is_empty() {
                    sinks.push(proc_nodes[proc_nodes.len() - 1]);
                }

                let planner = AirlockPlanner::new(AirlockConfig {
                    max_collateral_ratio: f64::from(max_ratio_pct) / 100.0,
                    ..Default::default()
                })
                .expect("valid config");

                let req = ContainmentRequest {
                    compromised_sources: sources,
                    protected_sinks: sinks,
                    now_ms: 1_798_234_810_412,
                    ..Default::default()
                };

                let mut ws = DinicWorkspace::new();
                let plan_pruned_1 = planner
                    .plan_containment_with_workspace(&graph, &req, None, &mut ws)
                    .expect("pruned plan 1");
                let plan_pruned_2 = planner
                    .plan_containment_with_workspace(&graph, &req, None, &mut ws)
                    .expect("pruned plan 2");
                let plan_full = planner
                    .plan_containment_full_graph_reference(&graph, &req)
                    .expect("full reference plan");

                // 100% exact parity between induced-subgraph direct CSR and unpruned full-graph solve!
                prop_assert_eq!(plan_pruned_1.leaks_remaining, 0);
                prop_assert_eq!(plan_pruned_1.leaks_remaining, plan_full.leaks_remaining);
                prop_assert_eq!(plan_pruned_1.healthy_edges_cut, plan_full.healthy_edges_cut);
                prop_assert_eq!(plan_pruned_1.total_healthy_edges, plan_full.total_healthy_edges);
                prop_assert!((plan_pruned_1.collateral_ratio - plan_full.collateral_ratio).abs() <= 1e-12);
                prop_assert!((plan_pruned_1.total_cut_weight - plan_full.total_cut_weight).abs() <= 1e-9);
                prop_assert_eq!(
                    plan_pruned_1.split_isolation_triggered,
                    plan_full.split_isolation_triggered
                );
                prop_assert_eq!(
                    plan_pruned_1.naive_cut_exceeded_cap,
                    plan_full.naive_cut_exceeded_cap
                );
                prop_assert_eq!(&plan_pruned_1.cut_edges, &plan_full.cut_edges);
                prop_assert_eq!(
                    &plan_pruned_1.split_isolated_shared_daemons,
                    &plan_full.split_isolated_shared_daemons
                );
                prop_assert_eq!(&plan_pruned_1.soft_fenced_pids, &plan_full.soft_fenced_pids);

                // Warmed workspace second solve matches first solve identically.
                prop_assert_eq!(&plan_pruned_1.cut_edges, &plan_pruned_2.cut_edges);
                prop_assert_eq!(
                    &plan_pruned_1.split_isolated_shared_daemons,
                    &plan_pruned_2.split_isolated_shared_daemons
                );
            }
        }

        #[test]
        fn dinic_edmonds_karp_oracle_adversarial_antiparallel_parallel_and_self_loops() {
            // Explicit adversarial case combining decimal floats (0.1 + 0.2), parallel edges,
            // antiparallel pairs, self-loops, zero-capacity edges, and non-blocking infinite edges.
            let n = 7usize;
            let raw = vec![
                (0, 1, 0.1),
                (0, 1, 0.2),
                (0, 2, 10.0),
                (1, 1, 50.0),
                (1, 2, 0.3),
                (2, 1, 4.0),
                (1, 3, f64::INFINITY),
                (2, 4, 7.5),
                (4, 2, 2.5),
                (3, 5, 0.25),
                (3, 4, 3.0),
                (4, 5, 6.0),
                (4, 6, 1.5),
                (5, 6, 8.0),
                (5, 5, f64::INFINITY),
                (2, 3, 0.0),
            ];
            let mut net = DinicNetwork::new(n);
            for (idx, &(u, v, cap)) in raw.iter().enumerate() {
                net.add_edge(u, v, cap, idx).expect("edge");
            }
            let mut ws = DinicWorkspace::new();
            let res = net.solve_with_workspace(0, 6, &mut ws).expect("solve");
            let (ek_finite, ek_flow) = reference_edmonds_karp(n, &raw, 0, 6);
            assert!(ek_finite);
            assert!(res.has_finite_cut);
            assert!((res.max_flow - ek_flow).abs() <= 1e-9);
            assert!((res.total_cut_weight - ek_flow).abs() <= 1e-9);
            let mut in_cut = vec![false; raw.len()];
            for ce in &res.cut_edges {
                in_cut[ce.tag] = true;
            }
            assert!(!has_positive_path_excluding(n, &raw, &in_cut, 0, 6));
        }
    }

    // === v0.3.0 Generation-Stamped Epoch Wraparound, Touch-Log, Induced-Subgraph & 10k Scale Tests ===

    #[test]
    fn dinic_level_epoch_u32_max_wraparound_exact_across_heterogeneous_sizes() {
        // Large 16-node layered network -> small 4-node network across u32::MAX wraparound ->
        // back to large 16-node network, verifying full-vec level_stamp reset on wraparound!
        let mut big = DinicNetwork::new(16);
        for i in 0..15 {
            big.add_edge(i, i + 1, 10.0, i).expect("chain");
        }
        big.add_edge(0, 4, 7.0, 100).expect("skip1");
        big.add_edge(4, 10, 6.0, 101).expect("skip2");
        big.add_edge(10, 15, 8.0, 102).expect("skip3");
        big.add_edge(2, 12, 3.0, 103).expect("skip4");

        let mut small = DinicNetwork::new(4);
        small.add_edge(0, 1, 5.0, 0).expect("s1");
        small.add_edge(1, 2, 4.0, 1).expect("s2");
        small.add_edge(2, 3, 6.0, 2).expect("s3");

        let expected_big = big.solve(0, 15).expect("expected big");
        let expected_small = small.solve(0, 3).expect("expected small");

        let mut ws = DinicWorkspace::new();
        // Prime workspace with `big` so slots 4..16 have non-zero stamps.
        let r0 = big.solve_with_workspace(0, 15, &mut ws).expect("prime");
        assert_eq!(r0.cut_edges, expected_big.cut_edges);

        // Advance `level_epoch` to `u32::MAX - 1`, then solve `small` across `u32::MAX -> 1`.
        ws.test_set_level_epoch(u32::MAX - 1);
        let rs1 = small.solve_with_workspace(0, 3, &mut ws).expect("s1");
        let rs2 = small.solve_with_workspace(0, 3, &mut ws).expect("s2");
        assert_eq!(rs1.cut_edges, expected_small.cut_edges);
        assert_eq!(rs2.cut_edges, expected_small.cut_edges);
        let (lvl_ep, _, _) = ws.test_epochs();
        assert!(
            lvl_ep < 10,
            "level_epoch should have wrapped past u32::MAX, got {lvl_ep}"
        );

        // Now solve `big` again right after wraparound - slots 4..16 MUST NOT carry stale stamp 1!
        let r_after = big
            .solve_with_workspace(0, 15, &mut ws)
            .expect("big after wrap");
        assert!((r_after.max_flow - expected_big.max_flow).abs() <= 1e-9);
        assert_eq!(r_after.cut_edges, expected_big.cut_edges);
        assert_eq!(r_after.source_partition, expected_big.source_partition);
        assert_eq!(r_after.sink_partition, expected_big.sink_partition);
    }

    #[test]
    fn dinic_reach_epoch_u32_max_wraparound_infinite_and_cut_recovery() {
        let mut net_inf = DinicNetwork::new(6);
        net_inf.add_immutable_edge(0, 1, "i1").expect("e");
        net_inf.add_immutable_edge(1, 2, "i2").expect("e");
        net_inf.add_edge(2, 5, 4.0, "fin").expect("e");
        net_inf.add_immutable_edge(2, 3, "i3").expect("e");
        net_inf.add_immutable_edge(3, 5, "i4").expect("e");

        let mut net_fin = DinicNetwork::new(4);
        net_fin.add_edge(0, 1, 3.0, "a").expect("e");
        net_fin.add_edge(1, 3, 5.0, "b").expect("e");

        let mut ws = DinicWorkspace::new();
        // Prime large `reach_stamp` slots, then force `reach_epoch = u32::MAX`.
        let r_init = net_inf.solve_with_workspace(0, 5, &mut ws).expect("init");
        assert!(!r_init.has_finite_cut);

        ws.test_set_reach_epoch(u32::MAX);
        // Solve smaller network across wraparound (reach_epoch wraps u32::MAX -> 1).
        let rf = net_fin.solve_with_workspace(0, 3, &mut ws).expect("fin");
        assert!(rf.has_finite_cut);
        assert!((rf.max_flow - 3.0).abs() <= 1e-9);
        assert_eq!(rf.source_partition, vec![0]);
        assert_eq!(rf.sink_partition, vec![1, 2, 3]);
        assert_eq!(ws.test_epochs().1, 1);

        // Immediately advance `reach_epoch` back to `u32::MAX`, disable infinite edge `i4` on
        // `net_inf`, and solve across wraparound (precheck wraps to 1, cut recovery uses 2).
        ws.test_set_reach_epoch(u32::MAX);
        let r_masked = net_inf
            .solve_with_disabled_mask(0, 5, &[false, false, false, false, true], &mut ws)
            .expect("masked");
        assert!(r_masked.has_finite_cut);
        assert!((r_masked.max_flow - 4.0).abs() <= 1e-9);
        assert_eq!(r_masked.cut_edges.len(), 1);
        assert_eq!(r_masked.cut_edges[0].tag, "fin");
    }

    #[test]
    fn dinic_dirty_epoch_u32_max_wraparound_same_csr_and_disabled_masks() {
        let mut net = DinicNetwork::new(5);
        net.add_edge(0, 1, 10.0, "e0").expect("e");
        net.add_edge(1, 4, 4.0, "e1").expect("e");
        net.add_edge(0, 2, 10.0, "e2").expect("e");
        net.add_edge(2, 4, 6.0, "e3").expect("e");
        net.add_edge(1, 3, 5.0, "e4").expect("e");
        net.add_edge(3, 4, 3.0, "e5").expect("e");

        let mut ws = DinicWorkspace::new();
        let baseline = net.solve(0, 4).expect("baseline");
        assert!((baseline.max_flow - 13.0).abs() <= 1e-9);

        ws.test_set_dirty_epoch(u32::MAX - 1);
        // Solve 1: dirty_epoch == u32::MAX
        let r1 = net.solve_with_workspace(0, 4, &mut ws).expect("r1");
        assert!((r1.max_flow - 13.0).abs() <= 1e-9);
        assert_eq!(ws.test_epochs().2, u32::MAX);

        // Solve 2 on SAME CSR: restores dirty_edges, wraps dirty_epoch u32::MAX -> 1!
        let r2 = net
            .solve_with_disabled_mask(0, 4, &[false, true, false, false, false, false], &mut ws)
            .expect("r2");
        assert!((r2.max_flow - 9.0).abs() <= 1e-9);
        assert_eq!(ws.test_epochs().2, 1);

        // Solve 3 on SAME CSR: unmasked again, restores both dirty_edges & prev_disabled_csr!
        let r3 = net.solve_with_workspace(0, 4, &mut ws).expect("r3");
        assert!((r3.max_flow - 13.0).abs() <= 1e-9);
        assert_eq!(r3.cut_edges, baseline.cut_edges);
    }

    #[test]
    fn dinic_touch_log_dirty_reset_sublinear_and_toggling_disabled_masks() {
        // Large 400-node graph with 1,200 background edges and a single 3-edge s -> t corridor:
        // touch-log dirty_edges must only record the 6 touched half-edges (<< 2,400)!
        let mut net = DinicNetwork::new(400);
        for i in 10..390 {
            net.add_edge(i, i + 1, 50.0, i).expect("bg1");
            net.add_edge(i, (i + 7) % 380 + 10, 25.0, 1000 + i)
                .expect("bg2");
            net.add_edge(i, (i + 13) % 380 + 10, 15.0, 2000 + i)
                .expect("bg3");
        }
        let e_s1 = net.add_edge(0, 1, 7.0, 9001).expect("s1");
        let e_12 = net.add_edge(1, 2, 5.0, 9002).expect("12");
        let e_2t = net.add_edge(2, 399, 9.0, 9003).expect("2t");
        let e_alt = net.add_immutable_edge(0, 399, 9004).expect("alt_inf");

        let mut ws = DinicWorkspace::new();
        let mut mask = vec![false; net.edge_count()];

        // 1. With infinite direct edge enabled -> no finite cut.
        let r_inf = net
            .solve_with_disabled_mask(0, 399, &mask, &mut ws)
            .expect("inf");
        assert!(!r_inf.has_finite_cut);
        assert_eq!(ws.test_dirty_edge_count(), 0);

        // 2. Disable infinite edge -> flow 5.0 along 0->1->2->399 touching ONLY 6 half-edges!
        mask[e_alt] = true;
        let r_fin = net
            .solve_with_disabled_mask(0, 399, &mask, &mut ws)
            .expect("fin");
        assert!(r_fin.has_finite_cut);
        assert!((r_fin.max_flow - 5.0).abs() <= 1e-9);
        assert_eq!(r_fin.cut_edges.len(), 1);
        assert_eq!(r_fin.cut_edges[0].tag, 9002);
        assert!(
            ws.test_dirty_edge_count() <= 6,
            "touch log must stay O(k), got {} dirty half-edges",
            ws.test_dirty_edge_count()
        );

        // 3. Also disable middle edge -> flow drops to 0.0.
        mask[e_12] = true;
        let r_zero = net
            .solve_with_disabled_mask(0, 399, &mask, &mut ws)
            .expect("zero");
        assert!(r_zero.has_finite_cut);
        assert_eq!(r_zero.max_flow, 0.0);
        assert!(r_zero.cut_edges.is_empty());

        // 4. Re-enable middle edge (keeping alt disabled) -> flow cleanly returns to 5.0.
        mask[e_12] = false;
        let r_restored = net
            .solve_with_disabled_mask(0, 399, &mask, &mut ws)
            .expect("restored");
        assert!((r_restored.max_flow - 5.0).abs() <= 1e-9);
        assert_eq!(r_restored.cut_edges[0].tag, 9002);

        // 5. Re-enable infinite edge -> infinite path detected again cleanly!
        mask[e_alt] = false;
        let _ = (e_s1, e_2t);
        let r_inf_again = net
            .solve_with_disabled_mask(0, 399, &mask, &mut ws)
            .expect("inf again");
        assert!(!r_inf_again.has_finite_cut);
    }

    #[test]
    fn dinic_has_infinite_edges_false_skips_infinite_path_bfs() {
        let mut finite_net = DinicNetwork::new(4);
        finite_net.add_edge(0, 1, 5.0, "a").expect("e");
        finite_net.add_edge(1, 2, 3.0, "b").expect("e");
        finite_net.add_edge(2, 3, 4.0, "c").expect("e");

        let mut inf_net = DinicNetwork::new(4);
        inf_net.add_immutable_edge(0, 1, "a").expect("e");
        inf_net.add_edge(1, 2, 3.0, "b").expect("e");
        inf_net.add_edge(2, 3, 4.0, "c").expect("e");

        assert!(!finite_net.test_has_infinite_edges());
        assert!(inf_net.test_has_infinite_edges());

        let mut ws = DinicWorkspace::new();
        ws.test_set_reach_epoch(10);
        let r_fin = finite_net
            .solve_with_workspace(0, 3, &mut ws)
            .expect("finite");
        assert!((r_fin.max_flow - 3.0).abs() <= 1e-9);
        // Skipping `find_infinite_path_csr` advances `reach_epoch` ONCE (only cut recovery: 10 -> 11).
        assert_eq!(ws.test_epochs().1, 11);

        let r_inf = inf_net
            .solve_with_workspace(0, 3, &mut ws)
            .expect("with inf");
        assert!((r_inf.max_flow - 3.0).abs() <= 1e-9);
        // With an infinite edge present, `reach_epoch` advances TWICE (precheck + cut recovery: 11 -> 13).
        assert_eq!(ws.test_epochs().1, 13);
    }

    #[test]
    fn dinic_csr_id_monotonic_and_interleaved_network_planner_workspace_reuse() {
        let mut net_a = DinicNetwork::new(3);
        net_a.add_edge(0, 1, 4.0, 1u32).expect("e");
        net_a.add_edge(1, 2, 9.0, 2u32).expect("e");

        let mut net_b = DinicNetwork::new(3);
        net_b.add_edge(0, 1, 8.0, 1u32).expect("e");
        net_b.add_edge(1, 2, 2.0, 2u32).expect("e");

        let id_a = net_a.test_csr_id();
        let id_b = net_b.test_csr_id();
        assert!(id_a > 0 && id_b > id_a);

        // Mutating net_a invalidates OnceLock and issues a strictly newer csr_id.
        net_a.add_edge(0, 2, 1.0, 3u32).expect("e");
        let id_a2 = net_a.test_csr_id();
        assert!(id_a2 > id_b);

        let mut graph = CausalGraph::default();
        let exfil = ingest_connect(
            &mut graph,
            1_000,
            10,
            700,
            0,
            0xABCD,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                proc_path: Some("/app/rogue".to_owned()),
                sink_uri: Some("http://169.254.169.254/latest/meta-data/".to_owned()),
                is_protected_sink: true,
                matches_baseline: Some(false),
                ..Default::default()
            },
        );
        let planner = AirlockPlanner::with_default_config();
        let req = ContainmentRequest {
            compromised_sources: vec![exfil.src_node],
            protected_sinks: vec![exfil.dst_node],
            now_ms: 10_000,
            ..Default::default()
        };

        // Interleave net_a -> planner (direct CSR) -> net_b -> planner -> net_a on one workspace!
        let mut ws = DinicWorkspace::new();
        let ra1 = net_a.solve_with_workspace(0, 2, &mut ws).expect("a1");
        assert!((ra1.max_flow - 5.0).abs() <= 1e-9);
        assert_eq!(ws.test_loaded_csr_id(), id_a2);

        let p1 = planner
            .plan_containment_with_workspace(&graph, &req, None, &mut ws)
            .expect("p1");
        let direct_id_1 = ws.test_direct_csr_id();
        assert!(direct_id_1 > id_a2);
        assert_eq!(ws.test_loaded_csr_id(), direct_id_1);
        assert_eq!(p1.leaks_remaining, 0);

        let rb1 = net_b.solve_with_workspace(0, 2, &mut ws).expect("b1");
        assert!((rb1.max_flow - 2.0).abs() <= 1e-9);
        assert_eq!(ws.test_loaded_csr_id(), id_b);

        let p2 = planner
            .plan_containment_with_workspace(&graph, &req, None, &mut ws)
            .expect("p2");
        let direct_id_2 = ws.test_direct_csr_id();
        assert!(direct_id_2 > direct_id_1);
        assert_eq!(p2.cut_edges, p1.cut_edges);

        let ra2 = net_a.solve_with_workspace(0, 2, &mut ws).expect("a2");
        assert!((ra2.max_flow - 5.0).abs() <= 1e-9);
    }

    #[test]
    fn dinic_workspace_clone_preserves_loaded_csr_and_touch_log_integrity() {
        let mut net = DinicNetwork::new(4);
        net.add_edge(0, 1, 6.0, "a").expect("e");
        net.add_edge(1, 3, 6.0, "b").expect("e");
        net.add_edge(0, 2, 4.0, "c").expect("e");
        net.add_edge(2, 3, 4.0, "d").expect("e");

        let mut ws = DinicWorkspace::new();
        let r1 = net
            .solve_with_disabled_mask(0, 3, &[true, false, false, false], &mut ws)
            .expect("r1");
        assert!((r1.max_flow - 4.0).abs() <= 1e-9);

        // Clone workspace mid-session while edge 0 is recorded in prev_disabled_csr and edges 2,3
        // are in dirty_edges; both original and clone must reset cleanly on next solve!
        let mut ws_clone = ws.clone();
        let r_orig = net.solve_with_workspace(0, 3, &mut ws).expect("orig");
        let r_clone = net
            .solve_with_workspace(0, 3, &mut ws_clone)
            .expect("clone");
        assert!((r_orig.max_flow - 10.0).abs() <= 1e-9);
        assert!((r_clone.max_flow - 10.0).abs() <= 1e-9);
        assert_eq!(r_orig.cut_edges, r_clone.cut_edges);
    }

    #[test]
    fn planner_induced_subgraph_overlap_cycle_and_self_loop_exact_parity() {
        // Overlap node A in S_0 ∩ T_0 with cycle A -> B -> A and self-loop A -> A.
        let mut graph = CausalGraph::default();
        let ep = 0x1111_2222_3333_4444_u64;
        let a_to_b = ingest_fork(
            &mut graph,
            1_000,
            10,
            701,
            702,
            ep,
            TAINT_C_PII,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                parent_proc_path: Some("/app/overlap-a".to_owned()),
                proc_path: Some("/app/relay-b".to_owned()),
                matches_baseline: Some(false),
                weight_override: Some(2.0),
                ..Default::default()
            },
        );
        let _b_to_a = ingest_fork(
            &mut graph,
            1_010,
            10,
            702,
            701,
            ep,
            TAINT_C_PII,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                parent_proc_path: Some("/app/relay-b".to_owned()),
                proc_path: Some("/app/overlap-a".to_owned()),
                matches_baseline: Some(false),
                weight_override: Some(5.0),
                ..Default::default()
            },
        );
        let a_self = ingest_fork(
            &mut graph,
            1_020,
            10,
            701,
            701,
            ep,
            TAINT_C_PII,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                parent_proc_path: Some("/app/overlap-a".to_owned()),
                proc_path: Some("/app/overlap-a".to_owned()),
                matches_baseline: Some(false),
                weight_override: Some(1.5),
                ..Default::default()
            },
        );

        let planner = AirlockPlanner::with_default_config();
        let req = ContainmentRequest {
            compromised_sources: vec![a_to_b.src_node],
            protected_sinks: vec![a_to_b.src_node],
            now_ms: 10_000,
            ..Default::default()
        };

        let plan_pruned = planner
            .plan_containment(&graph, &req, None)
            .expect("pruned");
        let plan_full = planner
            .plan_containment_full_graph_reference(&graph, &req)
            .expect("full");

        assert_eq!(plan_pruned.leaks_remaining, 0);
        assert_eq!(plan_pruned.cut_edges, plan_full.cut_edges);
        // Must cut both the self-loop (1.5) and the cheaper cycle edge A->B (2.0) = 3.5 total.
        assert!((plan_pruned.total_cut_weight - 3.5).abs() <= 1e-9);
        assert!(plan_pruned
            .cut_edges
            .iter()
            .any(|e| e.edge_id == a_self.edge_id));
        assert!(plan_pruned
            .cut_edges
            .iter()
            .any(|e| e.edge_id == a_to_b.edge_id));
    }

    #[test]
    fn planner_induced_subgraph_overlap_dead_ends_pruned_to_empty_active_set() {
        // P -> Q -> A -> R -> S where S_0 = {A} and T_0 = {A}: no edge lies on an A_out ~> A_in path!
        let mut graph = CausalGraph::default();
        let ep = 0x2222_3333_4444_5555_u64;
        let _pq = ingest_fork(
            &mut graph,
            1_000,
            10,
            801,
            802,
            ep,
            0,
            TAINT_I_SIGNED,
            0,
            EdgeEnrichment::default(),
        );
        let qa = ingest_fork(
            &mut graph,
            1_010,
            10,
            802,
            803,
            ep,
            0,
            TAINT_I_SIGNED,
            0,
            EdgeEnrichment::default(),
        );
        let _ar = ingest_fork(
            &mut graph,
            1_020,
            10,
            803,
            804,
            ep,
            0,
            TAINT_I_SIGNED,
            0,
            EdgeEnrichment::default(),
        );
        let _rs = ingest_fork(
            &mut graph,
            1_030,
            10,
            804,
            805,
            ep,
            0,
            TAINT_I_SIGNED,
            0,
            EdgeEnrichment::default(),
        );

        let planner = AirlockPlanner::with_default_config();
        let req = ContainmentRequest {
            compromised_sources: vec![qa.dst_node],
            protected_sinks: vec![qa.dst_node],
            now_ms: 10_000,
            ..Default::default()
        };

        let plan_pruned = planner
            .plan_containment(&graph, &req, None)
            .expect("pruned");
        let plan_full = planner
            .plan_containment_full_graph_reference(&graph, &req)
            .expect("full");

        assert_eq!(plan_pruned.leaks_remaining, 0);
        assert!(plan_pruned.cut_edges.is_empty());
        assert_eq!(plan_pruned.cut_edges, plan_full.cut_edges);
    }

    #[test]
    fn planner_induced_subgraph_chained_sinks_and_multi_source_internal_edges_parity() {
        // S1 -> S2 -> T1 -> T2 with S_0 = {S1, S2} and T_0 = {T1, T2}, plus unreachable dead branches.
        let mut graph = CausalGraph::default();
        let ep = 0x3333_4444_5555_6666_u64;
        let s1_s2 = ingest_fork(
            &mut graph,
            1_000,
            10,
            901,
            902,
            ep,
            TAINT_C_PII,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                matches_baseline: Some(false),
                weight_override: Some(1.0),
                ..Default::default()
            },
        );
        let s2_t1 = ingest_fork(
            &mut graph,
            1_010,
            10,
            902,
            903,
            ep,
            TAINT_C_PII,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                matches_baseline: Some(false),
                weight_override: Some(3.0),
                ..Default::default()
            },
        );
        let t1_t2 = ingest_fork(
            &mut graph,
            1_020,
            10,
            903,
            904,
            ep,
            TAINT_C_PII,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                matches_baseline: Some(false),
                weight_override: Some(2.0),
                ..Default::default()
            },
        );
        // Dead-end branch leaving S1 and unreachable feeder entering T2
        let _dead = ingest_fork(
            &mut graph,
            1_030,
            10,
            901,
            999,
            ep,
            TAINT_C_PII,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                matches_baseline: Some(false),
                weight_override: Some(0.5),
                ..Default::default()
            },
        );
        let _unreach = ingest_fork(
            &mut graph,
            1_040,
            10,
            998,
            904,
            0,
            0,
            TAINT_I_SIGNED,
            0,
            EdgeEnrichment {
                matches_baseline: Some(true),
                weight_override: Some(0.5),
                ..Default::default()
            },
        );

        let planner = AirlockPlanner::with_default_config();
        let req = ContainmentRequest {
            compromised_sources: vec![s1_s2.src_node, s1_s2.dst_node],
            protected_sinks: vec![s2_t1.dst_node, t1_t2.dst_node],
            now_ms: 10_000,
            ..Default::default()
        };

        let plan_pruned = planner
            .plan_containment(&graph, &req, None)
            .expect("pruned");
        let plan_full = planner
            .plan_containment_full_graph_reference(&graph, &req)
            .expect("full");

        assert_eq!(plan_pruned.leaks_remaining, 0);
        assert_eq!(plan_pruned.cut_edges, plan_full.cut_edges);
        assert_eq!(plan_pruned.cut_edges.len(), 1);
        assert_eq!(plan_pruned.cut_edges[0].edge_id, s2_t1.edge_id);
    }

    #[test]
    fn planner_induced_subgraph_zero_weight_active_with_huge_inactive_background_parity() {
        let mut graph = CausalGraph::default();
        // 50 huge-weight and zero-weight unrelated background edges
        for i in 0..50u32 {
            ingest_connect(
                &mut graph,
                1_000 + u64::from(i),
                100 + u64::from(i),
                2000 + i,
                8000 + u64::from(i),
                0,
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    proc_path: Some(format!("/app/bg-{i}")),
                    sink_uri: Some(format!("tls://bg-{i}:443")),
                    weight_override: Some(if i % 5 == 0 { 0.0 } else { 1e9 }),
                    ..Default::default()
                },
            );
        }

        // Active diamond with two zero-weight paths vs one positive-weight path
        let ep = 0x5555_6666_7777_8888_u64;
        let p1 = ingest_fork(
            &mut graph,
            2_000,
            90,
            301,
            302,
            ep,
            TAINT_C_PII,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                matches_baseline: Some(false),
                weight_override: Some(0.0),
                ..Default::default()
            },
        );
        let p2 = ingest_connect(
            &mut graph,
            2_010,
            90,
            302,
            0,
            ep,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            0,
            EdgeEnrichment {
                sink_uri: Some("http://169.254.169.254/latest/meta-data/".to_owned()),
                is_protected_sink: true,
                matches_baseline: Some(false),
                weight_override: Some(10.0),
                ..Default::default()
            },
        );

        let planner = AirlockPlanner::with_default_config();
        let req = ContainmentRequest {
            compromised_sources: vec![p1.src_node],
            protected_sinks: vec![p2.dst_node],
            now_ms: 10_000,
            ..Default::default()
        };

        let plan_pruned = planner
            .plan_containment(&graph, &req, None)
            .expect("pruned");
        let plan_full = planner
            .plan_containment_full_graph_reference(&graph, &req)
            .expect("full");

        assert_eq!(plan_pruned.leaks_remaining, 0);
        assert_eq!(plan_pruned.cut_edges, plan_full.cut_edges);
        assert_eq!(plan_pruned.cut_edges.len(), 1);
        assert_eq!(plan_pruned.cut_edges[0].edge_id, p1.edge_id);
    }

    #[test]
    fn planner_stamp_set_and_map_u32_max_wraparound_and_large_node_id_overflow() {
        use crate::planner::{NodeStampMap, NodeStampSet};

        let mut set = NodeStampSet::default();
        set.reset();
        assert!(set.insert(NodeId(42)));
        assert!(!set.insert(NodeId(42)));
        assert!(set.contains(NodeId(42)));
        // Sparse overflow path (>= 262_144)
        let huge = NodeId(500_000);
        assert!(set.insert(huge));
        assert!(set.contains(huge));
        assert!(set.insert(NodeId(u32::MAX)));
        assert!(set.contains(NodeId(u32::MAX)));

        // Force wraparound at u32::MAX -> 1
        set.test_set_epoch(u32::MAX);
        set.reset();
        assert_eq!(set.test_epoch(), 1);
        assert!(!set.contains(NodeId(42)));
        assert!(!set.contains(huge));
        assert!(!set.contains(NodeId(u32::MAX)));
        assert!(set.insert(NodeId(42)));
        assert!(set.contains(NodeId(42)));

        let mut map = NodeStampMap::default();
        map.reset();
        map.insert(NodeId(7), 11);
        map.insert(huge, 99);
        assert_eq!(map.get(NodeId(7)), Some(11));
        assert_eq!(map.get(huge), Some(99));

        map.test_set_epoch(u32::MAX);
        map.reset();
        assert_eq!(map.test_epoch(), 1);
        assert_eq!(map.get(NodeId(7)), None);
        assert_eq!(map.get(huge), None);
        map.insert(NodeId(7), 123);
        assert_eq!(map.get(NodeId(7)), Some(123));
    }

    #[test]
    fn planner_direct_csr_multi_iteration_split_isolation_touch_log_convergence() {
        // Multi-tier hub with 3 immutable pools + 4 healthy sinks + 2 direct malicious C2 paths,
        // forcing >= 4 Split-Isolation iterations on the SAME DirectCsrScratch via touch-log reset!
        let mut graph = CausalGraph::default();
        let mut ts = 1_000_u64;
        let mut sinks = Vec::new();
        let mut hub = NodeId(0);

        for bg in 0..20u32 {
            ts += 10;
            ingest_connect(
                &mut graph,
                ts,
                100 + u64::from(bg),
                2000 + bg,
                4000 + u64::from(bg),
                0,
                0,
                TAINT_I_SIGNED,
                0,
                EdgeEnrichment {
                    proc_path: Some(format!("/app/bg-{bg}")),
                    sink_uri: Some(format!("tls://bg-{bg}:5432")),
                    ..Default::default()
                },
            );
        }

        // Shared daemon PID 60 -> 3 immutable pools + 4 healthy sinks
        for p in 0..3u32 {
            ts += 10;
            let out = ingest_connect(
                &mut graph,
                ts,
                60,
                60,
                7000 + u64::from(p),
                0,
                0,
                TAINT_I_SIGNED,
                CausalEdgeFlags::SHARED_DAEMON.bits(),
                EdgeEnrichment {
                    proc_path: Some("/usr/sbin/envoy-multi".to_owned()),
                    sink_uri: Some(format!("tcp://immutable-pool-{p}:5432")),
                    is_shared_daemon: true,
                    is_immutable_pool: true,
                    is_protected_sink: true,
                    matches_baseline: Some(true),
                    ..Default::default()
                },
            );
            hub = out.src_node;
            sinks.push(out.dst_node);
        }
        for h in 0..4u32 {
            ts += 10;
            let out = ingest_connect(
                &mut graph,
                ts,
                60,
                60,
                7100 + u64::from(h),
                0,
                0,
                TAINT_I_SIGNED,
                CausalEdgeFlags::SHARED_DAEMON.bits(),
                EdgeEnrichment {
                    proc_path: Some("/usr/sbin/envoy-multi".to_owned()),
                    sink_uri: Some(format!("tls://healthy-db-{h}:5432")),
                    is_shared_daemon: true,
                    is_protected_sink: true,
                    matches_baseline: Some(true),
                    weight_override: Some(5.0 + f64::from(h)),
                    ..Default::default()
                },
            );
            sinks.push(out.dst_node);
        }
        let bad_epoch = 0xDEAD_0000_9999_0001_u64;
        for c in 0..2u32 {
            ts += 10;
            let out = ingest_connect(
                &mut graph,
                ts,
                60,
                60,
                0,
                bad_epoch,
                TAINT_C_IAM_CREDS,
                TAINT_I_UNTRUSTED,
                CausalEdgeFlags::SHARED_DAEMON.bits(),
                EdgeEnrichment {
                    proc_path: Some("/usr/sbin/envoy-multi".to_owned()),
                    sink_uri: Some(format!("tls://evil-c2-{c}.invalid:443")),
                    is_shared_daemon: true,
                    is_protected_sink: true,
                    matches_baseline: Some(false),
                    ..Default::default()
                },
            );
            sinks.push(out.dst_node);
        }

        let planner = AirlockPlanner::with_default_config();
        let req = ContainmentRequest {
            compromised_sources: vec![hub],
            protected_sinks: sinks,
            now_ms: 10_000,
            ..Default::default()
        };

        let mut ws = DinicWorkspace::new();
        let plan_pruned = planner
            .plan_containment_with_workspace(&graph, &req, None, &mut ws)
            .expect("pruned");
        let plan_full = planner
            .plan_containment_full_graph_reference(&graph, &req)
            .expect("full");

        assert_eq!(plan_pruned.leaks_remaining, 0);
        assert!(plan_pruned.split_isolation_triggered);
        assert_eq!(plan_pruned.healthy_edges_cut, 0);
        assert_eq!(plan_pruned.cut_edges.len(), 2);
        assert_eq!(plan_pruned.cut_edges, plan_full.cut_edges);
        assert_eq!(
            plan_pruned.split_isolated_shared_daemons,
            plan_full.split_isolated_shared_daemons
        );
        assert_eq!(
            plan_pruned.split_isolated_shared_daemons[0]
                .preserved_pool_edges
                .len(),
            7
        );
    }

    #[test]
    fn enterprise_scale_10k_node_30k_edge_airlock_mincut_invariants_and_latency() {
        // Enterprise 10,000-node / 30,000-edge scale graph:
        // - 20 shared multi-tenant daemons (PIDs 50..70) with 50 immutable ledger pools (`w = inf`)
        // - 1,900 healthy microservices × 4 unique endpoints = 9,500 healthy nodes + 30,400 edges
        // - 600-node multi-hop lateral compromise mesh (~1,800 tainted edges) reaching 10 direct
        //   protected sinks AND attempting shared-daemon self-DoS contagion across 5 shared daemons
        let mut graph = CausalGraph::default();
        let mut ts = 1_000_000_u64;

        let mut protected_sinks = Vec::with_capacity(60);
        let mut shared_daemon_pids = Vec::with_capacity(20);

        for d in 0..20_u32 {
            let dpid = 50 + d;
            shared_daemon_pids.push(dpid);
            let pool_count = if d < 10 { 3_u32 } else { 2_u32 };
            for k in 0..pool_count {
                ts += 10;
                let out = ingest_connect(
                    &mut graph,
                    ts,
                    10 + u64::from(d),
                    dpid,
                    200_000 + u64::from(d * 10 + k),
                    0,
                    0,
                    TAINT_I_SIGNED,
                    CausalEdgeFlags::SHARED_DAEMON.bits(),
                    EdgeEnrichment {
                        proc_path: Some(format!("/usr/sbin/shared-daemon-{d}")),
                        sink_uri: Some(format!("tcp://immutable-ledger-{d}-{k}:5432")),
                        is_shared_daemon: true,
                        is_immutable_pool: true,
                        is_protected_sink: true,
                        matches_baseline: Some(true),
                        ..Default::default()
                    },
                );
                protected_sinks.push(out.dst_node);
            }
        }

        // 1,900 healthy microservices -> 9,500 healthy nodes & 30,400 healthy edges
        for svc in 0..1_900_u32 {
            let pid = 10_000 + svc;
            for ep in 0..4_u32 {
                ts += 10;
                ingest_connect(
                    &mut graph,
                    ts,
                    1_000 + u64::from(svc),
                    pid,
                    1_000_000 + u64::from(svc * 10 + ep),
                    0x7000 + u64::from(svc),
                    0,
                    TAINT_I_SIGNED,
                    0,
                    EdgeEnrichment {
                        proc_path: Some(format!("/app/microsvc-{svc}")),
                        sink_uri: Some(format!("tls://internal-ep-{svc}-{ep}:8443")),
                        matches_baseline: Some(true),
                        ..Default::default()
                    },
                );
            }
            for hop in 1..=10_u32 {
                ts += 10;
                let peer = (svc + hop * 37) % 1_900;
                ingest_connect(
                    &mut graph,
                    ts,
                    1_000 + u64::from(svc),
                    pid,
                    1_000_000 + u64::from(peer * 10 + (hop % 4)),
                    0x7000 + u64::from(svc),
                    0,
                    TAINT_I_SIGNED,
                    0,
                    EdgeEnrichment {
                        proc_path: Some(format!("/app/microsvc-{svc}")),
                        sink_uri: Some(format!("tls://internal-ep-{peer}-{}:8443", hop % 4)),
                        matches_baseline: Some(true),
                        ..Default::default()
                    },
                );
            }
            for slot in 0..2_u32 {
                ts += 10;
                let d_idx = (svc + slot) % 20;
                let dpid = 50 + d_idx;
                ingest_fork(
                    &mut graph,
                    ts,
                    1_000 + u64::from(svc),
                    pid,
                    dpid,
                    0x8000 + u64::from(svc),
                    0,
                    TAINT_I_SIGNED,
                    0,
                    EdgeEnrichment {
                        parent_proc_path: Some(format!("/app/microsvc-{svc}")),
                        proc_path: Some(format!("/usr/sbin/shared-daemon-{d_idx}")),
                        is_shared_daemon: true,
                        matches_baseline: Some(true),
                        ..Default::default()
                    },
                );
            }
        }

        // Dense 600-node multi-hop lateral compromise mesh (6 layers × 100 nodes) rooted at PID 50_000
        let bad_epoch = 0xDEAD_BEEF_0010_0001_u64;
        let mut root_node = NodeId(0);
        for slot in 0..100_u32 {
            ts += 10;
            let out = ingest_fork(
                &mut graph,
                ts,
                9_999,
                50_000,
                50_001 + slot,
                bad_epoch,
                TAINT_C_PII,
                TAINT_I_UNTRUSTED,
                0,
                EdgeEnrichment {
                    parent_proc_path: Some("/app/patient-zero-agent".to_owned()),
                    proc_path: Some(format!("/tmp/lateral-0-{slot}")),
                    matches_baseline: Some(false),
                    weight_override: Some(1.0 + f64::from(slot % 5)),
                    ..Default::default()
                },
            );
            root_node = out.src_node;
        }
        for layer in 0..5_u32 {
            let base_u = 50_001 + layer * 100;
            let base_v = 50_001 + (layer + 1) * 100;
            for slot in 0..100_u32 {
                for fan in 0..3_u32 {
                    ts += 10;
                    let dst_slot = (slot + fan * 13) % 100;
                    ingest_fork(
                        &mut graph,
                        ts,
                        9_999,
                        base_u + slot,
                        base_v + dst_slot,
                        bad_epoch,
                        TAINT_C_PII,
                        TAINT_I_UNTRUSTED,
                        0,
                        EdgeEnrichment {
                            parent_proc_path: Some(format!("/tmp/lateral-{layer}-{slot}")),
                            proc_path: Some(format!("/tmp/lateral-{}-{dst_slot}", layer + 1)),
                            matches_baseline: Some(false),
                            weight_override: Some(2.0 + f64::from((slot + fan) % 7)),
                            ..Default::default()
                        },
                    );
                }
            }
        }
        // Final layer reaches 10 direct protected sinks AND 5 shared daemons
        let last_layer_base = 50_001 + 5 * 100;
        for s_idx in 0..10_u32 {
            ts += 10;
            let out = ingest_connect(
                &mut graph,
                ts,
                9_999,
                last_layer_base + s_idx * 10,
                0,
                bad_epoch,
                TAINT_C_IAM_CREDS,
                TAINT_I_UNTRUSTED,
                0,
                EdgeEnrichment {
                    proc_path: Some(format!("/tmp/lateral-5-{}", s_idx * 10)),
                    sink_uri: Some(format!("tls://kms-vault-{s_idx}.internal:443")),
                    is_protected_sink: true,
                    matches_baseline: Some(false),
                    weight_override: Some(4.0),
                    ..Default::default()
                },
            );
            protected_sinks.push(out.dst_node);
        }
        for d in 0..5_u32 {
            ts += 10;
            ingest_fork(
                &mut graph,
                ts,
                9_999,
                last_layer_base + d * 15 + 1,
                50 + d,
                bad_epoch,
                TAINT_C_PII,
                TAINT_I_UNTRUSTED,
                0,
                EdgeEnrichment {
                    parent_proc_path: Some(format!("/tmp/lateral-5-{}", d * 15 + 1)),
                    proc_path: Some(format!("/usr/sbin/shared-daemon-{d}")),
                    is_shared_daemon: true,
                    matches_baseline: Some(false),
                    weight_override: Some(3.0),
                    ..Default::default()
                },
            );
        }

        let stats = graph.stats();
        assert!(
            stats.node_count >= 10_000,
            "expected >= 10,000 nodes, got {}",
            stats.node_count
        );
        assert!(
            stats.edge_count >= 30_000,
            "expected >= 30,000 edges, got {}",
            stats.edge_count
        );

        let planner = AirlockPlanner::with_default_config();
        let req = ContainmentRequest {
            compromised_sources: vec![root_node],
            protected_sinks,
            now_ms: 1_798_234_810_412,
            ..Default::default()
        };

        let mut ws = DinicWorkspace::new();
        // Warmup + measured solve on the same workspace
        let plan_cold = planner
            .plan_containment_with_workspace(&graph, &req, None, &mut ws)
            .expect("10k cold plan");
        let plan_warm = planner
            .plan_containment_with_workspace(&graph, &req, None, &mut ws)
            .expect("10k warm plan");

        assert_eq!(plan_warm.leaks_remaining, 0);
        assert!(plan_warm.collateral_ratio <= DEFAULT_MAX_COLLATERAL_RATIO + 1e-12);
        assert!(
            plan_warm.healthy_work_preserved_pct >= 99.9,
            "expected >= 99.9% healthy retained, got {}",
            plan_warm.healthy_work_preserved_pct
        );
        assert!(plan_warm.cut_edges.iter().all(|e| !e.is_immutable_pool));
        assert!(plan_warm.split_isolation_triggered);
        for dpid in &shared_daemon_pids {
            assert!(
                !plan_warm.soft_fenced_pids.contains(dpid),
                "shared daemon PID {dpid} must never be soft-fenced"
            );
        }
        assert!(
            plan_warm.solve_time_us < DEFAULT_MINCUT_SLA_MS * 1_000,
            "10k-node solve {}us exceeded 180ms SLA",
            plan_warm.solve_time_us
        );
        assert_eq!(plan_cold.cut_edges, plan_warm.cut_edges);
        assert_eq!(
            plan_cold.split_isolated_shared_daemons,
            plan_warm.split_isolated_shared_daemons
        );
        eprintln!(
            "10k_scale: nodes={} edges={} cold_solve_us={} warm_solve_us={} cuts={} split_daemons={} healthy_retained_pct={:.3}",
            stats.node_count,
            stats.edge_count,
            plan_cold.solve_time_us,
            plan_warm.solve_time_us,
            plan_warm.cut_edges.len(),
            plan_warm.split_isolated_shared_daemons.len(),
            plan_warm.healthy_work_preserved_pct,
        );
    }
}
