//! Bounded (`<= 80 MB`) arena causal provenance DAG, 70% ringbuf backpressure controller,
//! 60%–80% OCSF SIEM causal compressor, and `BuildTrustBundle/v1` expected-edge matcher
//! for **BULKHEAD**.

#![forbid(unsafe_code)]

pub mod backpressure;
pub mod compressor;
pub mod dag;
pub mod error;
pub mod matcher;

pub use backpressure::{
    BackpressureConfig, BackpressureController, BackpressureDecision, BackpressureMetrics,
    CgroupBackpressureState, DEFAULT_MAX_SEEN_EPOCHS, DEFAULT_MAX_TRACKED_CGROUPS,
    DEFAULT_RINGBUF_BACKPRESSURE_PCT,
};
pub use compressor::{CompressionMetrics, SiemCompressor, ESTIMATED_RAW_SIEM_EVENT_BYTES};
pub use dag::{
    is_well_known_protected_sink, CausalGraph, EdgeEnrichment, EdgeId, GraphConfig, GraphEdge,
    GraphNode, GraphStats, IngestOutcome, NodeId, NodeKind, DEFAULT_ARENA_MAX_MB,
};
pub use error::GraphError;
pub use matcher::{AnomalyReason, EdgeClassification, ExpectedEdgeMatcher, ObservationInput};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use bulkhead_protocol::{
        decode_observed_edges_ndjson, verify_observed_edges_dsse, BuildTrustBundlePredicate,
        BuildTrustBundleStatement, BulkheadHandoff, CaplockHandoff, CausalEdge, CausalEdgeFlags,
        CausalOpCode, CognitiveSlsa, EuCra2027Dossier, ExpectedServiceEdge, KevSymbolEntry,
        ObservedSinkKind, SharedDaemonProfile, Subject, BUILD_TRUST_BUNDLE_PREDICATE_V1,
        IN_TOTO_STATEMENT_V1, TAINT_C_IAM_CREDS, TAINT_C_PII, TAINT_I_ROOT, TAINT_I_SIGNED,
        TAINT_I_UNTRUSTED, TAINT_I_VIOLATION,
    };
    use ed25519_dalek::SigningKey;

    use super::*;

    fn pid_tgid(pid: u32) -> u64 {
        (u64::from(pid) << 32) | u64::from(pid)
    }

    fn sample_handoff() -> BulkheadHandoff {
        BulkheadHandoff {
            elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_owned()],
            shared_daemon_profile: SharedDaemonProfile {
                is_multitenant: true,
                immutable_pools: vec![
                    "tcp://postgres-ledger:5432".to_owned(),
                    "tcp://redis:6379".to_owned(),
                ],
            },
            expected_service_edges: vec![ExpectedServiceEdge {
                proc: "/app/payments-api".to_owned(),
                allow_sinks: vec![
                    "tls://postgres-ledger:5432".to_owned(),
                    "file:/etc/app/*".to_owned(),
                ],
            }],
            kev_symbol_map: vec![KevSymbolEntry {
                purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
                entry_symbols: vec!["SSL_do_handshake".to_owned()],
            }],
            symbol_digest_map_oci: None,
        }
    }

    fn sample_bundle() -> BuildTrustBundleStatement {
        let mut digest = BTreeMap::new();
        digest.insert(
            "sha256".to_owned(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned(),
        );
        BuildTrustBundleStatement {
            statement_type: IN_TOTO_STATEMENT_V1.to_owned(),
            predicate_type: BUILD_TRUST_BUNDLE_PREDICATE_V1.to_owned(),
            subject: vec![Subject {
                name: "oci://registry.acme/payments-api:v4.12.0".to_owned(),
                digest,
            }],
            predicate: BuildTrustBundlePredicate {
                cognitive_slsa: CognitiveSlsa {
                    plane_a_diff_digest: "blake3:00".to_owned(),
                    context_lock_root: "blake3:00".to_owned(),
                    tr39_prompt_digest: "blake3:00".to_owned(),
                    pkggate_lock_digest: "blake3:00".to_owned(),
                    allowed_model_digests: vec![],
                    plane_b_builder_id: "https://ironforge.dev/plane-b".to_owned(),
                },
                caplock_handoff: CaplockHandoff {
                    pinned_mcp_manifests: BTreeMap::new(),
                    tier0_ebdp_sinks: vec![],
                    intentseal_refs: vec![],
                },
                bulkhead_handoff: sample_handoff(),
                proof_lock: None,
                eu_cra_2027_dossier: EuCra2027Dossier {
                    regulation: "EU-2024-2847".to_owned(),
                    sbom_ref: "cyclonedx-1.6://blake3:00".to_owned(),
                    aibom_ref: "spdx-3.0-ai://blake3:00".to_owned(),
                    continuous_boundary_delta: "MONOTONIC_ZERO_UNRATIFIED_EXPANSION".to_owned(),
                    rekor_uuid: "00".to_owned(),
                },
            },
        }
    }

    #[test]
    fn graph_guardrails_match_spec() {
        assert_eq!(DEFAULT_ARENA_MAX_MB, 80);
        assert_eq!(DEFAULT_RINGBUF_BACKPRESSURE_PCT, 70);
    }

    #[test]
    fn causal_dag_actplane_taint_propagation_and_hard_context_split() {
        let mut graph = CausalGraph::default();
        graph.apply_bundle_handoff(&sample_handoff());

        // 1. Root agent receives untrusted web payload (I = UNTRUSTED)
        let e1 = CausalEdge {
            ts_ns: 1_000_000_000,
            cgroup_id: 100,
            pid_tgid: pid_tgid(200),
            parent_pid_tgid: pid_tgid(100),
            obj_id: 0,
            lineage_epoch: 0x0194_b8f2_7c41_7e20,
            taint_c: 0,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Fork.as_u8(),
            flags: 0,
            lineage_flags: 0xb74b,
            _reserved: [0; 6],
        };
        let o1 = graph
            .ingest_edge_with_meta(
                &e1,
                &EdgeEnrichment {
                    parent_proc_path: Some("/app/payments-api".to_owned()),
                    proc_path: Some("/usr/bin/python3".to_owned()),
                    ..Default::default()
                },
            )
            .expect("fork");
        assert!(!o1.taint_violation);
        assert!(o1.ancestor_pinned);

        // 2. Child process execs helper (tries to pass taint_i = 0, but ActPlane preserves UNTRUSTED)
        let e2 = CausalEdge {
            ts_ns: 1_001_000_000,
            cgroup_id: 100,
            pid_tgid: pid_tgid(201),
            parent_pid_tgid: pid_tgid(200),
            obj_id: 0,
            lineage_epoch: 0,
            taint_c: 0,
            taint_i: 0,
            op_code: CausalOpCode::Exec.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let o2 = graph
            .ingest_edge_with_meta(
                &e2,
                &EdgeEnrichment {
                    proc_path: Some("/bin/sh".to_owned()),
                    ..Default::default()
                },
            )
            .expect("exec");
        assert_eq!(o2.taint_i & TAINT_I_UNTRUSTED, TAINT_I_UNTRUSTED);
        assert_eq!(
            graph.node(o2.dst_node).expect("child").lineage_epoch,
            0x0194_b8f2_7c41_7e20
        );

        // 3. Descendant reads AWS IAM credentials (C = IAM_CREDS) -> Hard Context Split VIOLATION!
        let e3 = CausalEdge {
            ts_ns: 1_002_000_000,
            cgroup_id: 100,
            pid_tgid: pid_tgid(201),
            parent_pid_tgid: pid_tgid(200),
            obj_id: 777,
            lineage_epoch: 0x0194_b8f2_7c41_7e20,
            taint_c: TAINT_C_IAM_CREDS,
            taint_i: 0,
            op_code: CausalOpCode::Connect.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let o3 = graph
            .ingest_edge_with_meta(
                &e3,
                &EdgeEnrichment {
                    sink_uri: Some("http://169.254.169.254/latest/meta-data/".to_owned()),
                    ..Default::default()
                },
            )
            .expect("imds connect");
        assert!(o3.taint_violation);
        assert_eq!(o3.taint_i & TAINT_I_VIOLATION, TAINT_I_VIOLATION);
        assert!(graph.node(o3.dst_node).expect("imds").is_protected_sink);
        assert!(graph.has_path(o1.src_node, o3.dst_node));
        assert!(graph.ancestors_of(o3.dst_node).contains(&o1.src_node));

        // 4. Shared immutable pool keeps w = infinity and does NOT suffer global label creep (RT-8)
        let e4 = CausalEdge {
            ts_ns: 1_003_000_000,
            cgroup_id: 100,
            pid_tgid: pid_tgid(201),
            parent_pid_tgid: pid_tgid(200),
            obj_id: 888,
            lineage_epoch: 0x0194_b8f2_7c41_7e20,
            taint_c: TAINT_C_PII,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Connect.as_u8(),
            flags: CausalEdgeFlags::SHARED_DAEMON.bits(),
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let o4 = graph
            .ingest_edge_with_meta(
                &e4,
                &EdgeEnrichment {
                    sink_uri: Some("tcp://postgres-ledger:5432".to_owned()),
                    ..Default::default()
                },
            )
            .expect("immutable pool");
        let pool_edge = graph.edge(o4.edge_id).expect("edge");
        assert!(pool_edge.is_immutable_pool);
        assert!(pool_edge.weight.is_infinite());
        // Immutable pool node itself stays untainted (prevents cross-tenant label creep)
        assert_eq!(graph.node(o4.dst_node).expect("pool").taint_c, 0);

        // Extract causal subgraph preserving root PID and lineage epoch
        let subgraph = graph.extract_subgraph(&[o3.dst_node], "spiffe://acme.prod/ns/sec/sa/bh-01");
        assert!(subgraph.root_pids.contains(&100));
        assert!(subgraph
            .lineage_epochs
            .contains(&"0194b8f27c417e20".to_owned()));
        assert!(subgraph.ancestor_pinned_count >= 1);
    }

    #[test]
    fn backpressure_70pct_throttles_flooder_while_pinning_ancestors_and_sparing_innocent_cgroup() {
        let mut bp = BackpressureController::new(BackpressureConfig {
            watermark_pct: 70,
            critical_watermark_pct: 90,
            per_cgroup_burst_limit: 4,
            window_ns: 100_000_000,
            flood_alert_threshold: 10,
            ..BackpressureConfig::default()
        });

        // Ringbuf hits 75% fill (> 70% watermark)
        let fill = bp.update_ringbuf_fill(750, 1000);
        assert_eq!(fill, 75);
        assert!(bp.is_above_watermark(999));

        // Noisy cgroup 999 floods non-pinned benign OPEN events
        let mut throttled_seen = 0u64;
        let mut flood_alert_seen = false;
        for i in 0..20u64 {
            let noisy = CausalEdge {
                ts_ns: 10_000 + i * 1_000,
                cgroup_id: 999,
                pid_tgid: pid_tgid(5000),
                parent_pid_tgid: pid_tgid(4999),
                obj_id: i + 1,
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: TAINT_I_SIGNED,
                op_code: CausalOpCode::Open.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            match bp.evaluate(&noisy) {
                BackpressureDecision::Accept => {}
                BackpressureDecision::Throttle { cgroup_id, .. } => {
                    assert_eq!(cgroup_id, 999);
                    throttled_seen += 1;
                }
                BackpressureDecision::ThrottleAndAlertFlood { cgroup_id, .. } => {
                    assert_eq!(cgroup_id, 999);
                    throttled_seen += 1;
                    flood_alert_seen = true;
                }
                BackpressureDecision::AcceptPinnedAncestor => panic!("benign open shouldn't pin"),
            }
        }
        assert_eq!(throttled_seen, 16); // 4 admitted in burst, 16 throttled
        assert!(flood_alert_seen);
        assert!(bp.throttled_cgroups().contains(&999));

        // Even while cgroup 999 is flooded & throttled at 75%, a causal EXEC / MEMFD / CANARY
        // root edge from cgroup 999 MUST bypass throttling via AcceptPinnedAncestor!
        let critical_exec = CausalEdge {
            ts_ns: 50_000,
            cgroup_id: 999,
            pid_tgid: pid_tgid(5001),
            parent_pid_tgid: pid_tgid(5000),
            obj_id: 0,
            lineage_epoch: 0x0194_b8f2_7c41_7e20,
            taint_c: 0,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Exec.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        assert_eq!(
            bp.evaluate(&critical_exec),
            BackpressureDecision::AcceptPinnedAncestor
        );

        // Innocent low-rate cgroup 42 is NOT starved by cgroup 999's flood
        let innocent = CausalEdge {
            ts_ns: 55_000,
            cgroup_id: 42,
            pid_tgid: pid_tgid(1200),
            parent_pid_tgid: pid_tgid(1),
            obj_id: 1,
            lineage_epoch: 0,
            taint_c: 0,
            taint_i: TAINT_I_SIGNED,
            op_code: CausalOpCode::Open.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        assert_eq!(bp.evaluate(&innocent), BackpressureDecision::Accept);
        assert!(!bp.throttled_cgroups().contains(&42));
    }

    #[test]
    fn arena_eviction_never_evicts_pinned_ancestors_with_living_descendants() {
        let mut graph = CausalGraph::new(GraphConfig {
            max_arena_bytes: 16 * 256, // tight budget to force eviction
            max_nodes: 12,
            evict_batch_size: 4,
            default_edge_weight: 1.0,
        });

        // Root untrusted process pinned by living child
        let root_fork = CausalEdge {
            ts_ns: 1_000,
            cgroup_id: 1,
            pid_tgid: pid_tgid(20),
            parent_pid_tgid: pid_tgid(10),
            obj_id: 0,
            lineage_epoch: 0xABCD,
            taint_c: 0,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Fork.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let root_out = graph.ingest_edge(&root_fork).expect("root fork");

        // Flood benign unpinned file opens from a separate benign process
        for i in 1..=30u64 {
            let benign = CausalEdge {
                ts_ns: 2_000 + i * 100,
                cgroup_id: 2,
                pid_tgid: pid_tgid(1000 + i as u32),
                parent_pid_tgid: 0,
                obj_id: i,
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: TAINT_I_ROOT,
                op_code: CausalOpCode::Open.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            graph.ingest_edge(&benign).expect("benign open");
        }

        // Eviction occurred, yet the pinned root and its descendant are STILL intact!
        assert!(graph.stats().evicted_node_count > 0);
        assert!(graph.node(root_out.src_node).is_some());
        assert!(graph.node(root_out.dst_node).is_some());
        assert!(graph.process_node(pid_tgid(10)).is_some());
    }

    #[test]
    fn siem_compressor_achieves_high_compression_while_preserving_anomalies() {
        let sk = SigningKey::from_bytes(&[0x44; 32]);
        let vk = sk.verifying_key();
        let mut comp = SiemCompressor::new("spiffe://acme.prod/ns/sec/sa/bulkhead-node-07");

        // Stream 1,000 repetitive benign baseline edges across 5 common endpoints
        for i in 0..1_000u64 {
            let sink = format!("tls://postgres-ledger:543{}", i % 5);
            let edge = CausalEdge {
                ts_ns: (1_798_234_800_000 + i) * 1_000_000,
                cgroup_id: 10,
                pid_tgid: pid_tgid(300),
                parent_pid_tgid: pid_tgid(1),
                obj_id: i % 5,
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: TAINT_I_SIGNED,
                op_code: CausalOpCode::Tls.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            comp.record_edge(
                &edge,
                "/app/payments-api",
                "SOCKET",
                &sink,
                Some(true),
                false,
            );
        }

        // Plus 2 high-signal anomalous events (MUST be preserved 100%)
        let anomaly = CausalEdge {
            ts_ns: 1_798_234_805_000 * 1_000_000,
            cgroup_id: 10,
            pid_tgid: pid_tgid(300),
            parent_pid_tgid: pid_tgid(1),
            obj_id: 9999,
            lineage_epoch: 0x0194_b8f2_7c41_7e20,
            taint_c: TAINT_C_IAM_CREDS,
            taint_i: TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
            op_code: CausalOpCode::Connect.as_u8(),
            flags: CausalEdgeFlags::ANON_EXEC.bits(),
            lineage_flags: 0xb74b,
            _reserved: [0; 6],
        };
        comp.record_edge(
            &anomaly,
            "/app/payments-api",
            "SINK",
            "http://169.254.169.254/latest/meta-data/",
            Some(false),
            true,
        );

        let (subgraph, metrics) = comp.flush_subgraph(Some(&sk)).expect("flush subgraph");
        subgraph.verify(&vk).expect("signed subgraph verifies");

        assert_eq!(metrics.raw_events_ingested, 1_001);
        assert_eq!(metrics.compressed_edges_emitted, 6); // 5 collapsed benign + 1 anomaly
        assert_eq!(metrics.high_signal_edges_preserved, 1);
        assert_eq!(metrics.ancestor_pinned_preserved, 1);
        assert!(
            metrics.event_reduction_ratio >= 0.80,
            "expected >= 80% event compression, got {}",
            metrics.event_reduction_ratio
        );
        assert!(
            metrics.estimated_siem_savings_pct >= 80.0,
            "expected >= 80% byte SIEM savings, got {}%",
            metrics.estimated_siem_savings_pct
        );
    }

    #[test]
    fn expected_edge_matcher_classifies_baseline_pools_anomalies_and_exports_dsse() {
        let sk = SigningKey::from_bytes(&[0x44; 32]);
        let vk = sk.verifying_key();
        let mut matcher = ExpectedEdgeMatcher::new("spiffe://acme.prod/ns/sec/sa/bulkhead-node-07");
        matcher.load_bundle(&sample_bundle());

        assert!(matcher.is_trusted_elf_build_id("4e9a11223344556677889900aabbccddeeff00f1"));
        assert!(!matcher.is_trusted_elf_build_id("deadbeef"));
        assert_eq!(
            matcher.kev_symbols_for_purl("pkg:deb/debian/openssl@3.0.11"),
            Some(&["SSL_do_handshake".to_owned()][..])
        );

        // 1. Expected baseline match (including wildcard prefix `file:/etc/app/*`)
        let (cls1, obs1) = matcher.record_observation(&ObservationInput {
            trace_id: "0194b8f27c417e200000000b0009b74b",
            observed_at_ms: 1_798_234_810_000,
            source_proc: "/app/payments-api",
            source_elf_build_id: Some("4e9a11223344556677889900aabbccddeeff00f1"),
            source_entry_hint: Some("load_cfg"),
            sink_uri: "file:/etc/app/cfg.yaml",
            sink_kind: ObservedSinkKind::FileRead,
            lineage_hex: None,
            taint_c: 0,
            taint_i: TAINT_I_SIGNED,
            is_anon_exec: false,
            reproducer_ref: None,
        });
        assert!(matches!(cls1, EdgeClassification::ExpectedBaseline { .. }));
        assert!(obs1.matches_bundle_baseline);

        // 2. Shared immutable pool classification
        let cls_pool = matcher.classify(
            "/app/payments-api",
            Some("4e9a11223344556677889900aabbccddeeff00f1"),
            "tcp://postgres-ledger:5432",
            0,
            TAINT_I_SIGNED,
            false,
        );
        assert!(cls_pool.is_immutable_pool());

        // 3. Unexpected anomalous egress
        let (cls_anom, obs_anom) = matcher.record_observation(&ObservationInput {
            trace_id: "0194b8f27c417e200000000b0009b74b",
            observed_at_ms: 1_798_234_812_000,
            source_proc: "/app/payments-api",
            source_elf_build_id: Some("4e9a11223344556677889900aabbccddeeff00f1"),
            source_entry_hint: Some("POST /v2/refund"),
            sink_uri: "tls://evil-c2.example:443",
            sink_kind: ObservedSinkKind::NetworkTls,
            lineage_hex: Some("0194b8f27c417e200000000b0009b74b"),
            taint_c: TAINT_C_IAM_CREDS,
            taint_i: TAINT_I_UNTRUSTED,
            is_anon_exec: false,
            reproducer_ref: Some("cra://repro-42"),
        });
        assert!(matches!(
            cls_anom,
            EdgeClassification::UnexpectedAnomalous {
                reason: AnomalyReason::TaintViolation
            }
        ));
        assert!(!obs_anom.matches_bundle_baseline);

        // Export unexpected-only NDJSON & DSSE back to IRONFORGE
        let ndjson = matcher.export_ndjson(true).expect("ndjson");
        let parsed = decode_observed_edges_ndjson(&ndjson).expect("decode");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].sink_uri, "tls://evil-c2.example:443");

        let dsse = matcher
            .export_dsse(&sk, 1_798_234_813_000, true)
            .expect("dsse");
        let verified = verify_observed_edges_dsse(&dsse, &vk).expect("verify dsse");
        assert_eq!(verified.predicate.observed_edges.len(), 1);
        assert_eq!(
            verified.predicate.observed_edges[0].sink_uri,
            "tls://evil-c2.example:443"
        );

        // Additional anomaly classifications: untrusted ELF build ID, anonymous exec,
        // unregistered process, and unexpected sink
        assert!(matches!(
            matcher.classify(
                "/app/payments-api",
                Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
                "file:/etc/app/cfg.yaml",
                0,
                TAINT_I_SIGNED,
                false,
            ),
            EdgeClassification::UnexpectedAnomalous {
                reason: AnomalyReason::UntrustedElfBuildId { .. }
            }
        ));
        assert!(matches!(
            matcher.classify(
                "/app/payments-api",
                Some("4e9a11223344556677889900aabbccddeeff00f1"),
                "memfd:payload",
                0,
                TAINT_I_SIGNED,
                true,
            ),
            EdgeClassification::UnexpectedAnomalous {
                reason: AnomalyReason::AnonymousExecution
            }
        ));
        assert!(matches!(
            matcher.classify(
                "/tmp/rogue-bin",
                Some("4e9a11223344556677889900aabbccddeeff00f1"),
                "tls://postgres-ledger:5432",
                0,
                TAINT_I_SIGNED,
                false,
            ),
            EdgeClassification::UnexpectedAnomalous {
                reason: AnomalyReason::UnregisteredProcess { .. }
            }
        ));
        assert!(matches!(
            matcher.classify(
                "/app/payments-api",
                Some("4e9a11223344556677889900aabbccddeeff00f1"),
                "tls://exfil.attacker:8443",
                0,
                TAINT_I_SIGNED,
                false,
            ),
            EdgeClassification::UnexpectedAnomalous {
                reason: AnomalyReason::UnexpectedSink { .. }
            }
        ));
    }

    #[test]
    fn graph_ingest_with_backpressure_and_compress_graph_integration() {
        let sk = SigningKey::from_bytes(&[0x44; 32]);
        let vk = sk.verifying_key();
        let mut graph = CausalGraph::default();
        let mut bp = BackpressureController::new(BackpressureConfig {
            watermark_pct: 70,
            critical_watermark_pct: 90,
            per_cgroup_burst_limit: 2,
            window_ns: 100_000_000,
            flood_alert_threshold: 5,
            ..BackpressureConfig::default()
        });
        bp.set_global_fill_pct(80);

        // 1. Pinned fork edge passes even at 80% fill
        let fork = CausalEdge {
            ts_ns: 10_000_000,
            cgroup_id: 77,
            pid_tgid: pid_tgid(200),
            parent_pid_tgid: pid_tgid(100),
            obj_id: 0,
            lineage_epoch: 0x1122_3344_5566_7788,
            taint_c: 0,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Fork.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let (dec, out) = graph
            .ingest_with_backpressure(&fork, &EdgeEnrichment::default(), &mut bp)
            .expect("fork ingest");
        assert_eq!(dec, BackpressureDecision::AcceptPinnedAncestor);
        assert!(out.is_some());

        // 2. Repetitive benign opens on an unpinned cgroup get throttled past burst limit
        let mut throttled = 0;
        for i in 0..8u64 {
            let open = CausalEdge {
                ts_ns: 20_000_000 + i * 1_000,
                cgroup_id: 88,
                pid_tgid: pid_tgid(900),
                parent_pid_tgid: pid_tgid(1),
                obj_id: 500,
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: TAINT_I_SIGNED,
                op_code: CausalOpCode::Open.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            let (d, _) = graph
                .ingest_with_backpressure(&open, &EdgeEnrichment::default(), &mut bp)
                .expect("open ingest");
            if d.is_throttled() {
                throttled += 1;
            }
        }
        assert_eq!(throttled, 6);

        // 3. Process exit decrements ancestor refcount cleanly
        assert_eq!(
            graph
                .process_node(pid_tgid(100))
                .expect("parent")
                .active_descendants,
            1
        );
        graph.mark_process_exited(pid_tgid(200));
        assert_eq!(
            graph
                .process_node(pid_tgid(100))
                .expect("parent")
                .active_descendants,
            0
        );
        assert!(!graph.process_node(pid_tgid(200)).expect("child").alive);

        // 4. Epoch & cgroup queries + full-graph SIEM compression
        assert!(!graph.nodes_for_epoch(0x1122_3344_5566_7788).is_empty());
        assert!(!graph.nodes_for_cgroup(77).is_empty());
        let (sg, metrics) =
            SiemCompressor::compress_graph(&graph, "spiffe://acme.prod/ns/sec/sa/bh-07", Some(&sk))
                .expect("compress_graph");
        sg.verify(&vk).expect("verify compressed graph");
        assert!(metrics.raw_events_ingested >= 3);
    }

    #[test]
    fn exec_label_change_from_immutable_pool_to_shell_clears_immutability_and_propagates_taint() {
        let mut graph = CausalGraph::new(GraphConfig::default());
        graph.add_immutable_pool("/opt/pool-worker");

        let p = pid_tgid(4200);
        let parent = pid_tgid(4100);
        let attack_epoch = 0x0194_b8f2_7c41_7e20_u64;

        // 1. Process P initially execs an immutable pool binary -> marked immutable (`w = ∞`).
        let pool_exec = CausalEdge {
            ts_ns: 1_000_000,
            cgroup_id: 50,
            pid_tgid: p,
            parent_pid_tgid: parent,
            obj_id: 0,
            lineage_epoch: 0,
            taint_c: 0,
            taint_i: TAINT_I_SIGNED,
            op_code: CausalOpCode::Exec.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let out1 = graph
            .ingest_edge_with_meta(
                &pool_exec,
                &EdgeEnrichment {
                    parent_proc_path: Some("/usr/sbin/supervisor".to_owned()),
                    proc_path: Some("/opt/pool-worker".to_owned()),
                    ..Default::default()
                },
            )
            .expect("pool exec");
        assert!(
            graph
                .node(out1.dst_node)
                .expect("dst1")
                .is_immutable_pool_node
        );
        assert!(graph.edge(out1.edge_id).expect("edge1").is_immutable_pool);
        assert!(graph
            .edge(out1.edge_id)
            .expect("edge1")
            .weight
            .is_infinite());

        // 2. Process P subsequently execs `/bin/sh` with PII + UNTRUSTED + attack epoch:
        //    MUST NOT inherit stale `is_immutable_pool = true`, MUST get finite weight,
        //    MUST propagate taint & epoch onto `/bin/sh`!
        let shell_exec = CausalEdge {
            ts_ns: 2_000_000,
            cgroup_id: 50,
            pid_tgid: p,
            parent_pid_tgid: parent,
            obj_id: 0,
            lineage_epoch: attack_epoch,
            taint_c: TAINT_C_PII,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Exec.as_u8(),
            flags: 0,
            lineage_flags: 0xb74b,
            _reserved: [0; 6],
        };
        let out2 = graph
            .ingest_edge_with_meta(
                &shell_exec,
                &EdgeEnrichment {
                    proc_path: Some("/bin/sh".to_owned()),
                    ..Default::default()
                },
            )
            .expect("shell exec");

        let dst2 = graph.node(out2.dst_node).expect("dst2");
        let edge2 = graph.edge(out2.edge_id).expect("edge2");
        assert_eq!(dst2.label, "/bin/sh");
        assert!(
            !dst2.is_immutable_pool_node,
            "exec into /bin/sh must clear cached is_immutable_pool_node"
        );
        assert!(
            !edge2.is_immutable_pool,
            "exec edge into /bin/sh must NOT inherit stale is_immutable_pool"
        );
        assert!(
            edge2.weight.is_finite(),
            "exec edge into /bin/sh must be cuttable by Airlock Dinic"
        );
        assert_ne!(
            dst2.taint_c & TAINT_C_PII,
            0,
            "PII taint must propagate to /bin/sh"
        );
        assert_ne!(
            dst2.taint_i & TAINT_I_UNTRUSTED,
            0,
            "UNTRUSTED integrity taint must propagate to /bin/sh"
        );
        assert_ne!(
            dst2.taint_i & bulkhead_protocol::TAINT_I_VIOLATION,
            0,
            "Hard Context Split violation must be recorded on /bin/sh"
        );
        assert_eq!(dst2.lineage_epoch, attack_epoch);
        assert!(
            graph.nodes_for_epoch(attack_epoch).contains(&out2.dst_node),
            "/bin/sh must be indexed under attack_epoch"
        );
    }
}
