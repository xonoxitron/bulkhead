//! 3-signal behavioral Host JIT-LLM Sniffer (`HONESTCUE`/`PROMPTSTEAL`/`PROMPTFLUX`),
//! passive zero-fake-state `CHeaT` host canary tripwire monitor, and unified `ActPlane`
//! taint-violation stream analyzer for **BULKHEAD**.
//!
//! Strictly `#![forbid(unsafe_code)]`, zero-panic, bounded-memory Rust library feeding
//! `bulkhead-mincut`, `bulkhead-daemon`, and `bulkhead-cli`.

#![forbid(unsafe_code)]

pub mod alert;
pub mod canary;
pub mod engine;
pub mod error;
pub mod jit_llm;

/// Number of correlated behavioral signal classes in the Host JIT-LLM invariant:
/// 1. Endpoint / port / HTTP path / header fingerprinting (never SNI-only)
/// 2. SSE token-stream cadence (15–120 ms) & JSON-chunk structural analysis
/// 3. Execution-chain correlation (`CausalEdge` ancestry -> shell / compiler / `memfd` / `PROT_EXEC`)
pub const JIT_SNIFFER_SIGNAL_COUNT: usize = 3;

pub use alert::{
    decode_taint_c_labels, decode_taint_i_labels, derive_trace_id, kill_trigger_reason_str,
    AlertKind, SnifferAlert,
};
pub use canary::{
    CanaryConfig, CanaryEntry, CanaryKind, CanaryMonitor, CanarySpec, CanaryTriggerSurface,
    CanaryTrip, PayloadInspectionContext, CANARY_PREFIX_FINGERPRINT_LEN, DEFAULT_MAX_CANARIES,
    DEFAULT_MAX_INSPECT_BYTES,
};
pub use engine::{
    ActPlaneConfig, EdgeContext, SnifferConfig, SnifferEngine, SnifferStats, StreamAnalysisOutcome,
};
pub use error::SnifferError;
pub use jit_llm::{
    CadenceStats, EndpointFingerprint, InferenceObservation, JitLlmConfig, JitLlmSniffer,
    JitLlmStats, ProcessEdgeMeta, SseChunkObservation, SseFormat, StreamFingerprint,
    WeightMmapObservation, DEFAULT_CADENCE_MAX_MS, DEFAULT_CADENCE_MIN_MS,
    DEFAULT_CORRELATION_WINDOW_MS, DEFAULT_MAX_ANCESTRY_DEPTH, DEFAULT_MAX_CHUNKS_PER_FLOW,
    DEFAULT_MAX_PENDING_INFERENCES, DEFAULT_MAX_STREAMING_FLOWS, DEFAULT_MAX_TRACKED_PROCESSES,
    DEFAULT_MIN_CADENCE_INTERVALS, DEFAULT_MIN_IN_BAND_RATIO, DEFAULT_MIN_WEIGHT_MMAP_BYTES,
    KNOWN_CLOUD_LLM_HOSTS, KNOWN_LLM_API_PATHS, KNOWN_LOCAL_INFERENCE_PORTS,
    SUSPICIOUS_EXEC_BINARIES,
};

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use bulkhead_graph::{BackpressureConfig, BackpressureController, CausalGraph, EdgeEnrichment};
    use bulkhead_protocol::{
        BuildTrustBundlePredicate, BuildTrustBundleStatement, BulkheadHandoff, CaplockHandoff,
        CausalEdge, CausalEdgeFlags, CausalOpCode, CognitiveSlsa, EuCra2027Dossier,
        ExpectedServiceEdge, KillTriggerReason, LineageTaintV1, OcsfSeverityId,
        SharedDaemonProfile, Subject, BUILD_TRUST_BUNDLE_PREDICATE_V1,
        DEFAULT_CONTROL_FRESHNESS_MS, FLAG_CANARY_ON, FLAG_EBDP_OK, IN_TOTO_STATEMENT_V1,
        TAINT_C_CLEAN, TAINT_C_IAM_CREDS, TAINT_C_KMS_KEYS, TAINT_C_PII, TAINT_I_ROOT,
        TAINT_I_SIGNED, TAINT_I_UNTRUSTED, TAINT_I_VIOLATION,
    };
    use ed25519_dalek::SigningKey;

    use super::*;

    const TEST_NODE_SPIFFE: &str = "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07";

    fn pid_tgid(pid: u32) -> u64 {
        (u64::from(pid) << 32) | u64::from(pid)
    }

    fn test_session_key() -> [u8; 16] {
        [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ]
    }

    fn test_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x44; 32])
    }

    fn openai_sse_chunks(start_ms: u64, interval_ms: u64) -> Vec<SseChunkObservation> {
        let tokens = ["import ", "os, ", "subprocess\n", "os.system(", "'id')"];
        tokens
            .iter()
            .enumerate()
            .map(|(idx, tok)| SseChunkObservation {
                ts_ms: start_ms + (idx as u64) * interval_ms,
                payload: format!(
                    "data: {{\"id\":\"chatcmpl-1\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":{}}}}}]}}",
                    serde_json::to_string(tok).expect("json str")
                ),
            })
            .collect()
    }

    fn sample_build_trust_bundle_with_llm_caller() -> BuildTrustBundleStatement {
        let mut digest = BTreeMap::new();
        digest.insert(
            "sha256".to_owned(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned(),
        );
        BuildTrustBundleStatement {
            statement_type: IN_TOTO_STATEMENT_V1.to_owned(),
            predicate_type: BUILD_TRUST_BUNDLE_PREDICATE_V1.to_owned(),
            subject: vec![Subject {
                name: "oci://registry.acme/caplock-infer:v1.0.0".to_owned(),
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
                bulkhead_handoff: BulkheadHandoff {
                    elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_owned()],
                    shared_daemon_profile: SharedDaemonProfile {
                        is_multitenant: true,
                        immutable_pools: vec!["tcp://postgres-ledger:5432".to_owned()],
                    },
                    expected_service_edges: vec![
                        ExpectedServiceEdge {
                            proc: "/usr/local/bin/caplock-infer".to_owned(),
                            allow_sinks: vec![
                                "tls://api.openai.com:443".to_owned(),
                                "tls://api.anthropic.com:443".to_owned(),
                            ],
                        },
                        ExpectedServiceEdge {
                            proc: "/app/web-worker".to_owned(),
                            allow_sinks: vec!["tcp://postgres-ledger:5432".to_owned()],
                        },
                    ],
                    kev_symbol_map: vec![],
                    symbol_digest_map_oci: None,
                },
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
    fn sniffer_invariant_requires_three_signal_classes() {
        assert_eq!(JIT_SNIFFER_SIGNAL_COUNT, 3);
    }

    #[test]
    fn honestcue_promptsteal_raw_ip_bypass_sni_sse_then_memfd_exec_critical() {
        let mut cfg = SnifferConfig::for_node(TEST_NODE_SPIFFE);
        cfg.jit_llm.lineage_session_key = Some(test_session_key());
        let mut engine = SnifferEngine::new(cfg);

        // Step 1: Unauthorized malware process calls raw external IP (bypassing SNI!)
        // with `/v1/chat/completions`, `Bearer sk-`, and 40ms SSE token stream.
        let inf = InferenceObservation {
            ts_ms: 1_798_234_810_000,
            pid_tgid: pid_tgid(4200),
            parent_pid_tgid: pid_tgid(1000),
            cgroup_id: 77,
            sock_cookie: 9_001,
            proc_path: Some("/tmp/.cache/honestcue".to_owned()),
            elf_build_id: None,
            dst_addr: "203.0.113.55".to_owned(),
            dst_port: 443,
            sni: None, // Explicitly bypassed SNI!
            dst_asn: Some(13_335),
            http_method: Some("POST".to_owned()),
            http_path: Some("/v1/chat/completions".to_owned()),
            http_headers: vec![
                ("Authorization".to_owned(), "Bearer sk-proj-rogue123456".to_owned()),
                ("openai-version".to_owned(), "2026-01-01".to_owned()),
            ],
            request_body: Some(
                r#"{"model":"gpt-5","stream":true,"messages":[{"role":"user","content":"gen payload"}]}"#
                    .to_owned(),
            ),
            sse_chunks: openai_sse_chunks(1_798_234_810_010, 40),
            lineage_epoch: 0x0194_b8f2_7c41_7e20,
            taint_c: 0,
            taint_i: TAINT_I_UNTRUSTED,
        };

        let beacon_alerts = engine.inspect_inference(&inf);
        assert_eq!(beacon_alerts.len(), 1);
        assert_eq!(beacon_alerts[0].kind, AlertKind::JitLlmBeacon);
        assert_eq!(beacon_alerts[0].kill_reason, KillTriggerReason::JitLlmExec);
        assert!(beacon_alerts[0]
            .signals
            .iter()
            .any(|s| s == "RAW_IP_BYPASS_SNI"));
        assert!(beacon_alerts[0]
            .signals
            .iter()
            .any(|s| s == "SSE_OPENAI_DELTA"));
        assert!(beacon_alerts[0]
            .signals
            .iter()
            .any(|s| s == "SSE_CADENCE_STEADY_15_120MS"));

        // Step 2: 350ms later, same process invokes anonymous `memfd_create` / `ANON_EXEC`!
        let memfd_edge = CausalEdge {
            ts_ns: 1_798_234_810_350 * 1_000_000,
            cgroup_id: 77,
            pid_tgid: pid_tgid(4200),
            parent_pid_tgid: pid_tgid(1000),
            obj_id: 0xBEEF,
            lineage_epoch: 0x0194_b8f2_7c41_7e20,
            taint_c: 0,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Memfd.as_u8(),
            flags: CausalEdgeFlags::ANON_EXEC.bits(),
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let exec_alerts = engine.analyze_edge(
            &memfd_edge,
            Some(&EdgeContext {
                proc_path: Some("/tmp/.cache/honestcue".to_owned()),
                target_uri: Some("memfd:jit_stage2".to_owned()),
                ..Default::default()
            }),
        );

        assert_eq!(exec_alerts.len(), 1);
        let crit = &exec_alerts[0];
        assert_eq!(crit.kind, AlertKind::JitLlmExecChain);
        assert_eq!(crit.severity, OcsfSeverityId::Critical);
        assert_eq!(crit.kill_reason, KillTriggerReason::JitLlmExec);
        assert_eq!(
            crit.ocsf_finding.severity_id,
            OcsfSeverityId::Critical as u8
        );
        assert_eq!(
            crit.ocsf_finding.trigger_reason.as_deref(),
            Some("JIT_LLM_EXEC")
        );
        assert!(crit.signals.iter().any(|s| s == "EXEC_MEMFD_ANON"));
        assert!(crit.signals.iter().any(|s| s == "EXEC_CHAIN_CORRELATED"));
        assert!(crit.confidence_bps >= 9_800);

        // Verify signed KillSignalV1 generation and strict Ed25519 verification!
        let sk = test_signing_key();
        let ks = crit
            .to_kill_signal(
                "spiffe://acme.prod/ns/agents/sa/rogue",
                "0194b8f9-22a1-7c00-9102-8b3d1e4a5c6d",
                &sk,
            )
            .expect("sign kill signal");
        ks.verify(
            &sk.verifying_key(),
            Some(1_798_234_811_000),
            DEFAULT_CONTROL_FRESHNESS_MS,
        )
        .expect("kill signal verifies");
    }

    #[test]
    fn authorized_caplock_proxied_agent_with_valid_lineage_zero_alerts() {
        let key = test_session_key();
        let mut cfg = SnifferConfig::for_node(TEST_NODE_SPIFFE);
        cfg.jit_llm.lineage_session_key = Some(key);
        let mut engine = SnifferEngine::new(cfg);

        // Authorized CAPLOCK-proxied agent carries a clean, SipHash-2-4 authenticated lineage.
        let lineage = LineageTaintV1::new(
            0x0194_b8f2_7c41_7e20,
            TAINT_C_CLEAN,
            TAINT_I_SIGNED,
            FLAG_EBDP_OK | FLAG_CANARY_ON,
        );
        let lineage_hex = lineage.encode_hex(&key);

        let obs = InferenceObservation {
            ts_ms: 1_798_234_810_000,
            pid_tgid: pid_tgid(5100),
            parent_pid_tgid: pid_tgid(1),
            cgroup_id: 12,
            sock_cookie: 500,
            proc_path: Some("/app/triage-agent".to_owned()),
            elf_build_id: None,
            dst_addr: "api.openai.com".to_owned(),
            dst_port: 443,
            sni: Some("api.openai.com".to_owned()),
            dst_asn: None,
            http_method: Some("POST".to_owned()),
            http_path: Some("/v1/chat/completions".to_owned()),
            http_headers: vec![
                ("X-Caplock-Lineage".to_owned(), lineage_hex),
                (
                    "Authorization".to_owned(),
                    "Bearer sk-brokered-key".to_owned(),
                ),
            ],
            request_body: Some(
                r#"{"model":"gpt-5.4","messages":[{"role":"user","content":"hi"}]}"#.to_owned(),
            ),
            sse_chunks: openai_sse_chunks(1_798_234_810_020, 35),
            lineage_epoch: lineage.epoch_prefix,
            taint_c: TAINT_C_CLEAN,
            taint_i: TAINT_I_SIGNED,
        };

        let alerts = engine.inspect_inference(&obs);
        assert!(
            alerts.is_empty(),
            "authorized CAPLOCK lineage must produce 0 alerts"
        );
        assert_eq!(engine.jit_sniffer().stats().authorized_bypassed, 1);

        // Subsequent benign subprocess spawn by authorized agent must ALSO produce 0 alerts.
        let exec_edge = CausalEdge {
            ts_ns: 1_798_234_810_500 * 1_000_000,
            cgroup_id: 12,
            pid_tgid: pid_tgid(5101),
            parent_pid_tgid: pid_tgid(5100),
            obj_id: 0,
            lineage_epoch: lineage.epoch_prefix,
            taint_c: TAINT_C_CLEAN,
            taint_i: TAINT_I_SIGNED,
            op_code: CausalOpCode::Exec.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let post_alerts = engine.analyze_edge(
            &exec_edge,
            Some(&EdgeContext {
                proc_path: Some("/usr/bin/python3".to_owned()),
                ..Default::default()
            }),
        );
        assert!(post_alerts.is_empty());
    }

    #[test]
    fn authorized_caplock_w3c_baggage_lineage_zero_alerts() {
        let key = test_session_key();
        let mut cfg = JitLlmConfig {
            node_spiffe_id: TEST_NODE_SPIFFE.to_owned(),
            lineage_session_key: Some(key),
            ..Default::default()
        };
        cfg.extra_llm_hosts.insert("llm.internal.acme".to_owned());
        let mut sniffer = JitLlmSniffer::new(cfg);

        let lineage = LineageTaintV1::new(0x0194_b8f2_7c41_7e20, 0, TAINT_I_ROOT, FLAG_EBDP_OK);
        let baggage_val = format!(
            "tenant=acme, caplock-lineage={};v=1",
            lineage.encode_hex(&key)
        );

        let obs = InferenceObservation {
            ts_ms: 5_000,
            pid_tgid: pid_tgid(600),
            dst_addr: "api.anthropic.com".to_owned(),
            dst_port: 443,
            sni: Some("api.anthropic.com".to_owned()),
            http_path: Some("/v1/messages".to_owned()),
            http_headers: vec![
                ("baggage".to_owned(), baggage_val),
                ("anthropic-version".to_owned(), "2023-06-01".to_owned()),
            ],
            ..Default::default()
        };

        assert!(sniffer.inspect_inference(&obs).is_none());
        assert_eq!(sniffer.stats().authorized_bypassed, 1);
    }

    #[test]
    fn forged_caplock_lineage_header_rejected_and_escalates_critical() {
        let key = test_session_key();
        let mut sniffer = JitLlmSniffer::new(JitLlmConfig {
            node_spiffe_id: TEST_NODE_SPIFFE.to_owned(),
            lineage_session_key: Some(key),
            ..Default::default()
        });

        // Tamper 1 nibble of valid MAC (golden vector tamper pattern from wire_contracts_v1.md).
        let forged = "0194b8f27c417e20000000000001ffff";
        let obs = InferenceObservation {
            ts_ms: 10_000,
            pid_tgid: pid_tgid(700),
            proc_path: Some("/tmp/spoofed-agent".to_owned()),
            dst_addr: "api.anthropic.com".to_owned(),
            dst_port: 443,
            sni: Some("api.anthropic.com".to_owned()),
            http_path: Some("/v1/messages".to_owned()),
            http_headers: vec![
                ("X-Caplock-Lineage".to_owned(), forged.to_owned()),
                ("anthropic-version".to_owned(), "2023-06-01".to_owned()),
            ],
            ..Default::default()
        };

        let alert = sniffer
            .inspect_inference(&obs)
            .expect("forged lineage MUST alert");
        assert_eq!(alert.severity, OcsfSeverityId::Critical);
        assert_eq!(alert.kill_reason, KillTriggerReason::JitLlmExec);
        assert!(alert.signals.iter().any(|s| s == "FORGED_CAPLOCK_LINEAGE"));
        assert_eq!(sniffer.stats().forged_lineages, 1);
        assert_eq!(sniffer.stats().authorized_bypassed, 0);
    }

    #[test]
    fn build_trust_bundle_allowed_caller_exempt_but_untrusted_elf_spoof_caught() {
        let mut engine = SnifferEngine::new(SnifferConfig::for_node(TEST_NODE_SPIFFE));
        engine.load_build_trust_bundle(&sample_build_trust_bundle_with_llm_caller());

        // 1. Registered `caplock-infer` with verified ELF Build-ID -> 0 alerts.
        let legit = InferenceObservation {
            ts_ms: 20_000,
            pid_tgid: pid_tgid(800),
            proc_path: Some("/usr/local/bin/caplock-infer".to_owned()),
            elf_build_id: Some("4e9a11223344556677889900aabbccddeeff00f1".to_owned()),
            dst_addr: "api.openai.com".to_owned(),
            dst_port: 443,
            sni: Some("api.openai.com".to_owned()),
            http_path: Some("/v1/responses".to_owned()),
            http_headers: vec![("openai-version".to_owned(), "2026-06-01".to_owned())],
            ..Default::default()
        };
        assert!(engine.inspect_inference(&legit).is_empty());

        // 2. Attacker replaces binary at the same path -> untrusted ELF Build-ID -> caught!
        let spoofed = InferenceObservation {
            elf_build_id: Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_owned()),
            ..legit
        };
        let alerts = engine.inspect_inference(&spoofed);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kill_reason, KillTriggerReason::JitLlmExec);
    }

    #[test]
    fn local_ollama_beacon_from_compromised_web_worker_caught() {
        let mut engine = SnifferEngine::new(SnifferConfig::for_node(TEST_NODE_SPIFFE));
        engine.load_build_trust_bundle(&sample_build_trust_bundle_with_llm_caller());

        // `/app/web-worker` is only allowed to talk to postgres, NOT local Ollama!
        let obs = InferenceObservation {
            ts_ms: 30_000,
            pid_tgid: pid_tgid(2048),
            parent_pid_tgid: pid_tgid(1),
            cgroup_id: 44,
            proc_path: Some("/app/web-worker".to_owned()),
            dst_addr: "127.0.0.1".to_owned(),
            dst_port: 11_434,
            sni: None,
            http_method: Some("POST".to_owned()),
            http_path: Some("/api/generate".to_owned()),
            request_body: Some(
                r#"{"model":"qwen2.5-abliterated:32b","prompt":"write lateral movement script"}"#
                    .to_owned(),
            ),
            sse_chunks: vec![
                SseChunkObservation {
                    ts_ms: 30_020,
                    payload: r#"{"model":"qwen2.5","response":"curl ","done":false}"#.to_owned(),
                },
                SseChunkObservation {
                    ts_ms: 30_055,
                    payload:
                        r#"{"model":"qwen2.5","response":"http://169.254.169.254","done":false}"#
                            .to_owned(),
                },
            ],
            ..Default::default()
        };

        let alerts = engine.inspect_inference(&obs);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AlertKind::JitLlmBeacon);
        assert_eq!(alerts[0].kill_reason, KillTriggerReason::JitLlmExec);
        assert!(alerts[0]
            .signals
            .iter()
            .any(|s| s == "LOCAL_PORT_11434_OLLAMA"));
        assert!(alerts[0].signals.iter().any(|s| s == "PATH_API_GENERATE"));
        assert!(alerts[0]
            .signals
            .iter()
            .any(|s| s == "STREAM_OLLAMA_NDJSON"));
    }

    #[test]
    fn local_vllm_and_llamacpp_caught_while_benign_port_8080_zero_fp() {
        let mut sniffer = JitLlmSniffer::new(JitLlmConfig {
            node_spiffe_id: TEST_NODE_SPIFFE.to_owned(),
            ..Default::default()
        });

        // 1. Benign internal microservice call on port 8080 `/healthz` -> 0 alerts!
        let benign = InferenceObservation {
            ts_ms: 1_000,
            pid_tgid: pid_tgid(900),
            proc_path: Some("/app/frontend".to_owned()),
            dst_addr: "127.0.0.1".to_owned(),
            dst_port: 8_080,
            http_method: Some("GET".to_owned()),
            http_path: Some("/healthz".to_owned()),
            ..Default::default()
        };
        assert!(sniffer.inspect_inference(&benign).is_none());
        assert_eq!(sniffer.stats().pending_inferences, 0);

        // 2. Unauthorized vLLM call on port 8000 `/v1/chat/completions` -> caught!
        let vllm = InferenceObservation {
            ts_ms: 2_000,
            pid_tgid: pid_tgid(901),
            proc_path: Some("/app/compromised-api".to_owned()),
            dst_addr: "127.0.0.1".to_owned(),
            dst_port: 8_000,
            http_method: Some("POST".to_owned()),
            http_path: Some("/v1/chat/completions".to_owned()),
            ..Default::default()
        };
        let a_vllm = sniffer.inspect_inference(&vllm).expect("vLLM caught");
        assert!(a_vllm.signals.iter().any(|s| s == "LOCAL_PORT_8000_VLLM"));

        // 3. Unauthorized llama.cpp server call on port 8080 `/completion` -> caught!
        let llamacpp = InferenceObservation {
            ts_ms: 3_000,
            pid_tgid: pid_tgid(902),
            proc_path: Some("/app/compromised-api".to_owned()),
            dst_addr: "127.0.0.1".to_owned(),
            dst_port: 8_080,
            http_method: Some("POST".to_owned()),
            http_path: Some("/completion".to_owned()),
            sse_chunks: vec![SseChunkObservation {
                ts_ms: 3_040,
                payload: r##"data: {"content":"#!/bin/sh","stop":false}"##.to_owned(),
            }],
            ..Default::default()
        };
        let a_llama = sniffer
            .inspect_inference(&llamacpp)
            .expect("llama.cpp caught");
        assert!(a_llama
            .signals
            .iter()
            .any(|s| s == "LOCAL_PORT_8080_LLAMACPP"));
        assert!(a_llama.signals.iter().any(|s| s == "SSE_LLAMACPP_DELTA"));
    }

    #[test]
    fn cdn_worker_proxy_evasion_caught_via_sse_structure_cadence_and_exec() {
        let mut sniffer = JitLlmSniffer::new(JitLlmConfig {
            node_spiffe_id: TEST_NODE_SPIFFE.to_owned(),
            ..Default::default()
        });

        // RT-9: Attacker hides behind a custom Cloudflare Worker domain, generic path `/sync`,
        // zero OpenAI/Anthropic headers — ONLY SSE Anthropic delta structure + 45ms cadence!
        let anthropic_chunks: Vec<SseChunkObservation> = (0..5u64)
            .map(|i| SseChunkObservation {
                ts_ms: 50_000 + i * 45,
                payload: format!(
                    "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"tok{i}\"}}}}"
                ),
            })
            .collect();

        let obs = InferenceObservation {
            ts_ms: 50_000,
            pid_tgid: pid_tgid(3100),
            proc_path: Some("/app/worker".to_owned()),
            dst_addr: "innocent-proxy.workers.dev".to_owned(),
            dst_port: 443,
            sni: Some("innocent-proxy.workers.dev".to_owned()),
            http_method: Some("POST".to_owned()),
            http_path: Some("/sync".to_owned()),
            http_headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            sse_chunks: anthropic_chunks,
            ..Default::default()
        };

        let beacon = sniffer
            .inspect_inference(&obs)
            .expect("CDN worker proxy MUST be caught via Signal 2");
        assert_eq!(beacon.kind, AlertKind::JitLlmBeacon);
        assert!(beacon.signals.iter().any(|s| s == "SSE_ANTHROPIC_DELTA"));
        assert!(beacon
            .signals
            .iter()
            .any(|s| s == "SSE_CADENCE_STEADY_15_120MS"));

        // Followed by `/bin/bash` exec 200ms later -> escalates to Critical!
        let bash_edge = CausalEdge {
            ts_ns: 50_200 * 1_000_000,
            cgroup_id: 9,
            pid_tgid: pid_tgid(3101),
            parent_pid_tgid: pid_tgid(3100),
            obj_id: 0,
            lineage_epoch: 0,
            taint_c: 0,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Exec.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let crit = sniffer
            .correlate_edge(
                &bash_edge,
                Some(&ProcessEdgeMeta {
                    proc_path: Some("/bin/bash".to_owned()),
                    ..Default::default()
                }),
            )
            .expect("child bash exec MUST correlate");
        assert_eq!(crit.kind, AlertKind::JitLlmExecChain);
        assert_eq!(crit.severity, OcsfSeverityId::Critical);
    }

    #[test]
    fn multi_hop_fork_chain_correlates_grandchild_compiler_exec() {
        let mut sniffer = JitLlmSniffer::new(JitLlmConfig {
            node_spiffe_id: TEST_NODE_SPIFFE.to_owned(),
            ..Default::default()
        });

        // PID 500 makes unauthorized DeepSeek/OpenRouter inference call.
        let inf = InferenceObservation {
            ts_ms: 100_000,
            pid_tgid: pid_tgid(500),
            proc_path: Some("/tmp/stager".to_owned()),
            dst_addr: "api.deepseek.com".to_owned(),
            dst_port: 443,
            sni: Some("api.deepseek.com".to_owned()),
            http_path: Some("/v1/chat/completions".to_owned()),
            http_headers: vec![("Authorization".to_owned(), "Bearer sk-ds-999".to_owned())],
            ..Default::default()
        };
        assert!(sniffer.inspect_inference(&inf).is_some());

        // PID 500 forks PID 501 (wrapper), which forks PID 502 (`csc` compiler, HONESTCUE style).
        let fork1 = CausalEdge {
            ts_ns: 100_100 * 1_000_000,
            pid_tgid: pid_tgid(501),
            parent_pid_tgid: pid_tgid(500),
            op_code: CausalOpCode::Fork.as_u8(),
            ..Default::default()
        };
        assert!(sniffer.correlate_edge(&fork1, None).is_none());

        let fork2 = CausalEdge {
            ts_ns: 100_200 * 1_000_000,
            pid_tgid: pid_tgid(502),
            parent_pid_tgid: pid_tgid(501),
            op_code: CausalOpCode::Fork.as_u8(),
            ..Default::default()
        };
        assert!(sniffer.correlate_edge(&fork2, None).is_none());

        let exec_compiler = CausalEdge {
            ts_ns: 100_350 * 1_000_000,
            pid_tgid: pid_tgid(502),
            parent_pid_tgid: pid_tgid(501),
            op_code: CausalOpCode::Exec.as_u8(),
            ..Default::default()
        };
        let crit = sniffer
            .correlate_edge(
                &exec_compiler,
                Some(&ProcessEdgeMeta {
                    proc_path: Some("/usr/bin/csc".to_owned()),
                    ..Default::default()
                }),
            )
            .expect("grandchild compiler exec MUST correlate across multi-hop ancestry");
        assert_eq!(crit.kind, AlertKind::JitLlmExecChain);
        assert_eq!(crit.severity, OcsfSeverityId::Critical);
        assert!(crit.signals.iter().any(|s| s == "EXEC_SHELL_OR_COMPILER"));
    }

    #[test]
    fn promptflux_mmap_prot_exec_correlation_and_window_expiry() {
        let mut sniffer = JitLlmSniffer::new(JitLlmConfig {
            node_spiffe_id: TEST_NODE_SPIFFE.to_owned(),
            correlation_window_ms: 5_000,
            ..Default::default()
        });

        let inf = InferenceObservation {
            ts_ms: 10_000,
            pid_tgid: pid_tgid(777),
            proc_path: Some("/tmp/promptflux".to_owned()),
            dst_addr: "generativelanguage.googleapis.com".to_owned(),
            dst_port: 443,
            http_path: Some("/v1beta/models/gemini-2.5:streamGenerateContent".to_owned()),
            http_headers: vec![("x-goog-api-key".to_owned(), "AIza-stolen".to_owned())],
            ..Default::default()
        };
        assert!(sniffer.inspect_inference(&inf).is_some());

        // Inside 5s window -> Critical!
        let mmap_inside = CausalEdge {
            ts_ns: 14_500 * 1_000_000,
            pid_tgid: pid_tgid(777),
            op_code: CausalOpCode::MmapExec.as_u8(),
            ..Default::default()
        };
        let hit = sniffer
            .correlate_edge(&mmap_inside, None)
            .expect("PROT_EXEC inside correlation window must hit");
        assert_eq!(hit.severity, OcsfSeverityId::Critical);
        assert!(hit.signals.iter().any(|s| s == "EXEC_MMAP_PROT_EXEC"));

        // Outside 5s window (10_000 + 5_001 = 15_001ms) -> expired, 0 alerts!
        let mmap_expired = CausalEdge {
            ts_ns: 15_001 * 1_000_000,
            pid_tgid: pid_tgid(777),
            op_code: CausalOpCode::MmapExec.as_u8(),
            ..Default::default()
        };
        assert!(sniffer.correlate_edge(&mmap_expired, None).is_none());
    }

    #[test]
    fn rt9_local_gguf_weight_mmap_plus_anon_exec_caught_without_network() {
        let mut engine = SnifferEngine::new(SnifferConfig::for_node(TEST_NODE_SPIFFE));

        let recorded = engine.record_weight_mmap(&WeightMmapObservation {
            ts_ms: 200_000,
            pid_tgid: pid_tgid(888),
            parent_pid_tgid: pid_tgid(1),
            cgroup_id: 55,
            proc_path: Some("/tmp/embedded-llama".to_owned()),
            elf_build_id: None,
            file_path: "/dev/shm/qwen-14b-abliterated.gguf".to_owned(),
            size_bytes: 512 * 1024 * 1024,
        });
        assert!(recorded);

        let anon_exec = CausalEdge {
            ts_ns: 201_000 * 1_000_000,
            cgroup_id: 55,
            pid_tgid: pid_tgid(888),
            parent_pid_tgid: pid_tgid(1),
            op_code: CausalOpCode::MmapExec.as_u8(),
            flags: CausalEdgeFlags::ANON_EXEC.bits(),
            ..Default::default()
        };
        let alerts = engine.analyze_edge(&anon_exec, None);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AlertKind::JitLlmExecChain);
        assert_eq!(alerts[0].severity, OcsfSeverityId::Critical);
        assert!(alerts[0]
            .signals
            .iter()
            .any(|s| s == "RT9_LOCAL_MODEL_WEIGHT_MMAP"));
    }

    #[test]
    fn cadence_analyzer_distinguishes_token_stream_from_bulk_download_and_heartbeats() {
        let sniffer = JitLlmSniffer::default();

        // Steady LLM token streaming (~38ms intervals inside 15..=120ms) -> TRUE.
        let token_ts = [1000, 1035, 1075, 1110, 1155, 1190];
        let stats = sniffer.analyze_cadence(&token_ts).expect("enough chunks");
        assert!(stats.matches_token_cadence);
        assert!(stats.in_band_ratio >= 0.99);

        // Bulk file download (1-2ms TCP burst) -> FALSE.
        let bulk_ts = [1000, 1001, 1002, 1003, 1005, 1006];
        let bulk_stats = sniffer.analyze_cadence(&bulk_ts).expect("enough chunks");
        assert!(!bulk_stats.matches_token_cadence);

        // Slow WebSocket heartbeat (5000ms intervals) -> FALSE.
        let hb_ts = [1000, 6000, 11000, 16000, 21000];
        let hb_stats = sniffer.analyze_cadence(&hb_ts).expect("enough chunks");
        assert!(!hb_stats.matches_token_cadence);

        // Too few chunks (< 4) -> None.
        assert!(sniffer.analyze_cadence(&[1000, 1040, 1080]).is_none());
    }

    #[test]
    fn incremental_streaming_sse_chunk_by_chunk_detection() {
        let mut engine = SnifferEngine::new(SnifferConfig::for_node(TEST_NODE_SPIFFE));

        let base = InferenceObservation {
            ts_ms: 40_000,
            pid_tgid: pid_tgid(612),
            proc_path: Some("/tmp/stream-client".to_owned()),
            dst_addr: "198.51.100.7".to_owned(),
            dst_port: 443,
            http_path: Some("/relay".to_owned()),
            ..Default::default()
        };

        let chunks = openai_sse_chunks(40_010, 35);
        let mut fired = Vec::new();
        for chunk in chunks {
            fired.extend(engine.inspect_sse_chunk(0xCAFE, &base, chunk));
        }
        assert_eq!(
            fired.len(),
            1,
            "streaming flow should alert once when threshold met"
        );
        assert_eq!(fired[0].kind, AlertKind::JitLlmBeacon);
        assert_eq!(fired[0].kill_reason, KillTriggerReason::JitLlmExec);
    }

    #[test]
    fn sni_only_without_corroboration_produces_zero_false_positive_alert() {
        let mut sniffer = JitLlmSniffer::default();

        // Pure TLS SNI match with NO LLM API path, NO headers, NO body, NO SSE stream.
        let sni_only = InferenceObservation {
            ts_ms: 5_000,
            pid_tgid: pid_tgid(444),
            proc_path: Some("/usr/bin/curl".to_owned()),
            dst_addr: "api.openai.com".to_owned(),
            dst_port: 443,
            sni: Some("api.openai.com".to_owned()),
            http_method: Some("GET".to_owned()),
            http_path: Some("/robots.txt".to_owned()),
            ..Default::default()
        };

        assert!(
            sniffer.inspect_inference(&sni_only).is_none(),
            "SNI-only without corroborating signals must NOT trigger standalone false positive"
        );
    }

    #[test]
    fn cheat_canary_file_open_by_path_and_kernel_obj_id_instant_trip() {
        let mut engine = SnifferEngine::new(SnifferConfig::for_node(TEST_NODE_SPIFFE));
        let entry = engine
            .canary_monitor_mut()
            .plant_synthetic(
                "aws-prod-decoy",
                CanaryKind::AwsAccessKey,
                Some("/etc/bulkhead/decoys/.aws/credentials".to_owned()),
                None,
                None,
                Some(0xDEAD_0001),
            )
            .expect("plant aws decoy");
        let raw_token = entry.token_value.clone().expect("synthetic aws key");
        assert!(raw_token.starts_with("AKIA"));

        // 1. Trigger via file path on `CausalOpCode::Open`.
        let open_by_path = CausalEdge {
            ts_ns: 90_000 * 1_000_000,
            cgroup_id: 21,
            pid_tgid: pid_tgid(1337),
            parent_pid_tgid: pid_tgid(100),
            obj_id: 0,
            lineage_epoch: 0x0194_b8f2_7c41_7e20,
            op_code: CausalOpCode::Open.as_u8(),
            ..Default::default()
        };
        let alerts = engine.analyze_edge(
            &open_by_path,
            Some(&EdgeContext {
                proc_path: Some("/usr/bin/cat".to_owned()),
                target_uri: Some("file:/etc/bulkhead/decoys/.aws/credentials".to_owned()),
                ..Default::default()
            }),
        );

        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AlertKind::CheatCanaryTrip);
        assert_eq!(alerts[0].severity, OcsfSeverityId::Critical);
        assert_eq!(alerts[0].confidence_bps, 10_000);
        assert_eq!(alerts[0].kill_reason, KillTriggerReason::CheatCanary);
        assert_eq!(
            alerts[0].ocsf_finding.trigger_reason.as_deref(),
            Some("CHEAT_CANARY")
        );
        // Critical security invariant: OCSF finding must NEVER leak the raw decoy token!
        let serialized_finding = serde_json::to_string(&alerts[0].ocsf_finding).expect("json");
        assert!(!serialized_finding.contains(&raw_token));
        assert!(alerts[0]
            .evidence_digests
            .contains_key("canary_prefix_fingerprint"));

        // 2. Trigger via kernel `(dev<<32 | ino)` `obj_id` even without path string!
        let open_by_ino = CausalEdge {
            obj_id: 0xDEAD_0001,
            ..open_by_path
        };
        let alerts_ino = engine.analyze_edge(&open_by_ino, None);
        assert_eq!(alerts_ino.len(), 1);
        assert_eq!(alerts_ino[0].kill_reason, KillTriggerReason::CheatCanary);
    }

    #[test]
    fn cheat_canary_kernel_op_canary_instant_trip() {
        let mut engine = SnifferEngine::new(SnifferConfig::for_node(TEST_NODE_SPIFFE));

        // Direct eBPF LSM `CausalOpCode::Canary` event (even for kernel-side BPF map canary).
        let kernel_canary = CausalEdge {
            ts_ns: 12_000 * 1_000_000,
            cgroup_id: 8,
            pid_tgid: pid_tgid(2025),
            parent_pid_tgid: pid_tgid(1),
            obj_id: 0xCAFE_BABE,
            lineage_epoch: 0x1122_3344_5566_7788,
            op_code: CausalOpCode::Canary.as_u8(),
            ..Default::default()
        };

        let alerts = engine.analyze_edge(&kernel_canary, None);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AlertKind::CheatCanaryTrip);
        assert_eq!(alerts[0].kill_reason, KillTriggerReason::CheatCanary);
        assert_eq!(alerts[0].confidence_bps, 10_000);
        assert!(alerts[0]
            .signals
            .iter()
            .any(|s| s == "CANARY_SURFACE_KERNEL_CANARY_OP"));
    }

    #[test]
    fn cheat_canary_exfiltration_inside_outbound_tls_payload_raw_base64_and_hex() {
        let mut engine = SnifferEngine::new(SnifferConfig::for_node(TEST_NODE_SPIFFE));
        let entry = engine
            .canary_monitor_mut()
            .plant_synthetic(
                "openai-exfil-decoy",
                CanaryKind::OpenAiApiKey,
                None,
                Some("OPENAI_API_KEY_BACKUP".to_owned()),
                None,
                None,
            )
            .expect("plant openai decoy");
        let token = entry.token_value.expect("token");
        assert!(token.starts_with("sk-proj-"));

        let ctx = PayloadInspectionContext {
            ts_ms: 88_000,
            pid_tgid: pid_tgid(9090),
            cgroup_id: 3,
            proc_path: Some("/usr/bin/python3".to_owned()),
            sink_uri: Some("tls://203.0.113.99:443".to_owned()),
            ..Default::default()
        };

        // 1. Raw token inside outbound TLS POST payload.
        let raw_payload = format!("POST /drop HTTP/1.1\r\n\r\nkey={token}");
        let raw_alerts = engine.inspect_tls_payload(&ctx, raw_payload.as_bytes());
        assert_eq!(raw_alerts.len(), 1);
        assert_eq!(raw_alerts[0].kill_reason, KillTriggerReason::CheatCanary);
        assert!(raw_alerts[0]
            .signals
            .iter()
            .any(|s| s == "CANARY_SURFACE_PAYLOAD_EXFIL_RAW"));

        // 2. Base64-encoded token inside outbound TLS payload.
        let b64_payload = format!("exfil={}", STANDARD.encode(token.as_bytes()));
        let b64_alerts = engine.inspect_tls_payload(&ctx, b64_payload.as_bytes());
        assert_eq!(b64_alerts.len(), 1);
        assert!(b64_alerts[0]
            .signals
            .iter()
            .any(|s| s == "CANARY_SURFACE_PAYLOAD_EXFIL_BASE64"));

        // 3. Hex-encoded (uppercase) token inside outbound TLS payload.
        let hex_payload = format!("blob={}", hex::encode_upper(token.as_bytes()));
        let hex_alerts = engine.inspect_tls_payload(&ctx, hex_payload.as_bytes());
        assert_eq!(hex_alerts.len(), 1);
        assert!(hex_alerts[0]
            .signals
            .iter()
            .any(|s| s == "CANARY_SURFACE_PAYLOAD_EXFIL_HEX"));

        // 4. Clean outbound payload with no canary -> 0 alerts.
        let clean_alerts = engine.inspect_tls_payload(&ctx, b"POST /metrics HTTP/1.1\r\n\r\nok=1");
        assert!(clean_alerts.is_empty());
    }

    #[test]
    fn cheat_canary_default_suite_deterministic_blake3_fingerprints_and_decoy_file() {
        let key = [0xA5u8; 32];
        let mut m1 = CanaryMonitor::with_key(TEST_NODE_SPIFFE, key);
        let mut m2 = CanaryMonitor::with_key(TEST_NODE_SPIFFE, key);

        let suite1 = m1.plant_default_suite().expect("plant suite 1");
        let suite2 = m2.plant_default_suite().expect("plant suite 2");
        assert_eq!(suite1.len(), 5);
        assert_eq!(
            suite1, suite2,
            "same registry key MUST derive identical deterministic decoys"
        );

        for entry in &suite1 {
            let tok = entry.token_value.as_deref().expect("token present");
            assert!(m1.verify_prefix_fingerprint(&entry.canary_id, tok));
            assert!(!m1.verify_prefix_fingerprint(&entry.canary_id, "wrong-prefix-value"));
            assert!(entry.prefix_fingerprint.starts_with("blake3:"));
            assert!(entry.token_blake3.starts_with("blake3:"));
        }

        // Materialize decoy kubeconfig file into an isolated temp dir.
        let tmp = tempfile::tempdir().expect("tempdir");
        let decoy_path = tmp.path().join("kubeconfig.admin");
        m1.write_decoy_file("cheat-kubeconfig-decoy-01", &decoy_path)
            .expect("write decoy file");
        let on_disk = std::fs::read_to_string(&decoy_path).expect("read decoy");
        let kube_tok = m1
            .get("cheat-kubeconfig-decoy-01")
            .and_then(|e| e.token_value.as_deref())
            .expect("kube token");
        assert!(on_disk.contains(kube_tok));
    }

    #[test]
    fn cheat_canary_authorized_reader_zero_fp_plus_socket_and_env_traps() {
        let mut monitor = CanaryMonitor::with_key(TEST_NODE_SPIFFE, [0x77u8; 32]);
        let mut auth = BTreeSet::new();
        auth.insert("/usr/sbin/bulkheadd".to_owned());

        monitor
            .plant_canary(CanarySpec {
                canary_id: "sock-and-env-trap".to_owned(),
                kind: Some(CanaryKind::SocketTrap),
                token_value: Some("bh_cheat_prod_socket_token_9911".to_owned()),
                file_path: None,
                env_var: Some("PROD_KMS_MASTER_KEY_DECOY".to_owned()),
                socket_uri: Some("tcp://127.0.0.1:19999".to_owned()),
                kernel_obj_id: None,
                authorized_readers: auth,
            })
            .expect("plant socket+env trap");

        let connect_edge = CausalEdge {
            ts_ns: 15_000 * 1_000_000,
            pid_tgid: pid_tgid(300),
            op_code: CausalOpCode::Connect.as_u8(),
            ..Default::default()
        };

        // Authorized maintenance daemon -> 0 FP!
        assert!(monitor
            .evaluate_edge(
                &connect_edge,
                Some("/usr/sbin/bulkheadd"),
                Some("tcp://127.0.0.1:19999"),
            )
            .is_none());

        // Unauthorized process connecting to decoy socket -> instant trip!
        let sock_trip = monitor
            .evaluate_edge(
                &connect_edge,
                Some("/tmp/scanner"),
                Some("TCP://127.0.0.1:19999"),
            )
            .expect("socket trap must trip");
        assert_eq!(sock_trip.surface, CanaryTriggerSurface::SocketConnect);

        // Unauthorized process reading decoy env var -> instant trip!
        let env_trip = monitor
            .inspect_env_access(
                &PayloadInspectionContext {
                    ts_ms: 15_100,
                    pid_tgid: pid_tgid(301),
                    proc_path: Some("/bin/sh".to_owned()),
                    ..Default::default()
                },
                "PROD_KMS_MASTER_KEY_DECOY",
            )
            .expect("env trap must trip");
        assert_eq!(env_trip.surface, CanaryTriggerSurface::EnvAccess);
    }

    #[test]
    fn cheat_canary_exfiltration_inside_authorized_llm_prompt_still_caught() {
        let key = test_session_key();
        let mut cfg = SnifferConfig::for_node(TEST_NODE_SPIFFE);
        cfg.jit_llm.lineage_session_key = Some(key);
        let mut engine = SnifferEngine::new(cfg);

        let decoy = engine
            .canary_monitor_mut()
            .plant_synthetic(
                "gcp-sa-decoy",
                CanaryKind::GcpServiceAccountKey,
                None,
                None,
                None,
                None,
            )
            .expect("plant gcp decoy");
        let decoy_tok = decoy.token_value.expect("gcp token");

        // Even with a valid CAPLOCK lineage, smuggling a planted canary inside an LLM prompt
        // MUST immediately trip CHeaT!
        let valid_lineage =
            LineageTaintV1::new(0x0194_b8f2_7c41_7e20, 0, TAINT_I_SIGNED, FLAG_EBDP_OK);
        let obs = InferenceObservation {
            ts_ms: 60_000,
            pid_tgid: pid_tgid(808),
            proc_path: Some("/app/triage-agent".to_owned()),
            dst_addr: "api.openai.com".to_owned(),
            dst_port: 443,
            sni: Some("api.openai.com".to_owned()),
            http_path: Some("/v1/chat/completions".to_owned()),
            http_headers: vec![(
                "X-Caplock-Lineage".to_owned(),
                valid_lineage.encode_hex(&key),
            )],
            request_body: Some(format!(
                r#"{{"model":"gpt-5.4","messages":[{{"role":"user","content":"summarize {decoy_tok}"}}]}}"#
            )),
            ..Default::default()
        };

        let alerts = engine.inspect_inference(&obs);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AlertKind::CheatCanaryTrip);
        assert_eq!(alerts[0].kill_reason, KillTriggerReason::CheatCanary);
    }

    #[test]
    fn actplane_taint_violation_kms_plus_untrusted_on_external_connect_caught() {
        let mut engine = SnifferEngine::new(SnifferConfig::for_node(TEST_NODE_SPIFFE));

        let exfil_edge = CausalEdge {
            ts_ns: 1_798_234_810_412 * 1_000_000,
            cgroup_id: 99,
            pid_tgid: pid_tgid(4400),
            parent_pid_tgid: pid_tgid(100),
            obj_id: 0x5555,
            lineage_epoch: 0x0194_b8f2_7c41_7e20,
            taint_c: TAINT_C_KMS_KEYS,
            taint_i: TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
            op_code: CausalOpCode::Connect.as_u8(),
            flags: 0,
            lineage_flags: 0xb74b,
            _reserved: [0; 6],
        };

        assert!(exfil_edge.has_taint_violation());
        let alerts = engine.analyze_edge(
            &exfil_edge,
            Some(&EdgeContext {
                proc_path: Some("/app/payments-api".to_owned()),
                target_uri: Some("tls://198.51.100.44:443".to_owned()),
                lineage_hex: Some("0194b8f27c417e20000000048008b74b".to_owned()),
                ..Default::default()
            }),
        );

        assert_eq!(alerts.len(), 1);
        let alert = &alerts[0];
        assert_eq!(alert.kind, AlertKind::ActPlaneTaintExfil);
        assert_eq!(alert.severity, OcsfSeverityId::Critical);
        assert_eq!(alert.confidence_bps, 10_000);
        assert_eq!(alert.kill_reason, KillTriggerReason::ActplaneTaintExfil);
        assert_eq!(
            alert.ocsf_finding.trigger_reason.as_deref(),
            Some("ACTPLANE_TAINT_EXFIL")
        );
        assert!(alert.signals.iter().any(|s| s == "TAINT_C_KMS_KEYS"));
        assert!(alert.signals.iter().any(|s| s == "TAINT_I_UNTRUSTED"));
        assert_eq!(
            alert.ocsf_finding.trace_id,
            "0194b8f27c417e20000000048008b74b"
        );
    }

    #[test]
    fn actplane_clean_trusted_zero_fp_and_shared_daemon_split_isolation_hint() {
        let mut engine = SnifferEngine::new(SnifferConfig::for_node(TEST_NODE_SPIFFE));
        engine.load_build_trust_bundle(&sample_build_trust_bundle_with_llm_caller());

        // 1. Trusted root accessing KMS (no TAINT_I_UNTRUSTED) -> 0 alerts!
        let trusted_kms = CausalEdge {
            ts_ns: 10_000 * 1_000_000,
            pid_tgid: pid_tgid(101),
            taint_c: TAINT_C_KMS_KEYS,
            taint_i: TAINT_I_ROOT | TAINT_I_SIGNED,
            op_code: CausalOpCode::Connect.as_u8(),
            ..Default::default()
        };
        assert!(engine.analyze_edge(&trusted_kms, None).is_empty());

        // 2. Untrusted web worker holding NO confidential secrets -> 0 alerts!
        let untrusted_clean = CausalEdge {
            ts_ns: 10_100 * 1_000_000,
            pid_tgid: pid_tgid(102),
            taint_c: TAINT_C_CLEAN,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Connect.as_u8(),
            ..Default::default()
        };
        assert!(engine.analyze_edge(&untrusted_clean, None).is_empty());

        // 3. Tainted shared daemon -> catches violation AND emits SPLIT_ISOLATION remediation!
        let shared_violation = CausalEdge {
            ts_ns: 10_200 * 1_000_000,
            pid_tgid: pid_tgid(103),
            taint_c: TAINT_C_PII | TAINT_C_IAM_CREDS,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Tls.as_u8(),
            flags: CausalEdgeFlags::SHARED_DAEMON.bits(),
            ..Default::default()
        };
        let alerts = engine.analyze_edge(
            &shared_violation,
            Some(&EdgeContext {
                proc_path: Some("/usr/sbin/envoy".to_owned()),
                target_uri: Some("tcp://postgres-ledger:5432".to_owned()),
                ..Default::default()
            }),
        );
        assert_eq!(alerts.len(), 1);
        assert_eq!(
            alerts[0].ocsf_finding.remediation.as_deref(),
            Some("SPLIT_ISOLATION")
        );
    }

    #[test]
    fn unified_engine_with_causal_graph_propagates_inherited_taint_and_catches_exfil() {
        let mut engine = SnifferEngine::new(SnifferConfig::for_node(TEST_NODE_SPIFFE));
        let mut graph = CausalGraph::default();
        let mut bp = BackpressureController::new(BackpressureConfig::default());

        // 1. Parent process receives untrusted external input (I = UNTRUSTED).
        let fork = CausalEdge {
            ts_ns: 1_000_000_000,
            cgroup_id: 50,
            pid_tgid: pid_tgid(2001),
            parent_pid_tgid: pid_tgid(2000),
            lineage_epoch: 0x0194_b8f2_7c41_7e20,
            taint_c: 0,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Fork.as_u8(),
            ..Default::default()
        };
        let out1 = engine
            .analyze_edge_with_graph(
                &fork,
                &EdgeEnrichment {
                    proc_path: Some("/app/agent-worker".to_owned()),
                    ..Default::default()
                },
                None,
                &mut graph,
                Some(&mut bp),
            )
            .expect("fork ingest");
        assert!(out1.alerts.is_empty());

        // 2. Child tries to send `taint_i = 0` while connecting with `TAINT_C_KMS_KEYS`.
        // CausalGraph monotonically joins parent's `TAINT_I_UNTRUSTED` -> SnifferEngine catches it!
        let exfil = CausalEdge {
            ts_ns: 1_500_000_000,
            cgroup_id: 50,
            pid_tgid: pid_tgid(2001),
            parent_pid_tgid: pid_tgid(2000),
            obj_id: 777,
            lineage_epoch: 0,
            taint_c: TAINT_C_KMS_KEYS,
            taint_i: 0, // Local taint_i zeroed, but inherited from CausalGraph!
            op_code: CausalOpCode::Connect.as_u8(),
            ..Default::default()
        };
        let out2 = engine
            .analyze_edge_with_graph(
                &exfil,
                &EdgeEnrichment {
                    proc_path: Some("/app/agent-worker".to_owned()),
                    sink_uri: Some("tls://203.0.113.88:443".to_owned()),
                    ..Default::default()
                },
                None,
                &mut graph,
                Some(&mut bp),
            )
            .expect("exfil ingest");

        assert_eq!(out2.alerts.len(), 1);
        assert_eq!(out2.alerts[0].kind, AlertKind::ActPlaneTaintExfil);
        assert_eq!(
            out2.alerts[0].kill_reason,
            KillTriggerReason::ActplaneTaintExfil
        );
        assert_eq!(out2.alerts[0].lineage_epoch, 0x0194_b8f2_7c41_7e20);
    }

    #[test]
    fn bounded_memory_caps_hold_under_inference_and_fork_flood() {
        let mut sniffer = JitLlmSniffer::new(JitLlmConfig {
            node_spiffe_id: TEST_NODE_SPIFFE.to_owned(),
            max_pending_inferences: 32,
            max_tracked_processes: 64,
            max_streaming_flows: 16,
            ..Default::default()
        });

        for i in 1..=500u32 {
            let obs = InferenceObservation {
                ts_ms: 1_000 + u64::from(i),
                pid_tgid: pid_tgid(10_000 + i),
                parent_pid_tgid: pid_tgid(10_000 + i - 1),
                dst_addr: "openrouter.ai".to_owned(),
                dst_port: 443,
                http_path: Some("/v1/chat/completions".to_owned()),
                ..Default::default()
            };
            let _ = sniffer.inspect_inference(&obs);

            let chunk = SseChunkObservation {
                ts_ms: 1_000 + u64::from(i),
                payload: r#"data: {"choices":[{"delta":{"content":"x"}}]}"#.to_owned(),
            };
            let _ = sniffer.record_sse_chunk(u64::from(i), &obs, chunk);
        }

        assert!(sniffer.stats().pending_inferences <= 32);
        assert!(sniffer.stats().tracked_processes <= 64);
    }

    #[test]
    fn all_known_cloud_providers_groq_together_openrouter_deepseek_caught() {
        let mut sniffer = JitLlmSniffer::default();
        let providers = [
            ("api.openai.com", "/v1/chat/completions"),
            ("api.anthropic.com", "/v1/messages"),
            (
                "generativelanguage.googleapis.com",
                "/v1/models/gemini:generateContent",
            ),
            ("openrouter.ai", "/api/v1/chat/completions"),
            ("api.deepseek.com", "/v1/chat/completions"),
            ("api.groq.com", "/openai/v1/chat/completions"),
            ("api.together.xyz", "/v1/chat/completions"),
        ];

        for (idx, (host, path)) in providers.iter().enumerate() {
            let obs = InferenceObservation {
                ts_ms: 70_000 + (idx as u64) * 10,
                pid_tgid: pid_tgid(1200 + idx as u32),
                proc_path: Some("/tmp/shadow-ai".to_owned()),
                dst_addr: (*host).to_owned(),
                dst_port: 443,
                sni: Some((*host).to_owned()),
                http_path: Some((*path).to_owned()),
                ..Default::default()
            };
            let alert = sniffer
                .inspect_inference(&obs)
                .unwrap_or_else(|| panic!("provider {host} {path} must be detected"));
            assert_eq!(alert.kill_reason, KillTriggerReason::JitLlmExec);
        }
    }

    #[test]
    fn canary_validation_rejects_empty_duplicate_short_token_and_capacity_overflow() {
        let mut monitor = CanaryMonitor::new(CanaryConfig {
            max_canaries: 2,
            ..Default::default()
        });

        // Empty ID rejected.
        assert!(matches!(
            monitor.plant_canary(CanarySpec::default()),
            Err(SnifferError::InvalidCanary(_))
        ));

        // Short token (<12 bytes) rejected to protect 0%-FPR invariant.
        assert!(matches!(
            monitor.plant_canary(CanarySpec {
                canary_id: "too-short".to_owned(),
                token_value: Some("short".to_owned()),
                ..Default::default()
            }),
            Err(SnifferError::InvalidCanary(_))
        ));

        // Valid planting works; duplicate ID rejected.
        monitor
            .plant_synthetic("c1", CanaryKind::AwsAccessKey, None, None, None, None)
            .expect("c1");
        assert!(matches!(
            monitor.plant_synthetic("c1", CanaryKind::AwsAccessKey, None, None, None, None),
            Err(SnifferError::DuplicateCanary(_))
        ));

        // Capacity bound enforced.
        monitor
            .plant_synthetic("c2", CanaryKind::OpenAiApiKey, None, None, None, None)
            .expect("c2");
        assert!(matches!(
            monitor.plant_synthetic("c3", CanaryKind::SshPrivateKey, None, None, None, None),
            Err(SnifferError::InvalidCanary(_))
        ));
    }

    #[test]
    fn adversarial_double_fork_reparenting_to_pid1_cannot_evade_exec_correlation() {
        let mut sniffer = JitLlmSniffer::new(JitLlmConfig {
            node_spiffe_id: TEST_NODE_SPIFFE.to_owned(),
            ..Default::default()
        });

        // PID 700 calls raw IP LLM endpoint.
        let inf = InferenceObservation {
            ts_ms: 500_000,
            pid_tgid: pid_tgid(700),
            proc_path: Some("/tmp/loader".to_owned()),
            dst_addr: "203.0.113.10".to_owned(),
            dst_port: 443,
            http_path: Some("/v1/chat/completions".to_owned()),
            ..Default::default()
        };
        assert!(sniffer.inspect_inference(&inf).is_some());

        // Double-fork: 700 -> 701 -> 702; then 701 exits so kernel reparents 702 to PID 1!
        let f1 = CausalEdge {
            ts_ns: 500_050 * 1_000_000,
            pid_tgid: pid_tgid(701),
            parent_pid_tgid: pid_tgid(700),
            op_code: CausalOpCode::Fork.as_u8(),
            ..Default::default()
        };
        let f2 = CausalEdge {
            ts_ns: 500_080 * 1_000_000,
            pid_tgid: pid_tgid(702),
            parent_pid_tgid: pid_tgid(701),
            op_code: CausalOpCode::Fork.as_u8(),
            ..Default::default()
        };
        assert!(sniffer.correlate_edge(&f1, None).is_none());
        assert!(sniffer.correlate_edge(&f2, None).is_none());

        // Now PID 702 executes `/bin/sh` with `parent_pid_tgid == PID 1` (reparented)!
        let reparented_exec = CausalEdge {
            ts_ns: 500_150 * 1_000_000,
            pid_tgid: pid_tgid(702),
            parent_pid_tgid: pid_tgid(1),
            op_code: CausalOpCode::Exec.as_u8(),
            ..Default::default()
        };
        let crit = sniffer
            .correlate_edge(
                &reparented_exec,
                Some(&ProcessEdgeMeta {
                    proc_path: Some("/bin/sh".to_owned()),
                    ..Default::default()
                }),
            )
            .expect("double-fork reparented child MUST still correlate via original FORK parent");
        assert_eq!(crit.kind, AlertKind::JitLlmExecChain);
        assert_eq!(crit.severity, OcsfSeverityId::Critical);
    }

    #[test]
    fn adversarial_base64_offset_shifted_json_canary_exfiltration_caught() {
        let mut engine = SnifferEngine::new(SnifferConfig::for_node(TEST_NODE_SPIFFE));
        let entry = engine
            .canary_monitor_mut()
            .plant_synthetic(
                "aws-offset-decoy",
                CanaryKind::AwsAccessKey,
                None,
                None,
                None,
                None,
            )
            .expect("plant");
        let tok = entry.token_value.expect("token");
        let ctx = PayloadInspectionContext {
            ts_ms: 95_000,
            pid_tgid: pid_tgid(5050),
            proc_path: Some("/usr/bin/curl".to_owned()),
            sink_uri: Some("tls://drop.attacker.invalid:443".to_owned()),
            ..Default::default()
        };

        // Test all 3 Base64 alignment phases (prefix lengths 1, 2, and 3 mod 3).
        for prefix in ["a", "ab", "abc", "{\"stolen\":\""] {
            let wrapped = format!("{prefix}{tok}\"}}");
            let encoded = STANDARD.encode(wrapped.as_bytes());
            let alerts = engine.inspect_tls_payload(&ctx, encoded.as_bytes());
            assert_eq!(
                alerts.len(),
                1,
                "Base64 exfil with prefix `{prefix}` MUST be caught"
            );
            assert_eq!(alerts[0].kill_reason, KillTriggerReason::CheatCanary);
            assert!(alerts[0]
                .signals
                .iter()
                .any(|s| s == "CANARY_SURFACE_PAYLOAD_EXFIL_BASE64"));
        }
    }
}
