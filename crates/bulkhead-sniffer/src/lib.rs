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

        // Tamper 1 nibble of valid MAC (LineageTaint/v1 golden tamper vector).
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
        // zero OpenAI/Anthropic headers - ONLY SSE Anthropic delta structure + 45ms cadence!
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

    // === Pass 2 Deep Corner-Case & Bug-Hunt Tests ===

    #[test]
    fn jit_llm_empty_huge_and_multibyte_utf8_payloads_never_panic() {
        let mut sniffer = JitLlmSniffer::new(JitLlmConfig {
            node_spiffe_id: TEST_NODE_SPIFFE.to_owned(),
            max_chunks_per_flow: 0, // Boundary: 0 must not panic on Vec::remove(0)!
            min_cadence_intervals: 0, // Boundary: 0 must not divide by 0 -> NaN!
            ..Default::default()
        });

        // 1. Completely empty observation produces None and never panics.
        assert!(sniffer
            .inspect_inference(&InferenceObservation::default())
            .is_none());
        assert!(sniffer.analyze_cadence(&[]).is_none());
        assert!(sniffer.analyze_cadence(&[1_000]).is_none());

        // 2. Huge request body & SSE chunks with 4-byte UTF-8 emojis right across 64 KiB / 256 KiB!
        let mut huge_body =
            String::from("{\"model\":\"gpt-5\",\"messages\":[{\"role\":\"user\",\"content\":\"");
        // Pad with 4-byte emojis so 65_536 falls mid-character (65_536 - len).
        while huge_body.len() < 140_000 {
            huge_body.push('🦀');
        }
        huge_body.push_str("\"}]}");

        let mut huge_sse = String::from("data: {\"choices\":[{\"delta\":{\"content\":\"");
        while huge_sse.len() < 300_000 {
            huge_sse.push('🚀');
        }
        huge_sse.push_str("\"}}]}\n\n");

        let obs = InferenceObservation {
            ts_ms: 10_000,
            pid_tgid: pid_tgid(9001),
            dst_addr: "203.0.113.42".to_owned(),
            dst_port: 443,
            request_body: Some(huge_body),
            sse_chunks: vec![
                SseChunkObservation {
                    ts_ms: 10_010,
                    payload: huge_sse.clone(),
                },
                SseChunkObservation {
                    ts_ms: 10_050,
                    payload: huge_sse,
                },
            ],
            ..Default::default()
        };
        let ep = sniffer.analyze_endpoint(&obs);
        assert!(ep.matched_llm_body_keys);
        assert!(ep.raw_ip_without_sni);
        let stream = sniffer.analyze_stream(&obs.sse_chunks);
        assert_eq!(stream.matched_format, Some(SseFormat::OpenAiChatDelta));
        assert!(sniffer.inspect_inference(&obs).is_some());

        // 3. `record_sse_chunk` with `max_chunks_per_flow == 0` must never panic!
        let base = InferenceObservation {
            ts_ms: 20_000,
            pid_tgid: pid_tgid(9002),
            dst_addr: "198.51.100.2".to_owned(),
            dst_port: 443,
            ..Default::default()
        };
        let _ = sniffer.record_sse_chunk(
            1,
            &base,
            SseChunkObservation {
                ts_ms: 20_010,
                payload: String::new(),
            },
        );
        let _ = sniffer.record_sse_chunk(
            1,
            &base,
            SseChunkObservation {
                ts_ms: 20_040,
                payload: "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n".to_owned(),
            },
        );
    }

    #[test]
    fn jit_llm_chunked_split_sse_streams_crlf_lf_multiline_and_incomplete_tail() {
        let mut sniffer = JitLlmSniffer::new(JitLlmConfig {
            node_spiffe_id: TEST_NODE_SPIFFE.to_owned(),
            ..Default::default()
        });

        // 1. `data:` prefix, JSON keys (`choices`/`delta`), AND JIT code marker split across TCP chunks,
        //    with `\r\n\r\n` delimiters plus an incomplete trailing chunk!
        let split_chunks = vec![
            SseChunkObservation {
                ts_ms: 1_000,
                payload: "da".to_owned(),
            },
            SseChunkObservation {
                ts_ms: 1_035,
                payload: "ta: {\"choi".to_owned(),
            },
            SseChunkObservation {
                ts_ms: 1_070,
                payload: "ces\":[{\"de".to_owned(),
            },
            SseChunkObservation {
                ts_ms: 1_105,
                payload: "lta\":{\"content\":\"imp".to_owned(),
            },
            SseChunkObservation {
                ts_ms: 1_140,
                payload: "ort os\"}}]}\r\n\r\nDATA: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: {\"incomp".to_owned(),
            },
        ];
        let fp = sniffer.analyze_stream(&split_chunks);
        assert_eq!(fp.matched_format, Some(SseFormat::OpenAiChatDelta));
        assert!(
            fp.structured_chunk_hits >= 2,
            "expected >=2 reassembled SSE frames, got {}",
            fp.structured_chunk_hits
        );
        assert!(fp.contains_jit_code_markers);
        assert!(fp.is_strong_standalone());

        // 2. Multi-line `data:` SSE frame (W3C spec) + incremental completion of trailing chunk.
        let base = InferenceObservation {
            ts_ms: 5_000,
            pid_tgid: pid_tgid(4410),
            proc_path: Some("/tmp/split-proxy".to_owned()),
            dst_addr: "custom-relay.example.net".to_owned(),
            dst_port: 443,
            http_path: Some("/stream".to_owned()),
            ..Default::default()
        };
        assert!(sniffer
            .record_sse_chunk(
                0x55,
                &base,
                SseChunkObservation {
                    ts_ms: 5_010,
                    payload: "data: {\"choices\":[\r\ndata: {\"delta\":{\"content\":\"a\"}}\r\ndata: ]}\r\n\r\ndata: {\"choi".to_owned(),
                },
            )
            .is_none());
        let alert = sniffer
            .record_sse_chunk(
                0x55,
                &base,
                SseChunkObservation {
                    ts_ms: 5_050,
                    payload: "ces\":[{\"delta\":{\"content\":\"b\"}}]}\r\n\r\n".to_owned(),
                },
            )
            .expect("completing second split SSE frame must trigger beacon");
        assert_eq!(alert.kind, AlertKind::JitLlmBeacon);
        assert!(alert.signals.iter().any(|s| s == "SSE_OPENAI_DELTA"));

        // 3. Split Ollama NDJSON separated by single `\n` across chunks.
        let ollama_split = vec![
            SseChunkObservation {
                ts_ms: 9_000,
                payload: "{\"model\":\"qwen\",\"resp".to_owned(),
            },
            SseChunkObservation {
                ts_ms: 9_030,
                payload: "onse\":\"a\",\"done\":false}\n{\"model\":\"qwen\",\"response\":\"b\",\"done\":false}\n".to_owned(),
            },
        ];
        let ollama_fp = sniffer.analyze_stream(&ollama_split);
        assert_eq!(ollama_fp.matched_format, Some(SseFormat::OllamaNdjson));
        assert_eq!(ollama_fp.structured_chunk_hits, 2);
        assert!(ollama_fp.is_strong_standalone());
    }

    #[test]
    fn jit_llm_host_header_ipv6_ports_trailing_dot_and_malformed_headers() {
        let key = test_session_key();
        let mut cfg = JitLlmConfig {
            node_spiffe_id: TEST_NODE_SPIFFE.to_owned(),
            lineage_session_key: Some(key),
            ..Default::default()
        };
        cfg.extra_llm_hosts.insert("LLM.Internal.Acme.".to_owned());
        let mut sniffer = JitLlmSniffer::new(cfg);

        // 1. Raw IPv6 without SNI + uppercase `HOST:` header with port and trailing dot!
        let ipv6_obs = InferenceObservation {
            ts_ms: 1_000,
            pid_tgid: pid_tgid(3300),
            dst_addr: "[2001:db8::1]:443".to_owned(),
            dst_port: 443,
            sni: None,
            http_path: Some("//v1//chat//completions#frag".to_owned()),
            http_headers: vec![
                ("HOST".to_owned(), "API.OpenAI.COM.:443".to_owned()),
                (
                    "Authorization".to_owned(),
                    "Bearer\tsk-tab-separated".to_owned(),
                ),
                ("".to_owned(), "".to_owned()),
                ("Malformed-Auth".to_owned(), "Bearer".to_owned()),
            ],
            ..Default::default()
        };
        let ep = sniffer.analyze_endpoint(&ipv6_obs);
        assert!(ep.raw_ip_without_sni);
        assert!(!ep.is_loopback);
        assert_eq!(ep.matched_llm_host.as_deref(), Some("api.openai.com"));
        assert_eq!(ep.matched_llm_path.as_deref(), Some("/v1/chat/completions"));
        assert!(ep
            .matched_llm_headers
            .iter()
            .any(|h| h == "HEADER_AUTH_BEARER_SK"));
        let alert = sniffer
            .inspect_inference(&ipv6_obs)
            .expect("IPv6 raw + Host caught");
        assert_eq!(
            alert.sink_uri.as_deref(),
            Some("tls://[2001:db8::1]:443//v1//chat//completions#frag")
        );

        // 2. IPv6 loopback `[::1]:11434`, `::1`, `::ffff:127.0.0.1`, `localhost.`, `127.0.0.1:11434`.
        for addr in [
            "[::1]",
            "[::1]:11434",
            "::1",
            "::ffff:127.0.0.1",
            "localhost.",
            "LOCALHOST.:11434",
            "127.0.0.1:11434",
        ] {
            let local_obs = InferenceObservation {
                dst_addr: addr.to_owned(),
                dst_port: 11_434,
                ..Default::default()
            };
            let local_ep = sniffer.analyze_endpoint(&local_obs);
            assert!(
                local_ep.is_loopback,
                "address `{addr}` MUST be normalized as loopback"
            );
            assert!(
                !local_ep.raw_ip_without_sni,
                "loopback `{addr}` must NOT be flagged as external raw IP"
            );
            assert!(
                local_ep.is_strong(),
                "Ollama loopback on `{addr}` must be strong"
            );
        }

        // 3. Lowercase `host:` header with extra_llm_hosts trailing dot + `/completion/` trailing slash.
        let extra_obs = InferenceObservation {
            dst_addr: "198.51.100.9:8080".to_owned(),
            dst_port: 8_080,
            http_path: Some("/completion/".to_owned()),
            http_headers: vec![("host".to_owned(), "sub.llm.internal.acme.:8080".to_owned())],
            ..Default::default()
        };
        let extra_ep = sniffer.analyze_endpoint(&extra_obs);
        assert!(extra_ep.raw_ip_without_sni);
        assert_eq!(
            extra_ep.matched_llm_host.as_deref(),
            Some("sub.llm.internal.acme")
        );
        assert_eq!(extra_ep.matched_llm_path.as_deref(), Some("/completion"));

        // 4. Whitespace-padded valid `X-Caplock-Lineage` header still authorizes cleanly;
        //    forged lineage to raw IP (no LLM path/host) still alerts Critical!
        let valid_lineage =
            LineageTaintV1::new(0x1111_2222_3333_4444, 0, TAINT_I_SIGNED, FLAG_EBDP_OK);
        let padded_auth = InferenceObservation {
            ts_ms: 2_000,
            pid_tgid: pid_tgid(3301),
            dst_addr: "api.openai.com".to_owned(),
            dst_port: 443,
            http_path: Some("/v1/chat/completions".to_owned()),
            http_headers: vec![(
                " X-Caplock-Lineage ".to_owned(),
                valid_lineage.encode_hex(&key),
            )],
            ..Default::default()
        };
        assert!(sniffer.inspect_inference(&padded_auth).is_none());

        let forged_raw_ip = InferenceObservation {
            ts_ms: 2_100,
            pid_tgid: pid_tgid(3302),
            dst_addr: "203.0.113.88".to_owned(),
            dst_port: 443,
            http_headers: vec![("baggage".to_owned(), "CAPLOCK-LINEAGE=deadbeef".to_owned())],
            ..Default::default()
        };
        let forged_alert = sniffer
            .inspect_inference(&forged_raw_ip)
            .expect("forged lineage to raw IP MUST alert");
        assert_eq!(forged_alert.severity, OcsfSeverityId::Critical);
        assert!(forged_alert
            .signals
            .iter()
            .any(|s| s == "FORGED_CAPLOCK_LINEAGE"));
    }

    #[test]
    fn canary_base64_all_padding_and_url_safe_variants_and_hex_case() {
        use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

        let mut monitor = CanaryMonitor::with_key(TEST_NODE_SPIFFE, [0x33u8; 32]);
        // Craft tokens of lengths 12 (0 mod 3), 13 (1 mod 3 -> `==`), and 14 (2 mod 3 -> `=`)
        // containing `>?>?` so standard Base64 produces `+`/`/` while URL-safe produces `-`/`_`!
        let tokens = [
            ("tok-len12", "AB>?>?CD>?>?"),         // 12 bytes
            ("tok-len13", "AB>?>?CD>?>?X"),        // 13 bytes -> `==` padding
            ("tok-len14", "AB>?>?CD>?>?XY"),       // 14 bytes -> `=` padding
            ("tok-len20", "AKIA>?>?12345678>?>?"), // 20 bytes -> `=` padding
        ];
        for (id, tok) in tokens {
            monitor
                .plant_canary(CanarySpec {
                    canary_id: id.to_owned(),
                    kind: Some(CanaryKind::Custom),
                    token_value: Some(tok.to_owned()),
                    ..Default::default()
                })
                .expect("plant");
        }

        let ctx = PayloadInspectionContext {
            ts_ms: 42_000,
            pid_tgid: pid_tgid(7001),
            proc_path: Some("/tmp/exfil".to_owned()),
            ..Default::default()
        };

        for (id, tok) in tokens {
            let std_pad = STANDARD.encode(tok.as_bytes());
            let std_nopad = STANDARD_NO_PAD.encode(tok.as_bytes());
            let url_pad = URL_SAFE.encode(tok.as_bytes());
            let url_nopad = URL_SAFE_NO_PAD.encode(tok.as_bytes());
            assert_ne!(
                std_pad, url_pad,
                "test token `{id}` must exercise +// vs -/_"
            );

            for (variant, encoded) in [
                ("std_pad", std_pad),
                ("std_nopad", std_nopad),
                ("url_pad", url_pad),
                ("url_nopad", url_nopad),
            ] {
                let payload = format!("drop={encoded}&end=1");
                let trips = monitor.inspect_payload(&ctx, payload.as_bytes());
                assert!(
                    trips.iter().any(|t| t.canary_id == id
                        && t.surface == CanaryTriggerSurface::PayloadExfiltrationBase64),
                    "token `{id}` variant `{variant}` (`{encoded}`) MUST trip Base64"
                );
            }

            // Test all 3 byte-alignment offsets in both STANDARD and URL_SAFE!
            for prefix in ["", "a", "ab"] {
                let wrapped = format!("{prefix}{tok}tail");
                for enc in [
                    STANDARD.encode(wrapped.as_bytes()),
                    URL_SAFE.encode(wrapped.as_bytes()),
                    URL_SAFE_NO_PAD.encode(wrapped.as_bytes()),
                ] {
                    let trips = monitor.inspect_payload(&ctx, enc.as_bytes());
                    assert!(
                        trips.iter().any(|t| t.canary_id == id
                            && t.surface == CanaryTriggerSurface::PayloadExfiltrationBase64),
                        "token `{id}` offset prefix `{prefix}` MUST trip Base64"
                    );
                }
            }

            // Test lowercase, uppercase, and mixed-case hex!
            let hex_lo = hex::encode(tok.as_bytes());
            let hex_hi = hex::encode_upper(tok.as_bytes());
            let hex_mix: String = hex_lo
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if i % 2 == 0 {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect();
            for h in [hex_lo, hex_hi, hex_mix] {
                let trips = monitor.inspect_payload(&ctx, h.as_bytes());
                assert!(trips.iter().any(|t| t.canary_id == id
                    && t.surface == CanaryTriggerSurface::PayloadExfiltrationHex));
            }
        }
    }

    #[test]
    fn canary_empty_binary_non_utf8_partial_and_near_miss_zero_fp() {
        use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

        let mut monitor = CanaryMonitor::with_key(TEST_NODE_SPIFFE, [0x42u8; 32]);
        let tok = "AKIA1234567890ABCDEF"; // 20 bytes (20 % 3 == 2 - classic unaligned tail!)
        monitor
            .plant_canary(CanarySpec {
                canary_id: "aws-nearmiss".to_owned(),
                kind: Some(CanaryKind::AwsAccessKey),
                token_value: Some(tok.to_owned()),
                ..Default::default()
            })
            .expect("plant");

        let ctx = PayloadInspectionContext {
            ts_ms: 50_000,
            pid_tgid: pid_tgid(7002),
            ..Default::default()
        };

        // 1. Empty payload & max_inspect_bytes == 0 -> 0 trips, no panic.
        assert!(monitor.inspect_payload(&ctx, b"").is_empty());
        let mut zero_cap = CanaryMonitor::new(CanaryConfig {
            max_inspect_bytes: 0,
            ..Default::default()
        });
        zero_cap
            .plant_synthetic("z1", CanaryKind::AwsAccessKey, None, None, None, None)
            .expect("plant");
        assert!(zero_cap.inspect_payload(&ctx, tok.as_bytes()).is_empty());

        // 2. Arbitrary binary non-UTF8 buffers without canary -> 0 trips; with embedded canary -> caught!
        let bad_utf8: Vec<u8> = vec![0x00, 0xFF, 0xFE, 0x80, 0xC0, 0xAF, 0xED, 0xA0, 0x80, 0x01];
        assert!(monitor.inspect_payload(&ctx, &bad_utf8).is_empty());

        let mut bin_with_raw = bad_utf8.clone();
        bin_with_raw.extend_from_slice(tok.as_bytes());
        bin_with_raw.extend_from_slice(&bad_utf8);
        let raw_trips = monitor.inspect_payload(&ctx, &bin_with_raw);
        assert_eq!(raw_trips.len(), 1);
        assert_eq!(
            raw_trips[0].surface,
            CanaryTriggerSurface::PayloadExfiltrationRaw
        );

        // 3. Partial / split tokens (raw, Base64, hex) -> ZERO false positives!
        let partial_head = &tok[..tok.len() - 1];
        let partial_tail = &tok[1..];
        let partial_half1 = &tok[..10];
        let partial_half2 = &tok[10..];
        for partial in [partial_head, partial_tail, partial_half1, partial_half2] {
            assert!(monitor.inspect_payload(&ctx, partial.as_bytes()).is_empty());
            assert!(monitor
                .inspect_payload(&ctx, STANDARD.encode(partial.as_bytes()).as_bytes())
                .is_empty());
            assert!(monitor
                .inspect_payload(&ctx, STANDARD_NO_PAD.encode(partial.as_bytes()).as_bytes())
                .is_empty());
            assert!(monitor
                .inspect_payload(&ctx, URL_SAFE_NO_PAD.encode(partial.as_bytes()).as_bytes())
                .is_empty());
            assert!(monitor
                .inspect_payload(&ctx, hex::encode(partial.as_bytes()).as_bytes())
                .is_empty());
        }

        // 4. 1-byte near-miss tokens (differing ONLY in first, last, or middle byte!) -> ZERO FP!
        let near_misses = [
            "BKIA1234567890ABCDEF", // 1st byte flipped
            "AKIA1234567890ABCDEG", // last byte flipped (previously FP in Base64!)
            "AKIA1234567890ABCDXX", // last 2 bytes flipped (previously FP in Base64!)
            "XXIA1234567890ABCDEF", // first 2 bytes flipped (previously FP in Base64!)
            "XKIA1234567890ABCDEX", // first & last bytes flipped (previously FP in Base64!)
            "AKIA12345X7890ABCDEF", // middle byte flipped
        ];
        for nm in near_misses {
            assert!(
                monitor.inspect_payload(&ctx, nm.as_bytes()).is_empty(),
                "raw near-miss `{nm}` must NOT trip"
            );
            for enc in [
                STANDARD.encode(nm.as_bytes()),
                STANDARD_NO_PAD.encode(nm.as_bytes()),
                URL_SAFE.encode(nm.as_bytes()),
                URL_SAFE_NO_PAD.encode(nm.as_bytes()),
                STANDARD.encode(format!("a{nm}z").as_bytes()),
                STANDARD.encode(format!("ab{nm}z").as_bytes()),
                hex::encode(nm.as_bytes()),
            ] {
                assert!(
                    monitor.inspect_payload(&ctx, enc.as_bytes()).is_empty(),
                    "encoded near-miss `{nm}` (`{enc}`) MUST produce 0 FP"
                );
            }
        }

        // 5. Payload containing a Base64 near-miss FIRST and the real Base64 canary SECOND -> caught!
        let combined = format!(
            "decoy={} real={}",
            STANDARD.encode("AKIA1234567890ABCDEG"),
            STANDARD.encode(tok)
        );
        let hits = monitor.inspect_payload(&ctx, combined.as_bytes());
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].surface,
            CanaryTriggerSurface::PayloadExfiltrationBase64
        );
    }

    #[test]
    fn canary_constant_time_prefix_fingerprint_edge_cases() {
        let mut monitor = CanaryMonitor::with_key(TEST_NODE_SPIFFE, [0x99u8; 32]);
        let tok = "AKIA0123456789ABCDEF";
        monitor
            .plant_canary(CanarySpec {
                canary_id: "ct-test".to_owned(),
                kind: Some(CanaryKind::AwsAccessKey),
                token_value: Some(tok.to_owned()),
                ..Default::default()
            })
            .expect("plant");
        monitor
            .plant_canary(CanarySpec {
                canary_id: "short-path".to_owned(),
                kind: Some(CanaryKind::FileTrap),
                file_path: Some("/tmp/a".to_owned()),
                ..Default::default()
            })
            .expect("plant short path");

        // Exact 12-byte prefix and full token both verify true.
        assert!(monitor.verify_prefix_fingerprint("ct-test", tok));
        assert!(monitor.verify_prefix_fingerprint("ct-test", &tok[..12]));
        assert!(monitor.verify_prefix_fingerprint("ct-test", "AKIA01234567XXXX"));

        // 1-bit flip at byte 0 or byte 11 -> false.
        assert!(!monitor.verify_prefix_fingerprint("ct-test", "BKIA0123456789ABCDEF"));
        assert!(!monitor.verify_prefix_fingerprint("ct-test", "AKIA0123456889ABCDEF"));
        // Shorter than 12 bytes -> false.
        assert!(!monitor.verify_prefix_fingerprint("ct-test", ""));
        assert!(!monitor.verify_prefix_fingerprint("ct-test", &tok[..11]));
        // Unknown canary -> false.
        assert!(!monitor.verify_prefix_fingerprint("does-not-exist", tok));
        // Multi-byte UTF-8 candidate crossing byte 12 -> no UTF-8 slicing panic!
        assert!(!monitor.verify_prefix_fingerprint("ct-test", "🦀🦀🦀🦀🦀"));

        // Short file-path-only canary (<12 bytes).
        assert!(monitor.verify_prefix_fingerprint("short-path", "/tmp/a"));
        assert!(!monitor.verify_prefix_fingerprint("short-path", "/tmp/b"));
    }

    #[test]
    fn engine_correlation_window_exact_boundary_clock_skew_and_u64_max() {
        let mut sniffer = JitLlmSniffer::new(JitLlmConfig {
            node_spiffe_id: TEST_NODE_SPIFFE.to_owned(),
            correlation_window_ms: 5_000,
            ..Default::default()
        });

        let inf = InferenceObservation {
            ts_ms: 100_000,
            pid_tgid: pid_tgid(8100),
            proc_path: Some("/tmp/boundary".to_owned()),
            dst_addr: "api.openai.com".to_owned(),
            dst_port: 443,
            http_path: Some("/v1/chat/completions".to_owned()),
            ..Default::default()
        };
        assert!(sniffer.inspect_inference(&inf).is_some());

        // 1. Clock skew / backwards timestamps (`ts_exec < ts_llm`) -> None, NO underflow!
        for ts_ms in [0_u64, 50_000, 99_999] {
            let backwards = CausalEdge {
                ts_ns: ts_ms * 1_000_000,
                pid_tgid: pid_tgid(8100),
                op_code: CausalOpCode::Memfd.as_u8(),
                ..Default::default()
            };
            assert!(
                sniffer.correlate_edge(&backwards, None).is_none(),
                "backwards timestamp {ts_ms} < 100_000 must NOT correlate or underflow"
            );
        }

        // 2. Exact boundary `dt == window_ms` (105_000 - 100_000 == 5_000) -> MATCHES!
        let exact = CausalEdge {
            ts_ns: 105_000 * 1_000_000,
            pid_tgid: pid_tgid(8100),
            op_code: CausalOpCode::Memfd.as_u8(),
            ..Default::default()
        };
        assert!(sniffer.correlate_edge(&exact, None).is_some());

        // 3. Exact boundary `dt == window_ms + 1` (105_001 - 100_000 == 5_001) -> EXPIRED!
        let expired = CausalEdge {
            ts_ns: 105_001 * 1_000_000,
            pid_tgid: pid_tgid(8100),
            op_code: CausalOpCode::Memfd.as_u8(),
            ..Default::default()
        };
        assert!(sniffer.correlate_edge(&expired, None).is_none());

        // 4. Zero-width correlation window (`window_ms == 0`): `dt == 0` hits, `dt == 1` misses.
        let mut zero_win = JitLlmSniffer::new(JitLlmConfig {
            correlation_window_ms: 0,
            ..Default::default()
        });
        assert!(zero_win.inspect_inference(&inf).is_some());
        let same_ms = CausalEdge {
            ts_ns: 100_000 * 1_000_000,
            pid_tgid: pid_tgid(8100),
            op_code: CausalOpCode::MmapExec.as_u8(),
            ..Default::default()
        };
        let next_ms = CausalEdge {
            ts_ns: 100_001 * 1_000_000,
            pid_tgid: pid_tgid(8100),
            op_code: CausalOpCode::MmapExec.as_u8(),
            ..Default::default()
        };
        assert!(zero_win.correlate_edge(&same_ms, None).is_some());
        assert!(zero_win.correlate_edge(&next_ms, None).is_none());

        // 5. `u64::MAX` timestamps: NO overflow/underflow in sniffer, cadence, or alerts!
        let max_edge_ms = u64::MAX / 1_000_000;
        let max_inf = InferenceObservation {
            ts_ms: max_edge_ms,
            pid_tgid: pid_tgid(8101),
            dst_addr: "api.openai.com".to_owned(),
            dst_port: 443,
            http_path: Some("/v1/chat/completions".to_owned()),
            ..Default::default()
        };
        assert!(sniffer.inspect_inference(&max_inf).is_some());
        let max_edge = CausalEdge {
            ts_ns: u64::MAX,
            pid_tgid: pid_tgid(8101),
            op_code: CausalOpCode::Memfd.as_u8(),
            ..Default::default()
        };
        let max_hit = sniffer
            .correlate_edge(&max_edge, None)
            .expect("u64::MAX edge_ts matches u64::MAX/1e6 inference");
        assert_eq!(max_hit.detected_at_ms, max_edge_ms);

        // Inference at `u64::MAX` ms with edge at `u64::MAX` ns (`edge_ms < u64::MAX`) -> None, no underflow!
        let u64max_ms_inf = InferenceObservation {
            ts_ms: u64::MAX,
            pid_tgid: pid_tgid(8102),
            dst_addr: "api.openai.com".to_owned(),
            dst_port: 443,
            http_path: Some("/v1/chat/completions".to_owned()),
            ..Default::default()
        };
        assert!(sniffer.inspect_inference(&u64max_ms_inf).is_some());
        let under_max_edge = CausalEdge {
            ts_ns: u64::MAX,
            pid_tgid: pid_tgid(8102),
            op_code: CausalOpCode::Memfd.as_u8(),
            ..Default::default()
        };
        assert!(sniffer.correlate_edge(&under_max_edge, None).is_none());

        // Backwards and u64::MAX timestamps in cadence analyzer.
        assert!(sniffer
            .analyze_cadence(&[5_000, 4_000, 3_000, 2_000, 1_000])
            .is_none());
        let max_cad = sniffer
            .analyze_cadence(&[u64::MAX - 90, u64::MAX - 60, u64::MAX - 30, u64::MAX])
            .expect("u64::MAX cadence");
        assert!(max_cad.matches_token_cadence);
    }

    #[test]
    fn engine_deterministic_fifo_eviction_and_cycle_safety_under_massive_pid_churn() {
        let mut sniffer = JitLlmSniffer::new(JitLlmConfig {
            node_spiffe_id: TEST_NODE_SPIFFE.to_owned(),
            max_pending_inferences: 32,
            max_tracked_processes: 64,
            max_streaming_flows: 16,
            correlation_window_ms: 60_000,
            ..Default::default()
        });

        for i in 1..=5_000_u32 {
            let obs = InferenceObservation {
                ts_ms: 10_000 + u64::from(i),
                pid_tgid: pid_tgid(i),
                parent_pid_tgid: pid_tgid(i.saturating_sub(1)),
                dst_addr: "api.openai.com".to_owned(),
                dst_port: 443,
                http_path: Some("/v1/chat/completions".to_owned()),
                ..Default::default()
            };
            let _ = sniffer.inspect_inference(&obs);
            let _ = sniffer.record_sse_chunk(
                u64::from(i),
                &obs,
                SseChunkObservation {
                    ts_ms: 10_000 + u64::from(i),
                    payload: "data: {\"choices\":[{\"delta\":{\"content\":\"x\"}}]}\n\n".to_owned(),
                },
            );
        }

        assert_eq!(sniffer.stats().pending_inferences, 32);
        assert_eq!(sniffer.stats().tracked_processes, 64);

        // Deterministic FIFO eviction: earliest PIDs (1..=4968) evicted, latest 32 (4969..=5000) retained!
        let evicted_edge = CausalEdge {
            ts_ns: 20_000 * 1_000_000,
            pid_tgid: pid_tgid(1),
            op_code: CausalOpCode::Memfd.as_u8(),
            ..Default::default()
        };
        assert!(sniffer.correlate_edge(&evicted_edge, None).is_none());

        for retained_pid in [4_969_u32, 4_985, 5_000] {
            let edge = CausalEdge {
                ts_ns: 20_000 * 1_000_000,
                pid_tgid: pid_tgid(retained_pid),
                op_code: CausalOpCode::Memfd.as_u8(),
                ..Default::default()
            };
            assert!(
                sniffer.correlate_edge(&edge, None).is_some(),
                "retained PID {retained_pid} must still correlate after FIFO eviction"
            );
        }

        // PID-reuse parent cycle (A -> B -> A) must terminate cleanly without infinite loop.
        let fork_ab = CausalEdge {
            ts_ns: 21_000 * 1_000_000,
            pid_tgid: pid_tgid(90_002),
            parent_pid_tgid: pid_tgid(90_001),
            op_code: CausalOpCode::Fork.as_u8(),
            ..Default::default()
        };
        let fork_ba = CausalEdge {
            ts_ns: 21_001 * 1_000_000,
            pid_tgid: pid_tgid(90_001),
            parent_pid_tgid: pid_tgid(90_002),
            op_code: CausalOpCode::Fork.as_u8(),
            ..Default::default()
        };
        let exec_cycle = CausalEdge {
            ts_ns: 21_002 * 1_000_000,
            pid_tgid: pid_tgid(90_002),
            parent_pid_tgid: pid_tgid(90_001),
            op_code: CausalOpCode::Memfd.as_u8(),
            ..Default::default()
        };
        assert!(sniffer.correlate_edge(&fork_ab, None).is_none());
        assert!(sniffer.correlate_edge(&fork_ba, None).is_none());
        assert!(sniffer.correlate_edge(&exec_cycle, None).is_none());
    }

    #[test]
    fn engine_three_signal_invariant_pairs_no_fp_and_all_three_trigger() {
        let mut engine = SnifferEngine::new(SnifferConfig::for_node(TEST_NODE_SPIFFE));

        let steady_non_llm_chunks: Vec<SseChunkObservation> = (0..5_u64)
            .map(|i| SseChunkObservation {
                ts_ms: 10_000 + i * 40,
                payload: format!("tick={i}\n"),
            })
            .collect();

        // Pair (Signal 1 weak SNI + Signal 3 memfd) WITHOUT Signal 2 -> 0 alerts (NO FP!).
        let s1_only = InferenceObservation {
            ts_ms: 10_000,
            pid_tgid: pid_tgid(6001),
            proc_path: Some("/usr/bin/curl".to_owned()),
            dst_addr: "api.openai.com".to_owned(),
            dst_port: 443,
            sni: Some("api.openai.com".to_owned()),
            http_method: Some("GET".to_owned()),
            http_path: Some("/robots.txt".to_owned()),
            ..Default::default()
        };
        assert!(engine.inspect_inference(&s1_only).is_empty());
        let s3_pid1 = CausalEdge {
            ts_ns: 10_500 * 1_000_000,
            pid_tgid: pid_tgid(6001),
            op_code: CausalOpCode::Memfd.as_u8(),
            ..Default::default()
        };
        assert!(
            engine.analyze_edge(&s3_pid1, None).is_empty(),
            "weak Signal 1 + Signal 3 without Signal 2 MUST NOT fire false positive"
        );

        // Pair (Signal 2 cadence-only non-LLM + Signal 3 memfd) WITHOUT Signal 1 -> 0 alerts (NO FP!).
        let s2_only = InferenceObservation {
            ts_ms: 10_000,
            pid_tgid: pid_tgid(6002),
            proc_path: Some("/app/metrics-streamer".to_owned()),
            dst_addr: "metrics.internal.corp".to_owned(),
            dst_port: 443,
            sni: Some("metrics.internal.corp".to_owned()),
            http_method: Some("GET".to_owned()),
            http_path: Some("/stream".to_owned()),
            sse_chunks: steady_non_llm_chunks.clone(),
            ..Default::default()
        };
        assert!(engine.inspect_inference(&s2_only).is_empty());
        let s3_pid2 = CausalEdge {
            ts_ns: 10_500 * 1_000_000,
            pid_tgid: pid_tgid(6002),
            op_code: CausalOpCode::Memfd.as_u8(),
            ..Default::default()
        };
        assert!(
            engine.analyze_edge(&s3_pid2, None).is_empty(),
            "non-LLM cadence Signal 2 + Signal 3 without Signal 1 MUST NOT fire false positive"
        );

        // Signal 3 alone WITHOUT Signal 1 or Signal 2 -> 0 alerts!
        let s3_alone = CausalEdge {
            ts_ns: 10_500 * 1_000_000,
            pid_tgid: pid_tgid(6003),
            op_code: CausalOpCode::Memfd.as_u8(),
            ..Default::default()
        };
        assert!(engine.analyze_edge(&s3_alone, None).is_empty());

        // Pair (Signal 1 weak SNI + Signal 2 steady cadence) WITHOUT Signal 3 -> Beacon ONLY, NO ExecChain!
        let s1_and_s2 = InferenceObservation {
            ts_ms: 10_000,
            pid_tgid: pid_tgid(6004),
            proc_path: Some("/tmp/stealth-agent".to_owned()),
            dst_addr: "api.openai.com".to_owned(),
            dst_port: 443,
            sni: Some("api.openai.com".to_owned()),
            http_path: Some("/custom".to_owned()),
            sse_chunks: steady_non_llm_chunks,
            ..Default::default()
        };
        let beacon_alerts = engine.inspect_inference(&s1_and_s2);
        assert_eq!(beacon_alerts.len(), 1);
        assert_eq!(beacon_alerts[0].kind, AlertKind::JitLlmBeacon);
        assert_eq!(engine.stats().jit_llm_exec_chain_alerts, 0);

        // ALL 3 signals (Signal 1 + Signal 2 + Signal 3) -> Critical JitLlmExecChain!
        let s3_pid4 = CausalEdge {
            ts_ns: 10_500 * 1_000_000,
            pid_tgid: pid_tgid(6004),
            op_code: CausalOpCode::Memfd.as_u8(),
            ..Default::default()
        };
        let exec_alerts = engine.analyze_edge(&s3_pid4, None);
        assert_eq!(exec_alerts.len(), 1);
        assert_eq!(exec_alerts[0].kind, AlertKind::JitLlmExecChain);
        assert_eq!(exec_alerts[0].severity, OcsfSeverityId::Critical);
        assert_eq!(exec_alerts[0].confidence_bps, 9_400);
    }

    #[test]
    fn alert_trace_id_all_zero_rejected_and_inference_canary_in_sse_and_path() {
        // All-zero OTel trace_id is invalid per W3C spec -> derive deterministic non-zero BLAKE3 trace_id.
        let zero_tid = derive_trace_id(
            Some("00000000000000000000000000000000"),
            TEST_NODE_SPIFFE,
            pid_tgid(1),
            u64::MAX,
            "alert-1",
        );
        assert_eq!(zero_tid.len(), 32);
        assert_ne!(zero_tid, "00000000000000000000000000000000");

        // Uppercase or wrong-length lineage_hex is not reused verbatim.
        let upper_tid = derive_trace_id(
            Some("0194B8F27C417E20000000048008B74B"),
            TEST_NODE_SPIFFE,
            pid_tgid(1),
            123,
            "alert-2",
        );
        assert_ne!(upper_tid, "0194B8F27C417E20000000048008B74B");

        // Valid 32-char lowercase non-zero lineage_hex is reused 1:1.
        let valid_hex = "0194b8f27c417e20000000048008b74b";
        assert_eq!(
            derive_trace_id(Some(valid_hex), TEST_NODE_SPIFFE, 0, 0, "a"),
            valid_hex
        );

        // Custom taint_c bit decoded cleanly.
        assert!(decode_taint_c_labels(1 << 31).contains(&"TAINT_C_CUSTOM"));

        // Canary exfiltrated inside `obs.sse_chunks` or `obs.http_path` during `inspect_inference`!
        let mut engine = SnifferEngine::new(SnifferConfig::for_node(TEST_NODE_SPIFFE));
        let decoy = engine
            .canary_monitor_mut()
            .plant_synthetic(
                "sse-path-decoy",
                CanaryKind::AwsAccessKey,
                None,
                None,
                None,
                None,
            )
            .expect("plant");
        let tok = decoy.token_value.expect("tok");

        let obs_path = InferenceObservation {
            ts_ms: 1_000,
            pid_tgid: pid_tgid(9500),
            dst_addr: "example.com".to_owned(),
            dst_port: 443,
            http_path: Some(format!("/leak?k={tok}")),
            ..Default::default()
        };
        let path_alerts = engine.inspect_inference(&obs_path);
        assert!(path_alerts
            .iter()
            .any(|a| a.kind == AlertKind::CheatCanaryTrip));

        let obs_sse = InferenceObservation {
            ts_ms: 2_000,
            pid_tgid: pid_tgid(9501),
            dst_addr: "example.com".to_owned(),
            dst_port: 443,
            sse_chunks: vec![SseChunkObservation {
                ts_ms: 2_010,
                payload: format!("data: {{\"leak\":\"{tok}\"}}\n\n"),
            }],
            ..Default::default()
        };
        let sse_alerts = engine.inspect_inference(&obs_sse);
        assert!(sse_alerts
            .iter()
            .any(|a| a.kind == AlertKind::CheatCanaryTrip));
    }

    // =========================================================================
    // v0.2.0: Proptest Suite (128-case CHeaT SIMD AhoCorasick Equivalence & 0-FPR)
    //         + JitLlmSniffer Zero-Alloc & VecDeque Eviction Tests
    // =========================================================================

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 128,
            failure_persistence: None,
            ..proptest::prelude::ProptestConfig::default()
        })]

        #[test]
        fn proptest_canary_inspect_payload_raw_b64_std_url_and_mixed_hex_equivalence(
            prefix in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
            suffix in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
            hex_upper_mask in proptest::collection::vec(proptest::prelude::any::<bool>(), 1..128),
            canary_idx in 0usize..5usize,
            use_no_pad in proptest::prelude::any::<bool>(),
        ) {
            use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

            let mut monitor = CanaryMonitor::with_key(TEST_NODE_SPIFFE, [0x5A; 32]);
            let suite = monitor.plant_default_suite().expect("plant default suite");
            let target = &suite[canary_idx];
            let token = target.token_value.as_deref().expect("token");
            let ctx = PayloadInspectionContext {
                ts_ms: 1_798_234_900_000,
                pid_tgid: pid_tgid(7001),
                ..Default::default()
            };

            // 1. Raw token embedded between arbitrary binary prefix & suffix.
            let mut raw_payload = prefix.clone();
            raw_payload.extend_from_slice(token.as_bytes());
            raw_payload.extend_from_slice(&suffix);
            let raw_trips = monitor.inspect_payload(&ctx, &raw_payload);
            proptest::prop_assert!(
                raw_trips.iter().any(|t| t.canary_id == target.canary_id
                    && t.surface == CanaryTriggerSurface::PayloadExfiltrationRaw),
                "expected Raw trip for {}",
                target.canary_id
            );

            // 2. Standard Base64 of (prefix || token || suffix) at arbitrary 0/1/2 alignment offset.
            let b64_std = if use_no_pad {
                STANDARD_NO_PAD.encode(&raw_payload)
            } else {
                STANDARD.encode(&raw_payload)
            };
            let mut b64_std_wrapped = b"{\"blob\":\"".to_vec();
            b64_std_wrapped.extend_from_slice(b64_std.as_bytes());
            b64_std_wrapped.extend_from_slice(b"\"}");
            let std_trips = monitor.inspect_payload(&ctx, &b64_std_wrapped);
            proptest::prop_assert!(
                std_trips.iter().any(|t| t.canary_id == target.canary_id
                    && t.surface == CanaryTriggerSurface::PayloadExfiltrationBase64),
                "expected Base64-std trip for {} (prefix_len={})",
                target.canary_id,
                prefix.len()
            );

            // 3. URL-safe Base64 of (prefix || token || suffix) at arbitrary alignment offset.
            let b64_url = if use_no_pad {
                URL_SAFE_NO_PAD.encode(&raw_payload)
            } else {
                URL_SAFE.encode(&raw_payload)
            };
            let mut b64_url_wrapped = b"q=".to_vec();
            b64_url_wrapped.extend_from_slice(b64_url.as_bytes());
            b64_url_wrapped.extend_from_slice(b"&v=1");
            let url_trips = monitor.inspect_payload(&ctx, &b64_url_wrapped);
            proptest::prop_assert!(
                url_trips.iter().any(|t| t.canary_id == target.canary_id
                    && t.surface == CanaryTriggerSurface::PayloadExfiltrationBase64),
                "expected Base64-url trip for {} (prefix_len={})",
                target.canary_id,
                prefix.len()
            );

            // 4. Mixed-case Hex encoding of token embedded in arbitrary binary payload.
            let hex_lower = hex::encode(token.as_bytes());
            let mixed_hex: String = hex_lower
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if hex_upper_mask[i % hex_upper_mask.len()] {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect();
            let mut hex_payload = prefix;
            hex_payload.extend_from_slice(mixed_hex.as_bytes());
            hex_payload.extend_from_slice(&suffix);
            let hex_trips = monitor.inspect_payload(&ctx, &hex_payload);
            proptest::prop_assert!(
                hex_trips.iter().any(|t| t.canary_id == target.canary_id
                    && t.surface == CanaryTriggerSurface::PayloadExfiltrationHex),
                "expected Hex trip for {}",
                target.canary_id
            );

            // 5. Priority invariant: Hex appearing BEFORE Raw in payload still reports Raw!
            let mut prio_payload = mixed_hex.into_bytes();
            prio_payload.extend_from_slice(b"|sep|");
            prio_payload.extend_from_slice(token.as_bytes());
            let prio_trips = monitor.inspect_payload(&ctx, &prio_payload);
            let matched = prio_trips
                .iter()
                .find(|t| t.canary_id == target.canary_id)
                .expect("expected priority trip");
            proptest::prop_assert_eq!(matched.surface, CanaryTriggerSurface::PayloadExfiltrationRaw);
        }

        #[test]
        fn proptest_canary_inspect_payload_zero_fpr_on_random_binary_and_case_mismatch(
            noise in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..2048),
        ) {
            let mut monitor = CanaryMonitor::with_key(TEST_NODE_SPIFFE, [0xA5; 32]);
            let suite = monitor.plant_default_suite().expect("plant suite");
            let ctx = PayloadInspectionContext {
                ts_ms: 1_798_234_901_000,
                pid_tgid: pid_tgid(7002),
                ..Default::default()
            };

            // Random binary bytes must achieve 0.00% FPR.
            let trips = monitor.inspect_payload(&ctx, &noise);
            proptest::prop_assert!(trips.is_empty(), "unexpected false positive on random binary");

            // Case-swapped raw token must NOT trip Raw (Raw matching is exact-case!).
            let tok = suite[0].token_value.as_deref().expect("aws token");
            let inverted_case: String = tok
                .chars()
                .map(|c| {
                    if c.is_ascii_uppercase() {
                        c.to_ascii_lowercase()
                    } else if c.is_ascii_lowercase() {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect();
            proptest::prop_assert_ne!(inverted_case.as_str(), tok);
            let case_trips = monitor.inspect_payload(&ctx, inverted_case.as_bytes());
            proptest::prop_assert!(
                case_trips.is_empty(),
                "case-swapped raw token must not false-positive"
            );
        }
    }

    #[test]
    fn canary_prefilter_invalidates_on_plant_handles_long_token_heap_fallback_and_empty_maps() {
        let mut monitor = CanaryMonitor::with_key(TEST_NODE_SPIFFE, [0x6B; 32]);
        let ctx = PayloadInspectionContext {
            ts_ms: 9_000,
            pid_tgid: pid_tgid(7100),
            ..Default::default()
        };

        // Empty file/socket maps short-circuit evaluate_edge cleanly.
        let open_edge = CausalEdge {
            ts_ns: 9_000 * 1_000_000,
            pid_tgid: pid_tgid(7100),
            op_code: CausalOpCode::Open.as_u8(),
            ..Default::default()
        };
        assert!(monitor
            .evaluate_edge(&open_edge, Some("/app/svc"), Some("file:///etc/hosts"))
            .is_none());

        // Plant canary 1, compile prefilter via inspect_payload.
        let c1 = monitor
            .plant_synthetic(
                "canary-one",
                CanaryKind::AwsAccessKey,
                None,
                None,
                None,
                None,
            )
            .expect("plant c1");
        assert!(monitor.inspect_payload(&ctx, b"benign traffic").is_empty());
        assert_eq!(
            monitor
                .inspect_payload(&ctx, c1.token_value.as_deref().expect("t1").as_bytes())
                .len(),
            1
        );

        // Plant canary 2 with a >190-byte custom token (invalidates prefilter & exercises
        // Base64 heap-fallback decoder path cleanly!).
        let long_token = format!("bh_long_canary_{}", "Z9xQ7mK3pL".repeat(22));
        assert!(long_token.len() > 220);
        monitor
            .plant_canary(CanarySpec {
                canary_id: "canary-long".to_owned(),
                kind: Some(CanaryKind::Custom),
                token_value: Some(long_token.clone()),
                ..Default::default()
            })
            .expect("plant long");

        // Arbitrary offset (1-byte prefix) Standard Base64 of the >220B token MUST trigger!
        let mut prefixed = vec![0x42u8];
        prefixed.extend_from_slice(long_token.as_bytes());
        prefixed.push(0x99u8);
        let b64 = STANDARD.encode(&prefixed);
        let trips = monitor.inspect_payload(&ctx, b64.as_bytes());
        assert_eq!(trips.len(), 1);
        assert_eq!(trips[0].canary_id, "canary-long");
        assert_eq!(
            trips[0].surface,
            CanaryTriggerSurface::PayloadExfiltrationBase64
        );
    }

    #[test]
    fn jit_llm_zero_alloc_header_prescan_and_mixed_case_baggage_equivalence() {
        let key = test_session_key();
        let mut sniffer = JitLlmSniffer::new(JitLlmConfig {
            node_spiffe_id: TEST_NODE_SPIFFE.to_owned(),
            lineage_session_key: Some(key),
            ..Default::default()
        });

        // 1. Many benign headers without X-Caplock-Lineage / baggage -> zero-alloc fast path -> unauthorized alert.
        let mut benign_headers = Vec::new();
        for i in 0..20 {
            benign_headers.push((format!("X-Custom-Header-{i}"), format!("value-{i}")));
        }
        benign_headers.push(("openai-version".to_owned(), "2026-01-01".to_owned()));
        let unauth_obs = InferenceObservation {
            ts_ms: 10_000,
            pid_tgid: pid_tgid(8100),
            dst_addr: "api.openai.com".to_owned(),
            dst_port: 443,
            http_path: Some("/v1/chat/completions".to_owned()),
            http_headers: benign_headers,
            ..Default::default()
        };
        assert!(sniffer.inspect_inference(&unauth_obs).is_some());
        assert_eq!(sniffer.stats().authorized_bypassed, 0);

        // 2. Mixed-case W3C `Baggage` header with `CAPLOCK-LINEAGE=` -> normalized and authorized!
        let lineage = LineageTaintV1::new(
            0x0194_b8f2_7c41_7e20,
            TAINT_C_CLEAN,
            TAINT_I_SIGNED,
            FLAG_EBDP_OK,
        );
        let baggage_obs = InferenceObservation {
            ts_ms: 10_100,
            pid_tgid: pid_tgid(8101),
            dst_addr: "api.openai.com".to_owned(),
            dst_port: 443,
            http_path: Some("/v1/chat/completions".to_owned()),
            http_headers: vec![
                ("X-Noise".to_owned(), "ignored".to_owned()),
                (
                    "  Baggage ".to_owned(),
                    format!("env=prod, CAPLOCK-LINEAGE={}", lineage.encode_hex(&key)),
                ),
            ],
            ..Default::default()
        };
        assert!(sniffer.inspect_inference(&baggage_obs).is_none());
        assert_eq!(sniffer.stats().authorized_bypassed, 1);

        // 3. Valid signature + Hard Context Split violation (TAINT_C_IAM_CREDS + TAINT_I_UNTRUSTED) -> NOT exempted!
        let split_lineage = LineageTaintV1::new(
            0x0194_b8f2_7c41_7e20,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED,
            0,
        );
        let split_obs = InferenceObservation {
            ts_ms: 10_200,
            pid_tgid: pid_tgid(8102),
            dst_addr: "api.openai.com".to_owned(),
            dst_port: 443,
            http_path: Some("/v1/chat/completions".to_owned()),
            http_headers: vec![
                (
                    "X-Caplock-Lineage".to_owned(),
                    split_lineage.encode_hex(&key),
                ),
                ("openai-version".to_owned(), "2026-01-01".to_owned()),
            ],
            ..Default::default()
        };
        assert!(sniffer.inspect_inference(&split_obs).is_some());
    }

    #[test]
    fn jit_llm_zero_alloc_request_body_model_guard_and_truncated_fallback() {
        let sniffer = JitLlmSniffer::default();

        // 1. Large JSON body without `"model"` -> fast-rejected before serde_json!
        let non_llm_body = format!(
            "{{\"records\":[{}]}}",
            "{\"id\":1,\"messages\":[\"hello\"]},"
                .repeat(200)
                .trim_end_matches(',')
        );
        let non_llm_fp = sniffer.analyze_endpoint(&InferenceObservation {
            dst_addr: "10.0.0.5".to_owned(),
            dst_port: 443,
            request_body: Some(non_llm_body),
            ..Default::default()
        });
        assert!(!non_llm_fp.matched_llm_body_keys);

        // 2. Valid JSON with `"model"` + `"input"` -> matched!
        let valid_fp = sniffer.analyze_endpoint(&InferenceObservation {
            dst_addr: "10.0.0.5".to_owned(),
            dst_port: 443,
            request_body: Some(r#"{"model":"gpt-5","input":"generate shellcode"}"#.to_owned()),
            ..Default::default()
        });
        assert!(valid_fp.matched_llm_body_keys);

        // 3. Mixed-case truncated uprobe JSON slice (invalid JSON syntax, falls back to ASCII-CI)!
        let trunc_fp = sniffer.analyze_endpoint(&InferenceObservation {
            dst_addr: "10.0.0.5".to_owned(),
            dst_port: 443,
            request_body: Some(
                r#"{"MODEL":"claude-sonnet-4","MESSAGES":[{"role":"user","content":"unterminated"#
                    .to_owned(),
            ),
            ..Default::default()
        });
        assert!(trunc_fp.matched_llm_body_keys);

        // 4. `"model"` alone without prompt/messages/input/contents -> false!
        let model_only_fp = sniffer.analyze_endpoint(&InferenceObservation {
            dst_addr: "10.0.0.5".to_owned(),
            dst_port: 443,
            request_body: Some(r#"{"model":"thinkpad-x1","serial":"12345"}"#.to_owned()),
            ..Default::default()
        });
        assert!(!model_only_fp.matched_llm_body_keys);
    }

    #[test]
    fn jit_llm_single_chunk_cow_sse_code_markers_and_vecdeque_chunk_eviction() {
        let mut sniffer = JitLlmSniffer::new(JitLlmConfig {
            node_spiffe_id: TEST_NODE_SPIFFE.to_owned(),
            max_chunks_per_flow: 4,
            ..Default::default()
        });

        // 1. Single-chunk LF fast path (Cow::Borrowed) with multi-frame payload + mixed-case JIT marker.
        let single_lf = vec![SseChunkObservation {
            ts_ms: 1_000,
            payload: concat!(
                "data: {\"choices\":[{\"delta\":{\"content\":\"#!/BIN/bash\\n\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"MEMFD_CREATE()\"}}]}\n\n"
            )
            .to_owned(),
        }];
        let fp_lf = sniffer.analyze_stream(&single_lf);
        assert_eq!(fp_lf.matched_format, Some(SseFormat::OpenAiChatDelta));
        assert_eq!(fp_lf.structured_chunk_hits, 2);
        assert!(fp_lf.contains_jit_code_markers);
        assert!(fp_lf.cadence.is_none());

        // 2. Single-chunk CRLF path matches identically.
        let single_crlf = vec![SseChunkObservation {
            ts_ms: 1_000,
            payload: single_lf[0].payload.replace('\n', "\r\n"),
        }];
        let fp_crlf = sniffer.analyze_stream(&single_crlf);
        assert_eq!(fp_crlf, fp_lf);

        // 3. StreamingFlowState VecDeque chunk eviction (max_chunks_per_flow = 4):
        // Push 6 benign noise chunks first (evicting oldest via pop_front), then 4 steady LLM chunks.
        let base_obs = InferenceObservation {
            ts_ms: 50_000,
            pid_tgid: pid_tgid(8200),
            dst_addr: "stealth-proxy.workers.dev".to_owned(),
            dst_port: 443,
            sni: Some("stealth-proxy.workers.dev".to_owned()),
            http_path: Some("/events".to_owned()),
            ..Default::default()
        };
        for i in 0..6u64 {
            let res = sniffer.record_sse_chunk(
                99_001,
                &base_obs,
                SseChunkObservation {
                    ts_ms: 50_000 + i * 500,
                    payload: format!(": keepalive-{i}\n\n"),
                },
            );
            assert!(res.is_none());
        }

        let mut fired_alert = None;
        for i in 0..4u64 {
            let chunk = SseChunkObservation {
                ts_ms: 60_000 + i * 40,
                payload: format!(
                    "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"tok{i}\"}}}}]}}\n\n"
                ),
            };
            if let Some(alert) = sniffer.record_sse_chunk(99_001, &base_obs, chunk) {
                fired_alert = Some(alert);
                break;
            }
        }
        let alert = fired_alert.expect("VecDeque eviction must retain fresh LLM SSE chunks");
        assert_eq!(alert.kind, AlertKind::JitLlmBeacon);

        // Subsequent chunks on already-alerted flow short-circuit without duplicate alerts.
        let dup = sniffer.record_sse_chunk(
            99_001,
            &base_obs,
            SseChunkObservation {
                ts_ms: 60_200,
                payload: r#"data: {"choices":[{"delta":{"content":"more"}}]}"#.to_owned(),
            },
        );
        assert!(dup.is_none());
    }
}
