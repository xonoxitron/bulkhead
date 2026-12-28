//! End-to-end integration tests invoking the compiled `bulkhead` operator CLI binary
//! across EVERY subcommand (`watch`, `ram-kev`, `mincut-sim`, `forensics-snap`,
//! `forensics-verify`, `shield verify`, `shield shadow-test`, `serve`, `demo`, `doctor`):
//! - Verifies `--json` schema validity on EVERY single subcommand
//! - Verifies clean non-zero exits on missing files, invalid hex keys, wrong pubkeys,
//!   malformed JSON, invalid modes, and out-of-range numeric flags
//! - Verifies `bulkhead serve` clean `SIGTERM` shutdown, socket unlink, and `--observed-edges-out`

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use bulkhead_daemon::now_unix_secs;
use bulkhead_kev::{BeeStaticPredicateRule, BeeStaticTemplateSpec, BEE_TEMPLATE_VERSION_V1};
use bulkhead_protocol::{BeeBackend, BeeShadowPolicy, BeeShieldManifest, BEE_MANIFEST_SCHEMA_V1};
use ed25519_dalek::SigningKey;
use serde_json::Value;
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn run_json(args: &[&str]) -> Value {
    let bin = env!("CARGO_BIN_EXE_bulkhead");
    let out = Command::new(bin)
        .args(args)
        .output()
        .expect("spawn bulkhead");
    assert!(
        out.status.success(),
        "expected success for `bulkhead {}`, got {:?}\nstderr: {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from `bulkhead {}`: {e}\nstdout: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn assert_fails(args: &[&str]) {
    let bin = env!("CARGO_BIN_EXE_bulkhead");
    let out = Command::new(bin)
        .args(args)
        .output()
        .expect("spawn bulkhead");
    assert!(
        !out.status.success(),
        "expected failure for `bulkhead {}`, but it succeeded!\nstdout: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn every_cli_subcommand_emits_valid_json_schema() {
    let tmp = TempDir::new().expect("tempdir");
    let root = repo_root();
    let edges_fixture = root.join("examples/27s_breakout_edges.ndjson");
    let kev_fixture = root.join("examples/sample_kev_catalog.json");

    // 1. `bulkhead doctor --json`
    let doc = run_json(&["doctor", "--json"]);
    assert!(doc["version"].is_string());
    assert!(doc["protocol_version"].is_string());
    assert_eq!(doc["arena_max_mb"], 80);
    assert_eq!(doc["ringbuf_backpressure_pct"], 70);

    // 2. `bulkhead watch --replay ... --shadow-sim --ram-kev --mode observe --json`
    let watch_obs = run_json(&[
        "watch",
        "--replay",
        edges_fixture.to_str().expect("utf8"),
        "--shadow-sim",
        "--ram-kev",
        "--mode",
        "observe",
        "--json",
    ]);
    assert_eq!(watch_obs["mode"], "observe");
    assert!(watch_obs["edges_replayed"].as_u64().unwrap_or(0) > 100);
    assert!(watch_obs["siem_compression"]["event_reduction_ratio"]
        .as_f64()
        .is_some());
    assert!(watch_obs["shadow_simulation"].is_object());
    assert!(watch_obs["ram_kev"].is_object());

    // Also verify `--mode enforce` succeeds cleanly on `watch`
    let watch_enf = run_json(&["watch", "--live-proc", "--mode", "enforce", "--json"]);
    assert_eq!(watch_enf["mode"], "enforce");

    // 3. `bulkhead ram-kev --self --catalog ... --json`
    let kev = run_json(&[
        "ram-kev",
        "--self",
        "--catalog",
        kev_fixture.to_str().expect("utf8"),
        "--json",
    ]);
    assert_eq!(kev["target_scope"], "self");
    assert_eq!(kev["report"]["processes_scanned"], 1);
    assert!(kev["report"]["noise_reduction_pct"].as_f64().is_some());

    // 4. `bulkhead mincut-sim --builtin-27s-breakout --json`
    let mc = run_json(&[
        "mincut-sim",
        "--builtin-27s-breakout",
        "--max-collateral",
        "0.05",
        "--json",
    ]);
    assert_eq!(mc["scenario"], "builtin-27s-breakout");
    assert_eq!(mc["report"]["airlock"]["leaks_remaining"], 0);
    assert_eq!(mc["report"]["airlock"]["shared_daemons_killed"], 0);

    // 5 & 6. `bulkhead forensics-snap --json` + `bulkhead forensics-verify --json`
    let rootfs = tmp.path().join("rootfs");
    fs::create_dir_all(rootfs.join("etc/cron.d")).expect("mkdir");
    fs::write(rootfs.join("etc/crontab"), b"SHELL=/bin/sh\n").expect("write");

    let sk = SigningKey::from_bytes(&[0x44; 32]);
    let sk_hex = hex::encode(sk.to_bytes());
    let vk_hex = hex::encode(sk.verifying_key().as_bytes());
    let snap_out = tmp.path().join("cra.tar.gz");

    let snap = run_json(&[
        "forensics-snap",
        "--out",
        snap_out.to_str().expect("utf8"),
        "--root",
        rootfs.to_str().expect("utf8"),
        "--sign-key",
        &sk_hex,
        "--json",
    ]);
    assert_eq!(snap["within_24h_sla"], true);
    assert_eq!(snap["verifying_pubkey_hex"], vk_hex);

    let extract_dir = tmp.path().join("extracted");
    let ver = run_json(&[
        "forensics-verify",
        snap_out.to_str().expect("utf8"),
        "--pubkey",
        &vk_hex,
        "--extract-to",
        extract_dir.to_str().expect("utf8"),
        "--json",
    ]);
    assert_eq!(ver["verified"], true);
    assert_eq!(ver["within_24h_sla"], true);
    assert!(extract_dir.join("manifest.json").is_file());

    // 7. `bulkhead shield verify --json`
    let bee_sk = SigningKey::from_bytes(&[0x66; 32]);
    let spec = BeeStaticTemplateSpec {
        template_version: BEE_TEMPLATE_VERSION_V1.to_owned(),
        is_static_template: true,
        rules: vec![BeeStaticPredicateRule::PayloadMaxLen {
            symbol: "SSL_do_handshake".to_owned(),
            max_bytes: 4096,
        }],
    };
    let payload_bytes = spec.to_bytes().expect("bytes");
    let payload_path = tmp.path().join("shield.template.json");
    fs::write(&payload_path, &payload_bytes).expect("write payload");
    let now = now_unix_secs();
    let mut manifest = BeeShieldManifest {
        schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
        shield_id: "bee-cve-2026-41022-cli-it".to_owned(),
        cve_id: "CVE-2026-41022".to_owned(),
        kev_catalog_entry: true,
        disclosure_date: "2026-12-18".to_owned(),
        target_purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
        target_symbols: vec!["SSL_do_handshake".to_owned()],
        target_elf_build_ids: vec![],
        enforcement_backend: BeeBackend::EbpfLsm,
        artifact_path: "shield.template.json".to_owned(),
        artifact_blake3: bulkhead_protocol::blake3_digest_str(&payload_bytes),
        predicate_summary: "Bound TLS ClientHello".to_owned(),
        expected_deny_status_codes: vec![400, 403],
        shadow_gate_policy: BeeShadowPolicy {
            min_auth_cohort_samples: 10_000,
            max_benign_divergence_pct: 0.0,
            max_cpu_overhead_pct: 5.0,
            watchdog_detach_ms: 10,
        },
        issued_at: now.saturating_sub(60),
        expires_at: now + 14 * 86_400 - 60,
        ttl_days: 14,
        publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
        sig: String::new(),
    };
    manifest.sign(&bee_sk).expect("sign");
    let manifest_path = tmp.path().join("manifest.json");
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).expect("json"),
    )
    .expect("write manifest");

    let bee_vk_hex = hex::encode(bee_sk.verifying_key().as_bytes());
    let now_s = now.to_string();
    let sh_ver = run_json(&[
        "shield",
        "verify",
        manifest_path.to_str().expect("utf8"),
        "--payload",
        payload_path.to_str().expect("utf8"),
        "--pubkey",
        &bee_vk_hex,
        "--now",
        &now_s,
        "--json",
    ]);
    assert_eq!(sh_ver["verified"], true);
    assert_eq!(sh_ver["cve_id"], "CVE-2026-41022");

    // 8. `bulkhead shield shadow-test --json`
    let sh_shadow = run_json(&[
        "shield",
        "shadow-test",
        "--auth-samples",
        "500",
        "--unauth-flood",
        "500",
        "--json",
    ]);
    assert_eq!(sh_shadow["rt5_remained_armed"], true);
    assert_eq!(sh_shadow["auth_regression_detached"], true);
    assert_eq!(sh_shadow["watchdog_detach_event_sig_verified"], true);

    // 9. `bulkhead demo --out-bundle ... --json`
    let demo_tar = tmp.path().join("demo_cra.tar.gz");
    let demo = run_json(&[
        "demo",
        "--out-bundle",
        demo_tar.to_str().expect("utf8"),
        "--json",
    ]);
    assert_eq!(demo["phase1_bundle"]["dsse_verified"], true);
    assert_eq!(demo["phase4_airlock_mincut"]["airlock_leaks_remaining"], 0);
    assert_eq!(
        demo["phase7_eu_cra_forensics"]["cryptographically_verified"],
        true
    );
    assert!(demo_tar.is_file());
}

#[test]
fn cli_error_paths_fail_cleanly_across_all_subcommands() {
    let tmp = TempDir::new().expect("tempdir");

    // Prepare real fixtures + bad files
    let bad_json = tmp.path().join("bad.json");
    fs::write(&bad_json, "{ invalid json !!!").expect("write");

    let empty_graph = tmp.path().join("empty.ndjson");
    fs::write(&empty_graph, "").expect("write");

    // Build a genuine signed forensic bundle to test wrong-pubkey verification failure
    let rootfs = tmp.path().join("rootfs");
    fs::create_dir_all(rootfs.join("etc/cron.d")).expect("mkdir");
    let sk = SigningKey::from_bytes(&[0x44; 32]);
    let wrong_vk = SigningKey::from_bytes(&[0x99; 32]).verifying_key();
    let sk_hex = hex::encode(sk.to_bytes());
    let wrong_vk_hex = hex::encode(wrong_vk.as_bytes());
    let bundle_tar = tmp.path().join("snap.tar.gz");
    let _ = run_json(&[
        "forensics-snap",
        "--out",
        bundle_tar.to_str().expect("utf8"),
        "--root",
        rootfs.to_str().expect("utf8"),
        "--sign-key",
        &sk_hex,
        "--json",
    ]);

    // Missing files across subcommands
    assert_fails(&["watch", "--replay", "/nonexistent/edges.ndjson"]);
    assert_fails(&["watch", "--bundle", "/nonexistent/bundle.json"]);
    assert_fails(&["ram-kev", "--catalog", "/nonexistent/kev.json"]);
    assert_fails(&["ram-kev", "--bundle", "/nonexistent/bundle.json"]);
    assert_fails(&["mincut-sim", "--graph", "/nonexistent/graph.ndjson"]);
    assert_fails(&[
        "forensics-verify",
        "/nonexistent/bundle.tar.gz",
        "--pubkey",
        &wrong_vk_hex,
    ]);
    assert_fails(&[
        "shield",
        "verify",
        "/nonexistent/manifest.json",
        "--payload",
        "/nonexistent/payload.json",
        "--pubkey",
        &wrong_vk_hex,
    ]);

    // Invalid JSON files
    assert_fails(&["watch", "--replay", bad_json.to_str().expect("utf8")]);
    assert_fails(&["ram-kev", "--catalog", bad_json.to_str().expect("utf8")]);
    assert_fails(&["mincut-sim", "--graph", bad_json.to_str().expect("utf8")]);
    assert_fails(&[
        "shield",
        "verify",
        bad_json.to_str().expect("utf8"),
        "--payload",
        bad_json.to_str().expect("utf8"),
        "--pubkey",
        &wrong_vk_hex,
    ]);

    // Invalid hex keys & wrong pubkey
    assert_fails(&[
        "forensics-snap",
        "--out",
        tmp.path().join("fail.tar.gz").to_str().expect("utf8"),
        "--root",
        rootfs.to_str().expect("utf8"),
        "--sign-key",
        "not-valid-hex",
    ]);
    assert_fails(&[
        "forensics-verify",
        bundle_tar.to_str().expect("utf8"),
        "--pubkey",
        "deadbeef",
    ]);
    assert_fails(&[
        "forensics-verify",
        bundle_tar.to_str().expect("utf8"),
        "--pubkey",
        &wrong_vk_hex,
    ]);
    assert_fails(&["serve", "--node-key", "zz11"]);
    assert_fails(&["serve", "--caplock-pubkey", "1234"]);
    assert_fails(&["serve", "--lineage-key", "short"]);

    // Invalid modes & numeric boundaries
    assert_fails(&["watch", "--mode", "bogus"]);
    assert_fails(&["serve", "--mode", "bogus"]);
    assert_fails(&["watch", "--max-collateral", "1.5"]);
    assert_fails(&[
        "mincut-sim",
        "--builtin-27s-breakout",
        "--max-collateral",
        "1.5",
    ]);
    assert_fails(&[
        "mincut-sim",
        "--builtin-27s-breakout",
        "--max-collateral",
        "NaN",
    ]);
    assert_fails(&["mincut-sim", "--graph", empty_graph.to_str().expect("utf8")]);
    assert_fails(&["shield", "shadow-test", "--auth-samples", "0"]);
}

#[cfg(unix)]
#[test]
fn cli_serve_emits_valid_json_unlinks_socket_and_writes_observed_edges_on_sigterm() {
    let bin = env!("CARGO_BIN_EXE_bulkhead");
    let tmp = TempDir::new().expect("tempdir");
    let trigger_sock = tmp.path().join("serve_trigger.sock");
    let caplock_sock = tmp.path().join("serve_caplock.sock");
    let obs_out = tmp.path().join("out/observed_edges.ndjson");

    let child = Command::new(bin)
        .args([
            "serve",
            "--mode",
            "enforce",
            "--trigger-sock",
            trigger_sock.to_str().expect("utf8"),
            "--caplock-sock",
            caplock_sock.to_str().expect("utf8"),
            "--observed-edges-out",
            obs_out.to_str().expect("utf8"),
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bulkhead serve");

    let deadline = Instant::now() + Duration::from_secs(5);
    while !trigger_sock.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(trigger_sock.exists(), "serve did not bind trigger socket");

    let pid_str = child.id().to_string();
    assert!(Command::new("kill")
        .args(["-TERM", &pid_str])
        .status()
        .expect("kill -TERM")
        .success());

    let output = child.wait_with_output().expect("wait serve");
    assert!(
        output.status.success(),
        "bulkhead serve failed on SIGTERM: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !trigger_sock.exists(),
        "bulkhead serve MUST unlink socket on SIGTERM"
    );
    assert!(
        obs_out.is_file(),
        "bulkhead serve MUST flush --observed-edges-out on graceful shutdown"
    );

    let json: Value =
        serde_json::from_slice(&output.stdout).expect("bulkhead serve --json must be valid JSON");
    assert_eq!(json["mode"], "enforce");
    assert_eq!(json["trigger_sock"], trigger_sock.display().to_string());
}

// =============================================================================
// v0.3.0 End-to-End Binary Integration Tests
// =============================================================================

#[test]
fn cli_v03_ram_kev_cache_file_baseline_and_drift_diff_end_to_end() {
    let tmp = TempDir::new().expect("tempdir");
    let cache_path = tmp.path().join("ram_kev.cache.json");
    let baseline_path = tmp.path().join("host_baseline.json");

    // 1. Cold scan populates persistent cache file and saves host library baseline.
    let first = run_json(&[
        "ram-kev",
        "--self",
        "--cache-file",
        cache_path.to_str().expect("utf8"),
        "--save-baseline",
        baseline_path.to_str().expect("utf8"),
        "--json",
    ]);
    assert!(cache_path.is_file(), "cache file should be written");
    assert!(baseline_path.is_file(), "baseline file should be written");
    assert!(
        first["host_inventory"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "host_inventory should contain mapped ELFs"
    );
    assert!(first["cache_stats"]["misses"].as_u64().unwrap_or(0) >= 1);

    // 2. Second fresh process warms directly from disk cache and diffs cleanly against baseline!
    let second = run_json(&[
        "ram-kev",
        "--self",
        "--cache-file",
        cache_path.to_str().expect("utf8"),
        "--diff",
        baseline_path.to_str().expect("utf8"),
        "--json",
    ]);
    assert!(
        second["cache_stats"]["hits"].as_u64().unwrap_or(0) >= 1,
        "fresh process should achieve cache hits from --cache-file"
    );
    assert_eq!(second["drift_report"]["drift_detected"], false);
    assert_eq!(second["drift_report"]["severity"], "NONE");

    // 3. Diff also accepts prior `bulkhead ram-kev --json` output directly!
    let cli_json_baseline = tmp.path().join("prev_ram_kev_out.json");
    fs::write(
        &cli_json_baseline,
        serde_json::to_vec_pretty(&first).expect("json"),
    )
    .expect("write");
    let from_cli_out = run_json(&[
        "ram-kev",
        "--self",
        "--diff",
        cli_json_baseline.to_str().expect("utf8"),
        "--json",
    ]);
    assert_eq!(from_cli_out["drift_report"]["drift_detected"], false);

    // 4. Corrupt cache file falls back gracefully to cold scan without failing!
    fs::write(&cache_path, b"{ corrupt cache !!!").expect("corrupt cache");
    let recovered = run_json(&[
        "ram-kev",
        "--self",
        "--cache-file",
        cache_path.to_str().expect("utf8"),
        "--json",
    ]);
    assert_eq!(recovered["target_scope"], "self");
    assert!(recovered["cache_stats"]["misses"].as_u64().unwrap_or(0) >= 1);

    // 5. Mutated baseline detects removed + newly injected ELF drift cleanly.
    let synthetic_baseline = tmp.path().join("synthetic_baseline.json");
    fs::write(
        &synthetic_baseline,
        r#"{
            "schema": "bulkhead.ram_kev.baseline/v1",
            "captured_at_secs": 1766700000,
            "scope": "self",
            "processes_scanned": 1,
            "libraries": [
                {
                    "path": "/usr/lib/libphantom-removed.so.1",
                    "build_id": "deadbeef",
                    "soname": "libphantom-removed.so.1",
                    "dt_needed": [],
                    "dt_rpath": [],
                    "is_shared_library": true,
                    "mapped_pids": [1]
                }
            ]
        }"#,
    )
    .expect("write synthetic");
    let drifted = run_json(&[
        "ram-kev",
        "--self",
        "--diff",
        synthetic_baseline.to_str().expect("utf8"),
        "--json",
    ]);
    assert_eq!(drifted["drift_report"]["drift_detected"], true);
    assert!(!drifted["drift_report"]["newly_injected_elfs"]
        .as_array()
        .expect("injected")
        .is_empty());
    assert_eq!(
        drifted["drift_report"]["removed_elfs"]
            .as_array()
            .expect("removed")
            .len(),
        1
    );
}

#[test]
fn cli_v03_forensics_timeline_and_diff_all_formats_and_error_guards() {
    let bin = env!("CARGO_BIN_EXE_bulkhead");
    let tmp = TempDir::new().expect("tempdir");

    let rootfs_a = tmp.path().join("rootfs_a");
    fs::create_dir_all(rootfs_a.join("etc/cron.d")).expect("mkdir a");
    fs::write(rootfs_a.join("etc/crontab"), b"SHELL=/bin/sh\n").expect("write a");

    let rootfs_b = tmp.path().join("rootfs_b");
    fs::create_dir_all(rootfs_b.join("etc/cron.d")).expect("mkdir b");
    fs::write(rootfs_b.join("etc/crontab"), b"SHELL=/bin/sh\n").expect("write b");
    fs::write(
        rootfs_b.join("etc/cron.d/implant"),
        b"* * * * * root /tmp/stage2\n",
    )
    .expect("write implant");

    let sk = SigningKey::from_bytes(&[0x44; 32]);
    let wrong_vk_hex = hex::encode(
        SigningKey::from_bytes(&[0x99; 32])
            .verifying_key()
            .as_bytes(),
    );
    let sk_hex = hex::encode(sk.to_bytes());
    let vk_hex = hex::encode(sk.verifying_key().as_bytes());

    let bundle_a = tmp.path().join("bundle_a.tar.gz");
    let bundle_b = tmp.path().join("bundle_b.tar.gz");

    let _ = run_json(&[
        "forensics-snap",
        "--out",
        bundle_a.to_str().expect("utf8"),
        "--root",
        rootfs_a.to_str().expect("utf8"),
        "--sign-key",
        &sk_hex,
        "--json",
    ]);
    let _ = run_json(&[
        "forensics-snap",
        "--out",
        bundle_b.to_str().expect("utf8"),
        "--root",
        rootfs_b.to_str().expect("utf8"),
        "--sign-key",
        &sk_hex,
        "--json",
    ]);

    // 1. `forensics timeline --pubkey ... --format json`
    let tl_signed = run_json(&[
        "forensics",
        "timeline",
        bundle_a.to_str().expect("utf8"),
        "--pubkey",
        &vk_hex,
        "--format",
        "json",
    ]);
    assert_eq!(tl_signed["schema"], "bulkhead.forensic.timeline/v1");
    assert_eq!(tl_signed["blast_radius"]["signature_verified"], true);
    assert!(!tl_signed["events"].as_array().expect("events").is_empty());

    // 2. `forensics timeline --format mermaid` (unsigned structural check)
    let mmd = Command::new(bin)
        .args([
            "forensics",
            "timeline",
            bundle_a.to_str().expect("utf8"),
            "--format",
            "mermaid",
        ])
        .output()
        .expect("mermaid");
    assert!(mmd.status.success(), "mermaid failed");
    let mmd_str = String::from_utf8_lossy(&mmd.stdout);
    assert!(
        mmd_str.contains("flowchart LR"),
        "expected flowchart LR in mermaid output"
    );

    // 3. `forensics timeline --format text`
    let txt = Command::new(bin)
        .args([
            "forensics",
            "timeline",
            bundle_a.to_str().expect("utf8"),
            "--format",
            "text",
        ])
        .output()
        .expect("text");
    assert!(txt.status.success(), "text timeline failed");
    assert!(!txt.stdout.is_empty());

    // 4. `forensics diff <A> <B> --pubkey ... --json`
    let diff = run_json(&[
        "forensics",
        "diff",
        bundle_a.to_str().expect("utf8"),
        bundle_b.to_str().expect("utf8"),
        "--pubkey",
        &vk_hex,
        "--json",
    ]);
    assert_eq!(diff["schema"], "bulkhead.forensic.diff/v1");
    assert_eq!(diff["bundle_a_signature_verified"], true);
    assert_eq!(diff["bundle_b_signature_verified"], true);

    // 5. Text diff output
    let diff_txt = Command::new(bin)
        .args([
            "forensics",
            "diff",
            bundle_a.to_str().expect("utf8"),
            bundle_b.to_str().expect("utf8"),
        ])
        .output()
        .expect("diff text");
    assert!(diff_txt.status.success());
    assert!(!diff_txt.stdout.is_empty());

    // 6. Error guards: invalid format & wrong pubkey fail closed!
    assert_fails(&[
        "forensics",
        "timeline",
        bundle_a.to_str().expect("utf8"),
        "--format",
        "bogus",
    ]);
    assert_fails(&[
        "forensics",
        "timeline",
        bundle_a.to_str().expect("utf8"),
        "--pubkey",
        &wrong_vk_hex,
    ]);
    assert_fails(&[
        "forensics",
        "diff",
        bundle_a.to_str().expect("utf8"),
        bundle_b.to_str().expect("utf8"),
        "--pubkey",
        &wrong_vk_hex,
    ]);
}

#[test]
fn cli_v03_bench_mincut_10k_and_ram_kev_disk_cache_json_schema() {
    let mc = run_json(&[
        "bench",
        "--suite",
        "mincut",
        "--iterations",
        "2",
        "--warmup",
        "1",
        "--json",
    ]);
    let b10k = &mc["benchmarks"]["airlock_mincut_10k"];
    assert!(
        b10k["nodes"].as_u64().unwrap_or(0) >= 10_000,
        "expected >= 10k nodes, got {b10k}"
    );
    assert!(
        b10k["edges"].as_u64().unwrap_or(0) >= 30_000,
        "expected >= 30k edges, got {b10k}"
    );
    assert_eq!(b10k["leaks_remaining"], 0);
    assert!(b10k["healthy_retained_pct"].as_f64().unwrap_or(0.0) >= 99.0);
    assert!(b10k["sla_headroom_x"].as_f64().unwrap_or(0.0) > 1.0);

    let kev = run_json(&[
        "bench",
        "--suite",
        "ram-kev",
        "--iterations",
        "1",
        "--warmup",
        "0",
        "--json",
    ]);
    let rk = &kev["benchmarks"]["ram_kev_live_scan"];
    assert!(rk["selective_bytes_read"].is_u64());
    assert!(rk["selective_bytes_skipped"].is_u64());
    assert!(rk["disk_cache_save_ms"].is_f64());
    assert!(rk["disk_cache_load_ms"].is_f64());
    assert!(rk["warm_from_disk_ms"].is_f64());
    assert!(rk["disk_cache_bytes"].as_u64().unwrap_or(0) > 0);
}

#[cfg(unix)]
#[test]
fn cli_v03_serve_ebpf_mode_strict_fails_closed_and_userspace_succeeds() {
    let bin = env!("CARGO_BIN_EXE_bulkhead");
    let tmp = TempDir::new().expect("tempdir");
    let empty_sys = tmp.path().join("empty_sys");
    fs::create_dir_all(&empty_sys).expect("mkdir");

    // 1. `--ebpf-mode strict` against missing `/sys` prerequisites MUST fail closed!
    assert_fails(&[
        "serve",
        "--ebpf-mode",
        "strict",
        "--sys-root",
        empty_sys.to_str().expect("utf8"),
        "--trigger-sock",
        tmp.path().join("strict.sock").to_str().expect("utf8"),
    ]);

    // 2. `--ebpf-mode userspace` starts cleanly and emits `USERSPACE_ONLY` effective tier!
    let trigger_sock = tmp.path().join("userspace.sock");
    let caplock_sock = tmp.path().join("caplock.sock");
    let child = Command::new(bin)
        .args([
            "serve",
            "--ebpf-mode",
            "userspace",
            "--sys-root",
            empty_sys.to_str().expect("utf8"),
            "--trigger-sock",
            trigger_sock.to_str().expect("utf8"),
            "--caplock-sock",
            caplock_sock.to_str().expect("utf8"),
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve userspace");

    let deadline = Instant::now() + Duration::from_secs(5);
    while !trigger_sock.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(trigger_sock.exists(), "serve userspace did not bind socket");

    let pid_str = child.id().to_string();
    assert!(Command::new("kill")
        .args(["-TERM", &pid_str])
        .status()
        .expect("kill -TERM")
        .success());

    let output = child.wait_with_output().expect("wait serve");
    assert!(output.status.success());
    let json: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(json["ebpf_mode"], "userspace");
    assert_eq!(json["ebpf_effective_tier"], "USERSPACE_ONLY");
}

#[cfg(unix)]
#[test]
fn cli_v03_security_ram_kev_and_forensics_reject_symlinks_and_fifos_fail_closed() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");

    // 1. Symlinked `--cache-file` MUST fail closed (non-zero exit) and NEVER overwrite victim!
    let victim = tmp.path().join("victim.txt");
    fs::write(&victim, b"PROTECTED_TARGET").expect("write victim");
    let link_cache = tmp.path().join("link.cache");
    symlink(&victim, &link_cache).expect("symlink");

    assert_fails(&[
        "ram-kev",
        "--self",
        "--cache-file",
        link_cache.to_str().expect("utf8"),
        "--json",
    ]);
    assert_eq!(
        fs::read(&victim).expect("read victim"),
        b"PROTECTED_TARGET",
        "symlink target must remain intact"
    );

    // 2. FIFOs passed to `--cache-file`, `--diff`, and `forensics timeline` MUST fail immediately (no hang!).
    let fifo = tmp.path().join("test.fifo");
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo")
        .success());
    let fifo_s = fifo.to_str().expect("utf8");

    assert_fails(&["ram-kev", "--self", "--cache-file", fifo_s, "--json"]);
    assert_fails(&["ram-kev", "--self", "--diff", fifo_s, "--json"]);
    assert_fails(&["forensics", "timeline", fifo_s, "--format", "json"]);
}

// =============================================================================
// v0.4.0 CAISSON EnvoyWasm .bee Capsule & BORESIGHT KEV Catalog CLI Tests
// =============================================================================

fn build_cli_test_wasm(
    include_wasi_import: bool,
    include_start: bool,
    include_tag: bool,
) -> Vec<u8> {
    let mut wasm = b"\x00asm\x01\x00\x00\x00".to_vec();
    // Section 1: Type - 1 empty signature `() -> ()`
    wasm.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);

    // Section 2: Import
    let mut imp = Vec::new();
    imp.push(1); // 1 import
    let (module, field) = if include_wasi_import {
        ("wasi_snapshot_preview1", "fd_write")
    } else {
        ("env", "proxy_send_local_response")
    };
    imp.push(module.len() as u8);
    imp.extend_from_slice(module.as_bytes());
    imp.push(field.len() as u8);
    imp.extend_from_slice(field.as_bytes());
    imp.push(0x00); // func
    imp.push(0x00); // type 0
    wasm.push(2);
    wasm.push(imp.len() as u8);
    wasm.extend_from_slice(&imp);

    // Section 3: Function - 1 local func
    wasm.extend_from_slice(&[3, 2, 1, 0]);
    // Section 5: Memory - 1 memory, bounded [1..=8] pages
    wasm.extend_from_slice(&[5, 4, 1, 1, 1, 8]);
    // Optional Section 13: Tag (EH)
    if include_tag {
        wasm.extend_from_slice(&[13, 3, 1, 0, 0]);
    }
    // Section 7: Export - `proxy_abi_version_0_2_1`
    let exp_name = b"proxy_abi_version_0_2_1";
    wasm.push(7);
    wasm.push((1 + 1 + exp_name.len() + 2) as u8);
    wasm.push(1);
    wasm.push(exp_name.len() as u8);
    wasm.extend_from_slice(exp_name);
    wasm.push(0x00); // func
    wasm.push(1); // func idx 1
                  // Optional Section 8: Start
    if include_start {
        wasm.extend_from_slice(&[8, 1, 1]);
    }
    // Section 10: Code - 1 empty function body
    wasm.extend_from_slice(&[10, 4, 1, 2, 0, 0x0b]);
    wasm
}

fn sign_cli_envoy_manifest(
    sk: &SigningKey,
    wasm: &[u8],
    backend: BeeBackend,
    now: u64,
    ttl_days: u8,
) -> BeeShieldManifest {
    let mut m = BeeShieldManifest {
        schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
        shield_id: "bee-cve-2026-41022-caisson-cli".to_owned(),
        cve_id: "CVE-2026-41022".to_owned(),
        kev_catalog_entry: true,
        disclosure_date: "2026-12-18".to_owned(),
        target_purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
        target_symbols: vec!["SSL_do_handshake".to_owned()],
        target_elf_build_ids: vec![],
        enforcement_backend: backend,
        artifact_path: "shield.wasm".to_owned(),
        artifact_blake3: bulkhead_protocol::blake3_digest_str(wasm),
        predicate_summary: "CAISSON EnvoyWasm ClientHello bound".to_owned(),
        expected_deny_status_codes: vec![400, 403],
        shadow_gate_policy: BeeShadowPolicy {
            min_auth_cohort_samples: 10_000,
            max_benign_divergence_pct: 0.0,
            max_cpu_overhead_pct: 1.5,
            watchdog_detach_ms: 10,
        },
        issued_at: now.saturating_sub(60),
        expires_at: now + u64::from(ttl_days.min(14)) * 86_400 - 60,
        ttl_days,
        publisher_id: "https://caisson.xonoxitron.dev/foundry".to_owned(),
        sig: String::new(),
    };
    if ttl_days <= 14 {
        m.sign(sk).expect("sign valid manifest");
    }
    m
}

#[test]
fn cli_v04_envoy_wasm_capsule_opt_in_fail_closed_and_adversarial_rejection() {
    let tmp = TempDir::new().expect("tempdir");
    let sk = SigningKey::from_bytes(&[0x66; 32]);
    let vk_hex = hex::encode(sk.verifying_key().as_bytes());
    let now = now_unix_secs();
    let now_s = now.to_string();

    // 1. Valid 2-entry CAISSON EnvoyWasm `.bee` tar
    let valid_wasm = build_cli_test_wasm(false, false, false);
    let valid_manifest = sign_cli_envoy_manifest(&sk, &valid_wasm, BeeBackend::EnvoyWasm, now, 14);
    let valid_tar =
        bulkhead_kev::build_bee_capsule_tar(&valid_manifest, &valid_wasm).expect("build bee tar");
    let valid_tar_path = tmp.path().join("bee-envoy.tar");
    fs::write(&valid_tar_path, &valid_tar).expect("write bee tar");
    let valid_tar_s = valid_tar_path.to_str().expect("utf8");

    // MUST fail closed WITHOUT `--allow-envoy-wasm`!
    assert_fails(&[
        "shield",
        "verify",
        "--capsule",
        valid_tar_s,
        "--pubkey",
        &vk_hex,
        "--now",
        &now_s,
        "--json",
    ]);

    // MUST pass WITH `--allow-envoy-wasm`!
    let verified = run_json(&[
        "shield",
        "verify",
        "--capsule",
        valid_tar_s,
        "--pubkey",
        &vk_hex,
        "--allow-envoy-wasm",
        "--now",
        &now_s,
        "--json",
    ]);
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["enforcement_backend"], "ENVOY_WASM");
    assert_eq!(verified["lifecycle"], "Shadow");
    assert_eq!(
        verified["wasm_summary"]["exports"][0],
        "proxy_abi_version_0_2_1"
    );
    assert_eq!(
        verified["wasm_summary"]["imports"][0],
        "env.proxy_send_local_response"
    );

    // 2. Valid static-template EbpfLsm `.bee` tar passes WITHOUT `--allow-envoy-wasm`
    let spec = BeeStaticTemplateSpec {
        template_version: BEE_TEMPLATE_VERSION_V1.to_owned(),
        is_static_template: true,
        rules: vec![BeeStaticPredicateRule::PayloadMaxLen {
            symbol: "SSL_do_handshake".to_owned(),
            max_bytes: 4096,
        }],
    };
    let spec_bytes = spec.to_bytes().expect("spec bytes");
    let mut ebpf_manifest = BeeShieldManifest {
        schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
        shield_id: "bee-cve-2026-41022-ebpf-tar".to_owned(),
        cve_id: "CVE-2026-41022".to_owned(),
        kev_catalog_entry: true,
        disclosure_date: "2026-12-18".to_owned(),
        target_purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
        target_symbols: vec!["SSL_do_handshake".to_owned()],
        target_elf_build_ids: vec![],
        enforcement_backend: BeeBackend::EbpfLsm,
        artifact_path: "shield.template.json".to_owned(),
        artifact_blake3: bulkhead_protocol::blake3_digest_str(&spec_bytes),
        predicate_summary: "Static eBPF template".to_owned(),
        expected_deny_status_codes: vec![403],
        shadow_gate_policy: BeeShadowPolicy {
            min_auth_cohort_samples: 10_000,
            max_benign_divergence_pct: 0.0,
            max_cpu_overhead_pct: 5.0,
            watchdog_detach_ms: 10,
        },
        issued_at: now.saturating_sub(60),
        expires_at: now + 14 * 86_400 - 60,
        ttl_days: 14,
        publisher_id: "https://shields.bulkhead.dev/kev".to_owned(),
        sig: String::new(),
    };
    ebpf_manifest.sign(&sk).expect("sign ebpf");
    let ebpf_tar =
        bulkhead_kev::build_bee_capsule_tar(&ebpf_manifest, &spec_bytes).expect("ebpf tar");
    let ebpf_tar_path = tmp.path().join("bee-ebpf.tar");
    fs::write(&ebpf_tar_path, &ebpf_tar).expect("write ebpf tar");
    let ebpf_ver = run_json(&[
        "shield",
        "verify",
        "--capsule",
        ebpf_tar_path.to_str().expect("utf8"),
        "--pubkey",
        &vk_hex,
        "--now",
        &now_s,
        "--json",
    ]);
    assert_eq!(ebpf_ver["verified"], true);
    assert_eq!(ebpf_ver["enforcement_backend"], "EBPF_LSM");
    assert!(ebpf_ver.get("wasm_summary").is_none());

    // 3. Adversarial EnvoyWasm capsules MUST fail even WITH `--allow-envoy-wasm`!
    for (label, bad_wasm) in [
        ("wasi", build_cli_test_wasm(true, false, false)),
        ("start", build_cli_test_wasm(false, true, false)),
        ("tag", build_cli_test_wasm(false, false, true)),
    ] {
        let bm = sign_cli_envoy_manifest(&sk, &bad_wasm, BeeBackend::EnvoyWasm, now, 14);
        let btar = bulkhead_kev::build_bee_capsule_tar(&bm, &bad_wasm).expect("tar");
        let p = tmp.path().join(format!("bad-{label}.tar"));
        fs::write(&p, &btar).expect("write");
        assert_fails(&[
            "shield",
            "verify",
            "--capsule",
            p.to_str().expect("utf8"),
            "--pubkey",
            &vk_hex,
            "--allow-envoy-wasm",
            "--now",
            &now_s,
            "--json",
        ]);
    }

    // 4. RT-10: EbpfLsm manifest + `\x00asm` payload fails even WITH `--allow-envoy-wasm`!
    let ebpf_wasm_m = sign_cli_envoy_manifest(&sk, &valid_wasm, BeeBackend::EbpfLsm, now, 14);
    let ebpf_wasm_tar =
        bulkhead_kev::build_bee_capsule_tar(&ebpf_wasm_m, &valid_wasm).expect("tar");
    let ebpf_wasm_path = tmp.path().join("ebpf-wasm.tar");
    fs::write(&ebpf_wasm_path, &ebpf_wasm_tar).expect("write");
    assert_fails(&[
        "shield",
        "verify",
        "--capsule",
        ebpf_wasm_path.to_str().expect("utf8"),
        "--pubkey",
        &vk_hex,
        "--allow-envoy-wasm",
        "--now",
        &now_s,
        "--json",
    ]);

    // 5. Tampered `shield.wasm`, `ttl_days > 14`, and human terminal output mode
    let mut tampered_wasm = valid_wasm.clone();
    if let Some(last) = tampered_wasm.last_mut() {
        *last ^= 0x55;
    }
    let tampered_tar =
        bulkhead_kev::build_bee_capsule_tar(&valid_manifest, &tampered_wasm).expect("tar");
    let tampered_path = tmp.path().join("tampered-envoy.tar");
    fs::write(&tampered_path, &tampered_tar).expect("write");
    assert_fails(&[
        "shield",
        "verify",
        "--capsule",
        tampered_path.to_str().expect("utf8"),
        "--pubkey",
        &vk_hex,
        "--allow-envoy-wasm",
        "--now",
        &now_s,
    ]);

    let ttl15_manifest = sign_cli_envoy_manifest(&sk, &valid_wasm, BeeBackend::EnvoyWasm, now, 15);
    let ttl15_tar = bulkhead_kev::build_bee_capsule_tar(&ttl15_manifest, &valid_wasm).expect("tar");
    let ttl15_path = tmp.path().join("ttl15-envoy.tar");
    fs::write(&ttl15_path, &ttl15_tar).expect("write");
    assert_fails(&[
        "shield",
        "verify",
        "--capsule",
        ttl15_path.to_str().expect("utf8"),
        "--pubkey",
        &vk_hex,
        "--allow-envoy-wasm",
        "--now",
        &now_s,
    ]);

    // Human-readable terminal output succeeds for valid EnvoyWasm capsule
    let term_out = Command::new(env!("CARGO_BIN_EXE_bulkhead"))
        .args([
            "shield",
            "verify",
            "--capsule",
            valid_tar_s,
            "--pubkey",
            &vk_hex,
            "--allow-envoy-wasm",
            "--now",
            &now_s,
        ])
        .output()
        .expect("spawn bulkhead");
    assert!(term_out.status.success());
    let term_stdout = String::from_utf8_lossy(&term_out.stdout);
    assert!(term_stdout.contains("EnvoyWasm MVP Binary"));

    // 6. Symlinked `--capsule` fails closed!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link_tar = tmp.path().join("link-bee.tar");
        symlink(&valid_tar_path, &link_tar).expect("symlink");
        assert_fails(&[
            "shield",
            "verify",
            "--capsule",
            link_tar.to_str().expect("utf8"),
            "--pubkey",
            &vk_hex,
            "--allow-envoy-wasm",
            "--now",
            &now_s,
            "--json",
        ]);
    }
}

#[test]
fn cli_v04_boresight_kev_catalog_loads_and_reports_provenance() {
    let tmp = TempDir::new().expect("tempdir");
    let boresight_cat = tmp.path().join("boresight-kev.json");
    fs::write(
        &boresight_cat,
        r#"{
            "schema": "xonoxitron.bulkhead.kev-catalog.v1",
            "source_engine": "boresight/0.6.0",
            "offline": true,
            "generated_at": "2026-12-27T00:00:00Z",
            "advisories": [
                {
                    "cve_id": "CVE-2024-2961",
                    "kev_catalog_entry": true,
                    "purl": "pkg:deb/ubuntu/glibc@2.39",
                    "library_patterns": ["libc.so"],
                    "vulnerable_symbols": ["iconv_open", "iconv"],
                    "affected_build_ids": []
                }
            ],
            "trusted_elf_build_ids": []
        }"#,
    )
    .expect("write boresight catalog");

    let out = run_json(&[
        "ram-kev",
        "--self",
        "--catalog",
        boresight_cat.to_str().expect("utf8"),
        "--json",
    ]);
    assert_eq!(out["catalog_schema"], "xonoxitron.bulkhead.kev-catalog.v1");
    assert_eq!(out["catalog_source_engine"], "boresight/0.6.0");
    assert_eq!(out["report"]["total_advisories_evaluated"], 1);
}

#[test]
fn cli_v05_init_presets_and_strict_config_validate() {
    let tmp = TempDir::new().expect("tempdir");

    for preset in ["linux-server", "k8s-node", "ai-host", "gpu-farm"] {
        let out_path = tmp.path().join(format!("{preset}.toml"));
        let res = run_json(&[
            "init",
            "--preset",
            preset,
            "--out",
            out_path.to_str().expect("utf8"),
            "--json",
        ]);
        assert_eq!(res["preset"], preset);
        assert_eq!(res["written"], true);
        assert_eq!(res["validated_strict"], true);
        assert!(out_path.is_file());

        let val = run_json(&[
            "config",
            "validate",
            out_path.to_str().expect("utf8"),
            "--json",
        ]);
        assert_eq!(val["valid"], true);
        assert!(val["shield_max_ttl_days"].as_u64().unwrap_or(99) <= 14);
    }

    // Overwriting without --force must fail cleanly.
    let existing = tmp.path().join("linux-server.toml");
    assert_fails(&[
        "init",
        "--preset",
        "linux-server",
        "--out",
        existing.to_str().expect("utf8"),
    ]);

    // Unknown config key MUST fail closed under `bulkhead config validate`!
    let bad_cfg = tmp.path().join("bad.toml");
    fs::write(&bad_cfg, "[daemon]\nmode = \"observe\"\ntypo_field = 1\n").expect("write bad");
    assert_fails(&["config", "validate", bad_cfg.to_str().expect("utf8")]);
}

#[test]
fn cli_v05_shield_shadow_test_executes_real_wasmi_envoy_wasm_capsule() {
    let tmp = TempDir::new().expect("tempdir");
    let pub_sk = SigningKey::from_bytes(&[0x66; 32]);
    let vk_hex = hex::encode(pub_sk.verifying_key().as_bytes());
    let now = now_unix_secs();
    let now_s = now.to_string();

    // Build a real signed EnvoyWasm .bee OCI tar capsule using the real compiled Wasm MVP bytecode.
    let wasm_bytes = bulkhead_kev::build_reference_http_guard_envoy_wasm();
    let mut manifest = BeeShieldManifest {
        schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
        shield_id: "bee-v05-wasmi-capsule-it".to_owned(),
        cve_id: "CVE-2026-41099".to_owned(),
        kev_catalog_entry: true,
        disclosure_date: "2026-12-18".to_owned(),
        target_purl: "pkg:generic/envoy@1.32.0".to_owned(),
        target_symbols: vec!["caisson_inspect_frame".to_owned()],
        target_elf_build_ids: vec![],
        enforcement_backend: BeeBackend::EnvoyWasm,
        artifact_path: "shield.wasm".to_owned(),
        artifact_blake3: bulkhead_protocol::blake3_digest_str(&wasm_bytes),
        predicate_summary: "Reject HTTP Transfer-Encoding smuggling via bounded wasmi".to_owned(),
        expected_deny_status_codes: vec![400, 403],
        shadow_gate_policy: BeeShadowPolicy {
            min_auth_cohort_samples: 32,
            max_benign_divergence_pct: 0.0,
            max_cpu_overhead_pct: 5.0,
            watchdog_detach_ms: 10,
        },
        issued_at: now.saturating_sub(60),
        expires_at: now + 7 * 86_400 - 60,
        ttl_days: 7,
        publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
        sig: String::new(),
    };
    manifest.sign(&pub_sk).expect("sign wasm manifest");

    let capsule_bytes =
        bulkhead_kev::build_bee_capsule_tar(&manifest, &wasm_bytes).expect("build capsule tar");
    let capsule_path = tmp.path().join("envoy-guard.bee.tar");
    fs::write(&capsule_path, &capsule_bytes).expect("write capsule");

    let res = run_json(&[
        "shield",
        "shadow-test",
        "--capsule",
        capsule_path.to_str().expect("utf8"),
        "--pubkey",
        &vk_hex,
        "--exploit-payload",
        "POST /checkout HTTP/1.1\r\nHost: prod\r\nTransfer-Encoding: chunked\r\n\r\n",
        "--benign-payload",
        "GET /api/v1/health HTTP/1.1\r\n\r\n",
        "--auth-samples",
        "32",
        "--unauth-flood",
        "100",
        "--now",
        &now_s,
        "--json",
    ]);
    assert_eq!(res["shield_id"], "bee-v05-wasmi-capsule-it");
    assert_eq!(res["envoy_wasm_verdict"]["shadow_gate"]["promoted"], true);
    assert_eq!(
        res["envoy_wasm_verdict"]["shadow_gate"]["exploit_blocked"],
        1
    );
    assert_eq!(
        res["envoy_wasm_verdict"]["shadow_gate"]["benign_false_positives"],
        0
    );
    assert!(
        res["envoy_wasm_verdict"]["max_fuel_consumed"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "must execute real wasmi instructions with measurable fuel consumption"
    );

    // Passing a benign payload as `--exploit-payload` MUST fail promotion (proves real execution, not a stub!).
    let bad_res = run_json(&[
        "shield",
        "shadow-test",
        "--builtin-envoy-wasm",
        "--exploit-payload",
        "GET /totally-benign HTTP/1.1\r\n\r\n",
        "--benign-payload",
        "GET /healthz HTTP/1.1\r\n\r\n",
        "--auth-samples",
        "16",
        "--unauth-flood",
        "50",
        "--json",
    ]);
    assert_eq!(
        bad_res["envoy_wasm_verdict"]["shadow_gate"]["promoted"],
        false
    );
    assert_eq!(
        bad_res["envoy_wasm_verdict"]["shadow_gate"]["exploit_blocked"],
        0
    );
}

#[test]
fn cli_v05_report_html_and_demo_html_out_emit_zero_js_dark_light_svg() {
    let tmp = TempDir::new().expect("tempdir");
    let report_path = tmp.path().join("containment_report.html");

    let meta = run_json(&[
        "report",
        "--html",
        "--out",
        report_path.to_str().expect("utf8"),
        "--json",
    ]);
    assert_eq!(meta["format"], "html");
    assert_eq!(meta["zero_javascript_verified"], true);
    assert_eq!(meta["airlock_leaks_remaining"], 0);

    let html = fs::read_to_string(&report_path).expect("read html");
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("<svg"));
    assert!(html.contains("prefers-color-scheme: dark"));
    assert!(!html.contains("<script"));

    // Live `bulkhead demo --html-out` also emits HTML + executes wasmi EnvoyWasm in < 1s!
    let demo_html = tmp.path().join("demo_report.html");
    let demo = run_json(&[
        "demo",
        "--html-out",
        demo_html.to_str().expect("utf8"),
        "--json",
    ]);
    assert_eq!(
        demo["phase6_ram_kev_and_bee"]["envoy_wasm_shield_verified"],
        true
    );
    assert!(
        demo["phase6_ram_kev_and_bee"]["envoy_wasm_max_fuel_consumed"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    assert!(demo_html.is_file());
    assert!(demo["total_demo_elapsed_ms"].is_u64());
}

#[cfg(unix)]
#[test]
fn cli_v05_serve_config_parity_and_cli_override_precedence() {
    let bin = env!("CARGO_BIN_EXE_bulkhead");
    let tmp = TempDir::new().expect("tempdir");
    let trigger_sock = tmp.path().join("cfg_trigger.sock");
    let caplock_sock = tmp.path().join("cfg_caplock.sock");
    let ocsf_out = tmp.path().join("ocsf/out.ndjson.gz");
    let cfg_path = tmp.path().join("bulkhead.toml");

    fs::write(
        &cfg_path,
        format!(
            r#"
[daemon]
mode = "observe"
ebpf_mode = "userspace"
shadow_sim = true
ram_kev = true
max_blast_pct = 2.5

[ipc]
trigger_socket = "{}"
caplock_control_socket = "{}"

[shields]
post_disclosure_bee_enabled = true
max_ttl_days = 7
require_auth_cohort_shadow = true
auth_cohort_watchdog_ms = 5

[telemetry]
ocsf_export_endpoint = "file://{}"
siem_compression_enabled = true
"#,
            trigger_sock.display(),
            caplock_sock.display(),
            ocsf_out.display(),
        ),
    )
    .expect("write bulkhead.toml");

    let child = Command::new(bin)
        .args([
            "serve",
            "--config",
            cfg_path.to_str().expect("utf8"),
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bulkhead serve --config");

    let deadline = Instant::now() + Duration::from_secs(5);
    while !trigger_sock.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(trigger_sock.exists(), "serve --config did not bind socket");

    let status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(status.success());

    let output = child.wait_with_output().expect("wait serve");
    assert!(
        output.status.success(),
        "serve --config failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let banner: Value =
        serde_json::from_slice(&output.stdout).expect("parse serve --config JSON banner");
    assert_eq!(banner["mode"], "observe");
    assert_eq!(banner["ebpf_mode"], "userspace");
    assert_eq!(banner["shadow_sim_enabled"], true);
    assert_eq!(banner["bee_shields_enabled"], true);
    assert_eq!(banner["shield_max_ttl_days"], 7);
    assert_eq!(banner["siem_compression_enabled"], true);
    assert_eq!(
        banner["ocsf_export"]["endpoint"],
        format!("file://{}", ocsf_out.display())
    );
}

#[test]
fn cli_v05_mcp_stdio_server_live_end_to_end_and_confinement() {
    use std::io::Write as _;

    let bin = env!("CARGO_BIN_EXE_bulkhead");
    let tmp = TempDir::new().expect("tempdir");

    let mut child = Command::new(bin)
        .args(["mcp", "--workspace", tmp.path().to_str().expect("utf8")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bulkhead mcp");

    {
        let mut stdin = child.stdin.take().expect("stdin");
        let requests = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"it","version":"1.0"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"init_config","arguments":{"preset":"ai-host","out_path":"bulkhead.toml"}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"inspect_config","arguments":{"path":"bulkhead.toml"}}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"inspect_config","arguments":{"path":"/etc/passwd"}}}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"shadow_test_shield","arguments":{"mode":"envoy_wasm","auth_samples":32}}}"#,
            r#"{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"bulkhead://protocol/abi"}}"#,
        ];
        for req in requests {
            writeln!(stdin, "{req}").expect("write mcp line");
        }
        stdin.flush().expect("flush");
    }

    let output = child.wait_with_output().expect("wait bulkhead mcp");
    assert!(
        output.status.success(),
        "bulkhead mcp exited non-zero: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse mcp json response"))
        .collect();
    assert_eq!(lines.len(), 7, "notification must not emit a response");
    assert_eq!(lines[0]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 7);
    assert_eq!(lines[2]["result"]["isError"], false);
    assert_eq!(lines[3]["result"]["isError"], false);
    assert_eq!(lines[3]["result"]["structuredContent"]["valid"], true);
    assert_eq!(
        lines[4]["result"]["isError"], true,
        "/etc/passwd must be rejected by workspace confinement"
    );
    assert_eq!(lines[5]["result"]["isError"], false);
    assert_eq!(
        lines[5]["result"]["structuredContent"]["verdict"]["shadow_gate"]["promoted"],
        true
    );
    assert!(lines[6]["result"]["contents"][0]["text"].is_string());
}
