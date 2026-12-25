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
