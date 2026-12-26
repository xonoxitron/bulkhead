//! Integration tests exercising the compiled `bulkheadd` daemon binary:
//! - Malformed TOML & invalid flag rejection
//! - Live `--json` startup, UDS socket bind, and clean socket unlink upon `SIGTERM`

use std::fs;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;

#[test]
fn bulkheadd_binary_rejects_malformed_toml_and_invalid_flags() {
    let bin = env!("CARGO_BIN_EXE_bulkheadd");
    let tmp = TempDir::new().expect("tempdir");

    let bad_toml = tmp.path().join("bad.toml");
    fs::write(&bad_toml, "[daemon]\nmode = 12345\nbroken = [\n").expect("write");

    let out = Command::new(bin)
        .args(["--config", bad_toml.to_str().expect("utf8")])
        .output()
        .expect("spawn bulkheadd");
    assert!(
        !out.status.success(),
        "bulkheadd must fail on malformed TOML"
    );

    let out_missing = Command::new(bin)
        .args(["--config", "/nonexistent/bulkhead_missing.toml"])
        .output()
        .expect("spawn bulkheadd");
    assert!(
        !out_missing.status.success(),
        "bulkheadd must fail on missing config file"
    );

    let out_key = Command::new(bin)
        .args(["--node-key", "not_hex"])
        .output()
        .expect("spawn bulkheadd");
    assert!(
        !out_key.status.success(),
        "bulkheadd must fail on invalid hex key"
    );

    let out_metrics = Command::new(bin)
        .args(["--metrics-addr", "not-a-socket-addr"])
        .output()
        .expect("spawn bulkheadd");
    assert!(
        !out_metrics.status.success(),
        "bulkheadd must fail on invalid --metrics-addr"
    );
}

#[cfg(unix)]
#[test]
fn bulkheadd_binary_binds_socket_emits_valid_json_and_unlinks_socket_on_sigterm() {
    let bin = env!("CARGO_BIN_EXE_bulkheadd");
    let tmp = TempDir::new().expect("tempdir");
    let trigger_sock = tmp.path().join("live_bulkheadd.sock");
    let caplock_sock = tmp.path().join("caplock_noop.sock");

    let child = Command::new(bin)
        .args([
            "--mode",
            "observe",
            "--trigger-sock",
            trigger_sock.to_str().expect("utf8"),
            "--caplock-sock",
            caplock_sock.to_str().expect("utf8"),
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bulkheadd");

    // Wait up to 5s for the UDS socket file to appear on disk.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !trigger_sock.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        trigger_sock.exists(),
        "bulkheadd did not create trigger UDS socket before timeout"
    );

    // Send SIGTERM (just like Kubernetes DaemonSet pod termination).
    let pid_str = child.id().to_string();
    let kill_status = Command::new("kill")
        .args(["-TERM", &pid_str])
        .status()
        .expect("send SIGTERM");
    assert!(kill_status.success());

    let output = child.wait_with_output().expect("wait bulkheadd");
    assert!(
        output.status.success(),
        "bulkheadd should exit cleanly on SIGTERM; stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !trigger_sock.exists(),
        "bulkheadd MUST unlink trigger socket file cleanly on SIGTERM"
    );

    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("bulkheadd --json stdout must be valid JSON");
    assert_eq!(json["mode"], "observe");
    assert_eq!(json["trigger_sock"], trigger_sock.display().to_string());
    assert!(json["node_pubkey_hex"]
        .as_str()
        .is_some_and(|s| s.len() == 64));
}
