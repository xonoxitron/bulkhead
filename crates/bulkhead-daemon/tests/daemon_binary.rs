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

#[cfg(unix)]
fn build_hermetic_ebpf_roots(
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

#[cfg(unix)]
#[test]
fn bulkheadd_binary_ebpf_mode_strict_fails_closed_on_incomplete_fixture() {
    let bin = env!("CARGO_BIN_EXE_bulkheadd");
    let tmp = TempDir::new().expect("tempdir");
    let (proc_root, sys_root) = build_hermetic_ebpf_roots(tmp.path(), false);
    let trigger_sock = tmp.path().join("strict_fail.sock");

    let out = Command::new(bin)
        .args([
            "--ebpf-mode",
            "strict",
            "--proc-root",
            proc_root.to_str().expect("utf8"),
            "--sys-root",
            sys_root.to_str().expect("utf8"),
            "--trigger-sock",
            trigger_sock.to_str().expect("utf8"),
        ])
        .output()
        .expect("run bulkheadd");

    assert!(
        !out.status.success(),
        "bulkheadd --ebpf-mode strict must fail closed when eBPF prereqs are missing"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("eBPF strict pre-flight failed"),
        "expected strict preflight diagnostic in stderr, got: {stderr}"
    );
    assert!(
        !trigger_sock.exists(),
        "failed strict preflight must exit before binding trigger socket"
    );
}

#[cfg(unix)]
#[test]
fn bulkheadd_binary_ebpf_mode_strict_succeeds_on_full_ebpf_fixture() {
    let bin = env!("CARGO_BIN_EXE_bulkheadd");
    let tmp = TempDir::new().expect("tempdir");
    let (proc_root, sys_root) = build_hermetic_ebpf_roots(tmp.path(), true);
    let trigger_sock = tmp.path().join("strict_ok.sock");
    let caplock_sock = tmp.path().join("caplock_noop.sock");

    let child = Command::new(bin)
        .args([
            "--ebpf-mode",
            "strict",
            "--proc-root",
            proc_root.to_str().expect("utf8"),
            "--sys-root",
            sys_root.to_str().expect("utf8"),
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

    let deadline = Instant::now() + Duration::from_secs(5);
    while !trigger_sock.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        trigger_sock.exists(),
        "bulkheadd --ebpf-mode strict did not bind trigger socket on full eBPF fixture"
    );

    let pid_str = child.id().to_string();
    assert!(Command::new("kill")
        .args(["-TERM", &pid_str])
        .status()
        .expect("kill")
        .success());

    let output = child.wait_with_output().expect("wait");
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid json");
    assert_eq!(json["ebpf_mode"], "strict");
    assert_eq!(json["ebpf_effective_tier"], "FULL_EBPF_LSM_ENFORCE");
}

#[cfg(unix)]
#[test]
fn bulkheadd_binary_ebpf_mode_userspace_and_config_cli_env_precedence() {
    let bin = env!("CARGO_BIN_EXE_bulkheadd");
    let tmp = TempDir::new().expect("tempdir");
    let (proc_root, sys_root) = build_hermetic_ebpf_roots(tmp.path(), false);
    let trigger_sock = tmp.path().join("userspace_ok.sock");
    let caplock_sock = tmp.path().join("caplock_noop.sock");
    let cfg_path = tmp.path().join("bulkhead.toml");
    fs::write(&cfg_path, "[daemon]\nebpf_mode = \"userspace\"\n").expect("write config");

    // 1. Env BULKHEAD_EBPF_MODE=strict is overridden by --config ebpf_mode = "userspace" -> succeeds!
    let child = Command::new(bin)
        .env("BULKHEAD_EBPF_MODE", "strict")
        .args([
            "--config",
            cfg_path.to_str().expect("utf8"),
            "--proc-root",
            proc_root.to_str().expect("utf8"),
            "--sys-root",
            sys_root.to_str().expect("utf8"),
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

    let deadline = Instant::now() + Duration::from_secs(5);
    while !trigger_sock.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        trigger_sock.exists(),
        "--config ebpf_mode = userspace must override BULKHEAD_EBPF_MODE=strict"
    );

    let pid_str = child.id().to_string();
    assert!(Command::new("kill")
        .args(["-TERM", &pid_str])
        .status()
        .expect("kill")
        .success());

    let output = child.wait_with_output().expect("wait");
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid json");
    assert_eq!(json["ebpf_mode"], "userspace");
    assert_eq!(json["ebpf_effective_tier"], "USERSPACE_ONLY");

    // 2. Explicit CLI --ebpf-mode strict overrides --config ebpf_mode = "userspace" -> fails closed!
    let cli_strict = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().expect("utf8"),
            "--ebpf-mode",
            "strict",
            "--proc-root",
            proc_root.to_str().expect("utf8"),
            "--sys-root",
            sys_root.to_str().expect("utf8"),
            "--trigger-sock",
            trigger_sock.to_str().expect("utf8"),
        ])
        .output()
        .expect("run cli strict override");
    assert!(
        !cli_strict.status.success(),
        "CLI --ebpf-mode strict must override --config ebpf_mode = userspace and fail closed"
    );
}

#[cfg(unix)]
#[test]
fn bulkheadd_binary_serves_readyz_detail_and_events_over_live_http() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    let bin = env!("CARGO_BIN_EXE_bulkheadd");
    let tmp = TempDir::new().expect("tempdir");
    let (proc_root, sys_root) = build_hermetic_ebpf_roots(tmp.path(), false);
    let trigger_sock = tmp.path().join("http_live.sock");
    let caplock_sock = tmp.path().join("caplock_noop.sock");

    let probe = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let metrics_addr = probe.local_addr().expect("local addr");
    drop(probe);

    let child = Command::new(bin)
        .args([
            "--ebpf-mode",
            "userspace",
            "--proc-root",
            proc_root.to_str().expect("utf8"),
            "--sys-root",
            sys_root.to_str().expect("utf8"),
            "--trigger-sock",
            trigger_sock.to_str().expect("utf8"),
            "--caplock-sock",
            caplock_sock.to_str().expect("utf8"),
            "--metrics-addr",
            &metrics_addr.to_string(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bulkheadd");

    let http_get = |req: &str| -> Option<String> {
        let mut s = TcpStream::connect(metrics_addr).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
        s.write_all(req.as_bytes()).ok()?;
        s.flush().ok()?;
        let mut buf = String::new();
        s.read_to_string(&mut buf).ok()?;
        Some(buf)
    };

    // Wait for /readyz?detail=1 to report HTTP 200 OK.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ready_detail_resp = None;
    while Instant::now() < deadline {
        if let Some(resp) = http_get("GET /readyz?detail=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n") {
            if resp.starts_with("HTTP/1.1 200 OK\r\n") {
                ready_detail_resp = Some(resp);
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let detail_raw = ready_detail_resp.expect("bulkheadd did not bring /readyz?detail=1 online");
    let (_, detail_body) = detail_raw.split_once("\r\n\r\n").expect("split");
    let detail_json: serde_json::Value = serde_json::from_str(detail_body).expect("detail json");
    assert_eq!(detail_json["ready"], true);
    assert_eq!(detail_json["ebpf_mode"], "userspace");
    assert_eq!(detail_json["ebpf_effective_tier"], "USERSPACE_ONLY");
    assert_eq!(detail_json["subsystems"]["trigger_uds"]["ready"], true);

    let events_raw =
        http_get("GET /events?limit=16 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").expect("GET /events");
    assert!(events_raw.starts_with("HTTP/1.1 200 OK\r\n"));
    let (_, events_body) = events_raw.split_once("\r\n\r\n").expect("split");
    let events_json: serde_json::Value = serde_json::from_str(events_body).expect("events json");
    assert_eq!(events_json["limit"], 16);
    assert!(events_json["events"].is_array());

    let pid_str = child.id().to_string();
    assert!(Command::new("kill")
        .args(["-TERM", &pid_str])
        .status()
        .expect("kill")
        .success());
    let output = child.wait_with_output().expect("wait");
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
}
