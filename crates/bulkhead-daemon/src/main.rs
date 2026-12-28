//! Binary entrypoint for `bulkheadd` - the BULKHEAD host containment daemon.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use bulkhead_daemon::{
    load_signing_key_from_arg_or_file, load_verifying_key_from_arg_or_file,
    parse_optional_metrics_addr, parse_session_key_hex, BulkheadDaemon, DaemonConfig, DaemonMode,
    EbpfMode, DEFAULT_METRICS_ADDR,
};
use bulkhead_protocol::{ENV_BULKHEAD_TRIGGER_SOCK, ENV_CAPLOCK_CONTROL_SOCK};
use clap::parser::ValueSource;
use clap::{CommandFactory, FromArgMatches, Parser};
use tokio::sync::watch;
use tracing::info;
use tracing_subscriber::EnvFilter;

/// BULKHEAD node-local eBPF CO-RE Causal Flight Recorder & Sub-200ms Min-Cut Daemon.
///
/// Configuration precedence (highest -> lowest):
/// 1. Explicit command-line flags
/// 2. `--config <bulkhead.toml>` (supports both sectioned Helm ConfigMap & flat TOML)
/// 3. Environment variables (`BULKHEAD_MODE`, `BULKHEAD_EBPF_MODE`, `BULKHEAD_SHADOW_SIM`,
///    `BULKHEAD_RAM_KEV`, `BULKHEAD_MAX_BLAST_PCT`, `BULKHEAD_TRIGGER_SOCK`, `CAPLOCK_CONTROL_SOCK`)
/// 4. Built-in safe defaults (`observe`, `ebpf_mode = auto`, `max_collateral_ratio = 0.05`, `70%` backpressure)
#[derive(Debug, Parser)]
#[command(name = "bulkheadd", version, about)]
struct DaemonArgs {
    /// Path to optional TOML daemon configuration file (flat or sectioned Helm ConfigMap).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Operating mode (`observe` or `enforce`).
    #[arg(long, env = "BULKHEAD_MODE")]
    mode: Option<String>,

    /// Linux eBPF enforcement mode (`auto`, `strict`, or `userspace`).
    #[arg(long, env = "BULKHEAD_EBPF_MODE")]
    ebpf_mode: Option<String>,

    /// Inbound Unix socket for `CAPLOCK` → `BULKHEAD` `ContainmentTriggerV1`.
    #[arg(long, env = ENV_BULKHEAD_TRIGGER_SOCK)]
    trigger_sock: Option<String>,

    /// Outbound Unix socket for `BULKHEAD` → `CAPLOCK` `KillSignalV1`.
    #[arg(long, env = ENV_CAPLOCK_CONTROL_SOCK)]
    caplock_sock: Option<String>,

    /// Path to optional `BuildTrustBundle/v1` DSSE JSON file.
    #[arg(long)]
    bundle: Option<PathBuf>,

    /// Optional `IRONFORGE` Plane B Ed25519 verifying key (64-char hex or file path).
    #[arg(long)]
    ironforge_pubkey: Option<String>,

    /// Node Ed25519 signing seed (64-char hex or file path).
    #[arg(long)]
    node_key: Option<String>,

    /// `CAPLOCK` Ed25519 verifying public key (64-char hex or file path).
    #[arg(long)]
    caplock_pubkey: Option<String>,

    /// Optional 16-byte SipHash-2-4 `X-Caplock-Lineage` session key (32-char hex).
    #[arg(long)]
    lineage_key: Option<String>,

    /// Node SPIFFE ID.
    #[arg(long)]
    node_spiffe_id: Option<String>,

    /// Hard collateral blast cap ratio (`0.0..=1.0`, default `0.05`).
    #[arg(long)]
    max_collateral: Option<f64>,

    /// Hard collateral blast cap percentage (`0.0..=100.0`, e.g. `1.0` = `1%` of healthy edges).
    #[arg(long, env = "BULKHEAD_MAX_BLAST_PCT")]
    max_blast_pct: Option<f64>,

    /// Linux `/proc` mount root.
    #[arg(long)]
    proc_root: Option<PathBuf>,

    /// Linux `/sys` mount root (for hermetic eBPF CO-RE pre-flight probing).
    #[arg(long)]
    sys_root: Option<PathBuf>,

    /// Optional directory containing compiled `*.bpf.o` eBPF CO-RE objects.
    #[arg(long, env = "BULKHEAD_BPF_DIR")]
    bpf_dir: Option<PathBuf>,

    /// Enable zero-disruption shadow min-cut simulation (`--shadow-sim` or `--shadow-sim=false`).
    #[arg(
        long,
        env = "BULKHEAD_SHADOW_SIM",
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    shadow_sim: Option<bool>,

    /// Enable live read-only RAM-KEV ELF reachability profiling (`--ram-kev` or `--ram-kev=false`).
    #[arg(
        long,
        env = "BULKHEAD_RAM_KEV",
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    ram_kev: Option<bool>,

    /// Optional Prometheus `/metrics` & Kubernetes `/healthz`/`/readyz` HTTP bind address
    /// (pass `--metrics-addr` alone for `127.0.0.1:9464`, or `--metrics-addr <host:port>`).
    #[arg(
        long,
        env = "BULKHEAD_METRICS_ADDR",
        num_args = 0..=1,
        default_missing_value = DEFAULT_METRICS_ADDR
    )]
    metrics_addr: Option<String>,

    /// Emit startup readiness banner as JSON.
    #[arg(long)]
    json: bool,
}

fn is_cli_arg(matches: &clap::ArgMatches, id: &str) -> bool {
    matches.value_source(id) == Some(ValueSource::CommandLine)
}

fn build_daemon_config(
    args: &DaemonArgs,
    matches: &clap::ArgMatches,
) -> anyhow::Result<DaemonConfig> {
    let mut cfg = DaemonConfig::default();

    // 1. Apply environment variables (lowest explicit layer, beaten by --config & CLI flags).
    if !is_cli_arg(matches, "mode") {
        if let Some(ref m) = args.mode {
            cfg.mode = m.parse::<DaemonMode>()?;
        }
    }
    if !is_cli_arg(matches, "ebpf_mode") {
        if let Some(ref em) = args.ebpf_mode {
            cfg.ebpf_mode = em.parse::<EbpfMode>()?;
        }
    }
    if !is_cli_arg(matches, "trigger_sock") {
        if let Some(ref p) = args.trigger_sock {
            if !p.is_empty() {
                cfg.trigger_sock = PathBuf::from(p);
            }
        }
    }
    if !is_cli_arg(matches, "caplock_sock") {
        if let Some(ref p) = args.caplock_sock {
            if !p.is_empty() {
                cfg.caplock_sock = PathBuf::from(p);
            }
        }
    }
    if !is_cli_arg(matches, "max_blast_pct") {
        if let Some(pct) = args.max_blast_pct {
            cfg.set_max_blast_pct(pct)?;
        }
    }
    if !is_cli_arg(matches, "shadow_sim") {
        if let Some(v) = args.shadow_sim {
            cfg.shadow_sim = v;
        }
    }
    if !is_cli_arg(matches, "ram_kev") {
        if let Some(v) = args.ram_kev {
            cfg.ram_kev = v;
        }
    }
    if !is_cli_arg(matches, "metrics_addr") {
        if let Some(ref addr) = args.metrics_addr {
            cfg.metrics_addr = parse_optional_metrics_addr(addr)?;
        }
    }
    if !is_cli_arg(matches, "bpf_dir") {
        if let Some(ref dir) = args.bpf_dir {
            if !dir.as_os_str().is_empty() {
                cfg.bpf_dir = Some(dir.clone());
            }
        }
    }

    // 2. Apply `--config <path>` (flat OR sectioned Helm ConfigMap TOML).
    if let Some(ref path) = args.config {
        cfg.apply_toml_file(path)?;
    }

    // 3. Apply explicit command-line overrides (highest priority - never clobbers --config with defaults).
    if is_cli_arg(matches, "mode") {
        if let Some(ref m) = args.mode {
            cfg.mode = m.parse::<DaemonMode>()?;
        }
    }
    if is_cli_arg(matches, "ebpf_mode") {
        if let Some(ref em) = args.ebpf_mode {
            cfg.ebpf_mode = em.parse::<EbpfMode>()?;
        }
    }
    if is_cli_arg(matches, "trigger_sock") {
        if let Some(ref p) = args.trigger_sock {
            if p.trim().is_empty() {
                anyhow::bail!("--trigger-sock must not be empty");
            }
            cfg.trigger_sock = PathBuf::from(p);
        }
    }
    if is_cli_arg(matches, "caplock_sock") {
        if let Some(ref p) = args.caplock_sock {
            if p.trim().is_empty() {
                anyhow::bail!("--caplock-sock must not be empty");
            }
            cfg.caplock_sock = PathBuf::from(p);
        }
    }
    if let Some(ref bundle) = args.bundle {
        cfg.bundle_path = Some(bundle.clone());
    }
    if let Some(ref pk) = args.ironforge_pubkey {
        cfg.ironforge_verifying_key =
            Some(load_verifying_key_from_arg_or_file(pk, "ironforge_pubkey")?);
    }
    if let Some(ref nk) = args.node_key {
        cfg.node_signing_key = load_signing_key_from_arg_or_file(nk, "node_key")?;
    }
    if let Some(ref ck) = args.caplock_pubkey {
        cfg.caplock_verifying_key =
            Some(load_verifying_key_from_arg_or_file(ck, "caplock_pubkey")?);
    }
    if let Some(ref lk) = args.lineage_key {
        cfg.lineage_session_key = Some(parse_session_key_hex(lk)?);
    }
    if let Some(ref spiffe) = args.node_spiffe_id {
        cfg.node_spiffe_id = spiffe.clone();
    }
    if is_cli_arg(matches, "max_blast_pct") {
        if let Some(pct) = args.max_blast_pct {
            cfg.set_max_blast_pct(pct)?;
        }
    }
    if let Some(ratio) = args.max_collateral {
        cfg.max_collateral_ratio = ratio;
    }
    if let Some(ref proc_root) = args.proc_root {
        cfg.proc_root = proc_root.clone();
    }
    if let Some(ref sys_root) = args.sys_root {
        cfg.sys_root = sys_root.clone();
    }
    if is_cli_arg(matches, "bpf_dir") {
        if let Some(ref dir) = args.bpf_dir {
            cfg.bpf_dir = Some(dir.clone());
        }
    }
    if is_cli_arg(matches, "shadow_sim") {
        if let Some(v) = args.shadow_sim {
            cfg.shadow_sim = v;
        }
    }
    if is_cli_arg(matches, "ram_kev") {
        if let Some(v) = args.ram_kev {
            cfg.ram_kev = v;
        }
    }
    if is_cli_arg(matches, "metrics_addr") {
        if let Some(ref addr) = args.metrics_addr {
            cfg.metrics_addr = parse_optional_metrics_addr(addr)?;
        }
    }

    cfg.validate()?;
    Ok(cfg)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let matches = DaemonArgs::command().get_matches();
    let args = DaemonArgs::from_arg_matches(&matches)?;
    let cfg = build_daemon_config(&args, &matches)?;

    let daemon = BulkheadDaemon::new(cfg)?;
    if daemon.config().ram_kev {
        let _ = daemon.run_ram_kev_audit(None);
    }
    let _ = daemon.observe_live_proc_once(Some(64));

    let status = daemon.status_snapshot();
    if args.json {
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else {
        info!(
            version = env!("CARGO_PKG_VERSION"),
            mode = %status.mode,
            ebpf_mode = %status.ebpf_mode,
            ebpf_effective_tier = %status.ebpf_effective_tier,
            trigger_sock = %status.trigger_sock,
            caplock_sock = %status.caplock_sock,
            node_pubkey = %status.node_pubkey_hex,
            bundle_digest = ?status.bundle_digest,
            "bulkheadd ready"
        );
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_task = tokio::spawn(async move {
        #[cfg(unix)]
        {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut sigterm) => {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = sigterm.recv() => {}
                    }
                }
                Err(_) => {
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = shutdown_tx.send(true);
    });

    daemon.serve(shutdown_rx).await?;
    signal_task.abort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn bulkheadd_config_preserves_helm_toml_without_clap_default_clobber() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("bulkhead.toml");
        let helm_toml = r#"
[daemon]
mode = "enforce"
shadow_sim = true
ram_kev = true
max_blast_pct = 1.5
ringbuf_backpressure_pct = 75
arena_max_mb = 64

[ipc]
trigger_socket = "/tmp/helm-test-trigger.sock"
caplock_control_socket = "/tmp/helm-test-caplock.sock"

[shields]
post_disclosure_bee_enabled = true
max_ttl_days = 14
require_auth_cohort_shadow = true
auth_cohort_watchdog_ms = 10

[telemetry]
ocsf_export_endpoint = "https://siem.acme.internal/ocsf"
siem_compression_enabled = true
metrics_addr = "127.0.0.1:9464"
"#;
        fs::write(&cfg_path, helm_toml).expect("write toml");

        // 1. `--config` alone must preserve EVERY Helm ConfigMap value without clap clobber!
        let matches = DaemonArgs::command()
            .try_get_matches_from(["bulkheadd", "--config", cfg_path.to_str().expect("utf8")])
            .expect("parse");
        let args = DaemonArgs::from_arg_matches(&matches).expect("from matches");
        let cfg = build_daemon_config(&args, &matches).expect("build cfg");

        assert_eq!(cfg.mode, DaemonMode::Enforce);
        assert!(cfg.shadow_sim);
        assert!(cfg.ram_kev);
        assert!((cfg.max_collateral_ratio - 0.015).abs() < 1e-9);
        assert_eq!(cfg.ringbuf_backpressure_pct, 75);
        assert_eq!(cfg.arena_max_mb, 64);
        assert_eq!(
            cfg.trigger_sock,
            PathBuf::from("/tmp/helm-test-trigger.sock")
        );
        assert_eq!(
            cfg.caplock_sock,
            PathBuf::from("/tmp/helm-test-caplock.sock")
        );
        assert!(cfg.bee_shields_enabled);
        assert_eq!(
            cfg.ocsf_export_endpoint.as_deref(),
            Some("https://siem.acme.internal/ocsf")
        );
        assert_eq!(
            cfg.metrics_addr,
            Some("127.0.0.1:9464".parse().expect("addr"))
        );

        // 2. Explicit CLI flags override `--config` cleanly while keeping unset fields from TOML.
        let matches2 = DaemonArgs::command()
            .try_get_matches_from([
                "bulkheadd",
                "--config",
                cfg_path.to_str().expect("utf8"),
                "--mode",
                "observe",
                "--shadow-sim=false",
                "--metrics-addr",
                "127.0.0.1:19464",
            ])
            .expect("parse2");
        let args2 = DaemonArgs::from_arg_matches(&matches2).expect("from matches2");
        let cfg2 = build_daemon_config(&args2, &matches2).expect("build cfg2");
        assert_eq!(cfg2.mode, DaemonMode::Observe);
        assert!(!cfg2.shadow_sim);
        assert!(cfg2.ram_kev); // preserved from TOML!
        assert_eq!(
            cfg2.metrics_addr,
            Some("127.0.0.1:19464".parse().expect("addr"))
        );
        assert_eq!(
            cfg2.trigger_sock,
            PathBuf::from("/tmp/helm-test-trigger.sock")
        );
    }

    #[test]
    fn bulkheadd_config_rejects_malformed_toml_missing_file_bad_keys_and_empty_socks() {
        let tmp = TempDir::new().expect("tempdir");
        let bad_toml = tmp.path().join("malformed.toml");
        fs::write(&bad_toml, "[daemon\nmode = invalid\n").expect("write");

        let parse_and_build = |argv: &[&str]| -> anyhow::Result<DaemonConfig> {
            let matches = DaemonArgs::command().try_get_matches_from(argv)?;
            let args = DaemonArgs::from_arg_matches(&matches)?;
            build_daemon_config(&args, &matches)
        };

        // 1. Malformed TOML
        assert!(
            parse_and_build(&["bulkheadd", "--config", bad_toml.to_str().expect("utf8")]).is_err()
        );

        // 2. Missing config file
        assert!(parse_and_build(&["bulkheadd", "--config", "/nonexistent/bulkhead.toml"]).is_err());

        // 3. Invalid mode
        assert!(parse_and_build(&["bulkheadd", "--mode", "panic_mode"]).is_err());

        // 4. Invalid hex keys
        assert!(parse_and_build(&["bulkheadd", "--node-key", "not-valid-hex"]).is_err());
        assert!(parse_and_build(&["bulkheadd", "--caplock-pubkey", "abcd"]).is_err());
        assert!(parse_and_build(&["bulkheadd", "--lineage-key", "1234"]).is_err());

        // 5. Empty explicit socket flags
        assert!(parse_and_build(&["bulkheadd", "--trigger-sock", ""]).is_err());
        assert!(parse_and_build(&["bulkheadd", "--caplock-sock", "   "]).is_err());

        // 6. Invalid max_collateral / max_blast_pct
        assert!(parse_and_build(&["bulkheadd", "--max-collateral", "1.5"]).is_err());
        assert!(parse_and_build(&["bulkheadd", "--max-collateral", "NaN"]).is_err());
        assert!(parse_and_build(&["bulkheadd", "--max-blast-pct", "150.0"]).is_err());

        // 7. Invalid --ebpf-mode
        assert!(parse_and_build(&["bulkheadd", "--ebpf-mode", "bogus"]).is_err());
    }

    #[test]
    fn bulkheadd_ebpf_mode_precedence_cli_over_config_and_sys_root_wiring() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("ebpf.toml");
        fs::write(
            &cfg_path,
            "[daemon]\nebpf_mode = \"strict\"\nsys_root = \"/tmp/toml-sys\"\n",
        )
        .expect("write toml");

        let parse_and_build = |argv: &[&str]| -> anyhow::Result<DaemonConfig> {
            let matches = DaemonArgs::command().try_get_matches_from(argv)?;
            let args = DaemonArgs::from_arg_matches(&matches)?;
            build_daemon_config(&args, &matches)
        };

        // 1. Default when neither CLI nor config is provided -> EbpfMode::Auto
        let default_cfg = parse_and_build(&["bulkheadd"]).expect("default");
        assert_eq!(default_cfg.ebpf_mode, EbpfMode::Auto);
        assert_eq!(default_cfg.sys_root, PathBuf::from("/sys"));

        // 2. `--config` alone preserves `ebpf_mode = "strict"` & `sys_root` without clap clobber
        let from_toml = parse_and_build(&["bulkheadd", "--config", cfg_path.to_str().expect("u8")])
            .expect("from toml");
        assert_eq!(from_toml.ebpf_mode, EbpfMode::Strict);
        assert_eq!(from_toml.sys_root, PathBuf::from("/tmp/toml-sys"));

        // 3. Explicit CLI `--ebpf-mode` and `--sys-root` override `--config`
        let cli_override = parse_and_build(&[
            "bulkheadd",
            "--config",
            cfg_path.to_str().expect("u8"),
            "--ebpf-mode",
            "userspace",
            "--sys-root",
            "/tmp/cli-sys",
        ])
        .expect("cli override");
        assert_eq!(cli_override.ebpf_mode, EbpfMode::Userspace);
        assert_eq!(cli_override.sys_root, PathBuf::from("/tmp/cli-sys"));
    }

    #[test]
    fn bulkheadd_flat_toml_ebpf_mode_and_cli_auto_override_work_cleanly() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("flat_ebpf.toml");
        fs::write(
            &cfg_path,
            "ebpf_mode = \"userspace\"\nsys_root = \"/tmp/flat-sys\"\n",
        )
        .expect("write");

        let parse_and_build = |argv: &[&str]| -> anyhow::Result<DaemonConfig> {
            let matches = DaemonArgs::command().try_get_matches_from(argv)?;
            let args = DaemonArgs::from_arg_matches(&matches)?;
            build_daemon_config(&args, &matches)
        };

        let from_flat = parse_and_build(&["bulkheadd", "--config", cfg_path.to_str().expect("u8")])
            .expect("flat");
        assert_eq!(from_flat.ebpf_mode, EbpfMode::Userspace);
        assert_eq!(from_flat.sys_root, PathBuf::from("/tmp/flat-sys"));

        let back_to_auto = parse_and_build(&[
            "bulkheadd",
            "--config",
            cfg_path.to_str().expect("u8"),
            "--ebpf-mode",
            "auto",
        ])
        .expect("auto override");
        assert_eq!(back_to_auto.ebpf_mode, EbpfMode::Auto);
        assert_eq!(back_to_auto.sys_root, PathBuf::from("/tmp/flat-sys"));
    }
}
