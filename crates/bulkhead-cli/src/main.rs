//! Binary entrypoint for `bulkhead` — the BULKHEAD enterprise operator CLI.

#![forbid(unsafe_code)]

mod commands;
mod demo;
mod theme;

use std::path::PathBuf;

use bulkhead_daemon::DEFAULT_NODE_SPIFFE_ID;
use bulkhead_protocol::{ENV_BULKHEAD_TRIGGER_SOCK, ENV_CAPLOCK_CONTROL_SOCK};
use clap::{Parser, Subcommand};

use crate::commands::{
    cmd_doctor, cmd_forensics_snap, cmd_forensics_verify, cmd_mincut_sim, cmd_ram_kev, cmd_serve,
    cmd_shield_shadow_test, cmd_shield_verify, cmd_watch, ForensicsSnapOptions,
    ForensicsVerifyOptions, MincutSimOptions, RamKevOptions, ServeOptions, ShieldShadowTestOptions,
    ShieldVerifyOptions, WatchOptions,
};

/// BULKHEAD — eBPF Causal Flight Recorder & Sub-200ms Airlock Min-Cut Containment CLI.
#[derive(Debug, Parser)]
#[command(
    name = "bulkhead",
    version,
    about = "BULKHEAD — Watertight Compartments for Machine-Speed Execution",
    long_about = "Single verifier-safe eBPF CO-RE + Rust containment CLI for live causal observation, \
                  RAM-KEV ELF reachability auditing, collateral-capped Airlock Dinic min-cut simulation, \
                  atomic EU CRA <24h forensics, post-disclosure .bee shield verification, and live UDS daemon serving."
)]
struct Cli {
    /// Emit machine-readable JSON output across any subcommand.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Live causal Wireshark view of host processes/graph, SIEM compression, RAM-KEV & shadow min-cut.
    Watch {
        /// Observe live host processes via Linux `/proc`.
        #[arg(long)]
        live_proc: bool,
        /// Replay enriched causal edges from an NDJSON file (e.g., `examples/27s_breakout_edges.ndjson`).
        #[arg(long)]
        replay: Option<PathBuf>,
        /// Run 0%-disruption Airlock shadow min-cut blast comparison.
        #[arg(long)]
        shadow_sim: bool,
        /// Include live read-only RAM-KEV ELF reachability profiling.
        #[arg(long)]
        ram_kev: bool,
        /// Load an optional `BuildTrustBundle/v1` DSSE JSON file.
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// Optional `IRONFORGE` Plane B Ed25519 verifying key (hex or path) for strict bundle DSSE checks.
        #[arg(long)]
        ironforge_pubkey: Option<String>,
        /// Operating mode (`observe` or `enforce`).
        #[arg(long, default_value = "observe")]
        mode: String,
        /// Hard collateral blast cap ratio (`0.0..=1.0`, default `0.05`).
        #[arg(long, default_value_t = 0.05)]
        max_collateral: f64,
    },

    /// Live Linux ELF & `/proc/<pid>/maps` RAM-KEV reachability audit.
    RamKev {
        /// Inspect a specific Linux PID.
        #[arg(long)]
        pid: Option<u32>,
        /// Inspect the current process (`/proc/self`).
        #[arg(long = "self")]
        self_proc: bool,
        /// Scan all readable PIDs under `/proc`.
        #[arg(long)]
        all: bool,
        /// Load a `BuildTrustBundle/v1` DSSE JSON file (`elf_build_ids` + `kev_symbol_map`).
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// Optional `IRONFORGE` Plane B Ed25519 verifying key (hex or path).
        #[arg(long)]
        ironforge_pubkey: Option<String>,
        /// Path to a JSON KEV/CVE symbol catalog (e.g., `examples/sample_kev_catalog.json`).
        #[arg(long)]
        catalog: Option<PathBuf>,
        /// Custom `/proc` root directory (for hermetic or container audits).
        #[arg(long, default_value = "/proc")]
        proc_root: PathBuf,
        /// Optional sysroot prefix for resolving mapped ELF paths.
        #[arg(long)]
        sysroot: Option<PathBuf>,
    },

    /// Simulate Airlock collateral-capped Dinic min-cut vs Naive Quarantine vs Naive Process-Kill.
    MincutSim {
        /// Path to an NDJSON/JSON causal edge graph trace.
        #[arg(long)]
        graph: Option<PathBuf>,
        /// Run the built-in 27-Second Cyberpandemic Breakout enterprise graph (95+ nodes).
        #[arg(long = "builtin-27s-breakout")]
        builtin_27s_breakout: bool,
        /// Hard collateral blast cap ratio (`0.0..=1.0`, default `0.05`).
        #[arg(long, default_value_t = 0.05)]
        max_collateral: f64,
    },

    /// Capture live `/proc`, `memfd`, persistence hunt & signed EU CRA <24h `.tar.gz` forensic bundle.
    ForensicsSnap {
        /// Destination `.tar.gz` forensic bundle path.
        #[arg(long, default_value = "bulkhead-forensics-snap.tar.gz")]
        out: PathBuf,
        /// Root filesystem path for `SecRespond` persistence hunting.
        #[arg(long, default_value = "/")]
        root: PathBuf,
        /// `/proc` filesystem root path.
        #[arg(long, default_value = "/proc")]
        proc_root: PathBuf,
        /// Optional specific PID to inspect (defaults to `/proc/self` on live host).
        #[arg(long)]
        pid: Option<u32>,
        /// Ed25519 signing seed hex or file path (generates ephemeral key if omitted).
        #[arg(long)]
        sign_key: Option<String>,
        /// Reporting node SPIFFE ID.
        #[arg(long, default_value = DEFAULT_NODE_SPIFFE_ID)]
        node_spiffe_id: String,
    },

    /// Cryptographically verify a signed EU CRA forensic `.tar.gz` bundle (DSSE + BLAKE3 Merkle).
    ForensicsVerify {
        /// Path to the `.tar.gz` forensic bundle (or snapshot directory).
        bundle: PathBuf,
        /// Ed25519 verifying public key (64-char hex or file path).
        #[arg(long)]
        pubkey: String,
        /// Optionally extract verified contents safely into this directory after full validation.
        #[arg(long)]
        extract_to: Option<PathBuf>,
    },

    /// Post-disclosure `.bee` OCI shield verification & dual-oracle / RT-5 watchdog proof.
    Shield {
        #[command(subcommand)]
        action: ShieldCommands,
    },

    /// Run the live async `BulkheadDaemon` Unix Domain Socket server (`ContainmentTriggerV1` <-> `KillSignalV1`).
    Serve {
        /// Inbound Unix socket for `CAPLOCK` → `BULKHEAD` `ContainmentTriggerV1`.
        #[arg(long, env = ENV_BULKHEAD_TRIGGER_SOCK)]
        trigger_sock: Option<String>,
        /// Outbound Unix socket for `BULKHEAD` → `CAPLOCK` `KillSignalV1`.
        #[arg(long, env = ENV_CAPLOCK_CONTROL_SOCK)]
        caplock_sock: Option<String>,
        /// Optional `BuildTrustBundle/v1` DSSE JSON file to load on startup.
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// Optional `IRONFORGE` Plane B Ed25519 verifying key (64-char hex or file path).
        #[arg(long)]
        ironforge_pubkey: Option<String>,
        /// Node Ed25519 signing seed (64-char hex or file path).
        #[arg(long)]
        node_key: Option<String>,
        /// `CAPLOCK` Ed25519 verifying public key (64-char hex or file path) for authenticating triggers.
        #[arg(long)]
        caplock_pubkey: Option<String>,
        /// Optional 16-byte SipHash-2-4 `X-Caplock-Lineage` session key (32-char hex).
        #[arg(long)]
        lineage_key: Option<String>,
        /// Node SPIFFE ID stamped into emitted `KillSignalV1` & OCSF records.
        #[arg(long, default_value = DEFAULT_NODE_SPIFFE_ID)]
        node_spiffe_id: String,
        /// Daemon mode (`enforce` or `observe`, default `enforce`).
        #[arg(long, default_value = "enforce")]
        mode: String,
        /// Hard collateral blast cap ratio (`0.0..=1.0`, default `0.05`).
        #[arg(long, default_value_t = 0.05)]
        max_collateral: f64,
        /// Linux `/proc` mount root.
        #[arg(long, default_value = "/proc")]
        proc_root: PathBuf,
        /// Optional path to write collected `ObservedEdgeV1` NDJSON upon graceful shutdown.
        #[arg(long)]
        observed_edges_out: Option<PathBuf>,
    },

    /// Run a self-contained, live 27-Second Cyberpandemic Breakout Replay across all 7 containment layers.
    Demo {
        /// Optional path to persist the signed EU CRA `<24h` `.tar.gz` bundle generated during the demo.
        #[arg(long)]
        out_bundle: Option<PathBuf>,
    },

    /// Run host Linux kernel, BTF CO-RE, BPF LSM, and cgroup v2 readiness diagnostics.
    Doctor,
}

#[derive(Debug, Subcommand)]
enum ShieldCommands {
    /// Cryptographically verify a post-disclosure `.bee` shield manifest + static-template payload.
    Verify {
        /// Path to signed `BeeShieldManifest` JSON file.
        manifest: PathBuf,
        /// Path to static-template payload file referenced by `manifest.artifact_path`.
        #[arg(long)]
        payload: PathBuf,
        /// Publisher Ed25519 verifying public key (64-char hex or file path).
        #[arg(long)]
        pubkey: String,
        /// Optional Unix timestamp override (seconds) for deterministic expiry verification.
        #[arg(long)]
        now: Option<u64>,
    },
    /// Run authenticated-cohort dual-oracle shadow gate + 10,000-unauth-flood vs `<1 ms` watchdog proof.
    ShadowTest {
        /// Number of authenticated benign baseline samples for the shadow gate (default `10000`).
        #[arg(long, default_value_t = 10_000)]
        auth_samples: usize,
        /// Number of unauthenticated RT-5 flood 5xx errors sent to the watchdog (default `10000`).
        #[arg(long, default_value_t = 10_000)]
        unauth_flood: u64,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let json = cli.json;

    match cli.command {
        Commands::Watch {
            live_proc,
            replay,
            shadow_sim,
            ram_kev,
            bundle,
            ironforge_pubkey,
            mode,
            max_collateral,
        } => cmd_watch(WatchOptions {
            live_proc,
            replay,
            shadow_sim,
            ram_kev,
            bundle,
            ironforge_pubkey,
            mode,
            max_collateral,
            json,
        }),
        Commands::RamKev {
            pid,
            self_proc,
            all,
            bundle,
            ironforge_pubkey,
            catalog,
            proc_root,
            sysroot,
        } => cmd_ram_kev(RamKevOptions {
            pid,
            self_proc,
            all,
            bundle,
            ironforge_pubkey,
            catalog,
            proc_root,
            sysroot,
            json,
        }),
        Commands::MincutSim {
            graph,
            builtin_27s_breakout,
            max_collateral,
        } => cmd_mincut_sim(MincutSimOptions {
            graph,
            builtin_27s_breakout,
            max_collateral,
            json,
        }),
        Commands::ForensicsSnap {
            out,
            root,
            proc_root,
            pid,
            sign_key,
            node_spiffe_id,
        } => cmd_forensics_snap(ForensicsSnapOptions {
            out,
            root,
            proc_root,
            pid,
            sign_key,
            node_spiffe_id,
            json,
        }),
        Commands::ForensicsVerify {
            bundle,
            pubkey,
            extract_to,
        } => cmd_forensics_verify(ForensicsVerifyOptions {
            bundle,
            pubkey,
            extract_to,
            json,
        }),
        Commands::Shield { action } => match action {
            ShieldCommands::Verify {
                manifest,
                payload,
                pubkey,
                now,
            } => cmd_shield_verify(ShieldVerifyOptions {
                manifest,
                payload,
                pubkey,
                now,
                json,
            }),
            ShieldCommands::ShadowTest {
                auth_samples,
                unauth_flood,
            } => cmd_shield_shadow_test(ShieldShadowTestOptions {
                auth_samples,
                unauth_flood,
                json,
            }),
        },
        Commands::Serve {
            trigger_sock,
            caplock_sock,
            bundle,
            ironforge_pubkey,
            node_key,
            caplock_pubkey,
            lineage_key,
            node_spiffe_id,
            mode,
            max_collateral,
            proc_root,
            observed_edges_out,
        } => {
            cmd_serve(ServeOptions {
                trigger_sock,
                caplock_sock,
                bundle,
                ironforge_pubkey,
                node_key,
                caplock_pubkey,
                lineage_key,
                node_spiffe_id,
                mode,
                max_collateral,
                proc_root,
                observed_edges_out,
                json,
            })
            .await
        }
        Commands::Demo { out_bundle } => demo::run_demo(out_bundle, json),
        Commands::Doctor => cmd_doctor(json),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bulkhead_daemon::now_unix_secs;
    use bulkhead_kev::{BeeStaticPredicateRule, BeeStaticTemplateSpec, BEE_TEMPLATE_VERSION_V1};
    use bulkhead_protocol::{
        BeeBackend, BeeShadowPolicy, BeeShieldManifest, BEE_MANIFEST_SCHEMA_V1,
    };
    use ed25519_dalek::SigningKey;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn cli_parses_all_required_subcommands_and_flags() {
        let c1 = Cli::try_parse_from([
            "bulkhead",
            "watch",
            "--live-proc",
            "--shadow-sim",
            "--ram-kev",
            "--json",
        ])
        .expect("watch");
        assert!(c1.json);

        let c2 = Cli::try_parse_from(["bulkhead", "ram-kev", "--self", "--json"]).expect("ram-kev");
        assert!(c2.json);

        let c3 = Cli::try_parse_from([
            "bulkhead",
            "mincut-sim",
            "--builtin-27s-breakout",
            "--max-collateral",
            "0.05",
            "--json",
        ])
        .expect("mincut-sim");
        assert!(c3.json);

        let c4 = Cli::try_parse_from([
            "bulkhead",
            "serve",
            "--trigger-sock",
            "/tmp/t.sock",
            "--caplock-sock",
            "/tmp/c.sock",
            "--bundle",
            "/tmp/b.json",
            "--node-key",
            "4444444444444444444444444444444444444444444444444444444444444444",
            "--caplock-pubkey",
            "c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242",
        ])
        .expect("serve");
        assert!(!c4.json);

        let _ = Cli::try_parse_from(["bulkhead", "shield", "shadow-test", "--json"])
            .expect("shield shadow-test");
        let _ = Cli::try_parse_from(["bulkhead", "demo", "--json"]).expect("demo");
    }

    #[test]
    fn forensics_snap_and_verify_roundtrip_and_shield_verify_succeed() {
        let tmp = TempDir::new().expect("tempdir");
        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(rootfs.join("etc/cron.d")).expect("mkdir");
        fs::write(rootfs.join("etc/crontab"), b"SHELL=/bin/sh\n").expect("write");

        let sk = SigningKey::from_bytes(&[0x44; 32]);
        let sk_hex = hex::encode(sk.to_bytes());
        let vk_hex = hex::encode(sk.verifying_key().as_bytes());
        let bundle_out = tmp.path().join("snap.tar.gz");

        cmd_forensics_snap(ForensicsSnapOptions {
            out: bundle_out.clone(),
            root: rootfs,
            proc_root: PathBuf::from("/proc"),
            pid: None,
            sign_key: Some(sk_hex),
            node_spiffe_id: DEFAULT_NODE_SPIFFE_ID.to_owned(),
            json: true,
        })
        .expect("forensics-snap");

        cmd_forensics_verify(ForensicsVerifyOptions {
            bundle: bundle_out,
            pubkey: vk_hex,
            extract_to: None,
            json: true,
        })
        .expect("forensics-verify");

        // Verify post-disclosure .bee shield manifest + payload via CLI handler
        let bee_sk = SigningKey::from_bytes(&[0x66; 32]);
        let spec = BeeStaticTemplateSpec {
            template_version: BEE_TEMPLATE_VERSION_V1.to_owned(),
            is_static_template: true,
            rules: vec![BeeStaticPredicateRule::PayloadMaxLen {
                symbol: "SSL_do_handshake".to_owned(),
                max_bytes: 4096,
            }],
        };
        let payload_bytes = spec.to_bytes().expect("spec bytes");
        let payload_path = tmp.path().join("shield.template.json");
        fs::write(&payload_path, &payload_bytes).expect("write payload");

        let now = now_unix_secs();
        let mut manifest = BeeShieldManifest {
            schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
            shield_id: "bee-cve-2026-41022-test".to_owned(),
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
        manifest.sign(&bee_sk).expect("sign bee");
        let manifest_path = tmp.path().join("manifest.json");
        fs::write(
            &manifest_path,
            serde_json::to_vec_pretty(&manifest).expect("json"),
        )
        .expect("write manifest");

        cmd_shield_verify(ShieldVerifyOptions {
            manifest: manifest_path,
            payload: payload_path,
            pubkey: hex::encode(bee_sk.verifying_key().as_bytes()),
            now: Some(now),
            json: true,
        })
        .expect("shield verify");
    }

    #[test]
    fn mincut_sim_ram_kev_shield_shadow_test_and_demo_run_cleanly() {
        cmd_ram_kev(RamKevOptions {
            pid: None,
            self_proc: true,
            all: false,
            bundle: None,
            ironforge_pubkey: None,
            catalog: None,
            proc_root: PathBuf::from("/proc"),
            sysroot: None,
            json: true,
        })
        .expect("ram-kev --self");

        cmd_mincut_sim(MincutSimOptions {
            graph: None,
            builtin_27s_breakout: true,
            max_collateral: 0.05,
            json: true,
        })
        .expect("mincut-sim --builtin-27s-breakout");

        cmd_shield_shadow_test(ShieldShadowTestOptions {
            auth_samples: 1_000,
            unauth_flood: 1_000,
            json: true,
        })
        .expect("shield shadow-test");

        demo::run_demo(None, true).expect("bulkhead demo --json");

        // Verify shipped repository fixtures (`examples/`) parse and execute cleanly!
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..");
        let edges_fixture = repo_root.join("examples/27s_breakout_edges.ndjson");
        let kev_fixture = repo_root.join("examples/sample_kev_catalog.json");

        cmd_watch(WatchOptions {
            live_proc: false,
            replay: Some(edges_fixture.clone()),
            shadow_sim: true,
            ram_kev: true,
            bundle: None,
            ironforge_pubkey: None,
            mode: "observe".to_owned(),
            max_collateral: 0.05,
            json: true,
        })
        .expect("watch --replay fixture");

        cmd_mincut_sim(MincutSimOptions {
            graph: Some(edges_fixture),
            builtin_27s_breakout: false,
            max_collateral: 0.05,
            json: true,
        })
        .expect("mincut-sim --graph fixture");

        cmd_ram_kev(RamKevOptions {
            pid: None,
            self_proc: true,
            all: false,
            bundle: None,
            ironforge_pubkey: None,
            catalog: Some(kev_fixture),
            proc_root: PathBuf::from("/proc"),
            sysroot: None,
            json: true,
        })
        .expect("ram-kev --catalog fixture");
    }

    #[test]
    fn cli_theme_utf8_and_error_paths_handle_corner_cases_without_panicking() {
        // Multi-byte UTF-8 >28 bytes must NEVER panic in short_digest!
        let unicode = "blake3:⚓🔥🚀🔒🛡️⚓🔥🚀🔒🛡️⚓🔥🚀🔒🛡️⚓🔥🚀🔒🛡️";
        let shortened = theme::short_digest(unicode);
        assert!(shortened.contains('…'));
        assert_eq!(theme::short_digest("short-ascii"), "short-ascii");

        // NaN / Infinity / negative / >100% must never panic in render_pct_bar
        for v in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -10.0,
            0.0,
            50.0,
            100.0,
            250.0,
        ] {
            let bar = theme::render_pct_bar(v);
            assert!(!bar.is_empty());
        }

        // Invalid --max-collateral & --mode rejected cleanly in watch and mincut-sim
        assert!(cmd_watch(WatchOptions {
            live_proc: false,
            replay: None,
            shadow_sim: false,
            ram_kev: false,
            bundle: None,
            ironforge_pubkey: None,
            mode: "invalid-mode".to_owned(),
            max_collateral: 0.05,
            json: true,
        })
        .is_err());

        for bad_mc in [f64::NAN, -0.01, 1.01, f64::INFINITY] {
            assert!(cmd_watch(WatchOptions {
                live_proc: false,
                replay: None,
                shadow_sim: false,
                ram_kev: false,
                bundle: None,
                ironforge_pubkey: None,
                mode: "observe".to_owned(),
                max_collateral: bad_mc,
                json: true,
            })
            .is_err());

            assert!(cmd_mincut_sim(MincutSimOptions {
                graph: None,
                builtin_27s_breakout: true,
                max_collateral: bad_mc,
                json: true,
            })
            .is_err());
        }

        // --auth-samples 0 rejected cleanly
        assert!(cmd_shield_shadow_test(ShieldShadowTestOptions {
            auth_samples: 0,
            unauth_flood: 10,
            json: true,
        })
        .is_err());

        // Empty --node-spiffe-id rejected cleanly
        let tmp = TempDir::new().expect("tempdir");
        assert!(cmd_forensics_snap(ForensicsSnapOptions {
            out: tmp.path().join("x.tar.gz"),
            root: tmp.path().to_path_buf(),
            proc_root: PathBuf::from("/proc"),
            pid: None,
            sign_key: None,
            node_spiffe_id: "   ".to_owned(),
            json: true,
        })
        .is_err());
    }
}
