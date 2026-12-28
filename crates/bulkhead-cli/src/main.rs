//! Binary entrypoint for `bulkhead` - the BULKHEAD enterprise operator CLI.

#![forbid(unsafe_code)]

mod bench;
mod commands;
mod demo;
mod init;
mod mcp;
mod theme;

use std::path::PathBuf;

use bulkhead_daemon::{DEFAULT_METRICS_ADDR, DEFAULT_NODE_SPIFFE_ID};
use bulkhead_kev::DEFAULT_ENVOY_WASM_MAX_FUEL;
use bulkhead_protocol::{ENV_BULKHEAD_TRIGGER_SOCK, ENV_CAPLOCK_CONTROL_SOCK};
use clap::parser::ValueSource;
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};

use crate::bench::{cmd_bench, BenchOptions};
use crate::commands::{
    cmd_doctor, cmd_forensics_diff, cmd_forensics_snap, cmd_forensics_timeline,
    cmd_forensics_verify, cmd_mincut_sim, cmd_ram_kev, cmd_report, cmd_serve,
    cmd_shield_shadow_test, cmd_shield_verify, cmd_watch, ForensicsDiffOptions,
    ForensicsSnapOptions, ForensicsTimelineOptions, ForensicsVerifyOptions, MincutSimOptions,
    RamKevOptions, ReportOptions, ServeOptions, ShieldShadowTestOptions, ShieldVerifyOptions,
    WatchOptions,
};
use crate::init::{cmd_config_validate, cmd_init, InitOptions};
use crate::mcp::{cmd_mcp, McpOptions};

/// BULKHEAD - eBPF Causal Flight Recorder & Sub-200ms Airlock Min-Cut Containment CLI.
#[derive(Debug, Parser)]
#[command(
    name = "bulkhead",
    version,
    about = "BULKHEAD - Watertight Compartments for Machine-Speed Execution",
    long_about = "Single verifier-safe eBPF CO-RE + Rust containment CLI for live causal observation, \
                  RAM-KEV ELF reachability auditing, collateral-capped Airlock Dinic min-cut simulation, \
                  atomic EU CRA <24h forensics, post-disclosure .bee wasmi shield verification, \
                  zero-dep stdio MCP server, zero-JS HTML reports, and live UDS daemon serving."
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
        /// Path to a persistent cross-process ELF metadata cache file (atomic save + BLAKE3 verified load).
        #[arg(long)]
        cache_file: Option<PathBuf>,
        /// Persist the live mapped-ELF host inventory as a deterministic baseline JSON file.
        #[arg(long)]
        save_baseline: Option<PathBuf>,
        /// Diff live host mapped ELFs against a baseline JSON file (or prior `bulkhead ram-kev --json` output).
        #[arg(long)]
        diff: Option<PathBuf>,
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

    /// Forensic bundle timeline reconstruction, Mermaid blast-radius visualizer, and bundle diffing.
    Forensics {
        #[command(subcommand)]
        action: ForensicsCommands,
    },

    /// Post-disclosure `.bee` OCI shield verification & dual-oracle / RT-5 watchdog proof.
    Shield {
        #[command(subcommand)]
        action: ShieldCommands,
    },

    /// Run the live async `BulkheadDaemon` Unix Domain Socket server (`ContainmentTriggerV1` <-> `KillSignalV1`).
    Serve(Box<ServeCliArgs>),

    /// Generate a ready-to-run, strictly validated `bulkhead.toml` preset configuration.
    Init {
        /// Deployment preset: `linux-server`, `k8s-node`, `ai-host`, or `gpu-farm`.
        #[arg(long, default_value = "linux-server")]
        preset: String,
        /// Destination file path (default `bulkhead.toml`).
        #[arg(long, default_value = "bulkhead.toml")]
        out: PathBuf,
        /// Overwrite destination file if it already exists.
        #[arg(long)]
        force: bool,
        /// Print generated TOML to stdout instead of writing a file.
        #[arg(long)]
        stdout: bool,
    },

    /// Validate `bulkhead.toml` configurations strictly under `#[serde(deny_unknown_fields)]`.
    Config {
        #[command(subcommand)]
        action: ConfigCommands,
    },

    /// Generate a zero-JS Dark/Light HTML+SVG Containment & Forensics Report.
    Report {
        /// Render self-contained zero-JS Dark/Light HTML+SVG report (default output format).
        #[arg(long, default_value_t = true)]
        html: bool,
        /// Optional existing `.tar.gz` forensic bundle or snapshot dir (synthesizes live 27s Breakout if omitted).
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// Optional Ed25519 verifying public key when `--bundle` is provided.
        #[arg(long)]
        pubkey: Option<String>,
        /// Optional causal graph NDJSON/JSON trace for the Airlock min-cut benchmark panel.
        #[arg(long)]
        graph: Option<PathBuf>,
        /// Hard collateral blast cap ratio (`0.0..=1.0`, default `0.05`).
        #[arg(long, default_value_t = 0.05)]
        max_collateral: f64,
        /// Optional destination HTML file path (writes to stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Run the zero-dependency stdio JSON-RPC 2.0 MCP server (`inspect_config`, `simulate_mincut`, `verify_bee_shield`, `shadow_test_shield`, `check_ram_kev`, `inspect_forensic_bundle`, `init_config`).
    Mcp {
        /// Workspace root directory for strict path confinement (defaults to current directory).
        #[arg(long)]
        workspace: Option<PathBuf>,
    },

    /// Run a self-contained, live 27-Second Cyberpandemic Breakout Replay across all 7 containment layers (< 1s).
    Demo {
        /// Optional path to persist the signed EU CRA `<24h` `.tar.gz` bundle generated during the demo.
        #[arg(long)]
        out_bundle: Option<PathBuf>,
        /// Optional path to emit a zero-JS Dark/Light HTML+SVG report from the live demo.
        #[arg(long)]
        html_out: Option<PathBuf>,
    },

    /// Run built-in hot-path throughput, latency, and RAM-KEV cache speedup benchmarks.
    Bench {
        /// Benchmark suite (`all`, `graph`, `mincut`, `compressor`, `canary`, or `ram-kev`).
        #[arg(long, default_value = "all")]
        suite: String,
        /// Number of measured iterations per suite (auto-scaled for fast workloads).
        #[arg(long, default_value_t = 50)]
        iterations: usize,
        /// Number of warmup iterations discarded before timing.
        #[arg(long, default_value_t = 5)]
        warmup: usize,
        /// Scan all readable host PIDs in the `ram-kev` benchmark instead of `/proc/self`.
        #[arg(long)]
        ram_kev_all: bool,
    },

    /// Run host Linux kernel, BTF CO-RE, BPF LSM, bpffs, capabilities, and cgroup v2 diagnostics.
    Doctor {
        /// Optional directory containing compiled `*.bpf.o` CO-RE ELF objects to verify.
        #[arg(long)]
        bpf_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
struct ServeCliArgs {
    /// Path to optional strict TOML configuration file (parity with `bulkheadd --config`).
    #[arg(long)]
    config: Option<PathBuf>,
    /// Inbound Unix socket for `CAPLOCK` -> `BULKHEAD` `ContainmentTriggerV1`.
    #[arg(long, env = ENV_BULKHEAD_TRIGGER_SOCK)]
    trigger_sock: Option<String>,
    /// Outbound Unix socket for `BULKHEAD` -> `CAPLOCK` `KillSignalV1`.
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
    #[arg(long)]
    node_spiffe_id: Option<String>,
    /// Daemon mode (`enforce` or `observe`, default `enforce` unless set in `--config`).
    #[arg(long, env = "BULKHEAD_MODE")]
    mode: Option<String>,
    /// Hard collateral blast cap ratio (`0.0..=1.0`, default `0.05`).
    #[arg(long)]
    max_collateral: Option<f64>,
    /// Hard collateral blast cap percentage (`0.0..=100.0`).
    #[arg(long, env = "BULKHEAD_MAX_BLAST_PCT")]
    max_blast_pct: Option<f64>,
    /// Linux `/proc` mount root.
    #[arg(long)]
    proc_root: Option<PathBuf>,
    /// Linux `/sys` mount root (for eBPF pre-flight diagnostics).
    #[arg(long)]
    sys_root: Option<PathBuf>,
    /// Optional directory containing compiled `*.bpf.o` CO-RE eBPF objects.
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
    /// eBPF kernel enforcement mode (`auto`, `strict`, or `userspace`).
    #[arg(long, env = "BULKHEAD_EBPF_MODE")]
    ebpf_mode: Option<String>,
    /// Optional path to write collected `ObservedEdgeV1` NDJSON upon graceful shutdown.
    #[arg(long)]
    observed_edges_out: Option<PathBuf>,
    /// Optional Prometheus `/metrics` & Kubernetes `/healthz`/`/readyz` HTTP bind address.
    #[arg(
        long,
        env = "BULKHEAD_METRICS_ADDR",
        num_args = 0..=1,
        default_missing_value = DEFAULT_METRICS_ADDR
    )]
    metrics_addr: Option<String>,
}

#[derive(Debug, Subcommand)]
enum ConfigCommands {
    /// Strictly validate a `bulkhead.toml` file (rejects unknown keys and invalid guardrails).
    Validate {
        /// Path to the `bulkhead.toml` file to validate.
        path: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum ForensicsCommands {
    /// Reconstruct chronological incident timeline and blast-radius diagram from a forensic bundle.
    Timeline {
        /// Path to a `.tar.gz` forensic bundle or snapshot directory.
        bundle: PathBuf,
        /// Optional Ed25519 verifying public key (64-char hex or file path) to require DSSE verification.
        #[arg(long)]
        pubkey: Option<String>,
        /// Output format: `text`, `mermaid`, `html`, or `json` (global `--json` overrides to `json`).
        #[arg(long, default_value = "text")]
        format: String,
        /// Optional output file path (writes to stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Compute deterministic blast-radius, node/edge, taint, and persistence diff between two bundles.
    Diff {
        /// Baseline (earlier) forensic `.tar.gz` bundle or snapshot directory.
        bundle_a: PathBuf,
        /// Target (later) forensic `.tar.gz` bundle or snapshot directory.
        bundle_b: PathBuf,
        /// Optional Ed25519 verifying public key for `bundle_a` (also used for `bundle_b` unless `--pubkey-b` is set).
        #[arg(long)]
        pubkey: Option<String>,
        /// Optional separate Ed25519 verifying public key for `bundle_b`.
        #[arg(long)]
        pubkey_b: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ShieldCommands {
    /// Cryptographically verify a post-disclosure `.bee` shield manifest + static-template payload
    /// or `.bee` OCI tar capsule (`--capsule`).
    Verify {
        /// Path to signed `BeeShieldManifest` JSON file (mutually exclusive with `--capsule`).
        #[arg(conflicts_with = "capsule")]
        manifest: Option<PathBuf>,
        /// Path to static-template payload file referenced by `manifest.artifact_path`.
        #[arg(long, conflicts_with = "capsule")]
        payload: Option<PathBuf>,
        /// Path to a `.bee` OCI tar capsule (`application/vnd.bulkhead.bee.v1+tar`).
        #[arg(long, conflicts_with_all = ["manifest", "payload"])]
        capsule: Option<PathBuf>,
        /// Publisher Ed25519 verifying public key (64-char hex or file path).
        #[arg(long)]
        pubkey: String,
        /// Opt-in admission of `CAISSON`-compiled `EnvoyWasm` `.bee` shields (fails closed when omitted).
        #[arg(long)]
        allow_envoy_wasm: bool,
        /// Optional Unix timestamp override (seconds) for deterministic expiry verification.
        #[arg(long)]
        now: Option<u64>,
    },
    /// Run real bounded `wasmi` `EnvoyWasm` execution / dual-oracle shadow gate + RT-5 watchdog proof.
    ShadowTest {
        /// Optional `.bee` OCI tar capsule (`EnvoyWasm`) to verify and execute inside bounded `wasmi`.
        #[arg(long, conflicts_with_all = ["manifest", "payload"])]
        capsule: Option<PathBuf>,
        /// Optional signed `EnvoyWasm` `BeeShieldManifest` JSON file (paired with `--payload`).
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Optional `.wasm` payload file paired with `--manifest`.
        #[arg(long)]
        payload: Option<PathBuf>,
        /// Publisher Ed25519 verifying public key (required with `--capsule` or `--manifest`).
        #[arg(long)]
        pubkey: Option<String>,
        /// Execute the built-in real Wasm MVP HTTP guard inside bounded `wasmi`.
        #[arg(long)]
        builtin_envoy_wasm: bool,
        /// Repeatable exploit test payload (`@file`, `hex:<hex>`, or raw UTF-8) asserted to be DENIED.
        #[arg(long = "exploit-payload")]
        exploit_payloads: Vec<String>,
        /// Repeatable benign test payload (`@file`, `hex:<hex>`, or raw UTF-8) asserted to be ALLOWED.
        #[arg(long = "benign-payload")]
        benign_payloads: Vec<String>,
        /// Deterministic `wasmi` instruction fuel cap per invocation (`1..=50000`, default `10000`).
        #[arg(long, default_value_t = DEFAULT_ENVOY_WASM_MAX_FUEL)]
        max_fuel: u64,
        /// Optional Unix timestamp override (seconds) for deterministic expiry verification.
        #[arg(long)]
        now: Option<u64>,
        /// Number of authenticated benign baseline samples for the shadow gate (default `10000`).
        #[arg(long, default_value_t = 10_000)]
        auth_samples: usize,
        /// Number of unauthenticated RT-5 flood 5xx errors sent to the watchdog (default `10000`).
        #[arg(long, default_value_t = 10_000)]
        unauth_flood: u64,
    },
}

fn is_subcommand_cli_arg(matches: &clap::ArgMatches, subcmd: &str, arg_id: &str) -> bool {
    matches
        .subcommand_matches(subcmd)
        .is_some_and(|sub| sub.value_source(arg_id) == Some(ValueSource::CommandLine))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let matches = Cli::command().get_matches();
    let cli = Cli::from_arg_matches(&matches)?;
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
            cache_file,
            save_baseline,
            diff,
        } => cmd_ram_kev(RamKevOptions {
            pid,
            self_proc,
            all,
            bundle,
            ironforge_pubkey,
            catalog,
            proc_root,
            sysroot,
            cache_file,
            save_baseline,
            diff,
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
        Commands::Forensics { action } => match action {
            ForensicsCommands::Timeline {
                bundle,
                pubkey,
                format,
                out,
            } => cmd_forensics_timeline(ForensicsTimelineOptions {
                bundle,
                pubkey,
                format,
                out,
                json,
            }),
            ForensicsCommands::Diff {
                bundle_a,
                bundle_b,
                pubkey,
                pubkey_b,
            } => cmd_forensics_diff(ForensicsDiffOptions {
                bundle_a,
                bundle_b,
                pubkey,
                pubkey_b,
                json,
            }),
        },
        Commands::Shield { action } => match action {
            ShieldCommands::Verify {
                manifest,
                payload,
                capsule,
                pubkey,
                allow_envoy_wasm,
                now,
            } => cmd_shield_verify(ShieldVerifyOptions {
                manifest,
                payload,
                capsule,
                pubkey,
                allow_envoy_wasm,
                now,
                json,
            }),
            ShieldCommands::ShadowTest {
                capsule,
                manifest,
                payload,
                pubkey,
                builtin_envoy_wasm,
                exploit_payloads,
                benign_payloads,
                max_fuel,
                now,
                auth_samples,
                unauth_flood,
            } => cmd_shield_shadow_test(ShieldShadowTestOptions {
                capsule,
                manifest,
                payload,
                pubkey,
                builtin_envoy_wasm,
                exploit_payloads,
                benign_payloads,
                max_fuel,
                now,
                auth_samples,
                unauth_flood,
                json,
            }),
        },
        Commands::Serve(args) => {
            let ServeCliArgs {
                config,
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
                max_blast_pct,
                proc_root,
                sys_root,
                bpf_dir,
                shadow_sim,
                ram_kev,
                ebpf_mode,
                observed_edges_out,
                metrics_addr,
            } = *args;
            cmd_serve(ServeOptions {
                config,
                trigger_sock,
                trigger_sock_from_cli: is_subcommand_cli_arg(&matches, "serve", "trigger_sock"),
                caplock_sock,
                caplock_sock_from_cli: is_subcommand_cli_arg(&matches, "serve", "caplock_sock"),
                bundle,
                ironforge_pubkey,
                node_key,
                caplock_pubkey,
                lineage_key,
                node_spiffe_id,
                mode,
                mode_from_cli: is_subcommand_cli_arg(&matches, "serve", "mode"),
                max_collateral,
                max_blast_pct,
                max_blast_pct_from_cli: is_subcommand_cli_arg(&matches, "serve", "max_blast_pct"),
                proc_root,
                sys_root,
                bpf_dir,
                bpf_dir_from_cli: is_subcommand_cli_arg(&matches, "serve", "bpf_dir"),
                shadow_sim,
                shadow_sim_from_cli: is_subcommand_cli_arg(&matches, "serve", "shadow_sim"),
                ram_kev,
                ram_kev_from_cli: is_subcommand_cli_arg(&matches, "serve", "ram_kev"),
                ebpf_mode,
                ebpf_mode_from_cli: is_subcommand_cli_arg(&matches, "serve", "ebpf_mode"),
                observed_edges_out,
                metrics_addr,
                metrics_addr_from_cli: is_subcommand_cli_arg(&matches, "serve", "metrics_addr"),
                json,
            })
            .await
        }
        Commands::Init {
            preset,
            out,
            force,
            stdout,
        } => cmd_init(InitOptions {
            preset,
            out,
            force,
            stdout,
            json,
        }),
        Commands::Config { action } => match action {
            ConfigCommands::Validate { path } => cmd_config_validate(path, json),
        },
        Commands::Report {
            html,
            bundle,
            pubkey,
            graph,
            max_collateral,
            out,
        } => cmd_report(ReportOptions {
            html,
            bundle,
            pubkey,
            graph,
            max_collateral,
            out,
            json,
        }),
        Commands::Mcp { workspace } => cmd_mcp(McpOptions { workspace }),
        Commands::Demo {
            out_bundle,
            html_out,
        } => demo::run_demo(out_bundle, html_out, json),
        Commands::Bench {
            suite,
            iterations,
            warmup,
            ram_kev_all,
        } => cmd_bench(BenchOptions {
            suite,
            iterations,
            warmup,
            ram_kev_all,
            json,
        }),
        Commands::Doctor { bpf_dir } => cmd_doctor(bpf_dir, json),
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
        let _ = Cli::try_parse_from([
            "bulkhead",
            "bench",
            "--suite",
            "all",
            "--iterations",
            "5",
            "--warmup",
            "1",
            "--json",
        ])
        .expect("bench");
        let _ = Cli::try_parse_from(["bulkhead", "doctor", "--json"]).expect("doctor");
        let _ = Cli::try_parse_from([
            "bulkhead",
            "ram-kev",
            "--self",
            "--cache-file",
            "/tmp/kev.cache.json",
            "--save-baseline",
            "/tmp/base.json",
            "--diff",
            "/tmp/base.json",
            "--json",
        ])
        .expect("ram-kev v0.3 flags");
        let _ = Cli::try_parse_from([
            "bulkhead",
            "forensics",
            "timeline",
            "/tmp/bundle.tar.gz",
            "--format",
            "mermaid",
        ])
        .expect("forensics timeline");
        let _ = Cli::try_parse_from([
            "bulkhead",
            "forensics",
            "diff",
            "/tmp/a.tar.gz",
            "/tmp/b.tar.gz",
            "--json",
        ])
        .expect("forensics diff");
        let _ = Cli::try_parse_from([
            "bulkhead",
            "serve",
            "--ebpf-mode",
            "userspace",
            "--sys-root",
            "/sys",
        ])
        .expect("serve --ebpf-mode");
        let _ = Cli::try_parse_from([
            "bulkhead",
            "shield",
            "verify",
            "--capsule",
            "/tmp/bee-cve-2026-41022.tar",
            "--pubkey",
            "c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242",
            "--allow-envoy-wasm",
            "--json",
        ])
        .expect("shield verify --capsule --allow-envoy-wasm");
        assert!(
            Cli::try_parse_from([
                "bulkhead",
                "shield",
                "verify",
                "/tmp/manifest.json",
                "--capsule",
                "/tmp/bee.tar",
                "--pubkey",
                "c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242",
            ])
            .is_err(),
            "--capsule must conflict with positional manifest"
        );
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
            manifest: Some(manifest_path),
            payload: Some(payload_path),
            capsule: None,
            pubkey: hex::encode(bee_sk.verifying_key().as_bytes()),
            allow_envoy_wasm: false,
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
            cache_file: None,
            save_baseline: None,
            diff: None,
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
            capsule: None,
            manifest: None,
            payload: None,
            pubkey: None,
            builtin_envoy_wasm: false,
            exploit_payloads: Vec::new(),
            benign_payloads: Vec::new(),
            max_fuel: DEFAULT_ENVOY_WASM_MAX_FUEL,
            now: None,
            auth_samples: 1_000,
            unauth_flood: 1_000,
            json: true,
        })
        .expect("shield shadow-test");

        demo::run_demo(None, None, true).expect("bulkhead demo --json");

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
            cache_file: None,
            save_baseline: None,
            diff: None,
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
            capsule: None,
            manifest: None,
            payload: None,
            pubkey: None,
            builtin_envoy_wasm: false,
            exploit_payloads: Vec::new(),
            benign_payloads: Vec::new(),
            max_fuel: DEFAULT_ENVOY_WASM_MAX_FUEL,
            now: None,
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

    #[test]
    fn cli_bench_all_suite_json_and_error_validation_succeed() {
        cmd_bench(BenchOptions {
            suite: "all".to_owned(),
            iterations: 3,
            warmup: 1,
            ram_kev_all: false,
            json: true,
        })
        .expect("bench all json");

        assert!(cmd_bench(BenchOptions {
            suite: "unknown-suite".to_owned(),
            iterations: 2,
            warmup: 0,
            ram_kev_all: false,
            json: true,
        })
        .is_err());

        assert!(cmd_bench(BenchOptions {
            suite: "all".to_owned(),
            iterations: 0,
            warmup: 0,
            ram_kev_all: false,
            json: true,
        })
        .is_err());
    }

    #[test]
    fn cli_doctor_live_probe_and_json_mode_succeed() {
        let diag = crate::commands::DoctorDiagnostics::probe_live();
        assert_eq!(diag.version, env!("CARGO_PKG_VERSION"));
        assert!(diag.proc_self_readable);
        assert_eq!(diag.cap_eff_hex.len(), 16);
        assert!(matches!(
            diag.readiness_tier.as_str(),
            "FULL_EBPF_LSM_ENFORCE" | "OBSERVE_AND_USERSPACE_READY" | "DEGRADED_LEGACY_FALLBACK"
        ));
        let json_val = serde_json::to_value(&diag).expect("serialize doctor");
        // Verify all 9 v0.1.0 keys + expanded v0.2.0 keys exist.
        for key in [
            "version",
            "protocol_version",
            "arena_max_mb",
            "ringbuf_backpressure_pct",
            "kernel_release",
            "btf_vmlinux_present",
            "bpf_lsm_enabled",
            "cgroup_v2_mounted",
            "proc_self_readable",
            "kernel_version_ok",
            "kernel_ringbuf_ok",
            "kernel_task_storage_ok",
            "bpffs_mounted",
            "bpffs_writable",
            "cap_eff_hex",
            "has_cap_bpf",
            "has_cap_perfmon",
            "has_cap_sys_ptrace",
            "readiness_tier",
            "recommendations",
        ] {
            assert!(json_val.get(key).is_some(), "missing doctor key `{key}`");
        }
        cmd_doctor(None, true).expect("cmd_doctor json");
    }

    #[allow(clippy::too_many_arguments)]
    fn setup_fake_proc_sys(
        tmp: &TempDir,
        osrelease: &str,
        has_btf: bool,
        lsm: &str,
        mounts: &str,
        has_cgroup2: bool,
        cap_eff_hex: &str,
        unpriv_bpf: Option<&str>,
    ) -> (PathBuf, PathBuf) {
        let proc_root = tmp.path().join("proc");
        let sys_root = tmp.path().join("sys");
        fs::create_dir_all(proc_root.join("sys/kernel")).expect("mkdir proc/sys/kernel");
        fs::create_dir_all(proc_root.join("self")).expect("mkdir proc/self");
        fs::create_dir_all(sys_root.join("kernel/security")).expect("mkdir sys/kernel/security");

        fs::write(proc_root.join("sys/kernel/osrelease"), osrelease).expect("write osrelease");
        if let Some(u) = unpriv_bpf {
            fs::write(proc_root.join("sys/kernel/unprivileged_bpf_disabled"), u)
                .expect("write unpriv");
        }
        fs::write(proc_root.join("self/mounts"), mounts).expect("write mounts");
        fs::write(
            proc_root.join("self/status"),
            format!("Name:\tbulkhead\nCapEff:\t{cap_eff_hex}\n"),
        )
        .expect("write status");
        fs::write(
            proc_root.join("self/maps"),
            "00400000-00401000 r-xp 00000000 00:00 0\n",
        )
        .expect("write maps");

        if has_btf {
            fs::create_dir_all(sys_root.join("kernel/btf")).expect("mkdir btf");
            fs::write(sys_root.join("kernel/btf/vmlinux"), b"BTF").expect("write btf");
        }
        fs::write(sys_root.join("kernel/security/lsm"), lsm).expect("write lsm");
        if has_cgroup2 {
            fs::create_dir_all(sys_root.join("fs/cgroup")).expect("mkdir cgroup");
            fs::write(
                sys_root.join("fs/cgroup/cgroup.controllers"),
                "cpu memory\n",
            )
            .expect("write controllers");
        }

        (proc_root, sys_root)
    }

    #[test]
    fn doctor_hermetic_linux_5_4_legacy_reports_degraded_tier() {
        let tmp = TempDir::new().expect("tempdir");
        let (p, s) = setup_fake_proc_sys(
            &tmp,
            "5.4.0-177-generic\n",
            false,
            "lockdown,yama,apparmor\n",
            "proc /proc proc rw 0 0\n",
            false,
            "0000000000000000",
            Some("1\n"),
        );
        let d = crate::commands::DoctorDiagnostics::probe_from_roots(&p, &s);
        assert_eq!(d.kernel_major, Some(5));
        assert_eq!(d.kernel_minor, Some(4));
        assert_eq!(d.kernel_patch, Some(0));
        assert!(!d.kernel_version_ok);
        assert!(!d.kernel_ringbuf_ok);
        assert!(!d.kernel_task_storage_ok);
        assert!(!d.btf_vmlinux_present);
        assert!(!d.bpf_lsm_enabled);
        assert!(!d.bpffs_mounted);
        assert_eq!(d.readiness_tier, "DEGRADED_LEGACY_FALLBACK");
        assert!(d.recommendations.len() >= 4);
    }

    #[test]
    fn doctor_hermetic_linux_6_8_full_ebpf_lsm_and_least_privilege_caps() {
        let tmp = TempDir::new().expect("tempdir");
        // CAP_BPF (bit 39) | CAP_PERFMON (bit 38) | CAP_SYS_PTRACE (bit 19) = 0x000000c000080000
        let (p, s) = setup_fake_proc_sys(
            &tmp,
            "6.8.0-155-generic\n",
            true,
            "lockdown,capability,landlock,yama,apparmor,bpf\n",
            "bpf /sys/fs/bpf bpf rw,nosuid,nodev,noexec,relatime,mode=700 0 0\n",
            true,
            "000000c000080000",
            Some("2\n"),
        );
        let d = crate::commands::DoctorDiagnostics::probe_from_roots(&p, &s);
        assert!(d.kernel_version_ok);
        assert!(d.kernel_ringbuf_ok);
        assert!(d.kernel_task_storage_ok);
        assert!(d.btf_vmlinux_present);
        assert!(d.bpf_lsm_enabled);
        assert!(d.bpffs_mounted);
        assert!(d.bpffs_writable);
        assert!(d.cgroup_v2_mounted);
        assert!(d.has_cap_bpf);
        assert!(d.has_cap_perfmon);
        assert!(d.has_cap_sys_ptrace);
        assert!(!d.has_cap_sys_admin);
        assert_eq!(d.unprivileged_bpf_disabled, Some(2));
        assert_eq!(d.readiness_tier, "FULL_EBPF_LSM_ENFORCE");
        assert!(d.recommendations.is_empty());
    }

    #[test]
    fn doctor_hermetic_unprivileged_host_without_bpf_lsm_is_observe_ready() {
        let tmp = TempDir::new().expect("tempdir");
        let (p, s) = setup_fake_proc_sys(
            &tmp,
            "6.8.0-155-generic\n",
            true,
            "lockdown,capability,landlock,yama,apparmor\n",
            "bpf /sys/fs/bpf bpf rw,relatime 0 0\n",
            true,
            "0000000000000000",
            Some("2\n"),
        );
        let d = crate::commands::DoctorDiagnostics::probe_from_roots(&p, &s);
        assert!(d.kernel_task_storage_ok);
        assert!(d.btf_vmlinux_present);
        assert!(!d.bpf_lsm_enabled);
        assert!(d.bpffs_mounted);
        assert!(d.bpffs_writable);
        assert!(!d.has_cap_bpf);
        assert!(!d.has_cap_perfmon);
        assert_eq!(d.readiness_tier, "OBSERVE_AND_USERSPACE_READY");
        assert_eq!(d.recommendations.len(), 2);
        assert!(d.recommendations[0].contains("lsm="));
        assert!(d.recommendations[1].contains("CAP_BPF"));
    }

    #[test]
    fn doctor_hermetic_cap_sys_admin_implies_bpf_and_perfmon_and_ro_bpffs_flagged() {
        let tmp = TempDir::new().expect("tempdir");
        // CAP_SYS_ADMIN (bit 21 = 0x200000) without explicit CAP_BPF/CAP_PERFMON + ro bpffs
        let (p, s) = setup_fake_proc_sys(
            &tmp,
            "5.15.104-lts\n",
            true,
            "capability,bpf\n",
            "bpf /sys/fs/bpf bpf ro,nosuid 0 0\n",
            true,
            "0000000000200000",
            Some("0\n"),
        );
        let d = crate::commands::DoctorDiagnostics::probe_from_roots(&p, &s);
        assert!(d.kernel_task_storage_ok);
        assert!(d.has_cap_sys_admin);
        assert!(d.has_cap_bpf);
        assert!(d.has_cap_perfmon);
        assert!(!d.has_cap_sys_ptrace);
        assert!(d.bpffs_mounted);
        assert!(!d.bpffs_writable);
        assert_eq!(d.readiness_tier, "OBSERVE_AND_USERSPACE_READY");
        assert!(d.recommendations.iter().any(|r| r.contains("read-write")));
    }

    #[test]
    fn cli_v03_ram_kev_cache_and_drift_unit_flow() {
        let tmp = TempDir::new().expect("tempdir");
        let cache = tmp.path().join("unit_kev.cache.json");
        let baseline = tmp.path().join("unit_baseline.json");

        cmd_ram_kev(RamKevOptions {
            pid: None,
            self_proc: true,
            all: false,
            bundle: None,
            ironforge_pubkey: None,
            catalog: None,
            proc_root: PathBuf::from("/proc"),
            sysroot: None,
            cache_file: Some(cache.clone()),
            save_baseline: Some(baseline.clone()),
            diff: None,
            json: true,
        })
        .expect("cold ram-kev with cache + baseline");

        cmd_ram_kev(RamKevOptions {
            pid: None,
            self_proc: true,
            all: false,
            bundle: None,
            ironforge_pubkey: None,
            catalog: None,
            proc_root: PathBuf::from("/proc"),
            sysroot: None,
            cache_file: Some(cache),
            save_baseline: None,
            diff: Some(baseline),
            json: false,
        })
        .expect("warm ram-kev with terminal diff");
    }

    #[test]
    fn cli_v03_forensics_timeline_and_diff_unit_handlers() {
        let tmp = TempDir::new().expect("tempdir");
        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(rootfs.join("etc/cron.d")).expect("mkdir");
        fs::write(rootfs.join("etc/crontab"), b"SHELL=/bin/sh\n").expect("write");

        let sk = SigningKey::from_bytes(&[0x44; 32]);
        let sk_hex = hex::encode(sk.to_bytes());
        let vk_hex = hex::encode(sk.verifying_key().as_bytes());
        let b1 = tmp.path().join("b1.tar.gz");
        let b2 = tmp.path().join("b2.tar.gz");

        cmd_forensics_snap(ForensicsSnapOptions {
            out: b1.clone(),
            root: rootfs.clone(),
            proc_root: PathBuf::from("/proc"),
            pid: None,
            sign_key: Some(sk_hex.clone()),
            node_spiffe_id: DEFAULT_NODE_SPIFFE_ID.to_owned(),
            json: true,
        })
        .expect("snap b1");

        cmd_forensics_snap(ForensicsSnapOptions {
            out: b2.clone(),
            root: rootfs,
            proc_root: PathBuf::from("/proc"),
            pid: None,
            sign_key: Some(sk_hex),
            node_spiffe_id: DEFAULT_NODE_SPIFFE_ID.to_owned(),
            json: true,
        })
        .expect("snap b2");

        for fmt in ["text", "mermaid", "html", "json"] {
            cmd_forensics_timeline(ForensicsTimelineOptions {
                bundle: b1.clone(),
                pubkey: Some(vk_hex.clone()),
                format: fmt.to_owned(),
                out: None,
                json: false,
            })
            .expect("timeline format");
        }
        assert!(cmd_forensics_timeline(ForensicsTimelineOptions {
            bundle: b1.clone(),
            pubkey: None,
            format: "xml".to_owned(),
            out: None,
            json: false,
        })
        .is_err());

        cmd_forensics_diff(ForensicsDiffOptions {
            bundle_a: b1,
            bundle_b: b2,
            pubkey: Some(vk_hex),
            pubkey_b: None,
            json: true,
        })
        .expect("diff json");
    }

    #[test]
    fn cli_v03_bench_terminal_and_mincut_ram_kev_suites_succeed() {
        cmd_bench(BenchOptions {
            suite: "mincut".to_owned(),
            iterations: 2,
            warmup: 1,
            ram_kev_all: false,
            json: false,
        })
        .expect("bench mincut terminal");

        cmd_bench(BenchOptions {
            suite: "ram-kev".to_owned(),
            iterations: 1,
            warmup: 0,
            ram_kev_all: false,
            json: false,
        })
        .expect("bench ram-kev terminal");
    }
}
