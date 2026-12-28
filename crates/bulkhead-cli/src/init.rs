//! Zero-friction `bulkhead init` configuration scaffolder and fail-closed `bulkhead config validate`.
//!
//! Supports four opinionated production presets (`linux-server`, `k8s-node`, `ai-host`, `gpu-farm`),
//! each producing a ready-to-run `bulkhead.toml` validated strictly against `DaemonConfig::from_toml_str`
//! (`#[serde(deny_unknown_fields)]`, 100% aligned with `SHEARWALL v0.2.0` `bulkhead-hardening.toml`
//! and Kubernetes Helm ConfigMap format).

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{bail, Context, Result};
use bulkhead_daemon::DaemonConfig;
use owo_colors::OwoColorize;
use serde::{Deserialize, Serialize};

use crate::theme::{
    badge_ok, print_kv, print_kv_amber, print_kv_cyan, print_kv_ok, print_masthead, print_section,
};

/// Supported zero-friction `bulkhead init --preset` profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InitPreset {
    /// Day-1 observe + shadow-sim + RAM-KEV hardened Linux server baseline.
    LinuxServer,
    /// Least-privilege Kubernetes DaemonSet node profile (`1%` blast cap, loopback `/metrics`).
    K8sNode,
    /// AI / MCP workstation & local LLM inference host (`CAPLOCK` IPC + weight-mmap guard).
    AiHost,
    /// Frontier GPU cluster / RAND SL5 weight vault (`strict` eBPF, `1%` blast cap, `7d` `.bee` TTL).
    GpuFarm,
}

impl InitPreset {
    /// Canonical CLI slug string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxServer => "linux-server",
            Self::K8sNode => "k8s-node",
            Self::AiHost => "ai-host",
            Self::GpuFarm => "gpu-farm",
        }
    }

    /// Short human-readable summary of this preset.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::LinuxServer => {
                "Day-1 observe + shadow min-cut + RAM-KEV + KSPP-aligned Linux server profile"
            }
            Self::K8sNode => {
                "Least-privilege Kubernetes DaemonSet node profile (1% blast cap, Prometheus /metrics)"
            }
            Self::AiHost => {
                "AI/MCP workstation & local inference host (enforce mode, CAPLOCK IPC, RT-9 weight watch)"
            }
            Self::GpuFarm => {
                "Frontier GPU farm / RAND SL5 vault (strict eBPF, 1% blast cap, 7d .bee TTL, checkpoint guard)"
            }
        }
    }

    /// Return all supported presets in canonical display order.
    #[must_use]
    pub const fn all() -> [Self; 4] {
        [
            Self::LinuxServer,
            Self::K8sNode,
            Self::AiHost,
            Self::GpuFarm,
        ]
    }

    /// Render the canonical, strictly schema-valid `bulkhead.toml` for this preset.
    #[must_use]
    pub fn render_toml(self) -> String {
        match self {
            Self::LinuxServer => r#"# BULKHEAD v0.5.0 Configuration (Preset: linux-server)
# Strict schema enforced via #[serde(deny_unknown_fields)] - unknown keys fail closed.
# Validate anytime: `bulkhead config validate bulkhead.toml`
# Run daemon:       `bulkhead serve --config bulkhead.toml`

[daemon]
mode = "observe"
ebpf_mode = "auto"
shadow_sim = true
ram_kev = true
max_blast_pct = 5.0
ringbuf_backpressure_pct = 70
arena_max_mb = 80
node_spiffe_id = "spiffe://bulkhead.local/ns/sec/sa/linux-server"

[ipc]
trigger_socket = "/run/bulkhead/trigger.sock"
caplock_control_socket = "/run/caplock/control.sock"

[shields]
post_disclosure_bee_enabled = false
max_ttl_days = 14
require_auth_cohort_shadow = true
auth_cohort_watchdog_ms = 10

[telemetry]
ocsf_export_endpoint = "file:///var/log/bulkhead/ocsf.ndjson.gz"
siem_compression_enabled = true
metrics_addr = "127.0.0.1:9464"

[kspp_alignment]
unprivileged_bpf_disabled = 1
bpf_jit_harden = 2
scoped_capabilities = ["CAP_BPF", "CAP_PERFMON", "CAP_SYS_PTRACE"]
conflict_dag_note = "Preserve scoped CAP_BPF/CAP_PERFMON for bulkheadd while blocking unprivileged BPF."
"#
            .to_owned(),
            Self::K8sNode => r#"# BULKHEAD v0.5.0 Configuration (Preset: k8s-node)
# Least-privilege Kubernetes DaemonSet profile matching deploy/helm/bulkhead/values.yaml.
# Validate anytime: `bulkhead config validate bulkhead.toml`

[daemon]
mode = "observe"
ebpf_mode = "auto"
shadow_sim = true
ram_kev = true
max_blast_pct = 1.0
ringbuf_backpressure_pct = 70
arena_max_mb = 80
node_spiffe_id = "spiffe://cluster.local/ns/bulkhead-system/sa/bulkheadd"

[ipc]
trigger_socket = "/run/bulkhead/trigger.sock"
caplock_control_socket = "/run/caplock/control.sock"

[shields]
post_disclosure_bee_enabled = true
max_ttl_days = 14
require_auth_cohort_shadow = true
auth_cohort_watchdog_ms = 10

[telemetry]
ocsf_export_endpoint = "file:///var/log/bulkhead/k8s-ocsf.ndjson.gz"
siem_compression_enabled = true
metrics_addr = "127.0.0.1:9464"

[kspp_alignment]
unprivileged_bpf_disabled = 2
bpf_jit_harden = 2
scoped_capabilities = ["CAP_BPF", "CAP_PERFMON", "CAP_SYS_PTRACE"]
conflict_dag_note = "DaemonSet drops ALL capabilities and adds only CAP_BPF, CAP_PERFMON, CAP_SYS_PTRACE."
"#
            .to_owned(),
            Self::AiHost => r#"# BULKHEAD v0.5.0 Configuration (Preset: ai-host)
# Hardened AI/MCP agent & local LLM inference host (CAPLOCK + BULKHEAD + SHEARWALL T4).
# Validate anytime: `bulkhead config validate bulkhead.toml`

[daemon]
mode = "enforce"
ebpf_mode = "auto"
shadow_sim = true
ram_kev = true
max_blast_pct = 2.0
ringbuf_backpressure_pct = 70
arena_max_mb = 64
node_spiffe_id = "spiffe://ai-host.local/ns/agents/sa/bulkheadd"

[ipc]
trigger_socket = "/run/bulkhead/trigger.sock"
caplock_control_socket = "/run/caplock/control.sock"

[shields]
post_disclosure_bee_enabled = true
max_ttl_days = 14
require_auth_cohort_shadow = true
auth_cohort_watchdog_ms = 10

[telemetry]
ocsf_export_endpoint = "file:///var/log/bulkhead/ai-host-ocsf.ndjson.gz"
siem_compression_enabled = true
metrics_addr = "127.0.0.1:9464"

[kspp_alignment]
unprivileged_bpf_disabled = 2
bpf_jit_harden = 2
scoped_capabilities = ["CAP_BPF", "CAP_PERFMON", "CAP_SYS_PTRACE"]
conflict_dag_note = "Enforces 16B X-Caplock-Lineage taint split & blocks unauthorized JIT-LLM memfd chains."

[frontier_vault]
monitor_weight_mmap_reads = true
block_unauthorized_checkpoint_egress = true
enforce_gpu_hbm_epilog_verification = false
rand_sl_tier = "SL3"
"#
            .to_owned(),
            Self::GpuFarm => r#"# BULKHEAD v0.5.0 Configuration (Preset: gpu-farm)
# Frontier GPU cluster & RAND SL5 model weight vault (SHEARWALL T5 aligned).
# Validate anytime: `bulkhead config validate bulkhead.toml`

[daemon]
mode = "enforce"
ebpf_mode = "strict"
shadow_sim = true
ram_kev = true
max_blast_pct = 1.0
ringbuf_backpressure_pct = 70
arena_max_mb = 64
node_spiffe_id = "spiffe://frontier.prod/ns/gpu-vault/sa/bulkheadd"

[ipc]
trigger_socket = "/run/bulkhead/trigger.sock"
caplock_control_socket = "/run/caplock/control.sock"

[shields]
post_disclosure_bee_enabled = true
max_ttl_days = 7
require_auth_cohort_shadow = true
auth_cohort_watchdog_ms = 5

[telemetry]
ocsf_export_endpoint = "file:///var/log/bulkhead/gpu-farm-ocsf.ndjson.gz"
siem_compression_enabled = true
metrics_addr = "127.0.0.1:9464"

[kspp_alignment]
unprivileged_bpf_disabled = 2
bpf_jit_harden = 2
scoped_capabilities = ["CAP_BPF", "CAP_PERFMON", "CAP_SYS_PTRACE"]
conflict_dag_note = "Strict CO-RE BTF + BPF LSM required on RAND SL5 GPU nodes; zero Ring-0 kmods."

[frontier_vault]
monitor_weight_mmap_reads = true
block_unauthorized_checkpoint_egress = true
enforce_gpu_hbm_epilog_verification = true
rand_sl_tier = "SL5"
"#
            .to_owned(),
        }
    }
}

impl fmt::Display for InitPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InitPreset {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "linux-server" | "linux" | "server" => Ok(Self::LinuxServer),
            "k8s-node" | "k8s" | "kubernetes" => Ok(Self::K8sNode),
            "ai-host" | "ai" | "mcp" => Ok(Self::AiHost),
            "gpu-farm" | "gpu" | "frontier" => Ok(Self::GpuFarm),
            other => bail!(
                "unknown preset `{other}` (expected `linux-server`, `k8s-node`, `ai-host`, or `gpu-farm`)"
            ),
        }
    }
}

/// Options for `bulkhead init`.
#[derive(Debug, Clone)]
pub struct InitOptions {
    pub preset: String,
    pub out: PathBuf,
    pub force: bool,
    pub stdout: bool,
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct InitOutput {
    preset: String,
    description: String,
    written: bool,
    output_path: Option<String>,
    config_blake3: String,
    validated_strict: bool,
    toml: String,
}

/// Execute `bulkhead init --preset <linux-server|k8s-node|ai-host|gpu-farm>`.
pub fn cmd_init(opts: InitOptions) -> Result<()> {
    let preset: InitPreset = opts.preset.parse()?;
    let toml_text = preset.render_toml();

    // Dogfood self-validation: every emitted preset MUST parse strictly with zero errors!
    let _validated = DaemonConfig::from_toml_str(&toml_text)
        .with_context(|| format!("internal preset `{preset}` failed strict schema validation"))?;
    let config_blake3 = bulkhead_protocol::blake3_digest_str(toml_text.as_bytes());

    let written = if opts.stdout {
        false
    } else {
        if opts.out.exists() && !opts.force {
            bail!(
                "refusing to overwrite existing `{}` (pass `--force` to overwrite or `--stdout` to print)",
                opts.out.display()
            );
        }
        if let Some(parent) = opts.out.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(&opts.out, &toml_text)
            .with_context(|| format!("failed writing `{}`", opts.out.display()))?;
        true
    };

    let out = InitOutput {
        preset: preset.as_str().to_owned(),
        description: preset.description().to_owned(),
        written,
        output_path: written.then(|| opts.out.display().to_string()),
        config_blake3,
        validated_strict: true,
        toml: toml_text.clone(),
    };

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    if opts.stdout {
        print!("{toml_text}");
        return Ok(());
    }

    print_masthead("ZERO-FRICTION CONFIGURATION SCAFFOLDING · STRICT SCHEMA VERIFIED");
    print_section("INIT", "Ready-to-Run bulkhead.toml Generated");
    print_kv_cyan("Preset", &format!("{} ({})", out.preset, out.description));
    if let Some(ref p) = out.output_path {
        print_kv_ok("Written To", p);
    }
    print_kv_ok(
        "Strict Schema Gate",
        &format!("{} #[serde(deny_unknown_fields)]", badge_ok("VALIDATED")),
    );
    print_kv_cyan("Config BLAKE3", &out.config_blake3);
    println!(
        "\n  Next steps:\n    1. {}\n    2. {}",
        format!("bulkhead config validate {}", opts.out.display()).truecolor(255, 179, 0),
        format!("bulkhead serve --config {}", opts.out.display()).truecolor(255, 179, 0),
    );
    Ok(())
}

/// Summary produced by `bulkhead config validate <path>` and MCP `inspect_config`.
#[derive(Debug, Clone, Serialize)]
pub struct ConfigValidationSummary {
    pub valid: bool,
    pub path: Option<String>,
    pub config_blake3: String,
    pub mode: String,
    pub ebpf_mode: String,
    pub node_spiffe_id: String,
    pub trigger_sock: String,
    pub caplock_sock: String,
    pub max_collateral_ratio: f64,
    pub ringbuf_backpressure_pct: u8,
    pub arena_max_mb: usize,
    pub shadow_sim: bool,
    pub ram_kev: bool,
    pub bee_shields_enabled: bool,
    pub shield_max_ttl_days: u8,
    pub auth_cohort_watchdog_ms: u32,
    pub siem_compression_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ocsf_export_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metrics_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bpf_dir: Option<String>,
    pub has_kspp_alignment: bool,
    pub frontier_vault_weight_mmap: bool,
    pub frontier_vault_block_egress: bool,
}

/// Strictly validate a TOML configuration string and return its structured summary.
pub fn validate_config_str(
    toml_str: &str,
    path_label: Option<&Path>,
) -> Result<ConfigValidationSummary> {
    let cfg = DaemonConfig::from_toml_str(toml_str)?;
    Ok(ConfigValidationSummary {
        valid: true,
        path: path_label.map(|p| p.display().to_string()),
        config_blake3: bulkhead_protocol::blake3_digest_str(toml_str.as_bytes()),
        mode: cfg.mode.to_string(),
        ebpf_mode: cfg.ebpf_mode.to_string(),
        node_spiffe_id: cfg.node_spiffe_id,
        trigger_sock: cfg.trigger_sock.display().to_string(),
        caplock_sock: cfg.caplock_sock.display().to_string(),
        max_collateral_ratio: cfg.max_collateral_ratio,
        ringbuf_backpressure_pct: cfg.ringbuf_backpressure_pct,
        arena_max_mb: cfg.arena_max_mb,
        shadow_sim: cfg.shadow_sim,
        ram_kev: cfg.ram_kev,
        bee_shields_enabled: cfg.bee_shields_enabled,
        shield_max_ttl_days: cfg.shield_max_ttl_days,
        auth_cohort_watchdog_ms: cfg.auth_cohort_watchdog_ms,
        siem_compression_enabled: cfg.siem_compression_enabled,
        ocsf_export_endpoint: cfg.ocsf_export_endpoint,
        metrics_addr: cfg.metrics_addr.map(|a| a.to_string()),
        bpf_dir: cfg.bpf_dir.map(|p| p.display().to_string()),
        has_kspp_alignment: cfg.kspp_alignment.is_some(),
        frontier_vault_weight_mmap: cfg.frontier_vault.monitor_weight_mmap_reads,
        frontier_vault_block_egress: cfg.frontier_vault.block_unauthorized_checkpoint_egress,
    })
}

/// Execute `bulkhead config validate <path>`.
pub fn cmd_config_validate(path: PathBuf, json_mode: bool) -> Result<()> {
    let content = fs::read_to_string(&path)
        .with_context(|| format!("failed reading config file `{}`", path.display()))?;
    let summary = validate_config_str(&content, Some(&path))
        .with_context(|| format!("config validation failed for `{}`", path.display()))?;

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&summary)?);
        return Ok(());
    }

    print_masthead("BULKHEAD STRICT CONFIGURATION VALIDATOR · FAIL-CLOSED SCHEMA GATE");
    print_section(
        "VALID",
        "Zero Unknown Keys & All Runtime Guardrails Satisfied",
    );
    print_kv_ok(
        "Verdict",
        &format!("{} {}", badge_ok("PASS"), path.display()),
    );
    print_kv_cyan("Config BLAKE3", &summary.config_blake3);
    print_kv(
        "Daemon Mode / eBPF",
        &format!("{} / {}", summary.mode, summary.ebpf_mode),
    );
    print_kv(
        "Wired Features",
        &format!(
            "shadow_sim={} · ram_kev={} · bee_shields={} (ttl<={}d, wd<={}ms) · siem_compression={}",
            summary.shadow_sim,
            summary.ram_kev,
            summary.bee_shields_enabled,
            summary.shield_max_ttl_days,
            summary.auth_cohort_watchdog_ms,
            summary.siem_compression_enabled
        ),
    );
    if let Some(ref ep) = summary.ocsf_export_endpoint {
        print_kv_cyan("OCSF Export Endpoint", ep);
    }
    if summary.frontier_vault_weight_mmap {
        print_kv_amber(
            "Frontier RT-9 Vault",
            &format!(
                "weight_mmap_monitor=true · block_checkpoint_egress={}",
                summary.frontier_vault_block_egress
            ),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_four_init_presets_pass_strict_deny_unknown_fields_validation() {
        for preset in InitPreset::all() {
            let rendered = preset.render_toml();
            let summary = validate_config_str(&rendered, None)
                .unwrap_or_else(|e| panic!("preset {preset} failed validation: {e}"));
            assert!(summary.valid);
            assert!(summary.config_blake3.starts_with("blake3:"));
            assert!(summary.shield_max_ttl_days <= 14);
            assert!(summary.auth_cohort_watchdog_ms <= 10);
        }
    }

    #[test]
    fn config_validator_rejects_unknown_fields_and_legacy_fake_tables() {
        assert!(
            validate_config_str("[daemon]\nmode = \"enforce\"\ntypo_key = true\n", None).is_err()
        );
        assert!(validate_config_str(
            "[agent]\nschema_version = \"bulkhead.hardening/v1\"\n",
            None
        )
        .is_err());
    }
}
