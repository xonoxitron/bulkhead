//! Configuration, Ed25519/SipHash key loaders, and `BuildTrustBundle/v1` DSSE ingestion
//! for `bulkhead-daemon`.

use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bulkhead_graph::{DEFAULT_ARENA_MAX_MB, DEFAULT_RINGBUF_BACKPRESSURE_PCT};
use bulkhead_mincut::DEFAULT_MAX_COLLATERAL_RATIO;
use bulkhead_protocol::{
    compute_bundle_digest, resolve_socket_path, verify_build_trust_bundle_with_key,
    BuildTrustBundleStatement, DsseEnvelope, ProtocolError, BUILD_TRUST_BUNDLE_PREDICATE_V1,
    DEFAULT_BULKHEAD_TRIGGER_SOCK, DEFAULT_CAPLOCK_CONTROL_SOCK, DEFAULT_CONTROL_FRESHNESS_MS,
    DSSE_IN_TOTO_PAYLOAD_TYPE, ENV_BULKHEAD_TRIGGER_SOCK, ENV_CAPLOCK_CONTROL_SOCK,
    IN_TOTO_STATEMENT_V1,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::error::DaemonError;
use crate::preflight::EbpfMode;

/// Default local node SPIFFE ID when none is explicitly configured.
pub const DEFAULT_NODE_SPIFFE_ID: &str = "spiffe://bulkhead.local/ns/sec/sa/bulkheadd";

/// Default fallback workload SPIFFE ID stamped when an alert lacks a peer SPIFFE ID.
pub const DEFAULT_TARGET_SPIFFE_ID: &str = "spiffe://bulkhead.local/ns/workloads/sa/workload";

/// Default UDS connection/read timeout in milliseconds (`5s`).
pub const DEFAULT_UDS_TIMEOUT_MS: u64 = 5_000;

/// Default per-connection idle read timeout in seconds (`30s`) on the inbound trigger UDS server.
pub const DEFAULT_UDS_IDLE_TIMEOUT_SECS: u64 = 30;

/// Default maximum concurrent UDS client connections accepted by the trigger server (`64`).
pub const DEFAULT_MAX_UDS_CONNECTIONS: usize = 64;

/// Operating mode of the node-local `bulkheadd` daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DaemonMode {
    /// Zero-disruption causal recording, shadow min-cut simulation, and RAM-KEV profiling.
    #[default]
    Observe,
    /// Active `<5 ms` soft-fencing, collateral-capped `<180 ms` Dinic min-cut, and `KillSignalV1` emission.
    Enforce,
}

impl fmt::Display for DaemonMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Observe => f.write_str("observe"),
            Self::Enforce => f.write_str("enforce"),
        }
    }
}

impl FromStr for DaemonMode {
    type Err = DaemonError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "observe" | "shadow" => Ok(Self::Observe),
            "enforce" | "active" => Ok(Self::Enforce),
            other => Err(DaemonError::InvalidConfig(format!(
                "unknown daemon mode `{other}` (expected `observe` or `enforce`)"
            ))),
        }
    }
}

/// `[daemon]` section matching `deploy/helm/bulkhead/templates/configmap.yaml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HelmDaemonSection {
    /// Operating mode (`observe` or `enforce`).
    pub mode: Option<DaemonMode>,
    /// Enable zero-disruption shadow min-cut simulation.
    pub shadow_sim: Option<bool>,
    /// Enable live read-only RAM-KEV profiling.
    pub ram_kev: Option<bool>,
    /// Maximum collateral blast radius expressed as a percentage (`0.0..=100.0`, e.g., `1.0` = `0.01`).
    pub max_blast_pct: Option<f64>,
    /// Alternative ratio form (`0.0..=1.0`).
    pub max_collateral_ratio: Option<f64>,
    /// Ringbuf backpressure watermark percentage (`1..=100`, default `70`).
    pub ringbuf_backpressure_pct: Option<u8>,
    /// Causal DAG arena budget in MiB (default `80`).
    pub arena_max_mb: Option<usize>,
    /// Local node SPIFFE ID.
    pub node_spiffe_id: Option<String>,
    /// Default target workload SPIFFE ID for `KillSignalV1`.
    pub default_target_spiffe_id: Option<String>,
    /// Trigger freshness window in milliseconds.
    pub trigger_freshness_ms: Option<u64>,
    /// Linux `/proc` mount root.
    pub proc_root: Option<PathBuf>,
    /// Linux `/sys` mount root.
    pub sys_root: Option<PathBuf>,
    /// Host rootfs path for persistence hunting.
    pub rootfs_root: Option<PathBuf>,
    /// Kernel eBPF enforcement mode (`auto`, `strict`, or `userspace`).
    pub ebpf_mode: Option<EbpfMode>,
}

/// `[ipc]` section matching `deploy/helm/bulkhead/templates/configmap.yaml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HelmIpcSection {
    /// Inbound `CAPLOCK` → `BULKHEAD` trigger Unix socket path (Helm key: `trigger_socket`).
    #[serde(alias = "trigger_sock")]
    pub trigger_socket: Option<PathBuf>,
    /// Outbound `BULKHEAD` → `CAPLOCK` control Unix socket path (Helm key: `caplock_control_socket`).
    #[serde(alias = "caplock_sock")]
    pub caplock_control_socket: Option<PathBuf>,
}

/// `[shields]` section matching `deploy/helm/bulkhead/templates/configmap.yaml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HelmShieldsSection {
    /// Whether opt-in post-disclosure `.bee` shields are enabled.
    pub post_disclosure_bee_enabled: Option<bool>,
    /// Maximum `.bee` shield TTL in days (`<= 14`).
    pub max_ttl_days: Option<u8>,
    /// Require authenticated-cohort shadow replay before promotion.
    pub require_auth_cohort_shadow: Option<bool>,
    /// Maximum authenticated-cohort auto-detach latency in ms (`<= 10`).
    pub auth_cohort_watchdog_ms: Option<u32>,
}

/// `[telemetry]` section matching `deploy/helm/bulkhead/templates/configmap.yaml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HelmTelemetrySection {
    /// Optional OCSF / OTel export endpoint URI.
    pub ocsf_export_endpoint: Option<String>,
    /// Enable Day-1 60%–80% SIEM causal compression.
    pub siem_compression_enabled: Option<bool>,
    /// Optional Prometheus `/metrics` & Kubernetes `/healthz`/`/readyz` bind address
    /// (e.g., `"127.0.0.1:9464"`).
    pub metrics_addr: Option<String>,
}

/// TOML configuration file format for `bulkheadd --config <path>`.
///
/// Supports BOTH the sectioned Kubernetes Helm ConfigMap format
/// (`[daemon]`, `[ipc]`, `[shields]`, `[telemetry]`) and flat top-level fields.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DaemonConfigFile {
    /// Optional sectioned `[daemon]` table (Helm ConfigMap format).
    pub daemon: Option<HelmDaemonSection>,
    /// Optional sectioned `[ipc]` table (Helm ConfigMap format).
    pub ipc: Option<HelmIpcSection>,
    /// Optional sectioned `[shields]` table (Helm ConfigMap format).
    pub shields: Option<HelmShieldsSection>,
    /// Optional sectioned `[telemetry]` table (Helm ConfigMap format).
    pub telemetry: Option<HelmTelemetrySection>,

    /// Flat operating mode (`observe` or `enforce`).
    pub mode: Option<DaemonMode>,
    /// Flat local node SPIFFE ID.
    pub node_spiffe_id: Option<String>,
    /// Flat default target workload SPIFFE ID for `KillSignalV1`.
    pub default_target_spiffe_id: Option<String>,
    /// Flat inbound `CAPLOCK` → `BULKHEAD` trigger Unix socket path.
    #[serde(alias = "trigger_socket")]
    pub trigger_sock: Option<PathBuf>,
    /// Flat outbound `BULKHEAD` → `CAPLOCK` control Unix socket path.
    #[serde(alias = "caplock_control_socket")]
    pub caplock_sock: Option<PathBuf>,
    /// Optional `BuildTrustBundle/v1` DSSE JSON path.
    pub bundle_path: Option<PathBuf>,
    /// Optional `IRONFORGE` Plane B Ed25519 verifying key (hex or file path).
    pub ironforge_pubkey: Option<String>,
    /// Node Ed25519 signing seed (64-char hex or file path).
    pub node_key: Option<String>,
    /// `CAPLOCK` Ed25519 verifying public key (64-char hex or file path).
    pub caplock_pubkey: Option<String>,
    /// Optional 16-byte SipHash-2-4 lineage session key (32-char hex).
    pub lineage_session_key_hex: Option<String>,
    /// Flat hard collateral blast cap ratio (`0.0..=1.0`, default `0.05`).
    pub max_collateral_ratio: Option<f64>,
    /// Flat hard collateral blast cap percentage (`0.0..=100.0`).
    pub max_blast_pct: Option<f64>,
    /// Flat trigger freshness window in milliseconds (default `30_000`).
    pub trigger_freshness_ms: Option<u64>,
    /// Flat ringbuf backpressure watermark percentage (default `70`).
    pub ringbuf_backpressure_pct: Option<u8>,
    /// Flat causal DAG arena budget in MiB (default `80`).
    pub arena_max_mb: Option<usize>,
    /// Flat Linux `/proc` mount root (default `/proc`).
    pub proc_root: Option<PathBuf>,
    /// Flat Linux `/sys` mount root (default `/sys`).
    pub sys_root: Option<PathBuf>,
    /// Flat host rootfs path for persistence hunting (default `/`).
    pub rootfs_root: Option<PathBuf>,
    /// Flat kernel eBPF enforcement mode (`auto`, `strict`, or `userspace`).
    pub ebpf_mode: Option<EbpfMode>,
    /// Flat enable zero-disruption shadow min-cut simulation.
    pub shadow_sim: Option<bool>,
    /// Flat enable live read-only RAM-KEV profiling.
    pub ram_kev: Option<bool>,
    /// Flat optional Prometheus/K8s HTTP observability bind address (e.g., `"127.0.0.1:9464"`).
    pub metrics_addr: Option<String>,
}

/// Validated runtime configuration for [`crate::BulkheadDaemon`].
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Operating mode (`Observe` or `Enforce`).
    pub mode: DaemonMode,
    /// Local node SPIFFE ID stamped into `KillSignalV1`, OCSF findings, and EU CRA bundles.
    pub node_spiffe_id: String,
    /// Fallback target workload SPIFFE ID for emitted `KillSignalV1` records.
    pub default_target_spiffe_id: String,
    /// Inbound `CAPLOCK` → `BULKHEAD` Unix socket (`ContainmentTriggerV1`).
    pub trigger_sock: PathBuf,
    /// Outbound `BULKHEAD` → `CAPLOCK` Unix socket (`KillSignalV1`).
    pub caplock_sock: PathBuf,
    /// Optional `BuildTrustBundle/v1` DSSE JSON file to load on startup.
    pub bundle_path: Option<PathBuf>,
    /// Optional `IRONFORGE` Plane B Ed25519 verifying key for strict DSSE verification.
    pub ironforge_verifying_key: Option<VerifyingKey>,
    /// Node Ed25519 signing key used for `KillSignalV1`, OCSF subgraphs, and EU CRA bundles.
    pub node_signing_key: SigningKey,
    /// Trusted `CAPLOCK` Ed25519 verifying key authenticating inbound `ContainmentTriggerV1`.
    pub caplock_verifying_key: Option<VerifyingKey>,
    /// Optional 16-byte SipHash-2-4 node session key verifying 16B `X-Caplock-Lineage` headers.
    pub lineage_session_key: Option<[u8; 16]>,
    /// Hard collateral blast-radius cap (`0.0..=1.0`, default `0.05` = `<= 5%`).
    pub max_collateral_ratio: f64,
    /// Maximum tolerated clock skew (ms) on incoming `ContainmentTriggerV1` frames.
    pub trigger_freshness_ms: u64,
    /// Ringbuf backpressure watermark percentage (`70`%).
    pub ringbuf_backpressure_pct: u8,
    /// Bounded causal DAG arena budget in MiB (default `80`).
    pub arena_max_mb: usize,
    /// Linux `/proc` root path (configurable for hermetic tests).
    pub proc_root: PathBuf,
    /// Linux `/sys` root path for eBPF CO-RE pre-flight checks (configurable for hermetic tests).
    pub sys_root: PathBuf,
    /// Host rootfs path for `SecRespond` persistence hunting (configurable for hermetic tests).
    pub rootfs_root: PathBuf,
    /// Kernel eBPF enforcement mode (`Auto`, `Strict`, or `Userspace`).
    pub ebpf_mode: EbpfMode,
    /// Whether shadow min-cut simulation is active in observe mode.
    pub shadow_sim: bool,
    /// Whether live RAM-KEV profiling is active.
    pub ram_kev: bool,
    /// Whether opt-in post-disclosure `.bee` shields are enabled.
    pub bee_shields_enabled: bool,
    /// Optional OCSF telemetry export endpoint URI.
    pub ocsf_export_endpoint: Option<String>,
    /// Optional Prometheus `/metrics` + Kubernetes `/healthz` & `/readyz` HTTP bind address.
    ///
    /// When `None`, no TCP listener is bound; when enabled, loopback (`127.0.0.1:9464`) is recommended.
    pub metrics_addr: Option<SocketAddr>,
    /// Timeout (ms) for outbound UDS `KillSignalV1` connections/writes.
    pub uds_timeout_ms: u64,
    /// Per-connection idle read timeout (seconds) for inbound trigger UDS peers.
    pub uds_idle_timeout_secs: u64,
    /// Maximum concurrent UDS connections handled simultaneously by the trigger server.
    pub max_uds_connections: usize,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        let mut csprng = OsRng;
        Self {
            mode: DaemonMode::Observe,
            node_spiffe_id: DEFAULT_NODE_SPIFFE_ID.to_owned(),
            default_target_spiffe_id: DEFAULT_TARGET_SPIFFE_ID.to_owned(),
            trigger_sock: resolve_socket_path(
                None,
                ENV_BULKHEAD_TRIGGER_SOCK,
                DEFAULT_BULKHEAD_TRIGGER_SOCK,
            ),
            caplock_sock: resolve_socket_path(
                None,
                ENV_CAPLOCK_CONTROL_SOCK,
                DEFAULT_CAPLOCK_CONTROL_SOCK,
            ),
            bundle_path: None,
            ironforge_verifying_key: None,
            node_signing_key: SigningKey::generate(&mut csprng),
            caplock_verifying_key: None,
            lineage_session_key: None,
            max_collateral_ratio: DEFAULT_MAX_COLLATERAL_RATIO,
            trigger_freshness_ms: DEFAULT_CONTROL_FRESHNESS_MS,
            ringbuf_backpressure_pct: DEFAULT_RINGBUF_BACKPRESSURE_PCT,
            arena_max_mb: DEFAULT_ARENA_MAX_MB,
            proc_root: PathBuf::from("/proc"),
            sys_root: PathBuf::from("/sys"),
            rootfs_root: PathBuf::from("/"),
            ebpf_mode: EbpfMode::Auto,
            shadow_sim: false,
            ram_kev: false,
            bee_shields_enabled: false,
            ocsf_export_endpoint: None,
            metrics_addr: None,
            uds_timeout_ms: DEFAULT_UDS_TIMEOUT_MS,
            uds_idle_timeout_secs: DEFAULT_UDS_IDLE_TIMEOUT_SECS,
            max_uds_connections: DEFAULT_MAX_UDS_CONNECTIONS,
        }
    }
}

impl DaemonConfig {
    /// Load a TOML config file (flat OR sectioned Helm ConfigMap format) onto [`DaemonConfig::default`].
    pub fn from_toml_file(path: &Path) -> Result<Self, DaemonError> {
        let mut cfg = Self::default();
        cfg.apply_toml_file(path)?;
        Ok(cfg)
    }

    /// Parse a TOML config string (flat OR sectioned Helm ConfigMap format) onto [`DaemonConfig::default`].
    pub fn from_toml_str(content: &str) -> Result<Self, DaemonError> {
        let mut cfg = Self::default();
        cfg.apply_toml_str(content)?;
        Ok(cfg)
    }

    /// Merge explicitly specified fields from a TOML file onto this configuration.
    pub fn apply_toml_file(&mut self, path: &Path) -> Result<(), DaemonError> {
        let content = fs::read_to_string(path).map_err(|e| DaemonError::io(path, e))?;
        self.apply_toml_str(&content)
    }

    /// Merge explicitly specified fields from a TOML string onto this configuration.
    pub fn apply_toml_str(&mut self, content: &str) -> Result<(), DaemonError> {
        let file_cfg: DaemonConfigFile = toml::from_str(content)?;

        // 1. Apply flat top-level keys first.
        if let Some(m) = file_cfg.mode {
            self.mode = m;
        }
        if let Some(s) = file_cfg.node_spiffe_id {
            self.node_spiffe_id = s;
        }
        if let Some(s) = file_cfg.default_target_spiffe_id {
            self.default_target_spiffe_id = s;
        }
        if let Some(p) = file_cfg.trigger_sock {
            self.trigger_sock = p;
        }
        if let Some(p) = file_cfg.caplock_sock {
            self.caplock_sock = p;
        }
        if let Some(p) = file_cfg.bundle_path {
            self.bundle_path = Some(p);
        }
        if let Some(ref k) = file_cfg.ironforge_pubkey {
            self.ironforge_verifying_key =
                Some(load_verifying_key_from_arg_or_file(k, "ironforge_pubkey")?);
        }
        if let Some(ref k) = file_cfg.node_key {
            self.node_signing_key = load_signing_key_from_arg_or_file(k, "node_key")?;
        }
        if let Some(ref k) = file_cfg.caplock_pubkey {
            self.caplock_verifying_key =
                Some(load_verifying_key_from_arg_or_file(k, "caplock_pubkey")?);
        }
        if let Some(ref k) = file_cfg.lineage_session_key_hex {
            self.lineage_session_key = Some(parse_session_key_hex(k)?);
        }
        if let Some(pct) = file_cfg.max_blast_pct {
            self.set_max_blast_pct(pct)?;
        }
        if let Some(r) = file_cfg.max_collateral_ratio {
            self.max_collateral_ratio = r;
        }
        if let Some(f) = file_cfg.trigger_freshness_ms {
            self.trigger_freshness_ms = f;
        }
        if let Some(bp) = file_cfg.ringbuf_backpressure_pct {
            self.ringbuf_backpressure_pct = bp;
        }
        if let Some(mb) = file_cfg.arena_max_mb {
            self.arena_max_mb = mb;
        }
        if let Some(p) = file_cfg.proc_root {
            self.proc_root = p;
        }
        if let Some(p) = file_cfg.sys_root {
            self.sys_root = p;
        }
        if let Some(p) = file_cfg.rootfs_root {
            self.rootfs_root = p;
        }
        if let Some(m) = file_cfg.ebpf_mode {
            self.ebpf_mode = m;
        }
        if let Some(v) = file_cfg.shadow_sim {
            self.shadow_sim = v;
        }
        if let Some(v) = file_cfg.ram_kev {
            self.ram_kev = v;
        }
        if let Some(ref addr) = file_cfg.metrics_addr {
            self.metrics_addr = parse_optional_metrics_addr(addr)?;
        }

        // 2. Apply sectioned Helm ConfigMap tables (`[daemon]`, `[ipc]`, `[shields]`, `[telemetry]`).
        if let Some(d) = file_cfg.daemon {
            if let Some(m) = d.mode {
                self.mode = m;
            }
            if let Some(v) = d.shadow_sim {
                self.shadow_sim = v;
            }
            if let Some(v) = d.ram_kev {
                self.ram_kev = v;
            }
            if let Some(pct) = d.max_blast_pct {
                self.set_max_blast_pct(pct)?;
            }
            if let Some(r) = d.max_collateral_ratio {
                self.max_collateral_ratio = r;
            }
            if let Some(bp) = d.ringbuf_backpressure_pct {
                self.ringbuf_backpressure_pct = bp;
            }
            if let Some(mb) = d.arena_max_mb {
                self.arena_max_mb = mb;
            }
            if let Some(s) = d.node_spiffe_id {
                self.node_spiffe_id = s;
            }
            if let Some(s) = d.default_target_spiffe_id {
                self.default_target_spiffe_id = s;
            }
            if let Some(f) = d.trigger_freshness_ms {
                self.trigger_freshness_ms = f;
            }
            if let Some(p) = d.proc_root {
                self.proc_root = p;
            }
            if let Some(p) = d.sys_root {
                self.sys_root = p;
            }
            if let Some(p) = d.rootfs_root {
                self.rootfs_root = p;
            }
            if let Some(m) = d.ebpf_mode {
                self.ebpf_mode = m;
            }
        }
        if let Some(ipc) = file_cfg.ipc {
            if let Some(p) = ipc.trigger_socket {
                self.trigger_sock = p;
            }
            if let Some(p) = ipc.caplock_control_socket {
                self.caplock_sock = p;
            }
        }
        if let Some(shields) = file_cfg.shields {
            if let Some(enabled) = shields.post_disclosure_bee_enabled {
                self.bee_shields_enabled = enabled;
            }
            if let Some(false) = shields.require_auth_cohort_shadow {
                return Err(DaemonError::InvalidConfig(
                    "shields.require_auth_cohort_shadow cannot be disabled (RT-6 non-negotiable invariant)"
                        .to_owned(),
                ));
            }
            if let Some(ttl) = shields.max_ttl_days {
                if ttl == 0 || ttl > bulkhead_protocol::BEE_MAX_TTL_DAYS {
                    return Err(DaemonError::InvalidConfig(format!(
                        "shields.max_ttl_days ({ttl}) violates hard post-disclosure bound 1..={}",
                        bulkhead_protocol::BEE_MAX_TTL_DAYS
                    )));
                }
            }
            if let Some(wd_ms) = shields.auth_cohort_watchdog_ms {
                if wd_ms == 0 || wd_ms > bulkhead_protocol::BEE_MAX_WATCHDOG_DETACH_MS {
                    return Err(DaemonError::InvalidConfig(format!(
                        "shields.auth_cohort_watchdog_ms ({wd_ms}) exceeds hard ceiling 1..={}",
                        bulkhead_protocol::BEE_MAX_WATCHDOG_DETACH_MS
                    )));
                }
            }
        }
        if let Some(telemetry) = file_cfg.telemetry {
            if let Some(ep) = telemetry.ocsf_export_endpoint {
                if !ep.trim().is_empty() {
                    self.ocsf_export_endpoint = Some(ep);
                }
            }
            if let Some(ref addr) = telemetry.metrics_addr {
                self.metrics_addr = parse_optional_metrics_addr(addr)?;
            }
        }

        self.validate()?;
        Ok(())
    }

    /// Set `max_collateral_ratio` from a percentage (`0.0..=100.0`, e.g., `1.0` -> `0.01`).
    pub fn set_max_blast_pct(&mut self, pct: f64) -> Result<(), DaemonError> {
        if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
            return Err(DaemonError::InvalidConfig(format!(
                "max_blast_pct must be finite in 0.0..=100.0, got {pct}"
            )));
        }
        self.max_collateral_ratio = pct / 100.0;
        Ok(())
    }

    /// Validate all configuration guardrails without panicking.
    pub fn validate(&self) -> Result<(), DaemonError> {
        if self.node_spiffe_id.trim().is_empty() {
            return Err(DaemonError::InvalidConfig(
                "node_spiffe_id must be non-empty".to_owned(),
            ));
        }
        if self.default_target_spiffe_id.trim().is_empty() {
            return Err(DaemonError::InvalidConfig(
                "default_target_spiffe_id must be non-empty".to_owned(),
            ));
        }
        if self.trigger_sock.as_os_str().is_empty() {
            return Err(DaemonError::InvalidConfig(
                "trigger_sock must be non-empty".to_owned(),
            ));
        }
        if self.caplock_sock.as_os_str().is_empty() {
            return Err(DaemonError::InvalidConfig(
                "caplock_sock must be non-empty".to_owned(),
            ));
        }
        if !self.max_collateral_ratio.is_finite()
            || !(0.0..=1.0).contains(&self.max_collateral_ratio)
        {
            return Err(DaemonError::InvalidConfig(format!(
                "max_collateral_ratio must be finite in 0.0..=1.0, got {}",
                self.max_collateral_ratio
            )));
        }
        if self.ringbuf_backpressure_pct == 0 || self.ringbuf_backpressure_pct > 100 {
            return Err(DaemonError::InvalidConfig(format!(
                "ringbuf_backpressure_pct must be in 1..=100, got {}",
                self.ringbuf_backpressure_pct
            )));
        }
        if self.arena_max_mb == 0 || self.arena_max_mb > 512 {
            return Err(DaemonError::InvalidConfig(format!(
                "arena_max_mb must be in 1..=512, got {}",
                self.arena_max_mb
            )));
        }
        if self.max_uds_connections == 0 {
            return Err(DaemonError::InvalidConfig(
                "max_uds_connections must be >= 1".to_owned(),
            ));
        }
        if self.uds_timeout_ms == 0 {
            return Err(DaemonError::InvalidConfig(
                "uds_timeout_ms must be >= 1".to_owned(),
            ));
        }
        if self.uds_idle_timeout_secs == 0 {
            return Err(DaemonError::InvalidConfig(
                "uds_idle_timeout_secs must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }

    /// Return the node's Ed25519 verifying key hex string (64 lowercase hex chars).
    #[must_use]
    pub fn node_pubkey_hex(&self) -> String {
        hex::encode(self.node_signing_key.verifying_key().as_bytes())
    }
}

/// Verified or loaded `BuildTrustBundle/v1` artifact held by the daemon.
#[derive(Debug, Clone)]
pub struct LoadedBuildTrustBundle {
    /// Parsed `in-toto` Statement v1 containing `bulkhead_handoff`.
    pub statement: BuildTrustBundleStatement,
    /// Canonical `"blake3:<64-hex>"` digest of the JCS statement.
    pub bundle_digest: String,
    /// `true` if the DSSE v1.0 signature was cryptographically verified against a trusted key.
    pub signature_verified: bool,
    /// Key ID of the signer if verified.
    pub verified_keyid: Option<String>,
}

/// Load a `BuildTrustBundle/v1` JSON file (either DSSE v1.0 envelope or bare statement).
///
/// When `ironforge_vk` is `Some`, DSSE signature verification via `verify_strict` is mandatory.
/// When `ironforge_vk` is `None`, decodes and validates structural invariants while setting
/// `signature_verified = false` (useful in observe-only local discovery or demos).
pub fn load_build_trust_bundle_file(
    path: &Path,
    ironforge_vk: Option<&VerifyingKey>,
) -> Result<LoadedBuildTrustBundle, DaemonError> {
    let raw = fs::read_to_string(path).map_err(|e| DaemonError::io(path, e))?;
    load_build_trust_bundle_str(&raw, ironforge_vk)
}

/// Parse and optionally cryptographically verify a `BuildTrustBundle/v1` JSON string.
pub fn load_build_trust_bundle_str(
    json: &str,
    ironforge_vk: Option<&VerifyingKey>,
) -> Result<LoadedBuildTrustBundle, DaemonError> {
    // Try DSSE v1.0 envelope first (standard IRONFORGE output format).
    if let Ok(env) = serde_json::from_str::<DsseEnvelope>(json) {
        if let Some(vk) = ironforge_vk {
            let verified = verify_build_trust_bundle_with_key(&env, vk)?;
            return Ok(LoadedBuildTrustBundle {
                statement: verified.statement,
                bundle_digest: verified.bundle_digest,
                signature_verified: true,
                verified_keyid: Some(verified.verified_keyid),
            });
        }

        if env.payload_type != DSSE_IN_TOTO_PAYLOAD_TYPE {
            return Err(DaemonError::Protocol(ProtocolError::SchemaMismatch {
                expected: DSSE_IN_TOTO_PAYLOAD_TYPE.to_owned(),
                actual: env.payload_type,
            }));
        }
        let raw_payload = STANDARD
            .decode(&env.payload)
            .map_err(|e| DaemonError::Protocol(ProtocolError::Base64(e)))?;
        let statement: BuildTrustBundleStatement = serde_json::from_slice(&raw_payload)?;
        validate_bundle_statement(&statement)?;
        let bundle_digest = compute_bundle_digest(&statement)?;
        warn!(
            bundle_digest = %bundle_digest,
            "loaded BuildTrustBundle/v1 DSSE envelope without --ironforge-pubkey verification"
        );
        return Ok(LoadedBuildTrustBundle {
            statement,
            bundle_digest,
            signature_verified: false,
            verified_keyid: env.signatures.first().map(|s| s.keyid.clone()),
        });
    }

    // Fallback: bare `BuildTrustBundleStatement` JSON (only permitted when no DSSE key required).
    if ironforge_vk.is_some() {
        return Err(DaemonError::Protocol(ProtocolError::InvalidField {
            field: "envelope",
            reason: "expected DSSE v1.0 envelope when verifying with ironforge_pubkey".to_owned(),
        }));
    }
    let statement: BuildTrustBundleStatement = serde_json::from_str(json)?;
    validate_bundle_statement(&statement)?;
    let bundle_digest = compute_bundle_digest(&statement)?;
    Ok(LoadedBuildTrustBundle {
        statement,
        bundle_digest,
        signature_verified: false,
        verified_keyid: None,
    })
}

fn validate_bundle_statement(statement: &BuildTrustBundleStatement) -> Result<(), DaemonError> {
    if statement.statement_type != IN_TOTO_STATEMENT_V1 {
        return Err(DaemonError::Protocol(ProtocolError::SchemaMismatch {
            expected: IN_TOTO_STATEMENT_V1.to_owned(),
            actual: statement.statement_type.clone(),
        }));
    }
    if statement.predicate_type != BUILD_TRUST_BUNDLE_PREDICATE_V1 {
        return Err(DaemonError::Protocol(ProtocolError::SchemaMismatch {
            expected: BUILD_TRUST_BUNDLE_PREDICATE_V1.to_owned(),
            actual: statement.predicate_type.clone(),
        }));
    }
    if statement.subject.is_empty() {
        return Err(DaemonError::Protocol(ProtocolError::InvalidField {
            field: "subject",
            reason: "BuildTrustBundleStatement must contain at least one subject".to_owned(),
        }));
    }
    Ok(())
}

/// Strip optional `0x` or `ed25519:` prefixes and whitespace from hex key material.
fn clean_hex_key(raw: &str) -> &str {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("ed25519:hex:")
        .or_else(|| trimmed.strip_prefix("ed25519:"))
        .or_else(|| trimmed.strip_prefix("0x"))
        .unwrap_or(trimmed);
    stripped.trim()
}

/// Parse a 32-byte Ed25519 signing seed from a 64-character hex string.
pub fn parse_signing_key_hex(raw: &str, context: &'static str) -> Result<SigningKey, DaemonError> {
    let cleaned = clean_hex_key(raw);
    let bytes = hex::decode(cleaned).map_err(|e| DaemonError::InvalidKey {
        context,
        reason: format!("invalid hex encoding: {e}"),
    })?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|v: Vec<u8>| DaemonError::InvalidKey {
            context,
            reason: format!(
                "expected 32-byte Ed25519 seed (64 hex chars), got {} bytes",
                v.len()
            ),
        })?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Parse a 32-byte Ed25519 verifying public key from a 64-character hex string.
pub fn parse_verifying_key_hex(
    raw: &str,
    context: &'static str,
) -> Result<VerifyingKey, DaemonError> {
    let cleaned = clean_hex_key(raw);
    let bytes = hex::decode(cleaned).map_err(|e| DaemonError::InvalidKey {
        context,
        reason: format!("invalid hex encoding: {e}"),
    })?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|v: Vec<u8>| DaemonError::InvalidKey {
            context,
            reason: format!(
                "expected 32-byte Ed25519 public key (64 hex chars), got {} bytes",
                v.len()
            ),
        })?;
    VerifyingKey::from_bytes(&arr).map_err(|e| DaemonError::InvalidKey {
        context,
        reason: format!("invalid Ed25519 curve point: {e}"),
    })
}

/// Parse an Ed25519 signing key from either a hex string or a file containing hex (or raw 32 bytes).
pub fn load_signing_key_from_arg_or_file(
    arg: &str,
    context: &'static str,
) -> Result<SigningKey, DaemonError> {
    let candidate = Path::new(arg);
    if candidate.is_file() {
        let raw_bytes = fs::read(candidate).map_err(|e| DaemonError::io(candidate, e))?;
        if raw_bytes.len() == 32 {
            let seed: [u8; 32] = raw_bytes.try_into().map_err(|_| DaemonError::InvalidKey {
                context,
                reason: "failed to read 32-byte key file".to_owned(),
            })?;
            return Ok(SigningKey::from_bytes(&seed));
        }
        let text = String::from_utf8(raw_bytes).map_err(|e| DaemonError::InvalidKey {
            context,
            reason: format!("key file is neither raw 32B nor UTF-8 hex: {e}"),
        })?;
        return parse_signing_key_hex(&text, context);
    }
    parse_signing_key_hex(arg, context)
}

/// Parse an Ed25519 verifying key from either a hex string or a file containing hex (or raw 32 bytes).
pub fn load_verifying_key_from_arg_or_file(
    arg: &str,
    context: &'static str,
) -> Result<VerifyingKey, DaemonError> {
    let candidate = Path::new(arg);
    if candidate.is_file() {
        let raw_bytes = fs::read(candidate).map_err(|e| DaemonError::io(candidate, e))?;
        if raw_bytes.len() == 32 {
            let arr: [u8; 32] = raw_bytes.try_into().map_err(|_| DaemonError::InvalidKey {
                context,
                reason: "failed to read 32-byte pubkey file".to_owned(),
            })?;
            return VerifyingKey::from_bytes(&arr).map_err(|e| DaemonError::InvalidKey {
                context,
                reason: format!("invalid Ed25519 curve point: {e}"),
            });
        }
        let text = String::from_utf8(raw_bytes).map_err(|e| DaemonError::InvalidKey {
            context,
            reason: format!("pubkey file is neither raw 32B nor UTF-8 hex: {e}"),
        })?;
        return parse_verifying_key_hex(&text, context);
    }
    parse_verifying_key_hex(arg, context)
}

/// Parse a 16-byte SipHash-2-4 lineage session key from a 32-character hex string.
pub fn parse_session_key_hex(raw: &str) -> Result<[u8; 16], DaemonError> {
    let cleaned = clean_hex_key(raw);
    let bytes = hex::decode(cleaned).map_err(|e| DaemonError::InvalidKey {
        context: "lineage_session_key",
        reason: format!("invalid hex encoding: {e}"),
    })?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| DaemonError::InvalidKey {
            context: "lineage_session_key",
            reason: format!(
                "expected 16-byte session key (32 hex chars), got {} bytes",
                v.len()
            ),
        })
}

/// Parse an optional Prometheus/Kubernetes HTTP bind address (`"127.0.0.1:9464"`).
///
/// Empty strings or `"none"`/`"off"` disable the HTTP listener (`Ok(None)`).
pub fn parse_optional_metrics_addr(raw: &str) -> Result<Option<SocketAddr>, DaemonError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("off")
    {
        return Ok(None);
    }
    let addr = trimmed.parse::<SocketAddr>().map_err(|e| {
        DaemonError::InvalidConfig(format!(
            "invalid metrics_addr `{trimmed}` (expected host:port such as 127.0.0.1:9464): {e}"
        ))
    })?;
    Ok(Some(addr))
}

/// Return current wall-clock Unix timestamp in milliseconds (saturating safely to `0`).
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Return current wall-clock Unix timestamp in seconds (saturating safely to `0`).
#[must_use]
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
