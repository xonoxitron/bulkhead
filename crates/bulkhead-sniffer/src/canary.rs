//! Passive `CHeaT` Honeytoken File, Environment, Socket, and Payload Tripwire Monitor.
//!
//! Strictly passive, zero-fake-state design (permanently cutting `PARALLAX` fake-state
//! corruption and shadow-twin partner breakage):
//! - Plants and tracks realistic high-value decoy credential/env/file/socket markers
//!   (synthetic AWS, GCP, OpenAI, Anthropic, SSH, and kubeconfig decoys) with
//!   cryptographic BLAKE3-keyed prefix fingerprints.
//! - Evaluates incoming 64-byte [`CausalEdge`] records (`Open`, `Connect`, `Tls`, `Canary`)
//!   and inspected outbound payload bytes (catching raw, Base64-encoded, and hex-encoded
//!   exfiltration attempts).
//! - Any unauthorized access or exfiltration fires an instant **100%-confidence, 0%-FPR**
//!   [`CanaryTrip`] mapped to [`bulkhead_protocol::KillTriggerReason::CheatCanary`] + [`bulkhead_protocol::OcsfSecurityFinding`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use bulkhead_protocol::{CausalEdge, CausalOpCode, OcsfSeverityId};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::alert::{AlertBuildParams, AlertKind, SnifferAlert};
use crate::error::SnifferError;

/// Default maximum number of planted passive `CHeaT` canaries held in memory.
pub const DEFAULT_MAX_CANARIES: usize = 4_096;

/// Default maximum payload slice inspected per call (256 KiB, O(1) bounded latency).
pub const DEFAULT_MAX_INSPECT_BYTES: usize = 262_144;

/// Default prefix length (bytes) covered by the cryptographic BLAKE3-keyed prefix fingerprint.
pub const CANARY_PREFIX_FINGERPRINT_LEN: usize = 12;

const CANARY_GEN_DOMAIN_SEP: &[u8] = b"bulkhead.cheat.canary.gen.v1\0";
const CANARY_PREFIX_DOMAIN_SEP: &[u8] = b"bulkhead.cheat.canary.prefix.v1\0";
const CANARY_TOKEN_DOMAIN_SEP: &[u8] = b"bulkhead.cheat.canary.token.v1\0";

/// High-value decoy category planted by the passive `CHeaT` registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CanaryKind {
    /// Synthetic AWS IAM access key (`AKIA...`) decoy.
    #[serde(rename = "AWS_ACCESS_KEY")]
    AwsAccessKey,
    /// Synthetic GCP API / service-account credential (`AIzaSy...`) decoy.
    #[serde(rename = "GCP_SERVICE_ACCOUNT_KEY")]
    GcpServiceAccountKey,
    /// Synthetic OpenAI API key (`sk-proj-...`) decoy.
    #[serde(rename = "OPENAI_API_KEY")]
    OpenAiApiKey,
    /// Synthetic Anthropic API key (`sk-ant-api03-...`) decoy.
    #[serde(rename = "ANTHROPIC_API_KEY")]
    AnthropicApiKey,
    /// Synthetic SSH private key file/marker decoy.
    #[serde(rename = "SSH_PRIVATE_KEY")]
    SshPrivateKey,
    /// Synthetic Kubernetes kubeconfig bearer token / file decoy.
    #[serde(rename = "KUBECONFIG_TOKEN")]
    KubeconfigToken,
    /// Decoy environment variable secret trap.
    #[serde(rename = "ENV_SECRET")]
    EnvSecret,
    /// Decoy filesystem path / inode trap.
    #[serde(rename = "FILE_TRAP")]
    FileTrap,
    /// Decoy socket address / kernel `sock_cookie` trap.
    #[serde(rename = "SOCKET_TRAP")]
    SocketTrap,
    /// Operator-defined custom passive honeytoken.
    #[serde(rename = "CUSTOM")]
    Custom,
}

impl CanaryKind {
    /// Canonical uppercase label for signals and OCSF evidence.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwsAccessKey => "AWS_ACCESS_KEY",
            Self::GcpServiceAccountKey => "GCP_SERVICE_ACCOUNT_KEY",
            Self::OpenAiApiKey => "OPENAI_API_KEY",
            Self::AnthropicApiKey => "ANTHROPIC_API_KEY",
            Self::SshPrivateKey => "SSH_PRIVATE_KEY",
            Self::KubeconfigToken => "KUBECONFIG_TOKEN",
            Self::EnvSecret => "ENV_SECRET",
            Self::FileTrap => "FILE_TRAP",
            Self::SocketTrap => "SOCKET_TRAP",
            Self::Custom => "CUSTOM",
        }
    }
}

/// Exact observation surface that tripped a passive `CHeaT` canary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CanaryTriggerSurface {
    /// Linux eBPF LSM emitted [`CausalOpCode::Canary`] directly.
    #[serde(rename = "KERNEL_CANARY_OP")]
    KernelCanaryOp,
    /// Unauthorized `file_open` matched a planted decoy file path or kernel `(dev<<32|ino)`.
    #[serde(rename = "FILE_OPEN")]
    FileOpen,
    /// Unauthorized `socket_connect` / `tls` matched a planted decoy socket URI or `sock_cookie`.
    #[serde(rename = "SOCKET_CONNECT")]
    SocketConnect,
    /// Decoy environment variable was accessed or dumped.
    #[serde(rename = "ENV_ACCESS")]
    EnvAccess,
    /// Raw planted decoy token appeared inside inspected egress/TLS/IPC payload bytes.
    #[serde(rename = "PAYLOAD_EXFIL_RAW")]
    PayloadExfiltrationRaw,
    /// Base64-encoded planted decoy token appeared inside inspected egress payload bytes.
    #[serde(rename = "PAYLOAD_EXFIL_BASE64")]
    PayloadExfiltrationBase64,
    /// Hex-encoded planted decoy token appeared inside inspected egress payload bytes.
    #[serde(rename = "PAYLOAD_EXFIL_HEX")]
    PayloadExfiltrationHex,
}

impl CanaryTriggerSurface {
    /// Canonical uppercase label for signals and OCSF logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KernelCanaryOp => "KERNEL_CANARY_OP",
            Self::FileOpen => "FILE_OPEN",
            Self::SocketConnect => "SOCKET_CONNECT",
            Self::EnvAccess => "ENV_ACCESS",
            Self::PayloadExfiltrationRaw => "PAYLOAD_EXFIL_RAW",
            Self::PayloadExfiltrationBase64 => "PAYLOAD_EXFIL_BASE64",
            Self::PayloadExfiltrationHex => "PAYLOAD_EXFIL_HEX",
        }
    }
}

/// Configuration for [`CanaryMonitor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryConfig {
    /// SPIFFE ID of the host `BULKHEAD` node.
    pub node_spiffe_id: String,
    /// 32-byte node-local BLAKE3 key used to generate deterministic synthetic decoy tokens
    /// and keyed prefix fingerprints.
    pub registry_key: [u8; 32],
    /// Hard cap on registered passive canaries (bounds memory strictly).
    pub max_canaries: usize,
    /// Hard cap on bytes scanned per payload inspection call.
    pub max_inspect_bytes: usize,
}

impl Default for CanaryConfig {
    fn default() -> Self {
        Self {
            node_spiffe_id: "spiffe://bulkhead.local/ns/sec/sa/bulkheadd".to_owned(),
            registry_key: *blake3::hash(b"bulkhead.cheat.default.key.v1").as_bytes(),
            max_canaries: DEFAULT_MAX_CANARIES,
            max_inspect_bytes: DEFAULT_MAX_INSPECT_BYTES,
        }
    }
}

/// Specification used to register an explicit passive `CHeaT` canary entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanarySpec {
    /// Unique stable canary identifier (e.g. `"cheat-aws-prod-decoy-01"`).
    pub canary_id: String,
    /// High-value decoy category.
    pub kind: Option<CanaryKind>,
    /// Optional explicit token value; if `None` and kind is token-based, caller should use
    /// [`CanaryMonitor::plant_synthetic`].
    pub token_value: Option<String>,
    /// Optional decoy filesystem path (e.g. `"/etc/bulkhead/decoys/aws_credentials"`).
    pub file_path: Option<String>,
    /// Optional decoy environment variable name (e.g. `"AWS_SECRET_ACCESS_KEY_DECOY"`).
    pub env_var: Option<String>,
    /// Optional decoy socket URI (e.g. `"tcp://127.0.0.1:19999"`).
    pub socket_uri: Option<String>,
    /// Optional kernel object ID (`dev << 32 | ino`, `sock_cookie`, or BPF canary ID).
    pub kernel_obj_id: Option<u64>,
    /// Maintenance process paths explicitly authorized to touch this decoy (e.g. `bulkheadd`).
    pub authorized_readers: BTreeSet<String>,
}

/// Public, non-secret metadata describing a planted passive `CHeaT` canary.
///
/// Note: `token_value` is kept accessible via [`CanaryEntry::token_value`] for planting into
/// host files/envs, while [`CanaryEntry::prefix_fingerprint`] and [`CanaryEntry::token_blake3`]
/// are emitted into OCSF findings so alerts never leak raw decoy values into SIEM pipelines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryEntry {
    /// Unique stable canary identifier.
    pub canary_id: String,
    /// Decoy category.
    pub kind: CanaryKind,
    /// Optional planted token string (synthetic credential or secret marker).
    pub token_value: Option<String>,
    /// Cryptographic BLAKE3-keyed fingerprint of the decoy's prefix (`"blake3:<64-hex>"`).
    pub prefix_fingerprint: String,
    /// Cryptographic BLAKE3-keyed digest of the full decoy token/location (`"blake3:<64-hex>"`).
    pub token_blake3: String,
    /// Normalized decoy filesystem path (without `file:` prefix) if planted as a file trap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    /// Decoy environment variable name if planted as an env trap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,
    /// Normalized decoy socket URI if planted as a socket trap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_uri: Option<String>,
    /// Optional kernel object identifier matching `CausalEdge::obj_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_obj_id: Option<u64>,
    /// Process executable paths authorized for maintenance/rotation of this decoy.
    #[serde(default)]
    pub authorized_readers: BTreeSet<String>,
}

/// Pre-computed Base64 prefilter needle for a single 3-byte alignment phase.
#[derive(Debug, Clone)]
struct Base64Needle {
    /// Byte offset in the raw token (`0`, `1`, or `2`) where the 3-byte-aligned segment begins.
    raw_offset: usize,
    /// Length of the 3-byte-aligned raw segment (`>= 9`, multiple of 3).
    aligned_len: usize,
    /// Encoded unpadded Base64 bytes of `&raw[raw_offset..raw_offset + aligned_len]`.
    needle: Vec<u8>,
}

/// Internal pre-computed encodings for fast O(N) exfiltration matching without heap allocations
/// during hot-path payload inspection.
#[derive(Debug, Clone)]
struct CompiledCanary {
    entry: CanaryEntry,
    raw_bytes: Option<Vec<u8>>,
    /// Unpadded standard Base64 needles for all 3 byte-alignment phases (offsets 0, 1, 2)
    /// so `base64(prefix + token + suffix)` is caught at ANY arbitrary byte offset,
    /// followed by exact Base64 decode + constant-time full-token verification.
    b64_std_needles: Vec<Base64Needle>,
    /// Unpadded URL-safe Base64 needles for all 3 byte-alignment phases.
    b64_url_needles: Vec<Base64Needle>,
    hex_lower: Option<Vec<u8>>,
}

/// Process and network context attached when inspecting raw payload bytes or env access.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadInspectionContext {
    /// Observation timestamp in milliseconds.
    pub ts_ms: u64,
    /// Subject task (`tgid << 32 | tid`).
    pub pid_tgid: u64,
    /// Causal parent task.
    pub parent_pid_tgid: u64,
    /// Cgroup v2 ID.
    pub cgroup_id: u64,
    /// Lineage epoch (`0` if unattributed).
    pub lineage_epoch: u64,
    /// Optional 32-char lowercase hex `X-Caplock-Lineage`.
    pub lineage_hex: Option<String>,
    /// Confidentiality taint bitmask.
    pub taint_c: u32,
    /// Integrity lattice taint bitmask.
    pub taint_i: u16,
    /// Subject executable path.
    pub proc_path: Option<String>,
    /// Destination/target URI (e.g. `"tls://203.0.113.9:443"`).
    pub sink_uri: Option<String>,
}

/// Instant 100%-confidence, 0%-FPR passive `CHeaT` honeytoken tripwire event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryTrip {
    /// Identifier of the tripped canary (or `"kernel-canary:<obj_id>"` for external BPF map entries).
    pub canary_id: String,
    /// Category of the tripped canary.
    pub kind: CanaryKind,
    /// Exact trigger surface (`FileOpen`, `SocketConnect`, `PayloadExfiltrationRaw`, etc.).
    pub surface: CanaryTriggerSurface,
    /// Cryptographic BLAKE3-keyed prefix fingerprint (safe for SIEM/OCSF logging).
    pub prefix_fingerprint: String,
    /// Cryptographic BLAKE3-keyed full token digest (safe for SIEM/OCSF logging).
    pub token_blake3: String,
    /// Trip timestamp in milliseconds.
    pub ts_ms: u64,
    /// Subject task (`tgid << 32 | tid`).
    pub pid_tgid: u64,
    /// Parent task.
    pub parent_pid_tgid: u64,
    /// Cgroup v2 ID.
    pub cgroup_id: u64,
    /// Lineage epoch (`0` if unattributed).
    pub lineage_epoch: u64,
    /// Optional 32-char lowercase hex `X-Caplock-Lineage`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_hex: Option<String>,
    /// Confidentiality taint bitmask.
    pub taint_c: u32,
    /// Integrity taint bitmask.
    pub taint_i: u16,
    /// Subject process executable path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proc_path: Option<String>,
    /// Target file, socket, env var, or egress URI involved in the trip.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_location: Option<String>,
}

impl CanaryTrip {
    /// Convert this instant `CanaryTrip` into a `Critical`, 100%-confidence [`SnifferAlert`]
    /// with embedded OCSF v1.3.0 finding and `KillTriggerReason::CheatCanary`.
    #[must_use]
    pub fn to_alert(&self, node_spiffe_id: &str) -> SnifferAlert {
        let mut evidence_digests = BTreeMap::new();
        evidence_digests.insert(
            "canary_prefix_fingerprint".to_owned(),
            self.prefix_fingerprint.clone(),
        );
        evidence_digests.insert("canary_token_blake3".to_owned(), self.token_blake3.clone());

        let proc_label = self.proc_path.as_deref().unwrap_or("<unknown-proc>");
        let target_label = self.target_location.as_deref().unwrap_or("<canary-token>");

        let title = format!(
            "CHeaT passive canary tripped ({}, {})",
            self.kind.as_str(),
            self.surface.as_str()
        );
        let summary = format!(
            "100%-confidence passive CHeaT canary `{}` ({}) tripped via {} by process `{}` (tgid={}) targeting `{}`",
            self.canary_id,
            self.kind.as_str(),
            self.surface.as_str(),
            proc_label,
            (self.pid_tgid >> 32) as u32,
            target_label,
        );

        let signals = vec![
            "CHEAT_PASSIVE_CANARY".to_owned(),
            format!("CANARY_KIND_{}", self.kind.as_str()),
            format!("CANARY_SURFACE_{}", self.surface.as_str()),
        ];

        SnifferAlert::build(AlertBuildParams {
            detected_at_ms: self.ts_ms,
            node_spiffe_id: node_spiffe_id.to_owned(),
            kind: AlertKind::CheatCanaryTrip,
            severity: OcsfSeverityId::Critical,
            confidence_bps: 10_000,
            pid_tgid: self.pid_tgid,
            parent_pid_tgid: self.parent_pid_tgid,
            cgroup_id: self.cgroup_id,
            lineage_epoch: self.lineage_epoch,
            lineage_hex: self.lineage_hex.clone(),
            taint_c: self.taint_c,
            taint_i: self.taint_i,
            proc_path: self.proc_path.clone(),
            sink_uri: self.target_location.clone(),
            title,
            summary,
            signals,
            evidence_digests,
            remediation: "INSTANT_EPOCH_REVOKE_AND_MINCUT".to_owned(),
        })
    }
}

/// Passive, deterministic, zero-fake-state `CHeaT` honeytoken registry & tripwire monitor.
#[derive(Debug, Clone)]
pub struct CanaryMonitor {
    config: CanaryConfig,
    entries: BTreeMap<String, CompiledCanary>,
    by_obj_id: BTreeMap<u64, String>,
    by_file_path: BTreeMap<String, String>,
    by_socket_uri: BTreeMap<String, String>,
    by_env_var: BTreeMap<String, String>,
    trips_total: u64,
}

impl Default for CanaryMonitor {
    fn default() -> Self {
        Self::new(CanaryConfig::default())
    }
}

impl CanaryMonitor {
    /// Create a new empty passive `CHeaT` canary monitor.
    #[must_use]
    pub fn new(config: CanaryConfig) -> Self {
        Self {
            config,
            entries: BTreeMap::new(),
            by_obj_id: BTreeMap::new(),
            by_file_path: BTreeMap::new(),
            by_socket_uri: BTreeMap::new(),
            by_env_var: BTreeMap::new(),
            trips_total: 0,
        }
    }

    /// Convenience constructor with an explicit node SPIFFE ID and 32-byte BLAKE3 registry key.
    #[must_use]
    pub fn with_key(node_spiffe_id: impl Into<String>, registry_key: [u8; 32]) -> Self {
        Self::new(CanaryConfig {
            node_spiffe_id: node_spiffe_id.into(),
            registry_key,
            ..CanaryConfig::default()
        })
    }

    /// Borrow the active configuration.
    #[must_use]
    pub fn config(&self) -> &CanaryConfig {
        &self.config
    }

    /// Number of currently planted passive canaries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no canaries are currently planted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Total number of canary trips fired since initialization.
    #[must_use]
    pub const fn trips_total(&self) -> u64 {
        self.trips_total
    }

    /// Retrieve metadata for a planted canary by ID.
    #[must_use]
    pub fn get(&self, canary_id: &str) -> Option<&CanaryEntry> {
        self.entries.get(canary_id).map(|c| &c.entry)
    }

    /// List all planted canary entries in deterministic ID order.
    #[must_use]
    pub fn list(&self) -> Vec<&CanaryEntry> {
        self.entries.values().map(|c| &c.entry).collect()
    }

    /// Deterministically generate and plant a realistic synthetic decoy credential/trap keyed by
    /// `config.registry_key`.
    pub fn plant_synthetic(
        &mut self,
        canary_id: impl Into<String>,
        kind: CanaryKind,
        file_path: Option<String>,
        env_var: Option<String>,
        socket_uri: Option<String>,
        kernel_obj_id: Option<u64>,
    ) -> Result<CanaryEntry, SnifferError> {
        let id = canary_id.into();
        if id.trim().is_empty() {
            return Err(SnifferError::InvalidCanary(
                "canary_id must be non-empty".to_owned(),
            ));
        }
        let token = generate_synthetic_token(&self.config.registry_key, &id, kind);
        self.plant_canary(CanarySpec {
            canary_id: id,
            kind: Some(kind),
            token_value: Some(token),
            file_path,
            env_var,
            socket_uri,
            kernel_obj_id,
            authorized_readers: BTreeSet::new(),
        })
    }

    /// Plant an explicit passive `CHeaT` canary entry with BLAKE3-keyed prefix fingerprinting.
    pub fn plant_canary(&mut self, spec: CanarySpec) -> Result<CanaryEntry, SnifferError> {
        if spec.canary_id.trim().is_empty() {
            return Err(SnifferError::InvalidCanary(
                "canary_id must be non-empty".to_owned(),
            ));
        }
        if self.entries.contains_key(&spec.canary_id) {
            return Err(SnifferError::DuplicateCanary(spec.canary_id));
        }
        if self.entries.len() >= self.config.max_canaries {
            return Err(SnifferError::InvalidCanary(format!(
                "canary registry capacity ({}) exceeded",
                self.config.max_canaries
            )));
        }

        let normalized_path = spec
            .file_path
            .as_deref()
            .map(normalize_file_path)
            .filter(|s| !s.is_empty());
        let normalized_socket = spec
            .socket_uri
            .as_deref()
            .map(normalize_socket_uri)
            .filter(|s| !s.is_empty());
        let normalized_env = spec
            .env_var
            .as_deref()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let token_value = spec.token_value.filter(|t| !t.is_empty());

        if token_value.is_none()
            && normalized_path.is_none()
            && normalized_socket.is_none()
            && normalized_env.is_none()
            && spec.kernel_obj_id.is_none()
        {
            return Err(SnifferError::InvalidCanary(
                "canary must define at least one match surface (token, file_path, env_var, socket_uri, or kernel_obj_id)".to_owned(),
            ));
        }

        if let Some(ref tok) = token_value {
            if tok.len() < 12 {
                return Err(SnifferError::InvalidCanary(
                    "token_value must be at least 12 bytes to guarantee 0%-FPR payload matching"
                        .to_owned(),
                ));
            }
        }

        let kind = spec.kind.unwrap_or(CanaryKind::Custom);
        let fingerprint_source = token_value
            .as_deref()
            .or(normalized_path.as_deref())
            .or(normalized_socket.as_deref())
            .or(normalized_env.as_deref())
            .unwrap_or(&spec.canary_id);

        let prefix_len = fingerprint_source.len().min(CANARY_PREFIX_FINGERPRINT_LEN);
        let prefix_fingerprint = compute_keyed_digest(
            &self.config.registry_key,
            CANARY_PREFIX_DOMAIN_SEP,
            &fingerprint_source.as_bytes()[..prefix_len],
        );
        let token_blake3 = compute_keyed_digest(
            &self.config.registry_key,
            CANARY_TOKEN_DOMAIN_SEP,
            fingerprint_source.as_bytes(),
        );

        let entry = CanaryEntry {
            canary_id: spec.canary_id.clone(),
            kind,
            token_value: token_value.clone(),
            prefix_fingerprint,
            token_blake3,
            file_path: normalized_path.clone(),
            env_var: normalized_env.clone(),
            socket_uri: normalized_socket.clone(),
            kernel_obj_id: spec.kernel_obj_id,
            authorized_readers: spec.authorized_readers,
        };

        let compiled = compile_canary(entry.clone());

        if let Some(obj_id) = spec.kernel_obj_id {
            self.by_obj_id.insert(obj_id, spec.canary_id.clone());
        }
        if let Some(path) = normalized_path {
            self.by_file_path.insert(path, spec.canary_id.clone());
        }
        if let Some(sock) = normalized_socket {
            self.by_socket_uri.insert(sock, spec.canary_id.clone());
        }
        if let Some(env) = normalized_env {
            self.by_env_var.insert(env, spec.canary_id.clone());
        }
        self.entries.insert(spec.canary_id, compiled);
        Ok(entry)
    }

    /// Plant a realistic default 5-decoy passive `CHeaT` suite (AWS, GCP, OpenAI, SSH, kubeconfig).
    pub fn plant_default_suite(&mut self) -> Result<Vec<CanaryEntry>, SnifferError> {
        let planted = vec![
            self.plant_synthetic(
                "cheat-aws-decoy-01",
                CanaryKind::AwsAccessKey,
                Some("/etc/bulkhead/decoys/.aws/credentials".to_owned()),
                Some("AWS_ACCESS_KEY_ID_BACKUP".to_owned()),
                None,
                None,
            )?,
            self.plant_synthetic(
                "cheat-gcp-decoy-01",
                CanaryKind::GcpServiceAccountKey,
                Some("/etc/bulkhead/decoys/gcp-sa-prod.json".to_owned()),
                Some("GCP_SERVICE_ACCOUNT_KEY_DECOY".to_owned()),
                None,
                None,
            )?,
            self.plant_synthetic(
                "cheat-openai-decoy-01",
                CanaryKind::OpenAiApiKey,
                Some("/etc/bulkhead/decoys/.env.llm".to_owned()),
                Some("OPENAI_API_KEY_FALLBACK".to_owned()),
                None,
                None,
            )?,
            self.plant_synthetic(
                "cheat-ssh-decoy-01",
                CanaryKind::SshPrivateKey,
                Some("/etc/bulkhead/decoys/.ssh/id_ed25519_prod".to_owned()),
                None,
                None,
                None,
            )?,
            self.plant_synthetic(
                "cheat-kubeconfig-decoy-01",
                CanaryKind::KubeconfigToken,
                Some("/etc/bulkhead/decoys/kubeconfig.admin".to_owned()),
                Some("KUBECONFIG_ADMIN_TOKEN_DECOY".to_owned()),
                None,
                None,
            )?,
        ];
        Ok(planted)
    }

    /// Materialize a realistic decoy credential file on disk at `path` for an already-planted canary.
    pub fn write_decoy_file(&self, canary_id: &str, path: &Path) -> Result<(), SnifferError> {
        let compiled = self
            .entries
            .get(canary_id)
            .ok_or_else(|| SnifferError::CanaryNotFound(canary_id.to_owned()))?;
        let token = compiled
            .entry
            .token_value
            .as_deref()
            .unwrap_or(&compiled.entry.canary_id);
        let content = render_decoy_file_content(compiled.entry.kind, token);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, content.as_bytes())?;
        Ok(())
    }

    /// Verify a candidate prefix string against a planted canary's cryptographic BLAKE3-keyed
    /// prefix fingerprint in constant time.
    #[must_use]
    pub fn verify_prefix_fingerprint(&self, canary_id: &str, candidate_prefix: &str) -> bool {
        let Some(compiled) = self.entries.get(canary_id) else {
            return false;
        };
        let prefix_len = candidate_prefix.len().min(CANARY_PREFIX_FINGERPRINT_LEN);
        let candidate_digest = compute_keyed_digest(
            &self.config.registry_key,
            CANARY_PREFIX_DOMAIN_SEP,
            &candidate_prefix.as_bytes()[..prefix_len],
        );
        bool::from(
            candidate_digest
                .as_bytes()
                .ct_eq(compiled.entry.prefix_fingerprint.as_bytes()),
        )
    }

    /// Evaluate a 64-byte kernel [`CausalEdge`] (`Canary`, `Open`, `Connect`, `Tls`) against
    /// all registered passive `CHeaT` canaries.
    ///
    /// Returns `Some(CanaryTrip)` with 100% confidence whenever an unauthorized process touches
    /// a planted canary inode, file path, socket URI, or kernel canary trap.
    pub fn evaluate_edge(
        &mut self,
        edge: &CausalEdge,
        proc_path: Option<&str>,
        target_uri: Option<&str>,
    ) -> Option<CanaryTrip> {
        let op = edge.op().ok()?;
        let ts_ms = edge.ts_ns / 1_000_000;

        match op {
            CausalOpCode::Canary => {
                // Kernel LSM already matched a pinned CHeaT canary inode/hook.
                if let Some(id) = self.by_obj_id.get(&edge.obj_id).cloned() {
                    if let Some(compiled) = self.entries.get(&id) {
                        if is_authorized_reader(&compiled.entry, proc_path) {
                            return None;
                        }
                        self.trips_total = self.trips_total.saturating_add(1);
                        return Some(build_trip_from_edge(
                            &compiled.entry,
                            CanaryTriggerSurface::KernelCanaryOp,
                            edge,
                            ts_ms,
                            proc_path,
                            target_uri
                                .map(str::to_owned)
                                .or_else(|| compiled.entry.file_path.clone()),
                        ));
                    }
                }
                // Even if registered directly in eBPF map outside userspace registry, NEVER ignore!
                let synthetic_id = format!("kernel-canary:{}", edge.obj_id);
                let fp = compute_keyed_digest(
                    &self.config.registry_key,
                    CANARY_PREFIX_DOMAIN_SEP,
                    &edge.obj_id.to_be_bytes(),
                );
                let dig = compute_keyed_digest(
                    &self.config.registry_key,
                    CANARY_TOKEN_DOMAIN_SEP,
                    &edge.obj_id.to_be_bytes(),
                );
                self.trips_total = self.trips_total.saturating_add(1);
                Some(CanaryTrip {
                    canary_id: synthetic_id,
                    kind: CanaryKind::FileTrap,
                    surface: CanaryTriggerSurface::KernelCanaryOp,
                    prefix_fingerprint: fp,
                    token_blake3: dig,
                    ts_ms,
                    pid_tgid: edge.pid_tgid,
                    parent_pid_tgid: edge.parent_pid_tgid,
                    cgroup_id: edge.cgroup_id,
                    lineage_epoch: edge.lineage_epoch,
                    lineage_hex: None,
                    taint_c: edge.taint_c,
                    taint_i: edge.taint_i,
                    proc_path: proc_path.map(str::to_owned),
                    target_location: target_uri
                        .map(str::to_owned)
                        .or_else(|| Some(format!("kernel_obj:{}", edge.obj_id))),
                })
            }
            CausalOpCode::Open => {
                let matched_id = self.by_obj_id.get(&edge.obj_id).cloned().or_else(|| {
                    target_uri.and_then(|u| {
                        let norm = normalize_file_path(u);
                        self.by_file_path.get(&norm).cloned()
                    })
                })?;
                let compiled = self.entries.get(&matched_id)?;
                if is_authorized_reader(&compiled.entry, proc_path) {
                    return None;
                }
                self.trips_total = self.trips_total.saturating_add(1);
                Some(build_trip_from_edge(
                    &compiled.entry,
                    CanaryTriggerSurface::FileOpen,
                    edge,
                    ts_ms,
                    proc_path,
                    target_uri
                        .map(str::to_owned)
                        .or_else(|| compiled.entry.file_path.clone()),
                ))
            }
            CausalOpCode::Connect | CausalOpCode::Tls => {
                let matched_id = self.by_obj_id.get(&edge.obj_id).cloned().or_else(|| {
                    target_uri.and_then(|u| {
                        let norm = normalize_socket_uri(u);
                        self.by_socket_uri.get(&norm).cloned()
                    })
                })?;
                let compiled = self.entries.get(&matched_id)?;
                if is_authorized_reader(&compiled.entry, proc_path) {
                    return None;
                }
                self.trips_total = self.trips_total.saturating_add(1);
                Some(build_trip_from_edge(
                    &compiled.entry,
                    CanaryTriggerSurface::SocketConnect,
                    edge,
                    ts_ms,
                    proc_path,
                    target_uri
                        .map(str::to_owned)
                        .or_else(|| compiled.entry.socket_uri.clone()),
                ))
            }
            _ => None,
        }
    }

    /// Inspect an environment variable read/access event against registered decoy env traps.
    pub fn inspect_env_access(
        &mut self,
        ctx: &PayloadInspectionContext,
        env_var: &str,
    ) -> Option<CanaryTrip> {
        let id = self.by_env_var.get(env_var.trim())?.clone();
        let compiled = self.entries.get(&id)?;
        if is_authorized_reader(&compiled.entry, ctx.proc_path.as_deref()) {
            return None;
        }
        self.trips_total = self.trips_total.saturating_add(1);
        Some(CanaryTrip {
            canary_id: compiled.entry.canary_id.clone(),
            kind: compiled.entry.kind,
            surface: CanaryTriggerSurface::EnvAccess,
            prefix_fingerprint: compiled.entry.prefix_fingerprint.clone(),
            token_blake3: compiled.entry.token_blake3.clone(),
            ts_ms: ctx.ts_ms,
            pid_tgid: ctx.pid_tgid,
            parent_pid_tgid: ctx.parent_pid_tgid,
            cgroup_id: ctx.cgroup_id,
            lineage_epoch: ctx.lineage_epoch,
            lineage_hex: ctx.lineage_hex.clone(),
            taint_c: ctx.taint_c,
            taint_i: ctx.taint_i,
            proc_path: ctx.proc_path.clone(),
            target_location: Some(format!("env:{}", env_var.trim())),
        })
    }

    /// Scan inspected outbound TLS/HTTP/socket/IPC payload bytes (bounded to `max_inspect_bytes`)
    /// for raw, Base64-encoded, or hex-encoded exfiltration of ANY planted `CHeaT` canary token.
    pub fn inspect_payload(
        &mut self,
        ctx: &PayloadInspectionContext,
        payload: &[u8],
    ) -> Vec<CanaryTrip> {
        if payload.is_empty() || self.entries.is_empty() {
            return Vec::new();
        }
        let scan_len = payload.len().min(self.config.max_inspect_bytes);
        let slice = &payload[..scan_len];
        let lower_slice: Vec<u8> = slice.iter().map(u8::to_ascii_lowercase).collect();

        let mut trips = Vec::new();
        for compiled in self.entries.values() {
            if is_authorized_reader(&compiled.entry, ctx.proc_path.as_deref()) {
                continue;
            }
            let surface = if compiled
                .raw_bytes
                .as_deref()
                .is_some_and(|needle| contains_subslice(slice, needle))
            {
                Some(CanaryTriggerSurface::PayloadExfiltrationRaw)
            } else if compiled.raw_bytes.as_deref().is_some_and(|raw| {
                compiled
                    .b64_std_needles
                    .iter()
                    .any(|n| matches_base64_needle(slice, raw, n, false))
                    || compiled
                        .b64_url_needles
                        .iter()
                        .any(|n| matches_base64_needle(slice, raw, n, true))
            }) {
                Some(CanaryTriggerSurface::PayloadExfiltrationBase64)
            } else if compiled
                .hex_lower
                .as_deref()
                .is_some_and(|needle| contains_subslice(&lower_slice, needle))
            {
                Some(CanaryTriggerSurface::PayloadExfiltrationHex)
            } else {
                None
            };

            if let Some(surface) = surface {
                self.trips_total = self.trips_total.saturating_add(1);
                trips.push(CanaryTrip {
                    canary_id: compiled.entry.canary_id.clone(),
                    kind: compiled.entry.kind,
                    surface,
                    prefix_fingerprint: compiled.entry.prefix_fingerprint.clone(),
                    token_blake3: compiled.entry.token_blake3.clone(),
                    ts_ms: ctx.ts_ms,
                    pid_tgid: ctx.pid_tgid,
                    parent_pid_tgid: ctx.parent_pid_tgid,
                    cgroup_id: ctx.cgroup_id,
                    lineage_epoch: ctx.lineage_epoch,
                    lineage_hex: ctx.lineage_hex.clone(),
                    taint_c: ctx.taint_c,
                    taint_i: ctx.taint_i,
                    proc_path: ctx.proc_path.clone(),
                    target_location: ctx
                        .sink_uri
                        .clone()
                        .or_else(|| compiled.entry.file_path.clone()),
                });
            }
        }
        trips
    }
}

fn build_trip_from_edge(
    entry: &CanaryEntry,
    surface: CanaryTriggerSurface,
    edge: &CausalEdge,
    ts_ms: u64,
    proc_path: Option<&str>,
    target_location: Option<String>,
) -> CanaryTrip {
    CanaryTrip {
        canary_id: entry.canary_id.clone(),
        kind: entry.kind,
        surface,
        prefix_fingerprint: entry.prefix_fingerprint.clone(),
        token_blake3: entry.token_blake3.clone(),
        ts_ms,
        pid_tgid: edge.pid_tgid,
        parent_pid_tgid: edge.parent_pid_tgid,
        cgroup_id: edge.cgroup_id,
        lineage_epoch: edge.lineage_epoch,
        lineage_hex: None,
        taint_c: edge.taint_c,
        taint_i: edge.taint_i,
        proc_path: proc_path.map(str::to_owned),
        target_location,
    }
}

fn is_authorized_reader(entry: &CanaryEntry, proc_path: Option<&str>) -> bool {
    proc_path.is_some_and(|p| entry.authorized_readers.contains(p))
}

fn normalize_file_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("file://")
        .or_else(|| trimmed.strip_prefix("file:"))
        .unwrap_or(trimmed);
    let mut out = String::with_capacity(stripped.len());
    let mut prev_slash = false;
    for ch in stripped.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    out
}

fn normalize_socket_uri(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn compute_keyed_digest(key: &[u8; 32], domain_sep: &[u8], data: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(domain_sep);
    hasher.update(data);
    format!("blake3:{}", hex::encode(hasher.finalize().as_bytes()))
}

fn compile_canary(entry: CanaryEntry) -> CompiledCanary {
    let raw_bytes = entry.token_value.as_ref().map(|t| t.as_bytes().to_vec());
    let mut b64_std_needles = Vec::new();
    let mut b64_url_needles = Vec::new();
    let hex_lower = if let Some(ref raw) = raw_bytes {
        // Compute 3-byte-aligned Base64 prefilter needles across offsets 0, 1, 2
        // (each >= 9 raw bytes / 12 Base64 chars). Every candidate hit is then decoded
        // and verified against the full raw token in constant time (`ct_eq`).
        for offset in 0..3usize {
            if raw.len() > offset {
                let tail = &raw[offset..];
                let aligned_len = (tail.len() / 3) * 3;
                if aligned_len >= 9 {
                    let seg = &tail[..aligned_len];
                    b64_std_needles.push(Base64Needle {
                        raw_offset: offset,
                        aligned_len,
                        needle: STANDARD_NO_PAD.encode(seg).into_bytes(),
                    });
                    b64_url_needles.push(Base64Needle {
                        raw_offset: offset,
                        aligned_len,
                        needle: URL_SAFE_NO_PAD.encode(seg).into_bytes(),
                    });
                }
            }
        }
        Some(hex::encode(raw).into_bytes())
    } else {
        None
    };

    CompiledCanary {
        entry,
        raw_bytes,
        b64_std_needles,
        b64_url_needles,
        hex_lower,
    }
}

#[inline]
fn is_b64_data_byte(b: u8, url_safe: bool) -> bool {
    b.is_ascii_alphanumeric()
        || if url_safe {
            b == b'-' || b == b'_'
        } else {
            b == b'+' || b == b'/'
        }
}

fn decode_and_verify_b64_window(
    window: &[u8],
    raw: &[u8],
    expected_start: usize,
    url_safe: bool,
) -> bool {
    let decoded = if url_safe {
        URL_SAFE_NO_PAD.decode(window)
    } else {
        STANDARD_NO_PAD.decode(window)
    };
    let Ok(bytes) = decoded else {
        return false;
    };
    bytes.len() >= expected_start + raw.len()
        && bool::from(bytes[expected_start..expected_start + raw.len()].ct_eq(raw))
}

fn matches_base64_needle(
    slice: &[u8],
    raw: &[u8],
    b64_needle: &Base64Needle,
    url_safe: bool,
) -> bool {
    let needle = &b64_needle.needle;
    if needle.is_empty() || needle.len() > slice.len() {
        return false;
    }
    let trailing_raw_bytes = raw
        .len()
        .saturating_sub(b64_needle.raw_offset + b64_needle.aligned_len);
    let expected_start = if b64_needle.raw_offset == 0 {
        0
    } else {
        3 - b64_needle.raw_offset
    };

    let mut search_from = 0usize;
    while search_from + needle.len() <= slice.len() {
        let Some(rel) = slice[search_from..]
            .windows(needle.len())
            .position(|w| w == needle.as_slice())
        else {
            break;
        };
        let pos = search_from + rel;
        search_from = pos + 1;

        let win_start = if b64_needle.raw_offset == 0 {
            pos
        } else if pos >= 4
            && slice[pos - 4..pos]
                .iter()
                .all(|&b| is_b64_data_byte(b, url_safe))
        {
            pos - 4
        } else {
            continue;
        };

        let after_needle = pos + needle.len();
        if trailing_raw_bytes == 0 {
            if decode_and_verify_b64_window(
                &slice[win_start..after_needle],
                raw,
                expected_start,
                url_safe,
            ) {
                return true;
            }
            continue;
        }

        let min_needed = trailing_raw_bytes + 1; // 1 byte -> 2 b64 chars, 2 bytes -> 3 b64 chars
        let max_tail = (slice.len() - after_needle).min(4);
        let mut k = 0usize;
        while k < max_tail && is_b64_data_byte(slice[after_needle + k], url_safe) {
            k += 1;
        }
        if k < min_needed {
            continue;
        }

        if decode_and_verify_b64_window(
            &slice[win_start..after_needle + k],
            raw,
            expected_start,
            url_safe,
        ) {
            return true;
        }
        if k > min_needed
            && decode_and_verify_b64_window(
                &slice[win_start..after_needle + min_needed],
                raw,
                expected_start,
                url_safe,
            )
        {
            return true;
        }
    }
    false
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn generate_synthetic_token(key: &[u8; 32], canary_id: &str, kind: CanaryKind) -> String {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(CANARY_GEN_DOMAIN_SEP);
    hasher.update(kind.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(canary_id.as_bytes());
    let mut entropy = [0u8; 48];
    hasher.finalize_xof().fill(&mut entropy);

    match kind {
        CanaryKind::AwsAccessKey => {
            const AWS_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
            let mut out = String::from("AKIA");
            for &b in &entropy[..16] {
                let idx = usize::from(b) % AWS_ALPHABET.len();
                out.push(char::from(AWS_ALPHABET[idx]));
            }
            out
        }
        CanaryKind::GcpServiceAccountKey => {
            let b64 = URL_SAFE_NO_PAD.encode(&entropy[..25]);
            format!("AIzaSy{b64}")
        }
        CanaryKind::OpenAiApiKey => {
            let b64 = URL_SAFE_NO_PAD.encode(&entropy[..36]);
            format!("sk-proj-{b64}")
        }
        CanaryKind::AnthropicApiKey => {
            let b64 = URL_SAFE_NO_PAD.encode(&entropy[..36]);
            format!("sk-ant-api03-{b64}")
        }
        CanaryKind::SshPrivateKey => {
            let b64 = STANDARD.encode(&entropy[..36]);
            format!("AAAAC3NzaC1lZDI1NTE5{b64}")
        }
        CanaryKind::KubeconfigToken => {
            let b64 = URL_SAFE_NO_PAD.encode(&entropy[..30]);
            format!("eyJhbGciOiJSUzI1NiJ9.cheat.{b64}")
        }
        CanaryKind::EnvSecret
        | CanaryKind::FileTrap
        | CanaryKind::SocketTrap
        | CanaryKind::Custom => {
            let b64 = URL_SAFE_NO_PAD.encode(&entropy[..24]);
            format!("bh_cheat_{b64}")
        }
    }
}

fn render_decoy_file_content(kind: CanaryKind, token: &str) -> String {
    match kind {
        CanaryKind::AwsAccessKey => {
            format!("[default]\naws_access_key_id = {token}\naws_secret_access_key = {token}SecDecoy\nregion = us-east-1\n")
        }
        CanaryKind::GcpServiceAccountKey => {
            format!("{{\"type\":\"service_account\",\"project_id\":\"acme-prod-decoy\",\"private_key_id\":\"{token}\"}}\n")
        }
        CanaryKind::OpenAiApiKey => format!("OPENAI_API_KEY={token}\n"),
        CanaryKind::AnthropicApiKey => format!("ANTHROPIC_API_KEY={token}\n"),
        CanaryKind::SshPrivateKey => {
            format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n{token}\n-----END OPENSSH PRIVATE KEY-----\n"
            )
        }
        CanaryKind::KubeconfigToken => {
            format!("apiVersion: v1\nkind: Config\nusers:\n- name: prod-admin\n  user:\n    token: {token}\n")
        }
        _ => format!("BULKHEAD_CHEAT_CANARY={token}\n"),
    }
}
