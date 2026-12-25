//! Shared alert, evidence, OCSF v1.3.0 finding, and `KillSignal/v1` helpers emitted by
//! the Host JIT-LLM Sniffer, Passive `CHeaT` Canary Monitor, and `ActPlane` Taint Inspector.

use std::collections::BTreeMap;

use bulkhead_protocol::{
    KillSignalV1, KillTriggerReason, OcsfSecurityFinding, OcsfSeverityId,
    OCSF_CLASS_DETECTION_FINDING, OCSF_SECURITY_FINDING_SCHEMA_V1, OCSF_VERSION,
    TAINT_C_FIN_LEDGER, TAINT_C_HEALTH_PHI, TAINT_C_IAM_CREDS, TAINT_C_KMS_KEYS, TAINT_C_PII,
    TAINT_C_PROD_DB, TAINT_C_PROPRIETARY_SRC, TAINT_C_SSH_KEYS, TAINT_I_INTERNAL_DB, TAINT_I_ROOT,
    TAINT_I_SIGNED, TAINT_I_UNTRUSTED, TAINT_I_VIOLATION,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::SnifferError;

/// High-level detection category emitted by `bulkhead-sniffer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AlertKind {
    /// Unauthorized direct cloud or local LLM inference beacon detected via multi-signal fusion.
    #[serde(rename = "JIT_LLM_BEACON")]
    JitLlmBeacon,
    /// Multi-signal unauthorized LLM inference correlated with post-inference dynamic execution
    /// (`memfd`, `PROT_EXEC`, shell/compiler spawn — `HONESTCUE`/`PROMPTSTEAL`/`PROMPTFLUX`).
    #[serde(rename = "JIT_LLM_EXEC_CHAIN")]
    JitLlmExecChain,
    /// Instant 100%-confidence, 0%-FPR passive `CHeaT` honeytoken read, connect, or exfiltration.
    #[serde(rename = "CHEAT_CANARY_TRIP")]
    CheatCanaryTrip,
    /// Deterministic `ActPlane` Hard Context Split violation (`C != 0 && I_UNTRUSTED` or `I_VIOLATION`).
    #[serde(rename = "ACTPLANE_TAINT_EXFIL")]
    ActPlaneTaintExfil,
}

impl AlertKind {
    /// Map this alert category to its canonical `KillSignal/v1` trigger reason.
    #[must_use]
    pub const fn kill_trigger_reason(self) -> KillTriggerReason {
        match self {
            Self::JitLlmBeacon | Self::JitLlmExecChain => KillTriggerReason::JitLlmExec,
            Self::CheatCanaryTrip => KillTriggerReason::CheatCanary,
            Self::ActPlaneTaintExfil => KillTriggerReason::ActplaneTaintExfil,
        }
    }
}

/// Canonical uppercase wire string for [`KillTriggerReason`] matching `KillSignal/v1`.
#[must_use]
pub const fn kill_trigger_reason_str(reason: KillTriggerReason) -> &'static str {
    match reason {
        KillTriggerReason::AirlockMincut => "AIRLOCK_MINCUT",
        KillTriggerReason::JitLlmExec => "JIT_LLM_EXEC",
        KillTriggerReason::CheatCanary => "CHEAT_CANARY",
        KillTriggerReason::ActplaneTaintExfil => "ACTPLANE_TAINT_EXFIL",
        KillTriggerReason::BackpressureFlood => "BACKPRESSURE_FLOOD",
    }
}

/// Decode confidentiality taint bitmask (`taint_c`) into human/SIEM-readable labels.
#[must_use]
pub fn decode_taint_c_labels(taint_c: u32) -> Vec<&'static str> {
    let mut labels = Vec::new();
    if (taint_c & TAINT_C_PII) != 0 {
        labels.push("TAINT_C_PII");
    }
    if (taint_c & TAINT_C_IAM_CREDS) != 0 {
        labels.push("TAINT_C_IAM_CREDS");
    }
    if (taint_c & TAINT_C_KMS_KEYS) != 0 {
        labels.push("TAINT_C_KMS_KEYS");
    }
    if (taint_c & TAINT_C_PROD_DB) != 0 {
        labels.push("TAINT_C_PROD_DB");
    }
    if (taint_c & TAINT_C_SSH_KEYS) != 0 {
        labels.push("TAINT_C_SSH_KEYS");
    }
    if (taint_c & TAINT_C_FIN_LEDGER) != 0 {
        labels.push("TAINT_C_FIN_LEDGER");
    }
    if (taint_c & TAINT_C_PROPRIETARY_SRC) != 0 {
        labels.push("TAINT_C_PROPRIETARY_SRC");
    }
    if (taint_c & TAINT_C_HEALTH_PHI) != 0 {
        labels.push("TAINT_C_HEALTH_PHI");
    }
    let known_mask = TAINT_C_PII
        | TAINT_C_IAM_CREDS
        | TAINT_C_KMS_KEYS
        | TAINT_C_PROD_DB
        | TAINT_C_SSH_KEYS
        | TAINT_C_FIN_LEDGER
        | TAINT_C_PROPRIETARY_SRC
        | TAINT_C_HEALTH_PHI;
    if (taint_c & !known_mask) != 0 {
        labels.push("TAINT_C_CUSTOM");
    }
    labels
}

/// Decode integrity lattice taint bitmask (`taint_i`) into human/SIEM-readable labels.
#[must_use]
pub fn decode_taint_i_labels(taint_i: u16) -> Vec<&'static str> {
    let mut labels = Vec::new();
    if (taint_i & TAINT_I_ROOT) != 0 {
        labels.push("TAINT_I_ROOT");
    }
    if (taint_i & TAINT_I_SIGNED) != 0 {
        labels.push("TAINT_I_SIGNED");
    }
    if (taint_i & TAINT_I_INTERNAL_DB) != 0 {
        labels.push("TAINT_I_INTERNAL_DB");
    }
    if (taint_i & TAINT_I_UNTRUSTED) != 0 {
        labels.push("TAINT_I_UNTRUSTED");
    }
    if (taint_i & TAINT_I_VIOLATION) != 0 {
        labels.push("TAINT_I_VIOLATION");
    }
    labels
}

/// Derive a canonical 32-char lowercase hex OpenTelemetry `trace_id`.
///
/// Reuses a valid 32-char lowercase hex `lineage_hex` when available so `CAPLOCK` and
/// `BULKHEAD` findings stitch 1:1 in OTel/SIEM pipelines; otherwise computes a deterministic
/// 128-bit BLAKE3 prefix from node/process/timestamp/alert inputs.
#[must_use]
pub fn derive_trace_id(
    lineage_hex: Option<&str>,
    node_spiffe_id: &str,
    pid_tgid: u64,
    detected_at_ms: u64,
    alert_id: &str,
) -> String {
    if let Some(hex_str) = lineage_hex {
        if hex_str.len() == 32
            && hex_str
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && hex_str.bytes().any(|b| b != b'0')
        {
            return hex_str.to_owned();
        }
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"bulkhead.sniffer.trace_id.v1\0");
    hasher.update(node_spiffe_id.as_bytes());
    hasher.update(&pid_tgid.to_be_bytes());
    hasher.update(&detected_at_ms.to_be_bytes());
    hasher.update(alert_id.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest.as_bytes()[..16])
}

/// Structured, deterministic alert produced by `bulkhead-sniffer` feeding `bulkhead-mincut`
/// and `bulkhead-daemon`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnifferAlert {
    /// Globally unique alert / finding identifier (UUIDv7).
    pub alert_id: String,
    /// Detection timestamp in Unix or monotonic milliseconds.
    pub detected_at_ms: u64,
    /// SPIFFE ID of the reporting `BULKHEAD` node.
    pub node_spiffe_id: String,
    /// High-level alert kind.
    pub kind: AlertKind,
    /// OCSF v1.3.0 severity level.
    pub severity: OcsfSeverityId,
    /// Deterministic confidence score in basis points (`0..=10_000`; `10_000` = 100.00%).
    pub confidence_bps: u16,
    /// Canonical `KillSignal/v1` trigger reason for `<50 ms` `CAPLOCK` revocation.
    pub kill_reason: KillTriggerReason,
    /// Subject task identifier (`tgid << 32 | tid`).
    pub pid_tgid: u64,
    /// Causal parent task identifier (`parent_tgid << 32 | parent_tid`).
    pub parent_pid_tgid: u64,
    /// Container/pod cgroup v2 ID.
    pub cgroup_id: u64,
    /// Correlated 64-bit `X-Caplock-Lineage` `epoch_prefix` (`0` if unattributed).
    pub lineage_epoch: u64,
    /// Optional verified 32-char lowercase hex `X-Caplock-Lineage`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_hex: Option<String>,
    /// Joined confidentiality taint bitmask.
    pub taint_c: u32,
    /// Joined integrity lattice taint bitmask.
    pub taint_i: u16,
    /// Executable path or process descriptor if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proc_path: Option<String>,
    /// Target endpoint, file, or sink URI if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sink_uri: Option<String>,
    /// Short deterministic alert title.
    pub title: String,
    /// Detailed human- and machine-readable alert explanation.
    pub summary: String,
    /// Individual fused behavioral/cryptographic signal tags that triggered this alert.
    pub signals: Vec<String>,
    /// Cryptographic digests of supporting evidence artifacts (never raw planted canary secrets).
    #[serde(default)]
    pub evidence_digests: BTreeMap<String, String>,
    /// Ready-to-emit OCSF v1.3.0 `DetectionFinding` / `SecurityFinding` envelope.
    pub ocsf_finding: OcsfSecurityFinding,
}

/// Input parameters for constructing a canonical [`SnifferAlert`] + [`OcsfSecurityFinding`].
#[derive(Debug, Clone)]
pub(crate) struct AlertBuildParams {
    pub detected_at_ms: u64,
    pub node_spiffe_id: String,
    pub kind: AlertKind,
    pub severity: OcsfSeverityId,
    pub confidence_bps: u16,
    pub pid_tgid: u64,
    pub parent_pid_tgid: u64,
    pub cgroup_id: u64,
    pub lineage_epoch: u64,
    pub lineage_hex: Option<String>,
    pub taint_c: u32,
    pub taint_i: u16,
    pub proc_path: Option<String>,
    pub sink_uri: Option<String>,
    pub title: String,
    pub summary: String,
    pub signals: Vec<String>,
    pub evidence_digests: BTreeMap<String, String>,
    pub remediation: String,
}

impl SnifferAlert {
    /// Construct a [`SnifferAlert`] with a synchronized OCSF v1.3.0 [`OcsfSecurityFinding`].
    #[must_use]
    pub(crate) fn build(params: AlertBuildParams) -> Self {
        let alert_id = Uuid::now_v7().to_string();
        let kill_reason = params.kind.kill_trigger_reason();
        let trace_id = derive_trace_id(
            params.lineage_hex.as_deref(),
            &params.node_spiffe_id,
            params.pid_tgid,
            params.detected_at_ms,
            &alert_id,
        );

        let ocsf_finding = OcsfSecurityFinding {
            schema: OCSF_SECURITY_FINDING_SCHEMA_V1.to_owned(),
            ocsf_version: OCSF_VERSION.to_owned(),
            class_uid: OCSF_CLASS_DETECTION_FINDING,
            category_uid: 2,
            activity_id: 1,
            severity_id: params.severity as u8,
            status_id: 1,
            time_ms: params.detected_at_ms,
            finding_uid: alert_id.clone(),
            title: params.title.clone(),
            message: params.summary.clone(),
            node_spiffe_id: params.node_spiffe_id.clone(),
            trace_id,
            lineage_hex: params.lineage_hex.clone(),
            taint_c: params.taint_c,
            taint_i: params.taint_i,
            trigger_reason: Some(kill_trigger_reason_str(kill_reason).to_owned()),
            causal_subgraph: None,
            evidence_digests: params.evidence_digests.clone(),
            remediation: Some(params.remediation),
        };

        Self {
            alert_id,
            detected_at_ms: params.detected_at_ms,
            node_spiffe_id: params.node_spiffe_id,
            kind: params.kind,
            severity: params.severity,
            confidence_bps: params.confidence_bps.min(10_000),
            kill_reason,
            pid_tgid: params.pid_tgid,
            parent_pid_tgid: params.parent_pid_tgid,
            cgroup_id: params.cgroup_id,
            lineage_epoch: params.lineage_epoch,
            lineage_hex: params.lineage_hex,
            taint_c: params.taint_c,
            taint_i: params.taint_i,
            proc_path: params.proc_path,
            sink_uri: params.sink_uri,
            title: params.title,
            summary: params.summary,
            signals: params.signals,
            evidence_digests: params.evidence_digests,
            ocsf_finding,
        }
    }

    /// Extract the Linux process TGID (`pid_tgid >> 32`).
    #[must_use]
    pub const fn tgid(&self) -> u32 {
        (self.pid_tgid >> 32) as u32
    }

    /// Format `lineage_epoch` as the canonical 16-char lowercase hex string.
    #[must_use]
    pub fn epoch_prefix_hex(&self) -> String {
        format!("{:016x}", self.lineage_epoch)
    }

    /// Compute canonical `"sha256:<64-hex>"` digest of the embedded [`OcsfSecurityFinding`].
    pub fn ocsf_sha256(&self) -> Result<String, SnifferError> {
        Ok(self.ocsf_finding.sha256_digest()?)
    }

    /// Build a signed `KillSignal/v1` ready for dispatch over `/run/caplock/control.sock`.
    pub fn to_kill_signal(
        &self,
        target_spiffe_id: impl Into<String>,
        causal_cut_id: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Result<KillSignalV1, SnifferError> {
        let ocsf_sha = self.ocsf_sha256()?;
        let ks = KillSignalV1::new_signed(
            self.node_spiffe_id.clone(),
            self.epoch_prefix_hex(),
            target_spiffe_id,
            causal_cut_id,
            self.kill_reason,
            ocsf_sha,
            self.detected_at_ms,
            signing_key,
        )?;
        Ok(ks)
    }
}
