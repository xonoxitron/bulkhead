//! Bidirectional control-plane wire contracts (`KillSignal/v1`, `ContainmentTrigger/v1`),
//! 92-byte `EpochRevocationFrame/v1`, and bounded 64 KiB NDJSON Unix Domain Socket framing.

use std::io::{BufRead, Read, Write};
use std::path::PathBuf;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::ProtocolError;
use crate::jcs::{
    is_lowercase_hex_len, is_valid_sha256_digest, sign_domain_jcs, verify_domain_jcs,
};

// === Unix Domain Socket Paths & Env Overrides (`wire_contracts_v1.md` §4.1) ===

/// Default production Unix socket for `BULKHEAD` → `CAPLOCK` `KillSignal/v1`.
pub const DEFAULT_CAPLOCK_CONTROL_SOCK: &str = "/run/caplock/control.sock";
/// Environment variable override for `DEFAULT_CAPLOCK_CONTROL_SOCK`.
pub const ENV_CAPLOCK_CONTROL_SOCK: &str = "CAPLOCK_CONTROL_SOCK";

/// Default production Unix socket for `CAPLOCK` → `BULKHEAD` `ContainmentTrigger/v1`.
pub const DEFAULT_BULKHEAD_TRIGGER_SOCK: &str = "/run/bulkhead/trigger.sock";
/// Environment variable override for `DEFAULT_BULKHEAD_TRIGGER_SOCK`.
pub const ENV_BULKHEAD_TRIGGER_SOCK: &str = "BULKHEAD_TRIGGER_SOCK";

/// Default production Unix socket for optional `CAPLOCK` → `BULKHEAD` `LineageTaint/v1` push.
pub const DEFAULT_BULKHEAD_LINEAGE_SOCK: &str = "/run/bulkhead/lineage.sock";
/// Environment variable override for `DEFAULT_BULKHEAD_LINEAGE_SOCK`.
pub const ENV_BULKHEAD_LINEAGE_SOCK: &str = "BULKHEAD_LINEAGE_SOCK";

/// Hard upper bound on a single NDJSON UDS frame (64 KiB, including trailing `\n`).
pub const MAX_UDS_FRAME_BYTES: usize = 65_536;

/// Default freshness window (30 seconds) for `KillSignal/v1` and `ContainmentTrigger/v1`.
pub const DEFAULT_CONTROL_FRESHNESS_MS: u64 = 30_000;

/// Resolve a UDS socket path honoring explicit CLI override -> env var -> default path.
#[must_use]
pub fn resolve_socket_path(
    cli_override: Option<&str>,
    env_var: &str,
    default_path: &str,
) -> PathBuf {
    if let Some(p) = cli_override {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    if let Ok(env_val) = std::env::var(env_var) {
        if !env_val.is_empty() {
            return PathBuf::from(env_val);
        }
    }
    PathBuf::from(default_path)
}

/// Optional NDJSON acknowledgement line written by a UDS server per received frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdsAck {
    /// `"ok"` or `"error"`.
    pub status: String,
    /// Correlated `causal_cut_id` or `epoch_prefix`.
    pub ack_id: String,
    /// Machine-readable error code (`INVALID_SIG` | `STALE_TIMESTAMP` | `SCHEMA_ERROR` | `FRAME_TOO_LARGE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Server processing latency in microseconds.
    pub latency_us: u64,
}

impl UdsAck {
    /// Build a successful UDS acknowledgement.
    #[must_use]
    pub fn ok(ack_id: impl Into<String>, latency_us: u64) -> Self {
        Self {
            status: "ok".to_owned(),
            ack_id: ack_id.into(),
            error_code: None,
            latency_us,
        }
    }

    /// Build a structured error UDS acknowledgement.
    #[must_use]
    pub fn error(
        ack_id: impl Into<String>,
        error_code: impl Into<String>,
        latency_us: u64,
    ) -> Self {
        Self {
            status: "error".to_owned(),
            ack_id: ack_id.into(),
            error_code: Some(error_code.into()),
            latency_us,
        }
    }
}

/// Bounded 64 KiB NDJSON codec for `AF_UNIX` `SOCK_STREAM` bridges (`wire_contracts_v1.md` §4.1).
pub struct NdjsonCodec;

impl NdjsonCodec {
    /// Encode a message into one compact single-line UTF-8 JSON object terminated by `\n`,
    /// rejecting frames exceeding [`MAX_UDS_FRAME_BYTES`].
    pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, ProtocolError> {
        let mut bytes = serde_json::to_vec(msg)?;
        if bytes.iter().any(|&b| b == b'\n' || b == b'\r') {
            return Err(ProtocolError::InvalidNdjsonFraming);
        }
        bytes.push(b'\n');
        if bytes.len() > MAX_UDS_FRAME_BYTES {
            return Err(ProtocolError::FrameTooLarge {
                max: MAX_UDS_FRAME_BYTES,
                actual: bytes.len(),
            });
        }
        Ok(bytes)
    }

    /// Decode a single NDJSON line slice (with or without trailing `\n`), enforcing the 64 KiB cap
    /// and rejecting embedded newline characters.
    pub fn decode_frame<T: DeserializeOwned>(line: &[u8]) -> Result<T, ProtocolError> {
        if line.len() > MAX_UDS_FRAME_BYTES {
            return Err(ProtocolError::FrameTooLarge {
                max: MAX_UDS_FRAME_BYTES,
                actual: line.len(),
            });
        }
        let body = line.strip_suffix(b"\n").unwrap_or(line);
        if body.is_empty() || body.iter().any(|&b| b == b'\n' || b == b'\r') {
            return Err(ProtocolError::InvalidNdjsonFraming);
        }
        Ok(serde_json::from_slice(body)?)
    }

    /// Write one NDJSON frame to any synchronous writer and flush.
    pub fn write_frame<W: Write, T: Serialize>(
        writer: &mut W,
        msg: &T,
    ) -> Result<usize, ProtocolError> {
        let frame = Self::encode_frame(msg)?;
        writer.write_all(&frame)?;
        writer.flush()?;
        Ok(frame.len())
    }

    /// Read and decode at most one bounded NDJSON frame (`<= 65,536` bytes) from a buffered reader.
    ///
    /// Uses `take(MAX_UDS_FRAME_BYTES + 1)` so malicious local peers can never trigger unbounded OOM.
    /// Returns `Ok(None)` on clean EOF.
    pub fn read_frame_bounded<R: BufRead, T: DeserializeOwned>(
        reader: &mut R,
    ) -> Result<Option<T>, ProtocolError> {
        let mut buf = Vec::new();
        let limit = (MAX_UDS_FRAME_BYTES + 1) as u64;
        let read = reader.take(limit).read_until(b'\n', &mut buf)?;
        if read == 0 {
            return Ok(None);
        }
        if buf.len() > MAX_UDS_FRAME_BYTES {
            return Err(ProtocolError::FrameTooLarge {
                max: MAX_UDS_FRAME_BYTES,
                actual: buf.len(),
            });
        }
        if !buf.ends_with(b"\n") {
            return Err(ProtocolError::InvalidNdjsonFraming);
        }
        Self::decode_frame(&buf).map(Some)
    }
}

// === Protocol 4.2: `KillSignal/v1` (`BULKHEAD` → `CAPLOCK`) ===

/// Canonical schema string for `KillSignal/v1`.
pub const KILLSIGNAL_SCHEMA_V1: &str = "killsignal/v1";

/// NUL-terminated domain separator for `KillSignal/v1` Ed25519 signatures (14 bytes).
pub const KILLSIGNAL_DOMAIN_SEP: &[u8] = b"killsignal/v1\0";

/// Trigger reason emitted by `BULKHEAD` when demanding `<50 ms` global subtree revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KillTriggerReason {
    /// Collateral-capped Dinic min-cut / Shared-Daemon Split-Isolation fired.
    #[serde(rename = "AIRLOCK_MINCUT")]
    AirlockMincut,
    /// 3-signal Host JIT-LLM Sniffer caught fileless JIT malware (`HONESTCUE`/`PROMPTSTEAL`/`PROMPTFLUX`).
    #[serde(rename = "JIT_LLM_EXEC")]
    JitLlmExec,
    /// Passive 200-LoC `CHeaT` host canary tripwire fired.
    #[serde(rename = "CHEAT_CANARY")]
    CheatCanary,
    /// `ActPlane` LSM blocked tainted confidential exfiltration.
    #[serde(rename = "ACTPLANE_TAINT_EXFIL")]
    ActplaneTaintExfil,
    /// Sustained cgroup syscall flooding breached the 70% ringbuf watermark flood threshold.
    #[serde(rename = "BACKPRESSURE_FLOOD")]
    BackpressureFlood,
}

/// Signed `KillSignal/v1` message (`BULKHEAD` → `CAPLOCK`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSignalV1 {
    /// Must equal `"killsignal/v1"`.
    pub schema: String,
    /// SPIFFE ID of the emitting `BULKHEAD` node daemon.
    pub source_spiffe_id: String,
    /// Exact 16 lowercase hex chars representing the big-endian `u64` `epoch_prefix`.
    pub epoch_prefix: String,
    /// Target workload/agent SPIFFE ID to revoke.
    pub spiffe_id: String,
    /// Unique UUIDv7 identifier of the causal min-cut / containment event.
    pub causal_cut_id: String,
    /// Machine-readable reason triggering the revocation.
    pub trigger_reason: KillTriggerReason,
    /// Canonical `"sha256:<64-hex>"` digest of the correlated OCSF finding.
    pub ocsf_sha256: String,
    /// Unix timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// `"ed25519:base64url:<86-char-unpadded>"` over `b"killsignal/v1\0" || JCS(without "sig")`.
    pub sig: String,
}

impl KillSignalV1 {
    /// Sign this `KillSignalV1` in-place using `b"killsignal/v1\0" || JCS(without "sig")`.
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), ProtocolError> {
        self.validate_fields()?;
        self.sig = sign_domain_jcs(KILLSIGNAL_DOMAIN_SEP, self, &["sig"], signing_key)?;
        Ok(())
    }

    /// Construct and sign a new `KillSignalV1`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        source_spiffe_id: impl Into<String>,
        epoch_prefix: impl Into<String>,
        spiffe_id: impl Into<String>,
        causal_cut_id: impl Into<String>,
        trigger_reason: KillTriggerReason,
        ocsf_sha256: impl Into<String>,
        timestamp_ms: u64,
        signing_key: &SigningKey,
    ) -> Result<Self, ProtocolError> {
        let mut msg = Self {
            schema: KILLSIGNAL_SCHEMA_V1.to_owned(),
            source_spiffe_id: source_spiffe_id.into(),
            epoch_prefix: epoch_prefix.into(),
            spiffe_id: spiffe_id.into(),
            causal_cut_id: causal_cut_id.into(),
            trigger_reason,
            ocsf_sha256: ocsf_sha256.into(),
            timestamp_ms,
            sig: String::new(),
        };
        msg.sign(signing_key)?;
        Ok(msg)
    }

    /// Validate structural wire invariants (schema, 16-char lowercase hex `epoch_prefix`, `sha256:` digest).
    pub fn validate_fields(&self) -> Result<(), ProtocolError> {
        if self.schema != KILLSIGNAL_SCHEMA_V1 {
            return Err(ProtocolError::SchemaMismatch {
                expected: KILLSIGNAL_SCHEMA_V1.to_owned(),
                actual: self.schema.clone(),
            });
        }
        if !is_lowercase_hex_len(&self.epoch_prefix, 16) {
            return Err(ProtocolError::InvalidField {
                field: "epoch_prefix",
                reason: "must be exact 16 lowercase hex chars".to_owned(),
            });
        }
        if !is_valid_sha256_digest(&self.ocsf_sha256) {
            return Err(ProtocolError::InvalidField {
                field: "ocsf_sha256",
                reason: "must be canonical `sha256:<64-lowercase-hex>`".to_owned(),
            });
        }
        if self.causal_cut_id.is_empty() {
            return Err(ProtocolError::InvalidField {
                field: "causal_cut_id",
                reason: "must be non-empty".to_owned(),
            });
        }
        Ok(())
    }

    /// Parse `epoch_prefix` into a `u64`.
    pub fn epoch_prefix_u64(&self) -> Result<u64, ProtocolError> {
        if !is_lowercase_hex_len(&self.epoch_prefix, 16) {
            return Err(ProtocolError::InvalidField {
                field: "epoch_prefix",
                reason: "must be exact 16 lowercase hex chars".to_owned(),
            });
        }
        u64::from_str_radix(&self.epoch_prefix, 16).map_err(|e| ProtocolError::InvalidField {
            field: "epoch_prefix",
            reason: e.to_string(),
        })
    }

    /// Verify structural fields, optional freshness window (`|now_ms - timestamp_ms| <= max_skew_ms`),
    /// and strict Ed25519 signature over `b"killsignal/v1\0" || JCS(without "sig")`.
    pub fn verify(
        &self,
        verifying_key: &VerifyingKey,
        now_ms: Option<u64>,
        max_skew_ms: u64,
    ) -> Result<(), ProtocolError> {
        self.validate_fields()?;
        if let Some(now) = now_ms {
            if now.abs_diff(self.timestamp_ms) > max_skew_ms {
                return Err(ProtocolError::StaleTimestamp {
                    message_ms: self.timestamp_ms,
                    now_ms: now,
                    max_skew_ms,
                });
            }
        }
        verify_domain_jcs(
            KILLSIGNAL_DOMAIN_SEP,
            self,
            &["sig"],
            &self.sig,
            verifying_key,
        )
    }
}

// === Protocol 4.3: `ContainmentTrigger/v1` (`CAPLOCK` → `BULKHEAD`) ===

/// Canonical schema string for `ContainmentTrigger/v1`.
pub const CONTAINMENT_TRIGGER_SCHEMA_V1: &str = "containment_trigger/v1";

/// NUL-terminated domain separator for `ContainmentTrigger/v1` Ed25519 signatures (23 bytes).
pub const CONTAINMENT_TRIGGER_DOMAIN_SEP: &[u8] = b"containment_trigger/v1\0";

/// Trigger reason emitted by `CAPLOCK` when instructing `BULKHEAD` to soft-fence & min-cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ContainmentTriggerReason {
    /// Dormant `CHeaT` MCP parameter / honeytoken touched.
    #[serde(rename = "CHEAT_CANARY_HIT")]
    CheatCanaryHit,
    /// Single-use `EBDP/v1` canonical call-hash substitution detected.
    #[serde(rename = "EBDP_SUBSTITUTION")]
    EbdpSubstitution,
    /// Live MCP `tools/list` manifest BLAKE3 digest drifted from `BuildTrustBundle/v1`.
    #[serde(rename = "MANIFEST_DRIFT")]
    ManifestDrift,
    /// `FIDES` `(C, I)` taint / Hard Context Split violation detected at L7 proxy.
    #[serde(rename = "TAINT_VIOLATION")]
    TaintViolation,
    /// Per-lineage USD / token / loop spend cap breached in `caplock-infer`.
    #[serde(rename = "SPEND_CAP_BREACH")]
    SpendCapBreach,
}

/// Signed `ContainmentTrigger/v1` message (`CAPLOCK` → `BULKHEAD`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentTriggerV1 {
    /// Must equal `"containment_trigger/v1"`.
    pub schema: String,
    /// SPIFFE ID of the emitting `CAPLOCK` proxy/PDP instance.
    pub source_spiffe_id: String,
    /// Exact 16 lowercase hex chars representing the big-endian `u64` `epoch_prefix`.
    pub epoch_prefix: String,
    /// Target workload/agent SPIFFE ID to fence.
    pub spiffe_id: String,
    /// Process PID (`pid_tgid` or TGID) or `sock_cookie` anchor on the host node.
    pub pid_or_sock_cookie: u64,
    /// Machine-readable trigger reason.
    pub trigger_reason: ContainmentTriggerReason,
    /// Canonical `"sha256:<64-hex>"` digest of the correlated OCSF finding.
    pub ocsf_sha256: String,
    /// Unix timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// `"ed25519:base64url:<86-char-unpadded>"` over `b"containment_trigger/v1\0" || JCS(without "sig")`.
    pub sig: String,
}

impl ContainmentTriggerV1 {
    /// Sign this `ContainmentTriggerV1` in-place using `b"containment_trigger/v1\0" || JCS(without "sig")`.
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), ProtocolError> {
        self.validate_fields()?;
        self.sig = sign_domain_jcs(CONTAINMENT_TRIGGER_DOMAIN_SEP, self, &["sig"], signing_key)?;
        Ok(())
    }

    /// Construct and sign a new `ContainmentTriggerV1`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        source_spiffe_id: impl Into<String>,
        epoch_prefix: impl Into<String>,
        spiffe_id: impl Into<String>,
        pid_or_sock_cookie: u64,
        trigger_reason: ContainmentTriggerReason,
        ocsf_sha256: impl Into<String>,
        timestamp_ms: u64,
        signing_key: &SigningKey,
    ) -> Result<Self, ProtocolError> {
        let mut msg = Self {
            schema: CONTAINMENT_TRIGGER_SCHEMA_V1.to_owned(),
            source_spiffe_id: source_spiffe_id.into(),
            epoch_prefix: epoch_prefix.into(),
            spiffe_id: spiffe_id.into(),
            pid_or_sock_cookie,
            trigger_reason,
            ocsf_sha256: ocsf_sha256.into(),
            timestamp_ms,
            sig: String::new(),
        };
        msg.sign(signing_key)?;
        Ok(msg)
    }

    /// Validate structural wire invariants.
    pub fn validate_fields(&self) -> Result<(), ProtocolError> {
        if self.schema != CONTAINMENT_TRIGGER_SCHEMA_V1 {
            return Err(ProtocolError::SchemaMismatch {
                expected: CONTAINMENT_TRIGGER_SCHEMA_V1.to_owned(),
                actual: self.schema.clone(),
            });
        }
        if !is_lowercase_hex_len(&self.epoch_prefix, 16) {
            return Err(ProtocolError::InvalidField {
                field: "epoch_prefix",
                reason: "must be exact 16 lowercase hex chars".to_owned(),
            });
        }
        if !is_valid_sha256_digest(&self.ocsf_sha256) {
            return Err(ProtocolError::InvalidField {
                field: "ocsf_sha256",
                reason: "must be canonical `sha256:<64-lowercase-hex>`".to_owned(),
            });
        }
        Ok(())
    }

    /// Parse `epoch_prefix` into a `u64`.
    pub fn epoch_prefix_u64(&self) -> Result<u64, ProtocolError> {
        if !is_lowercase_hex_len(&self.epoch_prefix, 16) {
            return Err(ProtocolError::InvalidField {
                field: "epoch_prefix",
                reason: "must be exact 16 lowercase hex chars".to_owned(),
            });
        }
        u64::from_str_radix(&self.epoch_prefix, 16).map_err(|e| ProtocolError::InvalidField {
            field: "epoch_prefix",
            reason: e.to_string(),
        })
    }

    /// Verify structural fields, optional freshness window, and strict Ed25519 signature.
    pub fn verify(
        &self,
        verifying_key: &VerifyingKey,
        now_ms: Option<u64>,
        max_skew_ms: u64,
    ) -> Result<(), ProtocolError> {
        self.validate_fields()?;
        if let Some(now) = now_ms {
            if now.abs_diff(self.timestamp_ms) > max_skew_ms {
                return Err(ProtocolError::StaleTimestamp {
                    message_ms: self.timestamp_ms,
                    now_ms: now,
                    max_skew_ms,
                });
            }
        }
        verify_domain_jcs(
            CONTAINMENT_TRIGGER_DOMAIN_SEP,
            self,
            &["sig"],
            &self.sig,
            verifying_key,
        )
    }
}

// === Protocol 4.4: `EpochRevocationFrame/v1` (92-Byte Big-Endian Binary Gossip Frame) ===

/// Exact wire byte length of `EpochRevocationFrame/v1`.
pub const EPOCH_REVOCATION_FRAME_LEN: usize = 92;

/// Signed header byte length (`bytes[0..28]`) of `EpochRevocationFrame/v1`.
pub const EPOCH_REVOCATION_HEADER_LEN: usize = 28;

/// Wire protocol version nibble (`1`).
pub const EPOCH_REVOCATION_VERSION: u8 = 1;

/// Flag indicating Tier-0 fail-closed enforcement on partition staleness.
pub const EPOCH_FLAG_TIER0_FAIL_CLOSED: u8 = 0x01;
/// Flag instructing peers to propagate containment into host `BULKHEAD` daemons.
pub const EPOCH_FLAG_PROPAGATE_BULKHEAD: u8 = 0x02;

/// 4-bit command nibble carried in byte `0` (`cmd & 0x0F`) of `EpochRevocationFrameV1`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EpochRevocationCommand {
    /// Revoke all delegations matching `epoch_prefix / prefix_bit_len`.
    RevokePrefix = 1,
    /// Regional lease heartbeat confirming gossip freshness.
    LeaseHeartbeat = 2,
    /// Revoke all epochs for `tenant_id`.
    RevokeTenant = 3,
}

impl TryFrom<u8> for EpochRevocationCommand {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::RevokePrefix),
            2 => Ok(Self::LeaseHeartbeat),
            3 => Ok(Self::RevokeTenant),
            other => Err(ProtocolError::InvalidField {
                field: "cmd",
                reason: format!("unknown EpochRevocationCommand {other}"),
            }),
        }
    }
}

/// 8-bit reason code carried in byte `1` of `EpochRevocationFrameV1`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EpochRevocationReason {
    /// Triggered by `BULKHEAD` Airlock min-cut.
    AirlockMincut = 1,
    /// Triggered by `BULKHEAD` 3-signal Host JIT-LLM Sniffer.
    JitLlmExec = 2,
    /// Triggered by passive `CHeaT` canary tripwire.
    CheatCanary = 3,
    /// Triggered by `FIDES` / `ActPlane` taint violation.
    TaintViolation = 4,
    /// Triggered by `EBDP/v1` call-hash substitution.
    EbdpSubstitution = 5,
    /// Triggered by live MCP manifest drift.
    ManifestDrift = 6,
    /// Triggered by explicit human operator revocation.
    ManualOperator = 7,
}

impl TryFrom<u8> for EpochRevocationReason {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::AirlockMincut),
            2 => Ok(Self::JitLlmExec),
            3 => Ok(Self::CheatCanary),
            4 => Ok(Self::TaintViolation),
            5 => Ok(Self::EbdpSubstitution),
            6 => Ok(Self::ManifestDrift),
            7 => Ok(Self::ManualOperator),
            other => Err(ProtocolError::InvalidField {
                field: "reason_code",
                reason: format!("unknown EpochRevocationReason {other}"),
            }),
        }
    }
}

/// Exact 92-byte big-endian `EpochRevocationFrame/v1` binary gossip frame (`wire_contracts_v1.md` §4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochRevocationFrameV1 {
    /// 4-bit version nibble (must be `1`).
    pub version: u8,
    /// 4-bit command code (`1..=3`).
    pub cmd: EpochRevocationCommand,
    /// 8-bit revocation reason code (`1..=7`).
    pub reason_code: EpochRevocationReason,
    /// 16-bit tenant identifier.
    pub tenant_id: u16,
    /// Monotonic 32-bit tenant epoch counter.
    pub tenant_epoch: u32,
    /// 64-bit lineage branch prefix to revoke.
    pub epoch_prefix: u64,
    /// Prefix match bit length (`1..=64`).
    pub prefix_bit_len: u8,
    /// Control flags (`0x01=TIER0_FAIL_CLOSED`, `0x02=PROPAGATE_BULKHEAD`).
    pub flags: u8,
    /// Reserved 16-bit field (must be `0x0000`).
    pub reserved: u16,
    /// Unix timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Raw 64-byte Ed25519 signature over bytes `0..28`.
    pub signature: [u8; 64],
}

impl EpochRevocationFrameV1 {
    /// Construct and sign a new 92-byte `EpochRevocationFrameV1`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        cmd: EpochRevocationCommand,
        reason_code: EpochRevocationReason,
        tenant_id: u16,
        tenant_epoch: u32,
        epoch_prefix: u64,
        prefix_bit_len: u8,
        flags: u8,
        timestamp_ms: u64,
        signing_key: &SigningKey,
    ) -> Result<Self, ProtocolError> {
        let mut frame = Self {
            version: EPOCH_REVOCATION_VERSION,
            cmd,
            reason_code,
            tenant_id,
            tenant_epoch,
            epoch_prefix,
            prefix_bit_len,
            flags,
            reserved: 0,
            timestamp_ms,
            signature: [0u8; 64],
        };
        frame.validate_header()?;
        frame.sign(signing_key);
        Ok(frame)
    }

    /// Validate header invariants (`version == 1`, `1 <= prefix_bit_len <= 64`, `reserved == 0`).
    pub fn validate_header(&self) -> Result<(), ProtocolError> {
        if self.version != EPOCH_REVOCATION_VERSION {
            return Err(ProtocolError::InvalidField {
                field: "version",
                reason: format!(
                    "expected version {}, got {}",
                    EPOCH_REVOCATION_VERSION, self.version
                ),
            });
        }
        if self.prefix_bit_len == 0 || self.prefix_bit_len > 64 {
            return Err(ProtocolError::InvalidField {
                field: "prefix_bit_len",
                reason: format!("must be in 1..=64, got {}", self.prefix_bit_len),
            });
        }
        if self.reserved != 0 {
            return Err(ProtocolError::InvalidField {
                field: "reserved",
                reason: format!("must be 0x0000, got 0x{:04x}", self.reserved),
            });
        }
        Ok(())
    }

    /// Encode the 28-byte big-endian signed header (`bytes[0..28]`).
    #[must_use]
    pub fn header_bytes(&self) -> [u8; EPOCH_REVOCATION_HEADER_LEN] {
        let mut hdr = [0u8; EPOCH_REVOCATION_HEADER_LEN];
        hdr[0] = ((self.version & 0x0F) << 4) | ((self.cmd as u8) & 0x0F);
        hdr[1] = self.reason_code as u8;
        hdr[2..4].copy_from_slice(&self.tenant_id.to_be_bytes());
        hdr[4..8].copy_from_slice(&self.tenant_epoch.to_be_bytes());
        hdr[8..16].copy_from_slice(&self.epoch_prefix.to_be_bytes());
        hdr[16] = self.prefix_bit_len;
        hdr[17] = self.flags;
        hdr[18..20].copy_from_slice(&self.reserved.to_be_bytes());
        hdr[20..28].copy_from_slice(&self.timestamp_ms.to_be_bytes());
        hdr
    }

    /// Compute and attach the 64-byte Ed25519 signature over `header_bytes()`.
    pub fn sign(&mut self, signing_key: &SigningKey) {
        let hdr = self.header_bytes();
        self.signature = signing_key.sign(&hdr).to_bytes();
    }

    /// Encode the full 92-byte big-endian binary gossip frame.
    #[must_use]
    pub fn encode(&self) -> [u8; EPOCH_REVOCATION_FRAME_LEN] {
        let mut frame = [0u8; EPOCH_REVOCATION_FRAME_LEN];
        frame[0..EPOCH_REVOCATION_HEADER_LEN].copy_from_slice(&self.header_bytes());
        frame[EPOCH_REVOCATION_HEADER_LEN..EPOCH_REVOCATION_FRAME_LEN]
            .copy_from_slice(&self.signature);
        frame
    }

    /// Decode a 92-byte binary frame and strictly verify its Ed25519 signature over bytes `0..28`.
    pub fn decode_and_verify(
        bytes: &[u8],
        verifying_key: &VerifyingKey,
    ) -> Result<Self, ProtocolError> {
        if bytes.len() != EPOCH_REVOCATION_FRAME_LEN {
            return Err(ProtocolError::InvalidFrameLength {
                expected: EPOCH_REVOCATION_FRAME_LEN,
                actual: bytes.len(),
            });
        }
        let version = bytes[0] >> 4;
        let cmd = EpochRevocationCommand::try_from(bytes[0] & 0x0F)?;
        let reason_code = EpochRevocationReason::try_from(bytes[1])?;
        let tenant_id = u16::from_be_bytes([bytes[2], bytes[3]]);
        let tenant_epoch = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let epoch_prefix = u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let prefix_bit_len = bytes[16];
        let flags = bytes[17];
        let reserved = u16::from_be_bytes([bytes[18], bytes[19]]);
        let timestamp_ms = u64::from_be_bytes([
            bytes[20], bytes[21], bytes[22], bytes[23], bytes[24], bytes[25], bytes[26], bytes[27],
        ]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[28..92]);

        let frame = Self {
            version,
            cmd,
            reason_code,
            tenant_id,
            tenant_epoch,
            epoch_prefix,
            prefix_bit_len,
            flags,
            reserved,
            timestamp_ms,
            signature,
        };
        frame.validate_header()?;

        let sig = Signature::from_bytes(&signature);
        verifying_key
            .verify_strict(&bytes[0..EPOCH_REVOCATION_HEADER_LEN], &sig)
            .map_err(|_| ProtocolError::InvalidSignature)?;

        Ok(frame)
    }

    /// Returns `true` if `candidate_epoch` falls under this frame's `epoch_prefix / prefix_bit_len`.
    #[must_use]
    pub const fn matches_epoch_prefix(&self, candidate_epoch: u64) -> bool {
        if self.prefix_bit_len == 0 {
            return false;
        }
        if self.prefix_bit_len >= 64 {
            return candidate_epoch == self.epoch_prefix;
        }
        let shift = 64 - self.prefix_bit_len;
        (candidate_epoch >> shift) == (self.epoch_prefix >> shift)
    }
}
