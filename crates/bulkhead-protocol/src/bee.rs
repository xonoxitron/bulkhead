//! Post-disclosure `.bee` OCI shield manifest (`application/vnd.bulkhead.bee.v1+tar`).
//!
//! Enforces ALL non-negotiable post-disclosure architectural guardrails from `wire_contracts_v1.md` §4.6:
//! 1. Valid public `CVE-YYYY-NNNN+` identifier (zero-day broadcast is strictly forbidden)
//! 2. Non-empty valid ISO-8601 `YYYY-MM-DD` `disclosure_date` (and non-future when `now_unix_sec` supplied)
//! 3. Strict hard TTL ceiling: `1 <= ttl_days <= 14` and `0 < (expires_at - issued_at) <= 14 * 86_400`
//! 4. `shadow_gate_policy.max_benign_divergence_pct == 0.0` (0.00% benign regression)
//! 5. `0.0 < shadow_gate_policy.max_cpu_overhead_pct <= 5.0` (<5% node SLA)
//! 6. `1 <= shadow_gate_policy.watchdog_detach_ms <= 10` (<10 ms authenticated-cohort watchdog)
//! 7. Ed25519 `verify_strict` signature over `b"bulkhead.bee.manifest/v1\0" || JCS(without "sig")`

use chrono::{DateTime, NaiveDate};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::ProtocolError;
use crate::jcs::{is_valid_blake3_digest, sign_domain_jcs, verify_domain_jcs};

/// OCI media type for post-disclosure `.bee` shield capsules.
pub const BEE_MEDIA_TYPE_V1: &str = "application/vnd.bulkhead.bee.v1+tar";

/// Canonical schema string for `.bee` shield manifests.
pub const BEE_MANIFEST_SCHEMA_V1: &str = "bulkhead.bee.manifest/v1";

/// NUL-terminated domain separator for `.bee` shield manifest signatures (25 bytes).
pub const BEE_MANIFEST_DOMAIN_SEP: &[u8] = b"bulkhead.bee.manifest/v1\0";

/// Strict hard upper bound on `.bee` shield lifetime in days (`14` days).
pub const BEE_MAX_TTL_DAYS: u8 = 14;

/// Strict hard upper bound on `.bee` shield lifetime in seconds (`14 * 86_400`).
pub const BEE_MAX_TTL_SECS: u64 = (BEE_MAX_TTL_DAYS as u64) * 86_400;

/// Maximum permitted CPU overhead for any `.bee` shield (`5.0%`).
pub const BEE_MAX_CPU_OVERHEAD_PCT: f64 = 5.0;

/// Maximum permitted autonomous local watchdog detachment latency (`10 ms`).
pub const BEE_MAX_WATCHDOG_DETACH_MS: u32 = 10;

/// Supported enforcement backends for post-disclosure `.bee` shields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BeeBackend {
    /// Static parameterized Linux eBPF LSM template.
    #[serde(rename = "EBPF_LSM")]
    EbpfLsm,
    /// Static parameterized Linux eBPF XDP filter template.
    #[serde(rename = "EBPF_XDP")]
    EbpfXdp,
    /// Envoy Proxy-Wasm filter for non-Linux / edge / appliance shielding.
    #[serde(rename = "ENVOY_WASM")]
    EnvoyWasm,
    /// JVM instrumentation agent adapter.
    #[serde(rename = "JVM_AGENT")]
    JvmAgent,
    /// Python PEP-669 low-impact monitoring hook.
    #[serde(rename = "PYTHON_PEP669")]
    PythonPep669,
}

/// Mandatory authenticated-cohort shadow replay and `<10 ms` local watchdog policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BeeShadowPolicy {
    /// Minimum baseline samples from authenticated internal SPIFFE cohorts before promotion.
    pub min_auth_cohort_samples: u32,
    /// Maximum allowed benign divergence percentage (MUST equal `0.0`).
    pub max_benign_divergence_pct: f64,
    /// Maximum allowed CPU overhead percentage (MUST be `> 0.0` and `<= 5.0`).
    pub max_cpu_overhead_pct: f64,
    /// Maximum local autonomous watchdog detachment latency in ms (MUST be `1..=10`).
    pub watchdog_detach_ms: u32,
}

/// Signed post-disclosure `.bee` OCI shield manifest (`wire_contracts_v1.md` §4.6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BeeShieldManifest {
    /// Must equal [`BEE_MANIFEST_SCHEMA_V1`].
    pub schema: String,
    /// Unique shield identifier (e.g., `bee-cve-2026-41022-openssl-v1`).
    pub shield_id: String,
    /// Mandatory public CVE identifier (`CVE-YYYY-NNNN+`).
    pub cve_id: String,
    /// True if listed in the CISA Known Exploited Vulnerabilities catalog.
    pub kev_catalog_entry: bool,
    /// Public advisory disclosure date in ISO-8601 `YYYY-MM-DD`.
    pub disclosure_date: String,
    /// Target package URL (e.g., `pkg:deb/debian/openssl@3.0.11`).
    pub target_purl: String,
    /// Vulnerable target symbols guarded by this shield.
    pub target_symbols: Vec<String>,
    /// Optional target ELF `NT_GNU_BUILD_ID` hex list.
    #[serde(default)]
    pub target_elf_build_ids: Vec<String>,
    /// Runtime enforcement backend.
    pub enforcement_backend: BeeBackend,
    /// Artifact path inside the `.bee` tar capsule (e.g., `shield.bpf.o`).
    pub artifact_path: String,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of the shield artifact.
    pub artifact_blake3: String,
    /// Human-readable deterministic predicate summary.
    pub predicate_summary: String,
    /// Expected security-denial status codes excluded from watchdog SLA counters (RT-5).
    #[serde(default)]
    pub expected_deny_status_codes: Vec<u16>,
    /// Mandatory shadow replay & `<10 ms` watchdog policy.
    pub shadow_gate_policy: BeeShadowPolicy,
    /// Issuance Unix timestamp (seconds).
    pub issued_at: u64,
    /// Hard expiration Unix timestamp (seconds).
    pub expires_at: u64,
    /// Declared shield TTL in days (`1..=14`).
    pub ttl_days: u8,
    /// Publisher identity URI.
    pub publisher_id: String,
    /// `"ed25519:base64url:<86-char-unpadded>"` over `b"bulkhead.bee.manifest/v1\0" || JCS(without "sig")`.
    pub sig: String,
}

/// Deterministic, zero-panic validator for public CVE identifiers (`CVE-YYYY-NNNN+`).
#[must_use]
fn is_valid_public_cve_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, seq)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && seq.len() >= 4
        && seq.bytes().all(|b| b.is_ascii_digit())
}

impl BeeShieldManifest {
    /// Strictly enforce all post-disclosure `.bee` architectural guardrails.
    ///
    /// When `now_unix_sec` is `Some(now)`, also rejects manifests with a future `disclosure_date`
    /// or that are already expired (`now > expires_at`).
    pub fn validate_policy(&self, now_unix_sec: Option<u64>) -> Result<(), ProtocolError> {
        if self.schema != BEE_MANIFEST_SCHEMA_V1 {
            return Err(ProtocolError::SchemaMismatch {
                expected: BEE_MANIFEST_SCHEMA_V1.to_owned(),
                actual: self.schema.clone(),
            });
        }
        if self.shield_id.trim().is_empty() {
            return Err(ProtocolError::BeePolicyViolation(
                "shield_id must be non-empty".to_owned(),
            ));
        }
        if !is_valid_public_cve_id(&self.cve_id) {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "invalid or non-public CVE identifier `{}` (must match CVE-YYYY-NNNN+; zero-day shields are forbidden)",
                self.cve_id
            )));
        }
        if self.disclosure_date.trim().is_empty() {
            return Err(ProtocolError::BeePolicyViolation(
                "disclosure_date must be a non-empty ISO-8601 YYYY-MM-DD date".to_owned(),
            ));
        }
        let parsed_disclosure = NaiveDate::parse_from_str(&self.disclosure_date, "%Y-%m-%d")
            .map_err(|_| {
                ProtocolError::BeePolicyViolation(format!(
                    "disclosure_date `{}` is not a valid ISO-8601 YYYY-MM-DD date",
                    self.disclosure_date
                ))
            })?;

        if let Some(now) = now_unix_sec {
            let now_i64 = i64::try_from(now).map_err(|_| {
                ProtocolError::BeePolicyViolation("now_unix_sec exceeds i64 range".to_owned())
            })?;
            let today = DateTime::from_timestamp(now_i64, 0)
                .ok_or_else(|| {
                    ProtocolError::BeePolicyViolation("invalid now_unix_sec timestamp".to_owned())
                })?
                .date_naive();
            if parsed_disclosure > today {
                return Err(ProtocolError::BeePolicyViolation(format!(
                    "disclosure_date `{parsed_disclosure}` is in the future relative to `{today}` (zero-day shields are forbidden)"
                )));
            }
            if now > self.expires_at {
                return Err(ProtocolError::BeePolicyViolation(format!(
                    "shield expired at {}, current time is {now}",
                    self.expires_at
                )));
            }
        }

        if self.ttl_days == 0 || self.ttl_days > BEE_MAX_TTL_DAYS {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "ttl_days={} violates strict post-disclosure bound 1..={BEE_MAX_TTL_DAYS}",
                self.ttl_days
            )));
        }
        if self.expires_at <= self.issued_at {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "expires_at ({}) must be strictly greater than issued_at ({})",
                self.expires_at, self.issued_at
            )));
        }
        let lifetime_secs = self.expires_at - self.issued_at;
        if lifetime_secs > BEE_MAX_TTL_SECS {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "expires_at - issued_at ({lifetime_secs}s) exceeds hard 14-day ceiling ({BEE_MAX_TTL_SECS}s)"
            )));
        }
        let declared_ttl_secs = u64::from(self.ttl_days) * 86_400;
        if lifetime_secs > declared_ttl_secs {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "expires_at - issued_at ({lifetime_secs}s) exceeds declared ttl_days ({}d = {declared_ttl_secs}s)",
                self.ttl_days
            )));
        }

        let sp = &self.shadow_gate_policy;
        if !sp.max_benign_divergence_pct.is_finite() || sp.max_benign_divergence_pct != 0.0 {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "shadow_gate_policy.max_benign_divergence_pct must be exactly 0.0, got {}",
                sp.max_benign_divergence_pct
            )));
        }
        if !sp.max_cpu_overhead_pct.is_finite()
            || sp.max_cpu_overhead_pct <= 0.0
            || sp.max_cpu_overhead_pct > BEE_MAX_CPU_OVERHEAD_PCT
        {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "shadow_gate_policy.max_cpu_overhead_pct must be in (0.0, {BEE_MAX_CPU_OVERHEAD_PCT}], got {}",
                sp.max_cpu_overhead_pct
            )));
        }
        if sp.watchdog_detach_ms == 0 || sp.watchdog_detach_ms > BEE_MAX_WATCHDOG_DETACH_MS {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "shadow_gate_policy.watchdog_detach_ms must be in 1..={BEE_MAX_WATCHDOG_DETACH_MS}, got {}",
                sp.watchdog_detach_ms
            )));
        }
        if !is_valid_blake3_digest(&self.artifact_blake3) {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "artifact_blake3 `{}` must be canonical `blake3:<64-lowercase-hex>`",
                self.artifact_blake3
            )));
        }
        if self.target_symbols.is_empty() {
            return Err(ProtocolError::BeePolicyViolation(
                "target_symbols must declare at least one guarded symbol".to_owned(),
            ));
        }

        Ok(())
    }

    /// Validate policy guardrails and sign this `.bee` manifest in-place.
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), ProtocolError> {
        self.validate_policy(None)?;
        self.sig = sign_domain_jcs(BEE_MANIFEST_DOMAIN_SEP, self, &["sig"], signing_key)?;
        Ok(())
    }

    /// Enforce all post-disclosure `.bee` policy guardrails AND strictly verify the Ed25519
    /// signature over `b"bulkhead.bee.manifest/v1\0" || JCS(without "sig")`.
    pub fn verify(
        &self,
        verifying_key: &VerifyingKey,
        now_unix_sec: Option<u64>,
    ) -> Result<(), ProtocolError> {
        self.validate_policy(now_unix_sec)?;
        verify_domain_jcs(
            BEE_MANIFEST_DOMAIN_SEP,
            self,
            &["sig"],
            &self.sig,
            verifying_key,
        )
    }
}
