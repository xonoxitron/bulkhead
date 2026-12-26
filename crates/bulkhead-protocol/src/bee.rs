//! Post-disclosure `.bee` OCI shield manifest (`application/vnd.bulkhead.bee.v1+tar`).
//!
//! Enforces ALL non-negotiable post-disclosure architectural guardrails from `docs/protocols/AIRLOCK_MINCUT_AND_BEE.md`:
//! 1. Valid public `CVE-YYYY-NNNN+` identifier (zero-day broadcast is strictly forbidden)
//! 2. Non-empty valid ISO-8601 `YYYY-MM-DD` `disclosure_date` (and non-future when `now_unix_sec` supplied)
//! 3. Strict hard TTL ceiling: `1 <= ttl_days <= 14` and `0 < (expires_at - issued_at) <= 14 * 86_400`
//! 4. `shadow_gate_policy.max_benign_divergence_pct == 0.0` (0.00% benign regression)
//! 5. `0.0 < shadow_gate_policy.max_cpu_overhead_pct <= 5.0` (<5% node SLA)
//! 6. `1 <= shadow_gate_policy.watchdog_detach_ms <= 10` (<10 ms authenticated-cohort watchdog)
//! 7. Ed25519 `verify_strict` signature over `b"bulkhead.bee.manifest/v1\0" || JCS(without "sig")`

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

/// Signed post-disclosure `.bee` OCI shield manifest (`docs/protocols/AIRLOCK_MINCUT_AND_BEE.md`).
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

/// Maximum Unix timestamp representable as a 4-digit ISO-8601 UTC date (`9999-12-31T23:59:59Z`).
const MAX_ISO8601_UNIX_SECS: u64 = 253_402_300_799;

/// Deterministic leap-year predicate for proleptic Gregorian years.
#[must_use]
const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

/// Number of calendar days in `(year, month)` for `month` in `1..=12`.
#[must_use]
const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Strictly parses an exact 10-byte ISO-8601 `YYYY-MM-DD` calendar date with leap-year validation.
#[must_use]
fn parse_iso_date_strict(s: &str) -> Option<(i32, u8, u8)> {
    let b = s.as_bytes();
    if b.len() != 10
        || b[4] != b'-'
        || b[7] != b'-'
        || !b[0..4].iter().all(u8::is_ascii_digit)
        || !b[5..7].iter().all(u8::is_ascii_digit)
        || !b[8..10].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let year: i32 = s[0..4].parse().ok()?;
    let month: u8 = s[5..7].parse().ok()?;
    let day: u8 = s[8..10].parse().ok()?;
    if !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return None;
    }
    Some((year, month, day))
}

/// Converts a UTC Unix timestamp in seconds (`0..=9999-12-31T23:59:59Z`) to `(year, month, day)`
/// using Howard Hinnant's exact civil-from-days Gregorian algorithm.
#[must_use]
fn unix_secs_to_utc_date(secs: u64) -> Option<(i32, u8, u8)> {
    if secs > MAX_ISO8601_UNIX_SECS {
        return None;
    }
    let z = i64::try_from(secs / 86_400).ok()?.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z - era * 146_097).ok()?;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).ok()? + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = i32::try_from(y + i64::from(m <= 2)).ok()?;
    let month = u8::try_from(m).ok()?;
    let day = u8::try_from(d).ok()?;
    Some((year, month, day))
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
        let parsed_disclosure = parse_iso_date_strict(&self.disclosure_date).ok_or_else(|| {
            ProtocolError::BeePolicyViolation(format!(
                "disclosure_date `{}` is not a valid ISO-8601 YYYY-MM-DD date",
                self.disclosure_date
            ))
        })?;

        if let Some(now) = now_unix_sec {
            let today = unix_secs_to_utc_date(now).ok_or_else(|| {
                ProtocolError::BeePolicyViolation("invalid now_unix_sec timestamp".to_owned())
            })?;
            if parsed_disclosure > today {
                return Err(ProtocolError::BeePolicyViolation(format!(
                    "disclosure_date `{:04}-{:02}-{:02}` is in the future relative to `{:04}-{:02}-{:02}` (zero-day shields are forbidden)",
                    parsed_disclosure.0,
                    parsed_disclosure.1,
                    parsed_disclosure.2,
                    today.0,
                    today.1,
                    today.2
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

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    use super::*;
    use crate::jcs::tests::{
        identity_forged_sig_bytes, malleable_sig_add_l, small_order_identity_vk,
    };
    use crate::jcs::{decode_ed25519_sig_str, ED25519_SIG_PREFIX};

    fn sample_manifest() -> BeeShieldManifest {
        BeeShieldManifest {
            schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
            shield_id: "bee-cve-2026-41022-test".to_owned(),
            cve_id: "CVE-2026-41022".to_owned(),
            kev_catalog_entry: true,
            disclosure_date: "2026-12-18".to_owned(),
            target_purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
            target_symbols: vec!["SSL_do_handshake".to_owned()],
            target_elf_build_ids: vec![],
            enforcement_backend: BeeBackend::EbpfLsm,
            artifact_path: "shield.bpf.o".to_owned(),
            artifact_blake3: format!("blake3:{}", "c".repeat(64)),
            predicate_summary: "Reject malformed extension".to_owned(),
            expected_deny_status_codes: vec![403],
            shadow_gate_policy: BeeShadowPolicy {
                min_auth_cohort_samples: 10_000,
                max_benign_divergence_pct: 0.0,
                max_cpu_overhead_pct: 5.0,
                watchdog_detach_ms: 10,
            },
            issued_at: 1_798_234_800,
            expires_at: 1_798_234_800 + BEE_MAX_TTL_SECS,
            ttl_days: 14,
            publisher_id: "https://shields.bulkhead.dev/kev".to_owned(),
            sig: String::new(),
        }
    }

    #[test]
    fn bee_ttl_bounds_and_timestamp_extremes() {
        // ttl_days = 0 -> rejected
        let mut m0 = sample_manifest();
        m0.ttl_days = 0;
        assert!(matches!(
            m0.validate_policy(None),
            Err(ProtocolError::BeePolicyViolation(_))
        ));

        // ttl_days = 1 with exact 1-day window -> valid
        let mut m1 = sample_manifest();
        m1.ttl_days = 1;
        m1.expires_at = m1.issued_at + 86_400;
        m1.validate_policy(Some(m1.expires_at))
            .expect("exact expiry boundary valid");
        assert!(matches!(
            m1.validate_policy(Some(m1.expires_at + 1)),
            Err(ProtocolError::BeePolicyViolation(_))
        ));

        // ttl_days = 14 exact ceiling -> valid
        let m14 = sample_manifest();
        m14.validate_policy(None).expect("14d ceiling valid");

        // ttl_days = 15 & u8::MAX -> rejected
        for bad_ttl in [15u8, u8::MAX] {
            let mut mb = sample_manifest();
            mb.ttl_days = bad_ttl;
            assert!(matches!(
                mb.validate_policy(None),
                Err(ProtocolError::BeePolicyViolation(_))
            ));
        }

        // JSON with ttl_days = u32::MAX cleanly fails deserialization into u8
        let mut val = serde_json::to_value(sample_manifest()).expect("to_value");
        val["ttl_days"] = serde_json::json!(u32::MAX);
        assert!(serde_json::from_value::<BeeShieldManifest>(val).is_err());

        // expires_at <= issued_at and u64::MAX / 0 timestamp extremes
        let mut eq_ts = sample_manifest();
        eq_ts.expires_at = eq_ts.issued_at;
        assert!(matches!(
            eq_ts.validate_policy(None),
            Err(ProtocolError::BeePolicyViolation(_))
        ));
        let mut rev_ts = sample_manifest();
        rev_ts.expires_at = rev_ts.issued_at - 1;
        assert!(matches!(
            rev_ts.validate_policy(None),
            Err(ProtocolError::BeePolicyViolation(_))
        ));
        let mut max_ts = sample_manifest();
        max_ts.issued_at = u64::MAX;
        max_ts.expires_at = u64::MAX;
        assert!(matches!(
            max_ts.validate_policy(None),
            Err(ProtocolError::BeePolicyViolation(_))
        ));
        let mut zero_ts = sample_manifest();
        zero_ts.disclosure_date = "1970-01-01".to_owned();
        zero_ts.issued_at = 0;
        zero_ts.expires_at = 1;
        zero_ts.ttl_days = 1;
        zero_ts.validate_policy(Some(0)).expect("epoch 0 valid");
        assert!(matches!(
            zero_ts.validate_policy(Some(u64::MAX)),
            Err(ProtocolError::BeePolicyViolation(_))
        ));
        assert!(matches!(
            zero_ts.validate_policy(Some(i64::MAX as u64)),
            Err(ProtocolError::BeePolicyViolation(_))
        ));
    }

    #[test]
    fn bee_leap_day_and_malformed_iso8601_dates() {
        // Valid leap days: 2028-02-29 and 2000-02-29
        for good_date in ["2028-02-29", "2000-02-29", "1970-01-01"] {
            let mut m = sample_manifest();
            m.disclosure_date = good_date.to_owned();
            m.validate_policy(None)
                .unwrap_or_else(|e| panic!("expected `{good_date}` valid, got {e}"));
        }

        // Non-leap Feb 29, century non-leap 2100-02-29, and malformed ISO-8601 formats
        let bad_dates = [
            "2027-02-29",  // non-leap year
            "2100-02-29",  // century non-leap year
            "2026-2-5",    // single-digit month/day (chrono lax parser trap!)
            "+2026-12-18", // leading plus sign
            "-2026-12-18", // negative year
            " 2026-12-18", // leading space
            "2026-12-18 ", // trailing space
            "999-01-01",   // 3-digit year
            "10000-01-01", // 5-digit year
            "2026-00-10",  // month 0
            "2026-13-01",  // month 13
            "2026-04-31",  // April 31
            "2026/12/18",  // wrong separator
            "",
            "not-a-date",
        ];
        for bad_date in bad_dates {
            let mut m = sample_manifest();
            m.disclosure_date = bad_date.to_owned();
            assert!(
                matches!(
                    m.validate_policy(None),
                    Err(ProtocolError::BeePolicyViolation(_))
                ),
                "expected `{bad_date}` to be rejected"
            );
        }
    }

    #[test]
    fn bee_shadow_gate_floats_cve_and_ed25519_strict_verification() {
        let sk = SigningKey::from_bytes(&[0x66; 32]);
        let vk = sk.verifying_key();

        // Non-finite and out-of-range shadow gate floats
        for bad_div in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 0.01] {
            let mut m = sample_manifest();
            m.shadow_gate_policy.max_benign_divergence_pct = bad_div;
            assert!(matches!(
                m.validate_policy(None),
                Err(ProtocolError::BeePolicyViolation(_))
            ));
        }
        // -0.0 equals 0.0 and canonicalizes to 0 in JCS
        let mut neg_zero_div = sample_manifest();
        neg_zero_div.shadow_gate_policy.max_benign_divergence_pct = -0.0;
        neg_zero_div.sign(&sk).expect("sign -0.0 div");
        neg_zero_div.verify(&vk, None).expect("verify -0.0 div");

        for bad_cpu in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            0.0,
            -0.0,
            -1.0,
            5.0001,
        ] {
            let mut m = sample_manifest();
            m.shadow_gate_policy.max_cpu_overhead_pct = bad_cpu;
            assert!(matches!(
                m.validate_policy(None),
                Err(ProtocolError::BeePolicyViolation(_))
            ));
        }

        for bad_wd in [0u32, 11, u32::MAX] {
            let mut m = sample_manifest();
            m.shadow_gate_policy.watchdog_detach_ms = bad_wd;
            assert!(matches!(
                m.validate_policy(None),
                Err(ProtocolError::BeePolicyViolation(_))
            ));
        }

        // CVE format checks, empty shield_id, bad schema
        for good_cve in ["CVE-1999-0001", "CVE-2026-123456"] {
            let mut m = sample_manifest();
            m.cve_id = good_cve.to_owned();
            m.validate_policy(None).expect("valid CVE");
        }
        for bad_cve in [
            "CVE-2026-123",
            "CVE-26-1234",
            "cve-2026-1234",
            "CVE-2026-12a4",
            "CVE-2026-1234-1",
            "",
        ] {
            let mut m = sample_manifest();
            m.cve_id = bad_cve.to_owned();
            assert!(matches!(
                m.validate_policy(None),
                Err(ProtocolError::BeePolicyViolation(_))
            ));
        }
        let mut empty_id = sample_manifest();
        empty_id.shield_id = "   ".to_owned();
        assert!(matches!(
            empty_id.validate_policy(None),
            Err(ProtocolError::BeePolicyViolation(_))
        ));
        let mut bad_schema = sample_manifest();
        bad_schema.schema = "bulkhead.bee.manifest/v2".to_owned();
        assert!(matches!(
            bad_schema.validate_policy(None),
            Err(ProtocolError::SchemaMismatch { .. })
        ));

        // Missing, malleable (S + L), and small-order-key signatures rejected
        let unsigned = sample_manifest();
        assert!(matches!(
            unsigned.verify(&vk, None),
            Err(ProtocolError::MalformedSignature(_))
        ));

        let mut signed = sample_manifest();
        signed.sign(&sk).expect("sign");
        let raw_sig = decode_ed25519_sig_str(&signed.sig)
            .expect("decode")
            .to_bytes();
        let mut malleable = signed.clone();
        malleable.sig = format!(
            "{ED25519_SIG_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(malleable_sig_add_l(raw_sig))
        );
        assert!(matches!(
            malleable.verify(&vk, None),
            Err(ProtocolError::InvalidSignature)
        ));

        let mut forged = signed;
        forged.sig = format!(
            "{ED25519_SIG_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(identity_forged_sig_bytes())
        );
        assert!(matches!(
            forged.verify(&small_order_identity_vk(), None),
            Err(ProtocolError::InvalidSignature)
        ));

        // All BeeBackend variants serialize and deserialize cleanly
        for backend in [
            BeeBackend::EbpfLsm,
            BeeBackend::EbpfXdp,
            BeeBackend::EnvoyWasm,
            BeeBackend::JvmAgent,
            BeeBackend::PythonPep669,
        ] {
            let encoded = serde_json::to_string(&backend).expect("ser");
            let decoded: BeeBackend = serde_json::from_str(&encoded).expect("de");
            assert_eq!(decoded, backend);
        }
    }
}
