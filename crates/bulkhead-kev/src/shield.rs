//! Post-Disclosure `.bee` Shield Admission, Policy Verifier & Bounded Static-Template
//! `BeePredicateEvaluator` (`shield.rs`).
//!
//! Enforces ALL non-negotiable post-disclosure `.bee` guardrails (eliminating `ANTIGEN`
//! 0-day exploit-inversion oracle risk and verifier-unsafe dynamic BPF bytecode):
//! - Ed25519 `verify_strict` signature over `b"bulkhead.bee.manifest/v1\0" || JCS(without "sig")`
//! - Artifact payload BLAKE3 digest verification against `manifest.artifact_blake3`
//! - Public `CVE-YYYY-NNNN+` identifier ONLY (0-day IDs strictly rejected)
//! - Non-future ISO-8601 `disclosure_date`
//! - Hard TTL ceiling: `1 <= ttl_days <= 14`, `(expires_at - issued_at) <= 14d`, non-expired
//! - Strict shadow policy bounds: `max_benign_divergence_pct == 0.0`, `0.0 < max_cpu_overhead_pct <= 5.0`,
//!   `1 <= watchdog_detach_ms <= 10`
//! - Static-template-only enforcement: REJECTS raw ELF/Wasm/script/dynamic bytecode payloads and
//!   compiles ONLY typed static-template specifications into bounded (`<= 8` slots) deterministic
//!   [`BeePredicateEvaluator`] mirroring `bpf/bpfence_fsm.bpf.c`'s `struct bee_shield_param` ABI!

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::net::Ipv4Addr;

use bulkhead_protocol::{
    blake3_digest_str, BeeBackend, BeeShieldManifest, BEE_MAX_CPU_OVERHEAD_PCT, BEE_MAX_TTL_DAYS,
    BEE_MAX_WATCHDOG_DETACH_MS,
};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use tar::{Archive, Builder, EntryType, Header};

use crate::error::KevError;

/// Canonical version identifier for static-template `.bee` predicate specifications.
pub const BEE_TEMPLATE_VERSION_V1: &str = "bulkhead.bee.template/v1";

/// Maximum entries in `bulkhead_bee_shields` BPF hash map (`bpf/include/bulkhead_common.h`).
pub const BEE_MAX_MAP_ENTRIES: usize = 64;

/// Hard bounded scan slot ceiling per LSM invocation (`BULKHEAD_BEE_SCAN_SLOTS` in `bulkhead_common.h`).
pub const BEE_SCAN_SLOTS: usize = 8;

/// Hard upper bound on `.bee` OCI tar capsule size (1 MiB) to prevent tar-bomb OOM.
pub const BEE_MAX_CAPSULE_BYTES: usize = 1024 * 1024;

/// Hard size ceiling (`64 KiB`) for opt-in `CAISSON`-compiled `EnvoyWasm` `.bee` shield binaries.
pub const BEE_MAX_ENVOY_WASM_BYTES: usize = 65_536;

/// Hard linear memory ceiling (`16` Wasm pages = `1 MiB`) for admitted `EnvoyWasm` `.bee` shields.
pub const BEE_MAX_ENVOY_WASM_MEMORY_PAGES: u32 = 16;

/// Allowlisted `env.*` host imports permitted inside `CAISSON`-compiled `EnvoyWasm` `.bee` shields.
///
/// Every `wasi_snapshot_preview1`, `wasi_unstable`, non-`env`, and outbound-network Proxy-Wasm
/// host import (e.g., `proxy_http_call`) is unconditionally rejected.
pub const ALLOWED_ENVOY_WASM_ENV_IMPORTS: &[&str] = &[
    "proxy_get_buffer_bytes",
    "proxy_get_header_map_value",
    "proxy_send_local_response",
    "proxy_continue_stream",
    "proxy_log",
    "proxy_get_property",
    "memory",
];

/// Recognized Proxy-Wasm / `CAISSON` ABI export names (at least one must be exported by an
/// admitted `EnvoyWasm` `.bee` shield).
pub const REQUIRED_ENVOY_WASM_ABI_EXPORTS: &[&str] = &[
    "proxy_abi_version_0_2_1",
    "caisson_abi_v1",
    "proxy_on_request_headers",
    "proxy_on_downstream_data",
    "proxy_on_request_body",
];

/// Default HTTP/RPC status code returned on a `.bee` shield denial when manifest leaves
/// `expected_deny_status_codes` empty.
pub const DEFAULT_BEE_DENY_STATUS_CODE: u16 = 403;

/// Linux `AF_INET` address family constant matching `bpf/include/bulkhead_common.h`.
pub const AF_INET_U8: u8 = 2;

/// Linux `AF_INET6` address family constant matching `bpf/include/bulkhead_common.h`.
pub const AF_INET6_U8: u8 = 10;

/// Exact static-template `.bee` predicate kinds matching `enum bulkhead_bee_pred_kind`
/// in `bpf/include/bulkhead_common.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum BeePredicateKind {
    /// Inactive / unused slot (`BULKHEAD_BEE_PRED_NONE = 0`).
    None = 0,
    /// Match IPv4 CIDR + destination port (`BULKHEAD_BEE_PRED_CONNECT_PORT_IPV4 = 1`).
    ConnectPortIpv4 = 1,
    /// Match socket address family (`BULKHEAD_BEE_PRED_CONNECT_FAMILY = 2`).
    ConnectFamily = 2,
    /// Match file `(dev << 32 | ino)` object ID (`BULKHEAD_BEE_PRED_FILE_INODE_DEV = 3`).
    FileInodeDev = 3,
    /// Match file open flags mask (`BULKHEAD_BEE_PRED_FILE_FLAGS_MASK = 4`).
    FileFlagsMask = 4,
    /// Match kernel `(taint_c, taint_i)` egress condition (`BULKHEAD_BEE_PRED_TAINT_EGRESS = 5`).
    TaintEgress = 5,
}

/// Exact 48-byte C-ABI mirror of `struct bee_shield_param` in `bpf/include/bulkhead_common.h`
/// (`bulkhead_bee_shields` BPF map value).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeeShieldParam {
    /// Truncated BLAKE3 hash (first 8 bytes LE) of `BeeShieldManifest.shield_id`.
    pub shield_id_hash: u64,
    /// Hard monotonic expiry timestamp (`expires_at` seconds converted to nanoseconds).
    pub expires_ns: u64,
    /// Optional `(dev << 32 | ino)` or cgroup ID match.
    pub match_obj_id: u64,
    /// Optional IPv4 address match in big-endian/network byte order (`u32::from_be_bytes`).
    pub match_ipv4_be: u32,
    /// Optional IPv4 CIDR mask in big-endian/network byte order.
    pub match_ipv4_mask_be: u32,
    /// File open flags mask or `taint_c` trigger mask.
    pub match_flags_mask: u32,
    /// Optional destination port match in big-endian/network byte order.
    pub match_port_be: u16,
    /// Optional `taint_i` trigger mask.
    pub match_taint_i_mask: u16,
    /// Discriminant from [`BeePredicateKind`] (`0..=5`).
    pub pred_kind: u8,
    /// Socket address family (`AF_INET = 2`, `AF_INET6 = 10`, `0 = any`).
    pub addr_family: u8,
    /// `1` = enforcing (`-EACCES`), `0` = shadow-audit only.
    pub enforce_deny: u8,
    /// Per-shield atomic enable bit (`1` = active, `0` = detached).
    pub active: u8,
    /// Hit counter updated on predicate match.
    pub hit_count: u32,
}

impl BeeShieldParam {
    /// Create a zeroed inactive `BeeShieldParam` slot.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            shield_id_hash: 0,
            expires_ns: 0,
            match_obj_id: 0,
            match_ipv4_be: 0,
            match_ipv4_mask_be: 0,
            match_flags_mask: 0,
            match_port_be: 0,
            match_taint_i_mask: 0,
            pred_kind: BeePredicateKind::None as u8,
            addr_family: 0,
            enforce_deny: 0,
            active: 0,
            hit_count: 0,
        }
    }
}

/// Lifecycle state of an admitted post-disclosure `.bee` shield.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BeeShieldLifecycle {
    /// Cryptographically admitted and awaiting shadow-gate replay (`enforce_deny = 0`).
    Shadow,
    /// Passed dual-oracle shadow gate (100% exploit block, 0.00% benign divergence, <=5% overhead).
    Enforcing,
    /// Rejected by shadow gate before promotion.
    Rejected,
    /// Detached by authenticated-cohort `<10 ms` watchdog or operator kill switch.
    Detached,
    /// Hard TTL expired (`now > expires_at`).
    Expired,
}

/// Typed, verifier-safe static-template `.bee` predicate rule (zero dynamic bytecode).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BeeStaticPredicateRule {
    /// Kernel LSM slot: block IPv4 CIDR and/or destination port (`BULKHEAD_BEE_PRED_CONNECT_PORT_IPV4`).
    ConnectPortIpv4 {
        /// Optional IPv4 address (e.g., `"169.254.169.254"`).
        #[serde(default)]
        ipv4: Option<Ipv4Addr>,
        /// CIDR prefix length (`0..=32`, defaults to `32` when `ipv4` is set).
        #[serde(default = "default_ipv4_prefix_len")]
        prefix_len: u8,
        /// Optional destination port (host byte order, e.g., `443`).
        #[serde(default)]
        port: Option<u16>,
    },
    /// Kernel LSM slot: block specific socket address family (`BULKHEAD_BEE_PRED_CONNECT_FAMILY`).
    ConnectFamily {
        /// Linux address family (`2 = AF_INET`, `10 = AF_INET6`).
        addr_family: u8,
    },
    /// Kernel LSM slot: block file open by `(dev << 32 | ino)` (`BULKHEAD_BEE_PRED_FILE_INODE_DEV`).
    FileInodeDev {
        /// Packed `(dev << 32) | ino`.
        obj_id: u64,
    },
    /// Kernel LSM slot: block file open matching flags mask (`BULKHEAD_BEE_PRED_FILE_FLAGS_MASK`).
    FileFlagsMask {
        /// Optional packed `(dev << 32) | ino` (`None` matches any inode).
        #[serde(default)]
        obj_id: Option<u64>,
        /// Non-zero open flags bitmask (e.g., `O_WRONLY | O_RDWR`).
        flags_mask: u32,
    },
    /// Kernel LSM slot: block egress when task `(taint_c, taint_i)` matches (`BULKHEAD_BEE_PRED_TAINT_EGRESS`).
    TaintEgress {
        /// Confidentiality compartment bitmask (`0` = wildcard).
        #[serde(default)]
        taint_c_mask: u32,
        /// Integrity lattice bitmask (`0` = wildcard).
        #[serde(default)]
        taint_i_mask: u16,
    },
    /// Bounded O(1) L7 precondition: reject payloads exceeding `max_bytes` on a guarded symbol
    /// (e.g., CVE-2026-41022 malformed TLS ClientHello extension len > 4096 on `SSL_do_handshake`).
    PayloadMaxLen {
        /// Target guarded symbol name (must match `manifest.target_symbols` or `"*"`).
        symbol: String,
        /// Maximum safe payload length in bytes.
        max_bytes: usize,
    },
    /// Bounded O(n) L7 precondition: reject inputs containing a known CVE trigger byte sequence
    /// within an optional bounded prefix window (zero backtracking / zero regex DoS).
    PayloadForbiddenBytes {
        /// Target guarded symbol name (or `"*"`).
        symbol: String,
        /// Lowercase hex encoding of the forbidden trigger byte sequence (non-empty, <= 256 bytes).
        needle_hex: String,
        /// Optional maximum offset prefix window scanned (`None` scans bounded payload slice).
        #[serde(default)]
        max_offset: Option<usize>,
    },
    /// Bounded O(1) L7 header length check (e.g., oversized HTTP/TLS TLV header CVE).
    HeaderValueBound {
        /// Case-insensitive header name.
        header_name: String,
        /// Maximum safe byte length for this header's value.
        max_len: usize,
    },
}

const fn default_ipv4_prefix_len() -> u8 {
    32
}

/// Canonical static-template artifact payload inside a `.bee` OCI capsule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeeStaticTemplateSpec {
    /// Must equal [`BEE_TEMPLATE_VERSION_V1`].
    pub template_version: String,
    /// MUST be `true` - dynamic/JIT bytecode synthesis is strictly forbidden.
    pub is_static_template: bool,
    /// Bounded list of static predicate rules (`1..=BEE_SCAN_SLOTS`).
    pub rules: Vec<BeeStaticPredicateRule>,
}

impl BeeStaticTemplateSpec {
    /// Serialize this static template spec to canonical JSON bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, KevError> {
        Ok(serde_json::to_vec(self)?)
    }

    /// Compute the canonical `"blake3:<64-hex>"` digest of this serialized spec.
    pub fn blake3_digest(&self) -> Result<String, KevError> {
        let bytes = self.to_bytes()?;
        Ok(blake3_digest_str(&bytes))
    }
}

/// Configuration for [`BeeAdmissionVerifier`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeeAdmissionConfig {
    /// If `true`, reject manifests whose `kev_catalog_entry` is `false`.
    pub require_kev_catalog_entry: bool,
    /// Maximum tolerated forward clock skew (seconds) between `issued_at` and `now_unix_sec`.
    pub max_clock_skew_secs: u64,
    /// Strictly opt-in gate enabling admission of `CAISSON`-compiled `EnvoyWasm` `.bee` shields.
    ///
    /// Defaults to `false` (fail-closed). Enabling this never relaxes RT-10 static-template-only
    /// enforcement for Linux kernel backends (`EbpfLsm`, `EbpfXdp`, `JvmAgent`, `PythonPep669`).
    pub allow_verified_envoy_wasm: bool,
    /// Maximum permitted byte size of an `EnvoyWasm` `.bee` shield binary (defaults to
    /// [`BEE_MAX_ENVOY_WASM_BYTES`] = `64 KiB`, and is hard-clamped to `<= 64 KiB`).
    pub max_envoy_wasm_bytes: usize,
}

impl Default for BeeAdmissionConfig {
    fn default() -> Self {
        Self {
            require_kev_catalog_entry: false,
            max_clock_skew_secs: 60,
            allow_verified_envoy_wasm: false,
            max_envoy_wasm_bytes: BEE_MAX_ENVOY_WASM_BYTES,
        }
    }
}

/// Structural validation summary produced by [`validate_envoy_wasm_mvp_bytes`] for an
/// `EnvoyWasm` `.bee` shield binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedWasmSummary {
    /// Exact Wasm binary length in bytes (`8..=65_536`).
    pub byte_len: usize,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of the validated Wasm binary.
    pub wasm_blake3: String,
    /// Total number of Wasm sections parsed (including custom sections).
    pub section_count: usize,
    /// Allowlisted `env.<name>` host imports declared by the module.
    pub imports: Vec<String>,
    /// Exported symbol names declared by the module.
    pub exports: Vec<String>,
    /// Declared initial linear memory size in 64 KiB Wasm pages (if present).
    pub initial_memory_pages: Option<u32>,
    /// Declared maximum linear memory size in 64 KiB Wasm pages (if bounded).
    pub max_memory_pages: Option<u32>,
    /// Lowest active Wasm data-segment byte offset (used for safe non-overlapping scratch placement).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_data_segment_start: Option<u32>,
    /// Highest exclusive active Wasm data-segment byte offset (`0` if no active data segments).
    #[serde(default)]
    pub max_data_segment_end: u32,
}

/// Cryptographically and structurally admitted post-disclosure `EnvoyWasm` `.bee` shield
/// (initialized in [`BeeShieldLifecycle::Shadow`]).
#[derive(Debug, Clone, PartialEq)]
pub struct AdmittedEnvoyWasmShield {
    /// Cryptographically verified manifest (`enforcement_backend == BeeBackend::EnvoyWasm`).
    pub manifest: BeeShieldManifest,
    /// Pre-admission pure-Rust Wasm MVP structural validation summary.
    pub wasm_summary: VerifiedWasmSummary,
    /// Validated `<= 64 KiB` Wasm MVP bytecode ready for bounded `wasmi` execution.
    pub wasm_bytes: Vec<u8>,
    /// Current lifecycle state (`Shadow` immediately after admission).
    pub lifecycle: BeeShieldLifecycle,
    /// Truncated 64-bit BLAKE3 shield ID hash (`compute_shield_id_hash(&manifest.shield_id)`).
    pub shield_id_hash: u64,
}

impl AdmittedEnvoyWasmShield {
    /// Return the validated Wasm MVP bytecode slice (`<= 64 KiB`).
    #[must_use]
    pub fn wasm_bytes(&self) -> &[u8] {
        &self.wasm_bytes
    }

    /// Compile this admitted `EnvoyWasm` `.bee` shield into a bounded deterministic `wasmi`
    /// runtime ready for real payload execution.
    pub fn compile_wasmi(&self) -> Result<crate::wasm_runtime::CompiledEnvoyWasmShield, KevError> {
        crate::wasm_runtime::CompiledEnvoyWasmShield::from_admitted(self)
    }

    /// Promote this `EnvoyWasm` shield into active `Enforcing` mode after passing shadow gating.
    pub fn promote_to_enforcing(&mut self) {
        self.lifecycle = BeeShieldLifecycle::Enforcing;
    }

    /// Reject this `EnvoyWasm` shield after a failed shadow-gate evaluation.
    pub fn mark_rejected(&mut self) {
        self.lifecycle = BeeShieldLifecycle::Rejected;
    }

    /// Detach this `EnvoyWasm` shield immediately via watchdog or operator kill switch.
    pub fn detach(&mut self) {
        self.lifecycle = BeeShieldLifecycle::Detached;
    }
}

/// Cryptographic and policy admission verifier for post-disclosure `.bee` OCI shields.
#[derive(Debug, Clone, Default)]
pub struct BeeAdmissionVerifier {
    config: BeeAdmissionConfig,
}

impl BeeAdmissionVerifier {
    /// Construct a verifier with default strict post-disclosure settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a verifier with explicit [`BeeAdmissionConfig`].
    #[must_use]
    pub fn with_config(config: BeeAdmissionConfig) -> Self {
        Self { config }
    }

    fn verify_manifest_policy_and_sig(
        &self,
        manifest: &BeeShieldManifest,
        verifying_key: &VerifyingKey,
        now_unix_sec: u64,
    ) -> Result<(), KevError> {
        // 1. Cryptographic signature & core post-disclosure policy guardrails via bulkhead-protocol.
        //    Rejects: invalid Ed25519 sig, non-CVE 0-day IDs, future disclosure_date,
        //    ttl_days == 0 || > 14, expired shield, lifetime > 14d,
        //    max_benign_divergence_pct != 0.0, max_cpu_overhead_pct > 5.0, watchdog_detach_ms > 10.
        manifest.verify(verifying_key, Some(now_unix_sec))?;

        // 2. Defense-in-depth re-assertion of non-negotiable guardrails + clock-skew check.
        if manifest.ttl_days == 0 || manifest.ttl_days > BEE_MAX_TTL_DAYS {
            return Err(KevError::ShieldRejected(format!(
                "ttl_days={} exceeds hard 1..={BEE_MAX_TTL_DAYS} bound",
                manifest.ttl_days
            )));
        }
        let policy = &manifest.shadow_gate_policy;
        if !policy.max_cpu_overhead_pct.is_finite()
            || policy.max_cpu_overhead_pct <= 0.0
            || policy.max_cpu_overhead_pct > BEE_MAX_CPU_OVERHEAD_PCT
            || !policy.max_benign_divergence_pct.is_finite()
            || policy.max_benign_divergence_pct != 0.0
            || policy.watchdog_detach_ms == 0
            || policy.watchdog_detach_ms > BEE_MAX_WATCHDOG_DETACH_MS
        {
            return Err(KevError::ShieldRejected(
                "shadow gate policy violates 0% divergence, (0..=5%] CPU, or 1..=10ms watchdog bounds".to_owned(),
            ));
        }
        if self.config.require_kev_catalog_entry && !manifest.kev_catalog_entry {
            return Err(KevError::ShieldRejected(format!(
                "shield `{}` is not flagged as a CISA KEV catalog entry",
                manifest.shield_id
            )));
        }
        if manifest.issued_at > now_unix_sec.saturating_add(self.config.max_clock_skew_secs) {
            return Err(KevError::ShieldRejected(format!(
                "manifest issued_at ({}) is in the future relative to now ({now_unix_sec})",
                manifest.issued_at
            )));
        }
        Ok(())
    }

    /// Verify a signed [`BeeShieldManifest`] and its raw artifact payload, then compile it into
    /// an [`AdmittedBeeShield`] in `Shadow` mode (`enforce_deny = 0`).
    ///
    /// Enforces RT-10 static-template-only admission: unconditionally rejects raw ELF, Wasm
    /// (`\x00asm`), script, and Mach-O payloads as well as `BeeBackend::EnvoyWasm` manifests
    /// (which must use the strictly opt-in [`Self::verify_envoy_wasm_and_admit`] or
    /// [`Self::verify_envoy_wasm_capsule_tar`] entrypoints).
    pub fn verify_and_compile(
        &self,
        manifest: &BeeShieldManifest,
        artifact_bytes: &[u8],
        verifying_key: &VerifyingKey,
        now_unix_sec: u64,
    ) -> Result<AdmittedBeeShield, KevError> {
        self.verify_manifest_policy_and_sig(manifest, verifying_key, now_unix_sec)?;

        // 3. Reject non-static / dynamic executable bytecode payloads BEFORE parsing (RT-10).
        reject_dynamic_bytecode(artifact_bytes)?;

        if manifest.enforcement_backend == BeeBackend::EnvoyWasm {
            return Err(KevError::ShieldRejected(
                "ENVOY_WASM shields require explicit opt-in EnvoyWasm admission (`allow_verified_envoy_wasm = true` / `--allow-envoy-wasm`)"
                    .to_owned(),
            ));
        }

        // 4. Verify payload BLAKE3 digest against signed manifest commitment.
        let computed_digest = blake3_digest_str(artifact_bytes);
        if computed_digest != manifest.artifact_blake3 {
            return Err(KevError::ArtifactDigestMismatch {
                expected: manifest.artifact_blake3.clone(),
                actual: computed_digest,
            });
        }

        // 5. Parse & validate bounded static-template specification (<= 8 slots).
        let spec: BeeStaticTemplateSpec =
            serde_json::from_slice(artifact_bytes).map_err(|err| {
                KevError::ShieldRejected(format!(
                    "artifact payload is not a valid static-template JSON spec: {err}"
                ))
            })?;

        let evaluator = BeePredicateEvaluator::compile(manifest, &spec)?;

        Ok(AdmittedBeeShield {
            manifest: manifest.clone(),
            spec,
            lifecycle: BeeShieldLifecycle::Shadow,
            evaluator,
        })
    }

    /// Opt-in cryptographic and structural Wasm MVP admission for a `CAISSON`-compiled
    /// `EnvoyWasm` `.bee` shield (`enforcement_backend == BeeBackend::EnvoyWasm`).
    ///
    /// Fails closed unless [`BeeAdmissionConfig::allow_verified_envoy_wasm`] is `true`.
    /// Admitted shields always begin in [`BeeShieldLifecycle::Shadow`] and still require
    /// authenticated-cohort shadow gating and `<10 ms` local watchdog supervision before enforcing.
    pub fn verify_envoy_wasm_and_admit(
        &self,
        manifest: &BeeShieldManifest,
        wasm_bytes: &[u8],
        verifying_key: &VerifyingKey,
        now_unix_sec: u64,
    ) -> Result<AdmittedEnvoyWasmShield, KevError> {
        if !self.config.allow_verified_envoy_wasm {
            return Err(KevError::ShieldRejected(
                "EnvoyWasm .bee shield admission is disabled by default (enable `allow_verified_envoy_wasm` / `--allow-envoy-wasm`)"
                    .to_owned(),
            ));
        }
        if manifest.enforcement_backend != BeeBackend::EnvoyWasm {
            return Err(KevError::ShieldRejected(format!(
                "EnvoyWasm admission requires enforcement_backend `ENVOY_WASM`, got `{:?}`",
                manifest.enforcement_backend
            )));
        }

        self.verify_manifest_policy_and_sig(manifest, verifying_key, now_unix_sec)?;

        if self.config.max_envoy_wasm_bytes == 0 {
            return Err(KevError::ShieldRejected(
                "max_envoy_wasm_bytes must be >= 1".to_owned(),
            ));
        }
        let max_bytes = self
            .config
            .max_envoy_wasm_bytes
            .min(BEE_MAX_ENVOY_WASM_BYTES);

        // Verify BLAKE3 digest commitment over the exact Wasm bytes before structural validation.
        let computed_digest = blake3_digest_str(wasm_bytes);
        if computed_digest != manifest.artifact_blake3 {
            return Err(KevError::ArtifactDigestMismatch {
                expected: manifest.artifact_blake3.clone(),
                actual: computed_digest,
            });
        }

        let wasm_summary = validate_envoy_wasm_mvp_bytes(wasm_bytes, max_bytes)?;

        Ok(AdmittedEnvoyWasmShield {
            manifest: manifest.clone(),
            wasm_summary,
            wasm_bytes: wasm_bytes.to_vec(),
            lifecycle: BeeShieldLifecycle::Shadow,
            shield_id_hash: compute_shield_id_hash(&manifest.shield_id),
        })
    }

    /// Opt-in verification of a `CAISSON`-produced `EnvoyWasm` `.bee` OCI tar capsule
    /// (`application/vnd.bulkhead.bee.v1+tar`) containing strictly **two** regular-file entries:
    /// `manifest.json` and `<manifest.artifact_path>` (e.g., `shield.wasm`).
    ///
    /// Fails closed unless [`BeeAdmissionConfig::allow_verified_envoy_wasm`] is `true`.
    /// Rejects symlinks, hardlinks, directories, FIFOs, duplicate entries, extra/unmanifested
    /// entries, path traversal, non-`EnvoyWasm` manifests, digest/signature mismatches, policy
    /// violations, and non-MVP / WASI / `start` / exception-handling Wasm binaries.
    pub fn verify_envoy_wasm_capsule_tar(
        &self,
        tar_bytes: &[u8],
        verifying_key: &VerifyingKey,
        now_unix_sec: u64,
    ) -> Result<AdmittedEnvoyWasmShield, KevError> {
        if !self.config.allow_verified_envoy_wasm {
            return Err(KevError::ShieldRejected(
                "EnvoyWasm .bee capsule admission is disabled by default (enable `allow_verified_envoy_wasm` / `--allow-envoy-wasm`)"
                    .to_owned(),
            ));
        }
        if tar_bytes.is_empty() {
            return Err(KevError::InvalidCapsule("empty tar archive".to_owned()));
        }
        if tar_bytes.len() > BEE_MAX_CAPSULE_BYTES {
            return Err(KevError::InvalidCapsule(format!(
                "capsule size {} exceeds hard limit {BEE_MAX_CAPSULE_BYTES} bytes",
                tar_bytes.len()
            )));
        }

        let mut archive = Archive::new(tar_bytes);
        let entries = archive
            .entries()
            .map_err(|e| KevError::InvalidCapsule(format!("failed to read tar entries: {e}")))?;

        let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut total_unpacked = 0usize;
        let mut entry_count = 0usize;

        for entry_res in entries {
            entry_count = entry_count.saturating_add(1);
            if entry_count > 2 {
                return Err(KevError::InvalidCapsule(
                    "EnvoyWasm .bee capsule must contain exactly 2 regular-file entries (`manifest.json` + `shield.wasm`)"
                        .to_owned(),
                ));
            }
            let mut entry = entry_res
                .map_err(|e| KevError::InvalidCapsule(format!("corrupt tar entry: {e}")))?;
            let entry_type = entry.header().entry_type();
            let raw_path_cow = entry
                .path()
                .map_err(|e| KevError::InvalidCapsule(format!("invalid tar entry path: {e}")))?;
            let raw_path = raw_path_cow
                .to_str()
                .ok_or_else(|| {
                    KevError::InvalidCapsule("non-UTF-8 tar entry path rejected".to_owned())
                })?
                .to_owned();

            if entry_type != EntryType::Regular {
                return Err(KevError::InvalidCapsule(format!(
                    "disallowed non-regular tar entry type {entry_type:?} for `{raw_path}` in EnvoyWasm .bee capsule"
                )));
            }

            let norm_path = sanitize_capsule_path(&raw_path)?;
            let declared_size = entry.header().size().map_err(|e| {
                KevError::InvalidCapsule(format!("invalid tar size header for `{norm_path}`: {e}"))
            })?;
            if declared_size > BEE_MAX_CAPSULE_BYTES as u64 {
                return Err(KevError::InvalidCapsule(format!(
                    "entry `{norm_path}` declared size {declared_size} exceeds {BEE_MAX_CAPSULE_BYTES} byte limit"
                )));
            }

            let mut buf = Vec::new();
            let limit = (BEE_MAX_CAPSULE_BYTES.saturating_sub(total_unpacked) + 1) as u64;
            entry
                .by_ref()
                .take(limit)
                .read_to_end(&mut buf)
                .map_err(|e| {
                    KevError::InvalidCapsule(format!("failed reading `{norm_path}`: {e}"))
                })?;
            total_unpacked = total_unpacked.saturating_add(buf.len());
            if total_unpacked > BEE_MAX_CAPSULE_BYTES {
                return Err(KevError::InvalidCapsule(format!(
                    "unpacked capsule contents exceed {BEE_MAX_CAPSULE_BYTES} byte limit"
                )));
            }
            if files.insert(norm_path.clone(), buf).is_some() {
                return Err(KevError::InvalidCapsule(format!(
                    "duplicate entry `{norm_path}` in .bee capsule"
                )));
            }
        }

        if entry_count != 2 || files.len() != 2 {
            return Err(KevError::InvalidCapsule(format!(
                "EnvoyWasm .bee capsule must contain exactly 2 regular-file entries, found {entry_count}"
            )));
        }

        let manifest_bytes = files.get("manifest.json").ok_or_else(|| {
            KevError::InvalidCapsule("missing required `manifest.json` in .bee capsule".to_owned())
        })?;
        let manifest: BeeShieldManifest = serde_json::from_slice(manifest_bytes).map_err(|e| {
            KevError::InvalidCapsule(format!("invalid `manifest.json` inside .bee capsule: {e}"))
        })?;

        if manifest.enforcement_backend != BeeBackend::EnvoyWasm {
            return Err(KevError::ShieldRejected(format!(
                "EnvoyWasm .bee capsule requires enforcement_backend `ENVOY_WASM`, got `{:?}`",
                manifest.enforcement_backend
            )));
        }

        let artifact_key = sanitize_capsule_path(&manifest.artifact_path)?;
        if artifact_key == "manifest.json" {
            return Err(KevError::InvalidCapsule(
                "manifest artifact_path cannot equal `manifest.json`".to_owned(),
            ));
        }
        if artifact_key.contains('/') || !artifact_key.ends_with(".wasm") {
            return Err(KevError::InvalidCapsule(format!(
                "EnvoyWasm .bee artifact_path `{artifact_key}` must be a flat `.wasm` filename (e.g., `shield.wasm`)"
            )));
        }
        let wasm_bytes = files.get(&artifact_key).ok_or_else(|| {
            KevError::InvalidCapsule(format!(
                "missing declared Wasm artifact `{artifact_key}` in .bee capsule"
            ))
        })?;

        self.verify_envoy_wasm_and_admit(&manifest, wasm_bytes, verifying_key, now_unix_sec)
    }

    /// Verify and unpack a `.bee` OCI tar capsule (`application/vnd.bulkhead.bee.v1+tar`)
    /// containing `manifest.json` and `<manifest.artifact_path>`.
    pub fn verify_capsule_tar(
        &self,
        tar_bytes: &[u8],
        verifying_key: &VerifyingKey,
        now_unix_sec: u64,
    ) -> Result<AdmittedBeeShield, KevError> {
        if tar_bytes.is_empty() {
            return Err(KevError::InvalidCapsule("empty tar archive".to_owned()));
        }
        if tar_bytes.len() > BEE_MAX_CAPSULE_BYTES {
            return Err(KevError::InvalidCapsule(format!(
                "capsule size {} exceeds hard limit {BEE_MAX_CAPSULE_BYTES} bytes",
                tar_bytes.len()
            )));
        }

        let mut archive = Archive::new(tar_bytes);
        let entries = archive
            .entries()
            .map_err(|e| KevError::InvalidCapsule(format!("failed to read tar entries: {e}")))?;

        const MAX_CAPSULE_ENTRIES: usize = 64;
        let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut total_unpacked = 0usize;
        let mut entry_count = 0usize;

        for entry_res in entries {
            entry_count = entry_count.saturating_add(1);
            if entry_count > MAX_CAPSULE_ENTRIES {
                return Err(KevError::InvalidCapsule(format!(
                    "capsule exceeds maximum entry count ({MAX_CAPSULE_ENTRIES})"
                )));
            }
            let mut entry = entry_res
                .map_err(|e| KevError::InvalidCapsule(format!("corrupt tar entry: {e}")))?;
            let entry_type = entry.header().entry_type();
            let raw_path_cow = entry
                .path()
                .map_err(|e| KevError::InvalidCapsule(format!("invalid tar entry path: {e}")))?;
            let raw_path = raw_path_cow
                .to_str()
                .ok_or_else(|| {
                    KevError::InvalidCapsule("non-UTF-8 tar entry path rejected".to_owned())
                })?
                .to_owned();

            if entry_type == EntryType::Directory {
                let dir_trimmed = raw_path.strip_suffix('/').unwrap_or(&raw_path);
                let _ = sanitize_capsule_path(dir_trimmed)?;
                continue;
            }
            if entry_type != EntryType::Regular {
                return Err(KevError::InvalidCapsule(format!(
                    "disallowed tar entry type {entry_type:?} for `{raw_path}`"
                )));
            }

            let norm_path = sanitize_capsule_path(&raw_path)?;
            let declared_size = entry.header().size().map_err(|e| {
                KevError::InvalidCapsule(format!("invalid tar size header for `{norm_path}`: {e}"))
            })?;
            if declared_size > BEE_MAX_CAPSULE_BYTES as u64 {
                return Err(KevError::InvalidCapsule(format!(
                    "entry `{norm_path}` declared size {declared_size} exceeds {BEE_MAX_CAPSULE_BYTES} byte limit"
                )));
            }

            let mut buf = Vec::new();
            let limit = (BEE_MAX_CAPSULE_BYTES.saturating_sub(total_unpacked) + 1) as u64;
            entry
                .by_ref()
                .take(limit)
                .read_to_end(&mut buf)
                .map_err(|e| {
                    KevError::InvalidCapsule(format!("failed reading `{norm_path}`: {e}"))
                })?;
            total_unpacked = total_unpacked.saturating_add(buf.len());
            if total_unpacked > BEE_MAX_CAPSULE_BYTES {
                return Err(KevError::InvalidCapsule(format!(
                    "unpacked capsule contents exceed {BEE_MAX_CAPSULE_BYTES} byte limit"
                )));
            }
            if files.insert(norm_path.clone(), buf).is_some() {
                return Err(KevError::InvalidCapsule(format!(
                    "duplicate entry `{norm_path}` in .bee capsule"
                )));
            }
        }

        let manifest_bytes = files.get("manifest.json").ok_or_else(|| {
            KevError::InvalidCapsule("missing required `manifest.json` in .bee capsule".to_owned())
        })?;
        let manifest: BeeShieldManifest = serde_json::from_slice(manifest_bytes).map_err(|e| {
            KevError::InvalidCapsule(format!("invalid `manifest.json` inside .bee capsule: {e}"))
        })?;

        let artifact_key = sanitize_capsule_path(&manifest.artifact_path)?;
        if artifact_key == "manifest.json" {
            return Err(KevError::InvalidCapsule(
                "manifest artifact_path cannot equal `manifest.json`".to_owned(),
            ));
        }
        let artifact_bytes = files.get(&artifact_key).ok_or_else(|| {
            KevError::InvalidCapsule(format!(
                "missing declared artifact `{artifact_key}` in .bee capsule"
            ))
        })?;

        for path in files.keys() {
            if path != "manifest.json" && path != &artifact_key {
                return Err(KevError::InvalidCapsule(format!(
                    "unexpected unmanifested entry `{path}` in .bee capsule"
                )));
            }
        }

        self.verify_and_compile(&manifest, artifact_bytes, verifying_key, now_unix_sec)
    }
}

/// Package a signed [`BeeShieldManifest`] and static-template artifact payload into a canonical
/// `.bee` OCI tar capsule (`application/vnd.bulkhead.bee.v1+tar`).
pub fn build_bee_capsule_tar(
    manifest: &BeeShieldManifest,
    artifact_bytes: &[u8],
) -> Result<Vec<u8>, KevError> {
    let artifact_path = sanitize_capsule_path(&manifest.artifact_path)?;
    if artifact_path == "manifest.json" {
        return Err(KevError::InvalidCapsule(
            "manifest artifact_path cannot equal `manifest.json`".to_owned(),
        ));
    }
    let manifest_bytes = serde_json::to_vec_pretty(manifest)?;

    let mut out = Vec::new();
    {
        let mut builder = Builder::new(&mut out);

        let mut mh = Header::new_gnu();
        mh.set_size(manifest_bytes.len() as u64);
        mh.set_mode(0o644);
        mh.set_cksum();
        builder
            .append_data(&mut mh, "manifest.json", manifest_bytes.as_slice())
            .map_err(|e| KevError::InvalidCapsule(format!("tar write manifest.json: {e}")))?;

        let mut ah = Header::new_gnu();
        ah.set_size(artifact_bytes.len() as u64);
        ah.set_mode(0o644);
        ah.set_cksum();
        builder
            .append_data(&mut ah, &artifact_path, artifact_bytes)
            .map_err(|e| KevError::InvalidCapsule(format!("tar write {artifact_path}: {e}")))?;

        builder
            .finish()
            .map_err(|e| KevError::InvalidCapsule(format!("tar finish: {e}")))?;
    }
    if out.len() > BEE_MAX_CAPSULE_BYTES {
        return Err(KevError::InvalidCapsule(format!(
            "capsule size {} exceeds hard limit {BEE_MAX_CAPSULE_BYTES} bytes",
            out.len()
        )));
    }
    Ok(out)
}

/// Verified, compiled post-disclosure `.bee` shield ready for shadow gating or kernel loading.
#[derive(Debug, Clone, PartialEq)]
pub struct AdmittedBeeShield {
    /// Cryptographically verified manifest.
    pub manifest: BeeShieldManifest,
    /// Validated static-template predicate specification.
    pub spec: BeeStaticTemplateSpec,
    /// Current lifecycle state (`Shadow` immediately after admission).
    pub lifecycle: BeeShieldLifecycle,
    /// Compiled bounded deterministic predicate evaluator & kernel BPF map slots.
    pub evaluator: BeePredicateEvaluator,
}

impl AdmittedBeeShield {
    /// Promote this shield into active `Enforcing` mode (`enforce_deny = 1`).
    pub fn promote_to_enforcing(&mut self) {
        self.lifecycle = BeeShieldLifecycle::Enforcing;
        self.evaluator.set_enforcing(true);
    }

    /// Reject this shield after a failed shadow-gate evaluation (`active = 0`).
    pub fn mark_rejected(&mut self) {
        self.lifecycle = BeeShieldLifecycle::Rejected;
        self.evaluator.detach();
    }

    /// Detach this shield immediately (`active = 0`, `enforce_deny = 0`).
    pub fn detach(&mut self) {
        self.lifecycle = BeeShieldLifecycle::Detached;
        self.evaluator.detach();
    }

    /// Returns the compiled C-ABI [`BeeShieldParam`] slots ready to populate
    /// `bulkhead_bee_shields` in `bpf/bpfence_fsm.bpf.c`.
    #[must_use]
    pub fn kernel_slots(&self) -> &[BeeShieldParam] {
        self.evaluator.kernel_slots()
    }
}

/// Evaluation input representing either a kernel LSM event (`socket_connect` / `file_open`)
/// or an L7 protocol boundary event (`SSL_do_handshake` / HTTP request).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeeEvaluationInput {
    /// Guarded symbol / entry point (e.g., `"SSL_do_handshake"`).
    pub symbol: Option<String>,
    /// Socket address family (`AF_INET = 2`, `AF_INET6 = 10`).
    pub addr_family: Option<u8>,
    /// Destination IPv4 address (for `ConnectPortIpv4` predicates).
    pub dst_ipv4: Option<Ipv4Addr>,
    /// Destination TCP/UDP port in host byte order.
    pub dst_port: Option<u16>,
    /// File object ID `(dev << 32 | ino)` (for `FileInodeDev` / `FileFlagsMask`).
    pub file_obj_id: Option<u64>,
    /// File open flags bitmask (`O_WRONLY`, `O_RDWR`, etc.).
    pub file_flags: u32,
    /// Current task confidentiality taint bitmask.
    pub taint_c: u32,
    /// Current task integrity lattice bitmask.
    pub taint_i: u16,
    /// Optional L7 protocol payload bytes (e.g., TLS ClientHello / RPC frame).
    pub payload: Vec<u8>,
    /// Optional L7 headers (e.g., HTTP / gRPC metadata).
    pub headers: BTreeMap<String, String>,
}

/// Deterministic verdict returned by [`BeePredicateEvaluator::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BeeEvalVerdict {
    /// No shield predicate matched - traffic/operation allowed.
    Allow,
    /// Shield TTL has expired - fail-open allow.
    AllowExpired,
    /// Shield has been detached - fail-open allow.
    AllowDetached,
    /// Shield matched in `Shadow` mode (would deny if promoted; no live block).
    ShadowMatch {
        /// Identifier of the matching shield.
        shield_id: String,
        /// Matched bounded slot index (`0..8`).
        slot_index: usize,
        /// Human-readable description of the matched rule.
        matched_rule: String,
    },
    /// Shield matched in `Enforcing` mode - actively blocked (`-EACCES` / HTTP deny status).
    Deny {
        /// Identifier of the blocking shield.
        shield_id: String,
        /// Matched bounded slot index (`0..8`).
        slot_index: usize,
        /// Expected denial HTTP/RPC status code (from manifest, excluded from watchdog SLA).
        status_code: u16,
        /// Human-readable description of the matched rule.
        matched_rule: String,
    },
}

impl BeeEvalVerdict {
    /// Returns `true` if a shield predicate matched (either `ShadowMatch` or `Deny`).
    #[must_use]
    pub const fn is_matched(&self) -> bool {
        matches!(self, Self::ShadowMatch { .. } | Self::Deny { .. })
    }

    /// Returns `true` if the operation was actively denied (`Enforcing` match).
    #[must_use]
    pub const fn is_denied(&self) -> bool {
        matches!(self, Self::Deny { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CompiledRule {
    KernelSlot {
        param: BeeShieldParam,
        label: String,
    },
    PayloadMaxLen {
        symbol: String,
        max_bytes: usize,
        label: String,
    },
    PayloadForbiddenBytes {
        symbol: String,
        needle: Vec<u8>,
        max_offset: Option<usize>,
        label: String,
    },
    HeaderValueBound {
        header_name_lower: String,
        max_len: usize,
        label: String,
    },
}

/// Bounded (`<= 8` slots) deterministic predicate evaluator compiled from a validated
/// post-disclosure `.bee` static template specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeePredicateEvaluator {
    shield_id: String,
    shield_id_hash: u64,
    expires_at: u64,
    deny_status_code: u16,
    active: bool,
    enforcing: bool,
    kernel_slots: Vec<BeeShieldParam>,
    rules: Vec<CompiledRule>,
}

impl BeePredicateEvaluator {
    /// Compile a validated [`BeeStaticTemplateSpec`] bound to `manifest` into a deterministic
    /// evaluator (initialized in `Shadow` mode: `active = true`, `enforcing = false`).
    pub fn compile(
        manifest: &BeeShieldManifest,
        spec: &BeeStaticTemplateSpec,
    ) -> Result<Self, KevError> {
        if spec.template_version != BEE_TEMPLATE_VERSION_V1 {
            return Err(KevError::InvalidPredicate(format!(
                "unsupported template_version `{}` (expected `{BEE_TEMPLATE_VERSION_V1}`)",
                spec.template_version
            )));
        }
        if !spec.is_static_template {
            return Err(KevError::ShieldRejected(
                "non-static / dynamic .bee bytecode is strictly forbidden".to_owned(),
            ));
        }
        if spec.rules.is_empty() {
            return Err(KevError::InvalidPredicate(
                "static-template spec must declare at least 1 predicate rule".to_owned(),
            ));
        }
        if spec.rules.len() > BEE_SCAN_SLOTS {
            return Err(KevError::SlotCapacityExceeded {
                requested: spec.rules.len(),
                max: BEE_SCAN_SLOTS,
            });
        }

        let shield_id_hash = compute_shield_id_hash(&manifest.shield_id);
        let expires_ns = manifest.expires_at.saturating_mul(1_000_000_000);
        let deny_status_code = manifest
            .expected_deny_status_codes
            .first()
            .copied()
            .unwrap_or(DEFAULT_BEE_DENY_STATUS_CODE);

        let mut kernel_slots = Vec::new();
        let mut rules = Vec::with_capacity(spec.rules.len());

        for rule in &spec.rules {
            match rule {
                BeeStaticPredicateRule::ConnectPortIpv4 {
                    ipv4,
                    prefix_len,
                    port,
                } => {
                    if *prefix_len > 32 {
                        return Err(KevError::InvalidPredicate(format!(
                            "IPv4 prefix_len {prefix_len} exceeds 32"
                        )));
                    }
                    if ipv4.is_none() && port.is_none() {
                        return Err(KevError::InvalidPredicate(
                            "ConnectPortIpv4 must specify at least ipv4 or port".to_owned(),
                        ));
                    }
                    if *port == Some(0) {
                        return Err(KevError::InvalidPredicate(
                            "ConnectPortIpv4 port must be non-zero (1..=65535)".to_owned(),
                        ));
                    }
                    let (match_ipv4_be, match_ipv4_mask_be) = match ipv4 {
                        Some(addr) => {
                            let ip_be = u32::from_be_bytes(addr.octets()).to_be();
                            let mask_host = ipv4_prefix_mask(*prefix_len);
                            (ip_be, mask_host.to_be())
                        }
                        None => (0, 0),
                    };
                    let match_port_be = port.map_or(0, u16::to_be);
                    let param = BeeShieldParam {
                        shield_id_hash,
                        expires_ns,
                        match_obj_id: 0,
                        match_ipv4_be,
                        match_ipv4_mask_be,
                        match_flags_mask: 0,
                        match_port_be,
                        match_taint_i_mask: 0,
                        pred_kind: BeePredicateKind::ConnectPortIpv4 as u8,
                        addr_family: AF_INET_U8,
                        enforce_deny: 0,
                        active: 1,
                        hit_count: 0,
                    };
                    let label =
                        format!("CONNECT_PORT_IPV4(ipv4={ipv4:?}/{prefix_len}, port={port:?})");
                    kernel_slots.push(param);
                    rules.push(CompiledRule::KernelSlot { param, label });
                }
                BeeStaticPredicateRule::ConnectFamily { addr_family } => {
                    if *addr_family == 0 {
                        return Err(KevError::InvalidPredicate(
                            "ConnectFamily requires non-zero addr_family".to_owned(),
                        ));
                    }
                    let param = BeeShieldParam {
                        shield_id_hash,
                        expires_ns,
                        match_obj_id: 0,
                        match_ipv4_be: 0,
                        match_ipv4_mask_be: 0,
                        match_flags_mask: 0,
                        match_port_be: 0,
                        match_taint_i_mask: 0,
                        pred_kind: BeePredicateKind::ConnectFamily as u8,
                        addr_family: *addr_family,
                        enforce_deny: 0,
                        active: 1,
                        hit_count: 0,
                    };
                    let label = format!("CONNECT_FAMILY(family={addr_family})");
                    kernel_slots.push(param);
                    rules.push(CompiledRule::KernelSlot { param, label });
                }
                BeeStaticPredicateRule::FileInodeDev { obj_id } => {
                    if *obj_id == 0 {
                        return Err(KevError::InvalidPredicate(
                            "FileInodeDev requires non-zero obj_id".to_owned(),
                        ));
                    }
                    let param = BeeShieldParam {
                        shield_id_hash,
                        expires_ns,
                        match_obj_id: *obj_id,
                        match_ipv4_be: 0,
                        match_ipv4_mask_be: 0,
                        match_flags_mask: 0,
                        match_port_be: 0,
                        match_taint_i_mask: 0,
                        pred_kind: BeePredicateKind::FileInodeDev as u8,
                        addr_family: 0,
                        enforce_deny: 0,
                        active: 1,
                        hit_count: 0,
                    };
                    let label = format!("FILE_INODE_DEV(obj_id=0x{obj_id:x})");
                    kernel_slots.push(param);
                    rules.push(CompiledRule::KernelSlot { param, label });
                }
                BeeStaticPredicateRule::FileFlagsMask { obj_id, flags_mask } => {
                    if *flags_mask == 0 {
                        return Err(KevError::InvalidPredicate(
                            "FileFlagsMask requires non-zero flags_mask".to_owned(),
                        ));
                    }
                    let param = BeeShieldParam {
                        shield_id_hash,
                        expires_ns,
                        match_obj_id: obj_id.unwrap_or(0),
                        match_ipv4_be: 0,
                        match_ipv4_mask_be: 0,
                        match_flags_mask: *flags_mask,
                        match_port_be: 0,
                        match_taint_i_mask: 0,
                        pred_kind: BeePredicateKind::FileFlagsMask as u8,
                        addr_family: 0,
                        enforce_deny: 0,
                        active: 1,
                        hit_count: 0,
                    };
                    let label =
                        format!("FILE_FLAGS_MASK(obj_id={obj_id:?}, mask=0x{flags_mask:x})");
                    kernel_slots.push(param);
                    rules.push(CompiledRule::KernelSlot { param, label });
                }
                BeeStaticPredicateRule::TaintEgress {
                    taint_c_mask,
                    taint_i_mask,
                } => {
                    if *taint_c_mask == 0 && *taint_i_mask == 0 {
                        return Err(KevError::InvalidPredicate(
                            "TaintEgress requires non-zero taint_c_mask or taint_i_mask".to_owned(),
                        ));
                    }
                    let param = BeeShieldParam {
                        shield_id_hash,
                        expires_ns,
                        match_obj_id: 0,
                        match_ipv4_be: 0,
                        match_ipv4_mask_be: 0,
                        match_flags_mask: *taint_c_mask,
                        match_port_be: 0,
                        match_taint_i_mask: *taint_i_mask,
                        pred_kind: BeePredicateKind::TaintEgress as u8,
                        addr_family: 0,
                        enforce_deny: 0,
                        active: 1,
                        hit_count: 0,
                    };
                    let label = format!(
                        "TAINT_EGRESS(taint_c=0x{taint_c_mask:x}, taint_i=0x{taint_i_mask:x})"
                    );
                    kernel_slots.push(param);
                    rules.push(CompiledRule::KernelSlot { param, label });
                }
                BeeStaticPredicateRule::PayloadMaxLen { symbol, max_bytes } => {
                    if symbol.trim().is_empty() {
                        return Err(KevError::InvalidPredicate(
                            "PayloadMaxLen requires non-empty symbol".to_owned(),
                        ));
                    }
                    let label = format!("PAYLOAD_MAX_LEN(symbol={symbol}, max_bytes={max_bytes})");
                    rules.push(CompiledRule::PayloadMaxLen {
                        symbol: symbol.clone(),
                        max_bytes: *max_bytes,
                        label,
                    });
                }
                BeeStaticPredicateRule::PayloadForbiddenBytes {
                    symbol,
                    needle_hex,
                    max_offset,
                } => {
                    if symbol.trim().is_empty() {
                        return Err(KevError::InvalidPredicate(
                            "PayloadForbiddenBytes requires non-empty symbol".to_owned(),
                        ));
                    }
                    let needle = hex::decode(needle_hex).map_err(|err| {
                        KevError::InvalidPredicate(format!(
                            "invalid hex needle `{needle_hex}`: {err}"
                        ))
                    })?;
                    if needle.is_empty() || needle.len() > 256 {
                        return Err(KevError::InvalidPredicate(format!(
                            "needle length {} must be in 1..=256 bytes",
                            needle.len()
                        )));
                    }
                    let label = format!(
                        "PAYLOAD_FORBIDDEN_BYTES(symbol={symbol}, len={})",
                        needle.len()
                    );
                    rules.push(CompiledRule::PayloadForbiddenBytes {
                        symbol: symbol.clone(),
                        needle,
                        max_offset: *max_offset,
                        label,
                    });
                }
                BeeStaticPredicateRule::HeaderValueBound {
                    header_name,
                    max_len,
                } => {
                    if header_name.trim().is_empty() {
                        return Err(KevError::InvalidPredicate(
                            "HeaderValueBound requires non-empty header_name".to_owned(),
                        ));
                    }
                    let label =
                        format!("HEADER_VALUE_BOUND(header={header_name}, max_len={max_len})");
                    rules.push(CompiledRule::HeaderValueBound {
                        header_name_lower: header_name.to_ascii_lowercase(),
                        max_len: *max_len,
                        label,
                    });
                }
            }
        }

        Ok(Self {
            shield_id: manifest.shield_id.clone(),
            shield_id_hash,
            expires_at: manifest.expires_at,
            deny_status_code,
            active: true,
            enforcing: false,
            kernel_slots,
            rules,
        })
    }

    /// Return the truncated 64-bit BLAKE3 shield ID hash (`bee_shield_param.shield_id_hash`).
    #[must_use]
    pub const fn shield_id_hash(&self) -> u64 {
        self.shield_id_hash
    }

    /// Return the bounded C-ABI kernel slot slice (`<= 8` entries) for `bulkhead_bee_shields`.
    #[must_use]
    pub fn kernel_slots(&self) -> &[BeeShieldParam] {
        &self.kernel_slots
    }

    /// Return the number of compiled predicate rules (`1..=8`).
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Returns `true` if the evaluator is currently active (not detached).
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Returns `true` if the evaluator is in `Enforcing` mode (`enforce_deny = 1`).
    #[must_use]
    pub const fn is_enforcing(&self) -> bool {
        self.enforcing
    }

    /// Toggle `Enforcing` (`true`) vs. `Shadow` (`false`) mode across evaluator and kernel slots.
    pub fn set_enforcing(&mut self, enforcing: bool) {
        self.enforcing = enforcing;
        let flag = u8::from(enforcing);
        for slot in &mut self.kernel_slots {
            slot.enforce_deny = flag;
        }
        for rule in &mut self.rules {
            if let CompiledRule::KernelSlot { param, .. } = rule {
                param.enforce_deny = flag;
            }
        }
    }

    /// Immediately detach this evaluator and zero `active` on all kernel slots.
    pub fn detach(&mut self) {
        self.active = false;
        self.enforcing = false;
        for slot in &mut self.kernel_slots {
            slot.active = 0;
            slot.enforce_deny = 0;
        }
        for rule in &mut self.rules {
            if let CompiledRule::KernelSlot { param, .. } = rule {
                param.active = 0;
                param.enforce_deny = 0;
            }
        }
    }

    /// Deterministically evaluate an input against all bounded static-template slots.
    #[must_use]
    pub fn evaluate(&self, input: &BeeEvaluationInput, now_unix_sec: u64) -> BeeEvalVerdict {
        if !self.active {
            return BeeEvalVerdict::AllowDetached;
        }
        if now_unix_sec > self.expires_at {
            return BeeEvalVerdict::AllowExpired;
        }

        for (slot_index, rule) in self.rules.iter().enumerate() {
            if slot_index >= BEE_SCAN_SLOTS {
                break;
            }
            if let Some(matched_rule) = eval_compiled_rule(rule, input) {
                if self.enforcing {
                    return BeeEvalVerdict::Deny {
                        shield_id: self.shield_id.clone(),
                        slot_index,
                        status_code: self.deny_status_code,
                        matched_rule: matched_rule.to_owned(),
                    };
                }
                return BeeEvalVerdict::ShadowMatch {
                    shield_id: self.shield_id.clone(),
                    slot_index,
                    matched_rule: matched_rule.to_owned(),
                };
            }
        }

        BeeEvalVerdict::Allow
    }
}

/// Compute truncated 64-bit little-endian BLAKE3 hash of `shield_id` matching
/// `struct bee_shield_param.shield_id_hash`.
#[must_use]
pub fn compute_shield_id_hash(shield_id: &str) -> u64 {
    let digest = blake3::hash(shield_id.as_bytes());
    let b = digest.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn eval_compiled_rule<'a>(rule: &'a CompiledRule, input: &BeeEvaluationInput) -> Option<&'a str> {
    match rule {
        CompiledRule::KernelSlot { param, label } => {
            if eval_kernel_slot(param, input) {
                Some(label.as_str())
            } else {
                None
            }
        }
        CompiledRule::PayloadMaxLen {
            symbol,
            max_bytes,
            label,
        } => {
            if symbol_matches(symbol, input.symbol.as_deref()) && input.payload.len() > *max_bytes {
                Some(label.as_str())
            } else {
                None
            }
        }
        CompiledRule::PayloadForbiddenBytes {
            symbol,
            needle,
            max_offset,
            label,
        } => {
            if !symbol_matches(symbol, input.symbol.as_deref()) {
                return None;
            }
            let haystack = match max_offset {
                Some(limit) => &input.payload[..input.payload.len().min(*limit)],
                None => input.payload.as_slice(),
            };
            if contains_subslice(haystack, needle) {
                Some(label.as_str())
            } else {
                None
            }
        }
        CompiledRule::HeaderValueBound {
            header_name_lower,
            max_len,
            label,
        } => {
            let hit = input
                .headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case(header_name_lower) && v.len() > *max_len);
            if hit {
                Some(label.as_str())
            } else {
                None
            }
        }
    }
}

/// Exact user-space mirror of `bpfence_eval_bee_connect` & `bpfence_eval_bee_file`
/// in `bpf/bpfence_fsm.bpf.c`.
fn eval_kernel_slot(p: &BeeShieldParam, input: &BeeEvaluationInput) -> bool {
    if p.active == 0 {
        return false;
    }

    match p.pred_kind {
        x if x == BeePredicateKind::ConnectPortIpv4 as u8 => {
            let family_is_ipv4 = input.addr_family == Some(AF_INET_U8) || input.dst_ipv4.is_some();
            if !family_is_ipv4 {
                return false;
            }
            let ip_ok = if p.match_ipv4_be == 0 && p.match_ipv4_mask_be == 0 {
                true
            } else if let Some(ip) = input.dst_ipv4 {
                let ipv4_be = u32::from_be_bytes(ip.octets()).to_be();
                (ipv4_be & p.match_ipv4_mask_be) == (p.match_ipv4_be & p.match_ipv4_mask_be)
            } else {
                false
            };
            let port_ok = if p.match_port_be == 0 {
                true
            } else if let Some(port) = input.dst_port {
                port.to_be() == p.match_port_be
            } else {
                false
            };
            ip_ok && port_ok
        }
        x if x == BeePredicateKind::ConnectFamily as u8 => {
            p.addr_family != 0 && input.addr_family == Some(p.addr_family)
        }
        x if x == BeePredicateKind::FileInodeDev as u8 => {
            p.match_obj_id != 0 && input.file_obj_id == Some(p.match_obj_id)
        }
        x if x == BeePredicateKind::FileFlagsMask as u8 => {
            let obj_ok = p.match_obj_id == 0 || input.file_obj_id == Some(p.match_obj_id);
            obj_ok && (input.file_flags & p.match_flags_mask) != 0
        }
        x if x == BeePredicateKind::TaintEgress as u8 => {
            let c_hit = p.match_flags_mask == 0 || (input.taint_c & p.match_flags_mask) != 0;
            let i_hit = p.match_taint_i_mask == 0 || (input.taint_i & p.match_taint_i_mask) != 0;
            c_hit && i_hit
        }
        _ => false,
    }
}

fn symbol_matches(rule_symbol: &str, observed_symbol: Option<&str>) -> bool {
    if rule_symbol == "*" {
        return true;
    }
    observed_symbol == Some(rule_symbol)
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn ipv4_prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - u32::from(prefix_len))
    }
}

fn reject_dynamic_bytecode(bytes: &[u8]) -> Result<(), KevError> {
    if bytes.is_empty() {
        return Err(KevError::ShieldRejected(
            "empty .bee artifact payload".to_owned(),
        ));
    }
    if bytes.starts_with(b"\x7fELF") {
        return Err(KevError::ShieldRejected(
            "raw ELF / dynamic eBPF bytecode is strictly forbidden (static template JSON only)"
                .to_owned(),
        ));
    }
    if bytes.starts_with(b"\x00asm") {
        return Err(KevError::ShieldRejected(
            "raw unverified Wasm bytecode is forbidden in static-template admission mode"
                .to_owned(),
        ));
    }
    if bytes.starts_with(b"#!") {
        return Err(KevError::ShieldRejected(
            "dynamic executable script payload is strictly forbidden".to_owned(),
        ));
    }
    if bytes.len() >= 4
        && matches!(
            [bytes[0], bytes[1], bytes[2], bytes[3]],
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xcf, 0xfa, 0xed, 0xfe]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
        )
    {
        return Err(KevError::ShieldRejected(
            "native binary bytecode payload is strictly forbidden".to_owned(),
        ));
    }
    Ok(())
}

fn sanitize_capsule_path(raw: &str) -> Result<String, KevError> {
    if raw.contains('\0') || raw != raw.trim() {
        return Err(KevError::InvalidCapsule(format!(
            "unsafe or malformed capsule entry path `{raw}`"
        )));
    }
    let trimmed = raw.trim_start_matches("./");
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.contains('\\')
        || trimmed
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(KevError::InvalidCapsule(format!(
            "unsafe or malformed capsule entry path `{raw}`"
        )));
    }
    Ok(trimmed.to_owned())
}

// =============================================================================
// Pure-Rust Zero-Dependency Wasm MVP Pre-Admission Validator (`EnvoyWasm` .bee)
// =============================================================================

const WASM_V1_PREAMBLE: &[u8; 8] = b"\x00asm\x01\x00\x00\x00";
const MAX_WASM_SECTIONS: usize = 128;
const MAX_WASM_IMPORTS_OR_EXPORTS: u32 = 256;

/// Pure-Rust, zero-dependency, `#![forbid(unsafe_code)]` Wasm MVP pre-admission validator for
/// `CAISSON`-compiled `EnvoyWasm` `.bee` shields using the default `64 KiB` ceiling
/// ([`BEE_MAX_ENVOY_WASM_BYTES`]).
pub fn validate_envoy_wasm_mvp(bytes: &[u8]) -> Result<VerifiedWasmSummary, KevError> {
    validate_envoy_wasm_mvp_bytes(bytes, BEE_MAX_ENVOY_WASM_BYTES)
}

/// Pure-Rust, zero-dependency, `#![forbid(unsafe_code)]` Wasm MVP pre-admission validator for
/// `CAISSON`-compiled `EnvoyWasm` `.bee` shields with an explicit byte-length ceiling
/// (hard-clamped to `<= BEE_MAX_ENVOY_WASM_BYTES` = `64 KiB`).
///
/// Enforces:
/// 1. Exact 8-byte Wasm v1 preamble (`\x00asm\x01\x00\x00\x00`) and `len <= max_bytes <= 64 KiB`
/// 2. Bounded checked-arithmetic section walk with canonical section ordering & zero duplicates
/// 3. Hard rejection of `start` section (`id == 8`), exception-handling `tag` section (`id == 13`),
///    and any unknown section ID (`> 12`)
/// 4. Strict `Import` section (`id == 2`) allowlist: ZERO `wasi_snapshot_preview1` /
///    `wasi_unstable` / non-`env` imports - ONLY allowlisted `env.proxy_*` functions and
///    bounded `env.memory` (`<= 16` pages)
/// 5. Bounded `Memory` section (`id == 5`): single MVP linear memory, no threads/memory64,
///    `initial <= 16` pages and bounded `max <= 16` pages (`1 MiB`)
/// 6. Valid `Export` section (`id == 7`) declaring at least one recognized Proxy-Wasm / `CAISSON`
///    ABI entrypoint (`proxy_abi_version_0_2_1`, `caisson_abi_v1`, `proxy_on_request_headers`,
///    `proxy_on_downstream_data`, or `proxy_on_request_body`)
pub fn validate_envoy_wasm_mvp_bytes(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<VerifiedWasmSummary, KevError> {
    if max_bytes == 0 {
        return Err(KevError::ShieldRejected(
            "max_bytes ceiling for EnvoyWasm validation must be >= 1".to_owned(),
        ));
    }
    let effective_max = max_bytes.min(BEE_MAX_ENVOY_WASM_BYTES);
    if bytes.is_empty() {
        return Err(KevError::ShieldRejected(
            "empty EnvoyWasm .bee artifact payload".to_owned(),
        ));
    }
    if bytes.len() > effective_max {
        return Err(KevError::ShieldRejected(format!(
            "EnvoyWasm binary size {} bytes exceeds hard ceiling {effective_max} bytes",
            bytes.len()
        )));
    }
    if bytes.len() < WASM_V1_PREAMBLE.len() || &bytes[..8] != WASM_V1_PREAMBLE {
        return Err(KevError::ShieldRejected(
            "invalid Wasm v1 preamble (expected `\\x00asm\\x01\\x00\\x00\\x00`)".to_owned(),
        ));
    }

    let mut pos = WASM_V1_PREAMBLE.len();
    let mut section_count = 0usize;
    let mut seen_standard_mask: u16 = 0;
    let mut last_ordered_section: u8 = 0;
    let mut imports: Vec<String> = Vec::new();
    let mut exports: Vec<String> = Vec::new();
    let mut has_imported_memory = false;
    let mut initial_memory_pages: Option<u32> = None;
    let mut max_memory_pages: Option<u32> = None;
    let mut min_data_segment_start: Option<u32> = None;
    let mut max_data_segment_end: u32 = 0;

    while pos < bytes.len() {
        section_count = section_count.saturating_add(1);
        if section_count > MAX_WASM_SECTIONS {
            return Err(KevError::ShieldRejected(format!(
                "Wasm module exceeds maximum allowed section count ({MAX_WASM_SECTIONS})"
            )));
        }

        let section_id = read_wasm_u8(bytes, &mut pos)?;
        let section_size = read_wasm_leb_u32(bytes, &mut pos)? as usize;
        let section_end = pos.checked_add(section_size).ok_or_else(|| {
            KevError::ShieldRejected("Wasm section length arithmetic overflow".to_owned())
        })?;
        if section_end > bytes.len() {
            return Err(KevError::ShieldRejected(format!(
                "truncated Wasm section id={section_id} (declared end {section_end} > {} bytes)",
                bytes.len()
            )));
        }
        let sec = &bytes[pos..section_end];
        pos = section_end;

        match section_id {
            0 => {
                // Custom section: must begin with a valid UTF-8 section name within bounds.
                let mut c = 0usize;
                let _name = read_wasm_name(sec, &mut c)?;
            }
            8 => {
                return Err(KevError::ShieldRejected(
                    "Wasm `start` section (id=8) is forbidden in EnvoyWasm .bee shields (no hidden init state)"
                        .to_owned(),
                ));
            }
            13 => {
                return Err(KevError::ShieldRejected(
                    "Wasm exception-handling `tag` section (id=13) is forbidden in EnvoyWasm .bee shields"
                        .to_owned(),
                ));
            }
            1..=7 | 9..=12 => {
                let bit = 1u16 << section_id;
                if (seen_standard_mask & bit) != 0 {
                    return Err(KevError::ShieldRejected(format!(
                        "duplicate Wasm standard section id={section_id}"
                    )));
                }
                if section_id == 12 {
                    // Per Wasm spec, DataCount (12) must appear before Code (10) and Data (11).
                    let code_or_data = (1u16 << 10) | (1u16 << 11);
                    if (seen_standard_mask & code_or_data) != 0 {
                        return Err(KevError::ShieldRejected(
                            "out-of-order Wasm DataCount section (id=12 after Code/Data)"
                                .to_owned(),
                        ));
                    }
                } else {
                    if section_id <= last_ordered_section {
                        return Err(KevError::ShieldRejected(format!(
                            "out-of-order Wasm section id={section_id} after id={last_ordered_section}"
                        )));
                    }
                    last_ordered_section = section_id;
                }
                seen_standard_mask |= bit;

                match section_id {
                    2 => {
                        parse_and_validate_import_section(
                            sec,
                            &mut imports,
                            &mut has_imported_memory,
                            &mut initial_memory_pages,
                            &mut max_memory_pages,
                        )?;
                    }
                    5 => {
                        parse_and_validate_memory_section(
                            sec,
                            has_imported_memory,
                            &mut initial_memory_pages,
                            &mut max_memory_pages,
                        )?;
                    }
                    7 => {
                        parse_and_validate_export_section(sec, &mut exports)?;
                    }
                    11 => {
                        parse_and_validate_data_section(
                            sec,
                            &mut min_data_segment_start,
                            &mut max_data_segment_end,
                        )?;
                    }
                    _ => {}
                }
            }
            other => {
                return Err(KevError::ShieldRejected(format!(
                    "unknown or unsupported Wasm section id={other}"
                )));
            }
        }
    }

    let has_abi_export = exports
        .iter()
        .any(|name| REQUIRED_ENVOY_WASM_ABI_EXPORTS.contains(&name.as_str()));
    if !has_abi_export {
        return Err(KevError::ShieldRejected(format!(
            "EnvoyWasm module missing required Proxy-Wasm/CAISSON ABI export (expected one of: {})",
            REQUIRED_ENVOY_WASM_ABI_EXPORTS.join(", ")
        )));
    }

    Ok(VerifiedWasmSummary {
        byte_len: bytes.len(),
        wasm_blake3: blake3_digest_str(bytes),
        section_count,
        imports,
        exports,
        initial_memory_pages,
        max_memory_pages,
        min_data_segment_start,
        max_data_segment_end,
    })
}

fn parse_and_validate_data_section(
    sec: &[u8],
    min_start: &mut Option<u32>,
    max_end: &mut u32,
) -> Result<(), KevError> {
    let mut c = 0usize;
    let count = read_wasm_leb_u32(sec, &mut c)?;
    if count > MAX_WASM_IMPORTS_OR_EXPORTS {
        return Err(KevError::ShieldRejected(format!(
            "Wasm data segment count {count} exceeds cap {MAX_WASM_IMPORTS_OR_EXPORTS}"
        )));
    }
    for _ in 0..count {
        let mode = read_wasm_leb_u32(sec, &mut c)?;
        match mode {
            0 => {
                // Active data segment for memory 0: offset init expr (i32.const <off> + end)
                let offset = read_wasm_i32_const_expr(sec, &mut c)?;
                let len = read_wasm_leb_u32(sec, &mut c)?;
                let end_pos = c.checked_add(len as usize).ok_or_else(|| {
                    KevError::ShieldRejected("Wasm data segment length overflow".to_owned())
                })?;
                if end_pos > sec.len() {
                    return Err(KevError::ShieldRejected(
                        "truncated Wasm data segment bytes".to_owned(),
                    ));
                }
                c = end_pos;
                if len > 0 {
                    *min_start = Some(match *min_start {
                        Some(cur) => cur.min(offset),
                        None => offset,
                    });
                    *max_end = (*max_end).max(offset.saturating_add(len));
                }
            }
            1 => {
                // Passive data segment (no memory offset)
                let len = read_wasm_leb_u32(sec, &mut c)?;
                let end_pos = c.checked_add(len as usize).ok_or_else(|| {
                    KevError::ShieldRejected("Wasm passive data segment length overflow".to_owned())
                })?;
                if end_pos > sec.len() {
                    return Err(KevError::ShieldRejected(
                        "truncated Wasm passive data segment bytes".to_owned(),
                    ));
                }
                c = end_pos;
            }
            other => {
                return Err(KevError::ShieldRejected(format!(
                    "unsupported Wasm data segment mode {other} in EnvoyWasm MVP shield"
                )));
            }
        }
    }
    if c != sec.len() {
        return Err(KevError::ShieldRejected(
            "trailing unparsed bytes inside Wasm Data section".to_owned(),
        ));
    }
    Ok(())
}

fn read_wasm_i32_const_expr(buf: &[u8], pos: &mut usize) -> Result<u32, KevError> {
    let op = read_wasm_u8(buf, pos)?;
    if op != 0x41 {
        return Err(KevError::ShieldRejected(format!(
            "unsupported Wasm data segment offset opcode 0x{op:02x} (expected i32.const 0x41)"
        )));
    }
    let val = read_wasm_leb_i32(buf, pos)?;
    let end_op = read_wasm_u8(buf, pos)?;
    if end_op != 0x0b {
        return Err(KevError::ShieldRejected(format!(
            "expected Wasm expr end opcode 0x0b, got 0x{end_op:02x}"
        )));
    }
    u32::try_from(val).map_err(|_| {
        KevError::ShieldRejected(format!("negative Wasm data segment offset {val} rejected"))
    })
}

fn read_wasm_leb_i32(buf: &[u8], pos: &mut usize) -> Result<i32, KevError> {
    let mut result: i32 = 0;
    let mut shift: u32 = 0;
    for byte_idx in 0..5u8 {
        let byte = read_wasm_u8(buf, pos)?;
        result |= i32::from(byte & 0x7f).wrapping_shl(shift);
        shift += 7;
        if (byte & 0x80) == 0 {
            if shift < 32 && (byte & 0x40) != 0 {
                result |= !0i32 << shift;
            }
            if byte_idx == 4 {
                let sign_bits = byte & 0x70;
                let neg = (byte & 0x08) != 0;
                if (!neg && sign_bits != 0) || (neg && sign_bits != 0x70) {
                    return Err(KevError::ShieldRejected(
                        "overflow in i32 SLEB128 in Wasm binary".to_owned(),
                    ));
                }
            }
            return Ok(result);
        }
    }
    Err(KevError::ShieldRejected(
        "unterminated i32 SLEB128 in Wasm binary".to_owned(),
    ))
}

fn parse_and_validate_import_section(
    sec: &[u8],
    imports: &mut Vec<String>,
    has_imported_memory: &mut bool,
    initial_memory_pages: &mut Option<u32>,
    max_memory_pages: &mut Option<u32>,
) -> Result<(), KevError> {
    let mut c = 0usize;
    let count = read_wasm_leb_u32(sec, &mut c)?;
    if count > MAX_WASM_IMPORTS_OR_EXPORTS {
        return Err(KevError::ShieldRejected(format!(
            "Wasm import count {count} exceeds cap {MAX_WASM_IMPORTS_OR_EXPORTS}"
        )));
    }

    for _ in 0..count {
        let module = read_wasm_name(sec, &mut c)?;
        let field = read_wasm_name(sec, &mut c)?;
        let kind = read_wasm_u8(sec, &mut c)?;

        if module != "env" {
            return Err(KevError::ShieldRejected(format!(
                "disallowed Wasm host import `{module}.{field}`: only allowlisted `env.proxy_*` and `env.memory` imports are permitted"
            )));
        }
        if !ALLOWED_ENVOY_WASM_ENV_IMPORTS.contains(&field) {
            return Err(KevError::ShieldRejected(format!(
                "disallowed Wasm `env` host import `env.{field}`: only allowlisted `env.proxy_*` and `env.memory` imports are permitted"
            )));
        }

        if field == "memory" {
            if kind != 0x02 {
                return Err(KevError::ShieldRejected(format!(
                    "Wasm import `env.memory` must have memory import kind 0x02, got 0x{kind:02x}"
                )));
            }
            if *has_imported_memory {
                return Err(KevError::ShieldRejected(
                    "Wasm MVP forbids importing multiple linear memories".to_owned(),
                ));
            }
            let (min_pages, max_pages) = read_wasm_memory_limits(sec, &mut c)?;
            *has_imported_memory = true;
            *initial_memory_pages = Some(min_pages);
            *max_memory_pages = max_pages;
        } else {
            if kind != 0x00 {
                return Err(KevError::ShieldRejected(format!(
                    "Wasm import `env.{field}` must be a function import (kind 0x00), got 0x{kind:02x}"
                )));
            }
            let _type_idx = read_wasm_leb_u32(sec, &mut c)?;
        }

        imports.push(format!("{module}.{field}"));
    }

    if c != sec.len() {
        return Err(KevError::ShieldRejected(
            "trailing unparsed bytes inside Wasm Import section".to_owned(),
        ));
    }
    Ok(())
}

fn parse_and_validate_memory_section(
    sec: &[u8],
    has_imported_memory: bool,
    initial_memory_pages: &mut Option<u32>,
    max_memory_pages: &mut Option<u32>,
) -> Result<(), KevError> {
    let mut c = 0usize;
    let count = read_wasm_leb_u32(sec, &mut c)?;
    if count > 1 || (count == 1 && has_imported_memory) {
        return Err(KevError::ShieldRejected(
            "Wasm MVP allows at most one linear memory".to_owned(),
        ));
    }
    if count == 1 {
        let (min_pages, max_pages) = read_wasm_memory_limits(sec, &mut c)?;
        *initial_memory_pages = Some(min_pages);
        *max_memory_pages = max_pages;
    }
    if c != sec.len() {
        return Err(KevError::ShieldRejected(
            "trailing unparsed bytes inside Wasm Memory section".to_owned(),
        ));
    }
    Ok(())
}

fn parse_and_validate_export_section(
    sec: &[u8],
    exports: &mut Vec<String>,
) -> Result<(), KevError> {
    let mut c = 0usize;
    let count = read_wasm_leb_u32(sec, &mut c)?;
    if count > MAX_WASM_IMPORTS_OR_EXPORTS {
        return Err(KevError::ShieldRejected(format!(
            "Wasm export count {count} exceeds cap {MAX_WASM_IMPORTS_OR_EXPORTS}"
        )));
    }
    let mut seen_names: BTreeSet<&str> = BTreeSet::new();
    for _ in 0..count {
        let name = read_wasm_name(sec, &mut c)?;
        let kind = read_wasm_u8(sec, &mut c)?;
        match kind {
            0x00..=0x03 => {}
            0x04 => {
                return Err(KevError::ShieldRejected(
                    "Wasm exception-handling tag export (kind 0x04) is forbidden".to_owned(),
                ));
            }
            other => {
                return Err(KevError::ShieldRejected(format!(
                    "unsupported Wasm export kind 0x{other:02x}"
                )));
            }
        }
        let _idx = read_wasm_leb_u32(sec, &mut c)?;
        if !seen_names.insert(name) {
            return Err(KevError::ShieldRejected(format!(
                "duplicate Wasm export name `{name}`"
            )));
        }
        exports.push(name.to_owned());
    }
    if c != sec.len() {
        return Err(KevError::ShieldRejected(
            "trailing unparsed bytes inside Wasm Export section".to_owned(),
        ));
    }
    Ok(())
}

fn read_wasm_memory_limits(sec: &[u8], pos: &mut usize) -> Result<(u32, Option<u32>), KevError> {
    let flags = read_wasm_u8(sec, pos)?;
    match flags {
        0x00 => {
            let min_pages = read_wasm_leb_u32(sec, pos)?;
            if min_pages > BEE_MAX_ENVOY_WASM_MEMORY_PAGES {
                return Err(KevError::ShieldRejected(format!(
                    "Wasm initial linear memory ({min_pages} pages) exceeds max {BEE_MAX_ENVOY_WASM_MEMORY_PAGES} pages (1 MiB)"
                )));
            }
            Ok((min_pages, None))
        }
        0x01 => {
            let min_pages = read_wasm_leb_u32(sec, pos)?;
            let max_pages = read_wasm_leb_u32(sec, pos)?;
            if min_pages > max_pages {
                return Err(KevError::ShieldRejected(format!(
                    "invalid Wasm memory limits: min ({min_pages}) > max ({max_pages})"
                )));
            }
            if min_pages > BEE_MAX_ENVOY_WASM_MEMORY_PAGES
                || max_pages > BEE_MAX_ENVOY_WASM_MEMORY_PAGES
            {
                return Err(KevError::ShieldRejected(format!(
                    "Wasm linear memory limit (min={min_pages}, max={max_pages}) exceeds max {BEE_MAX_ENVOY_WASM_MEMORY_PAGES} pages (1 MiB)"
                )));
            }
            Ok((min_pages, Some(max_pages)))
        }
        0x02 | 0x03 => Err(KevError::ShieldRejected(
            "Wasm shared/threads linear memory is forbidden in EnvoyWasm MVP shields".to_owned(),
        )),
        0x04 | 0x05 => Err(KevError::ShieldRejected(
            "Wasm memory64 linear memory is forbidden in EnvoyWasm MVP shields".to_owned(),
        )),
        other => Err(KevError::ShieldRejected(format!(
            "unsupported Wasm memory limit flags 0x{other:02x}"
        ))),
    }
}

fn read_wasm_u8(buf: &[u8], pos: &mut usize) -> Result<u8, KevError> {
    let Some(&byte) = buf.get(*pos) else {
        return Err(KevError::ShieldRejected(
            "unexpected EOF while parsing Wasm binary".to_owned(),
        ));
    };
    *pos += 1;
    Ok(byte)
}

fn read_wasm_leb_u32(buf: &[u8], pos: &mut usize) -> Result<u32, KevError> {
    let mut result: u32 = 0;
    let mut shift: u32 = 0;
    for byte_idx in 0..5u8 {
        let byte = read_wasm_u8(buf, pos)?;
        if byte_idx == 4 && (byte & 0xf0) != 0 {
            return Err(KevError::ShieldRejected(
                "overflow or malformed u32 LEB128 in Wasm binary".to_owned(),
            ));
        }
        result |= u32::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(KevError::ShieldRejected(
        "unterminated u32 LEB128 in Wasm binary".to_owned(),
    ))
}

fn read_wasm_name<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a str, KevError> {
    let len = read_wasm_leb_u32(buf, pos)? as usize;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| KevError::ShieldRejected("Wasm name length overflow".to_owned()))?;
    if end > buf.len() {
        return Err(KevError::ShieldRejected(
            "truncated UTF-8 identifier inside Wasm section".to_owned(),
        ));
    }
    let slice = &buf[*pos..end];
    *pos = end;
    std::str::from_utf8(slice)
        .map_err(|_| KevError::ShieldRejected("invalid UTF-8 identifier in Wasm binary".to_owned()))
}
