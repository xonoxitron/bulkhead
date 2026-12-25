//! Authenticated-Cohort-Aware `<10 ms` Auto-Detach Watchdog (`watchdog.rs`).
//!
//! Defeats the red-team **RT-5 Remote Watchdog-Trip Attack** (where an unauthenticated external
//! attacker floods malformed requests hoping to spike error rates and force a `.bee` shield
//! to detach):
//! - Maintains strictly separated telemetry counters:
//!   1. **Authenticated Benign Cohort Window**: ONLY non-security-denied requests from verified
//!      authenticated cohorts ([`TrafficCohort::AuthenticatedBenign`]) feed SLA error-rate and
//!      latency regression detectors.
//!   2. **Unauthenticated Attack Flood Counter**: Unauthenticated traffic is counted purely for
//!      observability and NEVER influences watchdog detachment!
//!   3. **Security-Denied Verdict Counter**: Expected `.bee` shield denials (`blocked_by_shield`
//!      or status codes in `expected_deny_status_codes`, e.g., `403`, `400`) are strictly
//!      excluded from SLA error budgets!
//! - When genuine authenticated benign cohort error rate or p99 latency regresses past threshold,
//!   flips an atomic `disabled` bit in **`<1 ms`** (well inside the hard `<10 ms` SLA), mirrors
//!   the exact 24-byte C-ABI [`BeeWatchdogCtrl`] for `bpf/bpfence_fsm.bpf.c`, and emits an
//!   Ed25519-signed [`WatchdogDetachEvent`] audit record!

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Instant;

use bulkhead_protocol::{
    sign_domain_jcs, verify_domain_jcs, BeeShieldManifest, BEE_MAX_WATCHDOG_DETACH_MS,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::error::KevError;
use crate::shadow_gate::TrafficCohort;
use crate::shield::BEE_SCAN_SLOTS;

/// Canonical schema string for signed watchdog auto-detach audit events.
pub const WATCHDOG_DETACH_SCHEMA_V1: &str = "bulkhead.bee.watchdog_detach/v1";

/// NUL-terminated domain separator for Ed25519 signatures over [`WatchdogDetachEvent`].
pub const WATCHDOG_DETACH_DOMAIN_SEP: &[u8] = b"bulkhead.bee.watchdog_detach/v1\0";

/// Default maximum heartbeat staleness before fail-open detach (100 ms).
pub const DEFAULT_WATCHDOG_MAX_STALE_NS: u64 = 100_000_000;

/// Exact 24-byte C-ABI mirror of `struct bee_watchdog_ctrl` in `bpf/include/bulkhead_common.h`
/// (`bulkhead_bee_watchdog` BPF array map value).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeeWatchdogCtrl {
    /// Non-zero atomically disables ALL `.bee` shields immediately (`<10 ms`).
    pub global_disable: u32,
    /// Bounded active shield count (clamped to `BEE_SCAN_SLOTS = 8`).
    pub active_shield_cnt: u32,
    /// Last authenticated-cohort watchdog heartbeat monotonic timestamp (ns).
    pub last_heartbeat_ns: u64,
    /// Auto-detach fail-open threshold if watchdog stalls (`> max_stale_ns`).
    pub max_stale_ns: u64,
}

/// Configuration for [`AuthCohortWatchdog`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WatchdogConfig {
    /// Local BULKHEAD node SPIFFE ID emitted in signed detach audit events.
    pub node_spiffe_id: String,
    /// Guarded `.bee` shield identifier.
    pub shield_id: String,
    /// Guarded CVE identifier.
    pub cve_id: String,
    /// Expected security-denial HTTP/RPC status codes excluded from SLA error budgets (e.g., `403`).
    pub expected_deny_status_codes: Vec<u16>,
    /// Bounded rolling window size for authenticated benign cohort telemetry.
    pub window_size: usize,
    /// Minimum authenticated benign cohort samples required before evaluating trip thresholds.
    pub min_auth_samples: usize,
    /// Maximum tolerated 5xx/server error rate percentage on authenticated benign cohort.
    pub max_auth_error_rate_pct: f64,
    /// Maximum tolerated p99 latency in microseconds on authenticated benign cohort.
    pub max_auth_p99_latency_us: u64,
    /// Maximum detachment SLA in milliseconds (`1..=10`).
    pub max_detach_sla_ms: u32,
    /// Heartbeat fail-open staleness threshold in nanoseconds (`0` disables staleness check).
    pub max_heartbeat_stale_ns: u64,
    /// Initial active shield slot count (`1..=8`).
    pub active_shield_cnt: u32,
}

impl WatchdogConfig {
    /// Build a strict watchdog configuration directly from a verified [`BeeShieldManifest`].
    #[must_use]
    pub fn from_manifest(
        node_spiffe_id: impl Into<String>,
        manifest: &BeeShieldManifest,
        active_shield_cnt: u32,
    ) -> Self {
        let mut deny_codes = manifest.expected_deny_status_codes.clone();
        if !deny_codes.contains(&403) {
            deny_codes.push(403);
        }
        Self {
            node_spiffe_id: node_spiffe_id.into(),
            shield_id: manifest.shield_id.clone(),
            cve_id: manifest.cve_id.clone(),
            expected_deny_status_codes: deny_codes,
            window_size: 500,
            min_auth_samples: 20,
            max_auth_error_rate_pct: 1.0,
            max_auth_p99_latency_us: 50_000,
            max_detach_sla_ms: manifest.shadow_gate_policy.watchdog_detach_ms,
            max_heartbeat_stale_ns: DEFAULT_WATCHDOG_MAX_STALE_NS,
            active_shield_cnt: active_shield_cnt.min(BEE_SCAN_SLOTS as u32),
        }
    }

    fn validate(&self) -> Result<(), KevError> {
        if self.node_spiffe_id.trim().is_empty() {
            return Err(KevError::WatchdogConfig(
                "node_spiffe_id must be non-empty".to_owned(),
            ));
        }
        if self.shield_id.trim().is_empty() {
            return Err(KevError::WatchdogConfig(
                "shield_id must be non-empty".to_owned(),
            ));
        }
        if self.window_size == 0 {
            return Err(KevError::WatchdogConfig(
                "window_size must be >= 1".to_owned(),
            ));
        }
        if self.min_auth_samples == 0 || self.min_auth_samples > self.window_size {
            return Err(KevError::WatchdogConfig(format!(
                "min_auth_samples ({}) must be in 1..=window_size ({})",
                self.min_auth_samples, self.window_size
            )));
        }
        if !self.max_auth_error_rate_pct.is_finite()
            || self.max_auth_error_rate_pct < 0.0
            || self.max_auth_error_rate_pct > 100.0
        {
            return Err(KevError::WatchdogConfig(format!(
                "max_auth_error_rate_pct ({}) must be in 0.0..=100.0",
                self.max_auth_error_rate_pct
            )));
        }
        if self.max_auth_p99_latency_us == 0 {
            return Err(KevError::WatchdogConfig(
                "max_auth_p99_latency_us must be >= 1".to_owned(),
            ));
        }
        if self.max_detach_sla_ms == 0 || self.max_detach_sla_ms > BEE_MAX_WATCHDOG_DETACH_MS {
            return Err(KevError::WatchdogConfig(format!(
                "max_detach_sla_ms ({}) must be in 1..={BEE_MAX_WATCHDOG_DETACH_MS}",
                self.max_detach_sla_ms
            )));
        }
        Ok(())
    }
}

/// Single runtime telemetry observation fed to [`AuthCohortWatchdog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogObservation {
    /// Trust cohort of the observed request (`AuthenticatedBenign` vs. `Unauthenticated`).
    pub cohort: TrafficCohort,
    /// HTTP / RPC status code observed.
    pub status_code: u16,
    /// End-to-end request latency in microseconds.
    pub latency_us: u64,
    /// True if the `.bee` shield actively blocked this request (strictly excluded from error budget!).
    pub blocked_by_shield: bool,
    /// Observation timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
}

/// Reason the local autonomous watchdog detached the `.bee` shield.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WatchdogDetachReason {
    /// Authenticated benign cohort 5xx/server error rate exceeded threshold.
    AuthCohortErrorRateExceeded,
    /// Authenticated benign cohort p99 latency regressed past threshold.
    AuthCohortLatencyRegression,
    /// Watchdog heartbeat stalled beyond `max_heartbeat_stale_ns` (fail-open).
    HeartbeatStaleFailOpen,
    /// Explicit emergency operator detach.
    ManualEmergencyDetach,
}

/// Ed25519-signed audit event emitted upon `<10 ms` autonomous watchdog detachment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WatchdogDetachEvent {
    /// Must equal [`WATCHDOG_DETACH_SCHEMA_V1`].
    pub schema: String,
    /// Monotonic per-watchdog event identifier.
    pub event_id: String,
    /// Local BULKHEAD node SPIFFE ID.
    pub node_spiffe_id: String,
    /// Detached `.bee` shield ID.
    pub shield_id: String,
    /// Associated CVE ID.
    pub cve_id: String,
    /// Triggering regression or fail-open reason.
    pub reason: WatchdogDetachReason,
    /// Number of authenticated benign samples in the triggering window.
    pub auth_samples_observed: u64,
    /// Observed authenticated benign error rate percentage at detach time.
    pub auth_error_rate_pct: f64,
    /// Observed authenticated benign p99 latency (microseconds) at detach time.
    pub auth_p99_latency_us: u64,
    /// Cumulative unauthenticated requests safely ignored (RT-5 telemetry).
    pub unauth_requests_ignored: u64,
    /// Cumulative security-denied verdicts excluded from SLA error budget.
    pub security_denials_excluded: u64,
    /// Measured atomic detach latency in microseconds (proving `<1 ms` / `<10 ms` SLA).
    pub detach_latency_us: u64,
    /// Unix timestamp in milliseconds when detachment occurred.
    pub detached_at_ms: u64,
    /// `"ed25519:base64url:<86-char>"` over `WATCHDOG_DETACH_DOMAIN_SEP || JCS(without "sig")`.
    pub sig: String,
}

impl WatchdogDetachEvent {
    /// Strictly verify the schema and Ed25519 signature over `WATCHDOG_DETACH_DOMAIN_SEP || JCS(without "sig")`.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), KevError> {
        if self.schema != WATCHDOG_DETACH_SCHEMA_V1 {
            return Err(KevError::WatchdogConfig(format!(
                "invalid detach event schema `{}` (expected `{WATCHDOG_DETACH_SCHEMA_V1}`)",
                self.schema
            )));
        }
        verify_domain_jcs(
            WATCHDOG_DETACH_DOMAIN_SEP,
            self,
            &["sig"],
            &self.sig,
            verifying_key,
        )?;
        Ok(())
    }
}

/// Outcome returned by [`AuthCohortWatchdog::record_observation`].
#[derive(Debug, Clone, PartialEq)]
pub enum WatchdogVerdict {
    /// Watchdog remains armed and `.bee` shield continues enforcing.
    Armed,
    /// Observation came from an unauthenticated source and was safely ignored (RT-5).
    IgnoredUnauthenticated,
    /// Observation was an expected `.bee` security denial (`403`/blocked) excluded from SLA budget.
    ExcludedSecurityDenial,
    /// Authenticated benign cohort regressed — shield atomically detached in `<1 ms`!
    Detached(Box<WatchdogDetachEvent>),
    /// Watchdog was already detached prior to this observation.
    AlreadyDetached,
}

/// Point-in-time health telemetry snapshot for operator dashboards / CLI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WatchdogHealthSnapshot {
    /// True if atomic `disabled` flag is asserted (all `.bee` shields detached).
    pub disabled: bool,
    /// Active shield slot count (`0` when detached).
    pub active_shield_cnt: u32,
    /// Authenticated benign samples currently inside the rolling window.
    pub auth_window_samples: usize,
    /// Current authenticated benign cohort 5xx error rate percentage.
    pub auth_error_rate_pct: f64,
    /// Current authenticated benign cohort p99 latency in microseconds.
    pub auth_p99_latency_us: u64,
    /// Cumulative unauthenticated requests safely ignored.
    pub unauth_requests_ignored: u64,
    /// Cumulative security denials excluded from SLA error budget.
    pub security_denials_excluded: u64,
    /// Total detach events emitted over this watchdog's lifetime.
    pub detach_event_count: usize,
}

#[derive(Debug, Clone, Copy)]
struct AuthSample {
    is_server_error: bool,
    latency_us: u64,
}

#[derive(Debug)]
struct WatchdogWindowState {
    auth_samples: VecDeque<AuthSample>,
    auth_error_count: usize,
    event_seq: u64,
    detach_history: Vec<WatchdogDetachEvent>,
}

/// Lock-free atomic `<10 ms` authenticated-cohort-aware `.bee` shield watchdog.
#[derive(Debug)]
pub struct AuthCohortWatchdog {
    config: WatchdogConfig,
    disabled: AtomicBool,
    active_shield_cnt: AtomicU32,
    unauth_requests_ignored: AtomicU64,
    security_denials_excluded: AtomicU64,
    last_heartbeat_ns: AtomicU64,
    state: Mutex<WatchdogWindowState>,
}

impl AuthCohortWatchdog {
    /// Construct and arm a new [`AuthCohortWatchdog`] with validated configuration.
    pub fn new(config: WatchdogConfig, initial_heartbeat_ns: u64) -> Result<Self, KevError> {
        config.validate()?;
        let clamped_slots = config.active_shield_cnt.min(BEE_SCAN_SLOTS as u32);
        let cap = config.window_size;
        Ok(Self {
            config,
            disabled: AtomicBool::new(false),
            active_shield_cnt: AtomicU32::new(clamped_slots),
            unauth_requests_ignored: AtomicU64::new(0),
            security_denials_excluded: AtomicU64::new(0),
            last_heartbeat_ns: AtomicU64::new(initial_heartbeat_ns),
            state: Mutex::new(WatchdogWindowState {
                auth_samples: VecDeque::with_capacity(cap),
                auth_error_count: 0,
                event_seq: 0,
                detach_history: Vec::new(),
            }),
        })
    }

    /// Lock-free atomic check returning `true` when the `.bee` shield has been detached.
    #[must_use]
    pub fn is_disabled(&self) -> bool {
        self.disabled.load(Ordering::Acquire)
    }

    /// Lock-free atomic check returning `true` when the `.bee` shield is still armed.
    #[must_use]
    pub fn is_armed(&self) -> bool {
        !self.is_disabled()
    }

    /// Update the monotonic heartbeat timestamp (nanoseconds) for fail-open staleness protection.
    pub fn heartbeat(&self, now_ns: u64) {
        self.last_heartbeat_ns.store(now_ns, Ordering::Release);
    }

    /// Return an exact 24-byte C-ABI [`BeeWatchdogCtrl`] snapshot synchronized with atomic state
    /// for writing directly into `bulkhead_bee_watchdog` in `bpf/bpfence_fsm.bpf.c`.
    #[must_use]
    pub fn kernel_ctrl_snapshot(&self) -> BeeWatchdogCtrl {
        let disabled = self.disabled.load(Ordering::Acquire);
        let active_cnt = if disabled {
            0
        } else {
            self.active_shield_cnt
                .load(Ordering::Acquire)
                .min(BEE_SCAN_SLOTS as u32)
        };
        BeeWatchdogCtrl {
            global_disable: u32::from(disabled),
            active_shield_cnt: active_cnt,
            last_heartbeat_ns: self.last_heartbeat_ns.load(Ordering::Acquire),
            max_stale_ns: self.config.max_heartbeat_stale_ns,
        }
    }

    /// Ingest a single runtime observation and evaluate authenticated-cohort health invariants.
    ///
    /// - Unauthenticated traffic is strictly ignored (defeats RT-5 remote watchdog-trip flood).
    /// - Expected security-denial verdicts (`blocked_by_shield` or `expected_deny_status_codes`
    ///   such as `403`) are strictly excluded from SLA error budgets.
    /// - Genuine authenticated benign cohort error-rate or p99-latency regressions immediately
    ///   flip atomic `disabled = true` in `<1 ms` and emit an Ed25519-signed [`WatchdogDetachEvent`].
    pub fn record_observation(
        &self,
        obs: &WatchdogObservation,
        signing_key: &SigningKey,
    ) -> Result<WatchdogVerdict, KevError> {
        if self.is_disabled() {
            return Ok(WatchdogVerdict::AlreadyDetached);
        }

        // RT-5 Isolation Gate #1: Unauthenticated attack floods NEVER touch the SLA window.
        if !obs.cohort.is_authenticated_benign() {
            self.unauth_requests_ignored.fetch_add(1, Ordering::Relaxed);
            return Ok(WatchdogVerdict::IgnoredUnauthenticated);
        }

        // RT-5 Isolation Gate #2: Expected shield denials (403/400/blocked) NEVER count as errors.
        if obs.blocked_by_shield || self.is_expected_security_denial(obs.status_code) {
            self.security_denials_excluded
                .fetch_add(1, Ordering::Relaxed);
            return Ok(WatchdogVerdict::ExcludedSecurityDenial);
        }

        // Authenticated benign non-denied observation -> evaluate rolling health window.
        let is_server_error = obs.status_code >= 500;
        let mut guard = self.state.lock();
        if self.is_disabled() {
            return Ok(WatchdogVerdict::AlreadyDetached);
        }

        if guard.auth_samples.len() == self.config.window_size {
            if let Some(evicted) = guard.auth_samples.pop_front() {
                if evicted.is_server_error {
                    guard.auth_error_count = guard.auth_error_count.saturating_sub(1);
                }
            }
        }
        guard.auth_samples.push_back(AuthSample {
            is_server_error,
            latency_us: obs.latency_us,
        });
        if is_server_error {
            guard.auth_error_count = guard.auth_error_count.saturating_add(1);
        }

        let sample_count = guard.auth_samples.len();
        if sample_count < self.config.min_auth_samples {
            return Ok(WatchdogVerdict::Armed);
        }

        let error_rate_pct = (guard.auth_error_count as f64 * 100.0) / sample_count as f64;
        let p99_latency_us = compute_p99_latency_us(&guard.auth_samples);

        let trip_reason = if error_rate_pct > self.config.max_auth_error_rate_pct {
            Some(WatchdogDetachReason::AuthCohortErrorRateExceeded)
        } else if p99_latency_us > self.config.max_auth_p99_latency_us {
            Some(WatchdogDetachReason::AuthCohortLatencyRegression)
        } else {
            None
        };

        let Some(reason) = trip_reason else {
            return Ok(WatchdogVerdict::Armed);
        };

        // Measure atomic state flip latency (must be << 1 ms, strictly < 10 ms SLA).
        let t0 = Instant::now();
        self.disabled.store(true, Ordering::Release);
        self.active_shield_cnt.store(0, Ordering::Release);
        let detach_latency_us = t0.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;

        let event = self.emit_signed_detach_event_locked(
            &mut guard,
            reason,
            sample_count as u64,
            error_rate_pct,
            p99_latency_us,
            detach_latency_us,
            obs.timestamp_ms,
            signing_key,
        )?;

        Ok(WatchdogVerdict::Detached(Box::new(event)))
    }

    /// Check heartbeat staleness; if `now_ns - last_heartbeat_ns > max_heartbeat_stale_ns`,
    /// fail-open detach immediately and emit a signed [`WatchdogDetachEvent`].
    pub fn check_heartbeat_staleness(
        &self,
        now_ns: u64,
        now_ms: u64,
        signing_key: &SigningKey,
    ) -> Result<Option<WatchdogDetachEvent>, KevError> {
        if self.is_disabled() || self.config.max_heartbeat_stale_ns == 0 {
            return Ok(None);
        }
        let last = self.last_heartbeat_ns.load(Ordering::Acquire);
        if now_ns.saturating_sub(last) <= self.config.max_heartbeat_stale_ns {
            return Ok(None);
        }

        let mut guard = self.state.lock();
        if self.is_disabled() {
            return Ok(None);
        }
        let last = self.last_heartbeat_ns.load(Ordering::Acquire);
        if now_ns.saturating_sub(last) <= self.config.max_heartbeat_stale_ns {
            return Ok(None);
        }

        let t0 = Instant::now();
        self.disabled.store(true, Ordering::Release);
        self.active_shield_cnt.store(0, Ordering::Release);
        let detach_latency_us = t0.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;

        let sample_count = guard.auth_samples.len();
        let error_rate_pct = if sample_count == 0 {
            0.0
        } else {
            (guard.auth_error_count as f64 * 100.0) / sample_count as f64
        };
        let p99_latency_us = compute_p99_latency_us(&guard.auth_samples);

        let event = self.emit_signed_detach_event_locked(
            &mut guard,
            WatchdogDetachReason::HeartbeatStaleFailOpen,
            sample_count as u64,
            error_rate_pct,
            p99_latency_us,
            detach_latency_us,
            now_ms,
            signing_key,
        )?;
        Ok(Some(event))
    }

    /// Trigger an immediate operator emergency detach and emit a signed audit event.
    ///
    /// Repeated calls while already detached are idempotent: the watchdog remains disabled
    /// with `active_shield_cnt == 0` and returns the most recent signed detach event without
    /// appending duplicate entries to the audit history.
    pub fn emergency_detach(
        &self,
        now_ms: u64,
        signing_key: &SigningKey,
    ) -> Result<WatchdogDetachEvent, KevError> {
        let mut guard = self.state.lock();
        let t0 = Instant::now();
        let was_disabled = self.disabled.swap(true, Ordering::AcqRel);
        self.active_shield_cnt.store(0, Ordering::Release);
        let detach_latency_us = t0.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;

        if was_disabled {
            if let Some(existing) = guard.detach_history.last() {
                return Ok(existing.clone());
            }
        }

        let sample_count = guard.auth_samples.len();
        let error_rate_pct = if sample_count == 0 {
            0.0
        } else {
            (guard.auth_error_count as f64 * 100.0) / sample_count as f64
        };
        let p99_latency_us = compute_p99_latency_us(&guard.auth_samples);

        self.emit_signed_detach_event_locked(
            &mut guard,
            WatchdogDetachReason::ManualEmergencyDetach,
            sample_count as u64,
            error_rate_pct,
            p99_latency_us,
            detach_latency_us,
            now_ms,
            signing_key,
        )
    }

    /// Re-arm the watchdog after root-cause remediation (clears rolling window while preserving
    /// immutable audit history).
    pub fn rearm(&self, active_shield_cnt: u32, now_ns: u64) {
        let mut guard = self.state.lock();
        guard.auth_samples.clear();
        guard.auth_error_count = 0;
        self.last_heartbeat_ns.store(now_ns, Ordering::Release);
        self.active_shield_cnt.store(
            active_shield_cnt.min(BEE_SCAN_SLOTS as u32),
            Ordering::Release,
        );
        self.disabled.store(false, Ordering::Release);
    }

    /// Return a point-in-time [`WatchdogHealthSnapshot`] for CLI / daemon reporting.
    #[must_use]
    pub fn health_snapshot(&self) -> WatchdogHealthSnapshot {
        let guard = self.state.lock();
        let sample_count = guard.auth_samples.len();
        let auth_error_rate_pct = if sample_count == 0 {
            0.0
        } else {
            (guard.auth_error_count as f64 * 100.0) / sample_count as f64
        };
        let auth_p99_latency_us = compute_p99_latency_us(&guard.auth_samples);

        WatchdogHealthSnapshot {
            disabled: self.is_disabled(),
            active_shield_cnt: self.active_shield_cnt.load(Ordering::Acquire),
            auth_window_samples: sample_count,
            auth_error_rate_pct,
            auth_p99_latency_us,
            unauth_requests_ignored: self.unauth_requests_ignored.load(Ordering::Relaxed),
            security_denials_excluded: self.security_denials_excluded.load(Ordering::Relaxed),
            detach_event_count: guard.detach_history.len(),
        }
    }

    /// Return a copy of all signed detach events emitted by this watchdog.
    #[must_use]
    pub fn detach_history(&self) -> Vec<WatchdogDetachEvent> {
        self.state.lock().detach_history.clone()
    }

    fn is_expected_security_denial(&self, status_code: u16) -> bool {
        self.config
            .expected_deny_status_codes
            .contains(&status_code)
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_signed_detach_event_locked(
        &self,
        guard: &mut WatchdogWindowState,
        reason: WatchdogDetachReason,
        auth_samples_observed: u64,
        auth_error_rate_pct: f64,
        auth_p99_latency_us: u64,
        detach_latency_us: u64,
        detached_at_ms: u64,
        signing_key: &SigningKey,
    ) -> Result<WatchdogDetachEvent, KevError> {
        guard.event_seq = guard.event_seq.saturating_add(1);
        let event_id = format!("wd-{}-{}", self.config.shield_id, guard.event_seq);

        let mut event = WatchdogDetachEvent {
            schema: WATCHDOG_DETACH_SCHEMA_V1.to_owned(),
            event_id,
            node_spiffe_id: self.config.node_spiffe_id.clone(),
            shield_id: self.config.shield_id.clone(),
            cve_id: self.config.cve_id.clone(),
            reason,
            auth_samples_observed,
            auth_error_rate_pct,
            auth_p99_latency_us,
            unauth_requests_ignored: self.unauth_requests_ignored.load(Ordering::Relaxed),
            security_denials_excluded: self.security_denials_excluded.load(Ordering::Relaxed),
            detach_latency_us,
            detached_at_ms,
            sig: String::new(),
        };

        event.sig = sign_domain_jcs(WATCHDOG_DETACH_DOMAIN_SEP, &event, &["sig"], signing_key)?;
        guard.detach_history.push(event.clone());
        Ok(event)
    }
}

fn compute_p99_latency_us(samples: &VecDeque<AuthSample>) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    let mut latencies: Vec<u64> = samples.iter().map(|s| s.latency_us).collect();
    latencies.sort_unstable();
    // Nearest-rank p99 index: ceil(0.99 * n) - 1, clamped safely to [0, n-1].
    let n = latencies.len();
    let rank = (n.saturating_mul(99)).div_ceil(100);
    let idx = rank.saturating_sub(1).min(n - 1);
    latencies.get(idx).copied().unwrap_or(0)
}
