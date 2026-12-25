//! Authenticated-Cohort Shadow-Traffic Dual-Oracle Gate (`shadow_gate.rs`).
//!
//! Gates every candidate post-disclosure `.bee` shield before promotion from `Shadow` to
//! `Enforcing` using two non-negotiable deterministic oracles (defeating RT-6 Rolling
//! Shadow-Buffer Poisoning and production regression):
//! 1. **Exploit Corpus Oracle**: Must block **100.0%** of known CVE exploit inputs and
//!    mutated variants (`0` missed exploits).
//! 2. **Authenticated-Cohort Benign Mirrored Traffic Oracle**:
//!    - Ingests traffic **strictly** from authenticated internal/canary cohorts
//!      ([`TrafficCohort::AuthenticatedBenign`]); raw unauthenticated internet ingress
//!      ([`TrafficCohort::Unauthenticated`]) is quarantined/excluded from the baseline!
//!    - Requires `auth_cohort_samples >= manifest.shadow_gate_policy.min_auth_cohort_samples`.
//!    - Requires **0.00% divergence** (`0` false positives on real authenticated traffic).
//!    - Requires latency/CPU overhead **`<= manifest.shadow_gate_policy.max_cpu_overhead_pct`**
//!      (strictly **`<= 5.0%`** node SLA).

use std::time::Instant;

use bulkhead_protocol::BEE_MAX_CPU_OVERHEAD_PCT;
use serde::{Deserialize, Serialize};

use crate::error::KevError;
use crate::shield::{AdmittedBeeShield, BeeEvaluationInput, BeeShieldLifecycle};

/// Traffic trust cohort distinguishing authenticated internal/benign baselines from raw
/// unauthenticated external ingress (RT-5 & RT-6 defense).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TrafficCohort {
    /// Request carrying verified internal/session/SPIFFE authentication credentials.
    AuthenticatedBenign {
        /// Verified SPIFFE workload or user identity URI.
        spiffe_id: String,
        /// Optional authenticated session identifier.
        #[serde(default)]
        session_id: Option<String>,
    },
    /// Unauthenticated external/internet traffic (excluded from shadow baseline & watchdog SLA!).
    Unauthenticated,
}

impl TrafficCohort {
    /// Construct an authenticated benign cohort identity.
    #[must_use]
    pub fn authenticated(spiffe_id: impl Into<String>, session_id: Option<String>) -> Self {
        Self::AuthenticatedBenign {
            spiffe_id: spiffe_id.into(),
            session_id,
        }
    }

    /// Returns `true` if and only if this traffic belongs to an authenticated benign cohort
    /// with a non-empty identity.
    #[must_use]
    pub fn is_authenticated_benign(&self) -> bool {
        match self {
            Self::AuthenticatedBenign { spiffe_id, .. } => !spiffe_id.trim().is_empty(),
            Self::Unauthenticated => false,
        }
    }
}

/// Known CVE exploit input (or mutated variant) evaluated by the Exploit Corpus Oracle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExploitSample {
    /// Unique sample identifier (e.g., `cve-2026-41022-poc-01` or `mutant-07`).
    pub sample_id: String,
    /// True if generated as a mutated variant of the base PoC.
    pub is_mutated_variant: bool,
    /// Input evaluated by the candidate `.bee` shield.
    pub input: BeeEvaluationInput,
}

/// Mirrored production/canary traffic sample evaluated by the Benign Shadow Replay Oracle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowTrafficSample {
    /// Unique request/trace identifier.
    pub request_id: String,
    /// Traffic trust cohort (`AuthenticatedBenign` vs. `Unauthenticated`).
    pub cohort: TrafficCohort,
    /// Baseline HTTP/RPC status code observed without the shield.
    pub baseline_status_code: u16,
    /// Baseline request latency in microseconds (without shield).
    pub baseline_latency_us: u64,
    /// Optional explicit per-request shield CPU/latency overhead in microseconds.
    /// When `None`, actual wall-clock evaluation overhead is measured during replay.
    #[serde(default)]
    pub measured_shield_overhead_us: Option<u64>,
    /// Input evaluated by the candidate `.bee` shield.
    pub input: BeeEvaluationInput,
}

/// Specific reason a candidate `.bee` shield failed shadow-gate promotion.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ShadowRejectionReason {
    /// Exploit corpus block rate was below 100%.
    ExploitBypass {
        /// Number of exploit inputs blocked.
        blocked: usize,
        /// Total exploit inputs evaluated.
        total: usize,
        /// Identifiers of exploit inputs that bypassed the shield.
        missed_ids: Vec<String>,
    },
    /// Insufficient authenticated-cohort benign baseline samples.
    InsufficientAuthCohortSamples {
        /// Observed authenticated benign samples.
        observed: usize,
        /// Minimum required by `manifest.shadow_gate_policy.min_auth_cohort_samples`.
        required: usize,
    },
    /// One or more false positives occurred on authenticated benign traffic (must be 0.00%).
    BenignCohortDivergence {
        /// Number of false-positive matches on authenticated benign traffic.
        false_positives: usize,
        /// Percentage divergence (`> 0.0%`).
        divergence_pct: f64,
        /// Sample of divergent authenticated request IDs.
        divergent_request_ids: Vec<String>,
    },
    /// Measured CPU/latency overhead exceeded the shield or global 5.0% SLA ceiling.
    OverheadExceeded {
        /// Measured overhead percentage.
        measured_pct: f64,
        /// Maximum permitted overhead percentage (`<= 5.0%`).
        max_allowed_pct: f64,
    },
    /// Shield was already expired or detached during evaluation.
    ShieldInactiveOrExpired,
}

/// Complete audit verdict produced by [`ShadowGateEvaluator`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowGateVerdict {
    /// Shield identifier evaluated.
    pub shield_id: String,
    /// CVE identifier guarded by the shield.
    pub cve_id: String,
    /// True if and only if BOTH oracles passed 100% of requirements.
    pub promoted: bool,
    /// Resulting lifecycle state (`Enforcing` if promoted, `Rejected` otherwise).
    pub next_state: BeeShieldLifecycle,
    /// Total exploit corpus samples evaluated (including mutated variants).
    pub exploit_total: usize,
    /// Mutated exploit variant count evaluated.
    pub mutated_variants_total: usize,
    /// Number of exploit samples blocked by the candidate shield.
    pub exploit_blocked: usize,
    /// Percentage of exploits blocked (must equal `100.0`).
    pub exploit_block_rate_pct: f64,
    /// IDs of any missed exploit samples (empty on pass).
    pub missed_exploit_ids: Vec<String>,
    /// Number of authenticated benign cohort samples evaluated.
    pub auth_cohort_samples: usize,
    /// Number of unauthenticated samples quarantined/excluded (RT-6 defense).
    pub unauthenticated_samples_ignored: usize,
    /// Number of false positives on authenticated benign traffic (must be `0`).
    pub benign_false_positives: usize,
    /// Percentage divergence on authenticated benign traffic (must be `0.0`).
    pub benign_divergence_pct: f64,
    /// Sample IDs of any divergent authenticated benign requests (capped at 64 entries).
    pub divergent_request_ids: Vec<String>,
    /// Measured shield latency/CPU overhead percentage (must be `<= max_cpu_overhead_pct <= 5.0`).
    pub measured_overhead_pct: f64,
    /// Structured rejection reasons (empty iff `promoted == true`).
    pub rejection_reasons: Vec<ShadowRejectionReason>,
}

/// Dual-oracle shadow-replay evaluator gating `.bee` shield promotion from `Shadow` to `Enforcing`.
#[derive(Debug, Clone, Default)]
pub struct ShadowGateEvaluator {
    /// Optional explicit CPU overhead telemetry override (e.g., from host perf counters).
    pub measured_cpu_overhead_pct_override: Option<f64>,
}

impl ShadowGateEvaluator {
    /// Create a default dual-oracle shadow gate evaluator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an evaluator with an explicit host-measured CPU overhead percentage (e.g., from
    /// eBPF run-time perf telemetry).
    #[must_use]
    pub fn with_cpu_overhead_override(mut self, cpu_overhead_pct: f64) -> Self {
        self.measured_cpu_overhead_pct_override = Some(cpu_overhead_pct);
        self
    }

    /// Evaluate a candidate [`AdmittedBeeShield`] against the Exploit Corpus Oracle and the
    /// Authenticated-Cohort Benign Mirrored Traffic Oracle without mutating the shield.
    pub fn evaluate(
        &self,
        shield: &AdmittedBeeShield,
        exploits: &[ExploitSample],
        mirrored_traffic: &[ShadowTrafficSample],
        now_unix_sec: u64,
    ) -> Result<ShadowGateVerdict, KevError> {
        if exploits.is_empty() {
            return Err(KevError::ShadowGate(
                "exploit corpus must contain at least 1 known CVE exploit sample".to_owned(),
            ));
        }
        let policy_max_cpu = shield.manifest.shadow_gate_policy.max_cpu_overhead_pct;
        if !policy_max_cpu.is_finite() || policy_max_cpu <= 0.0 {
            return Err(KevError::ShadowGate(format!(
                "invalid manifest max_cpu_overhead_pct: {policy_max_cpu}"
            )));
        }
        let policy_max_div = shield.manifest.shadow_gate_policy.max_benign_divergence_pct;
        if !policy_max_div.is_finite() || policy_max_div < 0.0 {
            return Err(KevError::ShadowGate(format!(
                "invalid manifest max_benign_divergence_pct: {policy_max_div}"
            )));
        }

        let mut rejection_reasons = Vec::new();

        if !shield.evaluator.is_active()
            || matches!(
                shield.lifecycle,
                BeeShieldLifecycle::Detached
                    | BeeShieldLifecycle::Rejected
                    | BeeShieldLifecycle::Expired
            )
            || now_unix_sec > shield.manifest.expires_at
        {
            rejection_reasons.push(ShadowRejectionReason::ShieldInactiveOrExpired);
        }

        // --- Oracle 1: Exploit Corpus Oracle (MUST block 100.0% incl. mutated variants) ---
        let mut exploit_blocked = 0usize;
        let mut mutated_variants_total = 0usize;
        let mut missed_exploit_ids = Vec::new();

        for sample in exploits {
            if sample.is_mutated_variant {
                mutated_variants_total += 1;
            }
            let verdict = shield.evaluator.evaluate(&sample.input, now_unix_sec);
            if verdict.is_matched() {
                exploit_blocked += 1;
            } else {
                missed_exploit_ids.push(sample.sample_id.clone());
            }
        }

        let exploit_total = exploits.len();
        let exploit_block_rate_pct = (exploit_blocked as f64 * 100.0) / exploit_total as f64;
        if exploit_blocked != exploit_total {
            rejection_reasons.push(ShadowRejectionReason::ExploitBypass {
                blocked: exploit_blocked,
                total: exploit_total,
                missed_ids: missed_exploit_ids.clone(),
            });
        }

        // --- Oracle 2: Authenticated-Cohort Benign Mirrored Traffic Oracle (0.00% divergence) ---
        let mut auth_cohort_samples = 0usize;
        let mut unauthenticated_samples_ignored = 0usize;
        let mut benign_false_positives = 0usize;
        let mut divergent_request_ids = Vec::new();
        let mut total_baseline_latency_us: u128 = 0;
        let mut total_overhead_ns: u128 = 0;
        let mut total_explicit_overhead_us: u128 = 0;

        for sample in mirrored_traffic {
            // RT-6 Defense: strictly exclude unauthenticated internet traffic from benign baseline!
            if !sample.cohort.is_authenticated_benign() {
                unauthenticated_samples_ignored += 1;
                continue;
            }

            auth_cohort_samples += 1;
            total_baseline_latency_us =
                total_baseline_latency_us.saturating_add(u128::from(sample.baseline_latency_us));

            let t0 = Instant::now();
            let verdict = shield.evaluator.evaluate(&sample.input, now_unix_sec);
            let measured_ns = match sample.measured_shield_overhead_us {
                Some(us) => {
                    total_explicit_overhead_us =
                        total_explicit_overhead_us.saturating_add(u128::from(us));
                    u128::from(us).saturating_mul(1_000)
                }
                None => t0.elapsed().as_nanos(),
            };
            total_overhead_ns = total_overhead_ns.saturating_add(measured_ns);

            if verdict.is_matched() {
                benign_false_positives += 1;
                if divergent_request_ids.len() < 64 {
                    divergent_request_ids.push(sample.request_id.clone());
                }
            }
        }

        let required_samples =
            (shield.manifest.shadow_gate_policy.min_auth_cohort_samples as usize).max(1);
        if auth_cohort_samples < required_samples {
            rejection_reasons.push(ShadowRejectionReason::InsufficientAuthCohortSamples {
                observed: auth_cohort_samples,
                required: required_samples,
            });
        }

        let benign_divergence_pct = if auth_cohort_samples == 0 {
            0.0
        } else {
            (benign_false_positives as f64 * 100.0) / auth_cohort_samples as f64
        };
        if benign_false_positives > 0 {
            rejection_reasons.push(ShadowRejectionReason::BenignCohortDivergence {
                false_positives: benign_false_positives,
                divergence_pct: benign_divergence_pct,
                divergent_request_ids: divergent_request_ids.clone(),
            });
        }

        let measured_overhead_pct = match self.measured_cpu_overhead_pct_override {
            Some(override_pct) => override_pct,
            None => {
                let baseline_ns = total_baseline_latency_us.saturating_mul(1_000);
                if baseline_ns == 0 {
                    if total_explicit_overhead_us > 0 {
                        f64::INFINITY
                    } else {
                        0.0
                    }
                } else {
                    (total_overhead_ns as f64 * 100.0) / baseline_ns as f64
                }
            }
        };

        let max_allowed_pct = policy_max_cpu.min(BEE_MAX_CPU_OVERHEAD_PCT);

        if !measured_overhead_pct.is_finite()
            || measured_overhead_pct < 0.0
            || measured_overhead_pct > max_allowed_pct
        {
            rejection_reasons.push(ShadowRejectionReason::OverheadExceeded {
                measured_pct: measured_overhead_pct,
                max_allowed_pct,
            });
        }

        let promoted = rejection_reasons.is_empty();
        let next_state = if promoted {
            BeeShieldLifecycle::Enforcing
        } else {
            BeeShieldLifecycle::Rejected
        };

        Ok(ShadowGateVerdict {
            shield_id: shield.manifest.shield_id.clone(),
            cve_id: shield.manifest.cve_id.clone(),
            promoted,
            next_state,
            exploit_total,
            mutated_variants_total,
            exploit_blocked,
            exploit_block_rate_pct,
            missed_exploit_ids,
            auth_cohort_samples,
            unauthenticated_samples_ignored,
            benign_false_positives,
            benign_divergence_pct,
            divergent_request_ids,
            measured_overhead_pct,
            rejection_reasons,
        })
    }

    /// Evaluate the candidate shield and atomically promote it from `Shadow` -> `Enforcing`
    /// if and only if every dual-oracle invariant passes; otherwise marks it `Rejected`.
    pub fn evaluate_and_promote(
        &self,
        shield: &mut AdmittedBeeShield,
        exploits: &[ExploitSample],
        mirrored_traffic: &[ShadowTrafficSample],
        now_unix_sec: u64,
    ) -> Result<ShadowGateVerdict, KevError> {
        let verdict = self.evaluate(shield, exploits, mirrored_traffic, now_unix_sec)?;
        if verdict.promoted {
            shield.promote_to_enforcing();
        } else {
            shield.mark_rejected();
        }
        Ok(verdict)
    }
}
