//! 70% RingBuf Watermark Per-Cgroup Backpressure & Ancestor-Pinning Controller.
//!
//! Defeats RT-2 (*Ringbuf Overflow & Sliding-Window Eviction Blinding*):
//! - Tracks ringbuf utilization globally and per cgroup against a 70% default watermark.
//! - Above 70% fill, throttles repetitive noisy non-root events from flooding cgroups while
//!   never starving innocent low-rate cgroups.
//! - **Unconditionally pins and admits causal root & ancestor-establishing edges** (`FORK`,
//!   `EXEC`, `MEMFD`, `MMAP_X`, `BPF`, `CANARY`, tainted roots, first-seen lineage epochs,
//!   and explicitly pinned ancestors) so syscall flooding can NEVER blind forensic lineage.
//! - Fires `ThrottleAndAlertFlood` (mapping to `KillTriggerReason::BackpressureFlood`) when
//!   a single cgroup sustains flooding past `flood_alert_threshold`.

use std::collections::{BTreeMap, HashSet};

use bulkhead_protocol::{CausalEdge, CausalOpCode, TAINT_I_UNTRUSTED, TAINT_I_VIOLATION};
use serde::{Deserialize, Serialize};

/// Default ringbuf utilization watermark (percent) that engages per-cgroup backpressure.
pub const DEFAULT_RINGBUF_BACKPRESSURE_PCT: u8 = 70;

/// Configuration for [`BackpressureController`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackpressureConfig {
    /// Fill ratio percentage (`0..=100`) at which per-cgroup throttling activates (default: `70`).
    pub watermark_pct: u8,
    /// Critical fill ratio percentage (`0..=100`) where non-pinned burst budgets tighten (default: `90`).
    pub critical_watermark_pct: u8,
    /// Maximum non-pinned events admitted per cgroup per sliding window while above watermark.
    pub per_cgroup_burst_limit: u64,
    /// Sliding window duration in nanoseconds (default: 100 ms).
    pub window_ns: u64,
    /// Cumulative throttled events per cgroup before raising a `BACKPRESSURE_FLOOD` alert.
    pub flood_alert_threshold: u64,
}

impl Default for BackpressureConfig {
    fn default() -> Self {
        Self {
            watermark_pct: DEFAULT_RINGBUF_BACKPRESSURE_PCT,
            critical_watermark_pct: 90,
            per_cgroup_burst_limit: 64,
            window_ns: 100_000_000,
            flood_alert_threshold: 256,
        }
    }
}

/// Per-cgroup backpressure accounting state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupBackpressureState {
    /// Cgroup v2 identifier.
    pub cgroup_id: u64,
    /// Current sliding window start timestamp (kernel `ts_ns`).
    pub window_start_ns: u64,
    /// Non-pinned events accepted in the active window.
    pub events_in_window: u64,
    /// Total events accepted for this cgroup.
    pub total_accepted: u64,
    /// Total ancestor-pinned / critical events bypassed past throttling for this cgroup.
    pub total_pinned_bypassed: u64,
    /// Total noisy events throttled for this cgroup.
    pub total_throttled: u64,
    /// Per-cgroup reported ringbuf fill ratio (`0..=100`).
    pub ringbuf_fill_pct: u8,
    /// True while this cgroup is actively throttled above watermark.
    pub throttled: bool,
    /// True once `flood_alert_threshold` has been tripped for this cgroup.
    pub flood_alert_fired: bool,
}

impl CgroupBackpressureState {
    fn new(cgroup_id: u64, ts_ns: u64) -> Self {
        Self {
            cgroup_id,
            window_start_ns: ts_ns,
            events_in_window: 0,
            total_accepted: 0,
            total_pinned_bypassed: 0,
            total_throttled: 0,
            ringbuf_fill_pct: 0,
            throttled: false,
            flood_alert_fired: false,
        }
    }
}

/// Action returned by [`BackpressureController::evaluate`] for each incoming 64-byte [`CausalEdge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackpressureDecision {
    /// Edge accepted normally (below watermark or within innocent cgroup burst allowance).
    Accept,
    /// Ringbuf is above the 70% watermark, but edge is admitted unconditionally because it
    /// establishes or preserves a pinned causal root / ancestor / critical security invariant.
    AcceptPinnedAncestor,
    /// Noisy non-pinned event from a flooding cgroup paced above the 70% watermark.
    Throttle {
        /// Flooding cgroup v2 ID.
        cgroup_id: u64,
        /// Effective ringbuf fill ratio (`70..=100`).
        fill_pct: u8,
        /// Cumulative throttled count for this cgroup.
        throttled_count: u64,
    },
    /// Flooding cgroup breached `flood_alert_threshold`; daemon should emit `BACKPRESSURE_FLOOD`.
    ThrottleAndAlertFlood {
        /// Flooding cgroup v2 ID.
        cgroup_id: u64,
        /// Effective ringbuf fill ratio (`70..=100`).
        fill_pct: u8,
        /// Cumulative throttled count for this cgroup.
        throttled_count: u64,
    },
}

impl BackpressureDecision {
    /// Returns `true` if the edge should be admitted into [`crate::CausalGraph`].
    #[must_use]
    pub const fn is_accepted(self) -> bool {
        matches!(self, Self::Accept | Self::AcceptPinnedAncestor)
    }

    /// Returns `true` if this event was throttled due to ringbuf backpressure.
    #[must_use]
    pub const fn is_throttled(self) -> bool {
        matches!(
            self,
            Self::Throttle { .. } | Self::ThrottleAndAlertFlood { .. }
        )
    }
}

/// Aggregated metrics snapshot from [`BackpressureController`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackpressureMetrics {
    /// Current global ringbuf fill ratio (`0..=100`).
    pub global_fill_pct: u8,
    /// Configured watermark threshold (`70` by default).
    pub watermark_pct: u8,
    /// Number of cgroups currently in throttled state.
    pub throttled_cgroups: usize,
    /// Total normal accepted events.
    pub total_accepted: u64,
    /// Total pinned ancestor / critical events admitted past backpressure.
    pub total_pinned_accepted: u64,
    /// Total noisy events throttled.
    pub total_throttled: u64,
    /// Total distinct `BACKPRESSURE_FLOOD` alerts raised.
    pub flood_alerts: u64,
}

/// Per-cgroup 70% ringbuf watermark controller with unconditional ancestor pinning.
#[derive(Debug, Clone)]
pub struct BackpressureController {
    config: BackpressureConfig,
    global_fill_pct: u8,
    cgroups: BTreeMap<u64, CgroupBackpressureState>,
    pinned_pids: HashSet<u64>,
    pinned_epochs: HashSet<u64>,
    seen_epochs: HashSet<u64>,
    total_accepted: u64,
    total_pinned_accepted: u64,
    total_throttled: u64,
    flood_alerts: u64,
}

impl BackpressureController {
    /// Create a new controller with the provided configuration.
    #[must_use]
    pub fn new(config: BackpressureConfig) -> Self {
        Self {
            config,
            global_fill_pct: 0,
            cgroups: BTreeMap::new(),
            pinned_pids: HashSet::new(),
            pinned_epochs: HashSet::new(),
            seen_epochs: HashSet::new(),
            total_accepted: 0,
            total_pinned_accepted: 0,
            total_throttled: 0,
            flood_alerts: 0,
        }
    }

    /// Access the active configuration.
    #[must_use]
    pub const fn config(&self) -> &BackpressureConfig {
        &self.config
    }

    /// Update the global `BPF_MAP_TYPE_RINGBUF` fill ratio from raw byte counts (`0..=100`).
    ///
    /// Uses `u128` arithmetic to prevent multiplication overflow on huge byte counts and
    /// fails closed to `100%` when `capacity_bytes == 0`.
    pub fn update_ringbuf_fill(&mut self, used_bytes: usize, capacity_bytes: usize) -> u8 {
        let pct = if capacity_bytes == 0 || used_bytes >= capacity_bytes {
            100
        } else {
            let scaled = (used_bytes as u128).saturating_mul(100) / (capacity_bytes as u128);
            u8::try_from(scaled.min(100)).unwrap_or(100)
        };
        self.global_fill_pct = pct;
        if pct < self.config.watermark_pct {
            for st in self.cgroups.values_mut() {
                if st.ringbuf_fill_pct < self.config.watermark_pct {
                    st.throttled = false;
                }
            }
        }
        pct
    }

    /// Directly set the global ringbuf fill ratio percentage (`0..=100`).
    pub fn set_global_fill_pct(&mut self, fill_pct: u8) {
        self.global_fill_pct = fill_pct.min(100);
        if self.global_fill_pct < self.config.watermark_pct {
            for st in self.cgroups.values_mut() {
                if st.ringbuf_fill_pct < self.config.watermark_pct {
                    st.throttled = false;
                }
            }
        }
    }

    /// Update the observed ringbuf fill ratio attributed to a specific `cgroup_id`.
    pub fn set_cgroup_fill_pct(&mut self, cgroup_id: u64, fill_pct: u8) {
        let clamped = fill_pct.min(100);
        let entry = self
            .cgroups
            .entry(cgroup_id)
            .or_insert_with(|| CgroupBackpressureState::new(cgroup_id, 0));
        entry.ringbuf_fill_pct = clamped;
        if clamped < self.config.watermark_pct && self.global_fill_pct < self.config.watermark_pct {
            entry.throttled = false;
        }
    }

    /// Pin a causal root/ancestor `pid_tgid` so its ancestry edges are never throttled.
    pub fn pin_ancestor_pid(&mut self, pid_tgid: u64) {
        self.pinned_pids.insert(pid_tgid);
    }

    /// Release an ancestor PID pin (e.g., once the entire descendant subtree has exited).
    pub fn unpin_ancestor_pid(&mut self, pid_tgid: u64) {
        self.pinned_pids.remove(&pid_tgid);
    }

    /// Pin a `lineage_epoch` so all lineage-establishing edges survive ringbuf pressure.
    pub fn pin_lineage_epoch(&mut self, lineage_epoch: u64) {
        if lineage_epoch != 0 {
            self.pinned_epochs.insert(lineage_epoch);
        }
    }

    /// Effective ringbuf fill ratio (`max(global, cgroup)`) for `cgroup_id`.
    #[must_use]
    pub fn effective_fill_pct(&self, cgroup_id: u64) -> u8 {
        let cg_fill = self
            .cgroups
            .get(&cgroup_id)
            .map_or(0, |st| st.ringbuf_fill_pct);
        self.global_fill_pct.max(cg_fill)
    }

    /// Returns `true` if backpressure is active (`effective_fill_pct >= watermark_pct`) for `cgroup_id`.
    #[must_use]
    pub fn is_above_watermark(&self, cgroup_id: u64) -> bool {
        self.effective_fill_pct(cgroup_id) >= self.config.watermark_pct
    }

    /// Determine whether `edge` is a causal root, ancestor-pinned, or critical security event
    /// that MUST bypass backpressure throttling.
    #[must_use]
    pub fn is_pinned_edge(&self, edge: &CausalEdge) -> bool {
        // 1. Causal lineage & critical execution/security op codes are ALWAYS pinned.
        if let Ok(op) = CausalOpCode::try_from(edge.op_code) {
            if op.is_causal_root_or_critical() {
                return true;
            }
        }
        // 2. Soft-fenced or anonymous-exec edges are critical security signals.
        if edge.is_soft_fenced() || edge.is_anon_exec() {
            return true;
        }
        // 3. Taint violation or untrusted confidential access is never dropped.
        if edge.has_taint_violation()
            || edge.taint_c != 0
            || (edge.taint_i & (TAINT_I_UNTRUSTED | TAINT_I_VIOLATION)) != 0
        {
            return true;
        }
        // 4. First observation of a non-zero lineage epoch pins the lineage root.
        if edge.lineage_epoch != 0 && !self.seen_epochs.contains(&edge.lineage_epoch) {
            return true;
        }
        // 5. Explicitly pinned ancestor PIDs or lineage epochs.
        if self.pinned_pids.contains(&edge.pid_tgid)
            || self.pinned_pids.contains(&edge.parent_pid_tgid)
            || (edge.lineage_epoch != 0 && self.pinned_epochs.contains(&edge.lineage_epoch))
        {
            return true;
        }
        false
    }

    /// Evaluate an incoming 64-byte [`CausalEdge`] against the 70% watermark and per-cgroup pacing.
    pub fn evaluate(&mut self, edge: &CausalEdge) -> BackpressureDecision {
        let fill_pct = self.effective_fill_pct(edge.cgroup_id);
        let is_pinned = self.is_pinned_edge(edge);

        // Automatically record lineage roots and fork/exec ancestors so downstream eviction/throttling
        // retains the full root chain.
        if edge.lineage_epoch != 0 && self.seen_epochs.insert(edge.lineage_epoch) {
            self.pinned_pids.insert(edge.pid_tgid);
            if edge.parent_pid_tgid != 0 {
                self.pinned_pids.insert(edge.parent_pid_tgid);
            }
        }
        if matches!(
            CausalOpCode::try_from(edge.op_code),
            Ok(CausalOpCode::Fork | CausalOpCode::Exec)
        ) {
            if edge.parent_pid_tgid != 0 {
                self.pinned_pids.insert(edge.parent_pid_tgid);
            }
            if edge.taint_c != 0 || (edge.taint_i & (TAINT_I_UNTRUSTED | TAINT_I_VIOLATION)) != 0 {
                self.pinned_pids.insert(edge.pid_tgid);
            }
        }

        let state = self
            .cgroups
            .entry(edge.cgroup_id)
            .or_insert_with(|| CgroupBackpressureState::new(edge.cgroup_id, edge.ts_ns));

        // Initialize window timestamp on first real event for a pre-registered cgroup, or
        // advance the sliding window once elapsed >= window_ns (overflow-safe via saturating_sub).
        let uninitialized_window =
            state.total_accepted == 0 && state.total_throttled == 0 && state.window_start_ns == 0;
        let window_elapsed = self.config.window_ns > 0
            && edge.ts_ns.saturating_sub(state.window_start_ns) >= self.config.window_ns;
        if uninitialized_window || window_elapsed {
            state.window_start_ns = edge.ts_ns;
            state.events_in_window = 0;
        }

        // Below 70% watermark (and kernel did not explicitly flag BACKPRESSURE): admit normally.
        if fill_pct < self.config.watermark_pct && !edge.is_backpressure() {
            state.throttled = false;
            state.events_in_window = state.events_in_window.saturating_add(1);
            state.total_accepted = state.total_accepted.saturating_add(1);
            self.total_accepted = self.total_accepted.saturating_add(1);
            return BackpressureDecision::Accept;
        }

        // Above 70% watermark: ALWAYS admit ancestor-pinned / causal root / critical edges!
        if is_pinned {
            state.total_accepted = state.total_accepted.saturating_add(1);
            state.total_pinned_bypassed = state.total_pinned_bypassed.saturating_add(1);
            self.total_pinned_accepted = self.total_pinned_accepted.saturating_add(1);
            return BackpressureDecision::AcceptPinnedAncestor;
        }

        // Tighten non-pinned burst allowance at critical fill (>= 90%), preserving a 0 limit.
        let burst_limit = if fill_pct >= self.config.critical_watermark_pct {
            if self.config.per_cgroup_burst_limit == 0 {
                0
            } else {
                (self.config.per_cgroup_burst_limit / 4).max(1)
            }
        } else {
            self.config.per_cgroup_burst_limit
        };

        // Non-flooding innocent cgroups stay within burst_limit and remain unstarved.
        if state.events_in_window < burst_limit {
            state.events_in_window = state.events_in_window.saturating_add(1);
            state.total_accepted = state.total_accepted.saturating_add(1);
            self.total_accepted = self.total_accepted.saturating_add(1);
            return BackpressureDecision::Accept;
        }

        // Flooding cgroup exceeded its per-window non-pinned allowance above 70% watermark.
        state.throttled = true;
        state.total_throttled = state.total_throttled.saturating_add(1);
        self.total_throttled = self.total_throttled.saturating_add(1);

        let throttled_count = state.total_throttled;
        if throttled_count >= self.config.flood_alert_threshold {
            if !state.flood_alert_fired {
                state.flood_alert_fired = true;
                self.flood_alerts = self.flood_alerts.saturating_add(1);
            }
            BackpressureDecision::ThrottleAndAlertFlood {
                cgroup_id: edge.cgroup_id,
                fill_pct,
                throttled_count,
            }
        } else {
            BackpressureDecision::Throttle {
                cgroup_id: edge.cgroup_id,
                fill_pct,
                throttled_count,
            }
        }
    }

    /// Inspect state for a specific cgroup.
    #[must_use]
    pub fn cgroup_state(&self, cgroup_id: u64) -> Option<&CgroupBackpressureState> {
        self.cgroups.get(&cgroup_id)
    }

    /// Return all cgroups currently experiencing active backpressure throttling.
    #[must_use]
    pub fn throttled_cgroups(&self) -> Vec<u64> {
        self.cgroups
            .values()
            .filter(|st| st.throttled)
            .map(|st| st.cgroup_id)
            .collect()
    }

    /// Return an aggregated metrics snapshot.
    #[must_use]
    pub fn metrics(&self) -> BackpressureMetrics {
        BackpressureMetrics {
            global_fill_pct: self.global_fill_pct,
            watermark_pct: self.config.watermark_pct,
            throttled_cgroups: self.cgroups.values().filter(|st| st.throttled).count(),
            total_accepted: self.total_accepted,
            total_pinned_accepted: self.total_pinned_accepted,
            total_throttled: self.total_throttled,
            flood_alerts: self.flood_alerts,
        }
    }
}

impl Default for BackpressureController {
    fn default() -> Self {
        Self::new(BackpressureConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use bulkhead_protocol::{CausalEdgeFlags, TAINT_I_SIGNED};

    use super::*;

    fn benign_open(cgroup_id: u64, ts_ns: u64, obj_id: u64) -> CausalEdge {
        CausalEdge {
            ts_ns,
            cgroup_id,
            pid_tgid: (500u64 << 32) | 500u64,
            parent_pid_tgid: (1u64 << 32) | 1u64,
            obj_id,
            lineage_epoch: 0,
            taint_c: 0,
            taint_i: TAINT_I_SIGNED,
            op_code: CausalOpCode::Open.as_u8(),
            flags: 0,
            lineage_flags: 0,
            _reserved: [0; 6],
        }
    }

    #[test]
    fn watermark_exact_boundaries_zero_capacity_and_usize_max_overflow() {
        let mut bp = BackpressureController::new(BackpressureConfig {
            watermark_pct: 70,
            critical_watermark_pct: 90,
            per_cgroup_burst_limit: 2,
            window_ns: 100_000_000,
            flood_alert_threshold: 5,
        });

        // 0 occupancy -> 0%, below watermark
        assert_eq!(bp.update_ringbuf_fill(0, 1_000), 0);
        assert!(!bp.is_above_watermark(1));

        // 69.9% (699 / 1000) -> floors to 69%, strictly below 70% watermark
        assert_eq!(bp.update_ringbuf_fill(699, 1_000), 69);
        assert!(!bp.is_above_watermark(1));
        for i in 0..10u64 {
            assert_eq!(
                bp.evaluate(&benign_open(1, 10_000 + i, i)),
                BackpressureDecision::Accept
            );
        }

        // Exact 70.0% (700 / 1000) -> 70%, engages watermark!
        assert_eq!(bp.update_ringbuf_fill(700, 1_000), 70);
        assert!(bp.is_above_watermark(2));
        assert_eq!(
            bp.evaluate(&benign_open(2, 10_000, 1)),
            BackpressureDecision::Accept
        );
        assert_eq!(
            bp.evaluate(&benign_open(2, 10_001, 2)),
            BackpressureDecision::Accept
        );
        assert!(bp.evaluate(&benign_open(2, 10_002, 3)).is_throttled());

        // 100.0% and > 100% clamped to 100%
        assert_eq!(bp.update_ringbuf_fill(1_000, 1_000), 100);
        assert_eq!(bp.update_ringbuf_fill(1_500, 1_000), 100);
        assert!(bp.is_above_watermark(2));

        // 0 capacity (with 0 or nonzero occupancy) fails closed to 100%, no div-by-zero panic
        assert_eq!(bp.update_ringbuf_fill(0, 0), 100);
        assert!(bp.is_above_watermark(3));
        assert_eq!(bp.update_ringbuf_fill(512, 0), 100);
        assert!(bp.is_above_watermark(3));

        // Huge usize values near usize::MAX must NOT overflow to 1%
        assert_eq!(bp.update_ringbuf_fill(usize::MAX - 1, usize::MAX), 99);
        assert!(bp.is_above_watermark(4));
        assert_eq!(bp.update_ringbuf_fill(usize::MAX, usize::MAX), 100);
        let exact_70_used = ((usize::MAX as u128) * 70).div_ceil(100) as usize;
        assert_eq!(bp.update_ringbuf_fill(exact_70_used - 1, usize::MAX), 69);
        assert!(!bp.is_above_watermark(4));
        assert_eq!(bp.update_ringbuf_fill(exact_70_used, usize::MAX), 70);
        assert!(bp.is_above_watermark(4));
        assert_eq!(bp.update_ringbuf_fill(usize::MAX / 2, usize::MAX), 49);
        assert_eq!(bp.update_ringbuf_fill(usize::MAX / 2 + 1, usize::MAX), 50);
        assert!(!bp.is_above_watermark(4));
    }

    #[test]
    fn window_timestamp_zero_u64_max_out_of_order_and_zero_burst_no_bypass() {
        let mut bp = BackpressureController::new(BackpressureConfig {
            watermark_pct: 70,
            critical_watermark_pct: 90,
            per_cgroup_burst_limit: 2,
            window_ns: 100_000_000,
            flood_alert_threshold: 3,
        });
        bp.set_global_fill_pct(75);

        // Regression: repeated events with ts_ns == 0 MUST NOT reset burst counter or bypass throttling
        assert_eq!(
            bp.evaluate(&benign_open(10, 0, 1)),
            BackpressureDecision::Accept
        );
        assert_eq!(
            bp.evaluate(&benign_open(10, 0, 2)),
            BackpressureDecision::Accept
        );
        assert!(matches!(
            bp.evaluate(&benign_open(10, 0, 3)),
            BackpressureDecision::Throttle { cgroup_id: 10, .. }
        ));

        // Regression: events near u64::MAX MUST NOT saturate window_start + window_ns and reset early
        let near_max = u64::MAX - 5;
        assert_eq!(
            bp.evaluate(&benign_open(11, near_max, 1)),
            BackpressureDecision::Accept
        );
        assert_eq!(
            bp.evaluate(&benign_open(11, u64::MAX, 2)),
            BackpressureDecision::Accept
        );
        assert!(matches!(
            bp.evaluate(&benign_open(11, u64::MAX, 3)),
            BackpressureDecision::Throttle { cgroup_id: 11, .. }
        ));

        // Out-of-order older timestamp (< window_start_ns) must NOT reset burst counter
        assert_eq!(
            bp.evaluate(&benign_open(12, 50_000, 1)),
            BackpressureDecision::Accept
        );
        assert_eq!(
            bp.evaluate(&benign_open(12, 40_000, 2)),
            BackpressureDecision::Accept
        );
        assert!(bp.evaluate(&benign_open(12, 30_000, 3)).is_throttled());

        // Advancing by full window_ns cleanly resets burst allowance
        assert_eq!(
            bp.evaluate(&benign_open(12, 50_000 + 100_000_000, 4)),
            BackpressureDecision::Accept
        );

        // Regression: per_cgroup_burst_limit == 0 must stay 0 even at critical fill (>= 90%)
        let mut strict_bp = BackpressureController::new(BackpressureConfig {
            watermark_pct: 70,
            critical_watermark_pct: 90,
            per_cgroup_burst_limit: 0,
            window_ns: 100_000_000,
            flood_alert_threshold: 2,
        });
        strict_bp.set_global_fill_pct(75);
        assert!(strict_bp
            .evaluate(&benign_open(20, 1_000, 1))
            .is_throttled());
        strict_bp.set_global_fill_pct(95);
        assert!(strict_bp
            .evaluate(&benign_open(21, 1_000, 1))
            .is_throttled());

        // Kernel BACKPRESSURE flag engages pacing even below global 70% watermark
        let mut flag_bp = BackpressureController::new(BackpressureConfig {
            watermark_pct: 70,
            critical_watermark_pct: 90,
            per_cgroup_burst_limit: 1,
            window_ns: 100_000_000,
            flood_alert_threshold: 10,
        });
        flag_bp.set_global_fill_pct(20);
        let mut flagged = benign_open(30, 1_000, 1);
        flagged.flags = CausalEdgeFlags::BACKPRESSURE.bits();
        assert_eq!(flag_bp.evaluate(&flagged), BackpressureDecision::Accept);
        assert!(flag_bp.evaluate(&flagged).is_throttled());

        // Per-cgroup fill isolation & recovery when fill drops below watermark
        let mut cg_bp = BackpressureController::new(BackpressureConfig {
            watermark_pct: 70,
            critical_watermark_pct: 90,
            per_cgroup_burst_limit: 1,
            window_ns: 100_000_000,
            flood_alert_threshold: 10,
        });
        cg_bp.set_cgroup_fill_pct(99, 85);
        assert_eq!(
            cg_bp.evaluate(&benign_open(99, 5_000, 1)),
            BackpressureDecision::Accept
        );
        assert!(cg_bp.evaluate(&benign_open(99, 5_001, 2)).is_throttled());
        assert_eq!(cg_bp.metrics().throttled_cgroups, 1);
        cg_bp.set_cgroup_fill_pct(99, 50);
        assert_eq!(cg_bp.metrics().throttled_cgroups, 0);
        assert_eq!(
            cg_bp.evaluate(&benign_open(99, 5_002, 3)),
            BackpressureDecision::Accept
        );
    }
}
