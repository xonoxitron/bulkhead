//! Bounded containment event ring buffer and async broadcast bus for live operator observability.
//!
//! Feeds both in-process [`tokio::sync::broadcast`] subscribers (`BulkheadDaemon::subscribe_events`)
//! and the DoS-proof bounded HTTP endpoint `GET /events`.

use std::collections::VecDeque;
use std::fmt;

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::config::now_unix_ms;

/// Maximum number of containment events retained in memory (protects `<150 MB` RSS SLA).
pub const MAX_RETAINED_CONTAINMENT_EVENTS: usize = 256;

/// Bounded capacity of the async [`tokio::sync::broadcast`] channel for live event subscribers.
pub const CONTAINMENT_EVENT_BROADCAST_CAP: usize = 256;

/// Classification of a containment event recorded by [`crate::BulkheadDaemon`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentEventKind {
    /// Security alert raised by `SnifferEngine` (`CHeaT`, `ActPlane`, `JIT-LLM`).
    SnifferAlert,
    /// Airlock Two-Stage Soft-Fence + Dinic Min-Cut containment plan computed.
    ContainmentPlan,
    /// Verified inbound `CAPLOCK` `ContainmentTriggerV1` executed.
    ContainmentTrigger,
    /// Signed outbound `KillSignalV1` emitted for `CAPLOCK` revocation.
    KillSignalEmitted,
    /// Authenticated-cohort `.bee` shield watchdog triggered atomic `<10 ms` detach.
    WatchdogDetached,
    /// Zero-disruption Airlock shadow min-cut comparison completed in Observe mode.
    ShadowSimulation,
    /// Post-disclosure `.bee` shield expired past its TTL ceiling and was automatically revoked.
    ShieldExpired,
    /// Active `.bee` shield matched/blocked a live runtime edge.
    BeeShieldHit,
}

/// Structured containment event recorded in the bounded ring buffer and broadcast to subscribers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentEvent {
    /// Monotonically increasing sequence number (`1, 2, ...`).
    pub seq: u64,
    /// Wall-clock Unix timestamp in milliseconds when the event was recorded.
    pub ts_ms: u64,
    /// Structured containment event classification.
    pub kind: ContainmentEventKind,
    /// Associated Airlock `causal_cut_id` (UUIDv7) when applicable.
    #[serde(default)]
    pub causal_cut_id: Option<String>,
    /// Associated 16-char lowercase hex `X-Caplock-Lineage` epoch prefix when applicable.
    #[serde(default)]
    pub epoch_prefix: Option<String>,
    /// Concise operator-facing summary of the event.
    pub summary: String,
    /// Affected process TGIDs / synthetic anchor PIDs.
    #[serde(default)]
    pub affected_pids: Vec<u32>,
    /// Remaining taint leak paths after Airlock min-cut when applicable.
    #[serde(default)]
    pub leaks_remaining: Option<usize>,
}

/// JSON response envelope returned by `GET /events` (when `format=ndjson` is not requested).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentEventsResponse {
    /// BULKHEAD daemon semantic version.
    pub version: String,
    /// Cumulative containment events recorded since daemon startup.
    pub total_recorded: u64,
    /// Number of events currently retained in the bounded ring (`<= 256`).
    pub retained: usize,
    /// Highest sequence number recorded so far (`0` when no events have been recorded).
    pub latest_seq: u64,
    /// Exclusive sequence lower bound requested by caller (`seq > since_seq`).
    pub since_seq: u64,
    /// Clamped maximum events limit applied to this response (`<= 256`).
    pub limit: usize,
    /// Number of events returned in `events`.
    pub count: usize,
    /// Matching containment events in ascending `seq` order.
    pub events: Vec<ContainmentEvent>,
}

/// Bounded ring buffer + [`tokio::sync::broadcast`] dispatcher for [`ContainmentEvent`] records.
pub struct ContainmentEventLog {
    events: VecDeque<ContainmentEvent>,
    next_seq: u64,
    total_recorded: u64,
    tx: broadcast::Sender<ContainmentEvent>,
}

impl fmt::Debug for ContainmentEventLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContainmentEventLog")
            .field("retained", &self.events.len())
            .field("next_seq", &self.next_seq)
            .field("total_recorded", &self.total_recorded)
            .field("receiver_count", &self.tx.receiver_count())
            .finish()
    }
}

impl Default for ContainmentEventLog {
    fn default() -> Self {
        Self::new()
    }
}

impl ContainmentEventLog {
    /// Create an empty bounded containment event log with broadcast channel capacity
    /// [`CONTAINMENT_EVENT_BROADCAST_CAP`].
    #[must_use]
    pub fn new() -> Self {
        let (tx, _rx) = broadcast::channel(CONTAINMENT_EVENT_BROADCAST_CAP);
        Self {
            events: VecDeque::with_capacity(MAX_RETAINED_CONTAINMENT_EVENTS),
            next_seq: 1,
            total_recorded: 0,
            tx,
        }
    }

    /// Record a new [`ContainmentEvent`], enforcing [`MAX_RETAINED_CONTAINMENT_EVENTS`] and
    /// broadcasting it to all active subscribers.
    pub fn record(
        &mut self,
        kind: ContainmentEventKind,
        causal_cut_id: Option<String>,
        epoch_prefix: Option<String>,
        summary: impl Into<String>,
        affected_pids: Vec<u32>,
        leaks_remaining: Option<usize>,
    ) -> ContainmentEvent {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.total_recorded = self.total_recorded.saturating_add(1);

        let event = ContainmentEvent {
            seq,
            ts_ms: now_unix_ms(),
            kind,
            causal_cut_id,
            epoch_prefix,
            summary: summary.into(),
            affected_pids,
            leaks_remaining,
        };

        if self.events.len() >= MAX_RETAINED_CONTAINMENT_EVENTS {
            let _ = self.events.pop_front();
        }
        self.events.push_back(event.clone());
        let _ = self.tx.send(event.clone());
        event
    }

    /// Subscribe to live [`ContainmentEvent`] broadcasts.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<ContainmentEvent> {
        self.tx.subscribe()
    }

    /// Retrieve retained events with `seq > since_seq`, clamped to at most
    /// [`MAX_RETAINED_CONTAINMENT_EVENTS`] entries in ascending `seq` order.
    ///
    /// - When `since_seq == 0`, returns up to the most recent `limit` retained events in
    ///   chronological (ascending `seq`) order.
    /// - When `since_seq > 0`, returns up to the next `limit` retained events with `seq > since_seq`
    ///   for gap-free incremental cursor polling.
    #[must_use]
    pub fn recent(&self, since_seq: u64, limit: usize) -> Vec<ContainmentEvent> {
        let capped = limit.min(MAX_RETAINED_CONTAINMENT_EVENTS);
        if capped == 0 {
            return Vec::new();
        }

        if since_seq == 0 {
            let skip = self.events.len().saturating_sub(capped);
            self.events.iter().skip(skip).cloned().collect()
        } else {
            self.events
                .iter()
                .filter(|ev| ev.seq > since_seq)
                .take(capped)
                .cloned()
                .collect()
        }
    }

    /// Return the number of currently retained events (`<= 256`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Return `true` when no events are currently retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Return the highest recorded sequence number (`0` before the first event).
    #[must_use]
    pub fn latest_seq(&self) -> u64 {
        self.next_seq.saturating_sub(1)
    }

    /// Return cumulative containment events recorded since startup (including evicted entries).
    #[must_use]
    pub fn total_recorded(&self) -> u64 {
        self.total_recorded
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_log_enforces_bounded_ring_monotonic_seq_and_cursor_pagination() {
        let mut log = ContainmentEventLog::new();
        assert!(log.is_empty());
        assert_eq!(log.latest_seq(), 0);

        let mut rx = log.subscribe();

        for i in 1..=300u64 {
            let ev = log.record(
                ContainmentEventKind::SnifferAlert,
                Some(format!("cut-{i}")),
                Some(format!("{i:016x}")),
                format!("event #{i}"),
                vec![i as u32],
                Some(0),
            );
            assert_eq!(ev.seq, i);
        }

        assert_eq!(log.len(), MAX_RETAINED_CONTAINMENT_EVENTS);
        assert_eq!(log.total_recorded(), 300);
        assert_eq!(log.latest_seq(), 300);

        // `since_seq == 0` returns up to the most recent `limit` retained events in ascending order.
        let latest_10 = log.recent(0, 10);
        assert_eq!(latest_10.len(), 10);
        assert_eq!(latest_10[0].seq, 291);
        assert_eq!(latest_10[9].seq, 300);

        // `since_seq > 0` paginates forward without gaps.
        let page = log.recent(290, 5);
        let seqs: Vec<u64> = page.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![291, 292, 293, 294, 295]);

        // Clamping above MAX_RETAINED_CONTAINMENT_EVENTS and limit == 0.
        assert_eq!(log.recent(0, 10_000).len(), MAX_RETAINED_CONTAINMENT_EVENTS);
        assert!(log.recent(0, 0).is_empty());
        assert!(log.recent(300, 10).is_empty());

        // Broadcast subscriber lagged because 300 > 256, recovers cleanly, and receives fresh events.
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Lagged(44))
        ));
        let mut drained = 0usize;
        while rx.try_recv().is_ok() {
            drained += 1;
        }
        assert_eq!(drained, CONTAINMENT_EVENT_BROADCAST_CAP);

        let fresh = log.record(
            ContainmentEventKind::KillSignalEmitted,
            None,
            None,
            "fresh",
            vec![],
            None,
        );
        let received = rx.try_recv().expect("receive fresh event after drain");
        assert_eq!(received, fresh);
    }

    #[test]
    fn event_log_empty_and_out_of_range_since_seq_queries() {
        let log = ContainmentEventLog::default();
        assert!(log.is_empty());
        assert_eq!(log.latest_seq(), 0);
        assert_eq!(log.total_recorded(), 0);
        assert!(log.recent(0, 64).is_empty());
        assert!(log.recent(999, 64).is_empty());
        assert!(format!("{log:?}").contains("ContainmentEventLog"));
    }

    #[test]
    fn event_log_since_seq_behind_evicted_window_resumes_at_oldest_retained() {
        let mut log = ContainmentEventLog::new();
        for i in 1..=300u64 {
            log.record(
                ContainmentEventKind::ContainmentPlan,
                None,
                None,
                format!("plan-{i}"),
                vec![],
                Some(0),
            );
        }
        // Retained window is 45..=300; a stale cursor `since_seq = 10` catches up from 45.
        let catchup = log.recent(10, 3);
        let seqs: Vec<u64> = catchup.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![45, 46, 47]);
    }

    #[test]
    fn event_log_multiple_independent_subscribers_receive_identical_stream() {
        let mut log = ContainmentEventLog::new();
        let mut rx1 = log.subscribe();
        let mut rx2 = log.subscribe();

        let all_kinds = [
            ContainmentEventKind::SnifferAlert,
            ContainmentEventKind::ContainmentPlan,
            ContainmentEventKind::ContainmentTrigger,
            ContainmentEventKind::KillSignalEmitted,
            ContainmentEventKind::WatchdogDetached,
        ];
        for (idx, kind) in all_kinds.iter().copied().enumerate() {
            log.record(
                kind,
                None,
                None,
                format!("ev-{idx}"),
                vec![idx as u32],
                None,
            );
        }

        for (idx, expected_kind) in all_kinds.iter().copied().enumerate() {
            let e1 = rx1.try_recv().expect("rx1 recv");
            let e2 = rx2.try_recv().expect("rx2 recv");
            assert_eq!(e1, e2);
            assert_eq!(e1.seq, (idx as u64) + 1);
            assert_eq!(e1.kind, expected_kind);
        }
    }

    #[test]
    fn containment_event_kind_serde_snake_case_strings() {
        let cases = [
            (ContainmentEventKind::SnifferAlert, "\"sniffer_alert\""),
            (
                ContainmentEventKind::ContainmentPlan,
                "\"containment_plan\"",
            ),
            (
                ContainmentEventKind::ContainmentTrigger,
                "\"containment_trigger\"",
            ),
            (
                ContainmentEventKind::KillSignalEmitted,
                "\"kill_signal_emitted\"",
            ),
            (
                ContainmentEventKind::WatchdogDetached,
                "\"watchdog_detached\"",
            ),
        ];
        for (kind, expected_json) in cases {
            let encoded = serde_json::to_string(&kind).expect("ser");
            assert_eq!(encoded, expected_json);
            let decoded: ContainmentEventKind = serde_json::from_str(&encoded).expect("de");
            assert_eq!(decoded, kind);
        }
    }

    #[test]
    fn containment_event_serde_defaults_missing_optional_fields() {
        let minimal = r#"{"seq":7,"ts_ms":1700000000000,"kind":"sniffer_alert","summary":"ok"}"#;
        let ev: ContainmentEvent = serde_json::from_str(minimal).expect("parse minimal");
        assert_eq!(ev.seq, 7);
        assert_eq!(ev.kind, ContainmentEventKind::SnifferAlert);
        assert!(ev.causal_cut_id.is_none());
        assert!(ev.epoch_prefix.is_none());
        assert!(ev.affected_pids.is_empty());
        assert!(ev.leaks_remaining.is_none());
    }

    #[test]
    fn containment_events_response_roundtrips_json() {
        let mut log = ContainmentEventLog::new();
        let ev = log.record(
            ContainmentEventKind::ContainmentTrigger,
            Some("cut-1".to_owned()),
            Some("0194b8f27c417e20".to_owned()),
            "trigger handled",
            vec![101, 102],
            Some(0),
        );
        let resp = ContainmentEventsResponse {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            total_recorded: 1,
            retained: 1,
            latest_seq: 1,
            since_seq: 0,
            limit: 64,
            count: 1,
            events: vec![ev],
        };
        let raw = serde_json::to_string(&resp).expect("ser");
        let parsed: ContainmentEventsResponse = serde_json::from_str(&raw).expect("de");
        assert_eq!(parsed, resp);
    }
}
