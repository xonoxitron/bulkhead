//! Core [`BulkheadDaemon`] orchestrating all 6 BULKHEAD crates inside an async Tokio runtime:
//! - `bulkhead-protocol`: `BuildTrustBundle/v1`, `ContainmentTriggerV1`, `KillSignalV1`, OCSF, EU CRA
//! - `bulkhead-graph`: 80 MB bounded `CausalGraph`, 70% `BackpressureController`, `SiemCompressor`, `ExpectedEdgeMatcher`
//! - `bulkhead-sniffer`: 3-signal Host JIT-LLM Sniffer, passive `CHeaT` canaries, `ActPlane` taint violations
//! - `bulkhead-mincut`: Stage 1 `<5 ms` Soft-Fence + Stage 2 `<180 ms` collateral-capped Dinic Min-Cut + Split-Isolation
//! - `bulkhead-forensics`: Live Linux `/proc` + `memfd` inspector, `SecRespond` persistence hunter, signed EU CRA `<24h` `.tar.gz`
//! - `bulkhead-kev`: Live ELF/proc RAM-KEV profiler + authenticated-cohort `<10 ms` `.bee` watchdog

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bulkhead_forensics::{
    BuiltForensicBundle, ForensicBundleBuilder, PersistenceBaseline, PersistenceHunter,
    ProcInspector, ProcessForensicSnapshot,
};
use bulkhead_graph::{
    BackpressureConfig, BackpressureController, BackpressureDecision, BackpressureMetrics,
    CausalGraph, CompressionMetrics, EdgeEnrichment, ExpectedEdgeMatcher, GraphConfig, GraphStats,
    ObservationInput, SiemCompressor,
};
use bulkhead_kev::{
    AdmittedBeeShield, AdmittedEnvoyWasmShield, AuthCohortWatchdog, BeeEvaluationInput,
    BeeShieldLifecycle, KevCatalog, RamKevProfiler, RamKevReport, WatchdogConfig,
    WatchdogObservation, WatchdogVerdict, BEE_SCAN_SLOTS,
};
use bulkhead_mincut::{
    simulate_shadow_auto, simulate_shadow_containment, AirlockConfig, AirlockPlanner,
    ContainmentPlan, ContainmentRequest, ShadowSimulationReport,
};
use bulkhead_protocol::{
    BeeShieldManifest, CausalEdge, CausalEdgeFlags, CausalOpCode, CausalSubgraph,
    CausalSubgraphEdge, CausalSubgraphNode, ContainmentTriggerV1, DsseEnvelope, KillSignalV1,
    KillTriggerReason, ObservedEdgeV1, ObservedSinkKind, OcsfSecurityFinding, OcsfSeverityId,
    UdsAck, OCSF_CLASS_SECURITY_FINDING, OCSF_SECURITY_FINDING_SCHEMA_V1, OCSF_VERSION,
    TAINT_I_SIGNED, TAINT_I_UNTRUSTED, TAINT_I_VIOLATION,
};
use bulkhead_sniffer::{
    AlertKind, EdgeContext, InferenceObservation, SnifferAlert, SnifferConfig, SnifferEngine,
    SnifferStats, WeightMmapObservation,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::config::{
    load_build_trust_bundle_file, now_unix_ms, now_unix_secs, DaemonConfig, DaemonMode,
    LoadedBuildTrustBundle,
};
use crate::ebpf_bridge::{EbpfBridge, EbpfBridgeStatus};
use crate::error::DaemonError;
use crate::events::{
    ContainmentEvent, ContainmentEventKind, ContainmentEventLog, ContainmentEventsResponse,
    MAX_RETAINED_CONTAINMENT_EVENTS,
};
use crate::metrics::{
    bind_metrics_listener, run_metrics_accept_loop, spawn_metrics_server, DaemonMetricsSnapshot,
    MetricsServerHandle, MincutLatencyHistogram,
};
use crate::ocsf_export::{dispatch_ocsf_frame, OcsfExportStats, OcsfExporter};
use crate::preflight::{EbpfMode, EbpfPreflightReport};
use crate::scenarios::{build_default_kev_catalog, pack_pid_tgid};
use crate::uds::{
    bind_unix_listener, map_protocol_err_to_ack_code, run_trigger_accept_loop,
    send_kill_signal_uds, spawn_trigger_server, TriggerServerHandle,
};

/// Hard upper bound on in-memory retained [`SnifferAlert`] records (protects `<150 MB` RSS SLA).
pub const MAX_RETAINED_ALERTS: usize = 4_096;

/// Hard upper bound on in-memory retained [`KillSignalV1`] audit records (protects `<150 MB` RSS SLA).
pub const MAX_RETAINED_KILL_SIGNALS: usize = 4_096;

/// Hard upper bound on retained soft-fenced PIDs and fenced epochs in daemon state.
pub const MAX_RETAINED_FENCED_ENTRIES: usize = 16_384;

/// Hard upper bound on retained uncompressed raw SIEM edges when `siem_compression_enabled == false`.
const MAX_UNCOMPRESSED_SIEM_EDGES: usize = 16_384;

/// Active TTL expiry watchdog sweep interval in seconds during `BulkheadDaemon::serve()`.
const SHIELD_TTL_SWEEP_INTERVAL_SECS: u64 = 5;

/// Diff metrics produced by live shadow-mode Airlock min-cut simulation (`daemon.shadow_sim = true`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowSimDiffMetrics {
    /// Percentage of healthy business edges preserved by Airlock Dinic min-cut.
    pub airlock_healthy_preserved_pct: f64,
    /// Percentage of healthy business edges preserved by Naive Process-Kill.
    pub naive_process_kill_healthy_pct: f64,
    /// Percentage of healthy business edges preserved by Naive Host Quarantine.
    pub naive_quarantine_healthy_pct: f64,
    /// Airlock retention advantage vs Naive Host Quarantine in percentage points.
    pub retention_gain_vs_quarantine_pp: f64,
    /// Airlock retention advantage vs Naive Process-Kill in percentage points.
    pub retention_gain_vs_process_kill_pp: f64,
    /// Surgical cut edges selected by Airlock.
    pub airlock_cut_edges: usize,
    /// Remaining taint leaks after Airlock min-cut (`0` on clean cut).
    pub airlock_leaks_remaining: usize,
    /// Dinic min-cut solve duration in microseconds.
    pub eval_time_us: u64,
    /// Timestamp (Unix ms) when this shadow diff was computed.
    pub recorded_at_ms: u64,
}

impl ShadowSimDiffMetrics {
    fn from_report(report: &ShadowSimulationReport, recorded_at_ms: u64) -> Self {
        Self {
            airlock_healthy_preserved_pct: report.airlock.healthy_work_preserved_pct,
            naive_process_kill_healthy_pct: report.naive_process_kill.healthy_work_preserved_pct,
            naive_quarantine_healthy_pct: report.naive_host_quarantine.healthy_work_preserved_pct,
            retention_gain_vs_quarantine_pp: report.retention_gain_vs_quarantine_pp,
            retention_gain_vs_process_kill_pp: report.retention_gain_vs_process_kill_pp,
            airlock_cut_edges: report.airlock_plan.cut_edges.len(),
            airlock_leaks_remaining: report.airlock.leaks_remaining,
            eval_time_us: report.airlock.eval_time_us,
            recorded_at_ms,
        }
    }
}

/// Active `.bee` shield registry entry supervised by the TTL expiry watchdog.
struct RegisteredBeeShield {
    cve_id: String,
    issued_at: u64,
    expires_at: u64,
    lifecycle: BeeShieldLifecycle,
    static_shield: Option<AdmittedBeeShield>,
    envoy_wasm_shield: Option<AdmittedEnvoyWasmShield>,
    kernel_slot_indices: Vec<u32>,
}

/// Raw uncompressed edge entry retained when `telemetry.siem_compression_enabled == false`.
struct RawSiemEdgeRecord {
    src_label: String,
    dst_kind: String,
    dst_label: String,
    op: String,
    cgroup_id: u64,
    epoch_prefix: String,
    taint_c: u32,
    taint_i: u16,
    ts_ms: u64,
    matches_baseline: Option<bool>,
    ancestor_pinned: bool,
    is_shared_daemon: bool,
}

/// High-bit tag placing synthetic cold-host L7 anchor IDs strictly outside real Linux `pid_tgid`
/// (`pid_t < 0x8000_0000`) and monotonic kernel `sock_cookie` spaces.
const SYNTHETIC_L7_ANCHOR_MASK: u64 = 0x8000_0000_8000_0000;

/// Derive a deterministic, non-zero, collision-resistant synthetic `pid_tgid` (and matching
/// synthetic socket anchor ID) for a cold-host L7 trigger carrying `pid_or_sock_cookie == 0`.
#[must_use]
fn synthetic_l7_anchor_pid_tgid(lineage_epoch: u64) -> u64 {
    // SplitMix64 bijective finalizer: guarantees full bit-avalanche so distinct epochs anchor onto
    // disjoint synthetic vertices while remaining deterministic if the same epoch triggers twice.
    let mut z = lineage_epoch.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    z | SYNTHETIC_L7_ANCHOR_MASK
}

/// Result of ingesting a single 64-byte [`CausalEdge`] through the full daemon pipeline.
#[derive(Debug, Clone)]
pub struct DaemonIngestReport {
    /// 70%-watermark backpressure verdict.
    pub backpressure: BackpressureDecision,
    /// All alerts emitted by `SnifferEngine` (`CHeaT`, `ActPlane`, `JitLlmExecChain`).
    pub alerts: Vec<SnifferAlert>,
    /// Any Airlock containment plan triggered automatically in `Enforce` mode.
    pub containment_plan: Option<ContainmentPlan>,
    /// Signed `KillSignalV1` payloads generated for `CAPLOCK` revocation.
    pub generated_kill_signals: Vec<KillSignalV1>,
    /// Number of `KillSignalV1` frames successfully delivered over `caplock_sock`.
    pub delivered_kill_signals: usize,
}

/// Outcome of handling an inbound signed [`ContainmentTriggerV1`] over `trigger.sock`.
#[derive(Debug, Clone)]
pub struct ContainmentExecution {
    /// Full Two-Stage Fence-Then-Prune Airlock containment plan.
    pub plan: ContainmentPlan,
    /// Number of generated `KillSignalV1` frames delivered to `caplock_sock`.
    pub delivered_kill_signals: usize,
    /// Optional `UdsAck`s received back from `caplock_sock`.
    pub caplock_acks: Vec<UdsAck>,
}

/// Summary of one live Linux `/proc` observation sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcObservationSummary {
    /// Total live PIDs discovered under `proc_root`.
    pub pids_discovered: usize,
    /// Total readable PID snapshots captured.
    pub snapshots_captured: usize,
    /// Processes exhibiting fileless `memfd` or anonymous `PROT_EXEC` execution markers.
    pub fileless_pids: Vec<u32>,
    /// Processes carrying a `CAPLOCK_LINEAGE` environment variable.
    pub lineage_attributed_pids: Vec<u32>,
}

/// Readiness status for an individual daemon subsystem in `GET /readyz?detail=1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubsystemReadiness {
    /// Whether this subsystem is currently ready/healthy.
    pub ready: bool,
    /// Concise machine-readable subsystem state (e.g., `"ready"`, `"not_ready"`, `"nominal"`).
    pub status: String,
    /// Human-readable operational detail summary.
    pub detail: String,
}

/// Per-subsystem readiness breakdown returned by [`BulkheadDaemon::readiness_detail`] and
/// `GET /readyz?detail=1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessSubsystems {
    /// Inbound `CAPLOCK` → `BULKHEAD` trigger Unix Domain Socket listener status.
    pub trigger_uds: SubsystemReadiness,
    /// Bounded `CausalGraph` arena capacity status.
    pub causal_graph: SubsystemReadiness,
    /// eBPF ringbuf 70% watermark backpressure status.
    pub ringbuf_backpressure: SubsystemReadiness,
    /// Host Linux kernel eBPF CO-RE / LSM pre-flight status & active mode.
    pub ebpf_preflight: SubsystemReadiness,
    /// Post-disclosure `.bee` shield authenticated-cohort watchdog health.
    pub bee_watchdogs: SubsystemReadiness,
    /// `BuildTrustBundle/v1` DSSE trust handoff status.
    pub build_trust_bundle: SubsystemReadiness,
}

/// Detailed readiness response returned by [`BulkheadDaemon::readiness_detail`] and
/// `GET /readyz?detail=1` (or `detail=true`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessDetailResponse {
    /// Overall readiness string (`"ready"` or `"not_ready"`).
    pub status: String,
    /// Boolean readiness indicator matching HTTP `200 OK` vs `503 Service Unavailable`.
    pub ready: bool,
    /// BULKHEAD semantic version.
    pub version: String,
    /// Operating mode (`observe` or `enforce`).
    pub mode: DaemonMode,
    /// Configured eBPF enforcement mode (`auto`, `strict`, or `userspace`).
    pub ebpf_mode: EbpfMode,
    /// Effective host eBPF readiness tier (e.g., `"FULL_EBPF_LSM_ENFORCE"`, `"USERSPACE_ONLY"`).
    pub ebpf_effective_tier: String,
    /// Elapsed daemon uptime in seconds.
    pub uptime_seconds: u64,
    /// Per-subsystem readiness breakdown.
    pub subsystems: ReadinessSubsystems,
}

/// JSON-serializable operational status snapshot of [`BulkheadDaemon`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatusSnapshot {
    /// Operating mode (`observe` or `enforce`).
    pub mode: DaemonMode,
    /// Configured eBPF enforcement mode (`auto`, `strict`, or `userspace`).
    #[serde(default)]
    pub ebpf_mode: EbpfMode,
    /// Effective host eBPF readiness tier (`FULL_EBPF_LSM_ENFORCE`, `OBSERVE_AND_USERSPACE_READY`,
    /// `DEGRADED_LEGACY_FALLBACK`, or `USERSPACE_ONLY`).
    #[serde(default)]
    pub ebpf_effective_tier: String,
    /// Local node SPIFFE ID.
    pub node_spiffe_id: String,
    /// Node Ed25519 verifying public key hex (64 chars).
    pub node_pubkey_hex: String,
    /// Configured inbound trigger UDS path.
    pub trigger_sock: String,
    /// Configured outbound `CAPLOCK` control UDS path.
    pub caplock_sock: String,
    /// Optional bound Prometheus/Kubernetes HTTP observability address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metrics_addr: Option<String>,
    /// Loaded `BuildTrustBundle/v1` digest if present.
    pub bundle_digest: Option<String>,
    /// Whether the loaded bundle DSSE signature was verified against an `IRONFORGE` pubkey.
    pub bundle_signature_verified: bool,
    /// Live causal DAG telemetry.
    pub graph_stats: GraphStats,
    /// 70%-watermark ringbuf backpressure telemetry.
    pub backpressure_metrics: BackpressureMetrics,
    /// Unified sniffer counters (`JIT-LLM`, `CHeaT`, `ActPlane`).
    pub sniffer_stats: SnifferStats,
    /// Currently soft-fenced non-shared process PIDs.
    pub soft_fenced_pids: Vec<u32>,
    /// Currently fenced `X-Caplock-Lineage` epochs (`16-char lowercase hex`).
    pub fenced_epochs: Vec<String>,
    /// Total containment triggers verified and executed.
    pub triggers_handled: u64,
    /// Cumulative `KillSignalV1` payloads generated (ring retains up to [`MAX_RETAINED_KILL_SIGNALS`]).
    pub kill_signals_generated: u64,
    /// Total `KillSignalV1` payloads delivered over `caplock_sock`.
    pub kill_signals_delivered: u64,
    /// Cumulative sniffer alerts recorded (ring retains up to [`MAX_RETAINED_ALERTS`]).
    pub alerts_recorded: u64,
    /// Active `.bee` shield watchdogs by shield ID.
    pub active_watchdogs: Vec<String>,
    /// Whether opt-in post-disclosure `.bee` shield enforcement is enabled.
    pub bee_shields_enabled: bool,
    /// Active (non-expired, non-detached) registered `.bee` shield IDs.
    pub active_bee_shields: Vec<String>,
    /// Cumulative `.bee` shields automatically revoked upon TTL expiry.
    pub shields_expired_revoked: u64,
    /// Cumulative `.bee` shield runtime matches/denies observed.
    pub bee_shield_hits: u64,
    /// Enforced `.bee` maximum TTL in days (`1..=14`).
    pub shield_max_ttl_days: u8,
    /// Enforced `.bee` auth-cohort watchdog detach SLA in ms (`1..=10`).
    pub auth_cohort_watchdog_ms: u32,
    /// Whether zero-disruption shadow min-cut simulation is active.
    pub shadow_sim_enabled: bool,
    /// Cumulative shadow min-cut simulations executed.
    pub shadow_sim_runs: u64,
    /// Most recent shadow min-cut diff metrics (when `shadow_sim = true`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_shadow_sim: Option<ShadowSimDiffMetrics>,
    /// Whether Day-1 SIEM causal compression & deterministic gzip OCSF framing are enabled.
    pub siem_compression_enabled: bool,
    /// Cumulative OCSF telemetry export statistics.
    pub ocsf_export: OcsfExportStats,
    /// Linux eBPF `.bpf.o` CO-RE loader, verifier, and attachment status.
    pub ebpf_bridge: EbpfBridgeStatus,
    /// Host KSPP sysctl/capability alignment warnings (empty when compliant or unconfigured).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kspp_alignment_warnings: Vec<String>,
}

struct DaemonState {
    graph: CausalGraph,
    backpressure: BackpressureController,
    compressor: SiemCompressor,
    raw_uncompressed_edges: VecDeque<RawSiemEdgeRecord>,
    matcher: ExpectedEdgeMatcher,
    sniffer: SnifferEngine,
    planner: AirlockPlanner,
    proc_inspector: ProcInspector,
    persistence_hunter: PersistenceHunter,
    persistence_baseline: Option<PersistenceBaseline>,
    ram_kev_profiler: RamKevProfiler,
    kev_catalog: KevCatalog,
    registered_shields: BTreeMap<String, RegisteredBeeShield>,
    watchdogs: BTreeMap<String, AuthCohortWatchdog>,
    shields_expired_revoked: u64,
    bee_shield_hits: u64,
    ocsf_exporter: OcsfExporter,
    ebpf_bridge: EbpfBridge,
    shadow_sim_runs: u64,
    last_shadow_sim: Option<ShadowSimDiffMetrics>,
    loaded_bundle: Option<LoadedBuildTrustBundle>,
    soft_fenced_pids: BTreeSet<u32>,
    soft_fenced_pid_order: VecDeque<u32>,
    fenced_epochs: BTreeSet<String>,
    fenced_epoch_order: VecDeque<String>,
    alerts: VecDeque<SnifferAlert>,
    total_alerts_recorded: u64,
    emitted_kill_signals: VecDeque<KillSignalV1>,
    total_kill_signals_generated: u64,
    triggers_handled: u64,
    kill_signals_delivered: u64,
    event_log: ContainmentEventLog,
}

impl DaemonState {
    fn push_alert(&mut self, alert: SnifferAlert) {
        self.total_alerts_recorded = self.total_alerts_recorded.saturating_add(1);
        if self.alerts.len() >= MAX_RETAINED_ALERTS {
            let _ = self.alerts.pop_front();
        }
        self.alerts.push_back(alert);
    }

    fn push_kill_signal(&mut self, ks: KillSignalV1) {
        self.total_kill_signals_generated = self.total_kill_signals_generated.saturating_add(1);
        if self.emitted_kill_signals.len() >= MAX_RETAINED_KILL_SIGNALS {
            let _ = self.emitted_kill_signals.pop_front();
        }
        self.emitted_kill_signals.push_back(ks);
    }

    fn record_soft_fenced_pid(&mut self, pid: u32) {
        if self.soft_fenced_pids.insert(pid) {
            if self.soft_fenced_pid_order.len() >= MAX_RETAINED_FENCED_ENTRIES {
                if let Some(evicted) = self.soft_fenced_pid_order.pop_front() {
                    self.soft_fenced_pids.remove(&evicted);
                }
            }
            self.soft_fenced_pid_order.push_back(pid);
        }
    }

    fn record_fenced_epoch(&mut self, epoch: String) {
        if self.fenced_epochs.insert(epoch.clone()) {
            if self.fenced_epoch_order.len() >= MAX_RETAINED_FENCED_ENTRIES {
                if let Some(evicted) = self.fenced_epoch_order.pop_front() {
                    self.fenced_epochs.remove(&evicted);
                }
            }
            self.fenced_epoch_order.push_back(epoch);
        }
    }
}

struct DaemonInner {
    config: DaemonConfig,
    preflight: EbpfPreflightReport,
    ebpf_effective_tier: String,
    kspp_alignment_warnings: Vec<String>,
    state: Mutex<DaemonState>,
    started_at: Instant,
    trigger_sock_ready: AtomicBool,
    shutting_down: AtomicBool,
    mincut_histogram: MincutLatencyHistogram,
}

/// Async node-local **BULKHEAD** containment daemon orchestrating all 6 core crates.
#[derive(Clone)]
pub struct BulkheadDaemon {
    inner: Arc<DaemonInner>,
}

impl std::fmt::Debug for BulkheadDaemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BulkheadDaemon")
            .field("mode", &self.inner.config.mode)
            .field("ebpf_mode", &self.inner.config.ebpf_mode)
            .field("ebpf_effective_tier", &self.inner.ebpf_effective_tier)
            .field("node_spiffe_id", &self.inner.config.node_spiffe_id)
            .field("trigger_sock", &self.inner.config.trigger_sock)
            .field("caplock_sock", &self.inner.config.caplock_sock)
            .finish()
    }
}

impl BulkheadDaemon {
    /// Construct a new [`BulkheadDaemon`], evaluating Linux eBPF pre-flight prerequisites,
    /// loading any configured `BuildTrustBundle/v1`, and initializing all 6 core crates with
    /// bounded-memory guardrails.
    pub fn new(config: DaemonConfig) -> Result<Self, DaemonError> {
        config.validate()?;

        let preflight = EbpfPreflightReport::probe_from_roots(&config.proc_root, &config.sys_root);
        let ebpf_effective_tier = preflight.effective_tier_for_mode(config.ebpf_mode);
        match config.ebpf_mode {
            EbpfMode::Strict => {
                if !preflight.is_full_ebpf_ready() {
                    return Err(DaemonError::EbpfPreflightFailed {
                        reasons: preflight.strict_failure_reasons(),
                    });
                }
                info!(
                    ebpf_mode = %config.ebpf_mode,
                    ebpf_effective_tier = %ebpf_effective_tier,
                    kernel = %preflight.kernel_release,
                    "eBPF strict pre-flight satisfied"
                );
            }
            EbpfMode::Auto => {
                if preflight.is_full_ebpf_ready() {
                    info!(
                        ebpf_mode = %config.ebpf_mode,
                        ebpf_effective_tier = %ebpf_effective_tier,
                        kernel = %preflight.kernel_release,
                        "eBPF auto pre-flight: full eBPF LSM enforcement ready"
                    );
                } else {
                    warn!(
                        ebpf_mode = %config.ebpf_mode,
                        ebpf_effective_tier = %ebpf_effective_tier,
                        kernel = %preflight.kernel_release,
                        unmet_prereqs = preflight.strict_failure_reasons().len(),
                        "eBPF auto pre-flight: falling back gracefully to userspace /proc + UDS"
                    );
                }
            }
            EbpfMode::Userspace => {
                info!(
                    ebpf_mode = %config.ebpf_mode,
                    ebpf_effective_tier = %ebpf_effective_tier,
                    "eBPF userspace-only mode configured"
                );
            }
        }

        let mut graph = CausalGraph::new(GraphConfig {
            max_arena_bytes: config.arena_max_mb.saturating_mul(1024 * 1024),
            ..GraphConfig::default()
        });
        let backpressure = BackpressureController::new(BackpressureConfig {
            watermark_pct: config.ringbuf_backpressure_pct,
            ..BackpressureConfig::default()
        });
        let compressor = SiemCompressor::new(&config.node_spiffe_id);
        let mut matcher = ExpectedEdgeMatcher::new(&config.node_spiffe_id);

        let mut sniffer_cfg = SnifferConfig::for_node(&config.node_spiffe_id);
        sniffer_cfg.jit_llm.lineage_session_key = config.lineage_session_key;
        let mut sniffer = SnifferEngine::new(sniffer_cfg);
        let _ = sniffer.canary_monitor_mut().plant_default_suite();

        let planner = AirlockPlanner::new(AirlockConfig {
            max_collateral_ratio: config.max_collateral_ratio,
            node_spiffe_id: config.node_spiffe_id.clone(),
            default_target_spiffe_id: config.default_target_spiffe_id.clone(),
            trigger_freshness_ms: config.trigger_freshness_ms,
            ..AirlockConfig::default()
        })?;

        let proc_inspector = ProcInspector::with_proc_root(&config.proc_root);
        let persistence_hunter = PersistenceHunter::with_root(&config.rootfs_root);
        let ram_kev_profiler = RamKevProfiler::with_proc_root(&config.proc_root);
        let mut kev_catalog = build_default_kev_catalog();

        let mut loaded_bundle = None;
        if let Some(ref bundle_path) = config.bundle_path {
            let bundle =
                load_build_trust_bundle_file(bundle_path, config.ironforge_verifying_key.as_ref())?;
            let handoff = &bundle.statement.predicate.bulkhead_handoff;
            graph.apply_bundle_handoff(handoff);
            matcher.load_bundle(&bundle.statement);
            sniffer.load_build_trust_bundle(&bundle.statement);
            kev_catalog.merge_bulkhead_handoff(handoff);
            info!(
                bundle_digest = %bundle.bundle_digest,
                verified = bundle.signature_verified,
                expected_edges = handoff.expected_service_edges.len(),
                immutable_pools = handoff.shared_daemon_profile.immutable_pools.len(),
                elf_build_ids = handoff.elf_build_ids.len(),
                kev_entries = handoff.kev_symbol_map.len(),
                "loaded BuildTrustBundle/v1 into BULKHEAD daemon"
            );
            loaded_bundle = Some(bundle);
        }

        let is_live_host_roots =
            config.proc_root == Path::new("/proc") && config.sys_root == Path::new("/sys");
        let mut ebpf_bridge = EbpfBridge::initialize(
            config.ebpf_mode,
            &preflight,
            config.bpf_dir.as_deref(),
            is_live_host_roots,
        )?;
        if let Some(ref lineage_key) = config.lineage_session_key {
            ebpf_bridge.sync_siphash_key(lineage_key, true);
        }

        let ocsf_exporter = OcsfExporter::new(
            config.ocsf_export_endpoint.clone(),
            config.siem_compression_enabled,
        )?;

        let mut kspp_alignment_warnings = Vec::new();
        if let Some(ref kspp) = config.kspp_alignment {
            if let Some(req_unpriv) = kspp.unprivileged_bpf_disabled {
                match preflight.unprivileged_bpf_disabled {
                    Some(actual) if actual < req_unpriv => {
                        kspp_alignment_warnings.push(format!(
                            "kernel.unprivileged_bpf_disabled={actual} < required {req_unpriv}"
                        ));
                    }
                    None => {
                        kspp_alignment_warnings.push(format!(
                            "kernel.unprivileged_bpf_disabled unreadable (expected >= {req_unpriv})"
                        ));
                    }
                    _ => {}
                }
            }
            if let Some(req_jit) = kspp.bpf_jit_harden {
                match preflight.bpf_jit_harden {
                    Some(actual) if actual < req_jit => {
                        kspp_alignment_warnings.push(format!(
                            "net.core.bpf_jit_harden={actual} < required {req_jit}"
                        ));
                    }
                    None => {
                        kspp_alignment_warnings.push(format!(
                            "net.core.bpf_jit_harden unreadable (expected >= {req_jit})"
                        ));
                    }
                    _ => {}
                }
            }
            if !kspp_alignment_warnings.is_empty() {
                warn!(
                    warnings = ?kspp_alignment_warnings,
                    "host kernel KSPP alignment warnings detected"
                );
            }
        }

        let state = DaemonState {
            graph,
            backpressure,
            compressor,
            raw_uncompressed_edges: VecDeque::new(),
            matcher,
            sniffer,
            planner,
            proc_inspector,
            persistence_hunter,
            persistence_baseline: None,
            ram_kev_profiler,
            kev_catalog,
            registered_shields: BTreeMap::new(),
            watchdogs: BTreeMap::new(),
            shields_expired_revoked: 0,
            bee_shield_hits: 0,
            ocsf_exporter,
            ebpf_bridge,
            shadow_sim_runs: 0,
            last_shadow_sim: None,
            loaded_bundle,
            soft_fenced_pids: BTreeSet::new(),
            soft_fenced_pid_order: VecDeque::new(),
            fenced_epochs: BTreeSet::new(),
            fenced_epoch_order: VecDeque::new(),
            alerts: VecDeque::new(),
            total_alerts_recorded: 0,
            emitted_kill_signals: VecDeque::new(),
            total_kill_signals_generated: 0,
            triggers_handled: 0,
            kill_signals_delivered: 0,
            event_log: ContainmentEventLog::new(),
        };

        Ok(Self {
            inner: Arc::new(DaemonInner {
                config,
                preflight,
                ebpf_effective_tier,
                kspp_alignment_warnings,
                state: Mutex::new(state),
                started_at: Instant::now(),
                trigger_sock_ready: AtomicBool::new(false),
                shutting_down: AtomicBool::new(false),
                mincut_histogram: MincutLatencyHistogram::new(),
            }),
        })
    }

    /// Borrow the immutable host Linux eBPF CO-RE / LSM pre-flight report probed at startup.
    #[must_use]
    pub fn preflight_report(&self) -> &EbpfPreflightReport {
        &self.inner.preflight
    }

    /// Return the effective eBPF operational tier for the daemon's configured [`EbpfMode`].
    #[must_use]
    pub fn ebpf_effective_tier(&self) -> &str {
        &self.inner.ebpf_effective_tier
    }

    /// Subscribe to live bounded [`ContainmentEvent`] broadcasts.
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<ContainmentEvent> {
        self.inner.state.lock().event_log.subscribe()
    }

    /// Retrieve recent containment events with `seq > since_seq` (clamped to `<= 256`).
    #[must_use]
    pub fn recent_events(&self, since_seq: u64, limit: usize) -> Vec<ContainmentEvent> {
        self.inner.state.lock().event_log.recent(since_seq, limit)
    }

    /// Capture a consistent `GET /events` JSON envelope under a single state lock.
    #[must_use]
    pub fn events_response(&self, since_seq: u64, limit: usize) -> ContainmentEventsResponse {
        let capped_limit = limit.min(MAX_RETAINED_CONTAINMENT_EVENTS);
        let st = self.inner.state.lock();
        let events = st.event_log.recent(since_seq, capped_limit);
        ContainmentEventsResponse {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            total_recorded: st.event_log.total_recorded(),
            retained: st.event_log.len(),
            latest_seq: st.event_log.latest_seq(),
            since_seq,
            limit: capped_limit,
            count: events.len(),
            events,
        }
    }

    /// Compute the per-subsystem readiness breakdown for `GET /readyz?detail=1`.
    #[must_use]
    pub fn readiness_detail(&self) -> ReadinessDetailResponse {
        let shutting_down = self.inner.shutting_down.load(Ordering::Acquire);
        let trigger_ready = self.inner.trigger_sock_ready.load(Ordering::Acquire);
        let overall_ready = trigger_ready && !shutting_down;

        let (
            graph_stats,
            bp_metrics,
            watchdog_count,
            active_shields,
            any_watchdog_detached,
            bundle_info,
            ebpf_bridge_status,
        ) = {
            let st = self.inner.state.lock();
            let mut active: u64 = 0;
            let mut detached = false;
            for wd in st.watchdogs.values() {
                let h = wd.health_snapshot();
                active = active.saturating_add(u64::from(h.active_shield_cnt));
                if h.disabled {
                    detached = true;
                }
            }
            let bundle = st
                .loaded_bundle
                .as_ref()
                .map(|b| (b.bundle_digest.clone(), b.signature_verified));
            (
                st.graph.stats(),
                st.backpressure.metrics(),
                st.watchdogs.len(),
                active,
                detached,
                bundle,
                st.ebpf_bridge.status(),
            )
        };

        let trigger_uds = SubsystemReadiness {
            ready: overall_ready,
            status: if shutting_down {
                "shutting_down"
            } else if trigger_ready {
                "ready"
            } else {
                "not_ready"
            }
            .to_owned(),
            detail: format!("socket={}", self.inner.config.trigger_sock.display()),
        };

        let max_arena_bytes = self.inner.config.arena_max_mb.saturating_mul(1024 * 1024);
        let graph_within_budget = graph_stats.estimated_memory_bytes <= max_arena_bytes;
        let causal_graph = SubsystemReadiness {
            ready: graph_within_budget,
            status: if graph_within_budget {
                "ok"
            } else {
                "at_budget"
            }
            .to_owned(),
            detail: format!(
                "nodes={}, edges={}, arena_bytes={}/{}",
                graph_stats.node_count,
                graph_stats.edge_count,
                graph_stats.estimated_memory_bytes,
                max_arena_bytes
            ),
        };

        let bp_throttling = bp_metrics.global_fill_pct >= bp_metrics.watermark_pct;
        let ringbuf_backpressure = SubsystemReadiness {
            ready: true,
            status: if bp_throttling {
                "throttling"
            } else {
                "nominal"
            }
            .to_owned(),
            detail: format!(
                "fill_pct={}%, watermark_pct={}%, throttled={}, pinned_bypassed={}",
                bp_metrics.global_fill_pct,
                bp_metrics.watermark_pct,
                bp_metrics.total_throttled,
                bp_metrics.total_pinned_accepted
            ),
        };

        let (ebpf_ready, ebpf_status) = match self.inner.config.ebpf_mode {
            EbpfMode::Strict => (
                self.inner.preflight.is_full_ebpf_ready(),
                if self.inner.preflight.is_full_ebpf_ready() {
                    "full_ebpf"
                } else {
                    "failed"
                },
            ),
            EbpfMode::Auto => (
                true,
                if self.inner.preflight.is_full_ebpf_ready() {
                    "full_ebpf"
                } else {
                    "userspace_fallback"
                },
            ),
            EbpfMode::Userspace => (true, "userspace_only"),
        };
        let ebpf_preflight = SubsystemReadiness {
            ready: ebpf_ready,
            status: ebpf_status.to_owned(),
            detail: format!(
                "mode={}, effective_tier={}, attachment={}, verified_objects={}, attached_programs={}, kernel={}, btf={}, bpf_lsm={}",
                self.inner.config.ebpf_mode,
                self.inner.ebpf_effective_tier,
                ebpf_bridge_status.attachment_mode.as_str(),
                ebpf_bridge_status.verified_objects_count,
                ebpf_bridge_status.attached_programs_count,
                self.inner.preflight.kernel_release,
                self.inner.preflight.btf_vmlinux_present,
                self.inner.preflight.bpf_lsm_enabled
            ),
        };

        let bee_watchdogs = SubsystemReadiness {
            ready: !any_watchdog_detached,
            status: if watchdog_count == 0 {
                "idle"
            } else if any_watchdog_detached {
                "detached"
            } else {
                "active"
            }
            .to_owned(),
            detail: format!(
                "registered={}, active_shields={}, any_detached={}",
                watchdog_count, active_shields, any_watchdog_detached
            ),
        };

        let build_trust_bundle = match bundle_info {
            Some((digest, verified)) => SubsystemReadiness {
                ready: true,
                status: if verified {
                    "verified"
                } else {
                    "loaded_unverified"
                }
                .to_owned(),
                detail: format!("digest={digest}, verified={verified}"),
            },
            None => SubsystemReadiness {
                ready: true,
                status: "not_configured".to_owned(),
                detail: "no BuildTrustBundle/v1 loaded (default baseline active)".to_owned(),
            },
        };

        ReadinessDetailResponse {
            status: if overall_ready {
                "ready".to_owned()
            } else {
                "not_ready".to_owned()
            },
            ready: overall_ready,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            mode: self.inner.config.mode,
            ebpf_mode: self.inner.config.ebpf_mode,
            ebpf_effective_tier: self.inner.ebpf_effective_tier.clone(),
            uptime_seconds: self.uptime_seconds(),
            subsystems: ReadinessSubsystems {
                trigger_uds,
                causal_graph,
                ringbuf_backpressure,
                ebpf_preflight,
                bee_watchdogs,
                build_trust_bundle,
            },
        }
    }

    /// Return elapsed daemon uptime in seconds.
    #[must_use]
    pub fn uptime_seconds(&self) -> u64 {
        self.inner.started_at.elapsed().as_secs()
    }

    /// Return `true` when the daemon's trigger UDS listener is bound and shutdown has not started.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.inner.trigger_sock_ready.load(Ordering::Acquire)
            && !self.inner.shutting_down.load(Ordering::Acquire)
    }

    /// Update the trigger-socket readiness flag (primarily for embedded callers and tests).
    pub fn set_trigger_sock_ready(&self, ready: bool) {
        self.inner
            .trigger_sock_ready
            .store(ready, Ordering::Release);
    }

    /// Mark the daemon as shutting down so Kubernetes `/readyz` drains traffic immediately.
    pub fn mark_shutting_down(&self) {
        self.inner.shutting_down.store(true, Ordering::Release);
        self.inner
            .trigger_sock_ready
            .store(false, Ordering::Release);
    }

    /// Verify the daemon state lock is non-deadlocked within `timeout` (blocking variant).
    #[must_use]
    pub fn try_health_check(&self, timeout: Duration) -> bool {
        self.inner.state.try_lock_for(timeout).is_some()
    }

    /// Async-safe non-blocking health probe that polls `try_lock()` with short `tokio::time::sleep`
    /// yields up to `timeout` so concurrent `/healthz` probes never block Tokio worker threads.
    pub async fn try_health_check_async(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.inner.state.try_lock().is_some() {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let remaining = deadline.saturating_duration_since(now);
            tokio::time::sleep(remaining.min(Duration::from_millis(5))).await;
        }
    }

    /// Record a single Airlock Dinic min-cut solve duration in microseconds into the lock-free
    /// Prometheus histogram.
    pub fn record_mincut_latency_us(&self, latency_us: u64) {
        self.inner.mincut_histogram.observe_us(latency_us);
    }

    /// Capture a consistent telemetry snapshot for Prometheus `/metrics` scraping.
    #[must_use]
    pub fn metrics_snapshot(&self) -> DaemonMetricsSnapshot {
        let st = self.inner.state.lock();
        let graph_stats = st.graph.stats();
        let bp_metrics = st.backpressure.metrics();
        let sniffer_stats = st.sniffer.stats();

        let mut active_shields: u64 = 0;
        let mut watchdog_disabled = false;
        for wd in st.watchdogs.values() {
            let h = wd.health_snapshot();
            active_shields = active_shields.saturating_add(u64::from(h.active_shield_cnt));
            if h.disabled {
                watchdog_disabled = true;
            }
        }

        let live_siem_ratio = if self.inner.config.siem_compression_enabled {
            st.compressor.current_compression_ratio()
        } else {
            0.0
        };
        let ocsf_stats = st.ocsf_exporter.stats();
        let shadow_gain_pp = st
            .last_shadow_sim
            .as_ref()
            .map_or(0.0, |s| s.retention_gain_vs_quarantine_pp);

        DaemonMetricsSnapshot {
            edges_ingested_total: graph_stats.raw_events_ingested,
            graph_nodes: graph_stats.node_count,
            graph_edges: graph_stats.edge_count,
            graph_arena_bytes: graph_stats.estimated_memory_bytes,
            ringbuf_fill_pct: bp_metrics.global_fill_pct,
            backpressure_throttled_total: bp_metrics.total_throttled,
            backpressure_pinned_bypassed_total: bp_metrics.total_pinned_accepted,
            mincut_histogram: self.inner.mincut_histogram.snapshot(),
            siem_compression_ratio: live_siem_ratio,
            alerts_jit_llm_beacon: sniffer_stats.jit_llm_beacon_alerts,
            alerts_jit_llm_exec_chain: sniffer_stats.jit_llm_exec_chain_alerts,
            alerts_cheat_canary_trip: sniffer_stats.canary_trip_alerts,
            alerts_actplane_taint_exfil: sniffer_stats.actplane_taint_alerts,
            kill_signals_generated: st.total_kill_signals_generated,
            kill_signals_delivered: st.kill_signals_delivered,
            active_shields,
            watchdog_disabled,
            shields_expired_revoked: st.shields_expired_revoked,
            shadow_sim_runs: st.shadow_sim_runs,
            shadow_sim_retention_gain_pp: shadow_gain_pp,
            ocsf_exports_succeeded: ocsf_stats.exports_succeeded,
            ocsf_exports_failed: ocsf_stats.exports_failed,
            ebpf_attached_programs: st.ebpf_bridge.attached_programs_count(),
            uptime_seconds: self.uptime_seconds(),
        }
    }

    /// Borrow the immutable daemon configuration.
    #[must_use]
    pub fn config(&self) -> &DaemonConfig {
        &self.inner.config
    }

    /// Dynamically load a `BuildTrustBundle/v1` statement across `CausalGraph`,
    /// `ExpectedEdgeMatcher`, `SnifferEngine`, and `KevCatalog`.
    pub fn apply_build_trust_bundle(&self, bundle: LoadedBuildTrustBundle) {
        let mut st = self.inner.state.lock();
        let handoff = &bundle.statement.predicate.bulkhead_handoff;
        st.graph.apply_bundle_handoff(handoff);
        st.matcher.load_bundle(&bundle.statement);
        st.sniffer.load_build_trust_bundle(&bundle.statement);
        st.kev_catalog.merge_bulkhead_handoff(handoff);
        st.loaded_bundle = Some(bundle);
    }

    /// Replace or augment the daemon's RAM-KEV advisory catalog.
    pub fn set_kev_catalog(&self, mut catalog: KevCatalog) {
        let mut st = self.inner.state.lock();
        if let Some(ref bundle) = st.loaded_bundle {
            catalog.merge_bulkhead_handoff(&bundle.statement.predicate.bulkhead_handoff);
        }
        st.kev_catalog = catalog;
    }

    /// Update the simulated or measured eBPF ringbuf fill ratio (`0..=100%`) driving 70%
    /// per-cgroup backpressure.
    pub fn set_ringbuf_fill_pct(&self, pct: u8) {
        let mut st = self.inner.state.lock();
        st.backpressure.set_global_fill_pct(pct);
    }

    /// Capture an initial `SecRespond` persistence baseline on `rootfs_root`.
    pub fn capture_persistence_baseline(&self) -> Result<PersistenceBaseline, DaemonError> {
        let mut st = self.inner.state.lock();
        let baseline = st.persistence_hunter.capture_baseline()?;
        st.persistence_baseline = Some(baseline.clone());
        Ok(baseline)
    }

    /// Ingest a 64-byte [`CausalEdge`] through 70% backpressure, `CausalGraph`, `SiemCompressor`,
    /// `ExpectedEdgeMatcher`, and `SnifferEngine`, emitting signed `KillSignalV1`s over
    /// `caplock_sock` whenever `Enforce` mode fires Airlock min-cut, JIT-LLM, `CHeaT` canary,
    /// `ActPlane` taint violation, or backpressure flood containment!
    pub async fn ingest_causal_edge(
        &self,
        edge: &CausalEdge,
        enrichment: &EdgeEnrichment,
        ctx: Option<&EdgeContext>,
    ) -> Result<DaemonIngestReport, DaemonError> {
        let (backpressure_decision, alerts, containment_plan, kill_signals) = {
            let mut st = self.inner.state.lock();

            let mut new_fenced_pids: Vec<u32> = Vec::new();
            let mut new_fenced_epochs: Vec<String> = Vec::new();

            let (bp_decision, outcome_alerts, plan_opt, generated_signals) = {
                let DaemonState {
                    ref mut graph,
                    ref mut backpressure,
                    ref mut compressor,
                    ref mut raw_uncompressed_edges,
                    ref mut matcher,
                    ref mut sniffer,
                    ref planner,
                    ..
                } = *st;

                let outcome = sniffer.analyze_edge_with_graph(
                    edge,
                    enrichment,
                    ctx,
                    graph,
                    Some(backpressure),
                )?;

                let bp_decision = outcome.backpressure.unwrap_or(BackpressureDecision::Accept);

                // Feed SIEM compressor (or 1:1 uncompressed raw buffer when `siem_compression_enabled == false`)
                // & ExpectedEdgeMatcher when edge was admitted.
                if let Some(ref graph_out) = outcome.graph_outcome {
                    let src_label = enrichment
                        .proc_path
                        .as_deref()
                        .or_else(|| ctx.and_then(|c| c.proc_path.as_deref()))
                        .unwrap_or("unknown");
                    let dst_label = enrichment
                        .sink_uri
                        .as_deref()
                        .or_else(|| ctx.and_then(|c| c.target_uri.as_deref()))
                        .unwrap_or("obj");
                    let dst_kind = graph
                        .node(graph_out.dst_node)
                        .map_or("OBJECT", |n| n.kind.as_ocsf_kind());

                    let cls = matcher.classify(
                        src_label,
                        enrichment.elf_build_id.as_deref(),
                        dst_label,
                        graph_out.taint_c,
                        graph_out.taint_i,
                        edge.is_anon_exec(),
                    );
                    let matches_baseline =
                        enrichment.matches_baseline.or(Some(cls.matches_baseline()));

                    if self.inner.config.siem_compression_enabled {
                        compressor.record_edge(
                            edge,
                            src_label,
                            dst_kind,
                            dst_label,
                            matches_baseline,
                            graph_out.ancestor_pinned,
                        );
                    } else {
                        if raw_uncompressed_edges.len() >= MAX_UNCOMPRESSED_SIEM_EDGES {
                            let _ = raw_uncompressed_edges.pop_front();
                        }
                        let op_str = CausalOpCode::try_from(edge.op_code)
                            .map_or("UNKNOWN", CausalOpCode::as_str)
                            .to_owned();
                        raw_uncompressed_edges.push_back(RawSiemEdgeRecord {
                            src_label: src_label.to_owned(),
                            dst_kind: dst_kind.to_owned(),
                            dst_label: dst_label.to_owned(),
                            op: op_str,
                            cgroup_id: edge.cgroup_id,
                            epoch_prefix: edge.epoch_prefix_hex(),
                            taint_c: graph_out.taint_c,
                            taint_i: graph_out.taint_i,
                            ts_ms: edge.ts_ns / 1_000_000,
                            matches_baseline,
                            ancestor_pinned: graph_out.ancestor_pinned,
                            is_shared_daemon: edge.is_shared_daemon(),
                        });
                    }

                    if enrichment.sink_uri.is_some()
                        || ctx.and_then(|c| c.target_uri.as_deref()).is_some()
                    {
                        let trace_id = ctx
                            .and_then(|c| c.lineage_hex.as_deref())
                            .filter(|h| h.len() == 32 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                            .map_or_else(
                                || format!("{:016x}{:016x}", edge.lineage_epoch, edge.pid_tgid),
                                str::to_owned,
                            );
                        let sink_kind = infer_sink_kind(edge, dst_label);
                        matcher.record_observation(&ObservationInput {
                            trace_id: &trace_id,
                            observed_at_ms: edge.ts_ns / 1_000_000,
                            source_proc: src_label,
                            source_elf_build_id: enrichment.elf_build_id.as_deref(),
                            source_entry_hint: None,
                            sink_uri: dst_label,
                            sink_kind,
                            lineage_hex: ctx.and_then(|c| c.lineage_hex.as_deref()),
                            taint_c: graph_out.taint_c,
                            taint_i: graph_out.taint_i,
                            is_anon_exec: edge.is_anon_exec(),
                            reproducer_ref: None,
                        });
                    }
                }

                let mut generated_signals = Vec::new();
                let mut plan_opt = None;
                let now_ms = now_unix_ms();

                for alert in &outcome.alerts {
                    let should_revoke = matches!(
                        alert.kind,
                        AlertKind::JitLlmExecChain
                            | AlertKind::CheatCanaryTrip
                            | AlertKind::ActPlaneTaintExfil
                    ) || alert.severity >= OcsfSeverityId::Critical;

                    if should_revoke {
                        if plan_opt.is_none() {
                            if let Some(src_nid) = graph.process_node_id(alert.pid_tgid) {
                                let sinks = graph.protected_sinks();
                                if !sinks.is_empty()
                                    && sinks.iter().any(|&s| graph.has_path(src_nid, s))
                                {
                                    let req = ContainmentRequest {
                                        compromised_sources: vec![src_nid],
                                        protected_sinks: sinks,
                                        compromised_epochs: if alert.lineage_epoch != 0 {
                                            vec![alert.lineage_epoch]
                                        } else {
                                            Vec::new()
                                        },
                                        kill_reason: Some(alert.kill_reason),
                                        ocsf_sha256: alert.ocsf_sha256().ok(),
                                        now_ms,
                                        ..Default::default()
                                    };
                                    let solve_start = Instant::now();
                                    if let Ok(plan) = planner.plan_containment(
                                        graph,
                                        &req,
                                        Some(&self.inner.config.node_signing_key),
                                    ) {
                                        let solve_us =
                                            u64::try_from(solve_start.elapsed().as_micros())
                                                .unwrap_or(u64::MAX);
                                        self.inner.mincut_histogram.observe_us(solve_us);
                                        if self.inner.config.mode == DaemonMode::Enforce {
                                            new_fenced_pids
                                                .extend(plan.soft_fenced_pids.iter().copied());
                                            new_fenced_epochs.extend(
                                                plan.soft_fence
                                                    .fenced_lineage_epochs
                                                    .iter()
                                                    .cloned(),
                                            );
                                        }
                                        for ks in plan.all_kill_signals() {
                                            generated_signals.push(ks.clone());
                                        }
                                        plan_opt = Some(plan);
                                    }
                                }
                            }
                        }

                        if generated_signals.is_empty() {
                            let cut_id = Uuid::now_v7().to_string();
                            if let Ok(ks) = alert.to_kill_signal(
                                &self.inner.config.default_target_spiffe_id,
                                cut_id,
                                &self.inner.config.node_signing_key,
                            ) {
                                if self.inner.config.mode == DaemonMode::Enforce {
                                    new_fenced_pids.push(alert.tgid());
                                    new_fenced_epochs.push(alert.epoch_prefix_hex());
                                }
                                generated_signals.push(ks);
                            }
                        }
                    }
                }

                if matches!(
                    bp_decision,
                    BackpressureDecision::ThrottleAndAlertFlood { .. }
                ) && generated_signals.is_empty()
                {
                    let cut_id = Uuid::now_v7().to_string();
                    let ocsf_sha256 = bulkhead_protocol::sha256_digest_str(
                        format!("backpressure_flood:{}:{}", edge.cgroup_id, edge.ts_ns).as_bytes(),
                    );
                    if let Ok(ks) = KillSignalV1::new_signed(
                        &self.inner.config.node_spiffe_id,
                        edge.epoch_prefix_hex(),
                        &self.inner.config.default_target_spiffe_id,
                        cut_id,
                        KillTriggerReason::BackpressureFlood,
                        ocsf_sha256,
                        now_ms,
                        &self.inner.config.node_signing_key,
                    ) {
                        generated_signals.push(ks);
                    }
                }

                (bp_decision, outcome.alerts, plan_opt, generated_signals)
            };

            for pid in new_fenced_pids {
                st.record_soft_fenced_pid(pid);
            }
            for ep in new_fenced_epochs {
                st.record_fenced_epoch(ep);
            }
            for alert in &outcome_alerts {
                st.push_alert(alert.clone());
                st.event_log.record(
                    ContainmentEventKind::SnifferAlert,
                    None,
                    Some(alert.epoch_prefix_hex()),
                    format!("{:?}: {}", alert.kind, alert.title),
                    vec![alert.tgid()],
                    None,
                );
            }
            if let Some(ref plan) = plan_opt {
                st.event_log.record(
                    ContainmentEventKind::ContainmentPlan,
                    Some(plan.causal_cut_id.clone()),
                    plan.soft_fence.fenced_lineage_epochs.first().cloned(),
                    format!(
                        "airlock containment plan ({} cut edges, {} soft-fenced pids, {} split-isolated daemons)",
                        plan.cut_edges.len(),
                        plan.soft_fenced_pids.len(),
                        plan.split_isolated_shared_daemons.len(),
                    ),
                    plan.soft_fenced_pids.clone(),
                    Some(plan.leaks_remaining),
                );
            } else if matches!(
                bp_decision,
                BackpressureDecision::ThrottleAndAlertFlood { .. }
            ) {
                for ks in &generated_signals {
                    st.event_log.record(
                        ContainmentEventKind::KillSignalEmitted,
                        Some(ks.causal_cut_id.clone()),
                        Some(ks.epoch_prefix.clone()),
                        format!(
                            "backpressure flood KillSignalV1 ({:?}) for cgroup {}",
                            ks.trigger_reason, edge.cgroup_id
                        ),
                        vec![edge.tgid()],
                        None,
                    );
                }
            }
            for ks in &generated_signals {
                st.push_kill_signal(ks.clone());
            }

            // Active `.bee` shield registry evaluation (`shields.post_disclosure_bee_enabled = true`).
            if self.inner.config.bee_shields_enabled && !st.registered_shields.is_empty() {
                let now_sec = now_unix_secs();
                let eval_input = BeeEvaluationInput {
                    file_obj_id: (edge.obj_id != 0).then_some(edge.obj_id),
                    taint_c: edge.taint_c,
                    taint_i: edge.taint_i,
                    ..Default::default()
                };
                let mut shield_hits: Vec<(String, String, bool)> = Vec::new();
                for (sid, entry) in &st.registered_shields {
                    if !matches!(
                        entry.lifecycle,
                        BeeShieldLifecycle::Shadow | BeeShieldLifecycle::Enforcing
                    ) || now_sec >= entry.expires_at
                    {
                        continue;
                    }
                    if let Some(ref static_sh) = entry.static_shield {
                        let v = static_sh.evaluator.evaluate(&eval_input, now_sec);
                        if v.is_matched() {
                            shield_hits.push((sid.clone(), entry.cve_id.clone(), v.is_denied()));
                        }
                    }
                }
                for (sid, cve_id, denied) in shield_hits {
                    st.bee_shield_hits = st.bee_shield_hits.saturating_add(1);
                    st.event_log.record(
                        ContainmentEventKind::BeeShieldHit,
                        None,
                        Some(edge.epoch_prefix_hex()),
                        format!(
                            ".bee shield `{sid}` ({cve_id}) {} causal edge op={}",
                            if denied { "DENIED" } else { "shadow-matched" },
                            edge.op_code
                        ),
                        vec![edge.tgid()],
                        None,
                    );
                }
            }

            // Zero-disruption shadow min-cut comparison when `daemon.shadow_sim = true`
            // in Observe mode and an alert fired.
            if self.inner.config.shadow_sim
                && self.inner.config.mode == DaemonMode::Observe
                && !outcome_alerts.is_empty()
            {
                let cfg = st.planner.config().clone();
                if let Ok(Some(shadow_rep)) = simulate_shadow_auto(
                    &st.graph,
                    &cfg,
                    now_unix_ms(),
                    Some(&self.inner.config.node_signing_key),
                ) {
                    let diff = ShadowSimDiffMetrics::from_report(&shadow_rep, now_unix_ms());
                    st.shadow_sim_runs = st.shadow_sim_runs.saturating_add(1);
                    st.event_log.record(
                        ContainmentEventKind::ShadowSimulation,
                        Some(shadow_rep.airlock_plan.causal_cut_id.clone()),
                        outcome_alerts.first().map(|a| a.epoch_prefix_hex()),
                        format!(
                            "shadow-sim diff: Airlock {:.1}% retained vs Quarantine {:.1}% ({:+.1}pp gain, {} cut edges)",
                            diff.airlock_healthy_preserved_pct,
                            diff.naive_quarantine_healthy_pct,
                            diff.retention_gain_vs_quarantine_pp,
                            diff.airlock_cut_edges,
                        ),
                        shadow_rep.airlock_plan.soft_fenced_pids.clone(),
                        Some(diff.airlock_leaks_remaining),
                    );
                    st.last_shadow_sim = Some(diff);
                }
            }

            (bp_decision, outcome_alerts, plan_opt, generated_signals)
        };

        let delivered = if self.inner.config.mode == DaemonMode::Enforce {
            self.dispatch_kill_signals(&kill_signals).await.0
        } else {
            0
        };

        // Dispatch OCSF findings asynchronously when `telemetry.ocsf_export_endpoint` is configured.
        if !alerts.is_empty() && self.inner.config.ocsf_export_endpoint.is_some() {
            for alert in &alerts {
                let _ = self.export_ocsf_finding(&alert.ocsf_finding).await;
            }
        }

        Ok(DaemonIngestReport {
            backpressure: backpressure_decision,
            alerts,
            containment_plan,
            generated_kill_signals: kill_signals,
            delivered_kill_signals: delivered,
        })
    }

    /// Inspect an L7/TLS LLM inference observation (`HONESTCUE` / `PROMPTSTEAL` / `PROMPTFLUX`),
    /// emitting signed `KillSignalV1` over `caplock_sock` if `Critical` (e.g., forged lineage).
    pub async fn inspect_inference(
        &self,
        obs: &InferenceObservation,
    ) -> Result<Vec<SnifferAlert>, DaemonError> {
        let (alerts, signals) = {
            let mut st = self.inner.state.lock();
            let alerts = st.sniffer.inspect_inference(obs);
            let mut signals = Vec::new();
            for alert in &alerts {
                st.push_alert(alert.clone());
                st.event_log.record(
                    ContainmentEventKind::SnifferAlert,
                    None,
                    Some(alert.epoch_prefix_hex()),
                    format!("{:?}: {}", alert.kind, alert.title),
                    vec![alert.tgid()],
                    None,
                );
                if alert.severity >= OcsfSeverityId::Critical {
                    let cut_id = Uuid::now_v7().to_string();
                    if let Ok(ks) = alert.to_kill_signal(
                        &self.inner.config.default_target_spiffe_id,
                        cut_id,
                        &self.inner.config.node_signing_key,
                    ) {
                        st.push_kill_signal(ks.clone());
                        signals.push(ks);
                    }
                }
            }
            (alerts, signals)
        };

        if self.inner.config.mode == DaemonMode::Enforce && !signals.is_empty() {
            let _ = self.dispatch_kill_signals(&signals).await;
        }
        if !alerts.is_empty() && self.inner.config.ocsf_export_endpoint.is_some() {
            for alert in &alerts {
                let _ = self.export_ocsf_finding(&alert.ocsf_finding).await;
            }
        }
        Ok(alerts)
    }

    /// Record an RT-9 local LLM weight-blob `mmap` observation (`.gguf` / `.safetensors`).
    ///
    /// When `[frontier_vault].monitor_weight_mmap_reads = true`, also logs a containment event
    /// for frontier model weight access monitoring.
    pub fn record_weight_mmap(&self, obs: &WeightMmapObservation) -> bool {
        let mut st = self.inner.state.lock();
        let tracked = st.sniffer.record_weight_mmap(obs);
        if tracked && self.inner.config.frontier_vault.monitor_weight_mmap_reads {
            let tier = self
                .inner
                .config
                .frontier_vault
                .rand_sl_tier
                .as_deref()
                .unwrap_or("RT-9");
            st.event_log.record(
                ContainmentEventKind::SnifferAlert,
                None,
                None,
                format!(
                    "frontier_vault ({tier}) monitored model weight mmap `{}` ({} bytes, block_egress={})",
                    obs.file_path,
                    obs.size_bytes,
                    self.inner.config.frontier_vault.block_unauthorized_checkpoint_egress
                ),
                vec![(obs.pid_tgid >> 32) as u32],
                None,
            );
        }
        tracked
    }

    /// Handle an inbound `CAPLOCK` → `BULKHEAD` [`ContainmentTriggerV1`] message:
    /// 1. Strictly verifies Ed25519 signature (`verify_strict`) + freshness (`<= 30s` default)
    /// 2. Ensures the triggered PID/epoch is anchored in [`CausalGraph`]
    /// 3. Executes Stage 1 `<5 ms` Soft-Fence + Stage 2 `<180 ms` collateral-capped Dinic Min-Cut
    /// 4. Dispatches any resulting signed [`KillSignalV1`]s over `caplock_sock`
    /// 5. Returns a structured [`UdsAck`] and optional [`ContainmentExecution`]
    pub async fn handle_containment_trigger(
        &self,
        trigger: ContainmentTriggerV1,
    ) -> (UdsAck, Option<ContainmentExecution>) {
        let start = Instant::now();
        let now_ms = now_unix_ms();

        // 1. Fail-closed Ed25519 + freshness check against configured CAPLOCK verifying key.
        let Some(ref caplock_vk) = self.inner.config.caplock_verifying_key else {
            let latency_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
            warn!("rejected ContainmentTriggerV1: caplock_verifying_key not configured");
            return (
                UdsAck::error(&trigger.epoch_prefix, "INVALID_SIG", latency_us),
                None,
            );
        };

        if let Err(err) = trigger.verify(
            caplock_vk,
            Some(now_ms),
            self.inner.config.trigger_freshness_ms,
        ) {
            let latency_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
            let code = map_protocol_err_to_ack_code(&err);
            warn!(error = %err, error_code = code, epoch = %trigger.epoch_prefix, "rejected ContainmentTriggerV1");
            return (UdsAck::error(&trigger.epoch_prefix, code, latency_us), None);
        }

        // 2 & 3. Anchor triggered PID/epoch if absent from graph and run Two-Stage Airlock Planner.
        let plan_result: Result<(ContainmentPlan, Vec<KillSignalV1>), DaemonError> = {
            let mut st = self.inner.state.lock();

            let trig_epoch = trigger.epoch_prefix_u64().unwrap_or(0);
            let existing_epoch_nodes = if trig_epoch != 0 {
                st.graph.nodes_for_epoch(trig_epoch)
            } else {
                Vec::new()
            };
            let has_pid_anchor = trigger.pid_or_sock_cookie != 0
                && (st
                    .graph
                    .process_node_id(trigger.pid_or_sock_cookie)
                    .is_some()
                    || (trigger.pid_or_sock_cookie <= u64::from(u32::MAX)
                        && st
                            .graph
                            .process_node_id(pack_pid_tgid(trigger.pid_or_sock_cookie as u32))
                            .is_some()));

            // Ensure CAPLOCK trigger always resolves to a concrete source node even on a cold host.
            if existing_epoch_nodes.is_empty() && !has_pid_anchor {
                let (anchor_pid_tgid, anchor_obj_id) = if trigger.pid_or_sock_cookie == 0 {
                    let synthetic = synthetic_l7_anchor_pid_tgid(trig_epoch);
                    (synthetic, synthetic)
                } else if trigger.pid_or_sock_cookie > u64::from(u32::MAX) {
                    (trigger.pid_or_sock_cookie, trigger.pid_or_sock_cookie)
                } else {
                    (
                        pack_pid_tgid(trigger.pid_or_sock_cookie as u32),
                        trigger.pid_or_sock_cookie,
                    )
                };
                let anchor_edge = CausalEdge {
                    ts_ns: now_ms.saturating_mul(1_000_000),
                    cgroup_id: 0,
                    pid_tgid: anchor_pid_tgid,
                    parent_pid_tgid: 0,
                    obj_id: anchor_obj_id,
                    lineage_epoch: trig_epoch,
                    taint_c: 0,
                    taint_i: TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
                    op_code: CausalOpCode::Tls.as_u8(),
                    flags: CausalEdgeFlags::SOFT_FENCED.bits(),
                    lineage_flags: 0,
                    _reserved: [0; 6],
                };
                let _ = st.graph.ingest_edge_with_meta(
                    &anchor_edge,
                    &EdgeEnrichment {
                        proc_path: Some(trigger.spiffe_id.clone()),
                        matches_baseline: Some(false),
                        ..Default::default()
                    },
                );
            }

            let req = ContainmentRequest {
                trigger: Some(trigger.clone()),
                now_ms,
                target_spiffe_id: Some(trigger.spiffe_id.clone()),
                ocsf_sha256: Some(trigger.ocsf_sha256.clone()),
                ..Default::default()
            };

            let solve_start = Instant::now();
            let plan = st.planner.plan_containment_verified(
                &st.graph,
                &req,
                Some(&self.inner.config.node_signing_key),
                Some(caplock_vk),
            );
            if plan.is_ok() {
                let solve_us = u64::try_from(solve_start.elapsed().as_micros()).unwrap_or(u64::MAX);
                self.inner.mincut_histogram.observe_us(solve_us);
            }

            match plan {
                Ok(plan) => {
                    st.triggers_handled = st.triggers_handled.saturating_add(1);
                    if self.inner.config.mode == DaemonMode::Enforce {
                        for &pid in &plan.soft_fenced_pids {
                            st.record_soft_fenced_pid(pid);
                        }
                        for ep in &plan.soft_fence.fenced_lineage_epochs {
                            st.record_fenced_epoch(ep.clone());
                        }
                    }
                    let signals: Vec<KillSignalV1> =
                        plan.all_kill_signals().into_iter().cloned().collect();
                    for ks in &signals {
                        st.push_kill_signal(ks.clone());
                    }
                    st.event_log.record(
                        ContainmentEventKind::ContainmentTrigger,
                        Some(plan.causal_cut_id.clone()),
                        Some(trigger.epoch_prefix.clone()),
                        format!(
                            "handled ContainmentTriggerV1 ({:?}): {} cut edges, {} soft-fenced pids, {} kill signals",
                            trigger.trigger_reason,
                            plan.cut_edges.len(),
                            plan.soft_fenced_pids.len(),
                            signals.len(),
                        ),
                        plan.soft_fenced_pids.clone(),
                        Some(plan.leaks_remaining),
                    );
                    if self.inner.config.shadow_sim {
                        let sim_cfg = st.planner.config().clone();
                        let sim_req = ContainmentRequest {
                            trigger: Some(trigger.clone()),
                            now_ms,
                            target_spiffe_id: Some(trigger.spiffe_id.clone()),
                            ocsf_sha256: Some(trigger.ocsf_sha256.clone()),
                            ..Default::default()
                        };
                        if let Ok(shadow_rep) = simulate_shadow_containment(
                            &st.graph,
                            &sim_req,
                            &sim_cfg,
                            Some(&self.inner.config.node_signing_key),
                        ) {
                            let diff = ShadowSimDiffMetrics::from_report(&shadow_rep, now_ms);
                            st.shadow_sim_runs = st.shadow_sim_runs.saturating_add(1);
                            st.event_log.record(
                                ContainmentEventKind::ShadowSimulation,
                                Some(plan.causal_cut_id.clone()),
                                Some(trigger.epoch_prefix.clone()),
                                format!(
                                    "shadow-sim trigger diff: Airlock {:.1}% vs Quarantine {:.1}% ({:+.1}pp)",
                                    diff.airlock_healthy_preserved_pct,
                                    diff.naive_quarantine_healthy_pct,
                                    diff.retention_gain_vs_quarantine_pp,
                                ),
                                plan.soft_fenced_pids.clone(),
                                Some(diff.airlock_leaks_remaining),
                            );
                            st.last_shadow_sim = Some(diff);
                        }
                    }
                    Ok((plan, signals))
                }
                Err(err) => Err(DaemonError::Mincut(err)),
            }
        };

        match plan_result {
            Ok((plan, signals)) => {
                let (delivered, acks) =
                    if self.inner.config.mode == DaemonMode::Enforce && !signals.is_empty() {
                        self.dispatch_kill_signals(&signals).await
                    } else {
                        (0, Vec::new())
                    };
                if self.inner.config.ocsf_export_endpoint.is_some() {
                    let trigger_finding = OcsfSecurityFinding {
                        schema: OCSF_SECURITY_FINDING_SCHEMA_V1.to_owned(),
                        ocsf_version: OCSF_VERSION.to_owned(),
                        class_uid: OCSF_CLASS_SECURITY_FINDING,
                        category_uid: 2,
                        activity_id: 1,
                        severity_id: OcsfSeverityId::Critical as u8,
                        status_id: 1,
                        time_ms: now_ms,
                        finding_uid: plan.causal_cut_id.clone(),
                        title: format!(
                            "BULKHEAD ContainmentTriggerV1 ({:?})",
                            trigger.trigger_reason
                        ),
                        message: format!(
                            "epoch={} cut_edges={} soft_fenced={} leaks_remaining={}",
                            trigger.epoch_prefix,
                            plan.cut_edges.len(),
                            plan.soft_fenced_pids.len(),
                            plan.leaks_remaining
                        ),
                        node_spiffe_id: self.inner.config.node_spiffe_id.clone(),
                        trace_id: format!("{:032x}", now_ms),
                        lineage_hex: None,
                        taint_c: 0,
                        taint_i: TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
                        trigger_reason: Some(format!("{:?}", trigger.trigger_reason)),
                        causal_subgraph: None,
                        evidence_digests: BTreeMap::new(),
                        remediation: Some(if self.inner.config.mode == DaemonMode::Enforce {
                            "AIRLOCK_MINCUT_ENFORCED".to_owned()
                        } else {
                            "AIRLOCK_SHADOW_OBSERVED".to_owned()
                        }),
                    };
                    let _ = self.export_ocsf_finding(&trigger_finding).await;
                }
                let latency_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                info!(
                    causal_cut_id = %plan.causal_cut_id,
                    epoch = %trigger.epoch_prefix,
                    soft_fenced = plan.soft_fenced_pids.len(),
                    cut_edges = plan.cut_edges.len(),
                    split_isolated = plan.split_isolated_shared_daemons.len(),
                    leaks_remaining = plan.leaks_remaining,
                    kill_signals_delivered = delivered,
                    latency_us,
                    "executed ContainmentTriggerV1 via Airlock min-cut"
                );
                let ack = UdsAck::ok(plan.causal_cut_id.clone(), latency_us);
                (
                    ack,
                    Some(ContainmentExecution {
                        plan,
                        delivered_kill_signals: delivered,
                        caplock_acks: acks,
                    }),
                )
            }
            Err(err) => {
                let latency_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                warn!(error = %err, "containment planning failed for verified trigger");
                (
                    UdsAck::error(&trigger.epoch_prefix, "SCHEMA_ERROR", latency_us),
                    None,
                )
            }
        }
    }

    /// Explicitly emit a signed [`KillSignalV1`] to `CAPLOCK` over `caplock_sock` and record it.
    pub async fn emit_kill_signal(
        &self,
        signal: KillSignalV1,
    ) -> Result<Option<UdsAck>, DaemonError> {
        {
            let mut st = self.inner.state.lock();
            st.push_kill_signal(signal.clone());
            st.event_log.record(
                ContainmentEventKind::KillSignalEmitted,
                Some(signal.causal_cut_id.clone()),
                Some(signal.epoch_prefix.clone()),
                format!(
                    "emitted KillSignalV1 ({:?}) for target `{}`",
                    signal.trigger_reason, signal.spiffe_id
                ),
                Vec::new(),
                None,
            );
        }
        let ack = send_kill_signal_uds(
            &self.inner.config.caplock_sock,
            &signal,
            self.inner.config.uds_timeout_ms,
        )
        .await?;
        {
            let mut st = self.inner.state.lock();
            st.kill_signals_delivered = st.kill_signals_delivered.saturating_add(1);
        }
        Ok(ack)
    }

    /// Best-effort async dispatch of signed [`KillSignalV1`]s over `caplock_sock`.
    /// Returns `(delivered_count, received_acks)`.
    async fn dispatch_kill_signals(&self, signals: &[KillSignalV1]) -> (usize, Vec<UdsAck>) {
        if signals.is_empty() {
            return (0, Vec::new());
        }
        let mut delivered = 0usize;
        let mut acks = Vec::new();
        for ks in signals {
            match send_kill_signal_uds(
                &self.inner.config.caplock_sock,
                ks,
                self.inner.config.uds_timeout_ms,
            )
            .await
            {
                Ok(ack_opt) => {
                    let accepted = match ack_opt {
                        Some(ack) => {
                            let ok = ack.status == "ok";
                            if !ok {
                                warn!(
                                    caplock_sock = %self.inner.config.caplock_sock.display(),
                                    epoch = %ks.epoch_prefix,
                                    error_code = ?ack.error_code,
                                    "CAPLOCK rejected KillSignalV1 with error ack"
                                );
                            }
                            acks.push(ack);
                            ok
                        }
                        None => true,
                    };
                    if accepted {
                        delivered += 1;
                        let mut st = self.inner.state.lock();
                        st.kill_signals_delivered = st.kill_signals_delivered.saturating_add(1);
                    }
                }
                Err(err) => {
                    debug!(
                        caplock_sock = %self.inner.config.caplock_sock.display(),
                        epoch = %ks.epoch_prefix,
                        error = %err,
                        "CAPLOCK control socket unreachable; KillSignalV1 queued in audit log"
                    );
                }
            }
        }
        (delivered, acks)
    }

    /// Perform one live read-only Linux `/proc` observation sweep, populating [`CausalGraph`]
    /// and [`SiemCompressor`] with active processes and flagging fileless `memfd`/`PROT_EXEC`
    /// markers.
    pub fn observe_live_proc_once(
        &self,
        max_pids: Option<usize>,
    ) -> Result<ProcObservationSummary, DaemonError> {
        let mut st = self.inner.state.lock();
        let pids = st.proc_inspector.list_pids()?;
        let pids_discovered = pids.len();
        let scan_limit = max_pids.unwrap_or(pids_discovered);
        let now_ns = now_unix_ms().saturating_mul(1_000_000);

        let mut snapshots_captured = 0usize;
        let mut fileless_pids = Vec::new();
        let mut lineage_attributed_pids = Vec::new();

        for pid in pids.into_iter().take(scan_limit) {
            let Ok(snap) = st.proc_inspector.inspect_pid(pid) else {
                continue;
            };
            snapshots_captured += 1;

            let is_fileless = snap.has_fileless_execution();
            if is_fileless {
                fileless_pids.push(pid);
            }
            if snap.caplock_lineage.is_some() {
                lineage_attributed_pids.push(pid);
            }

            let proc_label = snap
                .exe_path
                .clone()
                .unwrap_or_else(|| format!("[{}]", snap.status.name));
            let flags = if is_fileless {
                CausalEdgeFlags::ANON_EXEC.bits()
            } else {
                0
            };
            let op = if snap.has_memfd_activity() {
                CausalOpCode::Memfd
            } else {
                CausalOpCode::Exec
            };

            let edge = CausalEdge {
                ts_ns: now_ns,
                cgroup_id: 0,
                pid_tgid: pack_pid_tgid(snap.pid),
                parent_pid_tgid: pack_pid_tgid(snap.status.ppid),
                obj_id: 0,
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: if is_fileless {
                    TAINT_I_UNTRUSTED
                } else {
                    TAINT_I_SIGNED
                },
                op_code: op.as_u8(),
                flags,
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            let enrich = EdgeEnrichment {
                proc_path: Some(proc_label.clone()),
                matches_baseline: Some(!is_fileless),
                ..Default::default()
            };
            if let Ok(out) = st.graph.ingest_edge_with_meta(&edge, &enrich) {
                st.compressor.record_edge(
                    &edge,
                    &proc_label,
                    "PROCESS",
                    &proc_label,
                    Some(!is_fileless),
                    out.ancestor_pinned,
                );
            }
        }

        Ok(ProcObservationSummary {
            pids_discovered,
            snapshots_captured,
            fileless_pids,
            lineage_attributed_pids,
        })
    }

    /// Run a zero-mutation shadow Airlock min-cut simulation on the daemon's current [`CausalGraph`],
    /// recording live [`ShadowSimDiffMetrics`] when a containment target is discovered.
    pub fn run_shadow_mincut_sim(&self) -> Result<Option<ShadowSimulationReport>, DaemonError> {
        let mut st = self.inner.state.lock();
        let cfg = st.planner.config().clone();
        let solve_start = Instant::now();
        let now_ms = now_unix_ms();
        let report = simulate_shadow_auto(
            &st.graph,
            &cfg,
            now_ms,
            Some(&self.inner.config.node_signing_key),
        )?;
        if let Some(ref rep) = report {
            let solve_us = u64::try_from(solve_start.elapsed().as_micros()).unwrap_or(u64::MAX);
            self.inner.mincut_histogram.observe_us(solve_us);
            let diff = ShadowSimDiffMetrics::from_report(rep, now_ms);
            st.shadow_sim_runs = st.shadow_sim_runs.saturating_add(1);
            st.last_shadow_sim = Some(diff);
        }
        Ok(report)
    }

    /// Run a live Linux ELF & `/proc/<pid>/maps` RAM-KEV reachability audit.
    ///
    /// Pass `pids = None` to inspect `/proc/self`, `Some(&[])` to inspect all readable PIDs,
    /// or `Some(&[pid1, ...])` for explicit PIDs.
    pub fn run_ram_kev_audit(&self, pids: Option<&[u32]>) -> Result<RamKevReport, DaemonError> {
        let st = self.inner.state.lock();
        let snapshots = match pids {
            None => vec![st.ram_kev_profiler.inspect_self_shared()?],
            Some([]) => st.ram_kev_profiler.inspect_all_readable_pids_shared()?,
            Some(list) => {
                let mut snaps = Vec::with_capacity(list.len());
                for &pid in list {
                    snaps.push(st.ram_kev_profiler.inspect_pid_shared(pid)?);
                }
                snaps
            }
        };
        let handoff = st
            .loaded_bundle
            .as_ref()
            .map(|b| &b.statement.predicate.bulkhead_handoff);
        Ok(st
            .ram_kev_profiler
            .evaluate_reachability_shared(&snapshots, &st.kev_catalog, handoff))
    }

    /// Flush the daemon's streaming [`SiemCompressor`] into a signed OCSF [`CausalSubgraph`]
    /// and exact SIEM ingestion savings [`CompressionMetrics`].
    ///
    /// Respects `telemetry.siem_compression_enabled`: when `true`, collapses repetitive benign
    /// edges via [`SiemCompressor`] (`60%-80%+` reduction); when `false`, preserves every raw
    /// edge 1:1 without deduplication (`event_reduction_ratio == 0.0`).
    pub fn flush_siem_subgraph(&self) -> Result<(CausalSubgraph, CompressionMetrics), DaemonError> {
        let mut st = self.inner.state.lock();
        if self.inner.config.siem_compression_enabled {
            let out = st
                .compressor
                .flush_subgraph(Some(&self.inner.config.node_signing_key))?;
            return Ok(out);
        }

        // Uncompressed 1:1 raw-fidelity flush when `siem_compression_enabled == false`.
        let raw_records: Vec<RawSiemEdgeRecord> = st.raw_uncompressed_edges.drain(..).collect();
        let raw_count = raw_records.len() as u64;
        let mut nodes = Vec::with_capacity(raw_records.len() * 2);
        let mut edges = Vec::with_capacity(raw_records.len());
        let mut lineage_epochs: BTreeSet<String> = BTreeSet::new();
        let mut window_start = u64::MAX;
        let mut window_end = 0u64;
        let mut pinned_count = 0u64;
        let mut next_id = 1u32;

        for rec in raw_records {
            window_start = window_start.min(rec.ts_ms);
            window_end = window_end.max(rec.ts_ms);
            if rec.epoch_prefix != "0000000000000000" {
                lineage_epochs.insert(rec.epoch_prefix.clone());
            }
            if rec.ancestor_pinned {
                pinned_count = pinned_count.saturating_add(1);
            }
            let src_id = next_id;
            next_id = next_id.saturating_add(1);
            let dst_id = next_id;
            next_id = next_id.saturating_add(1);

            nodes.push(CausalSubgraphNode {
                node_id: src_id,
                kind: "PROCESS".to_owned(),
                label: rec.src_label,
                cgroup_id: rec.cgroup_id,
                epoch_prefix: rec.epoch_prefix.clone(),
                taint_c: rec.taint_c,
                taint_i: rec.taint_i,
                pinned_ancestor: rec.ancestor_pinned,
                is_shared_daemon: rec.is_shared_daemon,
                is_protected_sink: false,
            });
            nodes.push(CausalSubgraphNode {
                node_id: dst_id,
                kind: rec.dst_kind,
                label: rec.dst_label,
                cgroup_id: rec.cgroup_id,
                epoch_prefix: rec.epoch_prefix,
                taint_c: rec.taint_c,
                taint_i: rec.taint_i,
                pinned_ancestor: false,
                is_shared_daemon: false,
                is_protected_sink: false,
            });
            edges.push(CausalSubgraphEdge {
                src_node_id: src_id,
                dst_node_id: dst_id,
                op: rec.op,
                count: 1,
                taint_c: rec.taint_c,
                taint_i: rec.taint_i,
                first_seen_ms: rec.ts_ms,
                last_seen_ms: rec.ts_ms,
                matches_baseline: rec.matches_baseline,
                ancestor_pinned: rec.ancestor_pinned,
            });
        }

        let mut subgraph = CausalSubgraph {
            subgraph_id: Uuid::now_v7().to_string(),
            node_spiffe_id: self.inner.config.node_spiffe_id.clone(),
            window_start_ms: if window_start == u64::MAX {
                0
            } else {
                window_start
            },
            window_end_ms: window_end,
            root_pids: Vec::new(),
            lineage_epochs: lineage_epochs.into_iter().collect(),
            nodes,
            edges,
            raw_events_ingested: raw_count,
            compressed_edges_emitted: raw_count,
            compression_ratio: 0.0,
            ancestor_pinned_count: pinned_count,
            sig: None,
        };
        subgraph.sign(&self.inner.config.node_signing_key)?;
        let serialized_len = serde_json::to_vec(&subgraph)?.len() as u64;
        let raw_bytes_est =
            raw_count.saturating_mul(bulkhead_graph::ESTIMATED_RAW_SIEM_EVENT_BYTES);
        let metrics = CompressionMetrics {
            raw_events_ingested: raw_count,
            compressed_edges_emitted: raw_count,
            high_signal_edges_preserved: raw_count,
            ancestor_pinned_preserved: pinned_count,
            event_reduction_ratio: 0.0,
            raw_bytes_estimated: raw_bytes_est,
            compressed_bytes: serialized_len,
            byte_reduction_ratio: 0.0,
            estimated_siem_savings_pct: 0.0,
        };
        Ok((subgraph, metrics))
    }

    /// Dispatch a single [`OcsfSecurityFinding`] through the configured `ocsf_export_endpoint`
    /// (with deterministic gzip framing when `siem_compression_enabled == true`).
    pub async fn export_ocsf_finding(
        &self,
        finding: &OcsfSecurityFinding,
    ) -> Result<usize, DaemonError> {
        let prepared = {
            let st = self.inner.state.lock();
            match st.ocsf_exporter.target() {
                Some(target) => {
                    let payload = st.ocsf_exporter.prepare_finding(finding)?;
                    Some((target, payload, st.ocsf_exporter.compression_enabled()))
                }
                None => None,
            }
        };
        let Some((target, payload, gzip_encoded)) = prepared else {
            return Ok(0);
        };
        let result = dispatch_ocsf_frame(&target, &payload, gzip_encoded).await;
        {
            let mut st = self.inner.state.lock();
            st.ocsf_exporter.record_outcome(&result);
        }
        result
    }

    /// Flush the current SIEM [`CausalSubgraph`] and dispatch it through `ocsf_export_endpoint`
    /// when configured (using deterministic gzip framing when `siem_compression_enabled == true`).
    pub async fn flush_and_export_siem_subgraph(
        &self,
    ) -> Result<(CausalSubgraph, CompressionMetrics, usize), DaemonError> {
        let (subgraph, metrics) = self.flush_siem_subgraph()?;
        let prepared = {
            let st = self.inner.state.lock();
            match st.ocsf_exporter.target() {
                Some(target) => {
                    let payload = st.ocsf_exporter.prepare_subgraph(&subgraph)?;
                    Some((target, payload, st.ocsf_exporter.compression_enabled()))
                }
                None => None,
            }
        };
        let bytes = match prepared {
            Some((target, payload, gzip_encoded)) => {
                let res = dispatch_ocsf_frame(&target, &payload, gzip_encoded).await;
                {
                    let mut st = self.inner.state.lock();
                    st.ocsf_exporter.record_outcome(&res);
                }
                res?
            }
            None => 0,
        };
        Ok((subgraph, metrics, bytes))
    }

    /// Return current cumulative OCSF export statistics.
    #[must_use]
    pub fn ocsf_export_stats(&self) -> OcsfExportStats {
        self.inner.state.lock().ocsf_exporter.stats()
    }

    /// Return current Linux eBPF `.bpf.o` bridge status.
    #[must_use]
    pub fn ebpf_bridge_status(&self) -> EbpfBridgeStatus {
        self.inner.state.lock().ebpf_bridge.status()
    }

    /// Export deduplicated [`ObservedEdgeV1`] NDJSON for `IRONFORGE` ingestion.
    pub fn export_observed_edges_ndjson(
        &self,
        unexpected_only: bool,
    ) -> Result<String, DaemonError> {
        let st = self.inner.state.lock();
        Ok(st.matcher.export_ndjson(unexpected_only)?)
    }

    /// Export a DSSE v1.0 signed [`ObservedEdgeV1`] batch for `IRONFORGE` ingestion.
    pub fn export_observed_edges_dsse(
        &self,
        unexpected_only: bool,
    ) -> Result<DsseEnvelope, DaemonError> {
        let st = self.inner.state.lock();
        Ok(st.matcher.export_dsse(
            &self.inner.config.node_signing_key,
            now_unix_ms(),
            unexpected_only,
        )?)
    }

    /// Export raw [`ObservedEdgeV1`] structs collected by [`ExpectedEdgeMatcher`].
    #[must_use]
    pub fn observed_edges(&self, unexpected_only: bool) -> Vec<ObservedEdgeV1> {
        let st = self.inner.state.lock();
        st.matcher.export_observed_edges(unexpected_only)
    }

    /// Atomically capture live `/proc` snapshots, `SecRespond` persistence diff, compressed
    /// `CausalSubgraph`, DSSE `OcsfSecurityFinding`, and Ed25519-signed EU CRA `<24h` `.tar.gz`
    /// forensic bundle to `out_tar_gz`.
    pub fn capture_forensic_bundle(
        &self,
        out_tar_gz: &Path,
        title: &str,
        message: &str,
        pids: &[u32],
        run_persistence_hunt: bool,
    ) -> Result<BuiltForensicBundle, DaemonError> {
        let st = self.inner.state.lock();
        let now_ms = now_unix_ms();

        // Capture process forensic snapshots (default to self if empty so live non-root works cleanly).
        let mut proc_snaps: Vec<ProcessForensicSnapshot> = Vec::new();
        if pids.is_empty() {
            if let Ok(self_snap) = st.proc_inspector.inspect_self() {
                proc_snaps.push(self_snap);
            }
        } else {
            for &pid in pids {
                if let Ok(snap) = st.proc_inspector.inspect_pid(pid) {
                    proc_snaps.push(snap);
                }
            }
        }

        // Compress current graph into signed CausalSubgraph.
        let (subgraph, _metrics) = SiemCompressor::compress_graph(
            &st.graph,
            &self.inner.config.node_spiffe_id,
            Some(&self.inner.config.node_signing_key),
        )?;

        let finding = st
            .alerts
            .back()
            .map(|a| a.ocsf_finding.clone())
            .unwrap_or_else(|| OcsfSecurityFinding {
                schema: OCSF_SECURITY_FINDING_SCHEMA_V1.to_owned(),
                ocsf_version: OCSF_VERSION.to_owned(),
                class_uid: OCSF_CLASS_SECURITY_FINDING,
                category_uid: 2,
                activity_id: 1,
                severity_id: OcsfSeverityId::High as u8,
                status_id: 1,
                time_ms: now_ms,
                finding_uid: Uuid::now_v7().to_string(),
                title: title.to_owned(),
                message: message.to_owned(),
                node_spiffe_id: self.inner.config.node_spiffe_id.clone(),
                trace_id: format!("{:032x}", now_ms),
                lineage_hex: None,
                taint_c: 0,
                taint_i: 0,
                trigger_reason: Some("FORENSICS_SNAPSHOT".to_owned()),
                causal_subgraph: None,
                evidence_digests: BTreeMap::new(),
                remediation: Some("ATOMIC_PRE_PRUNE_CAPTURE".to_owned()),
            });

        let mut builder = ForensicBundleBuilder::new(
            &self.inner.config.node_spiffe_id,
            now_ms,
            finding,
            subgraph,
        )
        .with_generated_at_ms(now_ms)
        .with_observed_edges(st.matcher.export_observed_edges(false));

        if let Some(ref bundle) = st.loaded_bundle {
            builder = builder
                .with_build_trust_bundle_digest(&bundle.bundle_digest)
                .with_affected_elf_build_ids(
                    bundle
                        .statement
                        .predicate
                        .bulkhead_handoff
                        .elf_build_ids
                        .clone(),
                );
        }

        for snap in proc_snaps {
            builder = builder.add_process_snapshot(snap);
        }

        if run_persistence_hunt {
            let report = st
                .persistence_hunter
                .hunt(st.persistence_baseline.as_ref())?;
            builder = builder
                .with_persistence_report(report, Some(self.inner.config.rootfs_root.clone()));
        }

        let built = builder.write_tar_gz_atomic(out_tar_gz, &self.inner.config.node_signing_key)?;
        Ok(built)
    }

    fn validate_shield_registration_policy(
        &self,
        manifest: &BeeShieldManifest,
        now_sec: u64,
    ) -> Result<(), DaemonError> {
        if !self.inner.config.bee_shields_enabled {
            return Err(DaemonError::ShieldsDisabled);
        }
        let max_ttl_days = self.inner.config.shield_max_ttl_days;
        if manifest.ttl_days == 0 || manifest.ttl_days > max_ttl_days {
            return Err(DaemonError::ShieldPolicyViolation(format!(
                "shield `{}` ttl_days={} exceeds configured shields.max_ttl_days={max_ttl_days}",
                manifest.shield_id, manifest.ttl_days
            )));
        }
        let max_lifetime_secs = u64::from(max_ttl_days).saturating_mul(86_400);
        if manifest.expires_at.saturating_sub(manifest.issued_at) > max_lifetime_secs {
            return Err(DaemonError::ShieldPolicyViolation(format!(
                "shield `{}` lifetime exceeds configured shields.max_ttl_days={max_ttl_days}",
                manifest.shield_id
            )));
        }
        if now_sec >= manifest.expires_at {
            return Err(DaemonError::ShieldPolicyViolation(format!(
                "shield `{}` is already expired (expires_at={} <= now={now_sec})",
                manifest.shield_id, manifest.expires_at
            )));
        }
        Ok(())
    }

    /// Register an admitted static-template `.bee` shield into the daemon's active shield
    /// registry, sync its kernel slots into `EbpfBridge`, and arm its authenticated-cohort
    /// watchdog (gated on `shields.post_disclosure_bee_enabled` and `shields.max_ttl_days`).
    pub fn register_bee_shield(&self, shield: AdmittedBeeShield) -> Result<(), DaemonError> {
        let now_sec = now_unix_secs();
        self.validate_shield_registration_policy(&shield.manifest, now_sec)?;

        let shield_id = shield.manifest.shield_id.clone();
        let slot_count = shield.kernel_slots().len().clamp(1, BEE_SCAN_SLOTS) as u32;
        let mut wd_cfg = WatchdogConfig::from_manifest(
            &self.inner.config.node_spiffe_id,
            &shield.manifest,
            slot_count,
        );
        wd_cfg.max_detach_sla_ms = wd_cfg
            .max_detach_sla_ms
            .min(self.inner.config.auth_cohort_watchdog_ms);
        let init_hb_ns = now_sec.saturating_mul(1_000_000_000);
        let wd = AuthCohortWatchdog::new(wd_cfg, init_hb_ns)?;
        let wd_ctrl = wd.kernel_ctrl_snapshot();

        let mut st = self.inner.state.lock();
        let mut kernel_slot_indices = Vec::new();
        for (idx, param) in shield
            .kernel_slots()
            .iter()
            .take(BEE_SCAN_SLOTS)
            .enumerate()
        {
            let slot_idx = idx as u32;
            st.ebpf_bridge.sync_bee_shield_slot(slot_idx, param);
            kernel_slot_indices.push(slot_idx);
        }
        st.ebpf_bridge.sync_watchdog_ctrl(&wd_ctrl);

        let entry = RegisteredBeeShield {
            cve_id: shield.manifest.cve_id.clone(),
            issued_at: shield.manifest.issued_at,
            expires_at: shield.manifest.expires_at,
            lifecycle: shield.lifecycle,
            static_shield: Some(shield),
            envoy_wasm_shield: None,
            kernel_slot_indices,
        };
        st.registered_shields.insert(shield_id.clone(), entry);
        st.watchdogs.insert(shield_id, wd);
        Ok(())
    }

    /// Register an admitted `CAISSON` `EnvoyWasm` `.bee` shield into the active shield registry
    /// and arm its authenticated-cohort watchdog.
    pub fn register_bee_envoy_wasm_shield(
        &self,
        shield: AdmittedEnvoyWasmShield,
    ) -> Result<(), DaemonError> {
        let now_sec = now_unix_secs();
        self.validate_shield_registration_policy(&shield.manifest, now_sec)?;

        let shield_id = shield.manifest.shield_id.clone();
        let mut wd_cfg =
            WatchdogConfig::from_manifest(&self.inner.config.node_spiffe_id, &shield.manifest, 1);
        wd_cfg.max_detach_sla_ms = wd_cfg
            .max_detach_sla_ms
            .min(self.inner.config.auth_cohort_watchdog_ms);
        let init_hb_ns = now_sec.saturating_mul(1_000_000_000);
        let wd = AuthCohortWatchdog::new(wd_cfg, init_hb_ns)?;
        let wd_ctrl = wd.kernel_ctrl_snapshot();

        let mut st = self.inner.state.lock();
        st.ebpf_bridge.sync_watchdog_ctrl(&wd_ctrl);
        let entry = RegisteredBeeShield {
            cve_id: shield.manifest.cve_id.clone(),
            issued_at: shield.manifest.issued_at,
            expires_at: shield.manifest.expires_at,
            lifecycle: shield.lifecycle,
            static_shield: None,
            envoy_wasm_shield: Some(shield),
            kernel_slot_indices: Vec::new(),
        };
        st.registered_shields.insert(shield_id.clone(), entry);
        st.watchdogs.insert(shield_id, wd);
        Ok(())
    }

    /// Return the IDs of all currently active (non-expired, non-detached) `.bee` shields.
    #[must_use]
    pub fn active_bee_shields(&self) -> Vec<String> {
        let st = self.inner.state.lock();
        st.registered_shields
            .iter()
            .filter(|(_, entry)| {
                matches!(
                    entry.lifecycle,
                    BeeShieldLifecycle::Shadow | BeeShieldLifecycle::Enforcing
                )
            })
            .map(|(sid, _)| sid.clone())
            .collect()
    }

    /// Return the most recent live `shadow_sim` diff metrics recorded by the daemon (if any).
    #[must_use]
    pub fn last_shadow_sim_diff(&self) -> Option<ShadowSimDiffMetrics> {
        self.inner.state.lock().last_shadow_sim.clone()
    }

    /// Evaluate an input payload against all active static-template `.bee` shields in the
    /// daemon's registry. Returns `Some((shield_id, verdict))` on the first DENY hit, updating
    /// `bee_shield_hits` and recording a [`ContainmentEventKind::BeeShieldHit`] event.
    #[must_use]
    pub fn evaluate_active_bee_shields(
        &self,
        input: &bulkhead_kev::BeeEvaluationInput,
    ) -> Option<(String, bulkhead_kev::BeeEvalVerdict)> {
        if !self.inner.config.bee_shields_enabled {
            return None;
        }
        let mut st = self.inner.state.lock();
        let mut matched: Option<(String, String, bulkhead_kev::BeeEvalVerdict)> = None;
        for (sid, entry) in &st.registered_shields {
            if !matches!(
                entry.lifecycle,
                BeeShieldLifecycle::Shadow | BeeShieldLifecycle::Enforcing
            ) {
                continue;
            }
            if let Some(ref static_sh) = entry.static_shield {
                let verdict = static_sh.evaluator.evaluate(input, now_unix_secs());
                if matches!(
                    verdict,
                    bulkhead_kev::BeeEvalVerdict::Deny { .. }
                        | bulkhead_kev::BeeEvalVerdict::ShadowMatch { .. }
                ) {
                    matched = Some((sid.clone(), entry.cve_id.clone(), verdict));
                    break;
                }
            }
        }
        if let Some((sid, cve_id, verdict)) = matched {
            st.bee_shield_hits = st.bee_shield_hits.saturating_add(1);
            st.event_log.record(
                ContainmentEventKind::BeeShieldHit,
                None,
                None,
                format!("static .bee shield `{sid}` ({cve_id}) denied payload: {verdict:?}"),
                Vec::new(),
                None,
            );
            return Some((sid, verdict));
        }
        None
    }

    /// Evaluate an HTTP/L7 frame against all active `CAISSON` `EnvoyWasm` `.bee` shields using
    /// the bounded `wasmi` runtime (`max_fuel` + `<= 1 MiB` linear memory). Returns
    /// `Some((shield_id, WasmExecVerdict))` on the first DENY verdict, recording `BeeShieldHit`.
    #[must_use]
    pub fn evaluate_active_envoy_wasm_shields(
        &self,
        frame: &[u8],
        max_fuel: u64,
    ) -> Option<(String, bulkhead_kev::WasmExecVerdict)> {
        if !self.inner.config.bee_shields_enabled {
            return None;
        }
        let mut st = self.inner.state.lock();
        let mut matched: Option<(String, String, bulkhead_kev::WasmExecVerdict)> = None;
        for (sid, entry) in &st.registered_shields {
            if !matches!(
                entry.lifecycle,
                BeeShieldLifecycle::Shadow | BeeShieldLifecycle::Enforcing
            ) {
                continue;
            }
            if let Some(ref wasm_sh) = entry.envoy_wasm_shield {
                if let Ok(compiled) = wasm_sh.compile_wasmi() {
                    if let Ok(verdict) = compiled.eval_frame(frame, max_fuel) {
                        if !verdict.allowed {
                            matched = Some((sid.clone(), entry.cve_id.clone(), verdict));
                            break;
                        }
                    }
                }
            }
        }
        if let Some((sid, cve_id, verdict)) = matched {
            st.bee_shield_hits = st.bee_shield_hits.saturating_add(1);
            st.event_log.record(
                ContainmentEventKind::BeeShieldHit,
                None,
                None,
                format!(
                    "EnvoyWasm .bee shield `{sid}` ({cve_id}) denied frame via wasmi (status={}, fuel={})",
                    verdict.status_code, verdict.fuel_consumed
                ),
                Vec::new(),
                None,
            );
            return Some((sid, verdict));
        }
        None
    }

    /// Register an authenticated-cohort `<10 ms` auto-detach watchdog for an active `.bee` shield.
    ///
    /// Fails closed with [`DaemonError::ShieldsDisabled`] unless `bee_shields_enabled == true`,
    /// enforces `shields.max_ttl_days`, clamps `max_detach_sla_ms` to `auth_cohort_watchdog_ms`,
    /// and registers expiry metadata for the active TTL expiry watchdog!
    pub fn register_bee_watchdog(
        &self,
        manifest: &BeeShieldManifest,
        active_shield_cnt: u32,
    ) -> Result<(), DaemonError> {
        let now_sec = now_unix_secs();
        self.validate_shield_registration_policy(manifest, now_sec)?;

        let mut cfg = WatchdogConfig::from_manifest(
            &self.inner.config.node_spiffe_id,
            manifest,
            active_shield_cnt,
        );
        cfg.max_detach_sla_ms = cfg
            .max_detach_sla_ms
            .min(self.inner.config.auth_cohort_watchdog_ms);
        let init_hb_ns = now_sec.saturating_mul(1_000_000_000);
        let wd = AuthCohortWatchdog::new(cfg, init_hb_ns)?;
        let wd_ctrl = wd.kernel_ctrl_snapshot();
        let mut st = self.inner.state.lock();
        st.ebpf_bridge.sync_watchdog_ctrl(&wd_ctrl);
        st.registered_shields
            .entry(manifest.shield_id.clone())
            .or_insert_with(|| RegisteredBeeShield {
                cve_id: manifest.cve_id.clone(),
                issued_at: manifest.issued_at,
                expires_at: manifest.expires_at,
                lifecycle: BeeShieldLifecycle::Enforcing,
                static_shield: None,
                envoy_wasm_shield: None,
                kernel_slot_indices: Vec::new(),
            });
        st.watchdogs.insert(manifest.shield_id.clone(), wd);
        Ok(())
    }

    /// Active TTL expiry watchdog sweep: revokes every registered `.bee` shield whose `expires_at`
    /// or `shields.max_ttl_days` bound has elapsed at `now_unix_sec`, detaching its evaluator,
    /// firing signed watchdog detach, zeroing kernel BPF slots, and recording `ShieldExpired`!
    pub fn sweep_expired_bee_shields(&self, now_unix_sec: u64) -> Vec<String> {
        let max_age_secs = u64::from(self.inner.config.shield_max_ttl_days).saturating_mul(86_400);
        let now_ms = now_unix_sec.saturating_mul(1_000);
        let mut revoked_ids = Vec::new();

        let mut st = self.inner.state.lock();
        let expired_candidates: Vec<(String, String, Vec<u32>)> = st
            .registered_shields
            .iter()
            .filter(|(_, entry)| {
                matches!(
                    entry.lifecycle,
                    BeeShieldLifecycle::Shadow | BeeShieldLifecycle::Enforcing
                ) && (now_unix_sec >= entry.expires_at
                    || now_unix_sec.saturating_sub(entry.issued_at) >= max_age_secs)
            })
            .map(|(sid, entry)| {
                (
                    sid.clone(),
                    entry.cve_id.clone(),
                    entry.kernel_slot_indices.clone(),
                )
            })
            .collect();

        for (sid, cve_id, slots) in expired_candidates {
            if let Some(entry) = st.registered_shields.get_mut(&sid) {
                entry.lifecycle = BeeShieldLifecycle::Expired;
                if let Some(ref mut sh) = entry.static_shield {
                    sh.detach();
                    sh.lifecycle = BeeShieldLifecycle::Expired;
                }
                if let Some(ref mut ew) = entry.envoy_wasm_shield {
                    ew.detach();
                    ew.lifecycle = BeeShieldLifecycle::Expired;
                }
            }
            for slot_idx in slots {
                st.ebpf_bridge
                    .sync_bee_shield_slot(slot_idx, &bulkhead_kev::BeeShieldParam::empty());
            }
            let detached_ctrl = if let Some(wd) = st.watchdogs.get(&sid) {
                let _ = wd.emergency_detach(now_ms, &self.inner.config.node_signing_key);
                Some(wd.kernel_ctrl_snapshot())
            } else {
                None
            };
            if let Some(ctrl) = detached_ctrl {
                st.ebpf_bridge.sync_watchdog_ctrl(&ctrl);
            }
            st.shields_expired_revoked = st.shields_expired_revoked.saturating_add(1);
            st.event_log.record(
                ContainmentEventKind::ShieldExpired,
                None,
                None,
                format!(
                    "TTL expiry watchdog revoked expired .bee shield `{sid}` ({cve_id}, max_ttl_days={})",
                    self.inner.config.shield_max_ttl_days
                ),
                Vec::new(),
                None,
            );
            info!(
                shield_id = %sid,
                cve_id = %cve_id,
                max_ttl_days = self.inner.config.shield_max_ttl_days,
                "revoked expired .bee shield via active TTL expiry watchdog"
            );
            revoked_ids.push(sid);
        }

        revoked_ids
    }

    /// Feed a runtime telemetry observation into a registered `.bee` shield's authenticated-cohort
    /// watchdog (`<1 ms` atomic detach + signed `WatchdogDetachEvent` on authentic regression;
    /// immune to unauthenticated RT-5 floods!).
    pub fn record_watchdog_observation(
        &self,
        shield_id: &str,
        obs: &WatchdogObservation,
    ) -> Result<WatchdogVerdict, DaemonError> {
        let mut st = self.inner.state.lock();
        let verdict = {
            let wd = st
                .watchdogs
                .get(shield_id)
                .ok_or_else(|| DaemonError::UnknownWatchdog(shield_id.to_owned()))?;
            wd.record_observation(obs, &self.inner.config.node_signing_key)?
        };
        if let WatchdogVerdict::Detached(ref detach_event) = verdict {
            st.event_log.record(
                ContainmentEventKind::WatchdogDetached,
                None,
                None,
                format!(
                    "watchdog detached .bee shield `{}` ({}) due to {:?} in {}us",
                    detach_event.shield_id,
                    detach_event.cve_id,
                    detach_event.reason,
                    detach_event.detach_latency_us,
                ),
                Vec::new(),
                None,
            );
        }
        Ok(verdict)
    }

    /// Return a clone of all retained [`KillSignalV1`] messages (bounded ring up to [`MAX_RETAINED_KILL_SIGNALS`]).
    #[must_use]
    pub fn emitted_kill_signals(&self) -> Vec<KillSignalV1> {
        self.inner
            .state
            .lock()
            .emitted_kill_signals
            .iter()
            .cloned()
            .collect()
    }

    /// Return a clone of all retained [`SnifferAlert`]s (bounded ring up to [`MAX_RETAINED_ALERTS`]).
    #[must_use]
    pub fn recorded_alerts(&self) -> Vec<SnifferAlert> {
        self.inner.state.lock().alerts.iter().cloned().collect()
    }

    /// Return a JSON-serializable operational status snapshot.
    #[must_use]
    pub fn status_snapshot(&self) -> DaemonStatusSnapshot {
        let st = self.inner.state.lock();
        let active_bee_shields: Vec<String> = st
            .registered_shields
            .iter()
            .filter(|(_, entry)| {
                matches!(
                    entry.lifecycle,
                    BeeShieldLifecycle::Shadow | BeeShieldLifecycle::Enforcing
                )
            })
            .map(|(sid, _)| sid.clone())
            .collect();
        DaemonStatusSnapshot {
            mode: self.inner.config.mode,
            ebpf_mode: self.inner.config.ebpf_mode,
            ebpf_effective_tier: self.inner.ebpf_effective_tier.clone(),
            node_spiffe_id: self.inner.config.node_spiffe_id.clone(),
            node_pubkey_hex: self.inner.config.node_pubkey_hex(),
            trigger_sock: self.inner.config.trigger_sock.display().to_string(),
            caplock_sock: self.inner.config.caplock_sock.display().to_string(),
            metrics_addr: self.inner.config.metrics_addr.map(|a| a.to_string()),
            bundle_digest: st.loaded_bundle.as_ref().map(|b| b.bundle_digest.clone()),
            bundle_signature_verified: st
                .loaded_bundle
                .as_ref()
                .is_some_and(|b| b.signature_verified),
            graph_stats: st.graph.stats(),
            backpressure_metrics: st.backpressure.metrics(),
            sniffer_stats: st.sniffer.stats().clone(),
            soft_fenced_pids: st.soft_fenced_pids.iter().copied().collect(),
            fenced_epochs: st.fenced_epochs.iter().cloned().collect(),
            triggers_handled: st.triggers_handled,
            kill_signals_generated: st.total_kill_signals_generated,
            kill_signals_delivered: st.kill_signals_delivered,
            alerts_recorded: st.total_alerts_recorded,
            active_watchdogs: st.watchdogs.keys().cloned().collect(),
            bee_shields_enabled: self.inner.config.bee_shields_enabled,
            active_bee_shields,
            shields_expired_revoked: st.shields_expired_revoked,
            bee_shield_hits: st.bee_shield_hits,
            shield_max_ttl_days: self.inner.config.shield_max_ttl_days,
            auth_cohort_watchdog_ms: self.inner.config.auth_cohort_watchdog_ms,
            shadow_sim_enabled: self.inner.config.shadow_sim,
            shadow_sim_runs: st.shadow_sim_runs,
            last_shadow_sim: st.last_shadow_sim.clone(),
            siem_compression_enabled: self.inner.config.siem_compression_enabled,
            ocsf_export: st.ocsf_exporter.stats(),
            ebpf_bridge: st.ebpf_bridge.status(),
            kspp_alignment_warnings: self.inner.kspp_alignment_warnings.clone(),
        }
    }

    /// Spawn the live async `ContainmentTriggerV1` UDS server in the background (returning a
    /// handle for clean shutdown in tests and embedded callers).
    pub fn spawn_trigger_server(&self) -> Result<TriggerServerHandle, DaemonError> {
        spawn_trigger_server(self.clone(), self.inner.config.trigger_sock.clone())
    }

    /// Spawn the zero-dependency Prometheus `/metrics` & Kubernetes `/healthz`/`/readyz` HTTP
    /// observability server in the background.
    pub async fn spawn_metrics_server(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<MetricsServerHandle, DaemonError> {
        spawn_metrics_server(self.clone(), bind_addr).await
    }

    /// Run the live daemon UDS server (and optional HTTP observability server when
    /// `config.metrics_addr` is set) in the foreground until `shutdown_rx` signals `true`.
    pub async fn serve(&self, shutdown_rx: watch::Receiver<bool>) -> Result<(), DaemonError> {
        // Bind optional TCP observability listener FIRST so a port conflict never leaves a stale
        // Unix Domain Socket file behind at `trigger_sock`.
        let http_listener = if let Some(bind_addr) = self.inner.config.metrics_addr {
            Some(bind_metrics_listener(bind_addr).await?)
        } else {
            None
        };

        let sock_path = self.inner.config.trigger_sock.clone();
        let listener = bind_unix_listener(&sock_path)?;

        let metrics_task = http_listener.map(|tcp_listener| {
            let daemon_clone = self.clone();
            let rx_clone = shutdown_rx.clone();
            tokio::spawn(async move {
                run_metrics_accept_loop(daemon_clone, tcp_listener, rx_clone).await;
            })
        });

        // Background active TTL expiry watchdog & Linux eBPF RingBuf poller task.
        let supervisor_daemon = self.clone();
        let mut supervisor_rx = shutdown_rx.clone();
        let supervisor_task = tokio::spawn(async move {
            let mut ttl_tick =
                tokio::time::interval(Duration::from_secs(SHIELD_TTL_SWEEP_INTERVAL_SECS));
            let mut rb_tick = tokio::time::interval(Duration::from_millis(25));
            loop {
                tokio::select! {
                    _ = ttl_tick.tick() => {
                        let _ = supervisor_daemon.sweep_expired_bee_shields(now_unix_secs());
                    }
                    _ = rb_tick.tick() => {
                        let edges = {
                            let mut st = supervisor_daemon.inner.state.lock();
                            if st.ebpf_bridge.attached_programs_count() > 0 {
                                st.ebpf_bridge.drain_kernel_ringbuf_edges(64)
                            } else {
                                Vec::new()
                            }
                        };
                        for edge in edges {
                            let _ = supervisor_daemon
                                .ingest_causal_edge(&edge, &EdgeEnrichment::default(), None)
                                .await;
                        }
                    }
                    changed = supervisor_rx.changed() => {
                        if changed.is_err() || *supervisor_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        self.inner.shutting_down.store(false, Ordering::Release);
        self.inner.trigger_sock_ready.store(true, Ordering::Release);

        run_trigger_accept_loop(self.clone(), listener, sock_path, shutdown_rx).await;

        self.mark_shutting_down();
        let _ = supervisor_task.await;
        if let Some(handle) = metrics_task {
            let _ = handle.await;
        }
        Ok(())
    }
}

fn infer_sink_kind(edge: &CausalEdge, sink_uri: &str) -> ObservedSinkKind {
    if edge.is_anon_exec()
        || matches!(
            CausalOpCode::try_from(edge.op_code),
            Ok(CausalOpCode::Memfd)
        )
    {
        return ObservedSinkKind::MemfdExec;
    }
    let lower = sink_uri.to_ascii_lowercase();
    if lower.contains("169.254.169.254")
        || lower.contains("kms.")
        || lower.contains("sts.")
        || lower.contains("metadata.google")
    {
        return ObservedSinkKind::CloudApi;
    }
    if lower.starts_with("tls://") || lower.starts_with("https://") {
        return ObservedSinkKind::NetworkTls;
    }
    if lower.starts_with("tcp://") || lower.starts_with("http://") {
        return ObservedSinkKind::NetworkTcp;
    }
    if lower.starts_with("file:") || lower.starts_with('/') {
        return ObservedSinkKind::FileRead;
    }
    ObservedSinkKind::NetworkTcp
}
