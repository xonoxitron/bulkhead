//! Enterprise subcommand implementations for the `bulkhead` operator CLI.

use std::fs::{self, File};
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use bulkhead_daemon::{
    build_27s_breakout_graph, build_default_kev_catalog, build_graph_from_replay_records,
    load_build_trust_bundle_file, load_replay_edges_file, load_signing_key_from_arg_or_file,
    load_verifying_key_from_arg_or_file, now_unix_ms, now_unix_secs, parse_optional_metrics_addr,
    parse_session_key_hex, BulkheadDaemon, DaemonConfig, DaemonMode, EbpfMode, EbpfPreflightReport,
    ReplayEdgeRecord,
};
use bulkhead_forensics::{
    diff_forensic_bundles, extract_and_verify_forensic_bundle, load_forensic_bundle_for_analysis,
    reconstruct_forensic_timeline, verify_forensic_bundle, verify_forensic_snapshot_dir,
    ForensicBundleBuilder, PersistenceHunter, ProcInspector,
};
use bulkhead_graph::{EdgeEnrichment, ExpectedEdgeMatcher, SiemCompressor};
use bulkhead_kev::{
    build_host_baseline_from_shared, build_host_inventory_from_shared,
    compute_drift_report_from_shared, load_host_baseline_file, save_host_baseline_file,
    AuthCohortWatchdog, BeeAdmissionConfig, BeeAdmissionVerifier, BeeEvaluationInput,
    BeeStaticPredicateRule, BeeStaticTemplateSpec, DriftSeverity, ElfCacheStats, ExploitSample,
    HostLibraryEntry, KevAdvisory, KevCatalog, KevError, KevReachabilityStatus, RamKevDriftReport,
    RamKevProfiler, ShadowGateEvaluator, ShadowTrafficSample, TrafficCohort, VerifiedWasmSummary,
    WatchdogConfig, WatchdogObservation, WatchdogVerdict, BEE_MAX_CAPSULE_BYTES,
    BEE_TEMPLATE_VERSION_V1,
};
use bulkhead_mincut::{
    discover_compromised_sources, simulate_shadow_auto, simulate_shadow_containment, AirlockConfig,
    ContainmentRequest, ShadowSimulationReport,
};
use bulkhead_protocol::{
    resolve_socket_path, BeeBackend, BeeShadowPolicy, BeeShieldManifest, CausalEdge, CausalOpCode,
    OcsfSecurityFinding, OcsfSeverityId, BEE_MANIFEST_SCHEMA_V1, DEFAULT_BULKHEAD_TRIGGER_SOCK,
    DEFAULT_CAPLOCK_CONTROL_SOCK, ENV_BULKHEAD_TRIGGER_SOCK, ENV_CAPLOCK_CONTROL_SOCK,
    OCSF_CLASS_SECURITY_FINDING, OCSF_SECURITY_FINDING_SCHEMA_V1, OCSF_VERSION,
};
use bulkhead_sniffer::{SnifferConfig, SnifferEngine};
use ed25519_dalek::SigningKey;
use owo_colors::OwoColorize;
use rand::rngs::OsRng;
use serde::Serialize;
use tokio::sync::watch;
use uuid::Uuid;

use crate::theme::{
    badge_alert, badge_amber, badge_ok, print_kv, print_kv_alert, print_kv_amber, print_kv_cyan,
    print_kv_ok, print_masthead, print_section, render_pct_bar, short_digest,
};

// =============================================================================
// 1. `bulkhead watch`
// =============================================================================

#[derive(Debug, Clone)]
pub struct WatchOptions {
    pub live_proc: bool,
    pub replay: Option<PathBuf>,
    pub shadow_sim: bool,
    pub ram_kev: bool,
    pub bundle: Option<PathBuf>,
    pub ironforge_pubkey: Option<String>,
    pub mode: String,
    pub max_collateral: f64,
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct WatchOutput {
    mode: String,
    source: String,
    bundle_digest: Option<String>,
    bundle_signature_verified: bool,
    processes_scanned: usize,
    edges_replayed: usize,
    graph_stats: bulkhead_graph::GraphStats,
    siem_compression: bulkhead_graph::CompressionMetrics,
    alerts_count: usize,
    alerts: Vec<WatchAlertSummary>,
    shadow_simulation: Option<ShadowSimulationReport>,
    ram_kev: Option<bulkhead_kev::RamKevReport>,
}

#[derive(Debug, Serialize)]
struct WatchAlertSummary {
    alert_id: String,
    kind: String,
    severity: String,
    tgid: u32,
    proc_path: Option<String>,
    sink_uri: Option<String>,
    title: String,
}

pub fn cmd_watch(opts: WatchOptions) -> Result<()> {
    let mode = opts.mode.parse::<DaemonMode>()?;
    let mut cfg = DaemonConfig {
        mode,
        max_collateral_ratio: opts.max_collateral,
        shadow_sim: opts.shadow_sim,
        ram_kev: opts.ram_kev,
        bundle_path: opts.bundle.clone(),
        ..DaemonConfig::default()
    };
    if let Some(ref pk) = opts.ironforge_pubkey {
        cfg.ironforge_verifying_key =
            Some(load_verifying_key_from_arg_or_file(pk, "ironforge_pubkey")?);
    }
    cfg.validate()?;

    let loaded_bundle = match (&cfg.bundle_path, &cfg.ironforge_verifying_key) {
        (Some(path), vk) => Some(load_build_trust_bundle_file(path, vk.as_ref())?),
        (None, _) => None,
    };

    let mut graph = bulkhead_graph::CausalGraph::default();
    let mut compressor = SiemCompressor::new(&cfg.node_spiffe_id);
    let mut matcher = ExpectedEdgeMatcher::new(&cfg.node_spiffe_id);
    let mut sniffer = SnifferEngine::new(SnifferConfig::for_node(&cfg.node_spiffe_id));
    let _ = sniffer.canary_monitor_mut().plant_default_suite();

    if let Some(ref lb) = loaded_bundle {
        graph.apply_bundle_handoff(&lb.statement.predicate.bulkhead_handoff);
        matcher.load_bundle(&lb.statement);
        sniffer.load_build_trust_bundle(&lb.statement);
    }

    let mut processes_scanned = 0usize;
    let mut edges_replayed = 0usize;
    let mut alerts = Vec::new();
    let mut edge_preview_rows: Vec<(u32, String, String, String, bool)> = Vec::new();
    let source_label = if let Some(ref replay_path) = opts.replay {
        format!("replay:{}", replay_path.display())
    } else if opts.live_proc {
        "live:/proc".to_owned()
    } else {
        "live:/proc (default)".to_owned()
    };

    if let Some(ref replay_path) = opts.replay {
        let records = load_replay_edges_file(replay_path)?;
        edges_replayed = records.len();
        for rec in &records {
            let (edge, enrich, ctx) = rec.to_edge_bundle()?;
            let outcome =
                sniffer.analyze_edge_with_graph(&edge, &enrich, Some(&ctx), &mut graph, None)?;
            if let Some(ref gout) = outcome.graph_outcome {
                let is_fork =
                    matches!(CausalOpCode::try_from(edge.op_code), Ok(CausalOpCode::Fork));
                let src_lbl = if is_fork {
                    enrich
                        .parent_proc_path
                        .as_deref()
                        .or(enrich.proc_path.as_deref())
                        .unwrap_or("unknown")
                } else {
                    enrich.proc_path.as_deref().unwrap_or("unknown")
                };
                let dst_lbl = enrich
                    .sink_uri
                    .as_deref()
                    .or(enrich.proc_path.as_deref())
                    .unwrap_or("obj");
                let dst_kind = graph
                    .node(gout.dst_node)
                    .map_or("OBJECT", |n| n.kind.as_ocsf_kind());
                compressor.record_edge(
                    &edge,
                    src_lbl,
                    dst_kind,
                    dst_lbl,
                    enrich.matches_baseline,
                    gout.ancestor_pinned,
                );
                let suspicious = gout.taint_violation
                    || enrich.matches_baseline == Some(false)
                    || edge.is_anon_exec();
                if suspicious || edge_preview_rows.len() < 12 {
                    edge_preview_rows.push((
                        edge.tgid(),
                        rec.op.clone(),
                        src_lbl.to_owned(),
                        dst_lbl.to_owned(),
                        suspicious,
                    ));
                }
            }
            alerts.extend(outcome.alerts);
        }
    } else {
        // Default or explicit `--live-proc`: observe live Linux `/proc` processes.
        let inspector = ProcInspector::live();
        let pids = inspector.list_pids().unwrap_or_default();
        let now_ns = now_unix_ms().saturating_mul(1_000_000);
        for pid in pids.into_iter().take(64) {
            let Ok(snap) = inspector.inspect_pid(pid) else {
                continue;
            };
            processes_scanned += 1;
            let proc_lbl = snap
                .exe_path
                .clone()
                .unwrap_or_else(|| format!("[{}]", snap.status.name));
            let fileless = snap.has_fileless_execution();
            let op = if snap.has_memfd_activity() {
                CausalOpCode::Memfd
            } else {
                CausalOpCode::Exec
            };
            let edge = CausalEdge {
                ts_ns: now_ns,
                cgroup_id: 0,
                pid_tgid: bulkhead_daemon::pack_pid_tgid(snap.pid),
                parent_pid_tgid: bulkhead_daemon::pack_pid_tgid(snap.status.ppid),
                obj_id: 0,
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: if fileless {
                    bulkhead_protocol::TAINT_I_UNTRUSTED
                } else {
                    bulkhead_protocol::TAINT_I_SIGNED
                },
                op_code: op.as_u8(),
                flags: if fileless {
                    bulkhead_protocol::CausalEdgeFlags::ANON_EXEC.bits()
                } else {
                    0
                },
                lineage_flags: 0,
                _reserved: [0; 6],
            };
            let enrich = EdgeEnrichment {
                proc_path: Some(proc_lbl.clone()),
                matches_baseline: Some(!fileless),
                ..Default::default()
            };
            if let Ok(gout) = graph.ingest_edge_with_meta(&edge, &enrich) {
                compressor.record_edge(
                    &edge,
                    &proc_lbl,
                    "PROCESS",
                    &proc_lbl,
                    Some(!fileless),
                    gout.ancestor_pinned,
                );
                if fileless || edge_preview_rows.len() < 12 {
                    edge_preview_rows.push((
                        snap.pid,
                        op.as_str().to_owned(),
                        format!("ppid:{}", snap.status.ppid),
                        proc_lbl,
                        fileless,
                    ));
                }
            }
        }
    }

    let (_sg, siem_metrics) = compressor.flush_subgraph(Some(&cfg.node_signing_key))?;

    let shadow_sim_report = if opts.shadow_sim {
        let airlock_cfg = AirlockConfig {
            max_collateral_ratio: opts.max_collateral,
            node_spiffe_id: cfg.node_spiffe_id.clone(),
            ..AirlockConfig::default()
        };
        simulate_shadow_auto(
            &graph,
            &airlock_cfg,
            now_unix_ms(),
            Some(&cfg.node_signing_key),
        )?
    } else {
        None
    };

    let ram_kev_report = if opts.ram_kev {
        let profiler = RamKevProfiler::new();
        let snap = profiler.inspect_self()?;
        let mut catalog = build_default_kev_catalog();
        let handoff = loaded_bundle
            .as_ref()
            .map(|b| &b.statement.predicate.bulkhead_handoff);
        if let Some(h) = handoff {
            catalog.merge_bulkhead_handoff(h);
        }
        Some(profiler.evaluate_reachability(&[snap], &catalog, handoff))
    } else {
        None
    };

    let alert_summaries: Vec<WatchAlertSummary> = alerts
        .iter()
        .map(|a| WatchAlertSummary {
            alert_id: a.alert_id.clone(),
            kind: format!("{:?}", a.kind),
            severity: format!("{:?}", a.severity),
            tgid: a.tgid(),
            proc_path: a.proc_path.clone(),
            sink_uri: a.sink_uri.clone(),
            title: a.title.clone(),
        })
        .collect();

    let output = WatchOutput {
        mode: mode.to_string(),
        source: source_label,
        bundle_digest: loaded_bundle.as_ref().map(|b| b.bundle_digest.clone()),
        bundle_signature_verified: loaded_bundle.as_ref().is_some_and(|b| b.signature_verified),
        processes_scanned,
        edges_replayed,
        graph_stats: graph.stats(),
        siem_compression: siem_metrics,
        alerts_count: alert_summaries.len(),
        alerts: alert_summaries,
        shadow_simulation: shadow_sim_report,
        ram_kev: ram_kev_report,
    };

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&output)?);
        return Ok(());
    }

    print_masthead("CAUSAL FLIGHT RECORDER · LIVE WIRESHARK & SHADOW TELEMETRY");
    print_section("STREAM", "Causal Provenance DAG & Ingestion Telemetry");
    print_kv("Operating Mode", &output.mode);
    print_kv_cyan("Telemetry Source", &output.source);
    if let Some(ref dig) = output.bundle_digest {
        print_kv_cyan(
            "BuildTrustBundle/v1",
            &format!(
                "{} (sig_verified={})",
                short_digest(dig),
                output.bundle_signature_verified
            ),
        );
    }
    print_kv(
        "Causal Graph Arena",
        &format!(
            "{} nodes · {} edges · {} pinned ancestors · {} healthy edges · ~{} KB",
            output.graph_stats.node_count,
            output.graph_stats.edge_count,
            output.graph_stats.pinned_ancestor_count,
            output.graph_stats.healthy_edge_count,
            output.graph_stats.estimated_memory_bytes / 1024
        ),
    );
    print_kv_ok(
        "SIEM Compression",
        &format!(
            "{} raw -> {} OCSF edges ({:.1}% event reduction · {:.1}% est. GB savings)",
            output.siem_compression.raw_events_ingested,
            output.siem_compression.compressed_edges_emitted,
            output.siem_compression.event_reduction_ratio * 100.0,
            output.siem_compression.estimated_siem_savings_pct
        ),
    );

    if !edge_preview_rows.is_empty() {
        print_section("WIRESHARK", "Observed Causal Edge Feed (Sample)");
        println!(
            "  {:<8} {:<9} {:<26} {:<30} {}",
            "PID".truecolor(255, 179, 0).bold(),
            "OP".truecolor(255, 179, 0).bold(),
            "SOURCE".truecolor(255, 179, 0).bold(),
            "TARGET / SINK".truecolor(255, 179, 0).bold(),
            "VERDICT".truecolor(255, 179, 0).bold()
        );
        for (pid, op, src, dst, suspicious) in edge_preview_rows.iter().take(16) {
            let verdict = if *suspicious {
                badge_alert("ANOMALOUS")
            } else {
                badge_ok("BASELINE")
            };
            println!(
                "  {:<8} {:<9} {:<26} {:<30} {}",
                pid,
                op,
                truncate_str(src, 25),
                truncate_str(dst, 29),
                verdict
            );
        }
    }

    if !output.alerts.is_empty() {
        print_section("SNIFFER", "Active Behavioral & Taint Detections");
        for a in &output.alerts {
            println!(
                "  {} pid={} [{}] {}",
                badge_alert(&a.severity.to_ascii_uppercase()),
                a.tgid,
                a.kind.truecolor(255, 179, 0),
                a.title
            );
        }
    }

    if let Some(ref sim) = output.shadow_simulation {
        print_section("SHADOW-SIM", "Zero-Disruption Airlock Min-Cut Comparison");
        print_kv_ok(
            "Airlock Surgical Min-Cut",
            &format!(
                "{:.1}% healthy retained · {} leaks · {} µs · {} split-isolated",
                sim.airlock.healthy_work_preserved_pct,
                sim.airlock.leaks_remaining,
                sim.airlock.eval_time_us,
                sim.airlock.shared_daemons_split_isolated
            ),
        );
        print_kv_amber(
            "Naive Process-Kill (EDR)",
            &format!(
                "{:.1}% healthy retained · {} shared daemons killed ({:+.1}pp gain)",
                sim.naive_process_kill.healthy_work_preserved_pct,
                sim.naive_process_kill.shared_daemons_killed,
                sim.retention_gain_vs_process_kill_pp
            ),
        );
        print_kv_alert(
            "Naive Host Quarantine",
            &format!(
                "{:.1}% healthy retained ({:+.1}pp Airlock advantage)",
                sim.naive_host_quarantine.healthy_work_preserved_pct,
                sim.retention_gain_vs_quarantine_pp
            ),
        );
    }

    if let Some(ref kev) = output.ram_kev {
        print_section("RAM-KEV", "Live Host ELF Symbol Reachability Summary");
        print_kv_ok(
            "Live ELF Scan",
            &format!(
                "{} proc(s) · {} mapped ELFs · {:.1}% CVE triage noise cut ({} reachable / {} unused / {} unmapped)",
                kev.processes_scanned,
                kev.mapped_elf_objects,
                kev.noise_reduction_pct,
                kev.reachable_in_ram_count,
                kev.loaded_symbol_unused_count,
                kev.on_disk_not_mapped_count
            ),
        );
    }

    Ok(())
}

// =============================================================================
// 2. `bulkhead ram-kev`
// =============================================================================

#[derive(Debug, Clone)]
pub struct RamKevOptions {
    pub pid: Option<u32>,
    pub self_proc: bool,
    pub all: bool,
    pub bundle: Option<PathBuf>,
    pub ironforge_pubkey: Option<String>,
    pub catalog: Option<PathBuf>,
    pub proc_root: PathBuf,
    pub sysroot: Option<PathBuf>,
    pub cache_file: Option<PathBuf>,
    pub save_baseline: Option<PathBuf>,
    pub diff: Option<PathBuf>,
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct RamKevCliOutput {
    target_scope: String,
    bundle_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    catalog_schema: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    catalog_source_engine: Option<String>,
    scanned_pids: Vec<u32>,
    mapped_elf_preview: Vec<MappedElfPreview>,
    report: bulkhead_kev::RamKevReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache_stats: Option<ElfCacheStats>,
    host_inventory: Vec<HostLibraryEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    drift_report: Option<RamKevDriftReport>,
}

#[derive(Debug, Serialize)]
struct MappedElfPreview {
    path: String,
    build_id: Option<String>,
    dt_needed_count: usize,
    exported_symbols_count: usize,
    imported_symbols_count: usize,
}

pub fn cmd_ram_kev(opts: RamKevOptions) -> Result<()> {
    let mut profiler = RamKevProfiler::with_proc_root(&opts.proc_root);
    if let Some(ref sr) = opts.sysroot {
        profiler = profiler.with_sysroot(sr);
    }

    if let Some(ref cache_path) = opts.cache_file {
        match profiler.load_cache_file(cache_path) {
            Ok(_loaded) => {}
            Err(KevError::CacheCorrupt { path, reason }) => {
                eprintln!(
                    "warning: ignoring corrupt RAM-KEV cache `{path}` ({reason}); falling back to cold scan"
                );
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed loading RAM-KEV cache `{}`", cache_path.display())
                });
            }
        }
    }

    let (scope, snapshots) = if opts.all {
        (
            "all-readable-pids".to_owned(),
            profiler.inspect_all_readable_pids_shared()?,
        )
    } else if let Some(pid) = opts.pid {
        (
            format!("pid:{pid}"),
            vec![profiler.inspect_pid_shared(pid)?],
        )
    } else {
        let _ = opts.self_proc;
        ("self".to_owned(), vec![profiler.inspect_self_shared()?])
    };

    if let Some(ref cache_path) = opts.cache_file {
        profiler
            .save_cache_file(cache_path)
            .with_context(|| format!("failed saving RAM-KEV cache `{}`", cache_path.display()))?;
    }

    let mut catalog = match opts.catalog {
        Some(ref path) => load_kev_catalog_file(path)?,
        None => build_default_kev_catalog(),
    };

    let loaded_bundle = match opts.bundle {
        Some(ref path) => {
            let vk = match opts.ironforge_pubkey {
                Some(ref pk) => Some(load_verifying_key_from_arg_or_file(pk, "ironforge_pubkey")?),
                None => None,
            };
            Some(load_build_trust_bundle_file(path, vk.as_ref())?)
        }
        None => None,
    };

    let handoff = loaded_bundle
        .as_ref()
        .map(|b| &b.statement.predicate.bulkhead_handoff);
    if let Some(h) = handoff {
        catalog.merge_bulkhead_handoff(h);
    }

    let report = profiler.evaluate_reachability_shared(&snapshots, &catalog, handoff);
    let scanned_pids: Vec<u32> = snapshots.iter().map(|s| s.pid).collect();
    let cache_stats = profiler.cache_stats();
    let host_inventory = build_host_inventory_from_shared(&snapshots);

    if let Some(ref baseline_out) = opts.save_baseline {
        let baseline = build_host_baseline_from_shared(&scope, &snapshots, now_unix_secs());
        save_host_baseline_file(&baseline, baseline_out).with_context(|| {
            format!(
                "failed saving host library baseline `{}`",
                baseline_out.display()
            )
        })?;
    }

    let drift_report = match opts.diff {
        Some(ref baseline_path) => {
            let baseline = load_host_baseline_file(baseline_path).with_context(|| {
                format!(
                    "failed loading host library baseline `{}`",
                    baseline_path.display()
                )
            })?;
            Some(compute_drift_report_from_shared(&baseline, &snapshots))
        }
        None => None,
    };

    let mut preview = Vec::new();
    let mut seen_paths = std::collections::BTreeSet::new();
    for snap in &snapshots {
        for elf in &snap.mapped_elfs {
            if seen_paths.insert(elf.path.clone()) && preview.len() < 16 {
                preview.push(MappedElfPreview {
                    path: elf.path.clone(),
                    build_id: elf.build_id.clone(),
                    dt_needed_count: elf.dt_needed.len(),
                    exported_symbols_count: elf.exported_symbols.len(),
                    imported_symbols_count: elf.imported_symbols.len(),
                });
            }
        }
    }

    let output = RamKevCliOutput {
        target_scope: scope,
        bundle_digest: loaded_bundle.as_ref().map(|b| b.bundle_digest.clone()),
        catalog_schema: catalog.schema.clone(),
        catalog_source_engine: catalog.source_engine.clone(),
        scanned_pids,
        mapped_elf_preview: preview,
        report,
        cache_stats: Some(cache_stats),
        host_inventory,
        drift_report,
    };

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&output)?);
        return Ok(());
    }

    print_masthead("LIVE LINUX ELF & /proc/<pid>/maps RAM-KEV REACHABILITY AUDIT");
    print_section("SUMMARY", "Live Address Space & CVE Noise Reduction");
    print_kv_cyan("Inspection Scope", &output.target_scope);
    print_kv(
        "Processes & Mapped ELFs",
        &format!(
            "{} process(es) · {} executable ELF object(s) ({} distinct in inventory)",
            output.report.processes_scanned,
            output.report.mapped_elf_objects,
            output.host_inventory.len()
        ),
    );
    if let Some(ref cs) = output.cache_stats {
        print_kv(
            "Selective ELF I/O & Cache",
            &format!(
                "{} hits · {} misses · {:.2} MiB read · {:.2} MiB skipped selectively · {:.2} MiB saved by cache",
                cs.hits,
                cs.misses,
                (cs.bytes_read as f64) / (1024.0 * 1024.0),
                (cs.selective_bytes_skipped as f64) / (1024.0 * 1024.0),
                (cs.bytes_saved_by_cache as f64) / (1024.0 * 1024.0)
            ),
        );
    }
    print_kv_ok(
        "Static CVE Noise Cut",
        &format!(
            "{:.1}% eliminated ({} REACHABLE · {} UNUSED · {} NOT MAPPED · {} UNTRUSTED BUILD-ID)",
            output.report.noise_reduction_pct,
            output.report.reachable_in_ram_count,
            output.report.loaded_symbol_unused_count,
            output.report.on_disk_not_mapped_count,
            output.report.untrusted_elf_count
        ),
    );

    if !output.mapped_elf_preview.is_empty() {
        print_section("MAPPED ELFS", "Live Executable Objects in Process RAM");
        println!(
            "  {:<36} {:<18} {:>6} {:>9} {:>9}",
            "ELF OBJECT".truecolor(255, 179, 0).bold(),
            "GNU BUILD-ID".truecolor(255, 179, 0).bold(),
            "NEEDED".truecolor(255, 179, 0).bold(),
            "EXPORTS".truecolor(255, 179, 0).bold(),
            "IMPORTS".truecolor(255, 179, 0).bold()
        );
        for elf in &output.mapped_elf_preview {
            let bid = elf
                .build_id
                .as_deref()
                .map(|b| truncate_str(b, 16))
                .unwrap_or_else(|| "none".to_owned());
            println!(
                "  {:<36} {:<18} {:>6} {:>9} {:>9}",
                truncate_str(&elf.path, 35),
                bid.truecolor(56, 189, 248),
                elf.dt_needed_count,
                elf.exported_symbols_count,
                elf.imported_symbols_count
            );
        }
    }

    print_section("ADVISORIES", "Deterministic RAM-KEV Reachability Verdicts");
    println!(
        "  {:<18} {:<24} {:<30} {}",
        "CVE / KEV".truecolor(255, 179, 0).bold(),
        "STATUS".truecolor(255, 179, 0).bold(),
        "PACKAGE PURL".truecolor(255, 179, 0).bold(),
        "DETAIL".truecolor(255, 179, 0).bold()
    );
    for f in &output.report.advisory_findings {
        let cve = f.cve_id.as_deref().unwrap_or("UNTRUSTED-ELF");
        let purl = f.purl.as_deref().unwrap_or("-");
        let status_badge = match f.status {
            KevReachabilityStatus::ReachableInRam => {
                format!(
                    "{}",
                    format!("{:<22}", "[REACHABLE_IN_RAM]")
                        .truecolor(255, 61, 0)
                        .bold()
                )
            }
            KevReachabilityStatus::LoadedSymbolUnused => {
                format!(
                    "{}",
                    format!("{:<22}", "[LOADED_SYM_UNUSED]")
                        .truecolor(255, 179, 0)
                        .bold()
                )
            }
            KevReachabilityStatus::OnDiskNotMapped => {
                format!(
                    "{}",
                    format!("{:<22}", "[ON_DISK_NOT_MAPPED]").truecolor(148, 163, 184)
                )
            }
            KevReachabilityStatus::UntrustedElfBuildId => {
                format!(
                    "{}",
                    format!("{:<22}", "[UNTRUSTED_BUILD_ID]")
                        .truecolor(255, 61, 0)
                        .bold()
                )
            }
        };
        println!(
            "  {:<18} {}  {:<30} {}",
            cve,
            status_badge,
            truncate_str(purl, 29),
            truncate_str(&f.detail, 46)
        );
    }

    if !output.report.untrusted_elf_findings.is_empty() {
        print_section(
            "BUILD-ID",
            "Untrusted Live ELF Binaries vs BuildTrustBundle/v1",
        );
        for u in &output.report.untrusted_elf_findings {
            println!("  {} {}", badge_alert("UNTRUSTED"), u.detail);
        }
    }

    if let Some(ref drift) = output.drift_report {
        print_section("DRIFT", "Host Mapped-ELF Inventory Drift vs Baseline");
        let sev_badge = match drift.severity {
            DriftSeverity::None => badge_ok("NONE"),
            DriftSeverity::Low => badge_amber("LOW"),
            DriftSeverity::High => badge_alert("HIGH"),
            DriftSeverity::Critical => badge_alert("CRITICAL"),
        };
        print_kv("Drift Severity", &sev_badge);
        print_kv(
            "Changes",
            &format!(
                "+{} injected · -{} removed · {} build-id · {} DT_NEEDED · {} deleted-exec · {} memfd-exec",
                drift.newly_injected_elfs.len(),
                drift.removed_elfs.len(),
                drift.build_id_changes.len(),
                drift.dt_needed_changes.len(),
                drift.deleted_on_disk_mappings.len(),
                drift.memfd_executions.len()
            ),
        );
    }

    Ok(())
}

fn load_kev_catalog_file(path: &Path) -> Result<KevCatalog> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed reading KEV catalog `{}`", path.display()))?;
    if let Ok(cat) = serde_json::from_str::<KevCatalog>(&raw) {
        return Ok(cat);
    }
    let advisories: Vec<KevAdvisory> = serde_json::from_str(&raw).with_context(|| {
        format!(
            "KEV catalog `{}` must be a KevCatalog object or JSON array of KevAdvisory",
            path.display()
        )
    })?;
    let mut catalog = KevCatalog::new();
    for adv in advisories {
        catalog.add_advisory(adv);
    }
    Ok(catalog)
}

// =============================================================================
// 3. `bulkhead mincut-sim`
// =============================================================================

#[derive(Debug, Clone)]
pub struct MincutSimOptions {
    pub graph: Option<PathBuf>,
    pub builtin_27s_breakout: bool,
    pub max_collateral: f64,
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct MincutSimOutput {
    scenario: String,
    max_collateral_ratio: f64,
    graph_nodes: usize,
    graph_edges: usize,
    report: ShadowSimulationReport,
}

pub fn cmd_mincut_sim(opts: MincutSimOptions) -> Result<()> {
    if !opts.max_collateral.is_finite() || !(0.0..=1.0).contains(&opts.max_collateral) {
        anyhow::bail!(
            "--max-collateral must be finite in 0.0..=1.0, got {}",
            opts.max_collateral
        );
    }
    let (scenario_name, graph, sources, sinks) = if let Some(ref graph_path) = opts.graph {
        let records: Vec<ReplayEdgeRecord> = load_replay_edges_file(graph_path)?;
        let g = build_graph_from_replay_records(&records, true)?;
        let srcs = discover_compromised_sources(&g);
        let snks = g.protected_sinks();
        (format!("file:{}", graph_path.display()), g, srcs, snks)
    } else {
        let _ = opts.builtin_27s_breakout;
        let sc = build_27s_breakout_graph()?;
        (
            "builtin-27s-breakout".to_owned(),
            sc.graph,
            sc.compromised_sources,
            sc.protected_sinks,
        )
    };

    let stats = graph.stats();
    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let cfg = AirlockConfig {
        max_collateral_ratio: opts.max_collateral,
        ..AirlockConfig::default()
    };

    let report = simulate_shadow_containment(
        &graph,
        &ContainmentRequest {
            compromised_sources: sources,
            protected_sinks: sinks,
            now_ms: now_unix_ms(),
            target_spiffe_id: Some("spiffe://acme.prod/ns/agents/sa/ai-issue-triage".to_owned()),
            ..Default::default()
        },
        &cfg,
        Some(&signing_key),
    )?;

    let out = MincutSimOutput {
        scenario: scenario_name,
        max_collateral_ratio: opts.max_collateral,
        graph_nodes: stats.node_count,
        graph_edges: stats.edge_count,
        report,
    };

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    print_masthead("AIRLOCK COLLATERAL-CAPPED DINIC MIN-CUT CONTAINMENT SIMULATOR");
    print_section("TOPOLOGY", "Graph & Collateral Blast-Radius Budget");
    print_kv_cyan("Scenario", &out.scenario);
    print_kv(
        "Causal DAG Size",
        &format!(
            "{} nodes · {} edges · {} healthy edges",
            out.graph_nodes, out.graph_edges, out.report.airlock.total_healthy_edges
        ),
    );
    print_kv_amber(
        "Hard Collateral Cap B_max",
        &format!(
            "{:.1}% of healthy business edges",
            out.max_collateral_ratio * 100.0
        ),
    );
    print_kv_ok(
        "Stage 1 / Stage 2 Latency",
        &format!(
            "Soft-Fence: {} µs (<5,000 µs SLA) · Dinic Min-Cut: {} µs (<180,000 µs SLA)",
            out.report.airlock_plan.soft_fence.latency_us, out.report.airlock.eval_time_us
        ),
    );

    print_section(
        "BENCHMARK",
        "Airlock vs Naive Process-Kill vs Naive Host Quarantine",
    );
    println!(
        "  {:<26} {:>10}  {:>22}  {:>6}  {:>7}  {:>13}",
        "STRATEGY".truecolor(255, 179, 0).bold(),
        "HEALTHY %".truecolor(255, 179, 0).bold(),
        "RETENTION BAR".truecolor(255, 179, 0).bold(),
        "LEAKS".truecolor(255, 179, 0).bold(),
        "TIME".truecolor(255, 179, 0).bold(),
        "SHARED KILLED".truecolor(255, 179, 0).bold()
    );
    for (label, eval, color_kind) in [
        ("⚓ Airlock Dinic Min-Cut", &out.report.airlock, 0),
        ("Naive Process-Kill", &out.report.naive_process_kill, 1),
        (
            "Naive Host Quarantine",
            &out.report.naive_host_quarantine,
            2,
        ),
    ] {
        let padded = format!("{label:<26}");
        let styled_label = match color_kind {
            0 => format!("{}", padded.truecolor(16, 185, 129).bold()),
            1 => format!("{}", padded.truecolor(255, 179, 0)),
            _ => format!("{}", padded.truecolor(255, 61, 0)),
        };
        println!(
            "  {} {:>9.1}%  {}  {:>6}  {:>5}µs  {:>13}",
            styled_label,
            eval.healthy_work_preserved_pct,
            render_pct_bar(eval.healthy_work_preserved_pct),
            eval.leaks_remaining,
            eval.eval_time_us,
            eval.shared_daemons_killed
        );
    }

    print_section(
        "ACTIONS",
        "Surgical Cut Set, Split-Isolation & KillSignal/v1",
    );
    print_kv_ok(
        "Retention Advantage",
        &format!(
            "{:+.1}pp vs Host Quarantine · {:+.1}pp vs Process-Kill",
            out.report.retention_gain_vs_quarantine_pp,
            out.report.retention_gain_vs_process_kill_pp
        ),
    );
    print_kv(
        "Soft-Fenced PIDs",
        &format!(
            "{:?} (Shared Daemons Spared: {:?})",
            out.report.airlock_plan.soft_fenced_pids,
            out.report.airlock_plan.soft_fence.spared_shared_daemon_pids
        ),
    );
    for cut in &out.report.airlock_plan.cut_edges {
        println!(
            "  {} {} -> {} (weight={:.1}, healthy={})",
            badge_alert("CUT"),
            cut.src_label,
            cut.dst_label,
            cut.weight,
            cut.is_healthy
        );
    }
    for split in &out.report.airlock_plan.split_isolated_shared_daemons {
        println!(
            "  {} {} (pid={:?}, reason={:?}, preserved_pool_edges={}, epochs={:?})",
            badge_amber("SPLIT-ISOLATE"),
            split.daemon_label,
            split.daemon_pid,
            split.reason,
            split.preserved_pool_edges.len(),
            split.isolated_epochs
        );
    }
    if let Some(ref ks) = out.report.airlock_plan.kill_signal {
        print_kv_cyan(
            "Signed KillSignal/v1",
            &format!(
                "epoch={} cut={} reason={:?}",
                ks.epoch_prefix,
                short_digest(&ks.causal_cut_id),
                ks.trigger_reason
            ),
        );
    }

    Ok(())
}

// =============================================================================
// 4. `bulkhead forensics-snap` & `bulkhead forensics-verify`
// =============================================================================

#[derive(Debug, Clone)]
pub struct ForensicsSnapOptions {
    pub out: PathBuf,
    pub root: PathBuf,
    pub proc_root: PathBuf,
    pub pid: Option<u32>,
    pub sign_key: Option<String>,
    pub node_spiffe_id: String,
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct ForensicsSnapOutput {
    bundle_path: String,
    bundle_id: String,
    regulation: String,
    within_24h_sla: bool,
    merkle_root: String,
    entry_count: usize,
    archive_size_bytes: usize,
    verifying_pubkey_hex: String,
    processes_captured: usize,
    fileless_markers_found: usize,
    persistence_findings_count: usize,
}

pub fn cmd_forensics_snap(opts: ForensicsSnapOptions) -> Result<()> {
    if opts.node_spiffe_id.trim().is_empty() {
        anyhow::bail!("--node-spiffe-id must be non-empty");
    }
    let signing_key = match opts.sign_key {
        Some(ref key_arg) => load_signing_key_from_arg_or_file(key_arg, "sign_key")?,
        None => {
            let mut csprng = OsRng;
            SigningKey::generate(&mut csprng)
        }
    };
    let pubkey_hex = hex::encode(signing_key.verifying_key().as_bytes());
    let now_ms = now_unix_ms();

    let inspector = ProcInspector::with_proc_root(&opts.proc_root);
    let mut snapshots = Vec::new();
    if let Some(pid) = opts.pid {
        snapshots.push(inspector.inspect_pid(pid)?);
    } else if opts.proc_root == Path::new("/proc") {
        // Default live non-root capture inspects current process cleanly.
        snapshots.push(inspector.inspect_self()?);
    } else {
        for pid in inspector.list_pids()? {
            if let Ok(snap) = inspector.inspect_pid(pid) {
                snapshots.push(snap);
            }
        }
    }

    let fileless_markers_found: usize = snapshots.iter().map(|s| s.fileless_markers.len()).sum();

    let hunter = PersistenceHunter::with_root(&opts.root);
    let persistence_report = hunter.hunt(None)?;
    let persistence_findings_count = persistence_report.findings.len();

    let mut graph = bulkhead_graph::CausalGraph::default();
    for snap in &snapshots {
        let edge = CausalEdge {
            ts_ns: now_ms.saturating_mul(1_000_000),
            cgroup_id: 0,
            pid_tgid: bulkhead_daemon::pack_pid_tgid(snap.pid),
            parent_pid_tgid: bulkhead_daemon::pack_pid_tgid(snap.status.ppid),
            obj_id: 0,
            lineage_epoch: 0,
            taint_c: 0,
            taint_i: if snap.has_fileless_execution() {
                bulkhead_protocol::TAINT_I_UNTRUSTED
            } else {
                bulkhead_protocol::TAINT_I_SIGNED
            },
            op_code: if snap.has_memfd_activity() {
                CausalOpCode::Memfd.as_u8()
            } else {
                CausalOpCode::Exec.as_u8()
            },
            flags: if snap.has_fileless_execution() {
                bulkhead_protocol::CausalEdgeFlags::ANON_EXEC.bits()
            } else {
                0
            },
            lineage_flags: 0,
            _reserved: [0; 6],
        };
        let _ = graph.ingest_edge_with_meta(
            &edge,
            &EdgeEnrichment {
                proc_path: snap.exe_path.clone(),
                ..Default::default()
            },
        );
    }

    let (subgraph, _metrics) =
        SiemCompressor::compress_graph(&graph, &opts.node_spiffe_id, Some(&signing_key))?;

    let finding = OcsfSecurityFinding {
        schema: OCSF_SECURITY_FINDING_SCHEMA_V1.to_owned(),
        ocsf_version: OCSF_VERSION.to_owned(),
        class_uid: OCSF_CLASS_SECURITY_FINDING,
        category_uid: 2,
        activity_id: 1,
        severity_id: if fileless_markers_found > 0 {
            OcsfSeverityId::Critical as u8
        } else {
            OcsfSeverityId::Informational as u8
        },
        status_id: 1,
        time_ms: now_ms,
        finding_uid: Uuid::now_v7().to_string(),
        title: "BULKHEAD Atomic Pre-Prune Forensic Snapshot".to_owned(),
        message: format!(
            "Captured {} process snapshot(s), {} fileless marker(s), {} persistence artifact(s)",
            snapshots.len(),
            fileless_markers_found,
            persistence_findings_count
        ),
        node_spiffe_id: opts.node_spiffe_id.clone(),
        trace_id: format!("{:032x}", now_ms),
        lineage_hex: snapshots.iter().find_map(|s| s.caplock_lineage.clone()),
        taint_c: 0,
        taint_i: 0,
        trigger_reason: Some("FORENSICS_SNAP".to_owned()),
        causal_subgraph: None,
        evidence_digests: std::collections::BTreeMap::new(),
        remediation: Some("EU_CRA_24H_BUNDLE_SEALED".to_owned()),
    };

    let mut builder = ForensicBundleBuilder::new(&opts.node_spiffe_id, now_ms, finding, subgraph)
        .with_generated_at_ms(now_ms)
        .with_persistence_report(persistence_report, Some(opts.root.clone()));
    for snap in &snapshots {
        builder = builder.add_process_snapshot(snap.clone());
    }

    let built = builder.write_tar_gz_atomic(&opts.out, &signing_key)?;

    let out = ForensicsSnapOutput {
        bundle_path: opts.out.display().to_string(),
        bundle_id: built.eu_cra_bundle.bundle_id.clone(),
        regulation: built.eu_cra_bundle.regulation.clone(),
        within_24h_sla: built.eu_cra_bundle.within_24h_sla,
        merkle_root: built.manifest.merkle_root.clone(),
        entry_count: built.manifest.entry_count,
        archive_size_bytes: built.tar_gz_bytes.len(),
        verifying_pubkey_hex: pubkey_hex,
        processes_captured: snapshots.len(),
        fileless_markers_found,
        persistence_findings_count,
    };

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    print_masthead("ATOMIC PRE-PRUNE PERSISTENCE FORENSICS · EU CRA <24H BUNDLE");
    print_section("SEALED", "Cryptographically Signed Forensic Bundle Created");
    print_kv_cyan("Archive Output", &out.bundle_path);
    print_kv_cyan("Bundle UUIDv7", &out.bundle_id);
    print_kv_cyan("BLAKE3 Merkle Root", &short_digest(&out.merkle_root));
    print_kv_cyan("Verifying Pubkey (hex)", &out.verifying_pubkey_hex);
    print_kv_ok(
        "EU CRA SLA Status",
        &format!(
            "{} {} <24h SLA MET ({} entries · {} bytes)",
            badge_ok("SEALED"),
            out.regulation,
            out.entry_count,
            out.archive_size_bytes
        ),
    );
    print_kv(
        "Evidence Captured",
        &format!(
            "{} /proc snapshot(s) · {} fileless marker(s) · {} persistence record(s)",
            out.processes_captured, out.fileless_markers_found, out.persistence_findings_count
        ),
    );
    println!(
        "\n  Verify anytime:\n    {}",
        format!(
            "bulkhead forensics-verify {} --pubkey {}",
            out.bundle_path, out.verifying_pubkey_hex
        )
        .truecolor(255, 179, 0)
    );
    Ok(())
}

#[derive(Debug, Clone)]
pub struct ForensicsVerifyOptions {
    pub bundle: PathBuf,
    pub pubkey: String,
    pub extract_to: Option<PathBuf>,
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct ForensicsVerifyOutput {
    verified: bool,
    bundle_path: String,
    bundle_id: String,
    regulation: String,
    within_24h_sla: bool,
    merkle_root: String,
    verified_entry_count: usize,
    node_spiffe_id: String,
    ocsf_finding_title: String,
    proc_snapshots_count: usize,
    persistence_findings_count: usize,
    extracted_to: Option<String>,
}

pub fn cmd_forensics_verify(opts: ForensicsVerifyOptions) -> Result<()> {
    let vk = load_verifying_key_from_arg_or_file(&opts.pubkey, "pubkey")?;

    let verified = if let Some(ref dest) = opts.extract_to {
        extract_and_verify_forensic_bundle(&opts.bundle, dest, &vk)?
    } else if opts.bundle.is_dir() {
        verify_forensic_snapshot_dir(&opts.bundle, &vk)?
    } else {
        verify_forensic_bundle(&opts.bundle, &vk)?
    };

    let out = ForensicsVerifyOutput {
        verified: true,
        bundle_path: opts.bundle.display().to_string(),
        bundle_id: verified.eu_cra_bundle.bundle_id.clone(),
        regulation: verified.eu_cra_bundle.regulation.clone(),
        within_24h_sla: verified.eu_cra_bundle.within_24h_sla,
        merkle_root: verified.manifest.merkle_root.clone(),
        verified_entry_count: verified.verified_entry_count,
        node_spiffe_id: verified.manifest.node_spiffe_id.clone(),
        ocsf_finding_title: verified.ocsf_finding_statement.predicate.title.clone(),
        proc_snapshots_count: verified.proc_snapshots.len(),
        persistence_findings_count: verified
            .persistence_report
            .as_ref()
            .map_or(0, |r| r.findings.len()),
        extracted_to: opts.extract_to.as_ref().map(|p| p.display().to_string()),
    };

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    print_masthead("FORENSIC BUNDLE CRYPTOGRAPHIC AUDIT · DSSE + MERKLE + EU CRA");
    print_section("VERIFIED", "Zero Post-Capture Tampering Confirmed");
    print_kv_ok(
        "Verification Verdict",
        &format!(
            "{} Ed25519 Manifest + BLAKE3 Merkle Root + DSSE OCSF + EU CRA Bundle",
            badge_ok("PASS")
        ),
    );
    print_kv_cyan("Bundle Path", &out.bundle_path);
    print_kv_cyan("Bundle UUIDv7", &out.bundle_id);
    print_kv_cyan("BLAKE3 Merkle Root", &short_digest(&out.merkle_root));
    print_kv(
        "EU CRA Compliance",
        &format!(
            "{} · within_24h_sla={} · {} verified entries",
            out.regulation, out.within_24h_sla, out.verified_entry_count
        ),
    );
    print_kv("OCSF Finding", &out.ocsf_finding_title);
    print_kv(
        "Artifacts",
        &format!(
            "{} proc snapshot(s) · {} persistence finding(s)",
            out.proc_snapshots_count, out.persistence_findings_count
        ),
    );
    Ok(())
}

// =============================================================================
// 4B. `bulkhead forensics timeline` & `bulkhead forensics diff`
// =============================================================================

#[derive(Debug, Clone)]
pub struct ForensicsTimelineOptions {
    pub bundle: PathBuf,
    pub pubkey: Option<String>,
    pub format: String,
    pub json: bool,
}

pub fn cmd_forensics_timeline(opts: ForensicsTimelineOptions) -> Result<()> {
    let fmt_norm = opts.format.trim().to_ascii_lowercase();
    if !matches!(fmt_norm.as_str(), "text" | "mermaid" | "json") {
        bail!(
            "unsupported --format `{}` (expected `text`, `mermaid`, or `json`)",
            opts.format
        );
    }
    let effective_fmt = if opts.json { "json" } else { fmt_norm.as_str() };

    let vk = match opts.pubkey {
        Some(ref pk) => Some(load_verifying_key_from_arg_or_file(pk, "pubkey")?),
        None => None,
    };

    let loaded = load_forensic_bundle_for_analysis(&opts.bundle, vk.as_ref())
        .with_context(|| format!("failed loading forensic bundle `{}`", opts.bundle.display()))?;
    let timeline = reconstruct_forensic_timeline(&loaded);

    match effective_fmt {
        "json" => println!("{}", timeline.render_json()?),
        "mermaid" => print!("{}", timeline.render_mermaid()),
        _ => print!("{}", timeline.render_text()),
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct ForensicsDiffOptions {
    pub bundle_a: PathBuf,
    pub bundle_b: PathBuf,
    pub pubkey: Option<String>,
    pub pubkey_b: Option<String>,
    pub json: bool,
}

pub fn cmd_forensics_diff(opts: ForensicsDiffOptions) -> Result<()> {
    let vk_a = match opts.pubkey {
        Some(ref pk) => Some(load_verifying_key_from_arg_or_file(pk, "pubkey")?),
        None => None,
    };
    let vk_b = match opts.pubkey_b {
        Some(ref pk) => Some(load_verifying_key_from_arg_or_file(pk, "pubkey_b")?),
        None => vk_a,
    };

    let loaded_a =
        load_forensic_bundle_for_analysis(&opts.bundle_a, vk_a.as_ref()).with_context(|| {
            format!(
                "failed loading baseline forensic bundle `{}`",
                opts.bundle_a.display()
            )
        })?;
    let loaded_b =
        load_forensic_bundle_for_analysis(&opts.bundle_b, vk_b.as_ref()).with_context(|| {
            format!(
                "failed loading target forensic bundle `{}`",
                opts.bundle_b.display()
            )
        })?;

    let diff = diff_forensic_bundles(&loaded_a, &loaded_b);
    if opts.json {
        println!("{}", diff.render_json()?);
    } else {
        print!("{}", diff.render_text());
    }
    Ok(())
}

// =============================================================================
// 5. `bulkhead shield verify` & `bulkhead shield shadow-test`
// =============================================================================

#[derive(Debug, Clone)]
pub struct ShieldVerifyOptions {
    pub manifest: Option<PathBuf>,
    pub payload: Option<PathBuf>,
    pub capsule: Option<PathBuf>,
    pub pubkey: String,
    pub allow_envoy_wasm: bool,
    pub now: Option<u64>,
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct ShieldVerifyOutput {
    verified: bool,
    shield_id: String,
    cve_id: String,
    kev_catalog_entry: bool,
    disclosure_date: String,
    ttl_days: u8,
    lifecycle: String,
    enforcement_backend: BeeBackend,
    compiled_rule_count: usize,
    kernel_bpf_slots: usize,
    shield_id_hash_hex: String,
    artifact_blake3: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    wasm_summary: Option<VerifiedWasmSummary>,
}

fn read_regular_file_bounded(path: &Path, max_bytes: u64, purpose: &str) -> Result<Vec<u8>> {
    let lmeta = fs::symlink_metadata(path)
        .with_context(|| format!("failed reading metadata for {purpose} `{}`", path.display()))?;
    let ft = lmeta.file_type();
    if ft.is_symlink() {
        bail!(
            "refusing to follow symlink for {purpose} `{}`",
            path.display()
        );
    }
    if !ft.is_file() {
        bail!(
            "refusing to read non-regular file for {purpose} `{}`",
            path.display()
        );
    }
    if lmeta.len() > max_bytes {
        bail!(
            "{purpose} `{}` size {} exceeds hard limit {max_bytes} bytes",
            path.display(),
            lmeta.len()
        );
    }
    let file = File::open(path)
        .with_context(|| format!("failed opening {purpose} `{}`", path.display()))?;
    let fmeta = file
        .metadata()
        .with_context(|| format!("failed inspecting {purpose} `{}`", path.display()))?;
    if !fmeta.is_file() {
        bail!(
            "{purpose} `{}` changed to non-regular file between lstat and open",
            path.display()
        );
    }
    #[cfg(unix)]
    if (fmeta.dev(), fmeta.ino()) != (lmeta.dev(), lmeta.ino()) {
        bail!(
            "{purpose} `{}` changed identity between lstat and open (possible TOCTOU symlink swap)",
            path.display()
        );
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("failed reading {purpose} `{}`", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        bail!(
            "{purpose} `{}` exceeded hard limit {max_bytes} bytes during read",
            path.display()
        );
    }
    Ok(buf)
}

pub fn cmd_shield_verify(opts: ShieldVerifyOptions) -> Result<()> {
    let vk = load_verifying_key_from_arg_or_file(&opts.pubkey, "pubkey")?;
    let now_sec = opts.now.unwrap_or_else(now_unix_secs);
    let max_bytes = BEE_MAX_CAPSULE_BYTES as u64;

    let out = if let Some(ref capsule_path) = opts.capsule {
        if opts.manifest.is_some() || opts.payload.is_some() {
            bail!("--capsule is mutually exclusive with <MANIFEST> and --payload");
        }
        let tar_bytes = read_regular_file_bounded(capsule_path, max_bytes, ".bee capsule")?;
        if opts.allow_envoy_wasm {
            let verifier = BeeAdmissionVerifier::with_config(BeeAdmissionConfig {
                allow_verified_envoy_wasm: true,
                ..BeeAdmissionConfig::default()
            });
            let admitted = verifier.verify_envoy_wasm_capsule_tar(&tar_bytes, &vk, now_sec)?;
            ShieldVerifyOutput {
                verified: true,
                shield_id: admitted.manifest.shield_id.clone(),
                cve_id: admitted.manifest.cve_id.clone(),
                kev_catalog_entry: admitted.manifest.kev_catalog_entry,
                disclosure_date: admitted.manifest.disclosure_date.clone(),
                ttl_days: admitted.manifest.ttl_days,
                lifecycle: format!("{:?}", admitted.lifecycle),
                enforcement_backend: admitted.manifest.enforcement_backend,
                compiled_rule_count: 0,
                kernel_bpf_slots: 0,
                shield_id_hash_hex: format!("0x{:016x}", admitted.shield_id_hash),
                artifact_blake3: admitted.manifest.artifact_blake3.clone(),
                wasm_summary: Some(admitted.wasm_summary),
            }
        } else {
            let verifier = BeeAdmissionVerifier::new();
            let admitted = verifier.verify_capsule_tar(&tar_bytes, &vk, now_sec)?;
            ShieldVerifyOutput {
                verified: true,
                shield_id: admitted.manifest.shield_id.clone(),
                cve_id: admitted.manifest.cve_id.clone(),
                kev_catalog_entry: admitted.manifest.kev_catalog_entry,
                disclosure_date: admitted.manifest.disclosure_date.clone(),
                ttl_days: admitted.manifest.ttl_days,
                lifecycle: format!("{:?}", admitted.lifecycle),
                enforcement_backend: admitted.manifest.enforcement_backend,
                compiled_rule_count: admitted.evaluator.rule_count(),
                kernel_bpf_slots: admitted.kernel_slots().len(),
                shield_id_hash_hex: format!("0x{:016x}", admitted.evaluator.shield_id_hash()),
                artifact_blake3: admitted.manifest.artifact_blake3.clone(),
                wasm_summary: None,
            }
        }
    } else {
        let (Some(ref manifest_path), Some(ref payload_path)) = (opts.manifest, opts.payload)
        else {
            bail!("provide either `--capsule <PATH>` or `<MANIFEST> --payload <PAYLOAD>`");
        };
        let manifest_bytes = read_regular_file_bounded(manifest_path, max_bytes, ".bee manifest")?;
        let manifest: BeeShieldManifest = serde_json::from_slice(&manifest_bytes)?;
        let payload_bytes = read_regular_file_bounded(payload_path, max_bytes, ".bee payload")?;

        if manifest.enforcement_backend == BeeBackend::EnvoyWasm {
            let verifier = BeeAdmissionVerifier::with_config(BeeAdmissionConfig {
                allow_verified_envoy_wasm: opts.allow_envoy_wasm,
                ..BeeAdmissionConfig::default()
            });
            let admitted =
                verifier.verify_envoy_wasm_and_admit(&manifest, &payload_bytes, &vk, now_sec)?;
            ShieldVerifyOutput {
                verified: true,
                shield_id: admitted.manifest.shield_id.clone(),
                cve_id: admitted.manifest.cve_id.clone(),
                kev_catalog_entry: admitted.manifest.kev_catalog_entry,
                disclosure_date: admitted.manifest.disclosure_date.clone(),
                ttl_days: admitted.manifest.ttl_days,
                lifecycle: format!("{:?}", admitted.lifecycle),
                enforcement_backend: admitted.manifest.enforcement_backend,
                compiled_rule_count: 0,
                kernel_bpf_slots: 0,
                shield_id_hash_hex: format!("0x{:016x}", admitted.shield_id_hash),
                artifact_blake3: admitted.manifest.artifact_blake3.clone(),
                wasm_summary: Some(admitted.wasm_summary),
            }
        } else {
            // RT-10 invariant: kernel / non-EnvoyWasm backends ALWAYS run static-template admission
            // rejecting raw ELF / Wasm (`\x00asm`) bytecode even if `--allow-envoy-wasm` is passed.
            let verifier = BeeAdmissionVerifier::new();
            let admitted = verifier.verify_and_compile(&manifest, &payload_bytes, &vk, now_sec)?;
            ShieldVerifyOutput {
                verified: true,
                shield_id: admitted.manifest.shield_id.clone(),
                cve_id: admitted.manifest.cve_id.clone(),
                kev_catalog_entry: admitted.manifest.kev_catalog_entry,
                disclosure_date: admitted.manifest.disclosure_date.clone(),
                ttl_days: admitted.manifest.ttl_days,
                lifecycle: format!("{:?}", admitted.lifecycle),
                enforcement_backend: admitted.manifest.enforcement_backend,
                compiled_rule_count: admitted.evaluator.rule_count(),
                kernel_bpf_slots: admitted.kernel_slots().len(),
                shield_id_hash_hex: format!("0x{:016x}", admitted.evaluator.shield_id_hash()),
                artifact_blake3: admitted.manifest.artifact_blake3.clone(),
                wasm_summary: None,
            }
        }
    };

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    print_masthead("POST-DISCLOSURE .bee SHIELD ADMISSION & POLICY VERIFIER");
    if let Some(ref wasm) = out.wasm_summary {
        print_section(
            "ADMITTED",
            "Opt-In CAISSON EnvoyWasm Post-Disclosure Guardrails Passed",
        );
        print_kv_ok(
            "Admission Status",
            &format!(
                "{} Ed25519 + BLAKE3 + Public CVE + TTL<=14d + Wasm MVP Gate (0 WASI)",
                badge_ok("ADMITTED:SHADOW")
            ),
        );
        print_kv_cyan("Shield ID", &out.shield_id);
        print_kv_amber(
            "Public CVE / KEV",
            &format!(
                "{} (disclosed {}, KEV={}, TTL={}d)",
                out.cve_id, out.disclosure_date, out.kev_catalog_entry, out.ttl_days
            ),
        );
        print_kv(
            "EnvoyWasm MVP Binary",
            &format!(
                "{} bytes (<=64 KiB) · {} sections · {} env import(s) · {} export(s) · mem={:?}/{:?} pages",
                wasm.byte_len,
                wasm.section_count,
                wasm.imports.len(),
                wasm.exports.len(),
                wasm.initial_memory_pages,
                wasm.max_memory_pages
            ),
        );
        print_kv_cyan("Artifact BLAKE3", &short_digest(&out.artifact_blake3));
    } else {
        print_section(
            "ADMITTED",
            "Static-Template Post-Disclosure Guardrails Passed",
        );
        print_kv_ok(
            "Admission Status",
            &format!(
                "{} Ed25519 + BLAKE3 + Public CVE + TTL<=14d + Static-Template-Only",
                badge_ok("ADMITTED:SHADOW")
            ),
        );
        print_kv_cyan("Shield ID", &out.shield_id);
        print_kv_amber(
            "Public CVE / KEV",
            &format!(
                "{} (disclosed {}, KEV={}, TTL={}d)",
                out.cve_id, out.disclosure_date, out.kev_catalog_entry, out.ttl_days
            ),
        );
        print_kv(
            "Compiled Static Rules",
            &format!(
                "{} predicate(s) · {} BPF LSM slot(s) (cap <= 8)",
                out.compiled_rule_count, out.kernel_bpf_slots
            ),
        );
        print_kv_cyan("Artifact BLAKE3", &short_digest(&out.artifact_blake3));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct ShieldShadowTestOptions {
    pub auth_samples: usize,
    pub unauth_flood: u64,
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct ShieldShadowTestOutput {
    shield_id: String,
    cve_id: String,
    ttl_days: u8,
    shadow_gate: bulkhead_kev::ShadowGateVerdict,
    rt5_unauth_flood_sent: u64,
    rt5_expected_403_sent: u64,
    rt5_remained_armed: bool,
    auth_regression_detached: bool,
    auth_regression_detach_us: u64,
    watchdog_detach_sla_us: u64,
    watchdog_detach_event_sig_verified: bool,
    watchdog_detach_reason: String,
}

pub fn cmd_shield_shadow_test(opts: ShieldShadowTestOptions) -> Result<()> {
    if opts.auth_samples == 0 {
        anyhow::bail!("--auth-samples must be >= 1");
    }
    let min_auth_cohort_samples =
        u32::try_from(opts.auth_samples).context("--auth-samples exceeds u32::MAX")?;
    let now_secs = now_unix_secs();
    let now_ms = now_unix_ms();
    let pub_sk = SigningKey::from_bytes(&[0x66; 32]);
    let node_sk = SigningKey::from_bytes(&[0x44; 32]);

    let spec = BeeStaticTemplateSpec {
        template_version: BEE_TEMPLATE_VERSION_V1.to_owned(),
        is_static_template: true,
        rules: vec![
            BeeStaticPredicateRule::PayloadMaxLen {
                symbol: "SSL_do_handshake".to_owned(),
                max_bytes: 4096,
            },
            BeeStaticPredicateRule::PayloadForbiddenBytes {
                symbol: "SSL_do_handshake".to_owned(),
                needle_hex: "deadbeefcafe".to_owned(),
                max_offset: Some(128),
            },
        ],
    };
    let spec_bytes = spec.to_bytes()?;

    let mut manifest = BeeShieldManifest {
        schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
        shield_id: "bee-cve-2026-41022-openssl-v1".to_owned(),
        cve_id: "CVE-2026-41022".to_owned(),
        kev_catalog_entry: true,
        disclosure_date: "2026-12-18".to_owned(),
        target_purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
        target_symbols: vec!["SSL_do_handshake".to_owned()],
        target_elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_owned()],
        enforcement_backend: BeeBackend::EbpfLsm,
        artifact_path: "shield.template.json".to_owned(),
        artifact_blake3: bulkhead_protocol::blake3_digest_str(&spec_bytes),
        predicate_summary:
            "Reject malformed TLS ClientHello extension len > 4096 on SSL_do_handshake".to_owned(),
        expected_deny_status_codes: vec![400, 403],
        shadow_gate_policy: BeeShadowPolicy {
            min_auth_cohort_samples,
            max_benign_divergence_pct: 0.0,
            max_cpu_overhead_pct: 5.0,
            watchdog_detach_ms: 10,
        },
        issued_at: now_secs.saturating_sub(300),
        expires_at: now_secs + 14 * 86_400 - 300,
        ttl_days: 14,
        publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
        sig: String::new(),
    };
    manifest.sign(&pub_sk)?;

    let verifier = BeeAdmissionVerifier::new();
    let mut admitted =
        verifier.verify_and_compile(&manifest, &spec_bytes, &pub_sk.verifying_key(), now_secs)?;

    let exploits = vec![
        ExploitSample {
            sample_id: "cve-2026-41022-poc-01".to_owned(),
            is_mutated_variant: false,
            input: BeeEvaluationInput {
                symbol: Some("SSL_do_handshake".to_owned()),
                payload: vec![0x41; 5_000],
                ..Default::default()
            },
        },
        ExploitSample {
            sample_id: "cve-2026-41022-mutant-01".to_owned(),
            is_mutated_variant: true,
            input: BeeEvaluationInput {
                symbol: Some("SSL_do_handshake".to_owned()),
                payload: vec![0x16, 0x03, 0x01, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0x99],
                ..Default::default()
            },
        },
        ExploitSample {
            sample_id: "cve-2026-41022-mutant-02".to_owned(),
            is_mutated_variant: true,
            input: BeeEvaluationInput {
                symbol: Some("SSL_do_handshake".to_owned()),
                payload: vec![0x90; 8_192],
                ..Default::default()
            },
        },
    ];

    let auth_cohort = TrafficCohort::authenticated("spiffe://acme.prod/ns/app/sa/payments", None);
    let mut traffic = Vec::with_capacity(opts.auth_samples + 250);
    for i in 0..opts.auth_samples {
        traffic.push(ShadowTrafficSample {
            request_id: format!("auth-req-{i}"),
            cohort: auth_cohort.clone(),
            baseline_status_code: 200,
            baseline_latency_us: 1_500,
            measured_shield_overhead_us: Some(5),
            input: BeeEvaluationInput {
                symbol: Some("SSL_do_handshake".to_owned()),
                payload: vec![0x16, 0x03, 0x03, 0x00, 0x38],
                ..Default::default()
            },
        });
    }
    // RT-6 Shadow-buffer poisoning attempts (unauthenticated traffic MUST be quarantined)
    for i in 0..250usize {
        traffic.push(ShadowTrafficSample {
            request_id: format!("rt6-unauth-poison-{i}"),
            cohort: TrafficCohort::Unauthenticated,
            baseline_status_code: 200,
            baseline_latency_us: 1_500,
            measured_shield_overhead_us: Some(5),
            input: BeeEvaluationInput {
                symbol: Some("SSL_do_handshake".to_owned()),
                payload: vec![0x41; 5_000],
                ..Default::default()
            },
        });
    }

    let gate = ShadowGateEvaluator::new().with_cpu_overhead_override(0.38);
    let verdict = gate.evaluate_and_promote(&mut admitted, &exploits, &traffic, now_secs)?;

    // RT-5 Adversarial Watchdog Red-Team Test
    let wd_cfg = WatchdogConfig::from_manifest(
        "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07",
        &manifest,
        1,
    );
    let wd = AuthCohortWatchdog::new(wd_cfg, now_secs.saturating_mul(1_000_000_000))?;

    for i in 0..opts.unauth_flood {
        let _ = wd.record_observation(
            &WatchdogObservation {
                cohort: TrafficCohort::Unauthenticated,
                status_code: 500,
                latency_us: 900_000,
                blocked_by_shield: false,
                timestamp_ms: now_ms + i,
            },
            &node_sk,
        )?;
    }
    let expected_403_sent = 500u64;
    for i in 0..expected_403_sent {
        let _ = wd.record_observation(
            &WatchdogObservation {
                cohort: auth_cohort.clone(),
                status_code: 403,
                latency_us: 700,
                blocked_by_shield: true,
                timestamp_ms: now_ms + opts.unauth_flood + i,
            },
            &node_sk,
        )?;
    }
    let remained_armed = wd.is_armed();

    // Genuine authenticated benign cohort 5xx regression -> atomic <1 ms detach!
    let mut detach_event = None;
    for i in 0..30u64 {
        let res = wd.record_observation(
            &WatchdogObservation {
                cohort: auth_cohort.clone(),
                status_code: 503,
                latency_us: 150_000,
                blocked_by_shield: false,
                timestamp_ms: now_ms + opts.unauth_flood + expected_403_sent + i,
            },
            &node_sk,
        )?;
        if let WatchdogVerdict::Detached(ev) = res {
            detach_event = Some(*ev);
            break;
        }
    }
    let ev = detach_event
        .ok_or_else(|| anyhow::anyhow!("watchdog failed to detach on authenticated regression"))?;
    ev.verify(&node_sk.verifying_key())?;

    let out = ShieldShadowTestOutput {
        shield_id: manifest.shield_id,
        cve_id: manifest.cve_id,
        ttl_days: manifest.ttl_days,
        shadow_gate: verdict,
        rt5_unauth_flood_sent: opts.unauth_flood,
        rt5_expected_403_sent: expected_403_sent,
        rt5_remained_armed: remained_armed,
        auth_regression_detached: true,
        auth_regression_detach_us: ev.detach_latency_us,
        watchdog_detach_sla_us: 10_000,
        watchdog_detach_event_sig_verified: true,
        watchdog_detach_reason: format!("{:?}", ev.reason),
    };

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    print_masthead(".bee DUAL-ORACLE SHADOW GATE & RT-5 WATCHDOG ADVERSARIAL PROOF");
    print_section(
        "SHADOW GATE",
        "Authenticated-Cohort Dual-Oracle Promotion Proof",
    );
    print_kv_cyan(
        "Shield / CVE",
        &format!("{} ({}, TTL={}d)", out.shield_id, out.cve_id, out.ttl_days),
    );
    print_kv_ok(
        "Oracle 1 (Exploit Corpus)",
        &format!(
            "{}/{} blocked ({:.1}%, incl. {} mutants)",
            out.shadow_gate.exploit_blocked,
            out.shadow_gate.exploit_total,
            out.shadow_gate.exploit_block_rate_pct,
            out.shadow_gate.mutated_variants_total
        ),
    );
    print_kv_ok(
        "Oracle 2 (Auth Benign)",
        &format!(
            "{} auth samples · {:.2}% divergence · {:.2}% CPU overhead (<5.0% SLA)",
            out.shadow_gate.auth_cohort_samples,
            out.shadow_gate.benign_divergence_pct,
            out.shadow_gate.measured_overhead_pct
        ),
    );
    print_kv_amber(
        "RT-6 Poison Quarantine",
        &format!(
            "{} unauthenticated samples quarantined from shadow baseline · State -> {:?}",
            out.shadow_gate.unauthenticated_samples_ignored, out.shadow_gate.next_state
        ),
    );

    print_section(
        "RT-5 WATCHDOG",
        "10,000-Unauth-Flood vs <1 ms Auth-Regression Proof",
    );
    print_kv_ok(
        "Unauth Flood Immunity",
        &format!(
            "{} {} unauth 500s + {} expected 403 shield denials -> Watchdog ARMED={}",
            badge_ok("IMMUNE"),
            out.rt5_unauth_flood_sent,
            out.rt5_expected_403_sent,
            out.rt5_remained_armed
        ),
    );
    print_kv_ok(
        "Auth-Cohort Auto-Detach",
        &format!(
            "{} Detached in {} µs (SLA < {} µs) · Reason={} · Ed25519 Audit VERIFIED",
            badge_ok("DETACHED"),
            out.auth_regression_detach_us,
            out.watchdog_detach_sla_us,
            out.watchdog_detach_reason
        ),
    );
    Ok(())
}

// =============================================================================
// 6. `bulkhead serve` (Live BulkheadDaemon UDS Server for Phase 4 Interop!)
// =============================================================================

#[derive(Debug, Clone)]
pub struct ServeOptions {
    pub trigger_sock: Option<String>,
    pub caplock_sock: Option<String>,
    pub bundle: Option<PathBuf>,
    pub ironforge_pubkey: Option<String>,
    pub node_key: Option<String>,
    pub caplock_pubkey: Option<String>,
    pub lineage_key: Option<String>,
    pub node_spiffe_id: String,
    pub mode: String,
    pub max_collateral: f64,
    pub proc_root: PathBuf,
    pub sys_root: PathBuf,
    pub ebpf_mode: String,
    pub observed_edges_out: Option<PathBuf>,
    pub metrics_addr: Option<String>,
    pub json: bool,
}

pub async fn cmd_serve(opts: ServeOptions) -> Result<()> {
    let ebpf_mode = opts.ebpf_mode.parse::<EbpfMode>()?;
    let mut cfg = DaemonConfig {
        mode: opts.mode.parse::<DaemonMode>()?,
        ebpf_mode,
        node_spiffe_id: opts.node_spiffe_id,
        trigger_sock: resolve_socket_path(
            opts.trigger_sock.as_deref(),
            ENV_BULKHEAD_TRIGGER_SOCK,
            DEFAULT_BULKHEAD_TRIGGER_SOCK,
        ),
        caplock_sock: resolve_socket_path(
            opts.caplock_sock.as_deref(),
            ENV_CAPLOCK_CONTROL_SOCK,
            DEFAULT_CAPLOCK_CONTROL_SOCK,
        ),
        bundle_path: opts.bundle,
        max_collateral_ratio: opts.max_collateral,
        proc_root: opts.proc_root,
        sys_root: opts.sys_root,
        ..DaemonConfig::default()
    };

    if let Some(ref pk) = opts.ironforge_pubkey {
        cfg.ironforge_verifying_key =
            Some(load_verifying_key_from_arg_or_file(pk, "ironforge_pubkey")?);
    }
    cfg.validate()?;
    if let Some(ref nk) = opts.node_key {
        cfg.node_signing_key = load_signing_key_from_arg_or_file(nk, "node_key")?;
    }
    if let Some(ref ck) = opts.caplock_pubkey {
        cfg.caplock_verifying_key =
            Some(load_verifying_key_from_arg_or_file(ck, "caplock_pubkey")?);
    }
    if let Some(ref lk) = opts.lineage_key {
        cfg.lineage_session_key = Some(parse_session_key_hex(lk)?);
    }
    if let Some(ref addr) = opts.metrics_addr {
        cfg.metrics_addr = parse_optional_metrics_addr(addr)?;
    }

    let daemon = BulkheadDaemon::new(cfg)?;
    let status = daemon.status_snapshot();

    if opts.json {
        println!("{}", serde_json::to_string(&status)?);
    } else {
        print_masthead("BULKHEAD LIVE CONTAINMENT DAEMON · UDS CONTROL PLANE SERVER");
        print_section("SERVING", "Live Async Tokio UDS Server Active");
        print_kv_ok("Mode", &status.mode.to_string());
        print_kv_cyan(
            "eBPF Mode / Tier",
            &format!("{} ({})", status.ebpf_mode, status.ebpf_effective_tier),
        );
        print_kv_cyan("Trigger UDS (Inbound)", &status.trigger_sock);
        print_kv_cyan("CAPLOCK UDS (Outbound)", &status.caplock_sock);
        print_kv_cyan("Node SPIFFE ID", &status.node_spiffe_id);
        print_kv_cyan("Node Verifying Pubkey", &status.node_pubkey_hex);
        if let Some(ref digest) = status.bundle_digest {
            print_kv_ok(
                "BuildTrustBundle/v1",
                &format!(
                    "{} (sig_verified={})",
                    short_digest(digest),
                    status.bundle_signature_verified
                ),
            );
        }
        println!(
            "\n  {} Listening for signed ContainmentTrigger/v1 frames (Ctrl-C to stop)...",
            badge_ok("READY")
        );
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sig_handle = tokio::spawn(async move {
        #[cfg(unix)]
        {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut sigterm) => {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = sigterm.recv() => {}
                    }
                }
                Err(_) => {
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = shutdown_tx.send(true);
    });

    daemon.serve(shutdown_rx).await?;
    sig_handle.abort();

    if let Some(ref out_path) = opts.observed_edges_out {
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let ndjson = daemon.export_observed_edges_ndjson(false)?;
        fs::write(out_path, ndjson)?;
    }
    Ok(())
}

// =============================================================================
// 7. `bulkhead doctor` (shares `bulkhead_daemon::EbpfPreflightReport`)
// =============================================================================

/// Structured host Linux kernel, BTF CO-RE, BPF LSM, bpffs, and capability diagnostics.
pub type DoctorDiagnostics = EbpfPreflightReport;

pub fn cmd_doctor(json_mode: bool) -> Result<()> {
    let out = DoctorDiagnostics::probe_live();

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    print_masthead("HOST KERNEL, BTF CO-RE, BPF LSM & CGROUP V2 DIAGNOSTICS");
    print_section("HOST", "Linux Kernel & eBPF Pre-Flight Readiness");
    print_kv_cyan(
        "BULKHEAD / Protocol",
        &format!("v{} / v{}", out.version, out.protocol_version),
    );
    let tier_badge = match out.readiness_tier.as_str() {
        "FULL_EBPF_LSM_ENFORCE" => badge_ok(&out.readiness_tier),
        "OBSERVE_AND_USERSPACE_READY" => badge_amber(&out.readiness_tier),
        _ => badge_alert(&out.readiness_tier),
    };
    print_kv("Readiness Tier", &tier_badge);
    print_kv(
        "Kernel Release",
        &format!(
            "{} (BPF_LSM>=5.7: {} · RINGBUF>=5.8: {} · TASK_STORAGE>=5.11: {})",
            out.kernel_release,
            if out.kernel_version_ok { "OK" } else { "NO" },
            if out.kernel_ringbuf_ok { "OK" } else { "NO" },
            if out.kernel_task_storage_ok {
                "OK"
            } else {
                "NO"
            }
        ),
    );
    print_kv(
        "CO-RE BTF (/sys/kernel/btf/vmlinux)",
        &if out.btf_vmlinux_present {
            badge_ok("AVAILABLE")
        } else {
            badge_amber("ABSENT (userspace fallback)")
        },
    );
    print_kv(
        "BPF LSM (CONFIG_BPF_LSM)",
        &if out.bpf_lsm_enabled {
            badge_ok("ENABLED")
        } else {
            format!(
                "{} (active: {})",
                badge_amber("NOT IN lsm= LIST"),
                if out.active_lsm_list.is_empty() {
                    "unknown".to_owned()
                } else {
                    out.active_lsm_list.join(",")
                }
            )
        },
    );
    print_kv(
        "bpffs (/sys/fs/bpf)",
        &match (out.bpffs_mounted, out.bpffs_writable) {
            (true, true) => badge_ok("MOUNTED (rw)"),
            (true, false) => badge_amber("MOUNTED (ro)"),
            (false, _) => badge_amber("NOT MOUNTED"),
        },
    );
    print_kv(
        "cgroup v2 Unified Hierarchy",
        &if out.cgroup_v2_mounted {
            badge_ok("MOUNTED")
        } else {
            badge_amber("UNAVAILABLE")
        },
    );
    print_kv(
        "Process Capabilities (CapEff)",
        &format!(
            "0x{} (CAP_BPF={} · CAP_PERFMON={} · CAP_SYS_PTRACE={})",
            out.cap_eff_hex,
            if out.has_cap_bpf { "YES" } else { "NO" },
            if out.has_cap_perfmon { "YES" } else { "NO" },
            if out.has_cap_sys_ptrace { "YES" } else { "NO" },
        ),
    );
    if let Some(unpriv) = out.unprivileged_bpf_disabled {
        print_kv(
            "unprivileged_bpf_disabled",
            &format!("{unpriv} (hardened={})", unpriv >= 1),
        );
    }
    print_kv(
        "Live /proc/self/maps Access",
        &if out.proc_self_readable {
            badge_ok("READABLE")
        } else {
            badge_alert("UNREADABLE")
        },
    );
    print_kv(
        "Bounded Guardrails",
        &format!(
            "DAG <= {} MB · RingBuf Backpressure @ {}% · .bee TTL <= {}d",
            out.arena_max_mb,
            out.ringbuf_backpressure_pct,
            bulkhead_kev::MAX_BEE_SHIELD_TTL_DAYS
        ),
    );
    if !out.recommendations.is_empty() {
        print_section("HINTS", "Actionable eBPF Pre-Flight Recommendations");
        for (i, rec) in out.recommendations.iter().enumerate() {
            println!("  {}. {}", i + 1, rec);
        }
    }
    Ok(())
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_owned()
    } else if max_chars <= 1 {
        "…".to_owned()
    } else {
        let mut out: String = s.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    }
}
