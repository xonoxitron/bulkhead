//! Zero-JS Dark/Light HTML5 + Inline SVG Containment & Forensics Report renderer (`html_report.rs`).
//!
//! Produces a standalone, air-gapped, CSP-hardened single-file HTML report (`#![forbid(unsafe_code)]`)
//! with:
//! - Automatic Dark / Light theme parity via `@media (prefers-color-scheme: dark)`
//! - Zero JavaScript (`<script>` strictly absent), zero external CDN/font requests
//! - Strict HTML entity escaping on every untrusted forensic string (0% XSS)
//! - Inline SVG **Airlock Dinic Min-Cut vs Naive Process-Kill vs Naive Host Quarantine** scorecard
//! - Inline SVG **Causal Provenance & Surgical Cut-Barrier Topology Diagram**
//! - Chronological incident timeline, persistence findings, and EU CRA `<24h` cryptographic proof

use std::collections::BTreeMap;
use std::fmt::Write as _;

use bulkhead_protocol::{OcsfSeverityId, TAINT_I_UNTRUSTED, TAINT_I_VIOLATION};
use serde::{Deserialize, Serialize};

use crate::timeline::{ForensicTimeline, LoadedForensicBundle};

/// Optional surgical min-cut strategy comparison embedded inside the HTML+SVG report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MinCutReportSection {
    /// Scenario or incident label (e.g., `"builtin-27s-breakout"` or `"live-incident"`).
    pub scenario: String,
    /// Total causal DAG nodes evaluated by Dinic min-cut.
    pub graph_nodes: usize,
    /// Total causal DAG edges evaluated by Dinic min-cut.
    pub graph_edges: usize,
    /// Hard collateral blast-radius cap ratio (`0.0..=1.0`).
    pub max_collateral_ratio: f64,
    /// Stage 1 soft-fence latency in microseconds (`<5,000 us` SLA).
    pub soft_fence_us: u64,
    /// Stage 2 Dinic min-cut solve duration in microseconds (`<180,000 us` SLA).
    pub dinic_solve_us: u64,
    /// Airlock healthy business edge preservation percentage (`0.0..=100.0`).
    pub airlock_healthy_pct: f64,
    /// Airlock remaining taint leak paths (`0` on clean cut).
    pub airlock_leaks_remaining: usize,
    /// Airlock shared multi-tenant daemons killed (always `0` via Split-Isolation).
    pub airlock_shared_killed: usize,
    /// Airlock shared multi-tenant daemons split-isolated cleanly.
    pub airlock_split_isolated: usize,
    /// Naive Process-Kill (legacy EDR) healthy edge preservation percentage.
    pub naive_process_kill_healthy_pct: f64,
    /// Naive Process-Kill shared daemons killed.
    pub naive_process_kill_shared_killed: usize,
    /// Naive Host Quarantine healthy edge preservation percentage.
    pub naive_quarantine_healthy_pct: f64,
    /// Airlock healthy retention advantage vs Naive Host Quarantine (percentage points).
    pub retention_gain_vs_quarantine_pp: f64,
    /// Surgical cut edges chosen by Airlock (`(src_label, dst_label, weight, is_healthy)`).
    pub cut_edges: Vec<CutEdgeSummary>,
}

/// One surgical cut edge highlighted inside the HTML+SVG containment report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CutEdgeSummary {
    /// Source node label.
    pub src_label: String,
    /// Destination node label.
    pub dst_label: String,
    /// Edge capacity weight in the Dinic residual network.
    pub weight: f64,
    /// `true` iff cutting this edge affected a healthy business edge (bounded by $B_{\max}$).
    pub is_healthy: bool,
}

/// Strictly escape any untrusted string before interpolating into HTML text or attribute values.
#[must_use]
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() && !matches!(c, '\n' | '\r' | '\t') => {}
            other => out.push(other),
        }
    }
    out
}

/// Render a standalone zero-JS Dark/Light HTML5 + inline SVG Containment & Forensics Report
/// from a reconstructed [`ForensicTimeline`] and optional [`MinCutReportSection`] and
/// [`LoadedForensicBundle`] details.
#[must_use]
pub fn render_forensic_html_report(
    timeline: &ForensicTimeline,
    bundle: Option<&LoadedForensicBundle>,
    mincut: Option<&MinCutReportSection>,
) -> String {
    let br = &timeline.blast_radius;
    let title = format!(
        "BULKHEAD Containment & Forensics Report - {}",
        timeline.bundle_id
    );

    let mut html = String::with_capacity(16_384);
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    html.push_str("  <meta charset=\"utf-8\">\n");
    html.push_str("  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    html.push_str(
        "  <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:;\">\n",
    );
    let _ = writeln!(html, "  <title>{}</title>", escape_html(&title));
    html.push_str("  <style>\n");
    html.push_str(REPORT_CSS);
    html.push_str("  </style>\n</head>\n<body>\n<main class=\"container\">\n");

    // --- Header Banner ---
    html.push_str("  <header class=\"masthead\">\n");
    html.push_str("    <div class=\"brand-row\">\n");
    html.push_str("      <div class=\"brand-title\"><span class=\"anchor\">&#9875;</span> BULKHEAD Containment &amp; Forensics Dossier</div>\n");
    let _ = writeln!(
        html,
        "      <div class=\"badge-row\"><span class=\"badge badge-cyan\">v{}</span><span class=\"badge {}\">EU CRA &lt;24h: {}</span><span class=\"badge {}\">DSSE + Merkle: {}</span></div>",
        escape_html(env!("CARGO_PKG_VERSION")),
        if br.within_24h_sla { "badge-ok" } else { "badge-alert" },
        if br.within_24h_sla { "MET" } else { "BREACHED" },
        if br.signature_verified { "badge-ok" } else { "badge-amber" },
        if br.signature_verified { "VERIFIED" } else { "STRUCTURAL" },
    );
    html.push_str("    </div>\n");
    let _ = writeln!(
        html,
        "    <p class=\"subtitle\">Bundle <code>{}</code> &middot; Node <code>{}</code> &middot; Regulation <code>{}</code></p>",
        escape_html(&timeline.bundle_id),
        escape_html(&timeline.node_spiffe_id),
        escape_html(&timeline.regulation),
    );
    html.push_str("  </header>\n");

    // --- Executive KPI Strip ---
    html.push_str("  <section class=\"kpi-grid\">\n");
    push_kpi(
        &mut html,
        "Causal Nodes",
        &format!("{}", br.total_nodes),
        &format!(
            "{} tainted / {} violations",
            br.tainted_nodes, br.violation_nodes
        ),
        if br.violation_nodes > 0 {
            "kpi-alert"
        } else {
            "kpi-ok"
        },
    );
    push_kpi(
        &mut html,
        "Causal Edges",
        &format!("{}", br.total_edges),
        &format!(
            "{} pinned roots / {} shared",
            br.pinned_ancestor_roots, br.shared_daemons_touched
        ),
        "kpi-cyan",
    );
    push_kpi(
        &mut html,
        "Protected Sinks",
        &format!("{}", br.protected_sinks_reached),
        "High-value targets in graph",
        if br.protected_sinks_reached > 0 {
            "kpi-amber"
        } else {
            "kpi-ok"
        },
    );
    push_kpi(
        &mut html,
        "Host Forensics",
        &format!("{} / {}", br.fileless_markers, br.persistence_findings),
        "Fileless markers / Persistence",
        if br.fileless_markers > 0 || br.persistence_findings > 0 {
            "kpi-alert"
        } else {
            "kpi-ok"
        },
    );
    if let Some(mc) = mincut {
        push_kpi(
            &mut html,
            "Airlock Retention",
            &format!("{:.1}%", mc.airlock_healthy_pct),
            &format!(
                "{:+.1}pp vs Quarantine ({} us)",
                mc.retention_gain_vs_quarantine_pp, mc.dinic_solve_us
            ),
            "kpi-ok",
        );
        push_kpi(
            &mut html,
            "Containment Leaks",
            &format!("{}", mc.airlock_leaks_remaining),
            &format!(
                "{} cut edges / {} split-isolated",
                mc.cut_edges.len(),
                mc.airlock_split_isolated
            ),
            if mc.airlock_leaks_remaining == 0 {
                "kpi-ok"
            } else {
                "kpi-alert"
            },
        );
    }
    html.push_str("  </section>\n");

    // --- Section 1: Inline SVG Min-Cut Strategy Comparison ---
    if let Some(mc) = mincut {
        html.push_str("  <section class=\"card\">\n");
        let _ = writeln!(
            html,
            "    <h2>1. Airlock Dinic Min-Cut vs Naive Containment ({})</h2>",
            escape_html(&mc.scenario)
        );
        let _ = writeln!(
            html,
            "    <p class=\"meta\">DAG: {} nodes / {} edges &middot; Hard Collateral Cap B_max: {:.1}% &middot; Stage 1 Soft-Fence: {} us &middot; Stage 2 Dinic Min-Cut: {} us</p>",
            mc.graph_nodes,
            mc.graph_edges,
            mc.max_collateral_ratio * 100.0,
            mc.soft_fence_us,
            mc.dinic_solve_us,
        );
        html.push_str(&render_mincut_bar_svg(mc));

        if !mc.cut_edges.is_empty() {
            html.push_str("    <h3>Surgical Min-Cut Edge Set</h3>\n");
            html.push_str("    <div class=\"table-wrap\"><table><thead><tr><th>Source</th><th>Destination</th><th>Capacity Weight</th><th>Healthy Edge?</th></tr></thead><tbody>\n");
            for ce in &mc.cut_edges {
                let _ = writeln!(
                    html,
                    "      <tr><td><code>{}</code></td><td><code>{}</code></td><td>{:.1}</td><td><span class=\"pill {}\">{}</span></td></tr>",
                    escape_html(&ce.src_label),
                    escape_html(&ce.dst_label),
                    ce.weight,
                    if ce.is_healthy { "pill-amber" } else { "pill-alert" },
                    if ce.is_healthy { "HEALTHY (WITHIN CAP)" } else { "ATTACK PATH" }
                );
            }
            html.push_str("    </tbody></table></div>\n");
        }
        html.push_str("  </section>\n");
    }

    // --- Section 2: Inline SVG Causal Provenance Topology Diagram ---
    html.push_str("  <section class=\"card\">\n");
    html.push_str("    <h2>Causal Provenance &amp; Blast-Radius Topology (Inline SVG)</h2>\n");
    html.push_str(&render_causal_topology_svg(timeline, mincut));
    html.push_str("    <div class=\"legend\">\n");
    html.push_str("      <span><i class=\"dot dot-alert\"></i> Compromised / Violation</span>\n");
    html.push_str("      <span><i class=\"dot dot-pinned\"></i> Pinned Ancestor Root</span>\n");
    html.push_str(
        "      <span><i class=\"dot dot-shared\"></i> Shared Daemon (w = &infin;)</span>\n",
    );
    html.push_str("      <span><i class=\"dot dot-amber\"></i> Protected High-Value Sink</span>\n");
    html.push_str("      <span><i class=\"dot dot-ok\"></i> Healthy Baseline</span>\n");
    html.push_str("    </div>\n");
    html.push_str("  </section>\n");

    // --- Section 3: Chronological Forensic Timeline ---
    html.push_str("  <section class=\"card\">\n");
    let _ = writeln!(
        html,
        "    <h2>Chronological Incident Timeline ({} Events)</h2>",
        timeline.events.len()
    );
    html.push_str("    <div class=\"table-wrap\"><table><thead><tr><th>#</th><th>Timestamp (ms)</th><th>Severity</th><th>Kind</th><th>Actor</th><th>Target</th><th>Detail</th></tr></thead><tbody>\n");
    for ev in &timeline.events {
        let (sev_cls, sev_lbl) = severity_style(ev.severity);
        let _ = writeln!(
            html,
            "      <tr><td>{}</td><td><code>{}</code></td><td><span class=\"pill {sev_cls}\">{sev_lbl}</span></td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>",
            ev.seq,
            ev.ts_ms,
            escape_html(ev.kind.as_str()),
            escape_html(&ev.actor),
            escape_html(&ev.target),
            escape_html(&ev.detail),
        );
    }
    html.push_str("    </tbody></table></div>\n");
    html.push_str("  </section>\n");

    // --- Section 4: Process Fileless Markers & Persistence Artifacts ---
    if let Some(loaded) = bundle {
        let persistence = &loaded.eu_cra_bundle.persistence_artifacts;
        let has_proc_markers = loaded
            .proc_snapshots
            .iter()
            .any(|s| !s.fileless_markers.is_empty());

        if has_proc_markers || !persistence.is_empty() {
            html.push_str("  <section class=\"card\">\n");
            html.push_str("    <h2>Atomic Pre-Prune Persistence &amp; Fileless Evidence</h2>\n");
            if !persistence.is_empty() {
                html.push_str("    <div class=\"table-wrap\"><table><thead><tr><th>Kind</th><th>Path / Kernel ID</th><th>Size (B)</th><th>SHA-256 Digest</th></tr></thead><tbody>\n");
                for p in persistence {
                    let _ = writeln!(
                        html,
                        "      <tr><td><span class=\"pill pill-alert\">{:?}</span></td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>",
                        p.kind,
                        escape_html(&p.path_or_id),
                        p.size_bytes,
                        escape_html(&p.sha256),
                    );
                }
                html.push_str("    </tbody></table></div>\n");
            }
            if has_proc_markers {
                html.push_str("    <h3>Captured /proc Fileless Execution Markers</h3>\n");
                html.push_str("    <div class=\"table-wrap\"><table><thead><tr><th>PID</th><th>Source</th><th>Target</th><th>Severity</th></tr></thead><tbody>\n");
                for snap in &loaded.proc_snapshots {
                    for m in &snap.fileless_markers {
                        let (cls, lbl) = severity_style(m.severity);
                        let _ = writeln!(
                            html,
                            "      <tr><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td><span class=\"pill {cls}\">{lbl}</span></td></tr>",
                            snap.pid,
                            escape_html(&m.source),
                            escape_html(&m.target),
                        );
                    }
                }
                html.push_str("    </tbody></table></div>\n");
            }
            html.push_str("  </section>\n");
        }
    }

    // --- Cryptographic Provenance Footer ---
    html.push_str("  <footer class=\"card proof-footer\">\n");
    html.push_str("    <h2>Cryptographic &amp; Regulatory Integrity Proof</h2>\n");
    html.push_str("    <dl class=\"proof-grid\">\n");
    let _ = writeln!(
        html,
        "      <dt>BLAKE3 Merkle Root</dt><dd><code>{}</code></dd>",
        escape_html(&timeline.merkle_root)
    );
    let _ = writeln!(
        html,
        "      <dt>Detection / Seal Window (ms)</dt><dd><code>{}</code> -&gt; <code>{}</code> (within_24h_sla={})</dd>",
        timeline.detected_at_ms, timeline.generated_at_ms, br.within_24h_sla
    );
    if let Some(ref cut_id) = timeline.causal_cut_id {
        let _ = writeln!(
            html,
            "      <dt>Airlock Causal Cut ID</dt><dd><code>{}</code></dd>",
            escape_html(cut_id)
        );
    }
    html.push_str("      <dt>Renderer Guarantees</dt><dd>Zero-JS &middot; Zero-CDN &middot; Strict CSP &middot; Pure Safe Rust (<code>#![forbid(unsafe_code)]</code>)</dd>\n");
    html.push_str("    </dl>\n");
    html.push_str("  </footer>\n");

    html.push_str("</main>\n</body>\n</html>\n");
    html
}

fn push_kpi(html: &mut String, label: &str, value: &str, detail: &str, cls: &str) {
    let _ = writeln!(
        html,
        "    <div class=\"kpi {cls}\"><div class=\"kpi-label\">{}</div><div class=\"kpi-value\">{}</div><div class=\"kpi-detail\">{}</div></div>",
        escape_html(label),
        escape_html(value),
        escape_html(detail),
    );
}

fn severity_style(sev: OcsfSeverityId) -> (&'static str, &'static str) {
    match sev {
        OcsfSeverityId::Fatal | OcsfSeverityId::Critical => ("pill-alert", "CRITICAL"),
        OcsfSeverityId::High => ("pill-amber", "HIGH"),
        OcsfSeverityId::Medium => ("pill-cyan", "MEDIUM"),
        OcsfSeverityId::Low | OcsfSeverityId::Informational => ("pill-ok", "INFO"),
        OcsfSeverityId::Unknown => ("pill-muted", "UNKNOWN"),
    }
}

fn render_mincut_bar_svg(mc: &MinCutReportSection) -> String {
    let mut svg = String::with_capacity(2_048);
    svg.push_str("    <div class=\"svg-wrap\">\n");
    svg.push_str("    <svg viewBox=\"0 0 760 190\" width=\"100%\" role=\"img\" aria-label=\"Airlock Dinic Min-Cut Retention Comparison\">\n");
    svg.push_str(
        "      <rect x=\"0\" y=\"0\" width=\"760\" height=\"190\" rx=\"10\" class=\"svg-bg\"/>\n",
    );

    let rows = [
        (
            "Airlock Dinic Min-Cut",
            mc.airlock_healthy_pct.clamp(0.0, 100.0),
            format!(
                "{:.1}% retained | {} leaks | {} shared killed",
                mc.airlock_healthy_pct, mc.airlock_leaks_remaining, mc.airlock_shared_killed
            ),
            "#10b981",
        ),
        (
            "Naive Process-Kill (EDR)",
            mc.naive_process_kill_healthy_pct.clamp(0.0, 100.0),
            format!(
                "{:.1}% retained | {} shared killed",
                mc.naive_process_kill_healthy_pct, mc.naive_process_kill_shared_killed
            ),
            "#f59e0b",
        ),
        (
            "Naive Host Quarantine",
            mc.naive_quarantine_healthy_pct.clamp(0.0, 100.0),
            format!(
                "{:.1}% retained (full-node outage)",
                mc.naive_quarantine_healthy_pct
            ),
            "#ef4444",
        ),
    ];

    let bar_x = 220.0f64;
    let bar_max_w = 340.0f64;
    for (idx, (label, pct, caption, color)) in rows.iter().enumerate() {
        let y = 26 + idx * 54;
        let fill_w = (bar_max_w * (*pct / 100.0)).max(2.0);
        let _ = writeln!(
            svg,
            "      <text x=\"18\" y=\"{}\" class=\"svg-label\">{}</text>",
            y + 20,
            escape_html(label)
        );
        let _ = writeln!(
            svg,
            "      <rect x=\"{bar_x:.0}\" y=\"{y}\" width=\"{bar_max_w:.0}\" height=\"28\" rx=\"6\" class=\"svg-track\"/>"
        );
        let _ = writeln!(
            svg,
            "      <rect x=\"{bar_x:.0}\" y=\"{y}\" width=\"{fill_w:.1}\" height=\"28\" rx=\"6\" fill=\"{color}\"/>"
        );
        let _ = writeln!(
            svg,
            "      <text x=\"572\" y=\"{}\" class=\"svg-caption\">{}</text>",
            y + 19,
            escape_html(caption)
        );
    }

    svg.push_str("    </svg>\n    </div>\n");
    svg
}

fn render_causal_topology_svg(
    timeline: &ForensicTimeline,
    mincut: Option<&MinCutReportSection>,
) -> String {
    let nodes = &timeline.nodes;
    let edges = &timeline.edges;
    if nodes.is_empty() {
        return "    <p class=\"meta\">No causal subgraph nodes recorded in this forensic bundle.</p>\n"
            .to_owned();
    }

    // Group nodes into 3 semantic columns:
    //   Col 0: Tainted / Pinned / Compromised Sources
    //   Col 1: Shared Daemons & Intermediate Processes
    //   Col 2: Protected Sinks & External Targets
    let mut col0 = Vec::new();
    let mut col1 = Vec::new();
    let mut col2 = Vec::new();

    for n in nodes.iter().take(24) {
        let is_viol = (n.taint_i & TAINT_I_VIOLATION) != 0
            || (n.taint_c != 0 && (n.taint_i & TAINT_I_UNTRUSTED) != 0);
        if n.is_protected_sink {
            col2.push(n);
        } else if is_viol || n.pinned_ancestor || (n.taint_i & TAINT_I_UNTRUSTED) != 0 {
            col0.push(n);
        } else {
            col1.push(n);
        }
    }
    if col0.is_empty() && !col1.is_empty() {
        col0.push(col1.remove(0));
    }

    let max_rows = col0.len().max(col1.len()).max(col2.len()).max(1);
    let row_h = 64usize;
    let height = (max_rows * row_h + 60).max(160);
    let width = 820usize;
    let box_w = 210usize;
    let box_h = 40usize;
    let col_x = [30usize, 305usize, 580usize];

    let mut positions: BTreeMap<u32, (usize, usize)> = BTreeMap::new();
    for (c_idx, col) in [&col0, &col1, &col2].iter().enumerate() {
        for (r_idx, node) in col.iter().enumerate() {
            let x = col_x[c_idx];
            let y = 30 + r_idx * row_h;
            positions.insert(node.node_id, (x, y));
        }
    }

    let mut cut_pairs: Vec<(&str, &str)> = Vec::new();
    if let Some(mc) = mincut {
        for ce in &mc.cut_edges {
            cut_pairs.push((ce.src_label.as_str(), ce.dst_label.as_str()));
        }
    }
    let node_labels: BTreeMap<u32, &str> = nodes
        .iter()
        .map(|n| (n.node_id, n.label.as_str()))
        .collect();

    let mut svg = String::with_capacity(4_096);
    svg.push_str("    <div class=\"svg-wrap\">\n");
    let _ = writeln!(
        svg,
        "    <svg viewBox=\"0 0 {width} {height}\" width=\"100%\" role=\"img\" aria-label=\"Causal Provenance Topology Graph\">"
    );
    svg.push_str("      <defs><marker id=\"arrow\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto-start-reverse\"><path d=\"M 0 1 L 10 5 L 0 9 z\" fill=\"#94a3b8\"/></marker><marker id=\"arrow-cut\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto-start-reverse\"><path d=\"M 0 1 L 10 5 L 0 9 z\" fill=\"#ef4444\"/></marker></defs>\n");
    let _ = writeln!(
        svg,
        "      <rect x=\"0\" y=\"0\" width=\"{width}\" height=\"{height}\" rx=\"10\" class=\"svg-bg\"/>"
    );

    // Draw edges first
    for e in edges.iter().take(48) {
        let (Some(&(sx, sy)), Some(&(dx, dy))) =
            (positions.get(&e.src_node_id), positions.get(&e.dst_node_id))
        else {
            continue;
        };
        let src_lbl = node_labels.get(&e.src_node_id).copied().unwrap_or("");
        let dst_lbl = node_labels.get(&e.dst_node_id).copied().unwrap_or("");
        let is_cut = cut_pairs
            .iter()
            .any(|&(cs, cd)| cs == src_lbl && cd == dst_lbl);

        let (x1, y1, x2, y2) = if sx < dx {
            (sx + box_w, sy + box_h / 2, dx, dy + box_h / 2)
        } else if sx > dx {
            (sx, sy + box_h / 2, dx + box_w, dy + box_h / 2)
        } else {
            (sx + box_w / 2, sy + box_h, dx + box_w / 2, dy)
        };
        let stroke = if is_cut {
            "#ef4444"
        } else if e.matches_baseline == Some(false) {
            "#f59e0b"
        } else {
            "#64748b"
        };
        let dash = if is_cut {
            " stroke-dasharray=\"6,4\""
        } else {
            ""
        };
        let marker = if is_cut {
            "url(#arrow-cut)"
        } else {
            "url(#arrow)"
        };
        let _ = writeln!(
            svg,
            "      <line x1=\"{x1}\" y1=\"{y1}\" x2=\"{x2}\" y2=\"{y2}\" stroke=\"{stroke}\" stroke-width=\"2\"{dash} marker-end=\"{marker}\"/>"
        );
    }

    // Draw node boxes
    for col_slice in [&col0, &col1, &col2] {
        for node in col_slice {
            let Some(&(x, y)) = positions.get(&node.node_id) else {
                continue;
            };
            let is_viol = (node.taint_i & TAINT_I_VIOLATION) != 0
                || (node.taint_c != 0 && (node.taint_i & TAINT_I_UNTRUSTED) != 0);
            let (stroke, fill) = if is_viol {
                ("#ef4444", "rgba(239,68,68,0.14)")
            } else if node.is_protected_sink {
                ("#f59e0b", "rgba(245,158,11,0.14)")
            } else if node.is_shared_daemon {
                ("#6366f1", "rgba(99,102,241,0.14)")
            } else if node.pinned_ancestor {
                ("#ec4899", "rgba(236,72,153,0.14)")
            } else {
                ("#10b981", "rgba(16,185,129,0.12)")
            };
            let short_lbl = truncate_chars(&node.label, 26);
            let _ = writeln!(
                svg,
                "      <rect x=\"{x}\" y=\"{y}\" width=\"{box_w}\" height=\"{box_h}\" rx=\"8\" fill=\"{fill}\" stroke=\"{stroke}\" stroke-width=\"1.8\"/>"
            );
            let _ = writeln!(
                svg,
                "      <text x=\"{}\" y=\"{}\" class=\"svg-node-kind\">{}</text>",
                x + 10,
                y + 15,
                escape_html(&node.kind)
            );
            let _ = writeln!(
                svg,
                "      <text x=\"{}\" y=\"{}\" class=\"svg-node-label\">{}</text>",
                x + 10,
                y + 31,
                escape_html(&short_lbl)
            );
        }
    }

    svg.push_str("    </svg>\n    </div>\n");
    svg
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

const REPORT_CSS: &str = r#"
    :root {
      --bg: #f8fafc;
      --surface: #ffffff;
      --surface-alt: #f1f5f9;
      --text: #0f172a;
      --muted: #475569;
      --border: #cbd5e1;
      --accent: #0284c7;
      --ok: #059669;
      --amber: #d97706;
      --alert: #dc2626;
      --svg-bg: #f1f5f9;
      --svg-track: #e2e8f0;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0b0f17;
        --surface: #131926;
        --surface-alt: #1b2436;
        --text: #f1f5f9;
        --muted: #94a3b8;
        --border: #2a364d;
        --accent: #38bdf8;
        --ok: #10b981;
        --amber: #ffb300;
        --alert: #ff3d00;
        --svg-bg: #0f1522;
        --svg-track: #1e293b;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 24px 16px 48px;
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    .container { max-width: 1080px; margin: 0 auto; display: flex; flex-direction: column; gap: 20px; }
    .masthead, .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px 24px;
    }
    .brand-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; }
    .brand-title { font-size: 1.35rem; font-weight: 800; letter-spacing: 0.02em; }
    .anchor { color: var(--amber); margin-right: 6px; }
    .subtitle, .meta { color: var(--muted); font-size: 0.9rem; margin: 8px 0 0; }
    .badge-row { display: flex; flex-wrap: wrap; gap: 8px; }
    .badge, .pill {
      display: inline-block;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
      letter-spacing: 0.03em;
    }
    .badge-ok, .pill-ok { background: rgba(16,185,129,0.16); color: var(--ok); }
    .badge-amber, .pill-amber { background: rgba(245,158,11,0.18); color: var(--amber); }
    .badge-alert, .pill-alert { background: rgba(239,68,68,0.18); color: var(--alert); }
    .badge-cyan, .pill-cyan { background: rgba(56,189,248,0.16); color: var(--accent); }
    .pill-muted { background: var(--surface-alt); color: var(--muted); }
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; }
    .kpi {
      background: var(--surface);
      border: 1px solid var(--border);
      border-top: 3px solid var(--accent);
      border-radius: 10px;
      padding: 14px 16px;
    }
    .kpi-ok { border-top-color: var(--ok); }
    .kpi-amber { border-top-color: var(--amber); }
    .kpi-alert { border-top-color: var(--alert); }
    .kpi-label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
    .kpi-value { font-size: 1.5rem; font-weight: 800; margin: 4px 0; }
    .kpi-detail { font-size: 0.78rem; color: var(--muted); }
    h2 { margin: 0 0 12px; font-size: 1.08rem; }
    h3 { margin: 16px 0 8px; font-size: 0.95rem; color: var(--muted); }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.85em; }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { font-size: 0.76rem; text-transform: uppercase; color: var(--muted); letter-spacing: 0.04em; }
    .svg-wrap { width: 100%; overflow-x: auto; margin-top: 10px; }
    .svg-bg { fill: var(--svg-bg); stroke: var(--border); }
    .svg-track { fill: var(--svg-track); }
    .svg-label { fill: var(--text); font-size: 13px; font-weight: 700; }
    .svg-caption { fill: var(--muted); font-size: 11.5px; }
    .svg-node-kind { fill: var(--muted); font-size: 9.5px; font-weight: 700; letter-spacing: 0.05em; }
    .svg-node-label { fill: var(--text); font-size: 11.5px; font-family: ui-monospace, monospace; }
    .legend { display: flex; flex-wrap: wrap; gap: 14px; margin-top: 10px; font-size: 0.8rem; color: var(--muted); }
    .dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 5px; }
    .dot-alert { background: #ef4444; }
    .dot-pinned { background: #ec4899; }
    .dot-shared { background: #6366f1; }
    .dot-amber { background: #f59e0b; }
    .dot-ok { background: #10b981; }
    .proof-grid { display: grid; grid-template-columns: 220px 1fr; gap: 8px 16px; margin: 0; font-size: 0.86rem; }
    .proof-grid dt { color: var(--muted); font-weight: 600; }
    .proof-grid dd { margin: 0; word-break: break-all; }
"#;

#[cfg(test)]
mod tests {
    use bulkhead_protocol::{CausalSubgraphEdge, CausalSubgraphNode, OcsfSeverityId};

    use super::*;
    use crate::timeline::{
        BlastRadiusSummary, TimelineEvent, TimelineEventKind, FORENSIC_TIMELINE_SCHEMA_V1,
    };

    #[test]
    fn html_report_is_zero_js_csp_hardened_and_escapes_xss_vectors() {
        let timeline = ForensicTimeline {
            schema: FORENSIC_TIMELINE_SCHEMA_V1.to_owned(),
            bundle_id: "bundle-<script>alert(1)</script>".to_owned(),
            node_spiffe_id: "spiffe://acme/node".to_owned(),
            regulation: "EU-2024-2847".to_owned(),
            detected_at_ms: 1_700_000_000_000,
            generated_at_ms: 1_700_000_010_000,
            causal_cut_id: Some("cut-1".to_owned()),
            merkle_root: "blake3:1111".to_owned(),
            blast_radius: BlastRadiusSummary {
                total_nodes: 2,
                total_edges: 1,
                tainted_nodes: 1,
                violation_nodes: 1,
                protected_sinks_reached: 1,
                shared_daemons_touched: 0,
                pinned_ancestor_roots: 1,
                fileless_markers: 1,
                persistence_findings: 2,
                within_24h_sla: true,
                signature_verified: true,
            },
            events: vec![TimelineEvent {
                ts_ms: 1_700_000_000_500,
                seq: 1,
                kind: TimelineEventKind::IncidentDetected,
                severity: OcsfSeverityId::Critical,
                actor: "/tmp/<img onerror=alert(1)>".to_owned(),
                target: "tls://169.254.169.254:80".to_owned(),
                detail: "exfil attempt".to_owned(),
                taint_c: 2,
                taint_i: TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
                ancestor_pinned: true,
            }],
            nodes: vec![
                CausalSubgraphNode {
                    node_id: 1,
                    kind: "PROCESS".to_owned(),
                    label: "/tmp/<svg/onload=alert(1)>".to_owned(),
                    cgroup_id: 1,
                    epoch_prefix: "0194b8f27c417e20".to_owned(),
                    taint_c: 2,
                    taint_i: TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
                    pinned_ancestor: true,
                    is_shared_daemon: false,
                    is_protected_sink: false,
                },
                CausalSubgraphNode {
                    node_id: 2,
                    kind: "SINK".to_owned(),
                    label: "tcp://169.254.169.254:80".to_owned(),
                    cgroup_id: 1,
                    epoch_prefix: "0194b8f27c417e20".to_owned(),
                    taint_c: 2,
                    taint_i: TAINT_I_UNTRUSTED,
                    pinned_ancestor: false,
                    is_shared_daemon: false,
                    is_protected_sink: true,
                },
            ],
            edges: vec![CausalSubgraphEdge {
                src_node_id: 1,
                dst_node_id: 2,
                op: "CONNECT".to_owned(),
                count: 1,
                taint_c: 2,
                taint_i: TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
                first_seen_ms: 1_700_000_000_500,
                last_seen_ms: 1_700_000_000_500,
                matches_baseline: Some(false),
                ancestor_pinned: true,
            }],
        };

        let mc = MinCutReportSection {
            scenario: "builtin-27s-breakout".to_owned(),
            graph_nodes: 99,
            graph_edges: 81,
            max_collateral_ratio: 0.05,
            soft_fence_us: 2,
            dinic_solve_us: 15,
            airlock_healthy_pct: 100.0,
            airlock_leaks_remaining: 0,
            airlock_shared_killed: 0,
            airlock_split_isolated: 1,
            naive_process_kill_healthy_pct: 98.6,
            naive_process_kill_shared_killed: 1,
            naive_quarantine_healthy_pct: 8.2,
            retention_gain_vs_quarantine_pp: 91.8,
            cut_edges: vec![CutEdgeSummary {
                src_label: "/tmp/<svg/onload=alert(1)>".to_owned(),
                dst_label: "tcp://169.254.169.254:80".to_owned(),
                weight: 1.0,
                is_healthy: false,
            }],
        };

        let html = render_forensic_html_report(&timeline, None, Some(&mc));
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("prefers-color-scheme: dark"));
        assert!(html.contains("<svg viewBox="));
        assert!(
            !html.contains("<script"),
            "Zero-JS HTML report MUST NOT contain any <script> tag"
        );
        assert!(
            !html.contains("<img onerror"),
            "XSS payload MUST be HTML-escaped"
        );
        assert!(
            !html.contains("<svg/onload"),
            "SVG XSS payload MUST be HTML-escaped"
        );
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }
}
