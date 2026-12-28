//! Zero-dependency Prometheus `/metrics` and Kubernetes `/healthz` + `/readyz`
//! HTTP/1.1 observability server for `bulkheadd`.
//!
//! Built directly on `tokio::net::TcpListener` with strict security hardening:
//! - Loopback default (`127.0.0.1:9464`) when enabled so `hostNetwork: true` nodes never
//!   expose telemetry externally by accident.
//! - Bounded connection concurrency (`MAX_METRICS_CONNECTIONS = 32`).
//! - Hard `4,096`-byte request header read cap (`431 Request Header Fields Too Large`).
//! - `5s` per-connection read/write timeout, `GET`/`HEAD` only (`405 Method Not Allowed`),
//!   `404 Not Found` on unknown paths, and `Connection: close`.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::daemon::BulkheadDaemon;
use crate::error::DaemonError;
use crate::events::MAX_RETAINED_CONTAINMENT_EVENTS;

/// Default loopback bind address for the Prometheus & Kubernetes probe HTTP endpoint.
pub const DEFAULT_METRICS_ADDR: &str = "127.0.0.1:9464";

/// Default maximum number of containment events returned by `GET /events` when `limit` is omitted.
pub const DEFAULT_EVENTS_LIMIT: usize = 64;

/// Maximum simultaneous HTTP scrape/probe connections accepted by the observability server.
pub const MAX_METRICS_CONNECTIONS: usize = 32;

/// Maximum permitted HTTP request header size in bytes (`4 KiB`).
pub const MAX_METRICS_REQUEST_BYTES: usize = 4_096;

/// Per-connection I/O timeout in seconds (`5s`).
pub const METRICS_CONN_TIMEOUT_SECS: u64 = 5;

/// Fixed microsecond upper bounds for `bulkhead_mincut_solve_microseconds` histogram buckets.
pub const MINCUT_HISTOGRAM_BOUNDS_US: [u64; 10] = [
    25, 50, 100, 250, 500, 1_000, 5_000, 25_000, 100_000, 180_000,
];

/// Lock-free atomic microsecond histogram tracking Airlock Dinic min-cut solve latency.
///
/// Stores per-bucket non-cumulative counts internally and synthesizes strictly monotonic
/// cumulative Prometheus buckets on snapshot, guaranteeing `bucket[i] <= bucket[i+1]` and
/// `bucket[+Inf] == count` even under concurrent observations.
#[derive(Debug, Default)]
pub struct MincutLatencyHistogram {
    /// Buckets `0..10` correspond to [`MINCUT_HISTOGRAM_BOUNDS_US`]; index `10` is `+Inf`.
    buckets: [AtomicU64; 11],
    /// Cumulative sum of observed latencies in microseconds.
    sum_us: AtomicU64,
}

/// Consistent point-in-time snapshot of [`MincutLatencyHistogram`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MincutHistogramSnapshot {
    /// Cumulative counts for [`MINCUT_HISTOGRAM_BOUNDS_US`] (`0..10`) and `+Inf` (`10`).
    pub cumulative_buckets: [u64; 11],
    /// Cumulative latency sum in microseconds.
    pub sum_us: u64,
    /// Total observed solves (`== cumulative_buckets[10]`).
    pub count: u64,
}

impl MincutLatencyHistogram {
    /// Construct a zeroed histogram.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buckets: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            sum_us: AtomicU64::new(0),
        }
    }

    /// Record a single min-cut solve duration in microseconds (lock-free).
    pub fn observe_us(&self, latency_us: u64) {
        let idx = MINCUT_HISTOGRAM_BOUNDS_US
            .iter()
            .position(|&bound| latency_us <= bound)
            .unwrap_or(10);
        self.buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(latency_us, Ordering::Relaxed);
    }

    /// Capture a monotonic cumulative Prometheus snapshot.
    #[must_use]
    pub fn snapshot(&self) -> MincutHistogramSnapshot {
        let mut cumulative = [0u64; 11];
        let mut running = 0u64;
        for (i, slot) in self.buckets.iter().enumerate() {
            running = running.saturating_add(slot.load(Ordering::Relaxed));
            cumulative[i] = running;
        }
        MincutHistogramSnapshot {
            cumulative_buckets: cumulative,
            sum_us: self.sum_us.load(Ordering::Relaxed),
            count: running,
        }
    }
}

/// Point-in-time telemetry snapshot formatted into Prometheus text exposition `0.0.4`.
#[derive(Debug, Clone)]
pub struct DaemonMetricsSnapshot {
    /// Total raw kernel events ingested.
    pub edges_ingested_total: u64,
    /// Active resident nodes in `CausalGraph`.
    pub graph_nodes: usize,
    /// Active resident deduplicated edges in `CausalGraph`.
    pub graph_edges: usize,
    /// Estimated arena footprint of `CausalGraph` in bytes.
    pub graph_arena_bytes: usize,
    /// Current eBPF ringbuf fill ratio (`0..=100`).
    pub ringbuf_fill_pct: u8,
    /// Total noisy edges throttled by 70% watermark backpressure.
    pub backpressure_throttled_total: u64,
    /// Total pinned/critical edges bypassed past backpressure.
    pub backpressure_pinned_bypassed_total: u64,
    /// Airlock Dinic min-cut solve latency histogram.
    pub mincut_histogram: MincutHistogramSnapshot,
    /// Current / last-flush SIEM causal event compression ratio (`0.0..=1.0`).
    pub siem_compression_ratio: f64,
    /// Cumulative `jit_llm_beacon` alerts.
    pub alerts_jit_llm_beacon: u64,
    /// Cumulative `jit_llm_exec_chain` alerts.
    pub alerts_jit_llm_exec_chain: u64,
    /// Cumulative `cheat_canary_trip` alerts.
    pub alerts_cheat_canary_trip: u64,
    /// Cumulative `actplane_taint_exfil` alerts.
    pub alerts_actplane_taint_exfil: u64,
    /// Cumulative `KillSignalV1` payloads generated.
    pub kill_signals_generated: u64,
    /// Cumulative `KillSignalV1` payloads delivered over `caplock_sock`.
    pub kill_signals_delivered: u64,
    /// Total active `.bee` shields across registered watchdogs.
    pub active_shields: u64,
    /// `true` if any registered `.bee` shield watchdog has tripped atomic detach.
    pub watchdog_disabled: bool,
    /// Cumulative expired `.bee` shields revoked by the active TTL expiry watchdog.
    pub shields_expired_revoked: u64,
    /// Cumulative zero-disruption shadow min-cut simulations executed.
    pub shadow_sim_runs: u64,
    /// Most recent shadow min-cut healthy-work retention gain vs naive host quarantine (pp).
    pub shadow_sim_retention_gain_pp: f64,
    /// Cumulative OCSF exports succeeded.
    pub ocsf_exports_succeeded: u64,
    /// Cumulative OCSF exports failed.
    pub ocsf_exports_failed: u64,
    /// Number of Linux kernel eBPF programs actively attached via `bpf(2)`.
    pub ebpf_attached_programs: usize,
    /// Daemon process uptime in seconds.
    pub uptime_seconds: u64,
}

impl DaemonMetricsSnapshot {
    /// Render all 12 BULKHEAD metric families in Prometheus text exposition format (`0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2_048);

        let _ = writeln!(
            out,
            "# HELP bulkhead_edges_ingested_total Total 64-byte CausalEdge records ingested."
        );
        let _ = writeln!(out, "# TYPE bulkhead_edges_ingested_total counter");
        let _ = writeln!(
            out,
            "bulkhead_edges_ingested_total {}",
            self.edges_ingested_total
        );

        let _ = writeln!(
            out,
            "# HELP bulkhead_graph_nodes Active resident nodes in the bounded CausalGraph arena."
        );
        let _ = writeln!(out, "# TYPE bulkhead_graph_nodes gauge");
        let _ = writeln!(out, "bulkhead_graph_nodes {}", self.graph_nodes);

        let _ = writeln!(
            out,
            "# HELP bulkhead_graph_edges Active resident deduplicated edges in the CausalGraph arena."
        );
        let _ = writeln!(out, "# TYPE bulkhead_graph_edges gauge");
        let _ = writeln!(out, "bulkhead_graph_edges {}", self.graph_edges);

        let _ = writeln!(
            out,
            "# HELP bulkhead_graph_arena_bytes Estimated memory usage of the CausalGraph arena in bytes."
        );
        let _ = writeln!(out, "# TYPE bulkhead_graph_arena_bytes gauge");
        let _ = writeln!(out, "bulkhead_graph_arena_bytes {}", self.graph_arena_bytes);

        let _ = writeln!(
            out,
            "# HELP bulkhead_ringbuf_fill_pct Current eBPF ring buffer fill percentage (0-100)."
        );
        let _ = writeln!(out, "# TYPE bulkhead_ringbuf_fill_pct gauge");
        let _ = writeln!(out, "bulkhead_ringbuf_fill_pct {}", self.ringbuf_fill_pct);

        let _ = writeln!(
            out,
            "# HELP bulkhead_backpressure_throttled_total Total noisy events throttled at or above the ringbuf watermark."
        );
        let _ = writeln!(out, "# TYPE bulkhead_backpressure_throttled_total counter");
        let _ = writeln!(
            out,
            "bulkhead_backpressure_throttled_total {}",
            self.backpressure_throttled_total
        );

        let _ = writeln!(
            out,
            "# HELP bulkhead_backpressure_pinned_bypassed_total Total ancestor-pinned or critical events admitted past backpressure."
        );
        let _ = writeln!(
            out,
            "# TYPE bulkhead_backpressure_pinned_bypassed_total counter"
        );
        let _ = writeln!(
            out,
            "bulkhead_backpressure_pinned_bypassed_total {}",
            self.backpressure_pinned_bypassed_total
        );

        let _ = writeln!(
            out,
            "# HELP bulkhead_mincut_solve_microseconds Airlock Dinic min-cut solve latency in microseconds."
        );
        let _ = writeln!(out, "# TYPE bulkhead_mincut_solve_microseconds histogram");
        for (idx, bound) in MINCUT_HISTOGRAM_BOUNDS_US.iter().enumerate() {
            let _ = writeln!(
                out,
                "bulkhead_mincut_solve_microseconds_bucket{{le=\"{bound}\"}} {}",
                self.mincut_histogram.cumulative_buckets[idx]
            );
        }
        let _ = writeln!(
            out,
            "bulkhead_mincut_solve_microseconds_bucket{{le=\"+Inf\"}} {}",
            self.mincut_histogram.cumulative_buckets[10]
        );
        let _ = writeln!(
            out,
            "bulkhead_mincut_solve_microseconds_sum {}",
            self.mincut_histogram.sum_us
        );
        let _ = writeln!(
            out,
            "bulkhead_mincut_solve_microseconds_count {}",
            self.mincut_histogram.count
        );

        let ratio = if self.siem_compression_ratio.is_finite() {
            self.siem_compression_ratio.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let _ = writeln!(
            out,
            "# HELP bulkhead_siem_compression_ratio Current OCSF SIEM causal event reduction ratio (0.0-1.0)."
        );
        let _ = writeln!(out, "# TYPE bulkhead_siem_compression_ratio gauge");
        let _ = writeln!(out, "bulkhead_siem_compression_ratio {ratio:.6}");

        let _ = writeln!(
            out,
            "# HELP bulkhead_alerts_total Cumulative BULKHEAD sniffer security alerts by kind."
        );
        let _ = writeln!(out, "# TYPE bulkhead_alerts_total counter");
        let _ = writeln!(
            out,
            "bulkhead_alerts_total{{kind=\"jit_llm_beacon\"}} {}",
            self.alerts_jit_llm_beacon
        );
        let _ = writeln!(
            out,
            "bulkhead_alerts_total{{kind=\"jit_llm_exec_chain\"}} {}",
            self.alerts_jit_llm_exec_chain
        );
        let _ = writeln!(
            out,
            "bulkhead_alerts_total{{kind=\"cheat_canary_trip\"}} {}",
            self.alerts_cheat_canary_trip
        );
        let _ = writeln!(
            out,
            "bulkhead_alerts_total{{kind=\"actplane_taint_exfil\"}} {}",
            self.alerts_actplane_taint_exfil
        );

        let _ = writeln!(
            out,
            "# HELP bulkhead_kill_signals_total Cumulative Ed25519-signed KillSignalV1 payloads by delivery status."
        );
        let _ = writeln!(out, "# TYPE bulkhead_kill_signals_total counter");
        let _ = writeln!(
            out,
            "bulkhead_kill_signals_total{{status=\"generated\"}} {}",
            self.kill_signals_generated
        );
        let _ = writeln!(
            out,
            "bulkhead_kill_signals_total{{status=\"delivered\"}} {}",
            self.kill_signals_delivered
        );

        let _ = writeln!(
            out,
            "# HELP bulkhead_active_shields Total active post-disclosure .bee shield slots across registered watchdogs."
        );
        let _ = writeln!(out, "# TYPE bulkhead_active_shields gauge");
        let _ = writeln!(out, "bulkhead_active_shields {}", self.active_shields);

        let _ = writeln!(
            out,
            "# HELP bulkhead_watchdog_disabled Set to 1 if any registered .bee shield watchdog has triggered atomic detach."
        );
        let _ = writeln!(out, "# TYPE bulkhead_watchdog_disabled gauge");
        let _ = writeln!(
            out,
            "bulkhead_watchdog_disabled {}",
            u8::from(self.watchdog_disabled)
        );

        let _ = writeln!(
            out,
            "# HELP bulkhead_shields_expired_revoked_total Cumulative post-disclosure .bee shields automatically revoked upon TTL expiry."
        );
        let _ = writeln!(out, "# TYPE bulkhead_shields_expired_revoked_total counter");
        let _ = writeln!(
            out,
            "bulkhead_shields_expired_revoked_total {}",
            self.shields_expired_revoked
        );

        let _ = writeln!(
            out,
            "# HELP bulkhead_shadow_sim_runs_total Cumulative shadow-mode Airlock min-cut simulations executed."
        );
        let _ = writeln!(out, "# TYPE bulkhead_shadow_sim_runs_total counter");
        let _ = writeln!(
            out,
            "bulkhead_shadow_sim_runs_total {}",
            self.shadow_sim_runs
        );

        let gain_pp = if self.shadow_sim_retention_gain_pp.is_finite() {
            self.shadow_sim_retention_gain_pp
        } else {
            0.0
        };
        let _ = writeln!(
            out,
            "# HELP bulkhead_shadow_sim_retention_gain_pp Latest shadow min-cut healthy retention advantage over naive quarantine in percentage points."
        );
        let _ = writeln!(out, "# TYPE bulkhead_shadow_sim_retention_gain_pp gauge");
        let _ = writeln!(out, "bulkhead_shadow_sim_retention_gain_pp {gain_pp:.3}");

        let _ = writeln!(
            out,
            "# HELP bulkhead_ocsf_exports_total Cumulative OCSF JSON export dispatches by status."
        );
        let _ = writeln!(out, "# TYPE bulkhead_ocsf_exports_total counter");
        let _ = writeln!(
            out,
            "bulkhead_ocsf_exports_total{{status=\"ok\"}} {}",
            self.ocsf_exports_succeeded
        );
        let _ = writeln!(
            out,
            "bulkhead_ocsf_exports_total{{status=\"error\"}} {}",
            self.ocsf_exports_failed
        );

        let _ = writeln!(
            out,
            "# HELP bulkhead_ebpf_attached_programs Active Linux kernel eBPF programs attached via bpf(2)."
        );
        let _ = writeln!(out, "# TYPE bulkhead_ebpf_attached_programs gauge");
        let _ = writeln!(
            out,
            "bulkhead_ebpf_attached_programs {}",
            self.ebpf_attached_programs
        );

        let _ = writeln!(
            out,
            "# HELP bulkhead_process_uptime_seconds Elapsed uptime of bulkheadd in seconds."
        );
        let _ = writeln!(out, "# TYPE bulkhead_process_uptime_seconds gauge");
        let _ = writeln!(
            out,
            "bulkhead_process_uptime_seconds {}",
            self.uptime_seconds
        );

        out
    }
}

/// Handle controlling a running background Prometheus & Kubernetes probe HTTP server.
#[derive(Debug)]
pub struct MetricsServerHandle {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    join_handle: JoinHandle<()>,
}

impl MetricsServerHandle {
    /// Return the actual bound socket address (useful when binding `:0` in tests).
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Gracefully shut down the HTTP observability server and wait for its task to exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

/// Bind a TCP listener for the HTTP observability server.
pub async fn bind_metrics_listener(bind_addr: SocketAddr) -> Result<TcpListener, DaemonError> {
    TcpListener::bind(bind_addr)
        .await
        .map_err(|e| DaemonError::io(bind_addr.to_string(), e))
}

/// Spawn a background Prometheus `/metrics` & Kubernetes `/healthz` + `/readyz` HTTP server.
pub async fn spawn_metrics_server(
    daemon: BulkheadDaemon,
    bind_addr: SocketAddr,
) -> Result<MetricsServerHandle, DaemonError> {
    let listener = bind_metrics_listener(bind_addr).await?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| DaemonError::io(bind_addr.to_string(), e))?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let join_handle = tokio::spawn(async move {
        run_metrics_accept_loop(daemon, listener, shutdown_rx).await;
    });

    Ok(MetricsServerHandle {
        local_addr,
        shutdown_tx,
        join_handle,
    })
}

/// Run the bounded HTTP/1.1 accept loop until `shutdown_rx` signals `true`.
pub async fn run_metrics_accept_loop(
    daemon: BulkheadDaemon,
    listener: TcpListener,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let local_addr = listener.local_addr().ok();
    let conn_sem = Arc::new(Semaphore::new(MAX_METRICS_CONNECTIONS));
    if local_addr.is_some_and(|addr| !addr.ip().is_loopback()) {
        warn!(
            metrics_addr = ?local_addr,
            "bulkhead HTTP observability server bound to non-loopback address; unauthenticated /metrics, /readyz?detail=1, and /events are exposed off-host - restrict access via Kubernetes NetworkPolicy or host firewall"
        );
    }
    info!(
        metrics_addr = ?local_addr,
        max_conns = MAX_METRICS_CONNECTIONS,
        "bulkhead HTTP observability server listening (/metrics, /healthz, /readyz, /events)"
    );

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _peer)) => {
                        match Arc::clone(&conn_sem).try_acquire_owned() {
                            Ok(permit) => {
                                let daemon_clone = daemon.clone();
                                tokio::spawn(async move {
                                    handle_http_connection(daemon_clone, stream, permit).await;
                                });
                            }
                            Err(_) => {
                                warn!(
                                    max_conns = MAX_METRICS_CONNECTIONS,
                                    "rejected HTTP metrics connection: concurrency cap reached"
                                );
                                drop(stream);
                            }
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "failed accepting HTTP observability connection");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }

    info!(metrics_addr = ?local_addr, "bulkhead HTTP observability server stopped");
}

enum ParseRequestOutcome<'a> {
    Valid {
        method: &'a str,
        path: &'a str,
        query: Option<&'a str>,
    },
    TooLarge,
    Malformed,
}

async fn read_bounded_http_request(stream: &mut TcpStream) -> Result<(Vec<u8>, bool), ()> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        let n = stream.read(&mut chunk).await.map_err(|_| ())?;
        if n == 0 {
            return Ok((buf, false));
        }
        let remaining = (MAX_METRICS_REQUEST_BYTES + 1).saturating_sub(buf.len());
        let to_copy = n.min(remaining);
        buf.extend_from_slice(&chunk[..to_copy]);

        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n") {
            let too_large = buf.len() > MAX_METRICS_REQUEST_BYTES;
            return Ok((buf, too_large));
        }
        if buf.len() > MAX_METRICS_REQUEST_BYTES {
            return Ok((buf, true));
        }
    }
}

fn parse_request_line(raw: &[u8], too_large: bool) -> ParseRequestOutcome<'_> {
    if too_large {
        return ParseRequestOutcome::TooLarge;
    }
    let line_end = raw
        .windows(2)
        .position(|w| w == b"\r\n")
        .or_else(|| raw.iter().position(|&b| b == b'\n'))
        .unwrap_or(raw.len());
    let Ok(line) = std::str::from_utf8(&raw[..line_end]) else {
        return ParseRequestOutcome::Malformed;
    };
    let mut parts = line.split_whitespace();
    let Some(method) = parts.next() else {
        return ParseRequestOutcome::Malformed;
    };
    let Some(target) = parts.next() else {
        return ParseRequestOutcome::Malformed;
    };
    let Some(version) = parts.next() else {
        return ParseRequestOutcome::Malformed;
    };
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return ParseRequestOutcome::Malformed;
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    ParseRequestOutcome::Valid {
        method,
        path,
        query,
    }
}

fn query_param<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    let q = query?;
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == key {
            return Some(v);
        }
    }
    None
}

async fn write_http_response(
    stream: &mut TcpStream,
    status_line: &str,
    content_type: &str,
    extra_header: Option<&str>,
    body: &str,
    head_only: bool,
) {
    let mut resp = String::with_capacity(192 + if head_only { 0 } else { body.len() });
    let _ = write!(resp, "HTTP/1.1 {status_line}\r\n");
    let _ = write!(resp, "Content-Type: {content_type}\r\n");
    let _ = write!(resp, "Content-Length: {}\r\n", body.len());
    if let Some(hdr) = extra_header {
        let _ = write!(resp, "{hdr}\r\n");
    }
    resp.push_str("Connection: close\r\n\r\n");
    if !head_only {
        resp.push_str(body);
    }
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn handle_http_connection(
    daemon: BulkheadDaemon,
    mut stream: TcpStream,
    _permit: OwnedSemaphorePermit,
) {
    let timeout = Duration::from_secs(METRICS_CONN_TIMEOUT_SECS);
    let _ = tokio::time::timeout(timeout, async {
        let Ok((raw, too_large)) = read_bounded_http_request(&mut stream).await else {
            return;
        };
        if raw.is_empty() {
            return;
        }

        match parse_request_line(&raw, too_large) {
            ParseRequestOutcome::TooLarge => {
                write_http_response(
                    &mut stream,
                    "431 Request Header Fields Too Large",
                    "text/plain; charset=utf-8",
                    None,
                    "request headers exceed 4096 bytes\n",
                    false,
                )
                .await;
            }
            ParseRequestOutcome::Malformed => {
                write_http_response(
                    &mut stream,
                    "400 Bad Request",
                    "text/plain; charset=utf-8",
                    None,
                    "malformed HTTP/1.1 request\n",
                    false,
                )
                .await;
            }
            ParseRequestOutcome::Valid {
                method,
                path,
                query,
            } => {
                let head_only = match method {
                    "GET" => false,
                    "HEAD" => true,
                    _ => {
                        write_http_response(
                            &mut stream,
                            "405 Method Not Allowed",
                            "text/plain; charset=utf-8",
                            Some("Allow: GET, HEAD"),
                            "method not allowed\n",
                            false,
                        )
                        .await;
                        return;
                    }
                };

                match path {
                    "/healthz" => {
                        let uptime = daemon.uptime_seconds();
                        let mode = daemon.config().mode;
                        let version = env!("CARGO_PKG_VERSION");
                        if daemon
                            .try_health_check_async(Duration::from_millis(500))
                            .await
                        {
                            let body = format!(
                                "{{\"status\":\"ok\",\"version\":\"{version}\",\"mode\":\"{mode}\",\"uptime_seconds\":{uptime}}}\n"
                            );
                            write_http_response(
                                &mut stream,
                                "200 OK",
                                "application/json",
                                None,
                                &body,
                                head_only,
                            )
                            .await;
                        } else {
                            let body = format!(
                                "{{\"status\":\"stalled\",\"version\":\"{version}\",\"mode\":\"{mode}\",\"uptime_seconds\":{uptime}}}\n"
                            );
                            write_http_response(
                                &mut stream,
                                "503 Service Unavailable",
                                "application/json",
                                None,
                                &body,
                                head_only,
                            )
                            .await;
                        }
                    }
                    "/readyz" => {
                        let want_detail = query_param(query, "detail")
                            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
                        if want_detail {
                            let detail = daemon.readiness_detail();
                            let status_line = if detail.ready {
                                "200 OK"
                            } else {
                                "503 Service Unavailable"
                            };
                            match serde_json::to_string(&detail) {
                                Ok(mut body) => {
                                    body.push('\n');
                                    write_http_response(
                                        &mut stream,
                                        status_line,
                                        "application/json",
                                        None,
                                        &body,
                                        head_only,
                                    )
                                    .await;
                                }
                                Err(_) => {
                                    write_http_response(
                                        &mut stream,
                                        "500 Internal Server Error",
                                        "text/plain; charset=utf-8",
                                        None,
                                        "failed to serialize readiness detail\n",
                                        head_only,
                                    )
                                    .await;
                                }
                            }
                        } else {
                            let uptime = daemon.uptime_seconds();
                            let version = env!("CARGO_PKG_VERSION");
                            if daemon.is_ready() {
                                let body = format!(
                                    "{{\"status\":\"ready\",\"version\":\"{version}\",\"uptime_seconds\":{uptime}}}\n"
                                );
                                write_http_response(
                                    &mut stream,
                                    "200 OK",
                                    "application/json",
                                    None,
                                    &body,
                                    head_only,
                                )
                                .await;
                            } else {
                                let body = format!(
                                    "{{\"status\":\"not_ready\",\"version\":\"{version}\",\"uptime_seconds\":{uptime}}}\n"
                                );
                                write_http_response(
                                    &mut stream,
                                    "503 Service Unavailable",
                                    "application/json",
                                    None,
                                    &body,
                                    head_only,
                                )
                                .await;
                            }
                        }
                    }
                    "/events" => {
                        let limit = match query_param(query, "limit") {
                            Some(raw) => match raw.parse::<usize>() {
                                Ok(v) => v.min(MAX_RETAINED_CONTAINMENT_EVENTS),
                                Err(_) => {
                                    write_http_response(
                                        &mut stream,
                                        "400 Bad Request",
                                        "text/plain; charset=utf-8",
                                        None,
                                        "invalid limit query parameter\n",
                                        head_only,
                                    )
                                    .await;
                                    return;
                                }
                            },
                            None => DEFAULT_EVENTS_LIMIT,
                        };
                        let since_seq = match query_param(query, "since_seq") {
                            Some(raw) => match raw.parse::<u64>() {
                                Ok(v) => v,
                                Err(_) => {
                                    write_http_response(
                                        &mut stream,
                                        "400 Bad Request",
                                        "text/plain; charset=utf-8",
                                        None,
                                        "invalid since_seq query parameter\n",
                                        head_only,
                                    )
                                    .await;
                                    return;
                                }
                            },
                            None => 0,
                        };
                        let format_ndjson = match query_param(query, "format") {
                            None => false,
                            Some(v) if v.eq_ignore_ascii_case("json") => false,
                            Some(v) if v.eq_ignore_ascii_case("ndjson") => true,
                            Some(_) => {
                                write_http_response(
                                    &mut stream,
                                    "400 Bad Request",
                                    "text/plain; charset=utf-8",
                                    None,
                                    "unsupported format query parameter (expected json or ndjson)\n",
                                    head_only,
                                )
                                .await;
                                return;
                            }
                        };

                        if format_ndjson {
                            let events = daemon.recent_events(since_seq, limit);
                            let mut body = String::new();
                            for ev in &events {
                                match serde_json::to_string(ev) {
                                    Ok(line) => {
                                        body.push_str(&line);
                                        body.push('\n');
                                    }
                                    Err(_) => {
                                        write_http_response(
                                            &mut stream,
                                            "500 Internal Server Error",
                                            "text/plain; charset=utf-8",
                                            None,
                                            "failed to serialize containment event\n",
                                            head_only,
                                        )
                                        .await;
                                        return;
                                    }
                                }
                            }
                            write_http_response(
                                &mut stream,
                                "200 OK",
                                "application/x-ndjson",
                                None,
                                &body,
                                head_only,
                            )
                            .await;
                        } else {
                            let envelope = daemon.events_response(since_seq, limit);
                            match serde_json::to_string(&envelope) {
                                Ok(mut body) => {
                                    body.push('\n');
                                    write_http_response(
                                        &mut stream,
                                        "200 OK",
                                        "application/json",
                                        None,
                                        &body,
                                        head_only,
                                    )
                                    .await;
                                }
                                Err(_) => {
                                    write_http_response(
                                        &mut stream,
                                        "500 Internal Server Error",
                                        "text/plain; charset=utf-8",
                                        None,
                                        "failed to serialize containment events\n",
                                        head_only,
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                    "/metrics" => {
                        let body = daemon.metrics_snapshot().render_prometheus();
                        write_http_response(
                            &mut stream,
                            "200 OK",
                            "text/plain; version=0.0.4; charset=utf-8",
                            None,
                            &body,
                            head_only,
                        )
                        .await;
                    }
                    _ => {
                        debug!(path, "unknown HTTP observability path");
                        write_http_response(
                            &mut stream,
                            "404 Not Found",
                            "text/plain; charset=utf-8",
                            None,
                            "not found\n",
                            head_only,
                        )
                        .await;
                    }
                }
            }
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_request_line_preserves_query_string_and_rejects_malformed() {
        match parse_request_line(b"GET /readyz?detail=1 HTTP/1.1\r\nHost: x\r\n\r\n", false) {
            ParseRequestOutcome::Valid {
                method,
                path,
                query,
            } => {
                assert_eq!(method, "GET");
                assert_eq!(path, "/readyz");
                assert_eq!(query, Some("detail=1"));
            }
            _ => panic!("expected Valid"),
        }

        match parse_request_line(
            b"GET /events?since_seq=5&limit=20&format=ndjson HTTP/1.1\r\n\r\n",
            false,
        ) {
            ParseRequestOutcome::Valid {
                method,
                path,
                query,
            } => {
                assert_eq!(method, "GET");
                assert_eq!(path, "/events");
                assert_eq!(query, Some("since_seq=5&limit=20&format=ndjson"));
            }
            _ => panic!("expected Valid"),
        }

        match parse_request_line(b"HEAD /metrics HTTP/1.0\r\n\r\n", false) {
            ParseRequestOutcome::Valid {
                method,
                path,
                query,
            } => {
                assert_eq!(method, "HEAD");
                assert_eq!(path, "/metrics");
                assert_eq!(query, None);
            }
            _ => panic!("expected Valid"),
        }

        assert!(matches!(
            parse_request_line(b"GET /metrics HTTP/1.1\r\n\r\n", true),
            ParseRequestOutcome::TooLarge
        ));
        assert!(matches!(
            parse_request_line(b"GET /metrics HTTP/2.0\r\n\r\n", false),
            ParseRequestOutcome::Malformed
        ));
        assert!(matches!(
            parse_request_line(&[0xff, 0xfe, b'\n'], false),
            ParseRequestOutcome::Malformed
        ));
    }

    #[test]
    fn query_param_parses_multiple_keys_empty_segments_and_bare_flags() {
        let q = Some("since_seq=42&detail=true&format=ndjson");
        assert_eq!(query_param(q, "since_seq"), Some("42"));
        assert_eq!(query_param(q, "detail"), Some("true"));
        assert_eq!(query_param(q, "format"), Some("ndjson"));
        assert_eq!(query_param(q, "missing"), None);
        assert_eq!(query_param(None, "detail"), None);
        assert_eq!(query_param(Some("&&detail=1&flag"), "detail"), Some("1"));
        assert_eq!(query_param(Some("&&detail=1&flag"), "flag"), Some(""));
    }

    #[test]
    fn mincut_histogram_exact_bucket_boundaries_and_overflow_bucket() {
        let h = MincutLatencyHistogram::new();
        h.observe_us(25);
        h.observe_us(50);
        h.observe_us(180_000);
        h.observe_us(180_001);
        h.observe_us(1_000_000);

        let snap = h.snapshot();
        assert_eq!(snap.count, 5);
        assert_eq!(snap.sum_us, 25 + 50 + 180_000 + 180_001 + 1_000_000);
        assert_eq!(snap.cumulative_buckets[0], 1); // <= 25
        assert_eq!(snap.cumulative_buckets[1], 2); // <= 50
        assert_eq!(snap.cumulative_buckets[9], 3); // <= 180_000
        assert_eq!(snap.cumulative_buckets[10], 5); // +Inf
    }

    #[test]
    fn prometheus_renderer_clamps_non_finite_siem_ratio_safely() {
        for (raw, expected) in [
            (f64::NAN, "0.000000"),
            (f64::INFINITY, "0.000000"),
            (f64::NEG_INFINITY, "0.000000"),
            (1.75, "1.000000"),
            (-0.25, "0.000000"),
            (0.75, "0.750000"),
        ] {
            let snap = DaemonMetricsSnapshot {
                edges_ingested_total: 0,
                graph_nodes: 0,
                graph_edges: 0,
                graph_arena_bytes: 0,
                ringbuf_fill_pct: 0,
                backpressure_throttled_total: 0,
                backpressure_pinned_bypassed_total: 0,
                mincut_histogram: MincutLatencyHistogram::new().snapshot(),
                siem_compression_ratio: raw,
                alerts_jit_llm_beacon: 0,
                alerts_jit_llm_exec_chain: 0,
                alerts_cheat_canary_trip: 0,
                alerts_actplane_taint_exfil: 0,
                kill_signals_generated: 0,
                kill_signals_delivered: 0,
                active_shields: 0,
                watchdog_disabled: false,
                shields_expired_revoked: 0,
                shadow_sim_runs: 0,
                shadow_sim_retention_gain_pp: 0.0,
                ocsf_exports_succeeded: 0,
                ocsf_exports_failed: 0,
                ebpf_attached_programs: 0,
                uptime_seconds: 0,
            };
            let rendered = snap.render_prometheus();
            assert!(
                rendered.contains(&format!("bulkhead_siem_compression_ratio {expected}\n")),
                "raw={raw} rendered={rendered}"
            );
        }
    }
}
