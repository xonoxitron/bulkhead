//! Structured error types for `bulkhead-daemon` (`bulkheadd`).

use std::path::PathBuf;

use thiserror::Error;

/// Unified error type returned by [`crate::BulkheadDaemon`] and its UDS/config subsystems.
#[derive(Debug, Error)]
pub enum DaemonError {
    /// Invalid daemon configuration or CLI parameter.
    #[error("invalid daemon configuration: {0}")]
    InvalidConfig(String),

    /// Invalid Ed25519 or SipHash key format.
    #[error("invalid key material ({context}): {reason}")]
    InvalidKey {
        /// Key role (e.g., `node_key`, `caplock_pubkey`, `lineage_key`).
        context: &'static str,
        /// Human-readable validation failure.
        reason: String,
    },

    /// Filesystem or Unix Domain Socket I/O failure.
    #[error("I/O error on `{path}`: {source}")]
    Io {
        /// Path or socket involved in the failed I/O operation.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Async UDS request or response exceeded timeout.
    #[error("Unix socket operation timed out on `{path}` after {timeout_ms}ms")]
    UdsTimeout {
        /// Target Unix Domain Socket path.
        path: PathBuf,
        /// Timeout ceiling in milliseconds.
        timeout_ms: u64,
    },

    /// Wire protocol, signature, or framing violation.
    #[error("protocol error: {0}")]
    Protocol(#[from] bulkhead_protocol::ProtocolError),

    /// Causal graph ingestion or backpressure error.
    #[error("causal graph error: {0}")]
    Graph(#[from] bulkhead_graph::GraphError),

    /// Airlock Dinic min-cut or soft-fence planning error.
    #[error("airlock min-cut error: {0}")]
    Mincut(#[from] bulkhead_mincut::MincutError),

    /// Host JIT-LLM sniffer or passive canary error.
    #[error("sniffer error: {0}")]
    Sniffer(#[from] bulkhead_sniffer::SnifferError),

    /// Atomic pre-prune forensics or EU CRA bundle error.
    #[error("forensics error: {0}")]
    Forensics(#[from] bulkhead_forensics::ForensicsError),

    /// Live RAM-KEV profiler, `.bee` admission, or watchdog error.
    #[error("RAM-KEV / shield error: {0}")]
    Kev(#[from] bulkhead_kev::KevError),

    /// JSON serialization or deserialization failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// TOML config file deserialization failure.
    #[error("TOML config error: {0}")]
    Toml(#[from] toml::de::Error),

    /// Missing verifying key for authenticating inbound `CAPLOCK` triggers.
    #[error("CAPLOCK verifying public key not configured; refusing unauthenticated trigger")]
    MissingCaplockVerifyingKey,

    /// Requested `.bee` shield watchdog was not registered.
    #[error("no active watchdog registered for shield `{0}`")]
    UnknownWatchdog(String),

    /// Post-disclosure `.bee` shield operations rejected because `shields.post_disclosure_bee_enabled` is false.
    #[error("post-disclosure .bee shields are disabled by configuration (`shields.post_disclosure_bee_enabled = false`)")]
    ShieldsDisabled,

    /// Post-disclosure `.bee` shield violated configured daemon policy (e.g., `shields.max_ttl_days`).
    #[error("post-disclosure .bee shield policy violation: {0}")]
    ShieldPolicyViolation(String),

    /// OCSF telemetry export configuration or dispatch error.
    #[error("OCSF export error: {0}")]
    OcsfExport(String),

    /// Linux eBPF `.bpf.o` CO-RE verification or kernel `bpf(2)` load/attach failure.
    #[error("eBPF CO-RE load/verify failed: {0}")]
    EbpfLoadFailed(String),

    /// Strict eBPF CO-RE / LSM pre-flight check failed on host startup.
    #[error(
        "eBPF strict pre-flight failed ({} unmet prerequisites): {}",
        reasons.len(),
        reasons.join("; ")
    )]
    EbpfPreflightFailed {
        /// Human-readable descriptions of every unmet strict eBPF prerequisite.
        reasons: Vec<String>,
    },
}

impl DaemonError {
    /// Wrap a `std::io::Error` with its associated filesystem/socket path.
    #[must_use]
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
