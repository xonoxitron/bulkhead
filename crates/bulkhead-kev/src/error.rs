//! Error types for the BULKHEAD RAM-KEV reachability profiler and post-disclosure `.bee`
//! shield engine.

use bulkhead_protocol::ProtocolError;
use thiserror::Error;

/// Unified error type returned by all `bulkhead-kev` operations.
#[derive(Debug, Error)]
pub enum KevError {
    /// Filesystem or `/proc` I/O failure.
    #[error("I/O error at `{path}`: {source}")]
    Io {
        /// Path that caused the I/O error.
        path: String,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// ELF binary or shared library parsing failure (`goblin`).
    #[error("ELF parsing error for `{path}`: {reason}")]
    ElfParse {
        /// Path or identifier of the ELF object.
        path: String,
        /// Human-readable parse error detail.
        reason: String,
    },

    /// Malformed line encountered while parsing `/proc/<pid>/maps`.
    #[error("invalid /proc maps line {line_number}: {reason}")]
    ProcMapsParse {
        /// 1-indexed line number in the maps file.
        line_number: usize,
        /// Human-readable reason the line failed parsing.
        reason: String,
    },

    /// Underlying `bulkhead-protocol` cryptographic or policy verification error.
    #[error("protocol verification failed: {0}")]
    Protocol(#[from] ProtocolError),

    /// Post-disclosure `.bee` shield rejected during admission verification.
    #[error("post-disclosure .bee shield rejected: {0}")]
    ShieldRejected(String),

    /// Artifact payload BLAKE3 digest did not match the signed manifest commitment.
    #[error("artifact BLAKE3 digest mismatch: expected `{expected}`, computed `{actual}`")]
    ArtifactDigestMismatch {
        /// Digest committed inside `BeeShieldManifest.artifact_blake3`.
        expected: String,
        /// Actual digest computed over the artifact bytes.
        actual: String,
    },

    /// Static-template `.bee` predicate specification failed deterministic validation.
    #[error("invalid static-template .bee predicate: {0}")]
    InvalidPredicate(String),

    /// Active static-template slot count exceeded `bpfence_fsm.bpf.c`'s bounded cap.
    #[error("static-template .bee slot capacity exceeded: {requested} > max {max}")]
    SlotCapacityExceeded {
        /// Requested number of static slots.
        requested: usize,
        /// Hard bounded slot ceiling (`BULKHEAD_BEE_SCAN_SLOTS = 8`).
        max: usize,
    },

    /// Invalid or unsafe `.bee` OCI tar capsule (`application/vnd.bulkhead.bee.v1+tar`).
    #[error("invalid .bee OCI capsule: {0}")]
    InvalidCapsule(String),

    /// Invalid shadow-gate configuration or empty required oracle corpus.
    #[error("shadow gate error: {0}")]
    ShadowGate(String),

    /// Invalid authenticated-cohort watchdog configuration.
    #[error("watchdog configuration error: {0}")]
    WatchdogConfig(String),

    /// Bounded `wasmi` `EnvoyWasm` `.bee` runtime compilation or execution error.
    #[error("EnvoyWasm runtime error: {0}")]
    WasmRuntime(String),

    /// JSON encoding or decoding failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Persistent RAM-KEV disk cache file failed size, schema, or BLAKE3 integrity validation.
    #[error("corrupt RAM-KEV disk cache at `{path}`: {reason}")]
    CacheCorrupt {
        /// Path to the corrupted or tampered cache file.
        path: String,
        /// Human-readable corruption or integrity failure detail.
        reason: String,
    },

    /// Host library baseline file failed schema or structural validation.
    #[error("invalid host library baseline at `{path}`: {reason}")]
    InvalidBaseline {
        /// Path or identifier of the baseline source.
        path: String,
        /// Human-readable validation failure detail.
        reason: String,
    },
}
