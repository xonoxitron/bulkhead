//! Error types for the BULKHEAD canonical wire protocol crate.

use thiserror::Error;

/// Errors raised when decoding or authenticating a 16-byte `X-Caplock-Lineage` header.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LineageError {
    /// Header string is not strictly 32 lowercase ASCII hex characters (`[0-9a-f]{32}`).
    #[error("invalid X-Caplock-Lineage hex format (expected 32 lowercase hex chars)")]
    InvalidHexFormat,
    /// Raw byte slice does not have length 16.
    #[error("invalid X-Caplock-Lineage byte length: expected 16, got {0}")]
    InvalidLength(usize),
    /// 12-bit truncated SipHash-2-4 tag failed constant-time verification (possible forgery).
    #[error("invalid X-Caplock-Lineage SipHash-2-4 MAC12 tag")]
    InvalidMac,
}

/// Unified error type for BULKHEAD wire protocol serialization, verification, and framing.
#[derive(Debug, Error)]
pub enum ProtocolError {
    /// RFC 8785 JCS serialization error.
    #[error("JCS serialization error: {0}")]
    JcsSerialize(String),

    /// RFC 8785 forbids `NaN` and `±Infinity` JSON numbers.
    #[error("RFC 8785 JCS rejects non-finite floating-point numbers")]
    JcsNonFiniteNumber,

    /// Number could not be represented as i64, u64, or finite f64.
    #[error("unsupported JSON number representation in RFC 8785 JCS")]
    JcsUnsupportedNumber,

    /// Expected a JSON object when stripping signature fields.
    #[error("expected top-level JSON object for canonical signing payload")]
    ExpectedJsonObject,

    /// Standard JSON encoding/decoding failure.
    #[error("JSON codec error: {0}")]
    Json(#[from] serde_json::Error),

    /// `X-Caplock-Lineage` parsing or MAC error.
    #[error(transparent)]
    Lineage(#[from] LineageError),

    /// Wire signature encoding or prefix is malformed.
    #[error("malformed signature encoding: {0}")]
    MalformedSignature(String),

    /// Ed25519 `verify_strict` cryptographic check failed.
    #[error("Ed25519 strict signature verification failed")]
    InvalidSignature,

    /// No trusted verifying key matched any signature `keyid` in a DSSE envelope.
    #[error("no trusted signing key matched DSSE envelope signatures")]
    UntrustedKey,

    /// Base64 decoding error.
    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),

    /// Hex decoding error.
    #[error("hex decode error: {0}")]
    Hex(#[from] hex::FromHexError),

    /// Schema identifier or payload type mismatch.
    #[error("schema mismatch: expected `{expected}`, got `{actual}`")]
    SchemaMismatch {
        /// Expected schema URI or identifier.
        expected: String,
        /// Actual value received on the wire.
        actual: String,
    },

    /// Required field failed validation or structural invariant.
    #[error("invalid wire field `{field}`: {reason}")]
    InvalidField {
        /// Wire field name.
        field: &'static str,
        /// Human-readable reason for rejection.
        reason: String,
    },

    /// Message timestamp fell outside the allowed freshness skew window.
    #[error("stale or future timestamp: message_ms={message_ms}, now_ms={now_ms}, max_skew_ms={max_skew_ms}")]
    StaleTimestamp {
        /// Timestamp inside the wire message (ms).
        message_ms: u64,
        /// Local reference time (ms).
        now_ms: u64,
        /// Maximum permitted absolute drift (ms).
        max_skew_ms: u64,
    },

    /// Binary frame length mismatch (e.g., 64B `CausalEdge` or 92B `EpochRevocationFrameV1`).
    #[error("invalid binary frame length: expected {expected} bytes, got {actual}")]
    InvalidFrameLength {
        /// Expected exact byte size.
        expected: usize,
        /// Actual slice byte size.
        actual: usize,
    },

    /// NDJSON Unix domain socket frame exceeded the 64 KiB limit.
    #[error("NDJSON UDS frame exceeded {max} byte limit (got {actual} bytes)")]
    FrameTooLarge {
        /// Maximum allowed frame length in bytes.
        max: usize,
        /// Observed frame length in bytes.
        actual: usize,
    },

    /// NDJSON frame contained illegal embedded newline characters.
    #[error("NDJSON frame must be a single compact line without embedded newlines")]
    InvalidNdjsonFraming,

    /// Post-disclosure `.bee` shield manifest violated a hard architectural guardrail.
    #[error("post-disclosure .bee policy violation: {0}")]
    BeePolicyViolation(String),

    /// Underlying I/O error during framed stream read/write.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
