//! Error types for atomic pre-prune forensics, persistence hunting, and EU CRA bundle verification.

use thiserror::Error;

/// Unified error type returned by `bulkhead-forensics` inspectors, hunters, and bundle verifiers.
#[derive(Debug, Error)]
pub enum ForensicsError {
    /// I/O error tagged with the affected path.
    #[error("I/O error on `{path}`: {source}")]
    IoPath {
        /// Filesystem or archive path where the I/O failure occurred.
        path: String,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Generic I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Wire protocol, signature, or JCS verification error.
    #[error("protocol error: {0}")]
    Protocol(#[from] bulkhead_protocol::ProtocolError),

    /// JSON encoding or decoding failure.
    #[error("JSON codec error: {0}")]
    Json(#[from] serde_json::Error),

    /// Target PID directory does not exist under the configured proc root.
    #[error("process {pid} not found under `{proc_root}`")]
    ProcessNotFound {
        /// Numeric Linux PID.
        pid: u32,
        /// Configured `/proc` root directory.
        proc_root: String,
    },

    /// Reject unsafe archive paths (absolute paths, `..` traversal, NUL bytes, or non-regular files).
    #[error("unsafe archive entry `{0}` rejected")]
    UnsafeArchivePath(String),

    /// Required artifact or manifest entry was missing from the forensic bundle.
    #[error("missing required forensic bundle entry `{0}`")]
    MissingBundleEntry(String),

    /// Duplicate entry path inside an archive (potential shadow/overwrite tampering).
    #[error("duplicate archive entry `{0}`")]
    DuplicateBundleEntry(String),

    /// Entry present in archive that was not committed in the signed Merkle manifest.
    #[error("unmanifested archive entry `{0}`")]
    UnmanifestedArchiveEntry(String),

    /// Cryptographic digest mismatch for a bundle entry.
    #[error(
        "entry `{entry}` {algorithm} digest mismatch: expected `{expected}`, actual `{actual}`"
    )]
    EntryDigestMismatch {
        /// Archive path of the mismatched entry.
        entry: String,
        /// Digest algorithm (`blake3` or `sha256`).
        algorithm: &'static str,
        /// Expected digest recorded in the signed manifest.
        expected: String,
        /// Recomputed digest over the actual entry bytes.
        actual: String,
    },

    /// Byte-size mismatch for a bundle entry.
    #[error("entry `{entry}` size mismatch: expected {expected} bytes, actual {actual} bytes")]
    EntrySizeMismatch {
        /// Archive path of the mismatched entry.
        entry: String,
        /// Expected byte length from the manifest.
        expected: u64,
        /// Actual byte length observed in the archive.
        actual: u64,
    },

    /// Recomputed BLAKE3 Merkle root did not match the signed manifest root.
    #[error("BLAKE3 Merkle root mismatch: expected `{expected}`, actual `{actual}`")]
    MerkleRootMismatch {
        /// Signed Merkle root recorded in `manifest.json`.
        expected: String,
        /// Recomputed Merkle root across verified entries.
        actual: String,
    },

    /// Higher-level semantic cross-check failed (e.g. DSSE finding diverges from EU CRA bundle).
    #[error("forensic bundle integrity violation: {0}")]
    IntegrityViolation(String),

    /// Bounded staging or decompression cap exceeded (anti-OOM / anti-zip-bomb guardrail).
    #[error("forensic size budget exceeded: {actual} bytes > limit {limit} bytes")]
    SizeLimitExceeded {
        /// Observed or requested total byte size.
        actual: u64,
        /// Hard configured ceiling in bytes.
        limit: u64,
    },
}

impl ForensicsError {
    /// Construct an [`ForensicsError::IoPath`] from any path-like reference and `std::io::Error`.
    pub fn io_path(path: impl Into<String>, source: std::io::Error) -> Self {
        Self::IoPath {
            path: path.into(),
            source,
        }
    }
}
