//! Error types for the BULKHEAD host JIT-LLM sniffer, passive `CHeaT` canary monitor,
//! and unified detection engine.

use thiserror::Error;

/// Unified error type returned by `bulkhead-sniffer` APIs.
#[derive(Debug, Error)]
pub enum SnifferError {
    /// Invalid configuration parameter supplied to a detector or engine.
    #[error("invalid sniffer configuration for `{field}`: {reason}")]
    InvalidConfig {
        /// Configuration field name.
        field: &'static str,
        /// Reason the field failed validation.
        reason: String,
    },

    /// Invalid canary definition (empty identifier, empty match surface, or registry full).
    #[error("invalid canary specification: {0}")]
    InvalidCanary(String),

    /// Attempted to register a canary with an ID that already exists in the registry.
    #[error("duplicate canary id `{0}`")]
    DuplicateCanary(String),

    /// Referenced canary identifier was not found in the registry.
    #[error("canary id `{0}` not found")]
    CanaryNotFound(String),

    /// Underlying `bulkhead-protocol` serialization or cryptographic signing error.
    #[error("protocol error: {0}")]
    Protocol(#[from] bulkhead_protocol::ProtocolError),

    /// Underlying `bulkhead-graph` causal DAG ingestion error.
    #[error("graph error: {0}")]
    Graph(#[from] bulkhead_graph::GraphError),

    /// Filesystem I/O failure when materializing an optional decoy file trap.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
