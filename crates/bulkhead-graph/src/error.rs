//! Error types for `bulkhead-graph`.

use bulkhead_protocol::ProtocolError;
use thiserror::Error;

/// Unified error type for the BULKHEAD causal DAG, backpressure controller, compressor, and matcher.
#[derive(Debug, Error)]
pub enum GraphError {
    /// Underlying wire protocol error.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    /// Edge payload contained an invalid op_code or malformed metadata.
    #[error("invalid causal edge: {0}")]
    InvalidEdge(String),

    /// Requested node identifier does not exist in the graph.
    #[error("unknown graph node id: {0}")]
    UnknownNode(u32),

    /// Arena memory budget could not admit a new node because all resident nodes are pinned.
    #[error("causal graph arena budget ({budget_bytes} bytes) exhausted by pinned ancestors")]
    ArenaBudgetExhausted {
        /// Configured hard arena byte ceiling.
        budget_bytes: usize,
    },
}
