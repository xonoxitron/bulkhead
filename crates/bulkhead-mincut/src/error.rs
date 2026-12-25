//! Typed error definitions for the **BULKHEAD** Airlock min-cut containment engine.

use bulkhead_protocol::ProtocolError;
use thiserror::Error;

/// Errors returned by Dinic max-flow / min-cut solving, containment planning, and shadow simulation.
#[derive(Debug, Error)]
pub enum MincutError {
    /// Vertex index fell outside `0..node_count`.
    #[error("vertex index {index} out of bounds for graph with {node_count} nodes")]
    InvalidNodeIndex {
        /// Supplied vertex index.
        index: usize,
        /// Total vertices in the flow network.
        node_count: usize,
    },

    /// Edge capacity was negative or `NaN`.
    #[error("invalid edge capacity {capacity} on edge ({from} -> {to}): must be non-negative and non-NaN")]
    InvalidCapacity {
        /// Source vertex index.
        from: usize,
        /// Destination vertex index.
        to: usize,
        /// Rejected capacity value.
        capacity: f64,
    },

    /// Source and sink vertices were identical in a flow query.
    #[error("source and sink vertices must be distinct (got vertex {0})")]
    SourceEqualsSink(usize),

    /// No compromised source nodes could be resolved from the request or incoming trigger.
    #[error("containment request contained no resolvable compromised source nodes")]
    NoCompromisedSources,

    /// A referenced `CausalGraph` node ID does not exist in the current graph arena.
    #[error("unknown causal graph node id {0}")]
    UnknownNode(u32),

    /// Planner configuration failed validation.
    #[error("invalid airlock planner configuration: {0}")]
    InvalidConfig(String),

    /// Underlying wire protocol / Ed25519 verification or NDJSON framing error.
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
}
