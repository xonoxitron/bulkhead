//! OCSF v1.3.0 `SecurityFinding`, `CausalSubgraph`, `ObservedEdgeV1` + DSSE Exporter,
//! and EU Cyber Resilience Act (`EU-2024-2847`) `<24h` Incident Bundle models.

use std::collections::BTreeMap;

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::bundle::{
    sign_dsse_statement, verify_dsse_envelope, DsseEnvelope, Subject, DSSE_IN_TOTO_PAYLOAD_TYPE,
    IN_TOTO_STATEMENT_V1,
};
use crate::error::ProtocolError;
use crate::jcs::{
    canonicalize_jcs, ed25519_keyid, sha256_digest_str, sign_domain_jcs, verify_domain_jcs,
};

/// Canonical OCSF version emitted by `BULKHEAD`.
pub const OCSF_VERSION: &str = "1.3.0";

/// Canonical schema string for `ObservedEdge` (`BULKHEAD` → `IRONFORGE` v1 wire contract).
pub const OCSF_OBSERVED_EDGE_SCHEMA_V1: &str = "ocsf.bulkhead.observed_edge/v1";

/// Canonical `in-toto` predicateType URI for DSSE-signed `ObservedEdgeV1` export batches.
pub const OBSERVED_EDGES_PREDICATE_V1: &str = "https://bulkhead.dev/ObservedEdges/v1";

/// Canonical schema string for OCSF `SecurityFinding` envelopes.
pub const OCSF_SECURITY_FINDING_SCHEMA_V1: &str = "ocsf.bulkhead.security_finding/v1";

/// Domain separator for signed `CausalSubgraph` records.
pub const CAUSAL_SUBGRAPH_DOMAIN_SEP: &[u8] = b"ocsf.causal_subgraph/v1\0";

/// OCSF class UID for Process Activity.
pub const OCSF_CLASS_PROCESS_ACTIVITY: u32 = 1007;
/// OCSF class UID for Security Finding.
pub const OCSF_CLASS_SECURITY_FINDING: u32 = 2001;
/// OCSF class UID for Detection Finding.
pub const OCSF_CLASS_DETECTION_FINDING: u32 = 2004;
/// OCSF class UID for Network Activity.
pub const OCSF_CLASS_NETWORK_ACTIVITY: u32 = 4001;

/// EU Cyber Resilience Act regulation reference (`Reg. 2024/2847`).
pub const EU_CRA_REGULATION: &str = "EU-2024-2847";
/// Statutory early-warning reporting window in hours for active exploitation under EU CRA.
pub const EU_CRA_EARLY_WARNING_HOURS: u32 = 24;
/// Canonical schema string for signed `<24h` EU CRA incident bundles.
pub const EU_CRA_INCIDENT_SCHEMA_V1: &str = "bulkhead.eu_cra.incident_bundle/v1";
/// Domain separator for signed `<24h` EU CRA incident bundles.
pub const EU_CRA_INCIDENT_DOMAIN_SEP: &[u8] = b"bulkhead.eu_cra.incident_bundle/v1\0";

/// OCSF v1.3.0 severity identifiers.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OcsfSeverityId {
    /// Unknown severity (`0`).
    Unknown = 0,
    /// Informational (`1`).
    Informational = 1,
    /// Low (`2`).
    Low = 2,
    /// Medium (`3`).
    Medium = 3,
    /// High (`4`).
    High = 4,
    /// Critical (`5`).
    Critical = 5,
    /// Fatal (`6`).
    Fatal = 6,
}

/// Target sink kind carried in `ObservedEdge` (`BULKHEAD` → `IRONFORGE` v1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ObservedSinkKind {
    /// TLS-encrypted network connection.
    #[serde(rename = "NETWORK_TLS")]
    NetworkTls,
    /// Plain TCP network connection.
    #[serde(rename = "NETWORK_TCP")]
    NetworkTcp,
    /// Filesystem read access.
    #[serde(rename = "FILE_READ")]
    FileRead,
    /// Filesystem write access.
    #[serde(rename = "FILE_WRITE")]
    FileWrite,
    /// Inter-process pipe or Unix socket.
    #[serde(rename = "IPC_PIPE")]
    IpcPipe,
    /// Anonymous in-memory execution (`memfd_create` / `PROT_EXEC`).
    #[serde(rename = "MEMFD_EXEC")]
    MemfdExec,
    /// Cloud control-plane / metadata API sink.
    #[serde(rename = "CLOUD_API")]
    CloudApi,
    /// Asynchronous message bus / queue / shared store (Kafka/Redis/SQS).
    #[serde(rename = "ASYNC_BUS")]
    AsyncBus,
}

/// OCSF `ObservedEdge` record (`BULKHEAD` → `IRONFORGE` v1 wire contract).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedEdge {
    /// Must equal [`OCSF_OBSERVED_EDGE_SCHEMA_V1`].
    pub schema: String,
    /// OCSF schema version (`"1.3.0"`).
    pub ocsf_version: String,
    /// OCSF class UID (`4001` Network | `1007` Process | `2004` Detection Finding).
    pub class_uid: u32,
    /// 32-char lowercase hex OpenTelemetry `trace_id`.
    pub trace_id: String,
    /// Observation timestamp in Unix milliseconds.
    pub observed_at_ms: u64,
    /// SPIFFE ID of the reporting `BULKHEAD` node.
    pub node_spiffe_id: String,
    /// Source executable path or process label.
    pub source_proc: String,
    /// Optional ELF `NT_GNU_BUILD_ID` hex of the source binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_elf_build_id: Option<String>,
    /// Optional entry-point / function / route hint for `IRONFORGE` ledger matching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_entry_hint: Option<String>,
    /// Canonical destination sink URI (e.g. `tls://postgres-ledger:5432`).
    pub sink_uri: String,
    /// Sink classification.
    pub sink_kind: ObservedSinkKind,
    /// Optional 32-char lowercase hex `X-Caplock-Lineage` observed on this edge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_hex: Option<String>,
    /// Confidentiality taint bitmask (`u32`).
    pub taint_c: u32,
    /// Integrity taint lattice bitmask (`u16`).
    pub taint_i: u16,
    /// Aggregated edge count (reflects 60%–80% SIEM compression).
    pub count: u64,
    /// First-seen Unix timestamp (ms) in this aggregation window.
    pub first_seen_ms: u64,
    /// Last-seen Unix timestamp (ms) in this aggregation window.
    pub last_seen_ms: u64,
    /// True if this edge matched `BuildTrustBundle/v1` `expected_service_edges`.
    pub matches_bundle_baseline: bool,
    /// Optional reference to an atomic forensics reproducer artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reproducer_ref: Option<String>,
}

/// Alias matching the prompt's `ObservedEdgeV1` identifier.
pub type ObservedEdgeV1 = ObservedEdge;

/// Node inside a compressed OCSF [`CausalSubgraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalSubgraphNode {
    /// Stable node identifier within this subgraph.
    pub node_id: u32,
    /// Node category (`PROCESS` | `SOCKET` | `FILE` | `MEMFD` | `BPF_PROG` | `CANARY` | `SINK`).
    pub kind: String,
    /// Human-readable label (executable path, URI, or kernel object descriptor).
    pub label: String,
    /// Container/pod cgroup v2 identifier.
    pub cgroup_id: u64,
    /// Associated lineage epoch (`16-char lowercase hex`).
    pub epoch_prefix: String,
    /// Effective confidentiality taint mask.
    pub taint_c: u32,
    /// Effective integrity taint mask.
    pub taint_i: u16,
    /// True if this node is pinned as an untrusted/causal ancestor root.
    pub pinned_ancestor: bool,
    /// True if this node belongs to a declared multi-tenant shared daemon.
    pub is_shared_daemon: bool,
    /// True if this node is a protected high-value sink (`T`).
    pub is_protected_sink: bool,
}

/// Aggregated directed edge inside a compressed OCSF [`CausalSubgraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalSubgraphEdge {
    /// Source node ID in [`CausalSubgraph::nodes`].
    pub src_node_id: u32,
    /// Destination node ID in [`CausalSubgraph::nodes`].
    pub dst_node_id: u32,
    /// Canonical operation label (`FORK`, `EXEC`, `OPEN`, `MMAP_X`, `MEMFD`, `CONNECT`, `TLS`, `BPF`, `CANARY`).
    pub op: String,
    /// Number of raw kernel events collapsed into this causal edge.
    pub count: u64,
    /// Confidentiality taint bitmask joined across collapsed events.
    pub taint_c: u32,
    /// Integrity taint bitmask joined across collapsed events.
    pub taint_i: u16,
    /// First-seen Unix timestamp (ms).
    pub first_seen_ms: u64,
    /// Last-seen Unix timestamp (ms).
    pub last_seen_ms: u64,
    /// Whether this edge matched `BuildTrustBundle/v1` baseline (`None` if no bundle loaded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matches_baseline: Option<bool>,
    /// True if this edge was ancestor-pinned and immune to backpressure throttling.
    pub ancestor_pinned: bool,
}

/// Distilled, signed OCSF causal subgraph emitted after 60%–80% SIEM compression.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CausalSubgraph {
    /// Unique UUIDv7 identifier for this subgraph export.
    pub subgraph_id: String,
    /// SPIFFE ID of the reporting `BULKHEAD` node.
    pub node_spiffe_id: String,
    /// Window start timestamp in Unix milliseconds.
    pub window_start_ms: u64,
    /// Window end timestamp in Unix milliseconds.
    pub window_end_ms: u64,
    /// Causal root PIDs preserved via ancestor-pinning.
    pub root_pids: Vec<u64>,
    /// Distinct 16-char lowercase hex `epoch_prefix` values represented.
    pub lineage_epochs: Vec<String>,
    /// Deduplicated nodes in the causal subgraph.
    pub nodes: Vec<CausalSubgraphNode>,
    /// Deduplicated aggregated edges in the causal subgraph.
    pub edges: Vec<CausalSubgraphEdge>,
    /// Total raw kernel events ingested during this window.
    pub raw_events_ingested: u64,
    /// Total compressed causal edges emitted in `edges`.
    pub compressed_edges_emitted: u64,
    /// Compression ratio in `[0.0, 1.0]` (`1.0 - emitted / ingested`).
    pub compression_ratio: f64,
    /// Count of ancestor-pinned edges/nodes preserved unconditionally.
    pub ancestor_pinned_count: u64,
    /// Optional Ed25519 signature over `b"ocsf.causal_subgraph/v1\0" || JCS(without "sig")`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

impl CausalSubgraph {
    /// Sign this `CausalSubgraph` in-place.
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), ProtocolError> {
        let sig = sign_domain_jcs(CAUSAL_SUBGRAPH_DOMAIN_SEP, self, &["sig"], signing_key)?;
        self.sig = Some(sig);
        Ok(())
    }

    /// Strictly verify the Ed25519 signature on this `CausalSubgraph`.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), ProtocolError> {
        let sig = self
            .sig
            .as_deref()
            .ok_or_else(|| ProtocolError::MalformedSignature("missing subgraph sig".to_owned()))?;
        verify_domain_jcs(
            CAUSAL_SUBGRAPH_DOMAIN_SEP,
            self,
            &["sig"],
            sig,
            verifying_key,
        )
    }

    /// Compute canonical `"sha256:<64-hex>"` digest over RFC 8785 JCS of this subgraph.
    pub fn sha256_digest(&self) -> Result<String, ProtocolError> {
        let jcs = canonicalize_jcs(self)?;
        Ok(sha256_digest_str(jcs.as_bytes()))
    }
}

/// OCSF v1.3.0 `SecurityFinding` / `DetectionFinding` record emitted by `BULKHEAD`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OcsfSecurityFinding {
    /// Must equal [`OCSF_SECURITY_FINDING_SCHEMA_V1`].
    pub schema: String,
    /// OCSF schema version (`"1.3.0"`).
    pub ocsf_version: String,
    /// OCSF class UID (`2001` Security Finding or `2004` Detection Finding).
    pub class_uid: u32,
    /// OCSF category UID (`2` = Findings).
    pub category_uid: u32,
    /// OCSF activity ID (`1` = Create, `2` = Update, `3` = Close).
    pub activity_id: u32,
    /// OCSF severity level (`0..=6`).
    pub severity_id: u8,
    /// OCSF finding status (`1` = New, `2` = In Progress, `3` = Suppressed, `4` = Resolved).
    pub status_id: u32,
    /// Event detection timestamp in Unix milliseconds.
    pub time_ms: u64,
    /// Globally unique finding identifier (UUIDv7).
    pub finding_uid: String,
    /// Short finding title.
    pub title: String,
    /// Detailed deterministic finding message.
    pub message: String,
    /// SPIFFE ID of the reporting `BULKHEAD` node.
    pub node_spiffe_id: String,
    /// 32-char lowercase hex OpenTelemetry `trace_id`.
    pub trace_id: String,
    /// Optional 32-char lowercase hex `X-Caplock-Lineage`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_hex: Option<String>,
    /// Joined confidentiality taint bitmask.
    pub taint_c: u32,
    /// Joined integrity taint lattice bitmask.
    pub taint_i: u16,
    /// Optional machine-readable trigger reason (`AIRLOCK_MINCUT`, `JIT_LLM_EXEC`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_reason: Option<String>,
    /// Optional embedded compressed [`CausalSubgraph`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub causal_subgraph: Option<CausalSubgraph>,
    /// Deterministic map of evidence artifact names to cryptographic digests.
    #[serde(default)]
    pub evidence_digests: BTreeMap<String, String>,
    /// Optional deterministic remediation action taken (`SOFT_FENCE`, `SPLIT_ISOLATION`, `MINCUT`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

impl OcsfSecurityFinding {
    /// Compute canonical `"sha256:<64-hex>"` digest over RFC 8785 JCS of this finding
    /// (feeds `KillSignalV1::ocsf_sha256` and `ContainmentTriggerV1::ocsf_sha256`).
    pub fn sha256_digest(&self) -> Result<String, ProtocolError> {
        let jcs = canonicalize_jcs(self)?;
        Ok(sha256_digest_str(jcs.as_bytes()))
    }
}

/// `in-toto` Statement v1 batch wrapper for exporting [`ObservedEdgeV1`] records to `IRONFORGE`
/// inside a signed DSSE v1.0 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedEdgesStatement {
    /// Must equal [`IN_TOTO_STATEMENT_V1`].
    #[serde(rename = "_type")]
    pub statement_type: String,
    /// Must equal [`OBSERVED_EDGES_PREDICATE_V1`].
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    /// Subject node/workload identifiers covered by this batch.
    pub subject: Vec<Subject>,
    /// Predicate payload containing the aggregated observed runtime edges.
    pub predicate: ObservedEdgesPredicate,
}

/// Predicate body for [`ObservedEdgesStatement`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedEdgesPredicate {
    /// SPIFFE ID of the reporting `BULKHEAD` node.
    pub node_spiffe_id: String,
    /// Export timestamp in Unix milliseconds.
    pub exported_at_ms: u64,
    /// Aggregated `ObservedEdgeV1` entries (baseline and/or anomalous).
    pub observed_edges: Vec<ObservedEdgeV1>,
}

/// Encode a slice of [`ObservedEdgeV1`] records as compact NDJSON (`ObservedEdge/v1`).
pub fn encode_observed_edges_ndjson(edges: &[ObservedEdgeV1]) -> Result<String, ProtocolError> {
    let mut out = String::new();
    for edge in edges {
        let line = serde_json::to_string(edge)?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

/// Decode compact NDJSON lines into [`ObservedEdgeV1`] records.
pub fn decode_observed_edges_ndjson(ndjson: &str) -> Result<Vec<ObservedEdgeV1>, ProtocolError> {
    let mut edges = Vec::new();
    for line in ndjson.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let edge: ObservedEdgeV1 = serde_json::from_str(trimmed)?;
        if edge.schema != OCSF_OBSERVED_EDGE_SCHEMA_V1 {
            return Err(ProtocolError::SchemaMismatch {
                expected: OCSF_OBSERVED_EDGE_SCHEMA_V1.to_owned(),
                actual: edge.schema,
            });
        }
        edges.push(edge);
    }
    Ok(edges)
}

/// Sign a batch of [`ObservedEdgeV1`] records into a DSSE v1.0 `in-toto` Statement envelope
/// for verified ingestion by `IRONFORGE`.
pub fn sign_observed_edges_dsse(
    node_spiffe_id: impl Into<String>,
    exported_at_ms: u64,
    edges: Vec<ObservedEdgeV1>,
    signing_key: &SigningKey,
) -> Result<DsseEnvelope, ProtocolError> {
    let node_id = node_spiffe_id.into();
    let edges_jcs = canonicalize_jcs(&edges)?;
    let edges_sha = sha256_digest_str(edges_jcs.as_bytes());
    let sha_hex = edges_sha
        .strip_prefix("sha256:")
        .unwrap_or(&edges_sha)
        .to_owned();
    let mut digest = BTreeMap::new();
    digest.insert("sha256".to_owned(), sha_hex);

    let statement = ObservedEdgesStatement {
        statement_type: IN_TOTO_STATEMENT_V1.to_owned(),
        predicate_type: OBSERVED_EDGES_PREDICATE_V1.to_owned(),
        subject: vec![Subject {
            name: node_id.clone(),
            digest,
        }],
        predicate: ObservedEdgesPredicate {
            node_spiffe_id: node_id,
            exported_at_ms,
            observed_edges: edges,
        },
    };
    sign_dsse_statement(DSSE_IN_TOTO_PAYLOAD_TYPE, &statement, signing_key)
}

/// Verify a DSSE v1.0 envelope containing an [`ObservedEdgesStatement`].
pub fn verify_observed_edges_dsse(
    envelope: &DsseEnvelope,
    verifying_key: &VerifyingKey,
) -> Result<ObservedEdgesStatement, ProtocolError> {
    let mut keys = BTreeMap::new();
    keys.insert(ed25519_keyid(verifying_key), *verifying_key);
    let verified = verify_dsse_envelope(envelope, DSSE_IN_TOTO_PAYLOAD_TYPE, &keys)?;
    let statement: ObservedEdgesStatement = serde_json::from_slice(&verified.raw_payload)?;
    if statement.statement_type != IN_TOTO_STATEMENT_V1 {
        return Err(ProtocolError::SchemaMismatch {
            expected: IN_TOTO_STATEMENT_V1.to_owned(),
            actual: statement.statement_type,
        });
    }
    if statement.predicate_type != OBSERVED_EDGES_PREDICATE_V1 {
        return Err(ProtocolError::SchemaMismatch {
            expected: OBSERVED_EDGES_PREDICATE_V1.to_owned(),
            actual: statement.predicate_type,
        });
    }
    Ok(statement)
}

// === EU CRA `<24h` Active-Exploitation Incident Bundle (`EU-2024-2847`) ===

/// Persistence artifact category captured atomically prior to container reaping (`SecRespond` closure).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PersistenceArtifactKind {
    /// OverlayFS Copy-on-Write upperdir diff.
    #[serde(rename = "COW_OVERLAY_DIFF")]
    CowOverlayDiff,
    /// Anonymous in-memory `memfd` image dump.
    #[serde(rename = "MEMFD_DUMP")]
    MemfdDump,
    /// Anonymous `PROT_EXEC` memory region dump.
    #[serde(rename = "PROT_EXEC_DUMP")]
    ProtExecDump,
    /// Cron job / crontab persistence modification.
    #[serde(rename = "CRON_ENTRY")]
    CronEntry,
    /// Systemd unit or drop-in file modification.
    #[serde(rename = "SYSTEMD_UNIT")]
    SystemdUnit,
    /// `/etc/ld.so.preload` dynamic linker hijack entry.
    #[serde(rename = "LD_SO_PRELOAD")]
    LdSoPreload,
    /// SSH `authorized_keys` modification.
    #[serde(rename = "SSH_AUTHORIZED_KEYS")]
    SshAuthorizedKeys,
    /// Unauthorized loaded eBPF program or link inventory record.
    #[serde(rename = "LOADED_BPF_PROG")]
    LoadedBpfProg,
}

/// Cryptographically hashed pre-prune persistence evidence item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceArtifactRecord {
    /// Kind of persistence surface captured.
    pub kind: PersistenceArtifactKind,
    /// Host path, overlayfs relative path, or kernel object identifier.
    pub path_or_id: String,
    /// Canonical `"sha256:<64-lowercase-hex>"` digest of the captured bytes.
    pub sha256: String,
    /// Captured byte size.
    pub size_bytes: u64,
    /// Capture timestamp in Unix milliseconds.
    pub captured_at_ms: u64,
}

/// Signed `<24h` EU Cyber Resilience Act (`EU-2024-2847`) active-exploitation incident bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EuCraIncidentBundleV1 {
    /// Must equal [`EU_CRA_INCIDENT_SCHEMA_V1`].
    pub schema: String,
    /// Regulation identifier (`"EU-2024-2847"`).
    pub regulation: String,
    /// Globally unique bundle identifier (UUIDv7).
    pub bundle_id: String,
    /// Statutory early-warning deadline in hours (`24`).
    pub early_warning_deadline_hours: u32,
    /// Initial active-exploitation detection timestamp (Unix ms).
    pub detected_at_ms: u64,
    /// Bundle generation timestamp (Unix ms).
    pub generated_at_ms: u64,
    /// True if `generated_at_ms >= detected_at_ms` and elapsed time `<= 24 hours`.
    pub within_24h_sla: bool,
    /// SPIFFE ID of the reporting `BULKHEAD` node.
    pub node_spiffe_id: String,
    /// Optional `BuildTrustBundle/v1` digest of the affected workload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_trust_bundle_digest: Option<String>,
    /// ELF `NT_GNU_BUILD_ID` values of affected binaries in memory.
    #[serde(default)]
    pub affected_elf_build_ids: Vec<String>,
    /// Optional correlated `Airlock` causal min-cut UUIDv7.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub causal_cut_id: Option<String>,
    /// Primary OCSF v1.3.0 security finding.
    pub security_finding: OcsfSecurityFinding,
    /// Compressed ancestor-pinned causal subgraph.
    pub causal_subgraph: CausalSubgraph,
    /// Pre-prune persistence artifacts (`CoW`, `memfd`, `cron`, `systemd`, `ld.so.preload`, eBPF).
    #[serde(default)]
    pub persistence_artifacts: Vec<PersistenceArtifactRecord>,
    /// Correlated `ObservedEdgeV1` entries for `IRONFORGE` feedback loop.
    #[serde(default)]
    pub observed_edges: Vec<ObservedEdgeV1>,
    /// Optional link/path to sanitized reproducer artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reproducer_ref: Option<String>,
    /// Canonical `"sha256:<64-hex>"` digest of the bundle payload (excluding `bundle_sha256` and `sig`).
    pub bundle_sha256: String,
    /// `"ed25519:base64url:<86-char-unpadded>"` over `b"bulkhead.eu_cra.incident_bundle/v1\0" || JCS(without "sig")`.
    pub sig: String,
}

impl EuCraIncidentBundleV1 {
    /// Maximum elapsed milliseconds allowed for the statutory EU CRA `<24h` early-warning SLA.
    pub const MAX_24H_SLA_MS: u64 = (EU_CRA_EARLY_WARNING_HOURS as u64) * 3_600 * 1_000;

    /// Compute whether `(generated_at_ms - detected_at_ms) <= 24 hours`.
    #[must_use]
    pub const fn compute_within_24h_sla(detected_at_ms: u64, generated_at_ms: u64) -> bool {
        generated_at_ms >= detected_at_ms
            && (generated_at_ms - detected_at_ms) <= Self::MAX_24H_SLA_MS
    }

    /// Recompute `within_24h_sla`, `bundle_sha256`, and sign this EU CRA incident bundle.
    pub fn seal_and_sign(&mut self, signing_key: &SigningKey) -> Result<(), ProtocolError> {
        self.schema = EU_CRA_INCIDENT_SCHEMA_V1.to_owned();
        self.regulation = EU_CRA_REGULATION.to_owned();
        self.early_warning_deadline_hours = EU_CRA_EARLY_WARNING_HOURS;
        self.within_24h_sla =
            Self::compute_within_24h_sla(self.detected_at_ms, self.generated_at_ms);

        let body_jcs = crate::jcs::canonicalize_without_fields(self, &["bundle_sha256", "sig"])?;
        self.bundle_sha256 = sha256_digest_str(body_jcs.as_bytes());
        self.sig = sign_domain_jcs(EU_CRA_INCIDENT_DOMAIN_SEP, self, &["sig"], signing_key)?;
        Ok(())
    }

    /// Verify regulation schema, `bundle_sha256` commitment, SLA calculation, and strict Ed25519 signature.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), ProtocolError> {
        if self.schema != EU_CRA_INCIDENT_SCHEMA_V1 {
            return Err(ProtocolError::SchemaMismatch {
                expected: EU_CRA_INCIDENT_SCHEMA_V1.to_owned(),
                actual: self.schema.clone(),
            });
        }
        if self.regulation != EU_CRA_REGULATION {
            return Err(ProtocolError::InvalidField {
                field: "regulation",
                reason: format!("expected `{EU_CRA_REGULATION}`, got `{}`", self.regulation),
            });
        }
        if self.early_warning_deadline_hours != EU_CRA_EARLY_WARNING_HOURS {
            return Err(ProtocolError::InvalidField {
                field: "early_warning_deadline_hours",
                reason: format!("expected {EU_CRA_EARLY_WARNING_HOURS}"),
            });
        }
        let expected_sla = Self::compute_within_24h_sla(self.detected_at_ms, self.generated_at_ms);
        if self.within_24h_sla != expected_sla {
            return Err(ProtocolError::InvalidField {
                field: "within_24h_sla",
                reason: "within_24h_sla flag disagrees with timestamps".to_owned(),
            });
        }
        let body_jcs = crate::jcs::canonicalize_without_fields(self, &["bundle_sha256", "sig"])?;
        let expected_sha = sha256_digest_str(body_jcs.as_bytes());
        if self.bundle_sha256 != expected_sha {
            return Err(ProtocolError::InvalidField {
                field: "bundle_sha256",
                reason: "bundle_sha256 commitment mismatch".to_owned(),
            });
        }
        verify_domain_jcs(
            EU_CRA_INCIDENT_DOMAIN_SEP,
            self,
            &["sig"],
            &self.sig,
            verifying_key,
        )
    }
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    use super::*;
    use crate::jcs::tests::{
        identity_forged_sig_bytes, malleable_sig_add_l, small_order_identity_vk,
    };
    use crate::jcs::{decode_ed25519_sig_str, is_valid_sha256_digest, ED25519_SIG_PREFIX};

    fn empty_subgraph() -> CausalSubgraph {
        CausalSubgraph {
            subgraph_id: "sg-empty".to_owned(),
            node_spiffe_id: "spiffe://node".to_owned(),
            window_start_ms: 0,
            window_end_ms: 0,
            root_pids: vec![],
            lineage_epochs: vec![],
            nodes: vec![],
            edges: vec![],
            raw_events_ingested: 0,
            compressed_edges_emitted: 0,
            compression_ratio: 0.0,
            ancestor_pinned_count: 0,
            sig: None,
        }
    }

    fn sample_finding() -> OcsfSecurityFinding {
        OcsfSecurityFinding {
            schema: OCSF_SECURITY_FINDING_SCHEMA_V1.to_owned(),
            ocsf_version: OCSF_VERSION.to_owned(),
            class_uid: OCSF_CLASS_SECURITY_FINDING,
            category_uid: 2,
            activity_id: 1,
            severity_id: OcsfSeverityId::High as u8,
            status_id: 1,
            time_ms: 1_798_234_810_000,
            finding_uid: "finding-1".to_owned(),
            title: "Test finding".to_owned(),
            message: "Details".to_owned(),
            node_spiffe_id: "spiffe://node".to_owned(),
            trace_id: "0".repeat(32),
            lineage_hex: None,
            taint_c: 0,
            taint_i: 0,
            trigger_reason: None,
            causal_subgraph: None,
            evidence_digests: BTreeMap::new(),
            remediation: None,
        }
    }

    #[test]
    fn ocsf_subgraph_empty_single_deep_and_non_finite() {
        let sk = SigningKey::from_bytes(&[0x44; 32]);
        let vk = sk.verifying_key();

        // Empty subgraph (0 nodes, 0 edges): unsigned verify fails, sign+verify succeeds
        let mut empty = empty_subgraph();
        assert!(matches!(
            empty.verify(&vk),
            Err(ProtocolError::MalformedSignature(_))
        ));
        empty.sign(&sk).expect("sign empty");
        empty.verify(&vk).expect("verify empty");
        assert!(is_valid_sha256_digest(&empty.sha256_digest().expect("sha")));

        // 1-node subgraph with self-loop
        let mut single = empty_subgraph();
        single.nodes.push(CausalSubgraphNode {
            node_id: 1,
            kind: "PROCESS".to_owned(),
            label: "/bin/sh".to_owned(),
            cgroup_id: 1,
            epoch_prefix: "0".repeat(16),
            taint_c: 0,
            taint_i: 0,
            pinned_ancestor: true,
            is_shared_daemon: false,
            is_protected_sink: false,
        });
        single.edges.push(CausalSubgraphEdge {
            src_node_id: 1,
            dst_node_id: 1,
            op: "EXEC".to_owned(),
            count: 1,
            taint_c: 0,
            taint_i: 0,
            first_seen_ms: 0,
            last_seen_ms: 0,
            matches_baseline: None,
            ancestor_pinned: true,
        });
        single.raw_events_ingested = 1;
        single.compressed_edges_emitted = 1;
        single.sign(&sk).expect("sign single");
        single.verify(&vk).expect("verify single");

        // Deep 500-node chain subgraph
        let mut deep = empty_subgraph();
        for i in 1..=500u32 {
            deep.nodes.push(CausalSubgraphNode {
                node_id: i,
                kind: "PROCESS".to_owned(),
                label: format!("/proc/{i}"),
                cgroup_id: 1,
                epoch_prefix: "0".repeat(16),
                taint_c: 0,
                taint_i: 0,
                pinned_ancestor: i == 1,
                is_shared_daemon: false,
                is_protected_sink: i == 500,
            });
            if i > 1 {
                deep.edges.push(CausalSubgraphEdge {
                    src_node_id: i - 1,
                    dst_node_id: i,
                    op: "FORK".to_owned(),
                    count: 1,
                    taint_c: 0,
                    taint_i: 0,
                    first_seen_ms: u64::from(i),
                    last_seen_ms: u64::from(i),
                    matches_baseline: Some(true),
                    ancestor_pinned: false,
                });
            }
        }
        deep.raw_events_ingested = 499;
        deep.compressed_edges_emitted = 499;
        deep.sign(&sk).expect("sign deep");
        deep.verify(&vk).expect("verify deep");

        // Non-finite compression_ratio rejected cleanly (never serialized as null)
        for bad_ratio in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut bad = empty_subgraph();
            bad.compression_ratio = bad_ratio;
            assert!(matches!(
                bad.sign(&sk),
                Err(ProtocolError::JcsNonFiniteNumber)
            ));
            assert!(matches!(
                bad.sha256_digest(),
                Err(ProtocolError::JcsNonFiniteNumber)
            ));
        }

        // Malleable (S + L) and small-order public key rejected
        let raw_sig = decode_ed25519_sig_str(empty.sig.as_deref().expect("sig"))
            .expect("decode")
            .to_bytes();
        let mut mall = empty.clone();
        mall.sig = Some(format!(
            "{ED25519_SIG_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(malleable_sig_add_l(raw_sig))
        ));
        assert!(matches!(
            mall.verify(&vk),
            Err(ProtocolError::InvalidSignature)
        ));
        let mut forged = empty;
        forged.sig = Some(format!(
            "{ED25519_SIG_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(identity_forged_sig_bytes())
        ));
        assert!(matches!(
            forged.verify(&small_order_identity_vk()),
            Err(ProtocolError::InvalidSignature)
        ));
    }

    #[test]
    fn eu_cra_deadline_math_extremes_and_ndjson_dsse_edge_cases() {
        let max_sla = EuCraIncidentBundleV1::MAX_24H_SLA_MS;
        assert_eq!(max_sla, 86_400_000);
        assert!(EuCraIncidentBundleV1::compute_within_24h_sla(0, 0));
        assert!(EuCraIncidentBundleV1::compute_within_24h_sla(0, max_sla));
        assert!(!EuCraIncidentBundleV1::compute_within_24h_sla(
            0,
            max_sla + 1
        ));
        assert!(EuCraIncidentBundleV1::compute_within_24h_sla(
            u64::MAX,
            u64::MAX
        ));
        assert!(EuCraIncidentBundleV1::compute_within_24h_sla(
            u64::MAX - max_sla,
            u64::MAX
        ));
        assert!(!EuCraIncidentBundleV1::compute_within_24h_sla(
            u64::MAX - max_sla - 1,
            u64::MAX
        ));
        assert!(!EuCraIncidentBundleV1::compute_within_24h_sla(0, u64::MAX));
        assert!(!EuCraIncidentBundleV1::compute_within_24h_sla(u64::MAX, 0));
        assert!(!EuCraIncidentBundleV1::compute_within_24h_sla(1000, 999));

        let sk = SigningKey::from_bytes(&[0x44; 32]);
        let vk = sk.verifying_key();
        let mut cra = EuCraIncidentBundleV1 {
            schema: EU_CRA_INCIDENT_SCHEMA_V1.to_owned(),
            regulation: EU_CRA_REGULATION.to_owned(),
            bundle_id: "cra-1".to_owned(),
            early_warning_deadline_hours: EU_CRA_EARLY_WARNING_HOURS,
            detected_at_ms: 1_000,
            generated_at_ms: 1_000 + max_sla,
            within_24h_sla: false, // seal_and_sign recomputes to true
            node_spiffe_id: "spiffe://node".to_owned(),
            build_trust_bundle_digest: None,
            affected_elf_build_ids: vec![],
            causal_cut_id: None,
            security_finding: sample_finding(),
            causal_subgraph: empty_subgraph(),
            persistence_artifacts: vec![],
            observed_edges: vec![],
            reproducer_ref: None,
            bundle_sha256: String::new(),
            sig: String::new(),
        };
        cra.seal_and_sign(&sk).expect("seal");
        assert!(cra.within_24h_sla);
        cra.verify(&vk).expect("verify exact 24h boundary");

        // Field tampering checks
        let mut bad_schema = cra.clone();
        bad_schema.schema = "wrong".to_owned();
        assert!(matches!(
            bad_schema.verify(&vk),
            Err(ProtocolError::SchemaMismatch { .. })
        ));
        let mut bad_reg = cra.clone();
        bad_reg.regulation = "OTHER".to_owned();
        assert!(matches!(
            bad_reg.verify(&vk),
            Err(ProtocolError::InvalidField {
                field: "regulation",
                ..
            })
        ));
        let mut bad_hrs = cra.clone();
        bad_hrs.early_warning_deadline_hours = 48;
        assert!(matches!(
            bad_hrs.verify(&vk),
            Err(ProtocolError::InvalidField {
                field: "early_warning_deadline_hours",
                ..
            })
        ));
        let mut bad_sla = cra.clone();
        bad_sla.within_24h_sla = false;
        assert!(matches!(
            bad_sla.verify(&vk),
            Err(ProtocolError::InvalidField {
                field: "within_24h_sla",
                ..
            })
        ));
        let mut bad_sha = cra.clone();
        bad_sha.bundle_sha256 = format!("sha256:{}", "0".repeat(64));
        assert!(matches!(
            bad_sha.verify(&vk),
            Err(ProtocolError::InvalidField {
                field: "bundle_sha256",
                ..
            })
        ));

        // Malleable (S + L) and small-order key rejected on EU CRA bundle
        let raw_sig = decode_ed25519_sig_str(&cra.sig).expect("decode").to_bytes();
        let mut mall = cra.clone();
        mall.sig = format!(
            "{ED25519_SIG_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(malleable_sig_add_l(raw_sig))
        );
        assert!(matches!(
            mall.verify(&vk),
            Err(ProtocolError::InvalidSignature)
        ));
        let mut forged = cra;
        forged.sig = format!(
            "{ED25519_SIG_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(identity_forged_sig_bytes())
        );
        assert!(matches!(
            forged.verify(&small_order_identity_vk()),
            Err(ProtocolError::InvalidSignature)
        ));

        // Empty observed edges NDJSON & DSSE roundtrip + invalid schema rejection
        assert_eq!(encode_observed_edges_ndjson(&[]).expect("empty"), "");
        assert!(decode_observed_edges_ndjson("\n   \n")
            .expect("blanks")
            .is_empty());
        let bad_ndjson = serde_json::to_string(&ObservedEdgeV1 {
            schema: "wrong.schema/v1".to_owned(),
            ocsf_version: OCSF_VERSION.to_owned(),
            class_uid: OCSF_CLASS_NETWORK_ACTIVITY,
            trace_id: "0".repeat(32),
            observed_at_ms: 0,
            node_spiffe_id: "spiffe://n".to_owned(),
            source_proc: "/bin/a".to_owned(),
            source_elf_build_id: None,
            source_entry_hint: None,
            sink_uri: "tcp://x:1".to_owned(),
            sink_kind: ObservedSinkKind::NetworkTcp,
            lineage_hex: None,
            taint_c: 0,
            taint_i: 0,
            count: 1,
            first_seen_ms: 0,
            last_seen_ms: 0,
            matches_bundle_baseline: false,
            reproducer_ref: None,
        })
        .expect("ser");
        assert!(matches!(
            decode_observed_edges_ndjson(&bad_ndjson),
            Err(ProtocolError::SchemaMismatch { .. })
        ));
        let empty_dsse = sign_observed_edges_dsse("spiffe://node", 0, vec![], &sk).expect("dsse");
        let verified_empty = verify_observed_edges_dsse(&empty_dsse, &vk).expect("verify");
        assert!(verified_empty.predicate.observed_edges.is_empty());
    }
}
