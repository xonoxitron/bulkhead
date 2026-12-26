//! Atomic CoW forensic snapshot & signed EU CRA `<24h` incident bundle builder and verifier.
//!
//! Captures an atomic, immutable forensic snapshot directory and/or `.tar.gz` archive containing:
//! - Extracted & Ed25519-signed [`CausalSubgraph`] JSON (`causal_subgraph.json`)
//! - Signed [`OcsfSecurityFinding`] DSSE v1.0 `in-toto` envelope (`ocsf_finding.dsse.json`)
//! - Complete Ed25519-signed [`EuCraIncidentBundleV1`] (`EU-2024-2847` Art. 14 `<24h` early-warning
//!   & incident provenance package, `eu_cra_bundle.json`)
//! - Captured [`PersistenceArtifactRecord`] inventory (`persistence_artifacts.json`), full
//!   [`PersistenceScanReport`] (`persistence_report.json`), redacted [`ProcessForensicSnapshot`]s
//!   (`proc_snapshots/pid_<pid>.json`), and bounded raw copies of suspicious persistence files
//!   and `memfd`/deleted images (`artifacts/...`)
//! - Ed25519-signed deterministic **BLAKE3 Merkle manifest** (`manifest.json`) committing to every
//!   archived entry via RFC 6962 domain-separated binary Merkle hashing.
//!
//! Includes [`verify_forensic_bundle`], [`verify_forensic_bundle_bytes`],
//! [`verify_forensic_snapshot_dir`], and [`extract_and_verify_forensic_bundle`] guaranteeing
//! zero post-capture tampering, zero path traversal, and bounded memory/decompression limits.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use bulkhead_protocol::{
    blake3_digest_str, canonicalize_jcs, ed25519_keyid, sha256_digest_str, sign_domain_jcs,
    sign_dsse_statement, verify_domain_jcs, verify_dsse_envelope, CausalSubgraph, DsseEnvelope,
    EuCraIncidentBundleV1, ObservedEdgeV1, OcsfSecurityFinding, PersistenceArtifactKind,
    PersistenceArtifactRecord, Subject, DSSE_IN_TOTO_PAYLOAD_TYPE, EU_CRA_EARLY_WARNING_HOURS,
    EU_CRA_INCIDENT_SCHEMA_V1, EU_CRA_REGULATION, IN_TOTO_STATEMENT_V1,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use tar::{Archive, Builder, EntryType, Header};
use uuid::Uuid;

use crate::error::ForensicsError;
use crate::persistence::PersistenceScanReport;
use crate::proc_inspector::{now_unix_ms, ProcessForensicSnapshot};

/// Canonical schema string for [`ForensicBundleManifestV1`].
pub const FORENSIC_MANIFEST_SCHEMA_V1: &str = "bulkhead.forensic.manifest/v1";
/// Domain separator for Ed25519 signature over [`ForensicBundleManifestV1`].
pub const FORENSIC_MANIFEST_DOMAIN_SEP: &[u8] = b"bulkhead.forensic.manifest/v1\0";
/// Canonical `in-toto` `predicateType` URI for DSSE-wrapped [`OcsfSecurityFinding`] envelopes.
pub const OCSF_FINDING_DSSE_PREDICATE_V1: &str = "https://bulkhead.dev/OcsfSecurityFinding/v1";

/// Standard archive entry path for the signed Merkle manifest.
pub const ARCHIVE_PATH_MANIFEST: &str = "manifest.json";
/// Standard archive entry path for the signed EU CRA `<24h` incident bundle.
pub const ARCHIVE_PATH_EU_CRA_BUNDLE: &str = "eu_cra_bundle.json";
/// Standard archive entry path for the DSSE-signed OCSF security finding envelope.
pub const ARCHIVE_PATH_OCSF_FINDING_DSSE: &str = "ocsf_finding.dsse.json";
/// Standard archive entry path for the extracted & signed causal subgraph.
pub const ARCHIVE_PATH_CAUSAL_SUBGRAPH: &str = "causal_subgraph.json";
/// Standard archive entry path for the persistence artifact record list.
pub const ARCHIVE_PATH_PERSISTENCE_ARTIFACTS: &str = "persistence_artifacts.json";
/// Standard archive entry path for the detailed persistence scan report.
pub const ARCHIVE_PATH_PERSISTENCE_REPORT: &str = "persistence_report.json";

/// Default per-artifact copy cap inside a forensic bundle (2 MiB).
pub const DEFAULT_MAX_ARTIFACT_COPY_BYTES: usize = 2 * 1024 * 1024;
/// Default total uncompressed staging cap for a single forensic bundle (16 MiB, within 20 MiB SLA).
pub const DEFAULT_MAX_TOTAL_STAGING_BYTES: u64 = 16 * 1024 * 1024;
/// Default decompression ceiling when verifying an untrusted `.tar.gz` bundle (64 MiB anti-gzip-bomb).
pub const DEFAULT_MAX_VERIFY_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

const MERKLE_EMPTY_DOMAIN: &[u8] = b"bulkhead.merkle.empty/v1\0";
const MERKLE_LEAF_DOMAIN: &[u8] = b"bulkhead.merkle.leaf/v1\0";
const MERKLE_NODE_DOMAIN: &[u8] = b"bulkhead.merkle.node/v1\0";

/// `in-toto` Statement v1 wrapping an [`OcsfSecurityFinding`] inside a DSSE v1.0 envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OcsfFindingStatement {
    /// Must equal [`IN_TOTO_STATEMENT_V1`].
    #[serde(rename = "_type")]
    pub statement_type: String,
    /// Must equal [`OCSF_FINDING_DSSE_PREDICATE_V1`].
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    /// Subject referencing the finding UID and canonical SHA-256 digest.
    pub subject: Vec<Subject>,
    /// Embedded OCSF v1.3.0 security finding predicate.
    pub predicate: OcsfSecurityFinding,
}

/// Sign an [`OcsfSecurityFinding`] as an `in-toto` Statement v1 inside a DSSE v1.0 envelope.
pub fn sign_ocsf_finding_dsse(
    finding: &OcsfSecurityFinding,
    signing_key: &SigningKey,
) -> Result<DsseEnvelope, ForensicsError> {
    let digest_str = finding.sha256_digest()?;
    let sha_hex = digest_str
        .strip_prefix("sha256:")
        .unwrap_or(&digest_str)
        .to_owned();
    let mut digest = BTreeMap::new();
    digest.insert("sha256".to_owned(), sha_hex);

    let statement = OcsfFindingStatement {
        statement_type: IN_TOTO_STATEMENT_V1.to_owned(),
        predicate_type: OCSF_FINDING_DSSE_PREDICATE_V1.to_owned(),
        subject: vec![Subject {
            name: format!("ocsf://finding/{}", finding.finding_uid),
            digest,
        }],
        predicate: finding.clone(),
    };
    Ok(sign_dsse_statement(
        DSSE_IN_TOTO_PAYLOAD_TYPE,
        &statement,
        signing_key,
    )?)
}

/// Verify a DSSE v1.0 envelope containing an [`OcsfFindingStatement`] with strict Ed25519 verification.
pub fn verify_ocsf_finding_dsse(
    envelope: &DsseEnvelope,
    verifying_key: &VerifyingKey,
) -> Result<OcsfFindingStatement, ForensicsError> {
    let mut keys = BTreeMap::new();
    keys.insert(ed25519_keyid(verifying_key), *verifying_key);
    let verified = verify_dsse_envelope(envelope, DSSE_IN_TOTO_PAYLOAD_TYPE, &keys)?;
    let statement: OcsfFindingStatement = serde_json::from_slice(&verified.raw_payload)?;
    if statement.statement_type != IN_TOTO_STATEMENT_V1 {
        return Err(ForensicsError::IntegrityViolation(format!(
            "OCSF DSSE _type mismatch: expected `{IN_TOTO_STATEMENT_V1}`, got `{}`",
            statement.statement_type
        )));
    }
    if statement.predicate_type != OCSF_FINDING_DSSE_PREDICATE_V1 {
        return Err(ForensicsError::IntegrityViolation(format!(
            "OCSF DSSE predicateType mismatch: expected `{OCSF_FINDING_DSSE_PREDICATE_V1}`, got `{}`",
            statement.predicate_type
        )));
    }
    let expected_sha = statement.predicate.sha256_digest()?;
    let expected_hex = expected_sha
        .strip_prefix("sha256:")
        .unwrap_or(&expected_sha);
    let subject_matches = statement.subject.iter().any(|sub| {
        sub.digest
            .get("sha256")
            .is_some_and(|h| h.eq_ignore_ascii_case(expected_hex))
    });
    if !subject_matches {
        return Err(ForensicsError::IntegrityViolation(
            "OCSF DSSE subject sha256 digest does not match predicate finding".to_owned(),
        ));
    }
    Ok(statement)
}

/// Logical category of an entry archived inside a BULKHEAD forensic bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ManifestEntryKind {
    /// Complete signed `EuCraIncidentBundleV1` JSON.
    EuCraIncidentBundle,
    /// DSSE v1.0 envelope wrapping the `OcsfSecurityFinding`.
    OcsfFindingDsse,
    /// Extracted & signed `CausalSubgraph` JSON.
    CausalSubgraph,
    /// JSON array of `PersistenceArtifactRecord`s.
    PersistenceArtifacts,
    /// Full `PersistenceScanReport` JSON.
    PersistenceReport,
    /// Redacted `ProcessForensicSnapshot` JSON.
    ProcessSnapshot,
    /// Bounded raw copy of a suspicious/drifted persistence file from disk/CoW upperdir.
    CapturedPersistenceFile,
    /// Bounded raw copy of an accessible `memfd:` or `(deleted)` binary image.
    CapturedMemfdImage,
    /// Additional bounded forensic evidence blob (e.g. reproducer payload or CoW file).
    ExtraArtifact,
}

/// Single entry inside [`ForensicBundleManifestV1`] committed to the BLAKE3 Merkle tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// Normalized relative POSIX path inside the `.tar.gz` / snapshot directory.
    pub archive_path: String,
    /// Entry classification.
    pub kind: ManifestEntryKind,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of the archived bytes.
    pub blake3: String,
    /// Canonical `"sha256:<64-lowercase-hex>"` digest of the archived bytes.
    pub sha256: String,
    /// Exact byte length of the archived entry.
    pub size_bytes: u64,
    /// True if raw copy was truncated at the configured artifact byte cap.
    #[serde(default)]
    pub truncated: bool,
    /// Optional original host path or identifier this artifact was captured from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_path_or_id: Option<String>,
}

/// Deterministic, Ed25519-signed BLAKE3 Merkle manifest over all archived forensic artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForensicBundleManifestV1 {
    /// Must equal [`FORENSIC_MANIFEST_SCHEMA_V1`].
    pub schema: String,
    /// Correlated EU CRA incident bundle UUIDv7.
    pub bundle_id: String,
    /// SPIFFE ID of the producing `BULKHEAD` node.
    pub node_spiffe_id: String,
    /// Manifest creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Regulation identifier (`"EU-2024-2847"`).
    pub eu_cra_regulation: String,
    /// Whether this bundle met the EU CRA `<24h` statutory early-warning window.
    pub within_24h_sla: bool,
    /// Total count of manifested entries (excluding `manifest.json`).
    pub entry_count: usize,
    /// Canonically sorted list of all archived files and their BLAKE3 + SHA-256 digests.
    pub entries: Vec<ManifestEntry>,
    /// Canonical `"blake3:<64-hex>"` RFC 6962 binary Merkle root over `entries`.
    pub merkle_root: String,
    /// `"ed25519:base64url:<86-char>"` signature over `FORENSIC_MANIFEST_DOMAIN_SEP || JCS(without "sig")`.
    pub sig: String,
}

impl ForensicBundleManifestV1 {
    /// Sign this manifest in-place using Ed25519 over RFC 8785 JCS.
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), ForensicsError> {
        self.schema = FORENSIC_MANIFEST_SCHEMA_V1.to_owned();
        self.entries
            .sort_by(|a, b| a.archive_path.cmp(&b.archive_path));
        self.entry_count = self.entries.len();
        self.merkle_root = compute_merkle_root(&self.entries);
        self.sig = sign_domain_jcs(FORENSIC_MANIFEST_DOMAIN_SEP, self, &["sig"], signing_key)?;
        Ok(())
    }

    /// Strictly verify schema, entry count, canonical ordering, BLAKE3 Merkle root, and Ed25519 sig.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), ForensicsError> {
        if self.schema != FORENSIC_MANIFEST_SCHEMA_V1 {
            return Err(ForensicsError::IntegrityViolation(format!(
                "manifest schema mismatch: expected `{FORENSIC_MANIFEST_SCHEMA_V1}`, got `{}`",
                self.schema
            )));
        }
        if self.eu_cra_regulation != EU_CRA_REGULATION {
            return Err(ForensicsError::IntegrityViolation(format!(
                "manifest regulation mismatch: expected `{EU_CRA_REGULATION}`, got `{}`",
                self.eu_cra_regulation
            )));
        }
        if self.entry_count != self.entries.len() {
            return Err(ForensicsError::IntegrityViolation(format!(
                "manifest entry_count ({}) disagrees with entries.len() ({})",
                self.entry_count,
                self.entries.len()
            )));
        }
        for pair in self.entries.windows(2) {
            if pair[0].archive_path >= pair[1].archive_path {
                return Err(ForensicsError::IntegrityViolation(
                    "manifest entries are not strictly sorted by unique archive_path".to_owned(),
                ));
            }
        }
        let recomputed_root = compute_merkle_root(&self.entries);
        if self.merkle_root != recomputed_root {
            return Err(ForensicsError::MerkleRootMismatch {
                expected: self.merkle_root.clone(),
                actual: recomputed_root,
            });
        }
        verify_domain_jcs(
            FORENSIC_MANIFEST_DOMAIN_SEP,
            self,
            &["sig"],
            &self.sig,
            verifying_key,
        )?;
        Ok(())
    }
}

/// Compute the deterministic RFC 6962 domain-separated binary BLAKE3 Merkle root over `entries`.
#[must_use]
pub fn compute_merkle_root(entries: &[ManifestEntry]) -> String {
    let mut sorted: Vec<&ManifestEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.archive_path.cmp(&b.archive_path));

    let leaves: Vec<[u8; 32]> = sorted.iter().map(|e| merkle_leaf_hash(e)).collect();
    let root = mth_blake3(&leaves);
    format!("blake3:{}", hex::encode(root))
}

fn merkle_leaf_hash(entry: &ManifestEntry) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MERKLE_LEAF_DOMAIN);
    hasher.update(entry.archive_path.as_bytes());
    hasher.update(b"\0");
    hasher.update(entry.blake3.as_bytes());
    hasher.update(b"\0");
    hasher.update(entry.sha256.as_bytes());
    hasher.update(b"\0");
    hasher.update(&entry.size_bytes.to_be_bytes());
    *hasher.finalize().as_bytes()
}

fn mth_blake3(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => *blake3::hash(MERKLE_EMPTY_DOMAIN).as_bytes(),
        1 => leaves[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = mth_blake3(&leaves[..k]);
            let right = mth_blake3(&leaves[k..]);
            let mut hasher = blake3::Hasher::new();
            hasher.update(MERKLE_NODE_DOMAIN);
            hasher.update(&left);
            hasher.update(&right);
            *hasher.finalize().as_bytes()
        }
    }
}

fn largest_power_of_two_less_than(n: usize) -> usize {
    let mut k = 1usize;
    while k < n {
        let Some(next) = k.checked_shl(1) else {
            break;
        };
        if next >= n {
            break;
        }
        k = next;
    }
    k
}

/// Optional extra raw evidence blob supplied directly to [`ForensicBundleBuilder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraArtifactInput {
    /// Human-readable file label (sanitized into `artifacts/extra/...`).
    pub label: String,
    /// Protocol persistence artifact kind for EU CRA bundle accounting.
    pub protocol_kind: PersistenceArtifactKind,
    /// Logical host path or identifier recorded in `PersistenceArtifactRecord`.
    pub path_or_id: String,
    /// Raw evidence bytes (bounded by `max_artifact_copy_bytes`).
    pub bytes: Vec<u8>,
    /// Capture timestamp (Unix ms).
    pub captured_at_ms: u64,
}

/// Configuration limits for [`ForensicBundleBuilder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleBuilderConfig {
    /// Maximum raw bytes copied per persistence file / memfd image / extra blob.
    pub max_artifact_copy_bytes: usize,
    /// Hard total uncompressed byte ceiling across the entire bundle.
    pub max_total_staging_bytes: u64,
}

impl Default for BundleBuilderConfig {
    fn default() -> Self {
        Self {
            max_artifact_copy_bytes: DEFAULT_MAX_ARTIFACT_COPY_BYTES,
            max_total_staging_bytes: DEFAULT_MAX_TOTAL_STAGING_BYTES,
        }
    }
}

/// Input parameters for constructing an atomic EU CRA `<24h` forensic snapshot bundle.
#[derive(Debug, Clone)]
pub struct ForensicBundleBuilder {
    config: BundleBuilderConfig,
    bundle_id: String,
    node_spiffe_id: String,
    detected_at_ms: u64,
    generated_at_ms: u64,
    build_trust_bundle_digest: Option<String>,
    affected_elf_build_ids: Vec<String>,
    causal_cut_id: Option<String>,
    reproducer_ref: Option<String>,
    security_finding: OcsfSecurityFinding,
    causal_subgraph: CausalSubgraph,
    observed_edges: Vec<ObservedEdgeV1>,
    proc_snapshots: Vec<ProcessForensicSnapshot>,
    persistence_report: Option<PersistenceScanReport>,
    persistence_rootfs: Option<PathBuf>,
    extra_persistence_records: Vec<PersistenceArtifactRecord>,
    extra_artifacts: Vec<ExtraArtifactInput>,
}

impl ForensicBundleBuilder {
    /// Start building a new atomic forensic snapshot & EU CRA `<24h` incident bundle.
    #[must_use]
    pub fn new(
        node_spiffe_id: impl Into<String>,
        detected_at_ms: u64,
        security_finding: OcsfSecurityFinding,
        causal_subgraph: CausalSubgraph,
    ) -> Self {
        let now = now_unix_ms().max(detected_at_ms);
        Self {
            config: BundleBuilderConfig::default(),
            bundle_id: Uuid::now_v7().to_string(),
            node_spiffe_id: node_spiffe_id.into(),
            detected_at_ms,
            generated_at_ms: now,
            build_trust_bundle_digest: None,
            affected_elf_build_ids: Vec::new(),
            causal_cut_id: None,
            reproducer_ref: None,
            security_finding,
            causal_subgraph,
            observed_edges: Vec::new(),
            proc_snapshots: Vec::new(),
            persistence_report: None,
            persistence_rootfs: None,
            extra_persistence_records: Vec::new(),
            extra_artifacts: Vec::new(),
        }
    }

    /// Override staging/copy byte caps.
    #[must_use]
    pub fn with_config(mut self, config: BundleBuilderConfig) -> Self {
        self.config = config;
        self
    }

    /// Set a deterministic bundle UUIDv7 (helpful for reproducible tests or correlated incident IDs).
    #[must_use]
    pub fn with_bundle_id(mut self, bundle_id: impl Into<String>) -> Self {
        self.bundle_id = bundle_id.into();
        self
    }

    /// Explicitly set the bundle generation timestamp (Unix ms).
    #[must_use]
    pub fn with_generated_at_ms(mut self, generated_at_ms: u64) -> Self {
        self.generated_at_ms = generated_at_ms;
        self
    }

    /// Attach the `IRONFORGE` `BuildTrustBundle/v1` digest of the affected workload.
    #[must_use]
    pub fn with_build_trust_bundle_digest(mut self, digest: impl Into<String>) -> Self {
        self.build_trust_bundle_digest = Some(digest.into());
        self
    }

    /// Attach affected ELF `NT_GNU_BUILD_ID` hex strings.
    #[must_use]
    pub fn with_affected_elf_build_ids(mut self, build_ids: Vec<String>) -> Self {
        self.affected_elf_build_ids = build_ids;
        self
    }

    /// Attach the correlated `Airlock` causal min-cut UUIDv7.
    #[must_use]
    pub fn with_causal_cut_id(mut self, cut_id: impl Into<String>) -> Self {
        self.causal_cut_id = Some(cut_id.into());
        self
    }

    /// Attach a sanitized reproducer artifact reference URI.
    #[must_use]
    pub fn with_reproducer_ref(mut self, reproducer_ref: impl Into<String>) -> Self {
        self.reproducer_ref = Some(reproducer_ref.into());
        self
    }

    /// Attach correlated [`ObservedEdgeV1`] records for the `BULKHEAD` → `IRONFORGE` feedback loop.
    #[must_use]
    pub fn with_observed_edges(mut self, edges: Vec<ObservedEdgeV1>) -> Self {
        self.observed_edges = edges;
        self
    }

    /// Attach a captured [`ProcessForensicSnapshot`] (including its redacted environ & any captured `memfd:` images).
    #[must_use]
    pub fn add_process_snapshot(mut self, snapshot: ProcessForensicSnapshot) -> Self {
        self.proc_snapshots.push(snapshot);
        self
    }

    /// Attach a [`PersistenceScanReport`] and optional `rootfs` from which bounded raw copies of
    /// suspicious/drifted persistence files will be archived automatically.
    #[must_use]
    pub fn with_persistence_report(
        mut self,
        report: PersistenceScanReport,
        rootfs: Option<PathBuf>,
    ) -> Self {
        self.persistence_report = Some(report);
        self.persistence_rootfs = rootfs;
        self
    }

    /// Attach additional [`PersistenceArtifactRecord`] metadata entries.
    #[must_use]
    pub fn add_persistence_records(mut self, records: Vec<PersistenceArtifactRecord>) -> Self {
        self.extra_persistence_records.extend(records);
        self
    }

    /// Attach an extra bounded evidence blob (e.g., CoW upperdir file or reproducer).
    #[must_use]
    pub fn add_extra_artifact(mut self, artifact: ExtraArtifactInput) -> Self {
        self.extra_artifacts.push(artifact);
        self
    }

    /// Build, seal, sign, and archive the entire forensic bundle into memory as a `.tar.gz`.
    pub fn build_in_memory(
        self,
        signing_key: &SigningKey,
    ) -> Result<BuiltForensicBundle, ForensicsError> {
        let prepared = self.prepare_staged_bundle(signing_key)?;
        let tar_gz_bytes = encode_tar_gz(&prepared.staged_files, prepared.mtime_secs)?;
        Ok(BuiltForensicBundle {
            manifest: prepared.manifest,
            eu_cra_bundle: prepared.eu_cra_bundle,
            ocsf_finding_dsse: prepared.ocsf_finding_dsse,
            causal_subgraph: prepared.causal_subgraph,
            tar_gz_bytes,
        })
    }

    /// Atomically write the signed `.tar.gz` forensic bundle to `output_path`
    /// (writes to a sibling temp file, calls `sync_all()`, and atomically renames into place).
    pub fn write_tar_gz_atomic(
        self,
        output_path: &Path,
        signing_key: &SigningKey,
    ) -> Result<BuiltForensicBundle, ForensicsError> {
        let built = self.build_in_memory(signing_key)?;

        let parent = match output_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        fs::create_dir_all(parent)
            .map_err(|e| ForensicsError::io_path(parent.display().to_string(), e))?;

        let file_name = output_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("forensic_bundle.tar.gz");
        let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::now_v7()));

        let write_result = (|| -> Result<(), ForensicsError> {
            let mut file = File::create(&tmp_path)
                .map_err(|e| ForensicsError::io_path(tmp_path.display().to_string(), e))?;
            file.write_all(&built.tar_gz_bytes)
                .map_err(|e| ForensicsError::io_path(tmp_path.display().to_string(), e))?;
            file.sync_all()
                .map_err(|e| ForensicsError::io_path(tmp_path.display().to_string(), e))?;
            // Mark archive read-only before atomic publish.
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o444));
            fs::rename(&tmp_path, output_path)
                .map_err(|e| ForensicsError::io_path(output_path.display().to_string(), e))?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        Ok(built)
    }

    /// Atomically materialize an immutable forensic snapshot directory at `snapshot_dir`
    /// (stages all files inside a sibling `.staging-<uuid>` directory, sets `0o444` file mode,
    /// writes `manifest.json`, and atomically renames into `snapshot_dir`).
    pub fn write_snapshot_dir_atomic(
        self,
        snapshot_dir: &Path,
        signing_key: &SigningKey,
    ) -> Result<BuiltForensicBundle, ForensicsError> {
        let prepared = self.prepare_staged_bundle(signing_key)?;
        let tar_gz_bytes = encode_tar_gz(&prepared.staged_files, prepared.mtime_secs)?;

        let parent = match snapshot_dir.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        fs::create_dir_all(parent)
            .map_err(|e| ForensicsError::io_path(parent.display().to_string(), e))?;

        let dir_name = snapshot_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("snapshot");
        let staging_dir = parent.join(format!(".{dir_name}.{}.staging", Uuid::now_v7()));

        let write_result = (|| -> Result<(), ForensicsError> {
            fs::create_dir_all(&staging_dir)
                .map_err(|e| ForensicsError::io_path(staging_dir.display().to_string(), e))?;

            for (rel_path, bytes) in &prepared.staged_files {
                validate_archive_path(rel_path)?;
                let dest = staging_dir.join(rel_path);
                if let Some(p) = dest.parent() {
                    fs::create_dir_all(p)
                        .map_err(|e| ForensicsError::io_path(p.display().to_string(), e))?;
                }
                let mut f = File::create(&dest)
                    .map_err(|e| ForensicsError::io_path(dest.display().to_string(), e))?;
                f.write_all(bytes)
                    .map_err(|e| ForensicsError::io_path(dest.display().to_string(), e))?;
                f.sync_all()
                    .map_err(|e| ForensicsError::io_path(dest.display().to_string(), e))?;
                fs::set_permissions(&dest, fs::Permissions::from_mode(0o444))
                    .map_err(|e| ForensicsError::io_path(dest.display().to_string(), e))?;
            }

            fs::rename(&staging_dir, snapshot_dir)
                .map_err(|e| ForensicsError::io_path(snapshot_dir.display().to_string(), e))?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }

        Ok(BuiltForensicBundle {
            manifest: prepared.manifest,
            eu_cra_bundle: prepared.eu_cra_bundle,
            ocsf_finding_dsse: prepared.ocsf_finding_dsse,
            causal_subgraph: prepared.causal_subgraph,
            tar_gz_bytes,
        })
    }

    fn prepare_staged_bundle(
        mut self,
        signing_key: &SigningKey,
    ) -> Result<PreparedBundle, ForensicsError> {
        let mut staged_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut manifest_entries: Vec<ManifestEntry> = Vec::new();
        let mut total_staged: u64 = 0;

        // 1. Ensure the causal subgraph is signed before embedding and archiving.
        if self.causal_subgraph.sig.is_none() {
            self.causal_subgraph.sign(signing_key)?;
        }

        // 2. Collect persistence records & stage bounded artifact copies.
        let mut persistence_records: Vec<PersistenceArtifactRecord> =
            self.extra_persistence_records;

        // 2a. Process snapshots + captured memfd/deleted binary images
        self.proc_snapshots.sort_by_key(|s| s.pid);
        for snap in &self.proc_snapshots {
            persistence_records.extend(snap.to_persistence_records());

            let snap_path = format!("proc_snapshots/pid_{}.json", snap.pid);
            let snap_bytes = serde_json::to_vec_pretty(snap)?;
            stage_entry(
                &mut staged_files,
                &mut manifest_entries,
                &mut total_staged,
                self.config.max_total_staging_bytes,
                snap_path,
                ManifestEntryKind::ProcessSnapshot,
                snap_bytes,
                false,
                Some(format!("pid:{}", snap.pid)),
            )?;

            for (idx, img) in snap.captured_images.iter().enumerate() {
                if let Some(ref raw) = img.raw_bytes {
                    let take = raw.len().min(self.config.max_artifact_copy_bytes);
                    let truncated = img.raw_capture_truncated || take < raw.len();
                    let safe_name = sanitize_filename(&img.label);
                    let archive_path =
                        format!("artifacts/memfd/pid_{}_{idx:04}_{safe_name}", snap.pid);
                    stage_entry(
                        &mut staged_files,
                        &mut manifest_entries,
                        &mut total_staged,
                        self.config.max_total_staging_bytes,
                        archive_path,
                        ManifestEntryKind::CapturedMemfdImage,
                        raw[..take].to_vec(),
                        truncated,
                        Some(format!("pid:{}:{}:{}", snap.pid, img.source, img.label)),
                    )?;
                }
            }
        }

        // 2b. Persistence scan report + bounded copies of drifted/suspicious persistence files
        if let Some(ref report) = self.persistence_report {
            persistence_records.extend(report.to_protocol_records());

            let report_bytes = serde_json::to_vec_pretty(report)?;
            stage_entry(
                &mut staged_files,
                &mut manifest_entries,
                &mut total_staged,
                self.config.max_total_staging_bytes,
                ARCHIVE_PATH_PERSISTENCE_REPORT.to_owned(),
                ManifestEntryKind::PersistenceReport,
                report_bytes,
                false,
                Some(report.root_path.clone()),
            )?;

            if let Some(ref rootfs) = self.persistence_rootfs {
                let canon_root = fs::canonicalize(rootfs).ok();
                for (idx, finding) in report.findings.iter().enumerate() {
                    let Some(ref art) = finding.artifact else {
                        continue;
                    };
                    if !art.content_readable {
                        continue;
                    }
                    let rel_trimmed = art.relative_path.trim_start_matches('/');
                    if validate_archive_path(rel_trimmed).is_err() {
                        continue;
                    }
                    let full_path = rootfs.join(rel_trimmed);
                    let Ok(meta) = fs::symlink_metadata(&full_path) else {
                        continue;
                    };
                    if !meta.file_type().is_file() {
                        continue;
                    }
                    if let Some(ref cr) = canon_root {
                        let Ok(canon_full) = fs::canonicalize(&full_path) else {
                            continue;
                        };
                        if !canon_full.starts_with(cr) {
                            continue;
                        }
                    }
                    let Ok(file) = File::open(&full_path) else {
                        continue;
                    };
                    let mut buf = Vec::new();
                    let limit =
                        u64::try_from(self.config.max_artifact_copy_bytes).unwrap_or(u64::MAX);
                    if file.take(limit).read_to_end(&mut buf).is_err() {
                        continue;
                    }
                    let truncated = meta.len() > buf.len() as u64;
                    let safe_name = sanitize_filename(&art.relative_path);
                    let archive_path = format!("artifacts/persistence/{idx:04}_{safe_name}");
                    stage_entry(
                        &mut staged_files,
                        &mut manifest_entries,
                        &mut total_staged,
                        self.config.max_total_staging_bytes,
                        archive_path,
                        ManifestEntryKind::CapturedPersistenceFile,
                        buf,
                        truncated,
                        Some(art.relative_path.clone()),
                    )?;
                }
            }
        }

        // 2c. Extra explicitly attached raw evidence blobs
        for (idx, extra) in self.extra_artifacts.into_iter().enumerate() {
            let take = extra.bytes.len().min(self.config.max_artifact_copy_bytes);
            let truncated = take < extra.bytes.len();
            let slice = &extra.bytes[..take];
            let full_sha = sha256_digest_str(&extra.bytes);
            persistence_records.push(PersistenceArtifactRecord {
                kind: extra.protocol_kind,
                path_or_id: extra.path_or_id.clone(),
                sha256: full_sha,
                size_bytes: extra.bytes.len() as u64,
                captured_at_ms: extra.captured_at_ms,
            });
            let safe_name = sanitize_filename(&extra.label);
            let archive_path = format!("artifacts/extra/{idx:04}_{safe_name}");
            stage_entry(
                &mut staged_files,
                &mut manifest_entries,
                &mut total_staged,
                self.config.max_total_staging_bytes,
                archive_path,
                ManifestEntryKind::ExtraArtifact,
                slice.to_vec(),
                truncated,
                Some(extra.path_or_id),
            )?;
        }

        // Deduplicate persistence records deterministically by (path_or_id, sha256).
        let mut dedup_map: BTreeMap<(String, String), PersistenceArtifactRecord> = BTreeMap::new();
        for rec in persistence_records {
            dedup_map
                .entry((rec.path_or_id.clone(), rec.sha256.clone()))
                .or_insert(rec);
        }
        let persistence_records: Vec<PersistenceArtifactRecord> = dedup_map.into_values().collect();

        // 3. Bind subgraph & evidence digests onto OcsfSecurityFinding before sealing.
        if self.security_finding.causal_subgraph.is_none() {
            self.security_finding.causal_subgraph = Some(self.causal_subgraph.clone());
        }
        for entry in &manifest_entries {
            self.security_finding
                .evidence_digests
                .insert(entry.archive_path.clone(), entry.blake3.clone());
        }

        // 4. Construct, seal, and Ed25519-sign `EuCraIncidentBundleV1`.
        let within_24h = EuCraIncidentBundleV1::compute_within_24h_sla(
            self.detected_at_ms,
            self.generated_at_ms,
        );
        let mut eu_cra_bundle = EuCraIncidentBundleV1 {
            schema: EU_CRA_INCIDENT_SCHEMA_V1.to_owned(),
            regulation: EU_CRA_REGULATION.to_owned(),
            bundle_id: self.bundle_id.clone(),
            early_warning_deadline_hours: EU_CRA_EARLY_WARNING_HOURS,
            detected_at_ms: self.detected_at_ms,
            generated_at_ms: self.generated_at_ms,
            within_24h_sla: within_24h,
            node_spiffe_id: self.node_spiffe_id.clone(),
            build_trust_bundle_digest: self.build_trust_bundle_digest,
            affected_elf_build_ids: self.affected_elf_build_ids,
            causal_cut_id: self.causal_cut_id,
            security_finding: self.security_finding.clone(),
            causal_subgraph: self.causal_subgraph.clone(),
            persistence_artifacts: persistence_records.clone(),
            observed_edges: self.observed_edges,
            reproducer_ref: self.reproducer_ref,
            bundle_sha256: String::new(),
            sig: String::new(),
        };
        eu_cra_bundle.seal_and_sign(signing_key)?;

        // 5. Sign OCSF SecurityFinding as a DSSE v1.0 envelope.
        let ocsf_finding_dsse =
            sign_ocsf_finding_dsse(&eu_cra_bundle.security_finding, signing_key)?;

        // 6. Stage canonical core JSON artifacts.
        let subgraph_bytes = serde_json::to_vec_pretty(&eu_cra_bundle.causal_subgraph)?;
        stage_entry(
            &mut staged_files,
            &mut manifest_entries,
            &mut total_staged,
            self.config.max_total_staging_bytes,
            ARCHIVE_PATH_CAUSAL_SUBGRAPH.to_owned(),
            ManifestEntryKind::CausalSubgraph,
            subgraph_bytes,
            false,
            None,
        )?;

        let dsse_bytes = serde_json::to_vec_pretty(&ocsf_finding_dsse)?;
        stage_entry(
            &mut staged_files,
            &mut manifest_entries,
            &mut total_staged,
            self.config.max_total_staging_bytes,
            ARCHIVE_PATH_OCSF_FINDING_DSSE.to_owned(),
            ManifestEntryKind::OcsfFindingDsse,
            dsse_bytes,
            false,
            None,
        )?;

        let records_bytes = serde_json::to_vec_pretty(&persistence_records)?;
        stage_entry(
            &mut staged_files,
            &mut manifest_entries,
            &mut total_staged,
            self.config.max_total_staging_bytes,
            ARCHIVE_PATH_PERSISTENCE_ARTIFACTS.to_owned(),
            ManifestEntryKind::PersistenceArtifacts,
            records_bytes,
            false,
            None,
        )?;

        let cra_bytes = serde_json::to_vec_pretty(&eu_cra_bundle)?;
        stage_entry(
            &mut staged_files,
            &mut manifest_entries,
            &mut total_staged,
            self.config.max_total_staging_bytes,
            ARCHIVE_PATH_EU_CRA_BUNDLE.to_owned(),
            ManifestEntryKind::EuCraIncidentBundle,
            cra_bytes,
            false,
            None,
        )?;

        // 7. Build and sign the deterministic BLAKE3 Merkle manifest over every entry.
        let mut manifest = ForensicBundleManifestV1 {
            schema: FORENSIC_MANIFEST_SCHEMA_V1.to_owned(),
            bundle_id: eu_cra_bundle.bundle_id.clone(),
            node_spiffe_id: eu_cra_bundle.node_spiffe_id.clone(),
            created_at_ms: eu_cra_bundle.generated_at_ms,
            eu_cra_regulation: EU_CRA_REGULATION.to_owned(),
            within_24h_sla: eu_cra_bundle.within_24h_sla,
            entry_count: manifest_entries.len(),
            entries: manifest_entries,
            merkle_root: String::new(),
            sig: String::new(),
        };
        manifest.sign(signing_key)?;

        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        let final_total = total_staged.saturating_add(manifest_bytes.len() as u64);
        if final_total > self.config.max_total_staging_bytes {
            return Err(ForensicsError::SizeLimitExceeded {
                actual: final_total,
                limit: self.config.max_total_staging_bytes,
            });
        }
        staged_files.insert(ARCHIVE_PATH_MANIFEST.to_owned(), manifest_bytes);

        let mtime_secs = eu_cra_bundle.generated_at_ms / 1_000;
        Ok(PreparedBundle {
            manifest,
            eu_cra_bundle,
            ocsf_finding_dsse,
            causal_subgraph: self.causal_subgraph,
            staged_files,
            mtime_secs,
        })
    }
}

struct PreparedBundle {
    manifest: ForensicBundleManifestV1,
    eu_cra_bundle: EuCraIncidentBundleV1,
    ocsf_finding_dsse: DsseEnvelope,
    causal_subgraph: CausalSubgraph,
    staged_files: BTreeMap<String, Vec<u8>>,
    mtime_secs: u64,
}

/// Output produced when building a forensic bundle via [`ForensicBundleBuilder`].
#[derive(Debug, Clone)]
pub struct BuiltForensicBundle {
    /// Signed BLAKE3 Merkle manifest committing to every file in the archive.
    pub manifest: ForensicBundleManifestV1,
    /// Complete signed EU CRA `<24h` incident bundle (`EU-2024-2847`).
    pub eu_cra_bundle: EuCraIncidentBundleV1,
    /// DSSE v1.0 envelope wrapping the primary `OcsfSecurityFinding`.
    pub ocsf_finding_dsse: DsseEnvelope,
    /// Extracted & signed causal subgraph.
    pub causal_subgraph: CausalSubgraph,
    /// Deterministic gzip-compressed tar archive bytes.
    pub tar_gz_bytes: Vec<u8>,
}

/// Cryptographically verified forensic bundle returned by [`verify_forensic_bundle`].
#[derive(Debug, Clone)]
pub struct VerifiedForensicBundle {
    /// Verified Ed25519-signed BLAKE3 Merkle manifest.
    pub manifest: ForensicBundleManifestV1,
    /// Verified Ed25519-signed `EuCraIncidentBundleV1`.
    pub eu_cra_bundle: EuCraIncidentBundleV1,
    /// Verified DSSE v1.0 `OcsfFindingStatement`.
    pub ocsf_finding_statement: OcsfFindingStatement,
    /// Verified Ed25519-signed `CausalSubgraph`.
    pub causal_subgraph: CausalSubgraph,
    /// Parsed persistence scan report (if included in the bundle).
    pub persistence_report: Option<PersistenceScanReport>,
    /// Parsed redacted process forensic snapshots (sorted by PID).
    pub proc_snapshots: Vec<ProcessForensicSnapshot>,
    /// Total number of archive entries verified against the BLAKE3 Merkle root.
    pub verified_entry_count: usize,
}

/// Read a regular `.tar.gz` archive file from disk with pre-open non-regular rejection
/// (preventing FIFO open deadlocks) and strict byte ceiling enforcement (`<= max_bytes`).
pub(crate) fn read_regular_archive_bounded(
    archive_path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, ForensicsError> {
    let path_str = archive_path.display().to_string();
    let path_meta =
        fs::metadata(archive_path).map_err(|e| ForensicsError::io_path(path_str.clone(), e))?;
    if !path_meta.is_file() {
        return Err(ForensicsError::IntegrityViolation(format!(
            "archive path `{path_str}` is not a regular file"
        )));
    }
    if path_meta.len() > max_bytes {
        return Err(ForensicsError::SizeLimitExceeded {
            actual: path_meta.len(),
            limit: max_bytes,
        });
    }

    let file =
        File::open(archive_path).map_err(|e| ForensicsError::io_path(path_str.clone(), e))?;
    let open_meta = file
        .metadata()
        .map_err(|e| ForensicsError::io_path(path_str.clone(), e))?;
    if !open_meta.is_file() {
        return Err(ForensicsError::IntegrityViolation(format!(
            "archive path `{path_str}` is not a regular file"
        )));
    }

    let cap = usize::try_from(open_meta.len().min(max_bytes)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| ForensicsError::io_path(path_str, e))?;
    if (bytes.len() as u64) > max_bytes {
        return Err(ForensicsError::SizeLimitExceeded {
            actual: bytes.len() as u64,
            limit: max_bytes,
        });
    }
    Ok(bytes)
}

/// Verify a `.tar.gz` forensic bundle file on disk against `verifying_key`, proving zero
/// post-capture tampering across the manifest, BLAKE3 Merkle root, EU CRA bundle, OCSF DSSE
/// envelope, causal subgraph, and all captured evidence blobs.
pub fn verify_forensic_bundle(
    archive_path: &Path,
    verifying_key: &VerifyingKey,
) -> Result<VerifiedForensicBundle, ForensicsError> {
    let bytes = read_regular_archive_bounded(archive_path, DEFAULT_MAX_VERIFY_DECOMPRESSED_BYTES)?;
    verify_forensic_bundle_bytes(&bytes, verifying_key)
}

/// Verify a `.tar.gz` forensic bundle already loaded in memory against `verifying_key`.
pub fn verify_forensic_bundle_bytes(
    tar_gz_bytes: &[u8],
    verifying_key: &VerifyingKey,
) -> Result<VerifiedForensicBundle, ForensicsError> {
    verify_forensic_bundle_bytes_with_limit(
        tar_gz_bytes,
        verifying_key,
        DEFAULT_MAX_VERIFY_DECOMPRESSED_BYTES,
    )
}

/// Verify a `.tar.gz` forensic bundle in memory with an explicit uncompressed byte ceiling
/// (anti-gzip-bomb guardrail).
pub fn verify_forensic_bundle_bytes_with_limit(
    tar_gz_bytes: &[u8],
    verifying_key: &VerifyingKey,
    max_decompressed_bytes: u64,
) -> Result<VerifiedForensicBundle, ForensicsError> {
    let entries = read_tar_gz_bounded(tar_gz_bytes, max_decompressed_bytes)?;
    verify_entry_map(&entries, verifying_key)
}

/// Verify an atomic forensic snapshot directory on disk against `verifying_key`.
pub fn verify_forensic_snapshot_dir(
    snapshot_dir: &Path,
    verifying_key: &VerifyingKey,
) -> Result<VerifiedForensicBundle, ForensicsError> {
    if !snapshot_dir.is_dir() {
        return Err(ForensicsError::IntegrityViolation(format!(
            "snapshot path `{}` is not a directory",
            snapshot_dir.display()
        )));
    }
    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_bytes: u64 = 0;

    for entry_res in walkdir::WalkDir::new(snapshot_dir).follow_links(false) {
        let entry = entry_res.map_err(|e| ForensicsError::IntegrityViolation(e.to_string()))?;
        let ft = entry.file_type();
        if ft.is_dir() {
            continue;
        }
        if !ft.is_file() {
            return Err(ForensicsError::UnsafeArchivePath(
                entry.path().display().to_string(),
            ));
        }
        let rel = entry
            .path()
            .strip_prefix(snapshot_dir)
            .map_err(|e| ForensicsError::IntegrityViolation(e.to_string()))?;
        let mut segments = Vec::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => {
                    let s = seg.to_str().ok_or_else(|| {
                        ForensicsError::UnsafeArchivePath("<non-utf8 path>".to_owned())
                    })?;
                    segments.push(s);
                }
                _ => {
                    return Err(ForensicsError::UnsafeArchivePath(rel.display().to_string()));
                }
            }
        }
        let rel_str = segments.join("/");
        validate_archive_path(&rel_str)?;

        let rem = DEFAULT_MAX_VERIFY_DECOMPRESSED_BYTES.saturating_sub(total_bytes);
        let file = File::open(entry.path())
            .map_err(|e| ForensicsError::io_path(entry.path().display().to_string(), e))?;
        let mut bytes = Vec::new();
        file.take(rem.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| ForensicsError::io_path(entry.path().display().to_string(), e))?;
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        if total_bytes > DEFAULT_MAX_VERIFY_DECOMPRESSED_BYTES {
            return Err(ForensicsError::SizeLimitExceeded {
                actual: total_bytes,
                limit: DEFAULT_MAX_VERIFY_DECOMPRESSED_BYTES,
            });
        }
        if entries.insert(rel_str.clone(), bytes).is_some() {
            return Err(ForensicsError::DuplicateBundleEntry(rel_str));
        }
    }

    verify_entry_map(&entries, verifying_key)
}

/// Cryptographically verify a `.tar.gz` forensic bundle **before** safely extracting its verified
/// contents into `dest_dir` (refuses to write a single byte if any check fails!).
pub fn extract_and_verify_forensic_bundle(
    archive_path: &Path,
    dest_dir: &Path,
    verifying_key: &VerifyingKey,
) -> Result<VerifiedForensicBundle, ForensicsError> {
    let bytes = read_regular_archive_bounded(archive_path, DEFAULT_MAX_VERIFY_DECOMPRESSED_BYTES)?;
    let entry_map = read_tar_gz_bounded(&bytes, DEFAULT_MAX_VERIFY_DECOMPRESSED_BYTES)?;
    let verified = verify_entry_map(&entry_map, verifying_key)?;

    fs::create_dir_all(dest_dir)
        .map_err(|e| ForensicsError::io_path(dest_dir.display().to_string(), e))?;
    for (rel_path, content) in &entry_map {
        validate_archive_path(rel_path)?;
        let out_path = dest_dir.join(rel_path);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| ForensicsError::io_path(parent.display().to_string(), e))?;
        }
        let mut f = File::create(&out_path)
            .map_err(|e| ForensicsError::io_path(out_path.display().to_string(), e))?;
        f.write_all(content)
            .map_err(|e| ForensicsError::io_path(out_path.display().to_string(), e))?;
        f.sync_all()
            .map_err(|e| ForensicsError::io_path(out_path.display().to_string(), e))?;
    }

    Ok(verified)
}

fn verify_entry_map(
    entries: &BTreeMap<String, Vec<u8>>,
    verifying_key: &VerifyingKey,
) -> Result<VerifiedForensicBundle, ForensicsError> {
    // 1. Parse & verify signed BLAKE3 Merkle manifest.
    let manifest_bytes = entries
        .get(ARCHIVE_PATH_MANIFEST)
        .ok_or_else(|| ForensicsError::MissingBundleEntry(ARCHIVE_PATH_MANIFEST.to_owned()))?;
    let manifest: ForensicBundleManifestV1 = serde_json::from_slice(manifest_bytes)?;
    manifest.verify(verifying_key)?;

    // 2. Verify exact 1:1 bijection between archive entries (except manifest.json) and manifest.entries.
    let mut manifested_paths: BTreeSet<&str> = BTreeSet::new();
    for m_entry in &manifest.entries {
        validate_archive_path(&m_entry.archive_path)?;
        if m_entry.archive_path == ARCHIVE_PATH_MANIFEST {
            return Err(ForensicsError::IntegrityViolation(
                "manifest.json cannot manifest itself".to_owned(),
            ));
        }
        manifested_paths.insert(m_entry.archive_path.as_str());

        let actual_bytes = entries
            .get(&m_entry.archive_path)
            .ok_or_else(|| ForensicsError::MissingBundleEntry(m_entry.archive_path.clone()))?;

        let actual_size = actual_bytes.len() as u64;
        if actual_size != m_entry.size_bytes {
            return Err(ForensicsError::EntrySizeMismatch {
                entry: m_entry.archive_path.clone(),
                expected: m_entry.size_bytes,
                actual: actual_size,
            });
        }
        let actual_b3 = blake3_digest_str(actual_bytes);
        if actual_b3 != m_entry.blake3 {
            return Err(ForensicsError::EntryDigestMismatch {
                entry: m_entry.archive_path.clone(),
                algorithm: "blake3",
                expected: m_entry.blake3.clone(),
                actual: actual_b3,
            });
        }
        let actual_sha = sha256_digest_str(actual_bytes);
        if actual_sha != m_entry.sha256 {
            return Err(ForensicsError::EntryDigestMismatch {
                entry: m_entry.archive_path.clone(),
                algorithm: "sha256",
                expected: m_entry.sha256.clone(),
                actual: actual_sha,
            });
        }
    }

    for path in entries.keys() {
        if path != ARCHIVE_PATH_MANIFEST && !manifested_paths.contains(path.as_str()) {
            return Err(ForensicsError::UnmanifestedArchiveEntry(path.clone()));
        }
    }

    // 3. Verify `eu_cra_bundle.json`.
    let cra_bytes = entries
        .get(ARCHIVE_PATH_EU_CRA_BUNDLE)
        .ok_or_else(|| ForensicsError::MissingBundleEntry(ARCHIVE_PATH_EU_CRA_BUNDLE.to_owned()))?;
    let eu_cra_bundle: EuCraIncidentBundleV1 = serde_json::from_slice(cra_bytes)?;
    eu_cra_bundle.verify(verifying_key)?;

    if eu_cra_bundle.bundle_id != manifest.bundle_id {
        return Err(ForensicsError::IntegrityViolation(format!(
            "manifest bundle_id `{}` != eu_cra_bundle bundle_id `{}`",
            manifest.bundle_id, eu_cra_bundle.bundle_id
        )));
    }
    if eu_cra_bundle.node_spiffe_id != manifest.node_spiffe_id {
        return Err(ForensicsError::IntegrityViolation(format!(
            "manifest node_spiffe_id `{}` != eu_cra_bundle node_spiffe_id `{}`",
            manifest.node_spiffe_id, eu_cra_bundle.node_spiffe_id
        )));
    }
    if eu_cra_bundle.within_24h_sla != manifest.within_24h_sla {
        return Err(ForensicsError::IntegrityViolation(
            "manifest within_24h_sla disagrees with eu_cra_bundle".to_owned(),
        ));
    }

    // 4. Verify `ocsf_finding.dsse.json` and cross-check against `eu_cra_bundle.security_finding`.
    let dsse_bytes = entries.get(ARCHIVE_PATH_OCSF_FINDING_DSSE).ok_or_else(|| {
        ForensicsError::MissingBundleEntry(ARCHIVE_PATH_OCSF_FINDING_DSSE.to_owned())
    })?;
    let dsse_envelope: DsseEnvelope = serde_json::from_slice(dsse_bytes)?;
    let ocsf_finding_statement = verify_ocsf_finding_dsse(&dsse_envelope, verifying_key)?;
    let dsse_finding_sha = ocsf_finding_statement.predicate.sha256_digest()?;
    let cra_finding_sha = eu_cra_bundle.security_finding.sha256_digest()?;
    if dsse_finding_sha != cra_finding_sha {
        return Err(ForensicsError::IntegrityViolation(format!(
            "DSSE OCSF finding digest `{dsse_finding_sha}` != EU CRA bundle finding digest `{cra_finding_sha}`"
        )));
    }

    // 5. Verify `causal_subgraph.json` and cross-check against `eu_cra_bundle.causal_subgraph`.
    let subgraph_bytes = entries.get(ARCHIVE_PATH_CAUSAL_SUBGRAPH).ok_or_else(|| {
        ForensicsError::MissingBundleEntry(ARCHIVE_PATH_CAUSAL_SUBGRAPH.to_owned())
    })?;
    let causal_subgraph: CausalSubgraph = serde_json::from_slice(subgraph_bytes)?;
    causal_subgraph.verify(verifying_key)?;
    let file_sg_sha = causal_subgraph.sha256_digest()?;
    let cra_sg_sha = eu_cra_bundle.causal_subgraph.sha256_digest()?;
    if file_sg_sha != cra_sg_sha {
        return Err(ForensicsError::IntegrityViolation(format!(
            "causal_subgraph.json digest `{file_sg_sha}` != EU CRA bundle subgraph digest `{cra_sg_sha}`"
        )));
    }

    // 6. Verify `persistence_artifacts.json` matches `eu_cra_bundle.persistence_artifacts`.
    let records_bytes = entries
        .get(ARCHIVE_PATH_PERSISTENCE_ARTIFACTS)
        .ok_or_else(|| {
            ForensicsError::MissingBundleEntry(ARCHIVE_PATH_PERSISTENCE_ARTIFACTS.to_owned())
        })?;
    let file_records: Vec<PersistenceArtifactRecord> = serde_json::from_slice(records_bytes)?;
    if canonicalize_jcs(&file_records)? != canonicalize_jcs(&eu_cra_bundle.persistence_artifacts)? {
        return Err(ForensicsError::IntegrityViolation(
            "persistence_artifacts.json diverges from eu_cra_bundle.persistence_artifacts"
                .to_owned(),
        ));
    }

    // 7. Cross-check untruncated captured evidence blobs against `persistence_artifacts` SHA-256 commitments.
    let known_record_shas: BTreeSet<&str> = eu_cra_bundle
        .persistence_artifacts
        .iter()
        .map(|r| r.sha256.as_str())
        .collect();
    for m_entry in &manifest.entries {
        if matches!(
            m_entry.kind,
            ManifestEntryKind::CapturedPersistenceFile
                | ManifestEntryKind::CapturedMemfdImage
                | ManifestEntryKind::ExtraArtifact
        ) && !m_entry.truncated
            && !known_record_shas.contains(m_entry.sha256.as_str())
        {
            return Err(ForensicsError::IntegrityViolation(format!(
                "captured artifact `{}` sha256 `{}` missing from eu_cra_bundle.persistence_artifacts",
                m_entry.archive_path, m_entry.sha256
            )));
        }
    }

    // 8. Deserialize optional persistence report and process snapshots.
    let persistence_report = match entries.get(ARCHIVE_PATH_PERSISTENCE_REPORT) {
        Some(bytes) => Some(serde_json::from_slice::<PersistenceScanReport>(bytes)?),
        None => None,
    };

    let mut proc_snapshots = Vec::new();
    for m_entry in &manifest.entries {
        if m_entry.kind == ManifestEntryKind::ProcessSnapshot {
            if let Some(bytes) = entries.get(&m_entry.archive_path) {
                proc_snapshots.push(serde_json::from_slice::<ProcessForensicSnapshot>(bytes)?);
            }
        }
    }
    proc_snapshots.sort_by_key(|s| s.pid);

    let verified_entry_count = manifest.entries.len();
    Ok(VerifiedForensicBundle {
        manifest,
        eu_cra_bundle,
        ocsf_finding_statement,
        causal_subgraph,
        persistence_report,
        proc_snapshots,
        verified_entry_count,
    })
}

#[allow(clippy::too_many_arguments)]
fn stage_entry(
    staged_files: &mut BTreeMap<String, Vec<u8>>,
    manifest_entries: &mut Vec<ManifestEntry>,
    total_staged: &mut u64,
    max_total_staging_bytes: u64,
    archive_path: String,
    kind: ManifestEntryKind,
    bytes: Vec<u8>,
    truncated: bool,
    origin_path_or_id: Option<String>,
) -> Result<(), ForensicsError> {
    validate_archive_path(&archive_path)?;
    let size_bytes = bytes.len() as u64;
    let next_total = total_staged.saturating_add(size_bytes);
    if next_total > max_total_staging_bytes {
        return Err(ForensicsError::SizeLimitExceeded {
            actual: next_total,
            limit: max_total_staging_bytes,
        });
    }
    if staged_files.contains_key(&archive_path) {
        return Err(ForensicsError::DuplicateBundleEntry(archive_path));
    }

    let blake3 = blake3_digest_str(&bytes);
    let sha256 = sha256_digest_str(&bytes);
    *total_staged = next_total;

    staged_files.insert(archive_path.clone(), bytes);
    manifest_entries.push(ManifestEntry {
        archive_path,
        kind,
        blake3,
        sha256,
        size_bytes,
        truncated,
        origin_path_or_id,
    });
    Ok(())
}

fn encode_tar_gz(
    files: &BTreeMap<String, Vec<u8>>,
    mtime_secs: u64,
) -> Result<Vec<u8>, ForensicsError> {
    let encoder = GzEncoder::new(Vec::new(), Compression::default());
    let mut tar_builder = Builder::new(encoder);

    for (path, bytes) in files {
        validate_archive_path(path)?;
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_size(bytes.len() as u64);
        header.set_mode(0o444);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(mtime_secs);
        header.set_cksum();
        tar_builder.append_data(&mut header, path, bytes.as_slice())?;
    }

    let encoder = tar_builder.into_inner()?;
    let compressed = encoder.finish()?;
    Ok(compressed)
}

fn read_tar_gz_bounded(
    tar_gz_bytes: &[u8],
    max_uncompressed_bytes: u64,
) -> Result<BTreeMap<String, Vec<u8>>, ForensicsError> {
    let gz = GzDecoder::new(Cursor::new(tar_gz_bytes));
    let mut tar_bytes = Vec::new();
    let limit_plus_one = max_uncompressed_bytes.saturating_add(1);
    gz.take(limit_plus_one).read_to_end(&mut tar_bytes)?;
    if (tar_bytes.len() as u64) > max_uncompressed_bytes {
        return Err(ForensicsError::SizeLimitExceeded {
            actual: tar_bytes.len() as u64,
            limit: max_uncompressed_bytes,
        });
    }

    let mut archive = Archive::new(Cursor::new(tar_bytes));
    let mut map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_payload: u64 = 0;

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let entry_type = entry.header().entry_type();
        let raw_path = entry
            .path()?
            .to_str()
            .ok_or_else(|| ForensicsError::UnsafeArchivePath("<non-utf8 path>".to_owned()))?
            .to_owned();

        if entry_type == EntryType::Directory {
            let trimmed_dir = raw_path.strip_suffix('/').unwrap_or(&raw_path);
            validate_archive_path(trimmed_dir)?;
            continue;
        }
        if entry_type != EntryType::Regular {
            return Err(ForensicsError::UnsafeArchivePath(format!(
                "{raw_path} (disallowed tar entry type {entry_type:?})"
            )));
        }

        validate_archive_path(&raw_path)?;

        let mut content = Vec::new();
        let rem = max_uncompressed_bytes.saturating_sub(total_payload);
        entry
            .by_ref()
            .take(rem.saturating_add(1))
            .read_to_end(&mut content)?;
        total_payload = total_payload.saturating_add(content.len() as u64);
        if total_payload > max_uncompressed_bytes {
            return Err(ForensicsError::SizeLimitExceeded {
                actual: total_payload,
                limit: max_uncompressed_bytes,
            });
        }

        if map.insert(raw_path.clone(), content).is_some() {
            return Err(ForensicsError::DuplicateBundleEntry(raw_path));
        }
    }

    Ok(map)
}

/// Strictly validate an archive-relative path against traversal, absolute roots, NUL bytes, or empty segments.
pub fn validate_archive_path(path: &str) -> Result<(), ForensicsError> {
    if path.is_empty()
        || path.contains('\0')
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains("//")
    {
        return Err(ForensicsError::UnsafeArchivePath(path.to_owned()));
    }
    let p = Path::new(path);
    let mut normal_count = 0usize;
    for comp in p.components() {
        match comp {
            Component::Normal(seg) if !seg.is_empty() => normal_count += 1,
            _ => return Err(ForensicsError::UnsafeArchivePath(path.to_owned())),
        }
    }
    if normal_count == 0 {
        return Err(ForensicsError::UnsafeArchivePath(path.to_owned()));
    }
    Ok(())
}

fn sanitize_filename(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    for ch in raw.chars() {
        if out.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
            out.push(ch);
        } else if ch == '.' {
            if out.ends_with('.') {
                out.push('_');
            } else {
                out.push('.');
            }
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches(|c| c == '.' || c == '_');
    if trimmed.is_empty() {
        "artifact.bin".to_owned()
    } else {
        trimmed.to_owned()
    }
}
