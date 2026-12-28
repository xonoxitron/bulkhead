//! Chronological forensic timeline reconstruction, blast-radius analysis, Mermaid visualization,
//! and deterministic cross-bundle diffing for signed BULKHEAD EU CRA forensic bundles.
//!
//! All analysis routines operate strictly in safe Rust (`#![forbid(unsafe_code)]`) with zero
//! external rendering dependencies:
//! - [`load_forensic_bundle_for_analysis`]: Loads a `.tar.gz` archive or atomic snapshot directory
//!   in either **cryptographically verified** mode (`Some(&VerifyingKey)`, delegating strictly to
//!   [`verify_forensic_bundle`] / [`verify_forensic_snapshot_dir`]) or **structural-integrity-only**
//!   mode (`None`, still enforcing decompression ceilings, safe archive paths, manifest 1:1
//!   bijection, BLAKE3/SHA-256 entry digests, RFC 6962 BLAKE3 Merkle root, and cross-artifact
//!   consistency while setting `signature_verified = false`).
//! - [`reconstruct_forensic_timeline`]: Merges incident detection, causal subgraph edges, `/proc`
//!   fileless execution markers, persistence artifacts/findings, OCSF security findings, and EU
//!   CRA bundle sealing into a deterministically ordered [`ForensicTimeline`] with a
//!   [`BlastRadiusSummary`] and zero-dependency JSON, text, and injection-safe `flowchart LR`
//!   Mermaid renderers.
//! - [`diff_forensic_bundles`]: Produces a deterministic [`ForensicBundleDiff`] across causal
//!   nodes, taint/violation escalations, edges, persistence artifact paths and SHA-256 digests,
//!   fileless execution markers, captured PIDs, and signed [`BlastRadiusDelta`] counters.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Cursor, Read};
use std::path::{Component, Path};

use bulkhead_protocol::{
    blake3_digest_str, canonicalize_jcs, canonicalize_without_fields, sha256_digest_str,
    CausalSubgraph, CausalSubgraphEdge, CausalSubgraphNode, DsseEnvelope, EuCraIncidentBundleV1,
    OcsfSeverityId, PersistenceArtifactKind, PersistenceArtifactRecord, DSSE_IN_TOTO_PAYLOAD_TYPE,
    EU_CRA_EARLY_WARNING_HOURS, EU_CRA_INCIDENT_SCHEMA_V1, EU_CRA_REGULATION, TAINT_I_UNTRUSTED,
    TAINT_I_VIOLATION,
};
use ed25519_dalek::VerifyingKey;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use tar::{Archive, EntryType};

use crate::bundle::{
    compute_merkle_root, validate_archive_path, verify_forensic_bundle,
    verify_forensic_bundle_bytes_with_limit, verify_forensic_snapshot_dir,
    ForensicBundleManifestV1, ManifestEntryKind, OcsfFindingStatement, VerifiedForensicBundle,
    ARCHIVE_PATH_CAUSAL_SUBGRAPH, ARCHIVE_PATH_EU_CRA_BUNDLE, ARCHIVE_PATH_MANIFEST,
    ARCHIVE_PATH_OCSF_FINDING_DSSE, ARCHIVE_PATH_PERSISTENCE_ARTIFACTS,
    ARCHIVE_PATH_PERSISTENCE_REPORT, DEFAULT_MAX_VERIFY_DECOMPRESSED_BYTES,
    FORENSIC_MANIFEST_SCHEMA_V1,
};
use crate::error::ForensicsError;
use crate::persistence::{PersistenceChangeKind, PersistenceScanReport, PersistenceVectorKind};
use crate::proc_inspector::{FilelessMarkerKind, ProcessForensicSnapshot};

/// Canonical schema string for [`ForensicTimeline`] JSON exports.
pub const FORENSIC_TIMELINE_SCHEMA_V1: &str = "bulkhead.forensic.timeline/v1";

/// Canonical schema string for [`ForensicBundleDiff`] JSON exports.
pub const FORENSIC_DIFF_SCHEMA_V1: &str = "bulkhead.forensic.diff/v1";

/// Maximum display character length for sanitized Mermaid node and edge labels.
const MAX_MERMAID_LABEL_CHARS: usize = 160;

// =============================================================================
// 1. LoadedForensicBundle & Safe Bounded Loading
// =============================================================================

/// Parsed forensic bundle prepared for timeline reconstruction, blast-radius scoring,
/// Mermaid visualization, and cross-bundle diffing.
#[derive(Debug, Clone)]
pub struct LoadedForensicBundle {
    /// Parsed BLAKE3 Merkle manifest (`manifest.json`).
    pub manifest: ForensicBundleManifestV1,
    /// Parsed EU CRA `<24h` incident bundle (`eu_cra_bundle.json`).
    pub eu_cra_bundle: EuCraIncidentBundleV1,
    /// Verified DSSE v1.0 `OcsfFindingStatement` (`Some` when `signature_verified == true`).
    pub ocsf_finding_statement: Option<OcsfFindingStatement>,
    /// Parsed causal subgraph (`causal_subgraph.json`).
    pub causal_subgraph: CausalSubgraph,
    /// Optional detailed persistence scan report (`persistence_report.json`).
    pub persistence_report: Option<PersistenceScanReport>,
    /// Parsed redacted process forensic snapshots (`proc_snapshots/pid_*.json`), sorted by PID.
    pub proc_snapshots: Vec<ProcessForensicSnapshot>,
    /// Number of manifested archive entries validated against the BLAKE3 Merkle root.
    pub verified_entry_count: usize,
    /// `true` when Ed25519 + DSSE signatures were strictly verified via a [`VerifyingKey`];
    /// `false` when loaded in structural-integrity-only mode (`verifying_key == None`).
    pub signature_verified: bool,
}

impl From<VerifiedForensicBundle> for LoadedForensicBundle {
    fn from(verified: VerifiedForensicBundle) -> Self {
        Self {
            manifest: verified.manifest,
            eu_cra_bundle: verified.eu_cra_bundle,
            ocsf_finding_statement: Some(verified.ocsf_finding_statement),
            causal_subgraph: verified.causal_subgraph,
            persistence_report: verified.persistence_report,
            proc_snapshots: verified.proc_snapshots,
            verified_entry_count: verified.verified_entry_count,
            signature_verified: true,
        }
    }
}

/// Load a `.tar.gz` forensic bundle or atomic snapshot directory for timeline/diff analysis.
///
/// - When `verifying_key` is `Some(vk)`, strictly delegates to [`verify_forensic_bundle`] (for
///   archive files) or [`verify_forensic_snapshot_dir`] (for snapshot directories) and returns
///   `signature_verified = true`.
/// - When `verifying_key` is `None`, enforces identical bounded decompression ceilings
///   ([`DEFAULT_MAX_VERIFY_DECOMPRESSED_BYTES`]), archive path traversal guards, non-regular
///   entry rejection, manifest 1:1 bijection, BLAKE3/SHA-256 entry digests, RFC 6962 BLAKE3
///   Merkle root validation, and cross-artifact consistency checks, while setting
///   `signature_verified = false`.
pub fn load_forensic_bundle_for_analysis(
    path: &Path,
    verifying_key: Option<&VerifyingKey>,
) -> Result<LoadedForensicBundle, ForensicsError> {
    let meta =
        fs::metadata(path).map_err(|e| ForensicsError::io_path(path.display().to_string(), e))?;
    if meta.is_dir() {
        match verifying_key {
            Some(vk) => verify_forensic_snapshot_dir(path, vk).map(LoadedForensicBundle::from),
            None => load_snapshot_dir_unverified(path, DEFAULT_MAX_VERIFY_DECOMPRESSED_BYTES),
        }
    } else if meta.is_file() {
        match verifying_key {
            Some(vk) => verify_forensic_bundle(path, vk).map(LoadedForensicBundle::from),
            None => {
                let bytes = read_file_bounded(path, DEFAULT_MAX_VERIFY_DECOMPRESSED_BYTES)?;
                load_forensic_bundle_bytes_for_analysis_with_limit(
                    &bytes,
                    None,
                    DEFAULT_MAX_VERIFY_DECOMPRESSED_BYTES,
                )
            }
        }
    } else {
        Err(ForensicsError::IntegrityViolation(format!(
            "forensic bundle path `{}` is neither a regular file nor a snapshot directory",
            path.display()
        )))
    }
}

/// Load a `.tar.gz` forensic bundle already resident in memory for timeline/diff analysis.
pub fn load_forensic_bundle_bytes_for_analysis(
    tar_gz_bytes: &[u8],
    verifying_key: Option<&VerifyingKey>,
) -> Result<LoadedForensicBundle, ForensicsError> {
    load_forensic_bundle_bytes_for_analysis_with_limit(
        tar_gz_bytes,
        verifying_key,
        DEFAULT_MAX_VERIFY_DECOMPRESSED_BYTES,
    )
}

/// Load a `.tar.gz` forensic bundle in memory with an explicit uncompressed byte ceiling
/// (anti-gzip-bomb guardrail).
pub fn load_forensic_bundle_bytes_for_analysis_with_limit(
    tar_gz_bytes: &[u8],
    verifying_key: Option<&VerifyingKey>,
    max_decompressed_bytes: u64,
) -> Result<LoadedForensicBundle, ForensicsError> {
    match verifying_key {
        Some(vk) => {
            verify_forensic_bundle_bytes_with_limit(tar_gz_bytes, vk, max_decompressed_bytes)
                .map(LoadedForensicBundle::from)
        }
        None => {
            let entries = read_tar_gz_bounded_unverified(tar_gz_bytes, max_decompressed_bytes)?;
            load_entry_map_unverified(&entries)
        }
    }
}

fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, ForensicsError> {
    crate::bundle::read_regular_archive_bounded(path, max_bytes)
}

fn load_snapshot_dir_unverified(
    snapshot_dir: &Path,
    max_total_bytes: u64,
) -> Result<LoadedForensicBundle, ForensicsError> {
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

        let rem = max_total_bytes.saturating_sub(total_bytes);
        let file = File::open(entry.path())
            .map_err(|e| ForensicsError::io_path(entry.path().display().to_string(), e))?;
        let mut bytes = Vec::new();
        file.take(rem.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| ForensicsError::io_path(entry.path().display().to_string(), e))?;
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        if total_bytes > max_total_bytes {
            return Err(ForensicsError::SizeLimitExceeded {
                actual: total_bytes,
                limit: max_total_bytes,
            });
        }
        if entries.insert(rel_str.clone(), bytes).is_some() {
            return Err(ForensicsError::DuplicateBundleEntry(rel_str));
        }
    }

    load_entry_map_unverified(&entries)
}

fn read_tar_gz_bounded_unverified(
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

fn load_entry_map_unverified(
    entries: &BTreeMap<String, Vec<u8>>,
) -> Result<LoadedForensicBundle, ForensicsError> {
    // 1. Parse and structurally verify `manifest.json` (schema, ordering, BLAKE3 Merkle root).
    let manifest_bytes = entries
        .get(ARCHIVE_PATH_MANIFEST)
        .ok_or_else(|| ForensicsError::MissingBundleEntry(ARCHIVE_PATH_MANIFEST.to_owned()))?;
    let manifest: ForensicBundleManifestV1 = serde_json::from_slice(manifest_bytes)?;
    verify_manifest_structure(&manifest)?;

    // 2. Enforce exact 1:1 bijection & BLAKE3/SHA-256/size parity for every manifested entry.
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

    // 3. Parse and structurally verify `eu_cra_bundle.json` (schema, SLA, bundle_sha256).
    let cra_bytes = entries
        .get(ARCHIVE_PATH_EU_CRA_BUNDLE)
        .ok_or_else(|| ForensicsError::MissingBundleEntry(ARCHIVE_PATH_EU_CRA_BUNDLE.to_owned()))?;
    let eu_cra_bundle: EuCraIncidentBundleV1 = serde_json::from_slice(cra_bytes)?;
    verify_eu_cra_structure(&eu_cra_bundle)?;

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

    // 4. Validate `ocsf_finding.dsse.json` structural envelope format.
    let dsse_bytes = entries.get(ARCHIVE_PATH_OCSF_FINDING_DSSE).ok_or_else(|| {
        ForensicsError::MissingBundleEntry(ARCHIVE_PATH_OCSF_FINDING_DSSE.to_owned())
    })?;
    let dsse_envelope: DsseEnvelope = serde_json::from_slice(dsse_bytes)?;
    if dsse_envelope.payload_type != DSSE_IN_TOTO_PAYLOAD_TYPE {
        return Err(ForensicsError::IntegrityViolation(format!(
            "OCSF DSSE payloadType mismatch: expected `{DSSE_IN_TOTO_PAYLOAD_TYPE}`, got `{}`",
            dsse_envelope.payload_type
        )));
    }
    if dsse_envelope.payload.is_empty() {
        return Err(ForensicsError::IntegrityViolation(
            "OCSF DSSE envelope payload is empty".to_owned(),
        ));
    }

    // 5. Parse & cross-check `causal_subgraph.json` against `eu_cra_bundle.causal_subgraph`.
    let subgraph_bytes = entries.get(ARCHIVE_PATH_CAUSAL_SUBGRAPH).ok_or_else(|| {
        ForensicsError::MissingBundleEntry(ARCHIVE_PATH_CAUSAL_SUBGRAPH.to_owned())
    })?;
    let causal_subgraph: CausalSubgraph = serde_json::from_slice(subgraph_bytes)?;
    let file_sg_sha = causal_subgraph.sha256_digest()?;
    let cra_sg_sha = eu_cra_bundle.causal_subgraph.sha256_digest()?;
    if file_sg_sha != cra_sg_sha {
        return Err(ForensicsError::IntegrityViolation(format!(
            "causal_subgraph.json digest `{file_sg_sha}` != EU CRA bundle subgraph digest `{cra_sg_sha}`"
        )));
    }

    // 6. Cross-check `persistence_artifacts.json` against `eu_cra_bundle.persistence_artifacts`.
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

    // 7. Cross-check untruncated captured blobs against `persistence_artifacts` SHA-256 commitments.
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

    // 8. Parse optional persistence report and process snapshots.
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
    Ok(LoadedForensicBundle {
        manifest,
        eu_cra_bundle,
        ocsf_finding_statement: None,
        causal_subgraph,
        persistence_report,
        proc_snapshots,
        verified_entry_count,
        signature_verified: false,
    })
}

fn verify_manifest_structure(manifest: &ForensicBundleManifestV1) -> Result<(), ForensicsError> {
    if manifest.schema != FORENSIC_MANIFEST_SCHEMA_V1 {
        return Err(ForensicsError::IntegrityViolation(format!(
            "manifest schema mismatch: expected `{FORENSIC_MANIFEST_SCHEMA_V1}`, got `{}`",
            manifest.schema
        )));
    }
    if manifest.eu_cra_regulation != EU_CRA_REGULATION {
        return Err(ForensicsError::IntegrityViolation(format!(
            "manifest regulation mismatch: expected `{EU_CRA_REGULATION}`, got `{}`",
            manifest.eu_cra_regulation
        )));
    }
    if manifest.entry_count != manifest.entries.len() {
        return Err(ForensicsError::IntegrityViolation(format!(
            "manifest entry_count ({}) disagrees with entries.len() ({})",
            manifest.entry_count,
            manifest.entries.len()
        )));
    }
    for pair in manifest.entries.windows(2) {
        if pair[0].archive_path >= pair[1].archive_path {
            return Err(ForensicsError::IntegrityViolation(
                "manifest entries are not strictly sorted by unique archive_path".to_owned(),
            ));
        }
    }
    let recomputed_root = compute_merkle_root(&manifest.entries);
    if manifest.merkle_root != recomputed_root {
        return Err(ForensicsError::MerkleRootMismatch {
            expected: manifest.merkle_root.clone(),
            actual: recomputed_root,
        });
    }
    Ok(())
}

fn verify_eu_cra_structure(bundle: &EuCraIncidentBundleV1) -> Result<(), ForensicsError> {
    if bundle.schema != EU_CRA_INCIDENT_SCHEMA_V1 {
        return Err(ForensicsError::IntegrityViolation(format!(
            "eu_cra_bundle schema mismatch: expected `{EU_CRA_INCIDENT_SCHEMA_V1}`, got `{}`",
            bundle.schema
        )));
    }
    if bundle.regulation != EU_CRA_REGULATION {
        return Err(ForensicsError::IntegrityViolation(format!(
            "eu_cra_bundle regulation mismatch: expected `{EU_CRA_REGULATION}`, got `{}`",
            bundle.regulation
        )));
    }
    if bundle.early_warning_deadline_hours != EU_CRA_EARLY_WARNING_HOURS {
        return Err(ForensicsError::IntegrityViolation(format!(
            "eu_cra_bundle deadline mismatch: expected {EU_CRA_EARLY_WARNING_HOURS}, got {}",
            bundle.early_warning_deadline_hours
        )));
    }
    let expected_sla = EuCraIncidentBundleV1::compute_within_24h_sla(
        bundle.detected_at_ms,
        bundle.generated_at_ms,
    );
    if bundle.within_24h_sla != expected_sla {
        return Err(ForensicsError::IntegrityViolation(
            "eu_cra_bundle within_24h_sla disagrees with timestamps".to_owned(),
        ));
    }
    let body_jcs = canonicalize_without_fields(bundle, &["bundle_sha256", "sig"])?;
    let expected_sha = sha256_digest_str(body_jcs.as_bytes());
    if bundle.bundle_sha256 != expected_sha {
        return Err(ForensicsError::IntegrityViolation(format!(
            "eu_cra_bundle bundle_sha256 commitment mismatch: expected `{}`, actual `{expected_sha}`",
            bundle.bundle_sha256
        )));
    }
    Ok(())
}

// =============================================================================
// 2. ForensicTimeline, BlastRadiusSummary, & Zero-Dep Renderers
// =============================================================================

/// Category of a chronological event in a reconstructed [`ForensicTimeline`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TimelineEventKind {
    /// Initial active-exploitation detection (`eu_cra_bundle.detected_at_ms`).
    IncidentDetected,
    /// Aggregated causal graph edge observed (`causal_subgraph.edges`).
    CausalEdgeObserved,
    /// Fileless or volatile execution marker detected in `/proc/<pid>`.
    FilelessMarkerDetected,
    /// Post-compromise persistence finding or artifact captured.
    PersistenceArtifactCaptured,
    /// Primary OCSF v1.3.0 security finding emitted (`eu_cra_bundle.security_finding`).
    SecurityFindingEmitted,
    /// Signed EU CRA `<24h` forensic bundle sealed (`eu_cra_bundle.generated_at_ms`).
    EuCraBundleSealed,
}

impl TimelineEventKind {
    /// Canonical uppercase label for operator text output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IncidentDetected => "INCIDENT_DETECTED",
            Self::CausalEdgeObserved => "CAUSAL_EDGE_OBSERVED",
            Self::FilelessMarkerDetected => "FILELESS_MARKER_DETECTED",
            Self::PersistenceArtifactCaptured => "PERSISTENCE_ARTIFACT_CAPTURED",
            Self::SecurityFindingEmitted => "SECURITY_FINDING_EMITTED",
            Self::EuCraBundleSealed => "EU_CRA_BUNDLE_SEALED",
        }
    }
}

/// Single chronologically sorted event within a [`ForensicTimeline`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEvent {
    /// Event timestamp in Unix milliseconds.
    pub ts_ms: u64,
    /// 1-based sequence number assigned after deterministic chronological sorting.
    pub seq: usize,
    /// Event category.
    pub kind: TimelineEventKind,
    /// OCSF severity rating.
    pub severity: OcsfSeverityId,
    /// Acting subject (process path/PID, node SPIFFE ID, or persistence vector).
    pub actor: String,
    /// Target object (sink URI, file path, memory region, finding UID, or bundle ID).
    pub target: String,
    /// Human-readable deterministic event details.
    pub detail: String,
    /// Confidentiality taint bitmask (`0` when not applicable).
    pub taint_c: u32,
    /// Integrity taint lattice bitmask (`0` when not applicable).
    pub taint_i: u16,
    /// `true` if this event involves an ancestor-pinned causal root or edge.
    pub ancestor_pinned: bool,
}

/// Blast-radius scorecard computed over a [`LoadedForensicBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlastRadiusSummary {
    /// Total causal subgraph nodes.
    pub total_nodes: usize,
    /// Total aggregated causal subgraph edges.
    pub total_edges: usize,
    /// Nodes carrying confidentiality taint (`taint_c != 0`) or untrusted/violation integrity taint.
    pub tainted_nodes: usize,
    /// Nodes in confirmed taint violation (`TAINT_I_VIOLATION` or `taint_c != 0 && TAINT_I_UNTRUSTED`).
    pub violation_nodes: usize,
    /// Protected high-value sinks (`is_protected_sink == true`) present in the causal subgraph.
    pub protected_sinks_reached: usize,
    /// Declared multi-tenant shared daemons (`is_shared_daemon == true`) touched in the subgraph.
    pub shared_daemons_touched: usize,
    /// Ancestor-pinned causal root nodes (`pinned_ancestor == true`) in the subgraph.
    pub pinned_ancestor_roots: usize,
    /// Total fileless/volatile execution markers detected across all captured `/proc` snapshots.
    pub fileless_markers: usize,
    /// Count of persistence findings (from `persistence_report.findings`, falling back to
    /// `eu_cra_bundle.persistence_artifacts` when no detailed report is present).
    pub persistence_findings: usize,
    /// Whether the bundle satisfied the EU CRA `<24h` statutory early-warning SLA.
    pub within_24h_sla: bool,
    /// Whether Ed25519 + DSSE cryptographic signatures were verified when loading the bundle.
    pub signature_verified: bool,
}

/// Reconstructed chronological incident timeline, blast-radius scorecard, and causal graph model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForensicTimeline {
    /// Schema identifier (`"bulkhead.forensic.timeline/v1"`).
    pub schema: String,
    /// Correlated EU CRA incident bundle UUIDv7.
    pub bundle_id: String,
    /// SPIFFE ID of the reporting `BULKHEAD` node.
    pub node_spiffe_id: String,
    /// Regulation identifier (`"EU-2024-2847"`).
    pub regulation: String,
    /// Initial active-exploitation detection timestamp (Unix ms).
    pub detected_at_ms: u64,
    /// Bundle generation/seal timestamp (Unix ms).
    pub generated_at_ms: u64,
    /// Optional correlated `Airlock` causal min-cut UUIDv7.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub causal_cut_id: Option<String>,
    /// BLAKE3 Merkle root from `manifest.json`.
    pub merkle_root: String,
    /// Blast-radius scorecard for this incident bundle.
    pub blast_radius: BlastRadiusSummary,
    /// Chronologically sorted timeline events (`seq = 1..=events.len()`).
    pub events: Vec<TimelineEvent>,
    /// Deterministic causal subgraph nodes ordered by `node_id` (used for Mermaid rendering).
    pub nodes: Vec<CausalSubgraphNode>,
    /// Deterministic causal subgraph edges ordered by `(first_seen_ms, src_node_id, dst_node_id, op)`.
    pub edges: Vec<CausalSubgraphEdge>,
}

/// Reconstruct a deterministic chronological [`ForensicTimeline`] and [`BlastRadiusSummary`]
/// from a [`LoadedForensicBundle`].
#[must_use]
pub fn reconstruct_forensic_timeline(bundle: &LoadedForensicBundle) -> ForensicTimeline {
    let blast_radius = compute_blast_radius(bundle);

    let mut node_map: BTreeMap<u32, &CausalSubgraphNode> = BTreeMap::new();
    for node in &bundle.causal_subgraph.nodes {
        node_map.insert(node.node_id, node);
    }

    let mut events: Vec<TimelineEvent> = Vec::new();
    let cra = &bundle.eu_cra_bundle;
    let finding = &cra.security_finding;

    // 1. IncidentDetected
    let mut detect_detail = finding.title.clone();
    if let Some(ref reason) = finding.trigger_reason {
        let _ = write!(detect_detail, " [trigger={reason}]");
    }
    if let Some(ref cut_id) = cra.causal_cut_id {
        let _ = write!(detect_detail, " [causal_cut={cut_id}]");
    }
    events.push(TimelineEvent {
        ts_ms: cra.detected_at_ms,
        seq: 0,
        kind: TimelineEventKind::IncidentDetected,
        severity: severity_from_u8(finding.severity_id),
        actor: cra.node_spiffe_id.clone(),
        target: cra.bundle_id.clone(),
        detail: detect_detail,
        taint_c: finding.taint_c,
        taint_i: finding.taint_i,
        ancestor_pinned: !bundle.causal_subgraph.root_pids.is_empty()
            || bundle.causal_subgraph.ancestor_pinned_count > 0,
    });

    // 2. CausalEdgeObserved (with resolved node labels)
    for edge in &bundle.causal_subgraph.edges {
        let src_node = node_map.get(&edge.src_node_id).copied();
        let dst_node = node_map.get(&edge.dst_node_id).copied();
        let src_label = src_node
            .map(|n| n.label.clone())
            .unwrap_or_else(|| format!("node:{}", edge.src_node_id));
        let dst_label = dst_node
            .map(|n| n.label.clone())
            .unwrap_or_else(|| format!("node:{}", edge.dst_node_id));
        let baseline_str = match edge.matches_baseline {
            Some(true) => "baseline",
            Some(false) => "drift",
            None => "unknown",
        };
        let detail = format!(
            "{} (x{}, last_seen_ms={}, {})",
            edge.op, edge.count, edge.last_seen_ms, baseline_str
        );
        events.push(TimelineEvent {
            ts_ms: edge.first_seen_ms,
            seq: 0,
            kind: TimelineEventKind::CausalEdgeObserved,
            severity: edge_severity(edge, dst_node),
            actor: src_label,
            target: dst_label,
            detail,
            taint_c: edge.taint_c,
            taint_i: edge.taint_i,
            ancestor_pinned: edge.ancestor_pinned,
        });
    }

    // 3. FilelessMarkerDetected (from captured `/proc/<pid>` snapshots)
    for snap in &bundle.proc_snapshots {
        let fallback_name = if snap.status.name.is_empty() {
            "unknown"
        } else {
            snap.status.name.as_str()
        };
        let proc_desc = snap
            .exe_path
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback_name);
        let actor = format!("pid:{} ({proc_desc})", snap.pid);
        for marker in &snap.fileless_markers {
            let mut detail = format!(
                "{} via {}",
                fileless_marker_kind_str(marker.kind),
                marker.source
            );
            if let Some(ref perms) = marker.perms {
                let _ = write!(detail, " perms={perms}");
            }
            if let Some(size) = marker.size_bytes {
                let _ = write!(detail, " size={size}B");
            }
            if let Some(ref b3) = marker.blake3 {
                let _ = write!(detail, " blake3={}", short_digest_preview(b3));
            }
            events.push(TimelineEvent {
                ts_ms: snap.captured_at_ms,
                seq: 0,
                kind: TimelineEventKind::FilelessMarkerDetected,
                severity: marker.severity,
                actor: actor.clone(),
                target: marker.target.clone(),
                detail,
                taint_c: 0,
                taint_i: 0,
                ancestor_pinned: false,
            });
        }
    }

    // 4. PersistenceArtifactCaptured (deduplicated across persistence_report & eu_cra_bundle)
    let mut covered_paths: BTreeSet<String> = BTreeSet::new();
    if let Some(ref report) = bundle.persistence_report {
        for p_finding in &report.findings {
            let ts_ms = p_finding
                .artifact
                .as_ref()
                .map_or(report.scanned_at_ms, |a| a.captured_at_ms);
            let mut detail = format!(
                "{}: {}",
                persistence_change_kind_str(p_finding.change),
                p_finding.summary
            );
            if let Some(ref art) = p_finding.artifact {
                let _ = write!(
                    detail,
                    " ({}B, {})",
                    art.size_bytes,
                    short_digest_preview(&art.sha256)
                );
            }
            covered_paths.insert(p_finding.relative_path.clone());
            events.push(TimelineEvent {
                ts_ms,
                seq: 0,
                kind: TimelineEventKind::PersistenceArtifactCaptured,
                severity: p_finding.severity,
                actor: persistence_vector_kind_str(p_finding.vector).to_owned(),
                target: p_finding.relative_path.clone(),
                detail,
                taint_c: 0,
                taint_i: 0,
                ancestor_pinned: false,
            });
        }
    }
    for rec in &cra.persistence_artifacts {
        if covered_paths.insert(rec.path_or_id.clone()) {
            let kind_str = persistence_artifact_kind_str(rec.kind);
            events.push(TimelineEvent {
                ts_ms: rec.captured_at_ms,
                seq: 0,
                kind: TimelineEventKind::PersistenceArtifactCaptured,
                severity: persistence_artifact_severity(rec.kind),
                actor: kind_str.to_owned(),
                target: rec.path_or_id.clone(),
                detail: format!(
                    "captured {kind_str} ({}B, {})",
                    rec.size_bytes,
                    short_digest_preview(&rec.sha256)
                ),
                taint_c: 0,
                taint_i: 0,
                ancestor_pinned: false,
            });
        }
    }

    // 5. SecurityFindingEmitted
    let mut finding_detail = format!("{}: {}", finding.title, finding.message);
    if let Some(ref rem) = finding.remediation {
        let _ = write!(finding_detail, " [remediation={rem}]");
    }
    events.push(TimelineEvent {
        ts_ms: finding.time_ms,
        seq: 0,
        kind: TimelineEventKind::SecurityFindingEmitted,
        severity: severity_from_u8(finding.severity_id),
        actor: finding.node_spiffe_id.clone(),
        target: finding.finding_uid.clone(),
        detail: finding_detail,
        taint_c: finding.taint_c,
        taint_i: finding.taint_i,
        ancestor_pinned: bundle.causal_subgraph.ancestor_pinned_count > 0,
    });

    // 6. EuCraBundleSealed
    events.push(TimelineEvent {
        ts_ms: cra.generated_at_ms,
        seq: 0,
        kind: TimelineEventKind::EuCraBundleSealed,
        severity: if cra.within_24h_sla {
            OcsfSeverityId::Informational
        } else {
            OcsfSeverityId::High
        },
        actor: cra.node_spiffe_id.clone(),
        target: cra.bundle_id.clone(),
        detail: format!(
            "sealed {} bundle (within_24h_sla={}, entries={}, signature_verified={}, merkle={})",
            cra.regulation,
            cra.within_24h_sla,
            bundle.verified_entry_count,
            bundle.signature_verified,
            short_digest_preview(&bundle.manifest.merkle_root),
        ),
        taint_c: 0,
        taint_i: 0,
        ancestor_pinned: false,
    });

    // Canonical deterministic chronological sort.
    events.sort_by(|a, b| {
        a.ts_ms
            .cmp(&b.ts_ms)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.actor.cmp(&b.actor))
            .then_with(|| a.target.cmp(&b.target))
            .then_with(|| a.detail.cmp(&b.detail))
    });
    for (idx, ev) in events.iter_mut().enumerate() {
        ev.seq = idx + 1;
    }

    let mut nodes = bundle.causal_subgraph.nodes.clone();
    nodes.sort_by_key(|n| n.node_id);

    let mut edges = bundle.causal_subgraph.edges.clone();
    edges.sort_by(|a, b| {
        a.first_seen_ms
            .cmp(&b.first_seen_ms)
            .then_with(|| a.src_node_id.cmp(&b.src_node_id))
            .then_with(|| a.dst_node_id.cmp(&b.dst_node_id))
            .then_with(|| a.op.cmp(&b.op))
    });

    ForensicTimeline {
        schema: FORENSIC_TIMELINE_SCHEMA_V1.to_owned(),
        bundle_id: cra.bundle_id.clone(),
        node_spiffe_id: cra.node_spiffe_id.clone(),
        regulation: cra.regulation.clone(),
        detected_at_ms: cra.detected_at_ms,
        generated_at_ms: cra.generated_at_ms,
        causal_cut_id: cra.causal_cut_id.clone(),
        merkle_root: bundle.manifest.merkle_root.clone(),
        blast_radius,
        events,
        nodes,
        edges,
    }
}

/// Strictly sanitize any untrusted string before embedding inside a quoted Mermaid label.
///
/// Neutralizes every Mermaid syntax / XSS / directive / line-break injection vector:
/// - Strips control characters (`\0`, C0/C1 controls, Unicode bidi overrides); replaces `\n`, `\r`,
///   `\t` with spaces and collapses consecutive whitespace.
/// - Neutralizes `"`, `` ` ``, `<`, `>`, `;`, `[`, `]`, `{`, `}`, `|`, and `\` into inert display
///   equivalents so labels can never break out of `"..."` or inject HTML/Mermaid statements.
/// - Bounds length to `160` characters (UTF-8 char-safe) and defaults empty inputs to `"unknown"`.
#[must_use]
pub fn sanitize_mermaid_label(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(MAX_MERMAID_LABEL_CHARS));
    let mut prev_space = false;

    for ch in raw.chars() {
        if matches!(ch, '\n' | '\r' | '\t') {
            if !prev_space && !cleaned.is_empty() {
                cleaned.push(' ');
                prev_space = true;
            }
            continue;
        }
        if ch.is_control() || is_bidi_control(ch) {
            continue;
        }
        let mapped = match ch {
            '"' | '`' => '\'',
            '<' | '[' | '{' => '(',
            '>' | ']' | '}' => ')',
            ';' => ',',
            '|' | '\\' => '/',
            other => other,
        };
        if mapped.is_whitespace() {
            if !prev_space && !cleaned.is_empty() {
                cleaned.push(' ');
                prev_space = true;
            }
        } else {
            cleaned.push(mapped);
            prev_space = false;
        }
    }

    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "unknown".to_owned();
    }

    if trimmed.chars().count() > MAX_MERMAID_LABEL_CHARS {
        let mut out: String = trimmed
            .chars()
            .take(MAX_MERMAID_LABEL_CHARS.saturating_sub(3))
            .collect();
        while out.ends_with(' ') {
            out.pop();
        }
        out.push_str("...");
        out
    } else {
        trimmed.to_owned()
    }
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

impl ForensicTimeline {
    /// Render the causal subgraph as an injection-safe Mermaid `flowchart LR` diagram with
    /// semantic `classDef` styling (`tainted`, `protectedSink`, `sharedDaemon`, `pinnedRoot`,
    /// `healthy`) and labeled directed edges.
    #[must_use]
    pub fn render_mermaid(&self) -> String {
        let mut out = String::new();
        out.push_str("flowchart LR\n");
        out.push_str(
            "    classDef tainted fill:#fee2e2,stroke:#dc2626,stroke-width:2px,color:#7f1d1d\n",
        );
        out.push_str(
            "    classDef protectedSink fill:#fef3c7,stroke:#d97706,stroke-width:2px,color:#78350f\n",
        );
        out.push_str(
            "    classDef sharedDaemon fill:#e0e7ff,stroke:#4f46e5,stroke-width:2px,color:#312e81\n",
        );
        out.push_str(
            "    classDef pinnedRoot fill:#fce7f3,stroke:#db2777,stroke-width:2px,color:#831843\n",
        );
        out.push_str(
            "    classDef healthy fill:#dcfce7,stroke:#16a34a,stroke-width:1px,color:#14532d\n",
        );

        if self.nodes.is_empty() && self.edges.is_empty() {
            out.push_str("    EMPTY[\"No causal subgraph nodes recorded\"]\n");
            out.push_str("    class EMPTY healthy\n");
            return out;
        }

        let mut declared_nodes: BTreeSet<u32> = BTreeSet::new();
        let mut class_assignments: Vec<(u32, &'static str)> = Vec::with_capacity(self.nodes.len());

        for node in &self.nodes {
            declared_nodes.insert(node.node_id);
            let raw_label = if is_node_violation(node) {
                format!("{}: {} (VIOLATION)", node.kind, node.label)
            } else {
                format!("{}: {}", node.kind, node.label)
            };
            let safe_label = sanitize_mermaid_label(&raw_label);
            let _ = writeln!(out, "    N{}[\"{safe_label}\"]", node.node_id);
            class_assignments.push((node.node_id, classify_mermaid_node(node)));
        }

        // Synthesize safe placeholder declarations for any edge endpoints missing from `nodes`.
        let mut synthetic_nodes: BTreeSet<u32> = BTreeSet::new();
        for edge in &self.edges {
            if !declared_nodes.contains(&edge.src_node_id)
                && synthetic_nodes.insert(edge.src_node_id)
            {
                let _ = writeln!(
                    out,
                    "    N{}[\"NODE: {}\"]",
                    edge.src_node_id, edge.src_node_id
                );
                class_assignments.push((edge.src_node_id, "healthy"));
            }
            if !declared_nodes.contains(&edge.dst_node_id)
                && synthetic_nodes.insert(edge.dst_node_id)
            {
                let _ = writeln!(
                    out,
                    "    N{}[\"NODE: {}\"]",
                    edge.dst_node_id, edge.dst_node_id
                );
                class_assignments.push((edge.dst_node_id, "healthy"));
            }
        }

        for edge in &self.edges {
            let safe_op = sanitize_mermaid_label(&edge.op);
            let edge_label = format!("{safe_op} (x{})", edge.count);
            let _ = writeln!(
                out,
                "    N{} -->|\"{edge_label}\"| N{}",
                edge.src_node_id, edge.dst_node_id
            );
        }

        for (node_id, class_name) in class_assignments {
            let _ = writeln!(out, "    class N{node_id} {class_name}");
        }

        out
    }

    /// Render a chronological operator timeline and blast-radius scorecard for terminal output.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "=== BULKHEAD Forensic Timeline ===");
        let _ = writeln!(out, "Bundle ID         : {}", self.bundle_id);
        let _ = writeln!(out, "Node SPIFFE ID    : {}", self.node_spiffe_id);
        let _ = writeln!(
            out,
            "Regulation        : {} | Within 24h SLA: {} | Signature Verified: {}",
            self.regulation,
            yes_no(self.blast_radius.within_24h_sla),
            yes_no(self.blast_radius.signature_verified)
        );
        let _ = writeln!(
            out,
            "Timestamps (ms)   : detected={} sealed={}",
            self.detected_at_ms, self.generated_at_ms
        );
        if let Some(ref cut_id) = self.causal_cut_id {
            let _ = writeln!(out, "Causal Cut ID     : {cut_id}");
        }
        let _ = writeln!(out, "Merkle Root       : {}", self.merkle_root);

        let br = &self.blast_radius;
        let _ = writeln!(out, "\n--- Blast-Radius Scorecard ---");
        let _ = writeln!(
            out,
            "Causal Graph      : {} nodes ({} tainted, {} violation, {} pinned roots) | {} edges",
            br.total_nodes,
            br.tainted_nodes,
            br.violation_nodes,
            br.pinned_ancestor_roots,
            br.total_edges
        );
        let _ = writeln!(
            out,
            "High-Value Impact : {} protected sinks reached | {} shared daemons touched",
            br.protected_sinks_reached, br.shared_daemons_touched
        );
        let _ = writeln!(
            out,
            "Host Forensics    : {} fileless markers | {} persistence findings",
            br.fileless_markers, br.persistence_findings
        );

        let _ = writeln!(
            out,
            "\n--- Chronological Timeline ({} events) ---",
            self.events.len()
        );
        for ev in &self.events {
            let _ = write!(
                out,
                "#{:03} [{}] [{}] {} | {} -> {} | {}",
                ev.seq,
                ev.ts_ms,
                severity_label(ev.severity),
                ev.kind.as_str(),
                ev.actor,
                ev.target,
                ev.detail
            );
            if ev.taint_c != 0 || ev.taint_i != 0 {
                let _ = write!(
                    out,
                    " [taint_c=0x{:08x}, taint_i=0x{:04x}]",
                    ev.taint_c, ev.taint_i
                );
            }
            if ev.ancestor_pinned {
                out.push_str(" [PINNED]");
            }
            out.push('\n');
        }
        out
    }

    /// Serialize this [`ForensicTimeline`] as pretty-printed JSON.
    pub fn render_json(&self) -> Result<String, ForensicsError> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

// =============================================================================
// 3. Deterministic Forensic Bundle Diffing
// =============================================================================

/// Node descriptor keyed by `(kind, label)` inside [`ForensicBundleDiff`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DiffNodeEntry {
    /// Node category (`PROCESS`, `SOCKET`, `FILE`, `MEMFD`, `BPF_PROG`, `CANARY`, `SINK`).
    pub kind: String,
    /// Human-readable node label.
    pub label: String,
    /// Confidentiality taint bitmask.
    pub taint_c: u32,
    /// Integrity taint lattice bitmask.
    pub taint_i: u16,
    /// True if this node is a protected high-value sink.
    pub is_protected_sink: bool,
    /// True if this node is a multi-tenant shared daemon.
    pub is_shared_daemon: bool,
    /// True if this node is a pinned causal ancestor root.
    pub pinned_ancestor: bool,
}

/// Shared node whose taint or violation state escalated between bundle A and bundle B.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintEscalationEntry {
    /// Node category.
    pub kind: String,
    /// Node label.
    pub label: String,
    /// Confidentiality taint bitmask in bundle A.
    pub before_taint_c: u32,
    /// Confidentiality taint bitmask in bundle B.
    pub after_taint_c: u32,
    /// Integrity taint bitmask in bundle A.
    pub before_taint_i: u16,
    /// Integrity taint bitmask in bundle B.
    pub after_taint_i: u16,
    /// `true` if the node transitioned from clean to tainted.
    pub newly_tainted: bool,
    /// `true` if the node transitioned from non-violation to confirmed taint violation.
    pub newly_violated: bool,
}

/// Causal edge descriptor keyed by `(src_label, dst_label, op)` inside [`ForensicBundleDiff`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DiffEdgeEntry {
    /// Resolved source node label.
    pub src_label: String,
    /// Resolved destination node label.
    pub dst_label: String,
    /// Canonical operation label (`FORK`, `EXEC`, `OPEN`, `CONNECT`, `MEMFD`, etc.).
    pub op: String,
    /// Aggregated event count.
    pub count: u64,
    /// Confidentiality taint bitmask.
    pub taint_c: u32,
    /// Integrity taint bitmask.
    pub taint_i: u16,
}

/// Persistence artifact path & digest entry used for added/removed persistence diffs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffPersistenceArtifact {
    /// Host path or artifact identifier.
    pub path_or_id: String,
    /// Persistence artifact category.
    pub kind: PersistenceArtifactKind,
    /// Canonical `"sha256:<64-lowercase-hex>"` digest.
    pub sha256: String,
    /// Captured byte size.
    pub size_bytes: u64,
}

/// Persistence artifact present at the same path in both bundles whose SHA-256 digest changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceShaChange {
    /// Host path or artifact identifier.
    pub path_or_id: String,
    /// Persistence artifact category in bundle B.
    pub kind: PersistenceArtifactKind,
    /// SHA-256 digest recorded in bundle A.
    pub before_sha256: String,
    /// SHA-256 digest recorded in bundle B.
    pub after_sha256: String,
    /// Byte size recorded in bundle A.
    pub before_size_bytes: u64,
    /// Byte size recorded in bundle B.
    pub after_size_bytes: u64,
}

/// Fileless execution marker descriptor used in [`ForensicBundleDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffFilelessMarker {
    /// Captured Linux PID.
    pub pid: u32,
    /// Fileless execution marker category.
    pub kind: FilelessMarkerKind,
    /// Source within `/proc/<pid>` (`"exe"`, `"maps"`, `"fd/<n>"`).
    pub source: String,
    /// Target path, pseudo-label, or address range.
    pub target: String,
    /// Optional BLAKE3 digest of the backing image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
}

/// Signed numeric deltas (`bundle_b - bundle_a`) across all [`BlastRadiusSummary`] metrics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlastRadiusDelta {
    /// Delta in total causal subgraph nodes (`b - a`).
    pub total_nodes_delta: i64,
    /// Delta in total causal subgraph edges (`b - a`).
    pub total_edges_delta: i64,
    /// Delta in tainted nodes (`b - a`).
    pub tainted_nodes_delta: i64,
    /// Delta in violation nodes (`b - a`).
    pub violation_nodes_delta: i64,
    /// Delta in protected sinks reached (`b - a`).
    pub protected_sinks_reached_delta: i64,
    /// Delta in shared daemons touched (`b - a`).
    pub shared_daemons_touched_delta: i64,
    /// Delta in pinned ancestor roots (`b - a`).
    pub pinned_ancestor_roots_delta: i64,
    /// Delta in fileless execution markers (`b - a`).
    pub fileless_markers_delta: i64,
    /// Delta in persistence findings (`b - a`).
    pub persistence_findings_delta: i64,
}

/// Deterministic security and structural diff between two forensic bundles (`A -> B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForensicBundleDiff {
    /// Schema identifier (`"bulkhead.forensic.diff/v1"`).
    pub schema: String,
    /// Bundle ID of baseline bundle A.
    pub bundle_a_id: String,
    /// Bundle ID of target bundle B.
    pub bundle_b_id: String,
    /// Whether bundle A passed Ed25519 + DSSE signature verification.
    pub bundle_a_signature_verified: bool,
    /// Whether bundle B passed Ed25519 + DSSE signature verification.
    pub bundle_b_signature_verified: bool,
    /// Blast-radius summary of bundle A.
    pub blast_radius_a: BlastRadiusSummary,
    /// Blast-radius summary of bundle B.
    pub blast_radius_b: BlastRadiusSummary,
    /// Signed numeric blast-radius deltas (`B - A`).
    pub blast_radius_delta: BlastRadiusDelta,
    /// Causal nodes present in B and absent in A (keyed by `(kind, label)`).
    pub added_nodes: Vec<DiffNodeEntry>,
    /// Causal nodes present in A and absent in B (keyed by `(kind, label)`).
    pub removed_nodes: Vec<DiffNodeEntry>,
    /// Nodes tainted in B that were absent or untainted in A.
    pub newly_tainted_nodes: Vec<DiffNodeEntry>,
    /// Nodes in taint violation in B that were absent or non-violated in A.
    pub newly_violated_nodes: Vec<DiffNodeEntry>,
    /// Shared nodes present in both A and B whose taint or violation state escalated.
    pub taint_escalations: Vec<TaintEscalationEntry>,
    /// Causal edges present in B and absent in A (keyed by `(src_label, dst_label, op)`).
    pub added_edges: Vec<DiffEdgeEntry>,
    /// Causal edges present in A and absent in B (keyed by `(src_label, dst_label, op)`).
    pub removed_edges: Vec<DiffEdgeEntry>,
    /// Persistence artifact paths present in B and absent in A.
    pub added_persistence_artifacts: Vec<DiffPersistenceArtifact>,
    /// Persistence artifact paths present in A and absent in B.
    pub removed_persistence_artifacts: Vec<DiffPersistenceArtifact>,
    /// Persistence artifacts present at the same path in A and B with changed SHA-256 digests.
    pub changed_persistence_artifacts: Vec<PersistenceShaChange>,
    /// Fileless execution markers present in B and absent in A.
    pub added_fileless_markers: Vec<DiffFilelessMarker>,
    /// Fileless execution markers present in A and absent in B.
    pub removed_fileless_markers: Vec<DiffFilelessMarker>,
    /// Captured process PIDs present in B and absent in A.
    pub added_pids: Vec<u32>,
    /// Captured process PIDs present in A and absent in B.
    pub removed_pids: Vec<u32>,
    /// `true` if any node, taint, edge, persistence, fileless, or PID change was detected.
    pub has_differences: bool,
}

/// Compute a deterministic set diff between two loaded forensic bundles (`a -> b`).
#[must_use]
pub fn diff_forensic_bundles(
    a: &LoadedForensicBundle,
    b: &LoadedForensicBundle,
) -> ForensicBundleDiff {
    let blast_radius_a = compute_blast_radius(a);
    let blast_radius_b = compute_blast_radius(b);
    let blast_radius_delta = BlastRadiusDelta {
        total_nodes_delta: signed_delta(blast_radius_a.total_nodes, blast_radius_b.total_nodes),
        total_edges_delta: signed_delta(blast_radius_a.total_edges, blast_radius_b.total_edges),
        tainted_nodes_delta: signed_delta(
            blast_radius_a.tainted_nodes,
            blast_radius_b.tainted_nodes,
        ),
        violation_nodes_delta: signed_delta(
            blast_radius_a.violation_nodes,
            blast_radius_b.violation_nodes,
        ),
        protected_sinks_reached_delta: signed_delta(
            blast_radius_a.protected_sinks_reached,
            blast_radius_b.protected_sinks_reached,
        ),
        shared_daemons_touched_delta: signed_delta(
            blast_radius_a.shared_daemons_touched,
            blast_radius_b.shared_daemons_touched,
        ),
        pinned_ancestor_roots_delta: signed_delta(
            blast_radius_a.pinned_ancestor_roots,
            blast_radius_b.pinned_ancestor_roots,
        ),
        fileless_markers_delta: signed_delta(
            blast_radius_a.fileless_markers,
            blast_radius_b.fileless_markers,
        ),
        persistence_findings_delta: signed_delta(
            blast_radius_a.persistence_findings,
            blast_radius_b.persistence_findings,
        ),
    };

    // 1. Nodes keyed deterministically by `(kind, label)`.
    let nodes_a = index_diff_nodes(&a.causal_subgraph);
    let nodes_b = index_diff_nodes(&b.causal_subgraph);

    let mut added_nodes = Vec::new();
    let mut removed_nodes = Vec::new();
    let mut newly_tainted_nodes = Vec::new();
    let mut newly_violated_nodes = Vec::new();
    let mut taint_escalations = Vec::new();

    for (key, node_b) in &nodes_b {
        let b_tainted = is_tainted_bits(node_b.taint_c, node_b.taint_i);
        let b_violated = is_violation_bits(node_b.taint_c, node_b.taint_i);

        match nodes_a.get(key) {
            None => {
                added_nodes.push(node_b.clone());
                if b_tainted {
                    newly_tainted_nodes.push(node_b.clone());
                }
                if b_violated {
                    newly_violated_nodes.push(node_b.clone());
                }
            }
            Some(node_a) => {
                let a_tainted = is_tainted_bits(node_a.taint_c, node_a.taint_i);
                let a_violated = is_violation_bits(node_a.taint_c, node_a.taint_i);
                let newly_tainted = !a_tainted && b_tainted;
                let newly_violated = !a_violated && b_violated;
                let taint_c_grew = (node_b.taint_c & !node_a.taint_c) != 0;
                let taint_i_risk_grew =
                    (node_b.taint_i & (TAINT_I_UNTRUSTED | TAINT_I_VIOLATION) & !node_a.taint_i)
                        != 0;

                if newly_tainted {
                    newly_tainted_nodes.push(node_b.clone());
                }
                if newly_violated {
                    newly_violated_nodes.push(node_b.clone());
                }
                if newly_tainted || newly_violated || taint_c_grew || taint_i_risk_grew {
                    taint_escalations.push(TaintEscalationEntry {
                        kind: node_b.kind.clone(),
                        label: node_b.label.clone(),
                        before_taint_c: node_a.taint_c,
                        after_taint_c: node_b.taint_c,
                        before_taint_i: node_a.taint_i,
                        after_taint_i: node_b.taint_i,
                        newly_tainted,
                        newly_violated,
                    });
                }
            }
        }
    }
    for (key, node_a) in &nodes_a {
        if !nodes_b.contains_key(key) {
            removed_nodes.push(node_a.clone());
        }
    }

    // 2. Edges keyed deterministically by `(src_label, dst_label, op)`.
    let edges_a = index_diff_edges(&a.causal_subgraph);
    let edges_b = index_diff_edges(&b.causal_subgraph);

    let added_edges: Vec<DiffEdgeEntry> = edges_b
        .iter()
        .filter(|(k, _)| !edges_a.contains_key(*k))
        .map(|(_, v)| v.clone())
        .collect();
    let removed_edges: Vec<DiffEdgeEntry> = edges_a
        .iter()
        .filter(|(k, _)| !edges_b.contains_key(*k))
        .map(|(_, v)| v.clone())
        .collect();

    // 3. Persistence artifacts keyed by `path_or_id`, tracking path adds/removes & SHA-256 changes.
    let pers_a = index_persistence_artifacts(a);
    let pers_b = index_persistence_artifacts(b);

    let mut added_persistence_artifacts = Vec::new();
    let mut removed_persistence_artifacts = Vec::new();
    let mut changed_persistence_artifacts = Vec::new();

    for (path, art_b) in &pers_b {
        match pers_a.get(path) {
            None => added_persistence_artifacts.push(art_b.clone()),
            Some(art_a) => {
                if art_a.sha256 != art_b.sha256 {
                    changed_persistence_artifacts.push(PersistenceShaChange {
                        path_or_id: path.clone(),
                        kind: art_b.kind,
                        before_sha256: art_a.sha256.clone(),
                        after_sha256: art_b.sha256.clone(),
                        before_size_bytes: art_a.size_bytes,
                        after_size_bytes: art_b.size_bytes,
                    });
                }
            }
        }
    }
    for (path, art_a) in &pers_a {
        if !pers_b.contains_key(path) {
            removed_persistence_artifacts.push(art_a.clone());
        }
    }

    // 4. Fileless markers across `/proc` snapshots.
    let markers_a = index_fileless_markers(a);
    let markers_b = index_fileless_markers(b);

    let added_fileless_markers: Vec<DiffFilelessMarker> = markers_b
        .iter()
        .filter(|(k, _)| !markers_a.contains_key(*k))
        .map(|(_, v)| v.clone())
        .collect();
    let removed_fileless_markers: Vec<DiffFilelessMarker> = markers_a
        .iter()
        .filter(|(k, _)| !markers_b.contains_key(*k))
        .map(|(_, v)| v.clone())
        .collect();

    // 5. Captured PIDs.
    let pids_a: BTreeSet<u32> = a.proc_snapshots.iter().map(|s| s.pid).collect();
    let pids_b: BTreeSet<u32> = b.proc_snapshots.iter().map(|s| s.pid).collect();
    let added_pids: Vec<u32> = pids_b.difference(&pids_a).copied().collect();
    let removed_pids: Vec<u32> = pids_a.difference(&pids_b).copied().collect();

    let has_differences = !added_nodes.is_empty()
        || !removed_nodes.is_empty()
        || !newly_tainted_nodes.is_empty()
        || !newly_violated_nodes.is_empty()
        || !taint_escalations.is_empty()
        || !added_edges.is_empty()
        || !removed_edges.is_empty()
        || !added_persistence_artifacts.is_empty()
        || !removed_persistence_artifacts.is_empty()
        || !changed_persistence_artifacts.is_empty()
        || !added_fileless_markers.is_empty()
        || !removed_fileless_markers.is_empty()
        || !added_pids.is_empty()
        || !removed_pids.is_empty();

    ForensicBundleDiff {
        schema: FORENSIC_DIFF_SCHEMA_V1.to_owned(),
        bundle_a_id: a.eu_cra_bundle.bundle_id.clone(),
        bundle_b_id: b.eu_cra_bundle.bundle_id.clone(),
        bundle_a_signature_verified: a.signature_verified,
        bundle_b_signature_verified: b.signature_verified,
        blast_radius_a,
        blast_radius_b,
        blast_radius_delta,
        added_nodes,
        removed_nodes,
        newly_tainted_nodes,
        newly_violated_nodes,
        taint_escalations,
        added_edges,
        removed_edges,
        added_persistence_artifacts,
        removed_persistence_artifacts,
        changed_persistence_artifacts,
        added_fileless_markers,
        removed_fileless_markers,
        added_pids,
        removed_pids,
        has_differences,
    }
}

impl ForensicBundleDiff {
    /// Render a readable terminal diff summary comparing bundle A to bundle B.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "=== BULKHEAD Forensic Bundle Diff ===");
        let _ = writeln!(
            out,
            "Bundle A          : {} (signature_verified={})",
            self.bundle_a_id,
            yes_no(self.bundle_a_signature_verified)
        );
        let _ = writeln!(
            out,
            "Bundle B          : {} (signature_verified={})",
            self.bundle_b_id,
            yes_no(self.bundle_b_signature_verified)
        );

        let d = &self.blast_radius_delta;
        let _ = writeln!(out, "\n--- Blast-Radius Delta (B - A) ---");
        let _ = writeln!(
            out,
            "Nodes             : {} -> {} ({:+})",
            self.blast_radius_a.total_nodes, self.blast_radius_b.total_nodes, d.total_nodes_delta
        );
        let _ = writeln!(
            out,
            "Edges             : {} -> {} ({:+})",
            self.blast_radius_a.total_edges, self.blast_radius_b.total_edges, d.total_edges_delta
        );
        let _ = writeln!(
            out,
            "Tainted Nodes     : {} -> {} ({:+})",
            self.blast_radius_a.tainted_nodes,
            self.blast_radius_b.tainted_nodes,
            d.tainted_nodes_delta
        );
        let _ = writeln!(
            out,
            "Violation Nodes   : {} -> {} ({:+})",
            self.blast_radius_a.violation_nodes,
            self.blast_radius_b.violation_nodes,
            d.violation_nodes_delta
        );
        let _ = writeln!(
            out,
            "Protected Sinks   : {} -> {} ({:+})",
            self.blast_radius_a.protected_sinks_reached,
            self.blast_radius_b.protected_sinks_reached,
            d.protected_sinks_reached_delta
        );
        let _ = writeln!(
            out,
            "Shared Daemons    : {} -> {} ({:+})",
            self.blast_radius_a.shared_daemons_touched,
            self.blast_radius_b.shared_daemons_touched,
            d.shared_daemons_touched_delta
        );
        let _ = writeln!(
            out,
            "Pinned Roots      : {} -> {} ({:+})",
            self.blast_radius_a.pinned_ancestor_roots,
            self.blast_radius_b.pinned_ancestor_roots,
            d.pinned_ancestor_roots_delta
        );
        let _ = writeln!(
            out,
            "Fileless Markers  : {} -> {} ({:+})",
            self.blast_radius_a.fileless_markers,
            self.blast_radius_b.fileless_markers,
            d.fileless_markers_delta
        );
        let _ = writeln!(
            out,
            "Persistence       : {} -> {} ({:+})",
            self.blast_radius_a.persistence_findings,
            self.blast_radius_b.persistence_findings,
            d.persistence_findings_delta
        );

        if !self.has_differences {
            let _ = writeln!(out, "\nNo differences detected between bundles.");
            return out;
        }

        if !self.added_nodes.is_empty() || !self.removed_nodes.is_empty() {
            let _ = writeln!(out, "\n--- Causal Nodes ---");
            for n in &self.added_nodes {
                let _ = writeln!(
                    out,
                    "  + [{}] {} (taint_c=0x{:08x}, taint_i=0x{:04x})",
                    n.kind, n.label, n.taint_c, n.taint_i
                );
            }
            for n in &self.removed_nodes {
                let _ = writeln!(
                    out,
                    "  - [{}] {} (taint_c=0x{:08x}, taint_i=0x{:04x})",
                    n.kind, n.label, n.taint_c, n.taint_i
                );
            }
        }

        if !self.taint_escalations.is_empty() {
            let _ = writeln!(out, "\n--- Taint Escalations ---");
            for esc in &self.taint_escalations {
                let _ = writeln!(
                    out,
                    "  ! [{}] {} : (c=0x{:08x}, i=0x{:04x}) -> (c=0x{:08x}, i=0x{:04x}) [newly_tainted={}, newly_violated={}]",
                    esc.kind,
                    esc.label,
                    esc.before_taint_c,
                    esc.before_taint_i,
                    esc.after_taint_c,
                    esc.after_taint_i,
                    yes_no(esc.newly_tainted),
                    yes_no(esc.newly_violated),
                );
            }
        }

        if !self.added_edges.is_empty() || !self.removed_edges.is_empty() {
            let _ = writeln!(out, "\n--- Causal Edges ---");
            for e in &self.added_edges {
                let _ = writeln!(
                    out,
                    "  + {} --[{} (x{})]--> {}",
                    e.src_label, e.op, e.count, e.dst_label
                );
            }
            for e in &self.removed_edges {
                let _ = writeln!(
                    out,
                    "  - {} --[{} (x{})]--> {}",
                    e.src_label, e.op, e.count, e.dst_label
                );
            }
        }

        if !self.added_persistence_artifacts.is_empty()
            || !self.removed_persistence_artifacts.is_empty()
            || !self.changed_persistence_artifacts.is_empty()
        {
            let _ = writeln!(out, "\n--- Persistence Artifacts ---");
            for p in &self.added_persistence_artifacts {
                let _ = writeln!(
                    out,
                    "  + [{}] {} ({}B, {})",
                    persistence_artifact_kind_str(p.kind),
                    p.path_or_id,
                    p.size_bytes,
                    short_digest_preview(&p.sha256)
                );
            }
            for p in &self.removed_persistence_artifacts {
                let _ = writeln!(
                    out,
                    "  - [{}] {} ({}B, {})",
                    persistence_artifact_kind_str(p.kind),
                    p.path_or_id,
                    p.size_bytes,
                    short_digest_preview(&p.sha256)
                );
            }
            for c in &self.changed_persistence_artifacts {
                let _ = writeln!(
                    out,
                    "  ~ [{}] {} : {} ({}B) -> {} ({}B)",
                    persistence_artifact_kind_str(c.kind),
                    c.path_or_id,
                    short_digest_preview(&c.before_sha256),
                    c.before_size_bytes,
                    short_digest_preview(&c.after_sha256),
                    c.after_size_bytes,
                );
            }
        }

        if !self.added_fileless_markers.is_empty() || !self.removed_fileless_markers.is_empty() {
            let _ = writeln!(out, "\n--- Fileless Markers ---");
            for m in &self.added_fileless_markers {
                let _ = writeln!(
                    out,
                    "  + pid:{} [{}] {} -> {}",
                    m.pid,
                    fileless_marker_kind_str(m.kind),
                    m.source,
                    m.target
                );
            }
            for m in &self.removed_fileless_markers {
                let _ = writeln!(
                    out,
                    "  - pid:{} [{}] {} -> {}",
                    m.pid,
                    fileless_marker_kind_str(m.kind),
                    m.source,
                    m.target
                );
            }
        }

        if !self.added_pids.is_empty() || !self.removed_pids.is_empty() {
            let _ = writeln!(out, "\n--- Captured PIDs ---");
            if !self.added_pids.is_empty() {
                let _ = writeln!(out, "  + {:?}", self.added_pids);
            }
            if !self.removed_pids.is_empty() {
                let _ = writeln!(out, "  - {:?}", self.removed_pids);
            }
        }

        out
    }

    /// Serialize this [`ForensicBundleDiff`] as pretty-printed JSON.
    pub fn render_json(&self) -> Result<String, ForensicsError> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

// =============================================================================
// Internal Helpers
// =============================================================================

fn compute_blast_radius(bundle: &LoadedForensicBundle) -> BlastRadiusSummary {
    let nodes = &bundle.causal_subgraph.nodes;
    let total_nodes = nodes.len();
    let total_edges = bundle.causal_subgraph.edges.len();
    let tainted_nodes = nodes.iter().filter(|n| is_node_tainted(n)).count();
    let violation_nodes = nodes.iter().filter(|n| is_node_violation(n)).count();
    let protected_sinks_reached = nodes.iter().filter(|n| n.is_protected_sink).count();
    let shared_daemons_touched = nodes.iter().filter(|n| n.is_shared_daemon).count();
    let pinned_ancestor_roots = nodes.iter().filter(|n| n.pinned_ancestor).count();
    let fileless_markers: usize = bundle
        .proc_snapshots
        .iter()
        .map(|s| s.fileless_markers.len())
        .sum();
    let persistence_findings = bundle
        .persistence_report
        .as_ref()
        .map_or(bundle.eu_cra_bundle.persistence_artifacts.len(), |r| {
            r.findings.len()
        });

    BlastRadiusSummary {
        total_nodes,
        total_edges,
        tainted_nodes,
        violation_nodes,
        protected_sinks_reached,
        shared_daemons_touched,
        pinned_ancestor_roots,
        fileless_markers,
        persistence_findings,
        within_24h_sla: bundle.eu_cra_bundle.within_24h_sla,
        signature_verified: bundle.signature_verified,
    }
}

const fn is_tainted_bits(taint_c: u32, taint_i: u16) -> bool {
    taint_c != 0 || (taint_i & (TAINT_I_UNTRUSTED | TAINT_I_VIOLATION)) != 0
}

const fn is_violation_bits(taint_c: u32, taint_i: u16) -> bool {
    (taint_i & TAINT_I_VIOLATION) != 0 || (taint_c != 0 && (taint_i & TAINT_I_UNTRUSTED) != 0)
}

const fn is_node_tainted(node: &CausalSubgraphNode) -> bool {
    is_tainted_bits(node.taint_c, node.taint_i)
}

const fn is_node_violation(node: &CausalSubgraphNode) -> bool {
    is_violation_bits(node.taint_c, node.taint_i)
}

const fn classify_mermaid_node(node: &CausalSubgraphNode) -> &'static str {
    if node.is_protected_sink {
        "protectedSink"
    } else if node.is_shared_daemon {
        "sharedDaemon"
    } else if node.pinned_ancestor {
        "pinnedRoot"
    } else if is_node_tainted(node) {
        "tainted"
    } else {
        "healthy"
    }
}

const fn severity_from_u8(id: u8) -> OcsfSeverityId {
    match id {
        1 => OcsfSeverityId::Informational,
        2 => OcsfSeverityId::Low,
        3 => OcsfSeverityId::Medium,
        4 => OcsfSeverityId::High,
        5 => OcsfSeverityId::Critical,
        6 => OcsfSeverityId::Fatal,
        _ => OcsfSeverityId::Unknown,
    }
}

const fn severity_label(sev: OcsfSeverityId) -> &'static str {
    match sev {
        OcsfSeverityId::Unknown => "UNKNOWN",
        OcsfSeverityId::Informational => "INFO",
        OcsfSeverityId::Low => "LOW",
        OcsfSeverityId::Medium => "MEDIUM",
        OcsfSeverityId::High => "HIGH",
        OcsfSeverityId::Critical => "CRITICAL",
        OcsfSeverityId::Fatal => "FATAL",
    }
}

fn edge_severity(
    edge: &CausalSubgraphEdge,
    dst_node: Option<&CausalSubgraphNode>,
) -> OcsfSeverityId {
    if is_violation_bits(edge.taint_c, edge.taint_i)
        || edge.op == "CANARY"
        || (dst_node.is_some_and(|n| n.is_protected_sink)
            && (edge.taint_i & TAINT_I_UNTRUSTED) != 0)
    {
        OcsfSeverityId::Critical
    } else if matches!(edge.op.as_str(), "MEMFD" | "MMAP_X" | "BPF")
        || (edge.taint_i & TAINT_I_UNTRUSTED) != 0
        || edge.matches_baseline == Some(false)
    {
        OcsfSeverityId::High
    } else if edge.taint_c != 0 {
        OcsfSeverityId::Medium
    } else {
        OcsfSeverityId::Informational
    }
}

const fn fileless_marker_kind_str(kind: FilelessMarkerKind) -> &'static str {
    match kind {
        FilelessMarkerKind::MemfdExecution => "MEMFD_EXECUTION",
        FilelessMarkerKind::MemfdOpenFd => "MEMFD_OPEN_FD",
        FilelessMarkerKind::DeletedExecutable => "DELETED_EXECUTABLE",
        FilelessMarkerKind::AnonymousRwxRegion => "ANONYMOUS_RWX_REGION",
        FilelessMarkerKind::AnonymousExecRegion => "ANONYMOUS_EXEC_REGION",
        FilelessMarkerKind::WritableExecutableRegion => "WRITABLE_EXECUTABLE_REGION",
        FilelessMarkerKind::BpfAnonInode => "BPF_ANON_INODE",
        FilelessMarkerKind::EphemeralPathExecutable => "EPHEMERAL_PATH_EXECUTABLE",
    }
}

const fn persistence_vector_kind_str(kind: PersistenceVectorKind) -> &'static str {
    match kind {
        PersistenceVectorKind::Cron => "CRON",
        PersistenceVectorKind::SystemdUnit => "SYSTEMD_UNIT",
        PersistenceVectorKind::SystemdGenerator => "SYSTEMD_GENERATOR",
        PersistenceVectorKind::ShellProfile => "SHELL_PROFILE",
        PersistenceVectorKind::SshAuthorizedKeys => "SSH_AUTHORIZED_KEYS",
        PersistenceVectorKind::LdSoPreload => "LD_SO_PRELOAD",
        PersistenceVectorKind::BpfPin => "BPF_PIN",
        PersistenceVectorKind::CowOverlayUpperdir => "COW_OVERLAY_UPPERDIR",
    }
}

const fn persistence_change_kind_str(kind: PersistenceChangeKind) -> &'static str {
    match kind {
        PersistenceChangeKind::Added => "ADDED",
        PersistenceChangeKind::Modified => "MODIFIED",
        PersistenceChangeKind::PermissionsChanged => "PERMISSIONS_CHANGED",
        PersistenceChangeKind::Removed => "REMOVED",
        PersistenceChangeKind::SuspiciousNoBaseline => "SUSPICIOUS_NO_BASELINE",
    }
}

const fn persistence_artifact_kind_str(kind: PersistenceArtifactKind) -> &'static str {
    match kind {
        PersistenceArtifactKind::CowOverlayDiff => "COW_OVERLAY_DIFF",
        PersistenceArtifactKind::MemfdDump => "MEMFD_DUMP",
        PersistenceArtifactKind::ProtExecDump => "PROT_EXEC_DUMP",
        PersistenceArtifactKind::CronEntry => "CRON_ENTRY",
        PersistenceArtifactKind::SystemdUnit => "SYSTEMD_UNIT",
        PersistenceArtifactKind::LdSoPreload => "LD_SO_PRELOAD",
        PersistenceArtifactKind::SshAuthorizedKeys => "SSH_AUTHORIZED_KEYS",
        PersistenceArtifactKind::LoadedBpfProg => "LOADED_BPF_PROG",
    }
}

const fn persistence_artifact_severity(kind: PersistenceArtifactKind) -> OcsfSeverityId {
    match kind {
        PersistenceArtifactKind::LdSoPreload
        | PersistenceArtifactKind::LoadedBpfProg
        | PersistenceArtifactKind::MemfdDump
        | PersistenceArtifactKind::ProtExecDump => OcsfSeverityId::Critical,
        PersistenceArtifactKind::CronEntry
        | PersistenceArtifactKind::SystemdUnit
        | PersistenceArtifactKind::SshAuthorizedKeys
        | PersistenceArtifactKind::CowOverlayDiff => OcsfSeverityId::High,
    }
}

fn short_digest_preview(digest: &str) -> String {
    if let Some((algo, hex)) = digest.split_once(':') {
        let prefix: String = hex.chars().take(12).collect();
        format!("{algo}:{prefix}..")
    } else {
        digest.chars().take(16).collect()
    }
}

const fn yes_no(flag: bool) -> &'static str {
    if flag {
        "yes"
    } else {
        "no"
    }
}

fn signed_delta(a: usize, b: usize) -> i64 {
    let a_i128 = i128::try_from(a).unwrap_or(i128::MAX);
    let b_i128 = i128::try_from(b).unwrap_or(i128::MAX);
    i64::try_from(b_i128.saturating_sub(a_i128)).unwrap_or(if b >= a { i64::MAX } else { i64::MIN })
}

fn index_diff_nodes(subgraph: &CausalSubgraph) -> BTreeMap<(String, String), DiffNodeEntry> {
    let mut map: BTreeMap<(String, String), DiffNodeEntry> = BTreeMap::new();
    for node in &subgraph.nodes {
        let key = (node.kind.clone(), node.label.clone());
        map.entry(key)
            .and_modify(|existing| {
                existing.taint_c |= node.taint_c;
                existing.taint_i |= node.taint_i;
                existing.is_protected_sink |= node.is_protected_sink;
                existing.is_shared_daemon |= node.is_shared_daemon;
                existing.pinned_ancestor |= node.pinned_ancestor;
            })
            .or_insert_with(|| DiffNodeEntry {
                kind: node.kind.clone(),
                label: node.label.clone(),
                taint_c: node.taint_c,
                taint_i: node.taint_i,
                is_protected_sink: node.is_protected_sink,
                is_shared_daemon: node.is_shared_daemon,
                pinned_ancestor: node.pinned_ancestor,
            });
    }
    map
}

fn index_diff_edges(
    subgraph: &CausalSubgraph,
) -> BTreeMap<(String, String, String), DiffEdgeEntry> {
    let node_labels: BTreeMap<u32, &str> = subgraph
        .nodes
        .iter()
        .map(|n| (n.node_id, n.label.as_str()))
        .collect();

    let mut map: BTreeMap<(String, String, String), DiffEdgeEntry> = BTreeMap::new();
    for edge in &subgraph.edges {
        let src_label = node_labels
            .get(&edge.src_node_id)
            .map(|s| (*s).to_owned())
            .unwrap_or_else(|| format!("node:{}", edge.src_node_id));
        let dst_label = node_labels
            .get(&edge.dst_node_id)
            .map(|s| (*s).to_owned())
            .unwrap_or_else(|| format!("node:{}", edge.dst_node_id));
        let key = (src_label.clone(), dst_label.clone(), edge.op.clone());
        map.entry(key)
            .and_modify(|existing| {
                existing.count = existing.count.saturating_add(edge.count);
                existing.taint_c |= edge.taint_c;
                existing.taint_i |= edge.taint_i;
            })
            .or_insert_with(|| DiffEdgeEntry {
                src_label,
                dst_label,
                op: edge.op.clone(),
                count: edge.count,
                taint_c: edge.taint_c,
                taint_i: edge.taint_i,
            });
    }
    map
}

fn index_persistence_artifacts(
    bundle: &LoadedForensicBundle,
) -> BTreeMap<String, DiffPersistenceArtifact> {
    let mut map: BTreeMap<String, (u64, DiffPersistenceArtifact)> = BTreeMap::new();
    for rec in &bundle.eu_cra_bundle.persistence_artifacts {
        let entry = DiffPersistenceArtifact {
            path_or_id: rec.path_or_id.clone(),
            kind: rec.kind,
            sha256: rec.sha256.clone(),
            size_bytes: rec.size_bytes,
        };
        map.entry(rec.path_or_id.clone())
            .and_modify(|(ts, existing)| {
                if rec.captured_at_ms >= *ts {
                    *ts = rec.captured_at_ms;
                    *existing = entry.clone();
                }
            })
            .or_insert((rec.captured_at_ms, entry));
    }
    if let Some(ref report) = bundle.persistence_report {
        for finding in &report.findings {
            let Some(ref art) = finding.artifact else {
                continue;
            };
            let entry = DiffPersistenceArtifact {
                path_or_id: art.relative_path.clone(),
                kind: art.vector.to_protocol_kind(),
                sha256: art.sha256.clone(),
                size_bytes: art.size_bytes,
            };
            map.entry(art.relative_path.clone())
                .or_insert((art.captured_at_ms, entry));
        }
    }
    map.into_iter().map(|(k, (_, v))| (k, v)).collect()
}

type FilelessMarkerKey = (u32, &'static str, String, String, String);

fn index_fileless_markers(
    bundle: &LoadedForensicBundle,
) -> BTreeMap<FilelessMarkerKey, DiffFilelessMarker> {
    let mut map: BTreeMap<FilelessMarkerKey, DiffFilelessMarker> = BTreeMap::new();
    for snap in &bundle.proc_snapshots {
        for marker in &snap.fileless_markers {
            let key: FilelessMarkerKey = (
                snap.pid,
                fileless_marker_kind_str(marker.kind),
                marker.source.clone(),
                marker.target.clone(),
                marker.blake3.clone().unwrap_or_default(),
            );
            map.entry(key).or_insert_with(|| DiffFilelessMarker {
                pid: snap.pid,
                kind: marker.kind,
                source: marker.source.clone(),
                target: marker.target.clone(),
                blake3: marker.blake3.clone(),
            });
        }
    }
    map
}

// =============================================================================
// Unit & Integration Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::{Cursor, Read, Write};
    use std::os::unix::fs::symlink;
    use std::path::Path;

    use bulkhead_protocol::{
        blake3_digest_str, sha256_digest_str, CausalSubgraph, CausalSubgraphEdge,
        CausalSubgraphNode, OcsfSecurityFinding, OcsfSeverityId, PersistenceArtifactKind,
        PersistenceArtifactRecord, OCSF_CLASS_SECURITY_FINDING, OCSF_SECURITY_FINDING_SCHEMA_V1,
        OCSF_VERSION, TAINT_C_IAM_CREDS, TAINT_C_KMS_KEYS, TAINT_I_SIGNED, TAINT_I_UNTRUSTED,
        TAINT_I_VIOLATION,
    };
    use ed25519_dalek::SigningKey;
    use flate2::read::GzDecoder;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use tar::{Archive, Builder, EntryType, Header};
    use tempfile::TempDir;

    use super::*;
    use crate::bundle::{BuiltForensicBundle, ExtraArtifactInput, ForensicBundleBuilder};
    use crate::persistence::{
        PersistenceArtifact, PersistenceChangeKind, PersistenceFinding, PersistenceScanReport,
        PersistenceVectorKind, SuspiciousIndicator, SuspiciousIndicatorKind,
    };
    use crate::proc_inspector::{
        FilelessExecutionMarker, FilelessMarkerKind, ProcessForensicSnapshot, ProcessStatus,
    };

    fn test_signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn make_finding(time_ms: u64, title: &str, taint_c: u32, taint_i: u16) -> OcsfSecurityFinding {
        OcsfSecurityFinding {
            schema: OCSF_SECURITY_FINDING_SCHEMA_V1.to_owned(),
            ocsf_version: OCSF_VERSION.to_owned(),
            class_uid: OCSF_CLASS_SECURITY_FINDING,
            category_uid: 2,
            activity_id: 1,
            severity_id: OcsfSeverityId::Critical as u8,
            status_id: 1,
            time_ms,
            finding_uid: format!("finding-{time_ms}"),
            title: title.to_owned(),
            message: "Automated forensic timeline test finding".to_owned(),
            node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-01".to_owned(),
            trace_id: "0194b8f27c417e200000000b0009b74b".to_owned(),
            lineage_hex: Some("0194b8f27c417e200000000b0009b74b".to_owned()),
            taint_c,
            taint_i,
            trigger_reason: Some("AIRLOCK_MINCUT".to_owned()),
            causal_subgraph: None,
            evidence_digests: BTreeMap::new(),
            remediation: Some("SPLIT_ISOLATION".to_owned()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_node(
        node_id: u32,
        kind: &str,
        label: &str,
        taint_c: u32,
        taint_i: u16,
        pinned_ancestor: bool,
        is_shared_daemon: bool,
        is_protected_sink: bool,
    ) -> CausalSubgraphNode {
        CausalSubgraphNode {
            node_id,
            kind: kind.to_owned(),
            label: label.to_owned(),
            cgroup_id: 777,
            epoch_prefix: "0194b8f27c417e20".to_owned(),
            taint_c,
            taint_i,
            pinned_ancestor,
            is_shared_daemon,
            is_protected_sink,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_edge(
        src_node_id: u32,
        dst_node_id: u32,
        op: &str,
        count: u64,
        first_seen_ms: u64,
        last_seen_ms: u64,
        taint_c: u32,
        taint_i: u16,
        ancestor_pinned: bool,
    ) -> CausalSubgraphEdge {
        CausalSubgraphEdge {
            src_node_id,
            dst_node_id,
            op: op.to_owned(),
            count,
            taint_c,
            taint_i,
            first_seen_ms,
            last_seen_ms,
            matches_baseline: Some(false),
            ancestor_pinned,
        }
    }

    fn make_subgraph(
        nodes: Vec<CausalSubgraphNode>,
        edges: Vec<CausalSubgraphEdge>,
    ) -> CausalSubgraph {
        let pinned_count = edges.iter().filter(|e| e.ancestor_pinned).count() as u64;
        let count = edges.len() as u64;
        CausalSubgraph {
            subgraph_id: "sg-timeline-test".to_owned(),
            node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-01".to_owned(),
            window_start_ms: 1_798_234_800_000,
            window_end_ms: 1_798_234_820_000,
            root_pids: vec![1337],
            lineage_epochs: vec!["0194b8f27c417e20".to_owned()],
            nodes,
            edges,
            raw_events_ingested: count.saturating_mul(4).max(1),
            compressed_edges_emitted: count,
            compression_ratio: 0.75,
            ancestor_pinned_count: pinned_count,
            sig: None,
        }
    }

    fn make_proc_snapshot(
        pid: u32,
        captured_at_ms: u64,
        exe: &str,
        markers: Vec<FilelessExecutionMarker>,
    ) -> ProcessForensicSnapshot {
        ProcessForensicSnapshot {
            pid,
            captured_at_ms,
            exe_path: Some(exe.to_owned()),
            exe_deleted: exe.ends_with(" (deleted)"),
            exe_is_memfd: exe.contains("memfd:"),
            status: ProcessStatus {
                name: "worker".to_owned(),
                ppid: 1337,
                ..ProcessStatus::default()
            },
            cmdline: vec![exe.to_owned()],
            environ: BTreeMap::new(),
            redacted_env_count: 0,
            caplock_lineage: Some("0194b8f27c417e200000000b0009b74b".to_owned()),
            maps: Vec::new(),
            fileless_markers: markers,
            open_fds: Vec::new(),
            captured_images: Vec::new(),
            warnings: Vec::new(),
        }
    }

    fn make_persistence_report(
        scanned_at_ms: u64,
        entries: &[(&str, PersistenceVectorKind, &[u8])],
    ) -> PersistenceScanReport {
        let mut artifacts = Vec::new();
        let mut findings = Vec::new();
        for (path, vector, content) in entries {
            let art = PersistenceArtifact {
                vector: *vector,
                relative_path: (*path).to_owned(),
                blake3: blake3_digest_str(content),
                sha256: sha256_digest_str(content),
                size_bytes: content.len() as u64,
                mode_bits: 0o644,
                mode_octal: "0644".to_owned(),
                modified_at_ms: Some(scanned_at_ms),
                content_readable: true,
                symlink_target: None,
                suspicious_indicators: vec![SuspiciousIndicator {
                    kind: SuspiciousIndicatorKind::DynamicLinkerHijack,
                    detail: "test persistence indicator".to_owned(),
                }],
                preview_snippet: Some(String::from_utf8_lossy(content).into_owned()),
                captured_at_ms: scanned_at_ms,
            };
            findings.push(PersistenceFinding {
                change: PersistenceChangeKind::Added,
                severity: OcsfSeverityId::Critical,
                vector: *vector,
                relative_path: (*path).to_owned(),
                artifact: Some(art.clone()),
                baseline_entry: None,
                summary: format!("Added persistence vector {path}"),
            });
            artifacts.push(art);
        }
        PersistenceScanReport {
            scanned_at_ms,
            root_path: "/".to_owned(),
            baseline_used: true,
            baseline_digest: Some(blake3_digest_str(b"baseline")),
            artifacts,
            findings,
            warnings: Vec::new(),
        }
    }

    fn build_rich_test_bundle(sk: &SigningKey, bundle_id: &str) -> BuiltForensicBundle {
        let nodes = vec![
            make_node(
                1,
                "PROCESS",
                "/app/payments-api",
                0,
                TAINT_I_UNTRUSTED,
                true,
                false,
                false,
            ),
            make_node(
                2,
                "PROCESS",
                "/usr/sbin/nginx",
                0,
                TAINT_I_SIGNED,
                false,
                true,
                false,
            ),
            make_node(
                3,
                "MEMFD",
                "/memfd:jit_stage2 (deleted)",
                TAINT_C_IAM_CREDS,
                TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
                false,
                false,
                false,
            ),
            make_node(
                4,
                "SINK",
                "http://169.254.169.254/latest/meta-data/",
                TAINT_C_IAM_CREDS,
                TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
                false,
                false,
                true,
            ),
            make_node(
                5,
                "PROCESS",
                "/app/healthcheck",
                0,
                TAINT_I_SIGNED,
                false,
                false,
                false,
            ),
        ];
        let edges = vec![
            make_edge(
                1,
                3,
                "MEMFD",
                1,
                1_798_234_802_000,
                1_798_234_802_500,
                0,
                TAINT_I_UNTRUSTED,
                true,
            ),
            make_edge(
                3,
                4,
                "CONNECT",
                3,
                1_798_234_805_000,
                1_798_234_806_000,
                TAINT_C_IAM_CREDS,
                TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
                false,
            ),
            make_edge(
                2,
                5,
                "OPEN",
                2,
                1_798_234_801_000,
                1_798_234_801_500,
                0,
                TAINT_I_SIGNED,
                false,
            ),
        ];
        let subgraph = make_subgraph(nodes, edges);
        let finding = make_finding(
            1_798_234_808_000,
            "Fileless JIT execution targeting IMDS",
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
        );
        let snap = make_proc_snapshot(
            42424,
            1_798_234_803_000,
            "/memfd:jit_stage2 (deleted)",
            vec![
                FilelessExecutionMarker {
                    kind: FilelessMarkerKind::MemfdExecution,
                    severity: OcsfSeverityId::Critical,
                    source: "exe".to_owned(),
                    target: "/memfd:jit_stage2 (deleted)".to_owned(),
                    perms: None,
                    size_bytes: Some(4096),
                    blake3: Some(blake3_digest_str(b"memfd-payload")),
                    sha256: Some(sha256_digest_str(b"memfd-payload")),
                },
                FilelessExecutionMarker {
                    kind: FilelessMarkerKind::AnonymousRwxRegion,
                    severity: OcsfSeverityId::High,
                    source: "maps".to_owned(),
                    target: "0x7f000000-0x7f004000".to_owned(),
                    perms: Some("rwxp".to_owned()),
                    size_bytes: Some(16384),
                    blake3: None,
                    sha256: None,
                },
            ],
        );
        let persistence_report = make_persistence_report(
            1_798_234_804_000,
            &[
                (
                    "/etc/ld.so.preload",
                    PersistenceVectorKind::LdSoPreload,
                    b"/dev/shm/libhook.so\n",
                ),
                (
                    "/etc/cron.d/backdoor",
                    PersistenceVectorKind::Cron,
                    b"* * * * * root /tmp/beacon\n",
                ),
            ],
        );

        ForensicBundleBuilder::new(
            "spiffe://acme.prod/ns/sec/sa/bulkhead-node-01",
            1_798_234_800_000,
            finding,
            subgraph,
        )
        .with_bundle_id(bundle_id)
        .with_generated_at_ms(1_798_234_810_000)
        .with_causal_cut_id("cut-0194b8f9-0001")
        .add_process_snapshot(snap)
        .with_persistence_report(persistence_report, None)
        .add_extra_artifact(ExtraArtifactInput {
            label: "overlay_implant".to_owned(),
            protocol_kind: PersistenceArtifactKind::CowOverlayDiff,
            path_or_id: "/overlay/upper/implant.bin".to_owned(),
            bytes: b"\x7fELFextra".to_vec(),
            captured_at_ms: 1_798_234_807_000,
        })
        .build_in_memory(sk)
        .expect("build rich bundle")
    }

    fn repack_tar_gz<F>(original_tar_gz: &[u8], mutator: F) -> Vec<u8>
    where
        F: FnOnce(&mut BTreeMap<String, Vec<u8>>),
    {
        let gz = GzDecoder::new(Cursor::new(original_tar_gz));
        let mut archive = Archive::new(gz);
        let mut map = BTreeMap::new();
        for entry in archive.entries().expect("entries") {
            let mut e = entry.expect("entry");
            let p = e.path().expect("path").to_string_lossy().into_owned();
            let mut buf = Vec::new();
            e.read_to_end(&mut buf).expect("read");
            map.insert(p, buf);
        }
        mutator(&mut map);

        let enc = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = Builder::new(enc);
        for (p, data) in map {
            let mut hdr = Header::new_gnu();
            hdr.set_entry_type(EntryType::Regular);
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o444);
            hdr.set_cksum();
            builder
                .append_data(&mut hdr, p, data.as_slice())
                .expect("append");
        }
        builder
            .into_inner()
            .expect("inner")
            .finish()
            .expect("finish")
    }

    fn write_raw_tar_with_path(raw_path: &[u8], payload: &[u8], entry_type: EntryType) -> Vec<u8> {
        let mut header_block = [0u8; 512];
        let copy_len = raw_path.len().min(100);
        header_block[..copy_len].copy_from_slice(&raw_path[..copy_len]);
        header_block[100..107].copy_from_slice(b"0000444");
        header_block[108..115].copy_from_slice(b"0000000");
        header_block[116..123].copy_from_slice(b"0000000");
        let size_octal = format!("{:011o}", payload.len());
        header_block[124..135].copy_from_slice(size_octal.as_bytes());
        header_block[136..147].copy_from_slice(b"00000000000");
        header_block[148..156].copy_from_slice(b"        ");
        header_block[156] = entry_type.as_byte();
        header_block[257..263].copy_from_slice(b"ustar\0");
        header_block[263..265].copy_from_slice(b"00");
        let cksum: u32 = header_block.iter().map(|&b| u32::from(b)).sum();
        let cksum_str = format!("{cksum:06o}\0 ");
        header_block[148..156].copy_from_slice(cksum_str.as_bytes());

        let mut tar_raw = Vec::new();
        tar_raw.extend_from_slice(&header_block);
        tar_raw.extend_from_slice(payload);
        let pad = (512 - (payload.len() % 512)) % 512;
        tar_raw.resize(tar_raw.len() + pad, 0);
        tar_raw.resize(tar_raw.len() + 1024, 0);

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&tar_raw).expect("gz write");
        enc.finish().expect("gz finish")
    }

    // =========================================================================
    // Test 1: Load `.tar.gz` bundle in signed & unsigned modes with full parity
    // =========================================================================
    #[test]
    fn load_bundle_tar_gz_signed_and_unsigned_parity() {
        let sk = test_signing_key(0x11);
        let vk = sk.verifying_key();
        let built = build_rich_test_bundle(&sk, "bundle-tar-parity");

        let dir = TempDir::new().expect("tempdir");
        let tar_path = dir.path().join("incident.tar.gz");
        fs::write(&tar_path, &built.tar_gz_bytes).expect("write tar.gz");

        let signed =
            load_forensic_bundle_for_analysis(&tar_path, Some(&vk)).expect("signed tar.gz load");
        let unsigned =
            load_forensic_bundle_for_analysis(&tar_path, None).expect("unsigned tar.gz load");

        assert!(signed.signature_verified);
        assert!(signed.ocsf_finding_statement.is_some());
        assert!(!unsigned.signature_verified);
        assert!(unsigned.ocsf_finding_statement.is_none());

        assert_eq!(signed.manifest, unsigned.manifest);
        assert_eq!(signed.eu_cra_bundle, unsigned.eu_cra_bundle);
        assert_eq!(signed.causal_subgraph, unsigned.causal_subgraph);
        assert_eq!(signed.persistence_report, unsigned.persistence_report);
        assert_eq!(signed.proc_snapshots, unsigned.proc_snapshots);
        assert_eq!(signed.verified_entry_count, unsigned.verified_entry_count);
    }

    // =========================================================================
    // Test 2: Load atomic snapshot directory in signed & unsigned modes
    // =========================================================================
    #[test]
    fn load_bundle_snapshot_dir_signed_and_unsigned_parity() {
        let sk = test_signing_key(0x22);
        let vk = sk.verifying_key();
        let dir = TempDir::new().expect("tempdir");
        let snap_dir = dir.path().join("atomic_snapshot");

        let nodes = vec![make_node(
            1,
            "PROCESS",
            "/app/api",
            0,
            TAINT_I_UNTRUSTED,
            true,
            false,
            false,
        )];
        let sg = make_subgraph(nodes, Vec::new());
        let finding = make_finding(1_798_234_805_000, "Dir test", 0, TAINT_I_UNTRUSTED);

        ForensicBundleBuilder::new(
            "spiffe://acme.prod/ns/sec/sa/bulkhead-node-01",
            1_798_234_800_000,
            finding,
            sg,
        )
        .with_bundle_id("bundle-dir-parity")
        .with_generated_at_ms(1_798_234_809_000)
        .write_snapshot_dir_atomic(&snap_dir, &sk)
        .expect("write snapshot dir");

        let signed =
            load_forensic_bundle_for_analysis(&snap_dir, Some(&vk)).expect("signed dir load");
        let unsigned =
            load_forensic_bundle_for_analysis(&snap_dir, None).expect("unsigned dir load");

        assert!(signed.signature_verified);
        assert!(!unsigned.signature_verified);
        assert_eq!(signed.manifest.merkle_root, unsigned.manifest.merkle_root);
        assert_eq!(signed.eu_cra_bundle.bundle_id, "bundle-dir-parity");
        assert_eq!(unsigned.eu_cra_bundle.bundle_id, "bundle-dir-parity");
    }

    // =========================================================================
    // Test 3: Wrong verifying key rejected on both `.tar.gz` and snapshot dir
    // =========================================================================
    #[test]
    fn load_bundle_rejects_wrong_verifying_key() {
        let sk_good = test_signing_key(0x31);
        let vk_wrong = test_signing_key(0x32).verifying_key();

        let dir = TempDir::new().expect("tempdir");
        let tar_path = dir.path().join("signed.tar.gz");
        let snap_dir = dir.path().join("snap_dir");

        let sg = make_subgraph(Vec::new(), Vec::new());
        let finding = make_finding(1_798_234_805_000, "Wrong key test", 0, 0);

        let built = ForensicBundleBuilder::new(
            "spiffe://acme.prod/ns/sec/sa/bulkhead-node-01",
            1_798_234_800_000,
            finding.clone(),
            sg.clone(),
        )
        .with_generated_at_ms(1_798_234_809_000)
        .write_snapshot_dir_atomic(&snap_dir, &sk_good)
        .expect("write snap dir");
        fs::write(&tar_path, &built.tar_gz_bytes).expect("write tar");

        let tar_err = load_forensic_bundle_for_analysis(&tar_path, Some(&vk_wrong)).unwrap_err();
        assert!(matches!(tar_err, ForensicsError::Protocol(_)));

        let dir_err = load_forensic_bundle_for_analysis(&snap_dir, Some(&vk_wrong)).unwrap_err();
        assert!(matches!(dir_err, ForensicsError::Protocol(_)));
    }

    // =========================================================================
    // Test 4: Unsigned loader STILL rejects tampered digests, Merkle roots & extra files
    // =========================================================================
    #[test]
    fn load_bundle_unsigned_rejects_tampered_digest_merkle_and_unmanifested_entry() {
        let sk = test_signing_key(0x41);
        let built = build_rich_test_bundle(&sk, "bundle-tamper-unsigned");

        // 4a. Flip a single byte inside causal_subgraph.json -> EntryDigestMismatch
        let tampered_entry = repack_tar_gz(&built.tar_gz_bytes, |entries| {
            let sg = entries
                .get_mut(ARCHIVE_PATH_CAUSAL_SUBGRAPH)
                .expect("causal_subgraph.json");
            let last = sg.len().saturating_sub(1);
            sg[last] = if sg[last] == b'\n' { b' ' } else { b'\n' };
        });
        let err_digest =
            load_forensic_bundle_bytes_for_analysis(&tampered_entry, None).unwrap_err();
        assert!(
            matches!(err_digest, ForensicsError::EntryDigestMismatch { .. }),
            "expected EntryDigestMismatch, got {err_digest:?}"
        );

        // 4b. Tamper manifest.json merkle_root -> MerkleRootMismatch
        let tampered_merkle = repack_tar_gz(&built.tar_gz_bytes, |entries| {
            let raw = entries.get(ARCHIVE_PATH_MANIFEST).expect("manifest");
            let mut m: ForensicBundleManifestV1 = serde_json::from_slice(raw).expect("parse");
            m.merkle_root = blake3_digest_str(b"forged-root");
            entries.insert(
                ARCHIVE_PATH_MANIFEST.to_owned(),
                serde_json::to_vec_pretty(&m).expect("encode"),
            );
        });
        let err_merkle =
            load_forensic_bundle_bytes_for_analysis(&tampered_merkle, None).unwrap_err();
        assert!(
            matches!(err_merkle, ForensicsError::MerkleRootMismatch { .. }),
            "expected MerkleRootMismatch, got {err_merkle:?}"
        );

        // 4c. Inject unmanifested entry -> UnmanifestedArchiveEntry
        let injected = repack_tar_gz(&built.tar_gz_bytes, |entries| {
            entries.insert("rogue.txt".to_owned(), b"smuggled".to_vec());
        });
        let err_unmanifested =
            load_forensic_bundle_bytes_for_analysis(&injected, None).unwrap_err();
        assert!(
            matches!(err_unmanifested, ForensicsError::UnmanifestedArchiveEntry(ref p) if p == "rogue.txt"),
            "expected UnmanifestedArchiveEntry, got {err_unmanifested:?}"
        );
    }

    // =========================================================================
    // Test 5: Unsigned loader rejects path traversal, symlinks, and zip bombs
    // =========================================================================
    #[test]
    fn load_bundle_unsigned_rejects_path_traversal_symlink_and_zip_bomb() {
        // 5a. Raw tar path traversal `../etc/passwd`
        let traversal_tar =
            write_raw_tar_with_path(b"../etc/passwd", b"root:x:0:0", EntryType::Regular);
        let err_trav = load_forensic_bundle_bytes_for_analysis(&traversal_tar, None).unwrap_err();
        assert!(
            matches!(err_trav, ForensicsError::UnsafeArchivePath(_)),
            "expected UnsafeArchivePath for traversal, got {err_trav:?}"
        );

        // 5b. Disallowed symlink entry in tar
        let symlink_tar = write_raw_tar_with_path(b"evil_link", b"", EntryType::Symlink);
        let err_sym = load_forensic_bundle_bytes_for_analysis(&symlink_tar, None).unwrap_err();
        assert!(
            matches!(err_sym, ForensicsError::UnsafeArchivePath(_)),
            "expected UnsafeArchivePath for symlink, got {err_sym:?}"
        );

        // 5c. Snapshot directory containing a symlink
        let dir = TempDir::new().expect("tempdir");
        let snap_dir = dir.path().join("snap_with_symlink");
        fs::create_dir_all(&snap_dir).expect("mkdir");
        symlink("/etc/passwd", snap_dir.join("escape")).expect("symlink");
        let err_dir_sym = load_forensic_bundle_for_analysis(&snap_dir, None).unwrap_err();
        assert!(
            matches!(err_dir_sym, ForensicsError::UnsafeArchivePath(_)),
            "expected UnsafeArchivePath for dir symlink, got {err_dir_sym:?}"
        );

        // 5d. Decompression bomb exceeding byte ceiling
        let sk = test_signing_key(0x55);
        let built = build_rich_test_bundle(&sk, "bundle-bomb-limit");
        let err_bomb =
            load_forensic_bundle_bytes_for_analysis_with_limit(&built.tar_gz_bytes, None, 256)
                .unwrap_err();
        assert!(
            matches!(err_bomb, ForensicsError::SizeLimitExceeded { .. }),
            "expected SizeLimitExceeded, got {err_bomb:?}"
        );
    }

    // =========================================================================
    // Test 6: Chronological timeline reconstruction across all 6 event kinds + BlastRadiusSummary
    // =========================================================================
    #[test]
    fn timeline_chronological_reconstruction_all_six_event_kinds_and_blast_radius() {
        let sk = test_signing_key(0x61);
        let vk = sk.verifying_key();
        let built = build_rich_test_bundle(&sk, "bundle-timeline-full");
        let loaded = load_forensic_bundle_bytes_for_analysis(&built.tar_gz_bytes, Some(&vk))
            .expect("load verified");

        let timeline = reconstruct_forensic_timeline(&loaded);

        assert_eq!(timeline.schema, FORENSIC_TIMELINE_SCHEMA_V1);
        assert_eq!(timeline.bundle_id, "bundle-timeline-full");
        assert_eq!(timeline.causal_cut_id.as_deref(), Some("cut-0194b8f9-0001"));

        // Verify strict chronological order & contiguous 1-based sequence numbers.
        assert!(!timeline.events.is_empty());
        for (idx, ev) in timeline.events.iter().enumerate() {
            assert_eq!(ev.seq, idx + 1);
        }
        assert!(
            timeline.events.windows(2).all(|w| w[0].ts_ms <= w[1].ts_ms),
            "timeline events must be sorted ascending by ts_ms"
        );

        // Verify all 6 required event kinds are emitted.
        let kinds: BTreeSet<TimelineEventKind> = timeline.events.iter().map(|e| e.kind).collect();
        for expected in [
            TimelineEventKind::IncidentDetected,
            TimelineEventKind::CausalEdgeObserved,
            TimelineEventKind::FilelessMarkerDetected,
            TimelineEventKind::PersistenceArtifactCaptured,
            TimelineEventKind::SecurityFindingEmitted,
            TimelineEventKind::EuCraBundleSealed,
        ] {
            assert!(
                kinds.contains(&expected),
                "expected event kind {expected:?} in timeline"
            );
        }

        // Verify edge node labels resolved cleanly (not numeric IDs).
        let connect_ev = timeline
            .events
            .iter()
            .find(|e| {
                e.kind == TimelineEventKind::CausalEdgeObserved && e.detail.starts_with("CONNECT")
            })
            .expect("CONNECT edge event");
        assert_eq!(connect_ev.actor, "/memfd:jit_stage2 (deleted)");
        assert_eq!(
            connect_ev.target,
            "http://169.254.169.254/latest/meta-data/"
        );
        assert_eq!(connect_ev.severity, OcsfSeverityId::Critical);

        // Verify deduplication: persistence_report has 2 paths + 1 extra artifact + 1 ProtExecDump
        // from the anonymous RWX marker = 4 unique PersistenceArtifactCaptured events (NOT 6!).
        let pers_targets: Vec<&str> = timeline
            .events
            .iter()
            .filter(|e| e.kind == TimelineEventKind::PersistenceArtifactCaptured)
            .map(|e| e.target.as_str())
            .collect();
        assert!(pers_targets.contains(&"/etc/ld.so.preload"));
        assert!(pers_targets.contains(&"/etc/cron.d/backdoor"));
        assert!(pers_targets.contains(&"/overlay/upper/implant.bin"));
        assert_eq!(
            pers_targets
                .iter()
                .filter(|&&p| p == "/etc/ld.so.preload")
                .count(),
            1,
            "persistence path must not be duplicated across report and eu_cra_bundle"
        );

        // Verify BlastRadiusSummary ground truth.
        let br = &timeline.blast_radius;
        assert_eq!(br.total_nodes, 5);
        assert_eq!(br.total_edges, 3);
        assert_eq!(br.tainted_nodes, 3); // nodes 1, 3, 4
        assert_eq!(br.violation_nodes, 2); // nodes 3, 4
        assert_eq!(br.protected_sinks_reached, 1); // node 4
        assert_eq!(br.shared_daemons_touched, 1); // node 2
        assert_eq!(br.pinned_ancestor_roots, 1); // node 1
        assert_eq!(br.fileless_markers, 2);
        assert_eq!(br.persistence_findings, 2);
        assert!(br.within_24h_sla);
        assert!(br.signature_verified);
    }

    // =========================================================================
    // Test 7: Timeline falls back to `eu_cra_bundle.persistence_artifacts` when no report exists
    // =========================================================================
    #[test]
    fn timeline_without_persistence_report_uses_eu_cra_persistence_artifacts() {
        let sk = test_signing_key(0x71);
        let sg = make_subgraph(Vec::new(), Vec::new());
        let finding = make_finding(1_798_234_805_000, "No report test", 0, 0);

        let built = ForensicBundleBuilder::new(
            "spiffe://acme.prod/ns/sec/sa/bulkhead-node-01",
            1_798_234_800_000,
            finding,
            sg,
        )
        .with_generated_at_ms(1_798_234_809_000)
        .add_persistence_records(vec![PersistenceArtifactRecord {
            kind: PersistenceArtifactKind::SshAuthorizedKeys,
            path_or_id: "/root/.ssh/authorized_keys".to_owned(),
            sha256: sha256_digest_str(b"ssh-ed25519 AAAA evil"),
            size_bytes: 21,
            captured_at_ms: 1_798_234_804_000,
        }])
        .build_in_memory(&sk)
        .expect("build");

        let loaded = load_forensic_bundle_bytes_for_analysis(&built.tar_gz_bytes, None)
            .expect("load unsigned");
        assert!(loaded.persistence_report.is_none());

        let timeline = reconstruct_forensic_timeline(&loaded);
        assert!(!timeline.blast_radius.signature_verified);
        assert_eq!(timeline.blast_radius.persistence_findings, 1);
        assert!(timeline.events.iter().any(|e| {
            e.kind == TimelineEventKind::PersistenceArtifactCaptured
                && e.target == "/root/.ssh/authorized_keys"
                && e.actor == "SSH_AUTHORIZED_KEYS"
        }));
    }

    // =========================================================================
    // Test 8: `render_json` roundtrip & `render_text` operator scorecard
    // =========================================================================
    #[test]
    fn timeline_render_json_roundtrip_and_text_scorecard() {
        let sk = test_signing_key(0x81);
        let vk = sk.verifying_key();
        let built = build_rich_test_bundle(&sk, "bundle-render-io");
        let loaded =
            load_forensic_bundle_bytes_for_analysis(&built.tar_gz_bytes, Some(&vk)).expect("load");
        let timeline = reconstruct_forensic_timeline(&loaded);

        let json = timeline.render_json().expect("render_json");
        let decoded: ForensicTimeline = serde_json::from_str(&json).expect("decode json");
        assert_eq!(decoded, timeline);

        let text = timeline.render_text();
        assert!(text.contains("BULKHEAD Forensic Timeline"));
        assert!(text.contains("bundle-render-io"));
        assert!(text.contains("Blast-Radius Scorecard"));
        assert!(text.contains("Within 24h SLA: yes"));
        assert!(text.contains("Signature Verified: yes"));
        assert!(text.contains("INCIDENT_DETECTED"));
        assert!(text.contains("EU_CRA_BUNDLE_SEALED"));
        assert!(text.contains("[PINNED]"));
    }

    // =========================================================================
    // Test 9: Mermaid `flowchart LR` syntax, all 5 `classDef` styles, labeled edges & empty graph
    // =========================================================================
    #[test]
    fn timeline_render_mermaid_valid_flowchart_classes_and_empty_graph() {
        let sk = test_signing_key(0x91);
        let vk = sk.verifying_key();
        let built = build_rich_test_bundle(&sk, "bundle-mermaid-valid");
        let loaded =
            load_forensic_bundle_bytes_for_analysis(&built.tar_gz_bytes, Some(&vk)).expect("load");
        let timeline = reconstruct_forensic_timeline(&loaded);

        let mmd = timeline.render_mermaid();
        assert!(mmd.starts_with("flowchart LR\n"));
        for cls in [
            "classDef tainted ",
            "classDef protectedSink ",
            "classDef sharedDaemon ",
            "classDef pinnedRoot ",
            "classDef healthy ",
        ] {
            assert!(mmd.contains(cls), "missing `{cls}` in Mermaid output");
        }
        assert!(mmd.contains("class N1 pinnedRoot"));
        assert!(mmd.contains("class N2 sharedDaemon"));
        assert!(mmd.contains("class N3 tainted"));
        assert!(mmd.contains("class N4 protectedSink"));
        assert!(mmd.contains("class N5 healthy"));
        assert!(mmd.contains("N1 -->|\"MEMFD (x1)\"| N3"));
        assert!(mmd.contains("N3 -->|\"CONNECT (x3)\"| N4"));
        assert!(mmd.contains("N2 -->|\"OPEN (x2)\"| N5"));

        // Empty subgraph still produces valid flowchart LR.
        let empty_built = ForensicBundleBuilder::new(
            "spiffe://acme.prod/ns/sec/sa/empty",
            1_798_234_800_000,
            make_finding(1_798_234_801_000, "Empty", 0, 0),
            make_subgraph(Vec::new(), Vec::new()),
        )
        .with_generated_at_ms(1_798_234_802_000)
        .build_in_memory(&sk)
        .expect("empty bundle");
        let empty_loaded =
            load_forensic_bundle_bytes_for_analysis(&empty_built.tar_gz_bytes, Some(&vk))
                .expect("load empty");
        let empty_mmd = reconstruct_forensic_timeline(&empty_loaded).render_mermaid();
        assert!(empty_mmd.starts_with("flowchart LR\n"));
        assert!(empty_mmd.contains("EMPTY[\"No causal subgraph nodes recorded\"]"));
    }

    // =========================================================================
    // Test 10: Mermaid injection escaping (`"`, `\n`, `\r`, `;`, `<script>`, `[`, `]`, `{`, `}`, `|`)
    // =========================================================================
    #[test]
    fn mermaid_sanitizer_neutralizes_all_injection_vectors() {
        let hostile = "evil\"];\nclick N1 \"javascript:alert(1)\"\r\n<script>alert(1)</script>|%%{init:{'theme':'dark'}}%%[foo]`bar`\\baz\0\u{202E}";
        let sanitized = sanitize_mermaid_label(hostile);

        for forbidden in [
            '"', '\n', '\r', '\0', ';', '<', '>', '[', ']', '{', '}', '|', '`', '\\',
        ] {
            assert!(
                !sanitized.contains(forbidden),
                "sanitized label `{sanitized}` still contains forbidden char `{forbidden:?}`"
            );
        }
        assert!(!sanitized.contains("<script>"));
        assert!(!sanitized.chars().any(char::is_control));

        // Empty / control-only input falls back cleanly.
        assert_eq!(sanitize_mermaid_label("\r\n\t\0"), "unknown");

        // End-to-end inside `ForensicTimeline::render_mermaid()`.
        let sk = test_signing_key(0xa1);
        let nodes = vec![
            make_node(
                1,
                "PROCESS",
                hostile,
                0,
                TAINT_I_UNTRUSTED,
                true,
                false,
                false,
            ),
            make_node(
                2,
                "SINK",
                "http://evil.example/<img src=x onerror=1>;|[]{}\"\n",
                TAINT_C_IAM_CREDS,
                TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
                false,
                false,
                true,
            ),
        ];
        let edges = vec![make_edge(
            1,
            2,
            "CONNECT\"|N99\nclick N2 \"https://evil\"",
            1,
            1_798_234_801_000,
            1_798_234_801_000,
            TAINT_C_IAM_CREDS,
            TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
            true,
        )];
        let built = ForensicBundleBuilder::new(
            "spiffe://acme.prod/ns/sec/sa/xss",
            1_798_234_800_000,
            make_finding(
                1_798_234_802_000,
                "XSS test",
                TAINT_C_IAM_CREDS,
                TAINT_I_VIOLATION,
            ),
            make_subgraph(nodes, edges),
        )
        .with_generated_at_ms(1_798_234_803_000)
        .build_in_memory(&sk)
        .expect("build");

        let loaded = load_forensic_bundle_bytes_for_analysis(&built.tar_gz_bytes, None)
            .expect("load unsigned");
        let mmd = reconstruct_forensic_timeline(&loaded).render_mermaid();

        assert!(!mmd.contains("<script>"));
        assert!(!mmd.contains("<img"));
        assert!(!mmd.contains(';'));
        // Every non-header line must be either classDef, N<id>["..."], N<id> -->|"..."| N<id>, or class.
        for line in mmd.lines().skip(1) {
            let t = line.trim();
            assert!(
                t.starts_with("classDef ")
                    || t.starts_with("N1[\"")
                    || t.starts_with("N2[\"")
                    || t.starts_with("N1 -->|\"")
                    || t.starts_with("class "),
                "unexpected injected Mermaid line: `{t}`"
            );
        }
    }

    // =========================================================================
    // Test 11: Identical bundle diff reports zero differences
    // =========================================================================
    #[test]
    fn diff_identical_bundles_reports_zero_differences() {
        let sk = test_signing_key(0xb1);
        let vk = sk.verifying_key();
        let built = build_rich_test_bundle(&sk, "bundle-same");
        let loaded =
            load_forensic_bundle_bytes_for_analysis(&built.tar_gz_bytes, Some(&vk)).expect("load");

        let diff = diff_forensic_bundles(&loaded, &loaded);
        assert_eq!(diff.schema, FORENSIC_DIFF_SCHEMA_V1);
        assert!(!diff.has_differences);
        assert!(diff.added_nodes.is_empty());
        assert!(diff.removed_nodes.is_empty());
        assert!(diff.newly_tainted_nodes.is_empty());
        assert!(diff.newly_violated_nodes.is_empty());
        assert!(diff.taint_escalations.is_empty());
        assert!(diff.added_edges.is_empty());
        assert!(diff.removed_edges.is_empty());
        assert!(diff.added_persistence_artifacts.is_empty());
        assert!(diff.removed_persistence_artifacts.is_empty());
        assert!(diff.changed_persistence_artifacts.is_empty());
        assert!(diff.added_fileless_markers.is_empty());
        assert!(diff.removed_fileless_markers.is_empty());
        assert!(diff.added_pids.is_empty());
        assert!(diff.removed_pids.is_empty());
        assert_eq!(diff.blast_radius_delta.total_nodes_delta, 0);
        assert_eq!(diff.blast_radius_delta.total_edges_delta, 0);
        assert_eq!(diff.blast_radius_delta.persistence_findings_delta, 0);

        let text = diff.render_text();
        assert!(text.contains("No differences detected"));

        let json = diff.render_json().expect("render_json");
        let decoded: ForensicBundleDiff = serde_json::from_str(&json).expect("decode diff");
        assert_eq!(decoded, diff);
    }

    // =========================================================================
    // Test 12: Diff detects added/removed nodes & edges across bundles
    // =========================================================================
    #[test]
    fn diff_detects_added_and_removed_nodes_and_edges() {
        let sk = test_signing_key(0xc1);

        let sg_a = make_subgraph(
            vec![
                make_node(
                    1,
                    "PROCESS",
                    "/app/api",
                    0,
                    TAINT_I_SIGNED,
                    false,
                    false,
                    false,
                ),
                make_node(2, "FILE", "/etc/app/old.conf", 0, 0, false, false, false),
            ],
            vec![make_edge(
                1,
                2,
                "OPEN",
                1,
                1_798_234_801_000,
                1_798_234_801_000,
                0,
                TAINT_I_SIGNED,
                false,
            )],
        );
        let sg_b = make_subgraph(
            vec![
                make_node(
                    10,
                    "PROCESS",
                    "/app/api",
                    0,
                    TAINT_I_SIGNED,
                    false,
                    false,
                    false,
                ),
                make_node(
                    20,
                    "MEMFD",
                    "/memfd:shellcode",
                    0,
                    TAINT_I_UNTRUSTED,
                    false,
                    false,
                    false,
                ),
            ],
            vec![make_edge(
                10,
                20,
                "MEMFD",
                2,
                1_798_234_802_000,
                1_798_234_803_000,
                0,
                TAINT_I_UNTRUSTED,
                true,
            )],
        );

        let a_built = ForensicBundleBuilder::new(
            "spiffe://acme/node",
            1_798_234_800_000,
            make_finding(1_798_234_801_000, "A", 0, 0),
            sg_a,
        )
        .with_bundle_id("bundle-a")
        .with_generated_at_ms(1_798_234_805_000)
        .build_in_memory(&sk)
        .expect("build A");

        let b_built = ForensicBundleBuilder::new(
            "spiffe://acme/node",
            1_798_234_800_000,
            make_finding(1_798_234_802_000, "B", 0, TAINT_I_UNTRUSTED),
            sg_b,
        )
        .with_bundle_id("bundle-b")
        .with_generated_at_ms(1_798_234_806_000)
        .build_in_memory(&sk)
        .expect("build B");

        let a = load_forensic_bundle_bytes_for_analysis(&a_built.tar_gz_bytes, None).expect("A");
        let b = load_forensic_bundle_bytes_for_analysis(&b_built.tar_gz_bytes, None).expect("B");
        let diff = diff_forensic_bundles(&a, &b);

        assert!(diff.has_differences);
        // Keyed by (kind, label) - `/app/api` matches despite different node_id (1 vs 10)!
        assert_eq!(diff.added_nodes.len(), 1);
        assert_eq!(diff.added_nodes[0].label, "/memfd:shellcode");
        assert_eq!(diff.removed_nodes.len(), 1);
        assert_eq!(diff.removed_nodes[0].label, "/etc/app/old.conf");

        assert_eq!(diff.added_edges.len(), 1);
        assert_eq!(diff.added_edges[0].src_label, "/app/api");
        assert_eq!(diff.added_edges[0].dst_label, "/memfd:shellcode");
        assert_eq!(diff.added_edges[0].op, "MEMFD");

        assert_eq!(diff.removed_edges.len(), 1);
        assert_eq!(diff.removed_edges[0].dst_label, "/etc/app/old.conf");
        assert_eq!(diff.removed_edges[0].op, "OPEN");

        assert_eq!(diff.newly_tainted_nodes.len(), 1);
        assert_eq!(diff.newly_tainted_nodes[0].label, "/memfd:shellcode");
        assert_eq!(diff.blast_radius_delta.tainted_nodes_delta, 1);

        let text = diff.render_text();
        assert!(text.contains("+ [MEMFD] /memfd:shellcode"));
        assert!(text.contains("- [FILE] /etc/app/old.conf"));
        assert!(text.contains("+ /app/api --[MEMFD (x2)]--> /memfd:shellcode"));
    }

    // =========================================================================
    // Test 13: Diff detects taint and violation escalation on shared nodes
    // =========================================================================
    #[test]
    fn diff_detects_taint_and_violation_escalation() {
        let sk = test_signing_key(0xd1);

        let sg_a = make_subgraph(
            vec![
                make_node(
                    1,
                    "PROCESS",
                    "/app/worker",
                    0,
                    TAINT_I_SIGNED,
                    false,
                    false,
                    false,
                ),
                make_node(
                    2,
                    "PROCESS",
                    "/app/proxy",
                    0,
                    TAINT_I_UNTRUSTED,
                    true,
                    false,
                    false,
                ),
            ],
            Vec::new(),
        );
        let sg_b = make_subgraph(
            vec![
                make_node(
                    1,
                    "PROCESS",
                    "/app/worker",
                    0,
                    TAINT_I_UNTRUSTED,
                    true,
                    false,
                    false,
                ),
                make_node(
                    2,
                    "PROCESS",
                    "/app/proxy",
                    TAINT_C_KMS_KEYS,
                    TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
                    true,
                    false,
                    false,
                ),
            ],
            Vec::new(),
        );

        let a_built = ForensicBundleBuilder::new(
            "spiffe://acme/node",
            1_798_234_800_000,
            make_finding(1_798_234_801_000, "Before escalation", 0, TAINT_I_UNTRUSTED),
            sg_a,
        )
        .with_generated_at_ms(1_798_234_805_000)
        .build_in_memory(&sk)
        .expect("build A");
        let b_built = ForensicBundleBuilder::new(
            "spiffe://acme/node",
            1_798_234_800_000,
            make_finding(
                1_798_234_802_000,
                "After escalation",
                TAINT_C_KMS_KEYS,
                TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
            ),
            sg_b,
        )
        .with_generated_at_ms(1_798_234_806_000)
        .build_in_memory(&sk)
        .expect("build B");

        let a = load_forensic_bundle_bytes_for_analysis(&a_built.tar_gz_bytes, None).expect("A");
        let b = load_forensic_bundle_bytes_for_analysis(&b_built.tar_gz_bytes, None).expect("B");
        let diff = diff_forensic_bundles(&a, &b);

        assert!(diff.has_differences);
        assert!(diff.added_nodes.is_empty());
        assert!(diff.removed_nodes.is_empty());
        assert_eq!(diff.taint_escalations.len(), 2);

        let proxy_esc = diff
            .taint_escalations
            .iter()
            .find(|e| e.label == "/app/proxy")
            .expect("proxy escalation");
        assert!(!proxy_esc.newly_tainted);
        assert!(proxy_esc.newly_violated);
        assert_eq!(proxy_esc.before_taint_c, 0);
        assert_eq!(proxy_esc.after_taint_c, TAINT_C_KMS_KEYS);

        let worker_esc = diff
            .taint_escalations
            .iter()
            .find(|e| e.label == "/app/worker")
            .expect("worker escalation");
        assert!(worker_esc.newly_tainted);
        assert!(!worker_esc.newly_violated);

        assert_eq!(diff.newly_tainted_nodes.len(), 1);
        assert_eq!(diff.newly_tainted_nodes[0].label, "/app/worker");
        assert_eq!(diff.newly_violated_nodes.len(), 1);
        assert_eq!(diff.newly_violated_nodes[0].label, "/app/proxy");
        assert_eq!(diff.blast_radius_delta.tainted_nodes_delta, 1);
        assert_eq!(diff.blast_radius_delta.violation_nodes_delta, 1);

        let text = diff.render_text();
        assert!(text.contains("Taint Escalations"));
        assert!(text.contains("/app/proxy"));
        assert!(text.contains("/app/worker"));
    }

    // =========================================================================
    // Test 14: Diff detects persistence additions, removals, and SHA-256 content changes
    // =========================================================================
    #[test]
    fn diff_detects_persistence_sha256_changes_additions_and_removals() {
        let sk = test_signing_key(0xe1);
        let rep_a = make_persistence_report(
            1_798_234_801_000,
            &[
                (
                    "/etc/crontab",
                    PersistenceVectorKind::Cron,
                    b"v1 cron payload",
                ),
                (
                    "/etc/cron.d/old_job",
                    PersistenceVectorKind::Cron,
                    b"old job",
                ),
            ],
        );
        let rep_b = make_persistence_report(
            1_798_234_802_000,
            &[
                (
                    "/etc/crontab",
                    PersistenceVectorKind::Cron,
                    b"v2 modified backdoor cron payload",
                ),
                (
                    "/etc/ld.so.preload",
                    PersistenceVectorKind::LdSoPreload,
                    b"/tmp/libevil.so\n",
                ),
            ],
        );

        let a_built = ForensicBundleBuilder::new(
            "spiffe://acme/node",
            1_798_234_800_000,
            make_finding(1_798_234_801_000, "Pers A", 0, 0),
            make_subgraph(Vec::new(), Vec::new()),
        )
        .with_generated_at_ms(1_798_234_805_000)
        .with_persistence_report(rep_a, None)
        .build_in_memory(&sk)
        .expect("build A");

        let b_built = ForensicBundleBuilder::new(
            "spiffe://acme/node",
            1_798_234_800_000,
            make_finding(1_798_234_802_000, "Pers B", 0, 0),
            make_subgraph(Vec::new(), Vec::new()),
        )
        .with_generated_at_ms(1_798_234_806_000)
        .with_persistence_report(rep_b, None)
        .build_in_memory(&sk)
        .expect("build B");

        let a = load_forensic_bundle_bytes_for_analysis(&a_built.tar_gz_bytes, None).expect("A");
        let b = load_forensic_bundle_bytes_for_analysis(&b_built.tar_gz_bytes, None).expect("B");
        let diff = diff_forensic_bundles(&a, &b);

        assert!(diff.has_differences);
        assert_eq!(diff.added_persistence_artifacts.len(), 1);
        assert_eq!(
            diff.added_persistence_artifacts[0].path_or_id,
            "/etc/ld.so.preload"
        );
        assert_eq!(diff.removed_persistence_artifacts.len(), 1);
        assert_eq!(
            diff.removed_persistence_artifacts[0].path_or_id,
            "/etc/cron.d/old_job"
        );
        assert_eq!(diff.changed_persistence_artifacts.len(), 1);
        let changed = &diff.changed_persistence_artifacts[0];
        assert_eq!(changed.path_or_id, "/etc/crontab");
        assert_eq!(changed.before_sha256, sha256_digest_str(b"v1 cron payload"));
        assert_eq!(
            changed.after_sha256,
            sha256_digest_str(b"v2 modified backdoor cron payload")
        );

        let text = diff.render_text();
        assert!(text.contains("Persistence Artifacts"));
        assert!(text.contains("/etc/ld.so.preload"));
        assert!(text.contains("/etc/cron.d/old_job"));
        assert!(text.contains("~ [CRON_ENTRY] /etc/crontab"));
    }

    // =========================================================================
    // Test 15: Diff detects fileless markers and captured PID additions/removals
    // =========================================================================
    #[test]
    fn diff_detects_fileless_markers_and_captured_pids() {
        let sk = test_signing_key(0xf1);

        let m_old = FilelessExecutionMarker {
            kind: FilelessMarkerKind::AnonymousExecRegion,
            severity: OcsfSeverityId::High,
            source: "maps".to_owned(),
            target: "0x7f1000-0x7f2000".to_owned(),
            perms: Some("r-xp".to_owned()),
            size_bytes: Some(4096),
            blake3: None,
            sha256: None,
        };
        let m_new = FilelessExecutionMarker {
            kind: FilelessMarkerKind::MemfdExecution,
            severity: OcsfSeverityId::Critical,
            source: "exe".to_owned(),
            target: "/memfd:implant (deleted)".to_owned(),
            perms: None,
            size_bytes: Some(8192),
            blake3: Some(blake3_digest_str(b"implant")),
            sha256: Some(sha256_digest_str(b"implant")),
        };

        let a_built = ForensicBundleBuilder::new(
            "spiffe://acme/node",
            1_798_234_800_000,
            make_finding(1_798_234_801_000, "PID A", 0, 0),
            make_subgraph(Vec::new(), Vec::new()),
        )
        .with_generated_at_ms(1_798_234_805_000)
        .add_process_snapshot(make_proc_snapshot(
            1001,
            1_798_234_801_000,
            "/app/worker",
            vec![m_old.clone()],
        ))
        .add_process_snapshot(make_proc_snapshot(
            1002,
            1_798_234_801_000,
            "/app/helper",
            Vec::new(),
        ))
        .build_in_memory(&sk)
        .expect("build A");

        let b_built = ForensicBundleBuilder::new(
            "spiffe://acme/node",
            1_798_234_800_000,
            make_finding(1_798_234_802_000, "PID B", 0, 0),
            make_subgraph(Vec::new(), Vec::new()),
        )
        .with_generated_at_ms(1_798_234_806_000)
        .add_process_snapshot(make_proc_snapshot(
            1001,
            1_798_234_802_000,
            "/app/worker",
            Vec::new(),
        ))
        .add_process_snapshot(make_proc_snapshot(
            2002,
            1_798_234_802_000,
            "/memfd:implant (deleted)",
            vec![m_new.clone()],
        ))
        .build_in_memory(&sk)
        .expect("build B");

        let a = load_forensic_bundle_bytes_for_analysis(&a_built.tar_gz_bytes, None).expect("A");
        let b = load_forensic_bundle_bytes_for_analysis(&b_built.tar_gz_bytes, None).expect("B");
        let diff = diff_forensic_bundles(&a, &b);

        assert!(diff.has_differences);
        assert_eq!(diff.added_pids, vec![2002]);
        assert_eq!(diff.removed_pids, vec![1002]);
        assert_eq!(diff.added_fileless_markers.len(), 1);
        assert_eq!(diff.added_fileless_markers[0].pid, 2002);
        assert_eq!(
            diff.added_fileless_markers[0].kind,
            FilelessMarkerKind::MemfdExecution
        );
        assert_eq!(diff.removed_fileless_markers.len(), 1);
        assert_eq!(diff.removed_fileless_markers[0].pid, 1001);
        assert_eq!(
            diff.removed_fileless_markers[0].kind,
            FilelessMarkerKind::AnonymousExecRegion
        );
        assert_eq!(diff.blast_radius_delta.fileless_markers_delta, 0);

        let text = diff.render_text();
        assert!(text.contains("Fileless Markers"));
        assert!(text.contains("pid:2002 [MEMFD_EXECUTION]"));
        assert!(text.contains("pid:1001 [ANONYMOUS_EXEC_REGION]"));
        assert!(text.contains("Captured PIDs"));
        assert!(text.contains("[2002]"));
        assert!(text.contains("[1002]"));
    }

    // =========================================================================
    // Test 16: Snapshot directory post-capture tamper rejected in unsigned mode
    // =========================================================================
    #[test]
    fn load_snapshot_dir_unsigned_rejects_post_capture_tamper() {
        let sk = test_signing_key(0x66);
        let dir = TempDir::new().expect("tempdir");
        let snap_dir = dir.path().join("tampered_snap");

        ForensicBundleBuilder::new(
            "spiffe://acme/node",
            1_798_234_800_000,
            make_finding(1_798_234_801_000, "Dir tamper", 0, 0),
            make_subgraph(Vec::new(), Vec::new()),
        )
        .with_generated_at_ms(1_798_234_805_000)
        .write_snapshot_dir_atomic(&snap_dir, &sk)
        .expect("write snap");

        // Make `causal_subgraph.json` writable and mutate one byte.
        let target: &Path = &snap_dir.join(ARCHIVE_PATH_CAUSAL_SUBGRAPH);
        let mut perms = fs::metadata(target).expect("meta").permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        fs::set_permissions(target, perms).expect("chmod");
        let mut bytes = fs::read(target).expect("read");
        bytes.push(b' ');
        fs::write(target, bytes).expect("tamper write");

        let err = load_forensic_bundle_for_analysis(&snap_dir, None).unwrap_err();
        assert!(
            matches!(
                err,
                ForensicsError::EntrySizeMismatch { .. }
                    | ForensicsError::EntryDigestMismatch { .. }
            ),
            "expected size or digest mismatch on tampered snapshot dir, got {err:?}"
        );
    }

    // =========================================================================
    // Test 17: Proptest asserting `sanitize_mermaid_label` never emits forbidden chars
    // =========================================================================
    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 128,
            failure_persistence: None,
            ..proptest::prelude::ProptestConfig::default()
        })]

        #[test]
        fn proptest_sanitize_mermaid_label_never_emits_forbidden_chars_or_controls(
            raw in ".*",
        ) {
            let clean = sanitize_mermaid_label(&raw);
            proptest::prop_assert!(!clean.is_empty());
            proptest::prop_assert!(clean.chars().count() <= MAX_MERMAID_LABEL_CHARS);
            for ch in clean.chars() {
                proptest::prop_assert!(!ch.is_control(), "control char leaked: {ch:?}");
                proptest::prop_assert!(!is_bidi_control(ch), "bidi char leaked: {ch:?}");
                proptest::prop_assert!(
                    !matches!(ch, '"' | '`' | '<' | '>' | ';' | '[' | ']' | '{' | '}' | '|' | '\\'),
                    "forbidden Mermaid syntax char leaked: {ch:?}"
                );
            }
        }
    }

    // =========================================================================
    // Test 18: FIFO non-blocking rejection & pre-read archive size bound
    // =========================================================================
    #[cfg(unix)]
    #[test]
    fn forensics_bundle_loaders_reject_fifo_without_blocking_and_enforce_size_limit() {
        use std::process::Command;

        let tmp = TempDir::new().expect("tempdir");
        let fifo = tmp.path().join("hang.tar.gz");
        let status = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("spawn mkfifo");
        assert!(status.success(), "mkfifo failed");

        let vk = SigningKey::from_bytes(&[0x44; 32]).verifying_key();
        let extract_dir = tmp.path().join("extract");

        assert!(matches!(
            load_forensic_bundle_for_analysis(&fifo, None),
            Err(ForensicsError::IntegrityViolation(_))
        ));
        assert!(matches!(
            load_forensic_bundle_for_analysis(&fifo, Some(&vk)),
            Err(ForensicsError::IntegrityViolation(_))
        ));
        assert!(matches!(
            verify_forensic_bundle(&fifo, &vk),
            Err(ForensicsError::IntegrityViolation(_))
        ));
        assert!(matches!(
            crate::extract_and_verify_forensic_bundle(&fifo, &extract_dir, &vk),
            Err(ForensicsError::IntegrityViolation(_))
        ));

        // Bounded archive reader enforces strict byte cap before reading full file into memory.
        let oversized = tmp.path().join("oversized.tar.gz");
        fs::write(&oversized, vec![0u8; 256]).expect("write oversized");
        let err = crate::bundle::read_regular_archive_bounded(&oversized, 64)
            .expect_err("must reject > limit");
        assert!(matches!(
            err,
            ForensicsError::SizeLimitExceeded {
                actual: 256,
                limit: 64
            }
        ));
    }
}
