//! Post-compromise persistence mechanism hunter & baseline manifest differ.
//!
//! Closes the `SecRespond` **0/23** frontier-LLM persistence blindness gap by deterministically
//! auditing every Linux persistence surface (on real `/` or a configurable rootfs `root: &Path`):
//! - Cron jobs: `/etc/crontab`, `/etc/cron.d/*`, `/etc/cron.{hourly,daily,weekly,monthly}/*`,
//!   `/var/spool/cron/**`
//! - Systemd units, drop-ins & generators: `/etc/systemd/system/**`,
//!   `/etc/systemd/system-generators/*`, `/usr/lib/systemd/system-generators/*`,
//!   `/root/.config/systemd/user/**`, `/home/*/.config/systemd/user/**`
//! - Shell rc/profile hijacks: `/etc/profile`, `/etc/profile.d/*`, `/etc/bash.bashrc`,
//!   `/etc/bashrc`, `/etc/zshrc`, `/root/.{bashrc,profile,bash_profile,zshrc}`,
//!   `/home/*/.{bashrc,profile,bash_profile,zshrc}`
//! - SSH `authorized_keys` injections: `/root/.ssh/authorized_keys*`,
//!   `/home/*/.ssh/authorized_keys*`, `/etc/ssh/authorized_keys*`
//! - Dynamic linker hijack: `/etc/ld.so.preload`
//! - Suspicious pinned eBPF objects: `/sys/fs/bpf/**`
//! - Optional OverlayFS Copy-on-Write (`upperdir`) container diff scanning.
//!
//! Compares scanned state against an optional [`PersistenceBaseline`] manifest, emitting
//! BLAKE3 + SHA-256 hashes, timestamps, permissions, and deterministic suspicious content indicators.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

use bulkhead_protocol::{
    blake3_digest_str, canonicalize_jcs, OcsfSeverityId, PersistenceArtifactKind,
    PersistenceArtifactRecord,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use walkdir::WalkDir;

use crate::error::ForensicsError;
use crate::proc_inspector::now_unix_ms;

/// Default maximum size (in bytes) read per persistence file (1 MiB).
pub const DEFAULT_MAX_PERSISTENCE_FILE_BYTES: usize = 1024 * 1024;
/// Default maximum directory traversal depth inside persistence subtrees.
pub const DEFAULT_MAX_SCAN_DEPTH: usize = 6;
/// Default maximum number of persistence files scanned per pass.
pub const DEFAULT_MAX_FILES_SCANNED: usize = 10_000;
/// Maximum UTF-8 preview snippet stored per artifact.
const MAX_PREVIEW_BYTES: usize = 512;

/// Configuration bounds for [`PersistenceHunter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistenceHunterConfig {
    /// Root filesystem directory to scan (`"/"` on live host, or synthetic rootfs path).
    pub root: PathBuf,
    /// Maximum file bytes hashed/inspected per persistence file.
    pub max_file_bytes: usize,
    /// Maximum walk depth beneath scanned persistence directories.
    pub max_scan_depth: usize,
    /// Hard ceiling on total files inspected per scan.
    pub max_files_scanned: usize,
}

impl Default for PersistenceHunterConfig {
    fn default() -> Self {
        Self {
            root: PathBuf::from("/"),
            max_file_bytes: DEFAULT_MAX_PERSISTENCE_FILE_BYTES,
            max_scan_depth: DEFAULT_MAX_SCAN_DEPTH,
            max_files_scanned: DEFAULT_MAX_FILES_SCANNED,
        }
    }
}

/// Specific post-compromise Linux persistence surface audited by [`PersistenceHunter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PersistenceVectorKind {
    /// Cron tables and scheduled job scripts (`/etc/crontab`, `/etc/cron.d/*`, `/var/spool/cron/**`).
    Cron,
    /// Systemd unit files and `*.d/*.conf` drop-ins.
    SystemdUnit,
    /// Systemd generators (`/etc/systemd/system-generators/*`).
    SystemdGenerator,
    /// Shell profile and rc scripts (`/etc/profile.d/*`, `.bashrc`, `.profile`, `.zshrc`).
    ShellProfile,
    /// SSH `authorized_keys` files.
    SshAuthorizedKeys,
    /// `/etc/ld.so.preload` dynamic linker preload table.
    LdSoPreload,
    /// Pinned eBPF program/link/map object under `/sys/fs/bpf/**`.
    BpfPin,
    /// Container OverlayFS Copy-on-Write upperdir diff file.
    CowOverlayUpperdir,
}

impl PersistenceVectorKind {
    /// Map this granular vector category to the canonical `bulkhead-protocol` [`PersistenceArtifactKind`].
    #[must_use]
    pub const fn to_protocol_kind(self) -> PersistenceArtifactKind {
        match self {
            Self::Cron => PersistenceArtifactKind::CronEntry,
            Self::SystemdUnit | Self::SystemdGenerator => PersistenceArtifactKind::SystemdUnit,
            Self::LdSoPreload => PersistenceArtifactKind::LdSoPreload,
            Self::SshAuthorizedKeys => PersistenceArtifactKind::SshAuthorizedKeys,
            Self::BpfPin => PersistenceArtifactKind::LoadedBpfProg,
            Self::ShellProfile | Self::CowOverlayUpperdir => {
                PersistenceArtifactKind::CowOverlayDiff
            }
        }
    }
}

/// Deterministic content or permission indicator flagged on a persistence file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SuspiciousIndicatorKind {
    /// Active preload entry in `/etc/ld.so.preload` or `LD_PRELOAD=`/`LD_LIBRARY_PATH=` injection.
    DynamicLinkerHijack,
    /// Pipe-to-shell download or reverse shell invocation (`curl|sh`, `/dev/tcp/`, `nc -e`, `bash -i`).
    ReverseShellOrPipeExec,
    /// Obfuscated/encoded inline command execution (`base64 -d`, `eval $(`, `python -c`).
    EncodedPayloadExecution,
    /// Execution or library load referencing volatile paths (`/tmp/`, `/var/tmp/`, `/dev/shm/`, `memfd:`).
    VolatilePathExecution,
    /// SSH `authorized_keys` forced command (`command=`) or newly injected key material.
    SshKeyInjection,
    /// Systemd drop-in (`*.d/*.conf`) or generator overriding `ExecStart*` or `Environment`.
    SystemdExecOverride,
    /// Pinned eBPF object present in `/sys/fs/bpf/**`.
    PinnedBpfObject,
    /// World-writable permissions (`o+w`) on a persistence file.
    WorldWritablePermissions,
    /// Setuid or setgid bit set (`0o6000`).
    SuidOrSgidBit,
    /// Symlink inside persistence directory pointing to an external or volatile target.
    SuspiciousSymlinkTarget,
}

/// Structured suspicious content/permission indicator attached to a scanned persistence artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspiciousIndicator {
    /// Indicator category.
    pub kind: SuspiciousIndicatorKind,
    /// Short deterministic explanation of what matched.
    pub detail: String,
}

/// Metadata, digests, and indicators for one scanned persistence artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceArtifact {
    /// Persistence surface category.
    pub vector: PersistenceVectorKind,
    /// Canonical root-relative POSIX path (always starting with `/`, e.g. `/etc/ld.so.preload`).
    pub relative_path: String,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of file content (or metadata fallback for bpffs/symlinks).
    pub blake3: String,
    /// Canonical `"sha256:<64-lowercase-hex>"` digest of file content (or metadata fallback).
    pub sha256: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Raw POSIX mode bits (`st_mode & 0o7777`).
    pub mode_bits: u32,
    /// Formatted octal mode string (e.g. `"0644"`).
    pub mode_octal: String,
    /// Last modification time in Unix milliseconds (if available from filesystem).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_at_ms: Option<u64>,
    /// True if file bytes were read directly; false for symlinks or unreadable bpffs pseudo-nodes.
    pub content_readable: bool,
    /// If the artifact is a symlink, its raw link target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
    /// Deterministic suspicious content/permission indicators detected on this artifact.
    #[serde(default)]
    pub suspicious_indicators: Vec<SuspiciousIndicator>,
    /// Bounded UTF-8 preview snippet (max 512 bytes) for triage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_snippet: Option<String>,
    /// Scan capture timestamp (Unix ms).
    pub captured_at_ms: u64,
}

impl PersistenceArtifact {
    /// Convert this scanned artifact into a canonical `bulkhead-protocol` [`PersistenceArtifactRecord`].
    #[must_use]
    pub fn to_protocol_record(&self) -> PersistenceArtifactRecord {
        PersistenceArtifactRecord {
            kind: self.vector.to_protocol_kind(),
            path_or_id: self.relative_path.clone(),
            sha256: self.sha256.clone(),
            size_bytes: self.size_bytes,
            captured_at_ms: self.captured_at_ms,
        }
    }
}

/// Entry stored inside a clean [`PersistenceBaseline`] manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    /// Persistence surface category.
    pub vector: PersistenceVectorKind,
    /// Canonical `"blake3:<64-hex>"` digest at baseline capture time.
    pub blake3: String,
    /// Canonical `"sha256:<64-hex>"` digest at baseline capture time.
    pub sha256: String,
    /// Byte length at baseline time.
    pub size_bytes: u64,
    /// POSIX mode bits (`st_mode & 0o7777`).
    pub mode_bits: u32,
    /// Optional modification timestamp (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_at_ms: Option<u64>,
}

/// Portable, deterministic baseline manifest over clean persistence files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceBaseline {
    /// Schema identifier (`"bulkhead.persistence.baseline/v1"`).
    pub schema: String,
    /// Creation timestamp (Unix ms).
    pub created_at_ms: u64,
    /// Map of canonical root-relative path (`/etc/...`) -> baseline digest & metadata.
    pub entries: BTreeMap<String, BaselineEntry>,
    /// Canonical `"blake3:<64-hex>"` digest over `JCS(entries)`.
    pub baseline_digest: String,
}

/// Schema version string for [`PersistenceBaseline`].
pub const PERSISTENCE_BASELINE_SCHEMA_V1: &str = "bulkhead.persistence.baseline/v1";

impl PersistenceBaseline {
    /// Build a baseline manifest from a slice of scanned [`PersistenceArtifact`]s.
    pub fn from_artifacts(
        artifacts: &[PersistenceArtifact],
        created_at_ms: u64,
    ) -> Result<Self, ForensicsError> {
        let mut entries = BTreeMap::new();
        for art in artifacts {
            entries.insert(
                art.relative_path.clone(),
                BaselineEntry {
                    vector: art.vector,
                    blake3: art.blake3.clone(),
                    sha256: art.sha256.clone(),
                    size_bytes: art.size_bytes,
                    mode_bits: art.mode_bits,
                    modified_at_ms: art.modified_at_ms,
                },
            );
        }
        let entries_jcs = canonicalize_jcs(&entries)?;
        let baseline_digest = blake3_digest_str(entries_jcs.as_bytes());
        Ok(Self {
            schema: PERSISTENCE_BASELINE_SCHEMA_V1.to_owned(),
            created_at_ms,
            entries,
            baseline_digest,
        })
    }
}

/// Kind of persistence drift or suspicious state detected during a hunt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PersistenceChangeKind {
    /// Newly dropped persistence artifact absent from baseline.
    Added,
    /// Existing persistence artifact whose BLAKE3 content digest changed.
    Modified,
    /// Existing persistence artifact whose POSIX permission bits changed.
    PermissionsChanged,
    /// Baseline persistence artifact was deleted.
    Removed,
    /// No baseline provided, but artifact carries high-signal suspicious indicators.
    SuspiciousNoBaseline,
}

/// Actionable persistence finding produced by [`PersistenceHunter::hunt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceFinding {
    /// Drift classification against baseline (or baseline-less suspicious hit).
    pub change: PersistenceChangeKind,
    /// OCSF severity rating.
    pub severity: OcsfSeverityId,
    /// Persistence surface vector.
    pub vector: PersistenceVectorKind,
    /// Canonical root-relative path.
    pub relative_path: String,
    /// Current scanned artifact (present for all change kinds except `Removed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<PersistenceArtifact>,
    /// Previous baseline entry (present for `Modified`, `PermissionsChanged`, `Removed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_entry: Option<BaselineEntry>,
    /// Human-readable summary of the finding.
    pub summary: String,
}

/// Complete report returned by [`PersistenceHunter::hunt`] or [`PersistenceHunter::scan_cow_upperdir`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceScanReport {
    /// Scan timestamp (Unix ms).
    pub scanned_at_ms: u64,
    /// Root path that was audited.
    pub root_path: String,
    /// Whether a baseline manifest was supplied for diffing.
    pub baseline_used: bool,
    /// Optional digest of the baseline manifest used for diffing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_digest: Option<String>,
    /// All persistence artifacts discovered (sorted deterministically by `relative_path`).
    pub artifacts: Vec<PersistenceArtifact>,
    /// Drift and suspicious persistence findings.
    pub findings: Vec<PersistenceFinding>,
    /// Non-fatal scan warnings (e.g. unreadable directories or scan ceiling hit).
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl PersistenceScanReport {
    /// Return all newly added persistence paths.
    #[must_use]
    pub fn added_paths(&self) -> Vec<&str> {
        self.findings
            .iter()
            .filter(|f| f.change == PersistenceChangeKind::Added)
            .map(|f| f.relative_path.as_str())
            .collect()
    }

    /// Return all content-modified persistence paths.
    #[must_use]
    pub fn modified_paths(&self) -> Vec<&str> {
        self.findings
            .iter()
            .filter(|f| f.change == PersistenceChangeKind::Modified)
            .map(|f| f.relative_path.as_str())
            .collect()
    }

    /// Return all findings belonging to a specific persistence vector.
    #[must_use]
    pub fn findings_for_vector(&self, vector: PersistenceVectorKind) -> Vec<&PersistenceFinding> {
        self.findings
            .iter()
            .filter(|f| f.vector == vector)
            .collect()
    }

    /// Convert all findings with live artifacts into canonical `bulkhead-protocol`
    /// [`PersistenceArtifactRecord`] entries for `EuCraIncidentBundleV1`.
    #[must_use]
    pub fn to_protocol_records(&self) -> Vec<PersistenceArtifactRecord> {
        self.findings
            .iter()
            .filter_map(|f| {
                f.artifact
                    .as_ref()
                    .map(PersistenceArtifact::to_protocol_record)
            })
            .collect()
    }
}

/// Deterministic post-compromise persistence hunter supporting both live rootfs and hermetic fixtures.
#[derive(Debug, Clone)]
pub struct PersistenceHunter {
    config: PersistenceHunterConfig,
}

impl Default for PersistenceHunter {
    fn default() -> Self {
        Self::live()
    }
}

impl PersistenceHunter {
    /// Construct a hunter scanning the live host root filesystem (`/`).
    #[must_use]
    pub fn live() -> Self {
        Self {
            config: PersistenceHunterConfig::default(),
        }
    }

    /// Construct a hunter scanning a configurable rootfs directory (for containers or hermetic tests).
    #[must_use]
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self {
            config: PersistenceHunterConfig {
                root: root.into(),
                ..PersistenceHunterConfig::default()
            },
        }
    }

    /// Construct a hunter with explicit configuration bounds.
    #[must_use]
    pub fn with_config(config: PersistenceHunterConfig) -> Self {
        Self { config }
    }

    /// Borrow the active hunter configuration.
    #[must_use]
    pub fn config(&self) -> &PersistenceHunterConfig {
        &self.config
    }

    /// Scan all configured persistence surfaces and snapshot a clean [`PersistenceBaseline`].
    pub fn capture_baseline(&self) -> Result<PersistenceBaseline, ForensicsError> {
        let now = now_unix_ms();
        let mut warnings = Vec::new();
        let artifacts = self.scan_all_surfaces(now, &mut warnings);
        PersistenceBaseline::from_artifacts(&artifacts, now)
    }

    /// Hunt all persistence surfaces on `self.config.root`, optionally diffing against `baseline`.
    pub fn hunt(
        &self,
        baseline: Option<&PersistenceBaseline>,
    ) -> Result<PersistenceScanReport, ForensicsError> {
        let scanned_at_ms = now_unix_ms();
        let mut warnings = Vec::new();
        let artifacts = self.scan_all_surfaces(scanned_at_ms, &mut warnings);
        let findings = diff_against_baseline(&artifacts, baseline);

        Ok(PersistenceScanReport {
            scanned_at_ms,
            root_path: self.config.root.display().to_string(),
            baseline_used: baseline.is_some(),
            baseline_digest: baseline.map(|b| b.baseline_digest.clone()),
            artifacts,
            findings,
            warnings,
        })
    }

    /// Scan an OverlayFS Copy-on-Write `upperdir` (container pre-prune diff) for newly written
    /// or modified files, mapping persistence paths to their specific vectors and all other
    /// modified container files to [`PersistenceVectorKind::CowOverlayUpperdir`].
    pub fn scan_cow_upperdir(
        &self,
        upperdir: &Path,
        baseline: Option<&PersistenceBaseline>,
    ) -> Result<PersistenceScanReport, ForensicsError> {
        let scanned_at_ms = now_unix_ms();
        let mut warnings = Vec::new();
        let mut by_path: BTreeMap<String, PersistenceArtifact> = BTreeMap::new();

        if upperdir.is_dir() {
            let walker = WalkDir::new(upperdir)
                .follow_links(false)
                .max_depth(self.config.max_scan_depth);

            for entry_res in walker {
                if by_path.len() >= self.config.max_files_scanned {
                    warnings.push(format!(
                        "upperdir scan hit file limit ({})",
                        self.config.max_files_scanned
                    ));
                    break;
                }
                let entry = match entry_res {
                    Ok(e) => e,
                    Err(err) => {
                        warnings.push(format!("walkdir error under upperdir: {err}"));
                        continue;
                    }
                };
                if entry.file_type().is_dir() {
                    continue;
                }
                let Ok(rel) = entry.path().strip_prefix(upperdir) else {
                    continue;
                };
                let canonical_rel = format!("/{}", normalize_rel_path(rel));
                let vector = infer_vector_from_path(&canonical_rel)
                    .unwrap_or(PersistenceVectorKind::CowOverlayUpperdir);
                if let Some(art) = self.inspect_single_path(
                    entry.path(),
                    &canonical_rel,
                    vector,
                    scanned_at_ms,
                    &mut warnings,
                ) {
                    by_path.insert(canonical_rel, art);
                }
            }
        } else {
            warnings.push(format!(
                "upperdir `{}` does not exist or is not a directory",
                upperdir.display()
            ));
        }

        let artifacts: Vec<PersistenceArtifact> = by_path.into_values().collect();
        let findings = diff_against_baseline(&artifacts, baseline);

        Ok(PersistenceScanReport {
            scanned_at_ms,
            root_path: upperdir.display().to_string(),
            baseline_used: baseline.is_some(),
            baseline_digest: baseline.map(|b| b.baseline_digest.clone()),
            artifacts,
            findings,
            warnings,
        })
    }

    fn scan_all_surfaces(
        &self,
        captured_at_ms: u64,
        warnings: &mut Vec<String>,
    ) -> Vec<PersistenceArtifact> {
        let mut by_path: BTreeMap<String, PersistenceArtifact> = BTreeMap::new();
        let canon_root = fs::canonicalize(&self.config.root).ok();

        // 1. Single-file persistence targets
        let single_files: &[(&str, PersistenceVectorKind)] = &[
            ("etc/crontab", PersistenceVectorKind::Cron),
            ("etc/ld.so.preload", PersistenceVectorKind::LdSoPreload),
            ("etc/profile", PersistenceVectorKind::ShellProfile),
            ("etc/bash.bashrc", PersistenceVectorKind::ShellProfile),
            ("etc/bashrc", PersistenceVectorKind::ShellProfile),
            ("etc/zshrc", PersistenceVectorKind::ShellProfile),
            (
                "etc/ssh/authorized_keys",
                PersistenceVectorKind::SshAuthorizedKeys,
            ),
            ("root/.bashrc", PersistenceVectorKind::ShellProfile),
            ("root/.profile", PersistenceVectorKind::ShellProfile),
            ("root/.bash_profile", PersistenceVectorKind::ShellProfile),
            ("root/.zshrc", PersistenceVectorKind::ShellProfile),
            (
                "root/.ssh/authorized_keys",
                PersistenceVectorKind::SshAuthorizedKeys,
            ),
            (
                "root/.ssh/authorized_keys2",
                PersistenceVectorKind::SshAuthorizedKeys,
            ),
        ];

        for &(rel, vector) in single_files {
            if by_path.len() >= self.config.max_files_scanned {
                break;
            }
            let full = self.config.root.join(rel);
            if !parent_is_confined(canon_root.as_deref(), &full, rel, warnings) {
                continue;
            }
            if fs::symlink_metadata(&full).is_ok() {
                let canonical_rel = format!("/{rel}");
                if let Some(art) = self.inspect_single_path(
                    &full,
                    &canonical_rel,
                    vector,
                    captured_at_ms,
                    warnings,
                ) {
                    by_path.insert(canonical_rel, art);
                }
            }
        }

        // 2. Directory trees for system-wide persistence surfaces
        let dir_trees: &[(&str, PersistenceVectorKind)] = &[
            ("etc/cron.d", PersistenceVectorKind::Cron),
            ("etc/cron.hourly", PersistenceVectorKind::Cron),
            ("etc/cron.daily", PersistenceVectorKind::Cron),
            ("etc/cron.weekly", PersistenceVectorKind::Cron),
            ("etc/cron.monthly", PersistenceVectorKind::Cron),
            ("var/spool/cron", PersistenceVectorKind::Cron),
            ("etc/systemd/system", PersistenceVectorKind::SystemdUnit),
            (
                "etc/systemd/system-generators",
                PersistenceVectorKind::SystemdGenerator,
            ),
            (
                "usr/lib/systemd/system-generators",
                PersistenceVectorKind::SystemdGenerator,
            ),
            (
                "lib/systemd/system-generators",
                PersistenceVectorKind::SystemdGenerator,
            ),
            (
                "root/.config/systemd/user",
                PersistenceVectorKind::SystemdUnit,
            ),
            ("etc/profile.d", PersistenceVectorKind::ShellProfile),
            ("sys/fs/bpf", PersistenceVectorKind::BpfPin),
        ];

        for &(rel_dir, vector) in dir_trees {
            self.scan_directory_tree(
                rel_dir,
                vector,
                canon_root.as_deref(),
                captured_at_ms,
                &mut by_path,
                warnings,
            );
        }

        // 3. Per-user home directories (`/home/<user>/...`)
        let home_root = self.config.root.join("home");
        if fs::symlink_metadata(&home_root).is_ok()
            && is_confined_dir(canon_root.as_deref(), &home_root, "/home", warnings)
        {
            match fs::read_dir(&home_root) {
                Ok(read_dir) => {
                    let mut user_dirs: Vec<String> = read_dir
                        .filter_map(Result::ok)
                        .filter(|e| e.file_type().is_ok_and(|ft| ft.is_dir()))
                        .filter_map(|e| e.file_name().to_str().map(ToOwned::to_owned))
                        .collect();
                    user_dirs.sort();

                    for user in user_dirs {
                        let user_files: &[(&str, PersistenceVectorKind)] = &[
                            (".bashrc", PersistenceVectorKind::ShellProfile),
                            (".profile", PersistenceVectorKind::ShellProfile),
                            (".bash_profile", PersistenceVectorKind::ShellProfile),
                            (".zshrc", PersistenceVectorKind::ShellProfile),
                            (
                                ".ssh/authorized_keys",
                                PersistenceVectorKind::SshAuthorizedKeys,
                            ),
                            (
                                ".ssh/authorized_keys2",
                                PersistenceVectorKind::SshAuthorizedKeys,
                            ),
                        ];
                        for &(sub, vector) in user_files {
                            if by_path.len() >= self.config.max_files_scanned {
                                break;
                            }
                            let rel = format!("home/{user}/{sub}");
                            let full = self.config.root.join(&rel);
                            if !parent_is_confined(canon_root.as_deref(), &full, &rel, warnings) {
                                continue;
                            }
                            if fs::symlink_metadata(&full).is_ok() {
                                let canonical_rel = format!("/{rel}");
                                if let Some(art) = self.inspect_single_path(
                                    &full,
                                    &canonical_rel,
                                    vector,
                                    captured_at_ms,
                                    warnings,
                                ) {
                                    by_path.insert(canonical_rel, art);
                                }
                            }
                        }
                        let user_systemd_rel = format!("home/{user}/.config/systemd/user");
                        self.scan_directory_tree(
                            &user_systemd_rel,
                            PersistenceVectorKind::SystemdUnit,
                            canon_root.as_deref(),
                            captured_at_ms,
                            &mut by_path,
                            warnings,
                        );
                    }
                }
                Err(err) => {
                    warnings.push(format!("read_dir `/home` failed: {err}"));
                }
            }
        }

        by_path.into_values().collect()
    }

    fn scan_directory_tree(
        &self,
        rel_dir: &str,
        vector: PersistenceVectorKind,
        canon_root: Option<&Path>,
        captured_at_ms: u64,
        by_path: &mut BTreeMap<String, PersistenceArtifact>,
        warnings: &mut Vec<String>,
    ) {
        let full_dir = self.config.root.join(rel_dir);
        let canonical_dir_label = format!("/{rel_dir}");
        if !parent_is_confined(canon_root, &full_dir, rel_dir, warnings) {
            return;
        }
        let meta = match fs::symlink_metadata(&full_dir) {
            Ok(m) => m,
            Err(err) => {
                if err.kind() == std::io::ErrorKind::PermissionDenied {
                    warnings.push(format!("lstat `{canonical_dir_label}` failed: {err}"));
                }
                return;
            }
        };
        if meta.file_type().is_symlink() {
            // Never traverse a symlinked persistence directory that escapes rootfs;
            // record it safely as a symlink artifact instead of following it outside rootfs.
            if !is_confined_dir(canon_root, &full_dir, &canonical_dir_label, warnings) {
                if by_path.len() < self.config.max_files_scanned {
                    if let Some(art) = self.inspect_single_path(
                        &full_dir,
                        &canonical_dir_label,
                        vector,
                        captured_at_ms,
                        warnings,
                    ) {
                        by_path.insert(canonical_dir_label, art);
                    }
                }
                return;
            }
        } else if !meta.file_type().is_dir() {
            return;
        }

        if !is_confined_dir(canon_root, &full_dir, &canonical_dir_label, warnings) {
            return;
        }

        let walker = WalkDir::new(&full_dir)
            .follow_links(false)
            .max_depth(self.config.max_scan_depth);

        for entry_res in walker {
            if by_path.len() >= self.config.max_files_scanned {
                warnings.push(format!(
                    "persistence scan hit file limit ({})",
                    self.config.max_files_scanned
                ));
                break;
            }
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    warnings.push(format!("walkdir error under `/{rel_dir}`: {err}"));
                    continue;
                }
            };
            if entry.file_type().is_dir() {
                continue;
            }
            let Ok(rel_under_root) = entry.path().strip_prefix(&self.config.root) else {
                continue;
            };
            let canonical_rel = format!("/{}", normalize_rel_path(rel_under_root));
            if let Some(art) = self.inspect_single_path(
                entry.path(),
                &canonical_rel,
                vector,
                captured_at_ms,
                warnings,
            ) {
                by_path.insert(canonical_rel, art);
            }
        }
    }

    fn inspect_single_path(
        &self,
        full_path: &Path,
        canonical_rel: &str,
        vector: PersistenceVectorKind,
        captured_at_ms: u64,
        warnings: &mut Vec<String>,
    ) -> Option<PersistenceArtifact> {
        let meta = match fs::symlink_metadata(full_path) {
            Ok(m) => m,
            Err(err) => {
                warnings.push(format!("lstat `{canonical_rel}` failed: {err}"));
                return None;
            }
        };

        let file_type = meta.file_type();
        let mode_bits = meta.permissions().mode() & 0o7777;
        let mode_octal = format!("{mode_bits:04o}");
        let modified_at_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .and_then(|d| u64::try_from(d.as_millis()).ok());

        let mut indicators = Vec::new();
        if (mode_bits & 0o0002) != 0 && !file_type.is_symlink() {
            indicators.push(SuspiciousIndicator {
                kind: SuspiciousIndicatorKind::WorldWritablePermissions,
                detail: format!("world-writable persistence file mode {mode_octal}"),
            });
        }
        if (mode_bits & 0o6000) != 0 {
            indicators.push(SuspiciousIndicator {
                kind: SuspiciousIndicatorKind::SuidOrSgidBit,
                detail: format!("setuid/setgid bit set ({mode_octal})"),
            });
        }
        if vector == PersistenceVectorKind::BpfPin {
            indicators.push(SuspiciousIndicator {
                kind: SuspiciousIndicatorKind::PinnedBpfObject,
                detail: format!("pinned eBPF object at `{canonical_rel}`"),
            });
        }

        // Symlink handling: record symlink target safely without escaping rootfs.
        if file_type.is_symlink() {
            let target = match fs::read_link(full_path) {
                Ok(p) => p.to_string_lossy().into_owned(),
                Err(err) => {
                    warnings.push(format!("read_link `{canonical_rel}` failed: {err}"));
                    String::new()
                }
            };
            if target.starts_with("/tmp/")
                || target.starts_with("/var/tmp/")
                || target.starts_with("/dev/shm/")
                || target.contains("memfd:")
            {
                indicators.push(SuspiciousIndicator {
                    kind: SuspiciousIndicatorKind::SuspiciousSymlinkTarget,
                    detail: format!("symlink points to volatile path `{target}`"),
                });
            } else if symlink_escapes_rootfs(canonical_rel, &target) {
                indicators.push(SuspiciousIndicator {
                    kind: SuspiciousIndicatorKind::SuspiciousSymlinkTarget,
                    detail: format!("symlink target `{target}` escapes rootfs"),
                });
            }
            let descriptor = format!("symlink:{canonical_rel}->{target}");
            let blake3 = blake3_digest_str(descriptor.as_bytes());
            let sha256 = format!(
                "sha256:{}",
                hex::encode(Sha256::digest(descriptor.as_bytes()))
            );
            return Some(PersistenceArtifact {
                vector,
                relative_path: canonical_rel.to_owned(),
                blake3,
                sha256,
                size_bytes: target.len() as u64,
                mode_bits,
                mode_octal,
                modified_at_ms,
                content_readable: false,
                symlink_target: Some(target),
                suspicious_indicators: indicators,
                preview_snippet: None,
                captured_at_ms,
            });
        }

        // Regular files (or bpffs pseudo-files that may not allow read()).
        if !file_type.is_file() {
            // Skip FIFOs/sockets/devices to avoid blocking opens, except under bpffs where
            // kernel objects can present non-standard file types.
            if vector != PersistenceVectorKind::BpfPin {
                return None;
            }
            let descriptor = format!(
                "bpffs:{canonical_rel}|mode:{mode_octal}|mtime:{}",
                modified_at_ms.unwrap_or(0)
            );
            let blake3 = blake3_digest_str(descriptor.as_bytes());
            let sha256 = format!(
                "sha256:{}",
                hex::encode(Sha256::digest(descriptor.as_bytes()))
            );
            return Some(PersistenceArtifact {
                vector,
                relative_path: canonical_rel.to_owned(),
                blake3,
                sha256,
                size_bytes: meta.len(),
                mode_bits,
                mode_octal,
                modified_at_ms,
                content_readable: false,
                symlink_target: None,
                suspicious_indicators: indicators,
                preview_snippet: None,
                captured_at_ms,
            });
        }

        match read_bounded_persistence_file(full_path, self.config.max_file_bytes) {
            Ok(bytes) => {
                let blake3 = blake3_digest_str(&bytes);
                let sha256 = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
                let text = String::from_utf8_lossy(&bytes);
                analyze_persistence_content(vector, canonical_rel, &text, &mut indicators);

                let preview_snippet = if bytes.is_empty() {
                    None
                } else {
                    let preview_len = bytes.len().min(MAX_PREVIEW_BYTES);
                    Some(String::from_utf8_lossy(&bytes[..preview_len]).into_owned())
                };

                Some(PersistenceArtifact {
                    vector,
                    relative_path: canonical_rel.to_owned(),
                    blake3,
                    sha256,
                    size_bytes: meta.len(),
                    mode_bits,
                    mode_octal,
                    modified_at_ms,
                    content_readable: true,
                    symlink_target: None,
                    suspicious_indicators: indicators,
                    preview_snippet,
                    captured_at_ms,
                })
            }
            Err(err) => {
                // On live Linux bpffs or permission-restricted root files, emit deterministic metadata hash.
                warnings.push(format!("read `{canonical_rel}` failed: {err}"));
                let descriptor = format!(
                    "unreadable:{canonical_rel}|size:{}|mode:{mode_octal}|mtime:{}",
                    meta.len(),
                    modified_at_ms.unwrap_or(0)
                );
                let blake3 = blake3_digest_str(descriptor.as_bytes());
                let sha256 = format!(
                    "sha256:{}",
                    hex::encode(Sha256::digest(descriptor.as_bytes()))
                );
                Some(PersistenceArtifact {
                    vector,
                    relative_path: canonical_rel.to_owned(),
                    blake3,
                    sha256,
                    size_bytes: meta.len(),
                    mode_bits,
                    mode_octal,
                    modified_at_ms,
                    content_readable: false,
                    symlink_target: None,
                    suspicious_indicators: indicators,
                    preview_snippet: None,
                    captured_at_ms,
                })
            }
        }
    }
}

fn read_bounded_persistence_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, std::io::Error> {
    let file = File::open(path)?;
    let mut out = Vec::new();
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    file.take(limit).read_to_end(&mut out)?;
    Ok(out)
}

fn parent_is_confined(
    canon_root: Option<&Path>,
    full_path: &Path,
    rel_label: &str,
    warnings: &mut Vec<String>,
) -> bool {
    let Some(cr) = canon_root else {
        return true;
    };
    let Some(parent) = full_path.parent() else {
        return true;
    };
    match fs::canonicalize(parent) {
        Ok(canon_parent) => {
            if canon_parent.starts_with(cr) {
                true
            } else {
                warnings.push(format!(
                    "refusing to follow symlink escaping rootfs while resolving `/{rel_label}`"
                ));
                false
            }
        }
        Err(err) => {
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                warnings.push(format!("parent lookup for `/{rel_label}` failed: {err}"));
            }
            false
        }
    }
}

fn is_confined_dir(
    canon_root: Option<&Path>,
    candidate_dir: &Path,
    label: &str,
    warnings: &mut Vec<String>,
) -> bool {
    let Some(cr) = canon_root else {
        return candidate_dir.is_dir();
    };
    match fs::canonicalize(candidate_dir) {
        Ok(canon_dir) => {
            if !canon_dir.starts_with(cr) {
                warnings.push(format!(
                    "refusing to follow symlink directory escaping rootfs at `{label}`"
                ));
                return false;
            }
            canon_dir.is_dir()
        }
        Err(err) => {
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                warnings.push(format!("canonicalize `{label}` failed: {err}"));
            }
            false
        }
    }
}

fn symlink_escapes_rootfs(canonical_rel: &str, target: &str) -> bool {
    if target.is_empty() || target.starts_with('/') {
        return false;
    }
    let parent_depth = Path::new(canonical_rel)
        .parent()
        .map(|p| {
            p.components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .count()
        })
        .unwrap_or(0);
    let mut depth = parent_depth;
    for comp in Path::new(target).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => depth = depth.saturating_add(1),
            Component::ParentDir => {
                if depth == 0 {
                    return true;
                }
                depth -= 1;
            }
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    false
}

fn normalize_rel_path(rel: &Path) -> String {
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

fn infer_vector_from_path(canonical_rel: &str) -> Option<PersistenceVectorKind> {
    if canonical_rel == "/etc/ld.so.preload" {
        return Some(PersistenceVectorKind::LdSoPreload);
    }
    if canonical_rel == "/etc/crontab"
        || canonical_rel.starts_with("/etc/cron.")
        || canonical_rel.starts_with("/var/spool/cron/")
    {
        return Some(PersistenceVectorKind::Cron);
    }
    if canonical_rel.contains("/systemd/system-generators/") {
        return Some(PersistenceVectorKind::SystemdGenerator);
    }
    if canonical_rel.starts_with("/etc/systemd/system/")
        || canonical_rel.contains("/.config/systemd/user/")
    {
        return Some(PersistenceVectorKind::SystemdUnit);
    }
    if canonical_rel.ends_with("/authorized_keys") || canonical_rel.ends_with("/authorized_keys2") {
        return Some(PersistenceVectorKind::SshAuthorizedKeys);
    }
    if canonical_rel.starts_with("/sys/fs/bpf/") {
        return Some(PersistenceVectorKind::BpfPin);
    }
    if canonical_rel == "/etc/profile"
        || canonical_rel.starts_with("/etc/profile.d/")
        || canonical_rel.ends_with("/.bashrc")
        || canonical_rel.ends_with("/.profile")
        || canonical_rel.ends_with("/.bash_profile")
        || canonical_rel.ends_with("/.zshrc")
    {
        return Some(PersistenceVectorKind::ShellProfile);
    }
    None
}

fn analyze_persistence_content(
    vector: PersistenceVectorKind,
    canonical_rel: &str,
    content: &str,
    indicators: &mut Vec<SuspiciousIndicator>,
) {
    let lower = content.to_ascii_lowercase();

    // 1. `/etc/ld.so.preload` active entries or LD_PRELOAD env injection
    if vector == PersistenceVectorKind::LdSoPreload {
        let active_libs: Vec<&str> = content
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        if !active_libs.is_empty() {
            indicators.push(SuspiciousIndicator {
                kind: SuspiciousIndicatorKind::DynamicLinkerHijack,
                detail: format!(
                    "/etc/ld.so.preload injects {} shared library entry(ies): {}",
                    active_libs.len(),
                    active_libs.join(", ")
                ),
            });
        }
    } else if content.contains("LD_PRELOAD=") || content.contains("LD_LIBRARY_PATH=") {
        indicators.push(SuspiciousIndicator {
            kind: SuspiciousIndicatorKind::DynamicLinkerHijack,
            detail: "environment sets LD_PRELOAD or LD_LIBRARY_PATH".to_owned(),
        });
    }

    // 2. Pipe-to-shell or reverse shell patterns
    let has_pipe_shell = (lower.contains("curl ") || lower.contains("wget "))
        && (lower.contains("| sh")
            || lower.contains("|sh")
            || lower.contains("| bash")
            || lower.contains("|bash")
            || lower.contains("| python"));
    let has_rev_shell = lower.contains("/dev/tcp/")
        || lower.contains("bash -i")
        || lower.contains("nc -e")
        || lower.contains("ncat ")
        || lower.contains("mkfifo ")
        || lower.contains("socat ");
    if has_pipe_shell || has_rev_shell {
        indicators.push(SuspiciousIndicator {
            kind: SuspiciousIndicatorKind::ReverseShellOrPipeExec,
            detail: "contains download-and-execute pipe or reverse-shell command".to_owned(),
        });
    }

    // 3. Encoded / inline dynamic execution
    if lower.contains("base64 -d")
        || lower.contains("base64 --decode")
        || lower.contains("eval $(")
        || lower.contains("python3 -c")
        || lower.contains("python -c")
        || lower.contains("perl -e")
    {
        indicators.push(SuspiciousIndicator {
            kind: SuspiciousIndicatorKind::EncodedPayloadExecution,
            detail: "contains base64-decoded or inline interpreter execution".to_owned(),
        });
    }

    // 4. Execution referencing volatile / memory-backed paths
    if lower.contains("/dev/shm/")
        || lower.contains("/tmp/")
        || lower.contains("/var/tmp/")
        || lower.contains("memfd:")
    {
        indicators.push(SuspiciousIndicator {
            kind: SuspiciousIndicatorKind::VolatilePathExecution,
            detail: "references volatile scratch or memfd path".to_owned(),
        });
    }

    // 5. Systemd drop-in (`*.d/*.conf`) or generator overriding execution hooks
    if matches!(
        vector,
        PersistenceVectorKind::SystemdUnit | PersistenceVectorKind::SystemdGenerator
    ) {
        let is_drop_in = canonical_rel.contains(".d/") && canonical_rel.ends_with(".conf");
        if (is_drop_in || vector == PersistenceVectorKind::SystemdGenerator)
            && (content.contains("ExecStart")
                || content.contains("ExecStartPre")
                || content.contains("ExecStartPost")
                || content.contains("ExecReload"))
        {
            indicators.push(SuspiciousIndicator {
                kind: SuspiciousIndicatorKind::SystemdExecOverride,
                detail: "systemd drop-in or generator specifies ExecStart* hook".to_owned(),
            });
        }
    }

    // 6. SSH authorized_keys forced-command or key lines
    if vector == PersistenceVectorKind::SshAuthorizedKeys {
        let active_keys: Vec<&str> = content
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        if active_keys.iter().any(|l| l.contains("command=")) {
            indicators.push(SuspiciousIndicator {
                kind: SuspiciousIndicatorKind::SshKeyInjection,
                detail: "authorized_keys contains forced command=\"...\" directive".to_owned(),
            });
        } else if !active_keys.is_empty() {
            indicators.push(SuspiciousIndicator {
                kind: SuspiciousIndicatorKind::SshKeyInjection,
                detail: format!(
                    "authorized_keys holds {} active key entry(ies)",
                    active_keys.len()
                ),
            });
        }
    }
}

fn diff_against_baseline(
    artifacts: &[PersistenceArtifact],
    baseline: Option<&PersistenceBaseline>,
) -> Vec<PersistenceFinding> {
    let mut findings = Vec::new();

    match baseline {
        Some(base) => {
            let current_map: BTreeMap<&str, &PersistenceArtifact> = artifacts
                .iter()
                .map(|a| (a.relative_path.as_str(), a))
                .collect();

            for art in artifacts {
                match base.entries.get(&art.relative_path) {
                    None => {
                        let severity = severity_for_change(
                            art.vector,
                            PersistenceChangeKind::Added,
                            &art.suspicious_indicators,
                        );
                        findings.push(PersistenceFinding {
                            change: PersistenceChangeKind::Added,
                            severity,
                            vector: art.vector,
                            relative_path: art.relative_path.clone(),
                            artifact: Some(art.clone()),
                            baseline_entry: None,
                            summary: format!(
                                "new {:?} persistence artifact dropped at `{}` ({})",
                                art.vector, art.relative_path, art.blake3
                            ),
                        });
                    }
                    Some(prev) => {
                        if prev.blake3 != art.blake3 {
                            let severity = severity_for_change(
                                art.vector,
                                PersistenceChangeKind::Modified,
                                &art.suspicious_indicators,
                            );
                            findings.push(PersistenceFinding {
                                change: PersistenceChangeKind::Modified,
                                severity,
                                vector: art.vector,
                                relative_path: art.relative_path.clone(),
                                artifact: Some(art.clone()),
                                baseline_entry: Some(prev.clone()),
                                summary: format!(
                                    "modified {:?} persistence artifact at `{}` ({} -> {})",
                                    art.vector, art.relative_path, prev.blake3, art.blake3
                                ),
                            });
                        } else if prev.mode_bits != art.mode_bits {
                            findings.push(PersistenceFinding {
                                change: PersistenceChangeKind::PermissionsChanged,
                                severity: OcsfSeverityId::Medium,
                                vector: art.vector,
                                relative_path: art.relative_path.clone(),
                                artifact: Some(art.clone()),
                                baseline_entry: Some(prev.clone()),
                                summary: format!(
                                    "permissions changed on `{}` ({:04o} -> {})",
                                    art.relative_path, prev.mode_bits, art.mode_octal
                                ),
                            });
                        }
                    }
                }
            }

            // Detect deleted baseline entries.
            for (path, prev) in &base.entries {
                if !current_map.contains_key(path.as_str()) {
                    findings.push(PersistenceFinding {
                        change: PersistenceChangeKind::Removed,
                        severity: OcsfSeverityId::Medium,
                        vector: prev.vector,
                        relative_path: path.clone(),
                        artifact: None,
                        baseline_entry: Some(prev.clone()),
                        summary: format!(
                            "baseline {:?} persistence artifact removed: `{path}`",
                            prev.vector
                        ),
                    });
                }
            }
        }
        None => {
            for art in artifacts {
                let high_signal = art.suspicious_indicators.iter().any(|ind| {
                    !matches!(ind.kind, SuspiciousIndicatorKind::SshKeyInjection)
                        || ind.detail.contains("command=")
                });
                if high_signal {
                    let severity = severity_for_change(
                        art.vector,
                        PersistenceChangeKind::SuspiciousNoBaseline,
                        &art.suspicious_indicators,
                    );
                    findings.push(PersistenceFinding {
                        change: PersistenceChangeKind::SuspiciousNoBaseline,
                        severity,
                        vector: art.vector,
                        relative_path: art.relative_path.clone(),
                        artifact: Some(art.clone()),
                        baseline_entry: None,
                        summary: format!(
                            "suspicious {:?} persistence artifact at `{}` ({} indicator(s))",
                            art.vector,
                            art.relative_path,
                            art.suspicious_indicators.len()
                        ),
                    });
                }
            }
        }
    }

    findings
}

fn severity_for_change(
    vector: PersistenceVectorKind,
    change: PersistenceChangeKind,
    indicators: &[SuspiciousIndicator],
) -> OcsfSeverityId {
    if matches!(
        vector,
        PersistenceVectorKind::LdSoPreload | PersistenceVectorKind::BpfPin
    ) {
        return OcsfSeverityId::Critical;
    }
    let has_critical_indicator = indicators.iter().any(|i| {
        matches!(
            i.kind,
            SuspiciousIndicatorKind::DynamicLinkerHijack
                | SuspiciousIndicatorKind::ReverseShellOrPipeExec
                | SuspiciousIndicatorKind::PinnedBpfObject
                | SuspiciousIndicatorKind::VolatilePathExecution
        )
    });
    if has_critical_indicator {
        return OcsfSeverityId::Critical;
    }
    match change {
        PersistenceChangeKind::Added | PersistenceChangeKind::Modified => OcsfSeverityId::High,
        PersistenceChangeKind::PermissionsChanged | PersistenceChangeKind::Removed => {
            OcsfSeverityId::Medium
        }
        PersistenceChangeKind::SuspiciousNoBaseline => OcsfSeverityId::High,
    }
}
