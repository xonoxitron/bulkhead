//! Host mapped-ELF baseline capture and runtime library drift detection (`drift.rs`).
//!
//! Enables `bulkhead ram-kev --save-baseline <PATH>` and `--diff <BASELINE.json>` by capturing a
//! deterministic inventory of mapped ELF binaries and shared libraries across live processes and
//! classifying runtime drift:
//! - Newly injected ELF binaries / `.so` libraries (`High`)
//! - Removed baseline ELF binaries / `.so` libraries (`Low`)
//! - `NT_GNU_BUILD_ID` mutations on an existing path (`Critical`)
//! - `DT_NEEDED` dependency mutations on an existing path (`Critical`)
//! - Live executable `" (deleted)"` file mappings (`High`)
//! - Live executable `/memfd:*` anonymous memory executions (`Critical`)

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read as _, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::KevError;
use crate::ram_kev::{ElfObjectInfo, ProcessRamSnapshot, SharedProcessRamSnapshot};

/// Canonical schema URI for [`HostLibraryBaseline`] JSON files.
pub const HOST_LIBRARY_BASELINE_SCHEMA_V1: &str = "bulkhead.ram_kev.baseline/v1";

/// Maximum baseline JSON file size accepted by [`load_host_baseline_file`] (32 MiB).
pub const MAX_BASELINE_FILE_BYTES: u64 = 32 * 1024 * 1024;

static NEXT_BASELINE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Highest-severity classification for a [`RamKevDriftReport`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DriftSeverity {
    /// No mapped-ELF drift or suspicious live memory execution observed.
    #[default]
    None,
    /// Low-severity drift (e.g., previously mapped baseline libraries no longer loaded).
    Low,
    /// High-severity drift (newly injected ELF/shared library or `(deleted)` executable mapping).
    High,
    /// Critical drift (`/memfd:*` anonymous execution, `NT_GNU_BUILD_ID` change, or `DT_NEEDED` mutation).
    Critical,
}

impl fmt::Display for DriftSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("NONE"),
            Self::Low => f.write_str("LOW"),
            Self::High => f.write_str("HIGH"),
            Self::Critical => f.write_str("CRITICAL"),
        }
    }
}

/// Deterministic host-wide summary of a single mapped ELF executable or shared library.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLibraryEntry {
    /// Canonical filesystem path of the mapped ELF object.
    pub path: String,
    /// Lowercase hex `NT_GNU_BUILD_ID` (if present).
    pub build_id: Option<String>,
    /// Declared `DT_SONAME` (if present).
    pub soname: Option<String>,
    /// `DT_NEEDED` dynamic library dependencies.
    #[serde(default)]
    pub dt_needed: Vec<String>,
    /// `DT_RPATH` / `DT_RUNPATH` runtime library search paths.
    #[serde(default)]
    pub dt_rpath: Vec<String>,
    /// `true` if this ELF object is a shared library.
    #[serde(default)]
    pub is_shared_library: bool,
    /// Sorted unique PIDs where this ELF was mapped executable.
    #[serde(default)]
    pub mapped_pids: Vec<u32>,
}

/// Deterministic baseline snapshot of all mapped ELF executables and shared libraries on a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLibraryBaseline {
    /// Canonical schema URI ([`HOST_LIBRARY_BASELINE_SCHEMA_V1`]).
    pub schema: String,
    /// Unix epoch timestamp (seconds) when the baseline was captured.
    pub captured_at_secs: u64,
    /// Inspection scope label (e.g., `"all-readable-pids"`, `"self"`, `"pid:1234"`).
    pub scope: String,
    /// Number of live processes scanned when capturing this baseline.
    pub processes_scanned: usize,
    /// Path-sorted inventory of mapped ELF objects.
    pub libraries: Vec<HostLibraryEntry>,
}

/// Newly mapped or removed ELF object reported in [`RamKevDriftReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftedElf {
    /// Canonical filesystem path of the ELF object.
    pub path: String,
    /// Observed `NT_GNU_BUILD_ID` (if present).
    pub build_id: Option<String>,
    /// Observed `DT_SONAME` (if present).
    pub soname: Option<String>,
    /// `DT_NEEDED` dynamic dependencies.
    #[serde(default)]
    pub dt_needed: Vec<String>,
    /// `DT_RPATH` / `DT_RUNPATH` runtime search paths.
    #[serde(default)]
    pub dt_rpath: Vec<String>,
    /// `true` if this ELF object is a shared library.
    #[serde(default)]
    pub is_shared_library: bool,
    /// Sorted PIDs mapping this ELF (live PIDs for injected, baseline PIDs for removed).
    #[serde(default)]
    pub mapped_pids: Vec<u32>,
}

impl From<&HostLibraryEntry> for DriftedElf {
    fn from(entry: &HostLibraryEntry) -> Self {
        Self {
            path: entry.path.clone(),
            build_id: entry.build_id.clone(),
            soname: entry.soname.clone(),
            dt_needed: entry.dt_needed.clone(),
            dt_rpath: entry.dt_rpath.clone(),
            is_shared_library: entry.is_shared_library,
            mapped_pids: entry.mapped_pids.clone(),
        }
    }
}

/// Detected `NT_GNU_BUILD_ID` change on a previously baselined ELF path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildIdDrift {
    /// Canonical filesystem path of the ELF object.
    pub path: String,
    /// Baseline `NT_GNU_BUILD_ID` (if present).
    pub baseline_build_id: Option<String>,
    /// Live observed `NT_GNU_BUILD_ID` (if present).
    pub observed_build_id: Option<String>,
    /// Sorted live PIDs mapping the changed ELF.
    #[serde(default)]
    pub mapped_pids: Vec<u32>,
}

/// Detected `DT_NEEDED` dependency list change on a previously baselined ELF path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DtNeededDrift {
    /// Canonical filesystem path of the ELF object.
    pub path: String,
    /// Newly added `DT_NEEDED` library names absent from the baseline.
    #[serde(default)]
    pub added: Vec<String>,
    /// Baseline `DT_NEEDED` library names removed in the live ELF.
    #[serde(default)]
    pub removed: Vec<String>,
    /// Sorted live PIDs mapping the changed ELF.
    #[serde(default)]
    pub mapped_pids: Vec<u32>,
}

/// Live executable mapping whose backing on-disk file was unlinked (`" (deleted)"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedMappingRecord {
    /// Process ID holding the deleted executable mapping.
    pub pid: u32,
    /// Canonical file path with trailing `" (deleted)"` stripped.
    pub path: String,
    /// Resolved `/proc/<pid>/exe` path (if readable).
    pub exe_path: Option<String>,
}

/// Live anonymous executable `/memfd:*` mapping (classic fileless execution indicator).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemfdMappingRecord {
    /// Process ID holding the executable `/memfd:*` mapping.
    pub pid: u32,
    /// Canonical `/memfd:*` identifier with any trailing `" (deleted)"` stripped.
    pub memfd_name: String,
    /// Resolved `/proc/<pid>/exe` path (if readable).
    pub exe_path: Option<String>,
}

/// Structured host mapped-ELF drift report comparing a live scan against a [`HostLibraryBaseline`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RamKevDriftReport {
    /// Newly mapped ELF binaries or shared libraries absent from the baseline.
    pub newly_injected_elfs: Vec<DriftedElf>,
    /// Baseline ELF binaries or shared libraries no longer mapped in live RAM.
    pub removed_elfs: Vec<DriftedElf>,
    /// Baselined paths whose `NT_GNU_BUILD_ID` changed.
    pub build_id_changes: Vec<BuildIdDrift>,
    /// Baselined paths whose `DT_NEEDED` dynamic dependencies changed.
    pub dt_needed_changes: Vec<DtNeededDrift>,
    /// Live executable `" (deleted)"` file mappings across scanned processes.
    pub deleted_on_disk_mappings: Vec<DeletedMappingRecord>,
    /// Live executable `/memfd:*` anonymous mappings across scanned processes.
    pub memfd_executions: Vec<MemfdMappingRecord>,
    /// `true` if any drift or suspicious live memory execution was detected.
    pub drift_detected: bool,
    /// Overall severity across all detected drift findings.
    pub severity: DriftSeverity,
}

struct InventoryAccum {
    build_id: Option<String>,
    soname: Option<String>,
    dt_needed: Vec<String>,
    dt_rpath: Vec<String>,
    is_shared_library: bool,
    pids: BTreeSet<u32>,
}

fn accumulate_elf(map: &mut BTreeMap<String, InventoryAccum>, pid: u32, elf: &ElfObjectInfo) {
    let entry = map
        .entry(elf.path.clone())
        .or_insert_with(|| InventoryAccum {
            build_id: elf.build_id.clone(),
            soname: elf.soname.clone(),
            dt_needed: elf.dt_needed.clone(),
            dt_rpath: elf.dt_rpath.clone(),
            is_shared_library: elf.is_shared_library,
            pids: BTreeSet::new(),
        });
    entry.pids.insert(pid);
}

fn finalize_inventory(map: BTreeMap<String, InventoryAccum>) -> Vec<HostLibraryEntry> {
    map.into_iter()
        .map(|(path, acc)| HostLibraryEntry {
            path,
            build_id: acc.build_id,
            soname: acc.soname,
            dt_needed: acc.dt_needed,
            dt_rpath: acc.dt_rpath,
            is_shared_library: acc.is_shared_library,
            mapped_pids: acc.pids.into_iter().collect(),
        })
        .collect()
}

/// Build a deterministic path-sorted [`HostLibraryEntry`] inventory from zero-clone
/// [`SharedProcessRamSnapshot`] scan results.
#[must_use]
pub fn build_host_inventory_from_shared(
    snapshots: &[SharedProcessRamSnapshot],
) -> Vec<HostLibraryEntry> {
    let mut map: BTreeMap<String, InventoryAccum> = BTreeMap::new();
    for snap in snapshots {
        for elf in &snap.mapped_elfs {
            accumulate_elf(&mut map, snap.pid, elf);
        }
    }
    finalize_inventory(map)
}

/// Build a deterministic path-sorted [`HostLibraryEntry`] inventory from owned
/// [`ProcessRamSnapshot`] scan results.
#[must_use]
pub fn build_host_inventory_from_owned(snapshots: &[ProcessRamSnapshot]) -> Vec<HostLibraryEntry> {
    let mut map: BTreeMap<String, InventoryAccum> = BTreeMap::new();
    for snap in snapshots {
        for elf in &snap.mapped_elfs {
            accumulate_elf(&mut map, snap.pid, elf);
        }
    }
    finalize_inventory(map)
}

/// Build a [`HostLibraryBaseline`] from zero-clone [`SharedProcessRamSnapshot`] scan results.
#[must_use]
pub fn build_host_baseline_from_shared(
    scope: impl Into<String>,
    snapshots: &[SharedProcessRamSnapshot],
    captured_at_secs: u64,
) -> HostLibraryBaseline {
    HostLibraryBaseline {
        schema: HOST_LIBRARY_BASELINE_SCHEMA_V1.to_owned(),
        captured_at_secs,
        scope: scope.into(),
        processes_scanned: snapshots.len(),
        libraries: build_host_inventory_from_shared(snapshots),
    }
}

/// Build a [`HostLibraryBaseline`] from owned [`ProcessRamSnapshot`] scan results.
#[must_use]
pub fn build_host_baseline_from_owned(
    scope: impl Into<String>,
    snapshots: &[ProcessRamSnapshot],
    captured_at_secs: u64,
) -> HostLibraryBaseline {
    HostLibraryBaseline {
        schema: HOST_LIBRARY_BASELINE_SCHEMA_V1.to_owned(),
        captured_at_secs,
        scope: scope.into(),
        processes_scanned: snapshots.len(),
        libraries: build_host_inventory_from_owned(snapshots),
    }
}

/// Compare live [`SharedProcessRamSnapshot`] scan results against a [`HostLibraryBaseline`],
/// producing a deterministic [`RamKevDriftReport`].
#[must_use]
pub fn compute_drift_report_from_shared(
    baseline: &HostLibraryBaseline,
    live_snapshots: &[SharedProcessRamSnapshot],
) -> RamKevDriftReport {
    let live_inventory = build_host_inventory_from_shared(live_snapshots);

    let mut deleted_on_disk_mappings = Vec::new();
    let mut memfd_executions = Vec::new();
    for snap in live_snapshots {
        for path in &snap.deleted_exec_paths {
            deleted_on_disk_mappings.push(DeletedMappingRecord {
                pid: snap.pid,
                path: path.clone(),
                exe_path: snap.exe_path.clone(),
            });
        }
        for memfd_name in &snap.memfd_exec_paths {
            memfd_executions.push(MemfdMappingRecord {
                pid: snap.pid,
                memfd_name: memfd_name.clone(),
                exe_path: snap.exe_path.clone(),
            });
        }
    }

    compute_drift_from_inventories(
        &baseline.libraries,
        &live_inventory,
        deleted_on_disk_mappings,
        memfd_executions,
    )
}

/// Compare live owned [`ProcessRamSnapshot`] scan results against a [`HostLibraryBaseline`],
/// producing a deterministic [`RamKevDriftReport`].
#[must_use]
pub fn compute_drift_report_from_owned(
    baseline: &HostLibraryBaseline,
    live_snapshots: &[ProcessRamSnapshot],
) -> RamKevDriftReport {
    let live_inventory = build_host_inventory_from_owned(live_snapshots);

    let mut deleted_on_disk_mappings = Vec::new();
    let mut memfd_executions = Vec::new();
    for snap in live_snapshots {
        let mut seen_del = BTreeSet::new();
        let mut seen_memfd = BTreeSet::new();
        for reg in &snap.map_regions {
            if !reg.is_readable_executable() {
                continue;
            }
            let Some(canon) = reg.canonical_path.as_deref() else {
                continue;
            };
            if canon.starts_with("/memfd:") {
                if seen_memfd.insert(canon) {
                    memfd_executions.push(MemfdMappingRecord {
                        pid: snap.pid,
                        memfd_name: canon.to_owned(),
                        exe_path: snap.exe_path.clone(),
                    });
                }
            } else if reg.is_deleted && canon.starts_with('/') && seen_del.insert(canon) {
                deleted_on_disk_mappings.push(DeletedMappingRecord {
                    pid: snap.pid,
                    path: canon.to_owned(),
                    exe_path: snap.exe_path.clone(),
                });
            }
        }
    }

    compute_drift_from_inventories(
        &baseline.libraries,
        &live_inventory,
        deleted_on_disk_mappings,
        memfd_executions,
    )
}

fn normalize_build_id(bid: Option<&str>) -> Option<String> {
    bid.map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

fn compute_drift_from_inventories(
    baseline_libs: &[HostLibraryEntry],
    live_libs: &[HostLibraryEntry],
    mut deleted_on_disk_mappings: Vec<DeletedMappingRecord>,
    mut memfd_executions: Vec<MemfdMappingRecord>,
) -> RamKevDriftReport {
    let base_map: BTreeMap<&str, &HostLibraryEntry> =
        baseline_libs.iter().map(|e| (e.path.as_str(), e)).collect();
    let live_map: BTreeMap<&str, &HostLibraryEntry> =
        live_libs.iter().map(|e| (e.path.as_str(), e)).collect();

    let mut newly_injected_elfs = Vec::new();
    let mut removed_elfs = Vec::new();
    let mut build_id_changes = Vec::new();
    let mut dt_needed_changes = Vec::new();

    for (&path, &live_entry) in &live_map {
        match base_map.get(path) {
            None => newly_injected_elfs.push(DriftedElf::from(live_entry)),
            Some(&base_entry) => {
                let base_bid = normalize_build_id(base_entry.build_id.as_deref());
                let live_bid = normalize_build_id(live_entry.build_id.as_deref());
                if base_bid != live_bid {
                    build_id_changes.push(BuildIdDrift {
                        path: path.to_owned(),
                        baseline_build_id: base_entry.build_id.clone(),
                        observed_build_id: live_entry.build_id.clone(),
                        mapped_pids: live_entry.mapped_pids.clone(),
                    });
                }

                let base_needed: BTreeSet<&str> =
                    base_entry.dt_needed.iter().map(String::as_str).collect();
                let live_needed: BTreeSet<&str> =
                    live_entry.dt_needed.iter().map(String::as_str).collect();
                let added: Vec<String> = live_needed
                    .difference(&base_needed)
                    .map(|s| (*s).to_owned())
                    .collect();
                let removed: Vec<String> = base_needed
                    .difference(&live_needed)
                    .map(|s| (*s).to_owned())
                    .collect();
                if !added.is_empty() || !removed.is_empty() {
                    dt_needed_changes.push(DtNeededDrift {
                        path: path.to_owned(),
                        added,
                        removed,
                        mapped_pids: live_entry.mapped_pids.clone(),
                    });
                }
            }
        }
    }

    for (&path, &base_entry) in &base_map {
        if !live_map.contains_key(path) {
            removed_elfs.push(DriftedElf::from(base_entry));
        }
    }

    deleted_on_disk_mappings.sort_by(|a, b| (a.pid, &a.path).cmp(&(b.pid, &b.path)));
    deleted_on_disk_mappings.dedup();
    memfd_executions.sort_by(|a, b| (a.pid, &a.memfd_name).cmp(&(b.pid, &b.memfd_name)));
    memfd_executions.dedup();

    let severity = if !memfd_executions.is_empty()
        || !build_id_changes.is_empty()
        || !dt_needed_changes.is_empty()
    {
        DriftSeverity::Critical
    } else if !newly_injected_elfs.is_empty() || !deleted_on_disk_mappings.is_empty() {
        DriftSeverity::High
    } else if !removed_elfs.is_empty() {
        DriftSeverity::Low
    } else {
        DriftSeverity::None
    };

    let drift_detected = severity != DriftSeverity::None;

    RamKevDriftReport {
        newly_injected_elfs,
        removed_elfs,
        build_id_changes,
        dt_needed_changes,
        deleted_on_disk_mappings,
        memfd_executions,
        drift_detected,
        severity,
    }
}

/// Parse a [`HostLibraryBaseline`] from JSON text, accepting EITHER:
/// 1. A native [`HostLibraryBaseline`] document (`schema == "bulkhead.ram_kev.baseline/v1"`), OR
/// 2. The JSON stdout of `bulkhead ram-kev --json` containing a `host_inventory` array.
pub fn load_host_baseline_json(
    raw: &str,
    source_label: &str,
) -> Result<HostLibraryBaseline, KevError> {
    let val: Value = serde_json::from_str(raw).map_err(|err| KevError::InvalidBaseline {
        path: source_label.to_owned(),
        reason: format!("invalid baseline JSON: {err}"),
    })?;

    let Some(obj) = val.as_object() else {
        return Err(KevError::InvalidBaseline {
            path: source_label.to_owned(),
            reason: "baseline JSON root must be an object".to_owned(),
        });
    };

    if obj.contains_key("schema") {
        let baseline: HostLibraryBaseline =
            serde_json::from_value(val).map_err(|err| KevError::InvalidBaseline {
                path: source_label.to_owned(),
                reason: format!("malformed HostLibraryBaseline: {err}"),
            })?;
        if baseline.schema != HOST_LIBRARY_BASELINE_SCHEMA_V1 {
            return Err(KevError::InvalidBaseline {
                path: source_label.to_owned(),
                reason: format!(
                    "unsupported baseline schema `{}` (expected `{HOST_LIBRARY_BASELINE_SCHEMA_V1}`)",
                    baseline.schema
                ),
            });
        }
        return Ok(baseline);
    }

    if let Some(inv_val) = obj.get("host_inventory") {
        let libraries: Vec<HostLibraryEntry> =
            serde_json::from_value(inv_val.clone()).map_err(|err| KevError::InvalidBaseline {
                path: source_label.to_owned(),
                reason: format!("malformed `host_inventory` array in CLI JSON: {err}"),
            })?;
        let scope = obj
            .get("target_scope")
            .and_then(Value::as_str)
            .unwrap_or("cli-json")
            .to_owned();
        let processes_scanned = obj
            .get("report")
            .and_then(|r| r.get("processes_scanned"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .or_else(|| {
                obj.get("scanned_pids")
                    .and_then(Value::as_array)
                    .map(Vec::len)
            })
            .unwrap_or(0);
        return Ok(HostLibraryBaseline {
            schema: HOST_LIBRARY_BASELINE_SCHEMA_V1.to_owned(),
            captured_at_secs: 0,
            scope,
            processes_scanned,
            libraries,
        });
    }

    Err(KevError::InvalidBaseline {
        path: source_label.to_owned(),
        reason: format!(
            "JSON must be a HostLibraryBaseline (`schema: \"{HOST_LIBRARY_BASELINE_SCHEMA_V1}\"`) or CLI output containing `host_inventory`"
        ),
    })
}

/// Reject symlinks and non-regular files before opening or overwriting a baseline path.
fn check_baseline_path_regular_if_exists(
    path: &Path,
    purpose: &str,
) -> Result<Option<fs::Metadata>, KevError> {
    let path_str = path.display().to_string();
    let lmeta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(KevError::Io {
                path: path_str,
                source,
            });
        }
    };
    let ft = lmeta.file_type();
    if ft.is_symlink() {
        return Err(KevError::Io {
            path: path_str,
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to follow symlink for {purpose}"),
            ),
        });
    }
    if !ft.is_file() {
        return Err(KevError::Io {
            path: path_str,
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing non-regular file (FIFO/directory/device) for {purpose}"),
            ),
        });
    }
    Ok(Some(lmeta))
}

/// Load a [`HostLibraryBaseline`] from `path` (bounded to [`MAX_BASELINE_FILE_BYTES`]), accepting
/// either a native baseline file or saved `bulkhead ram-kev --json` output containing
/// `host_inventory`. Refuses symlinks and non-regular files (e.g., FIFOs) before opening.
pub fn load_host_baseline_file(path: &Path) -> Result<HostLibraryBaseline, KevError> {
    let path_str = path.display().to_string();
    let Some(lmeta) = check_baseline_path_regular_if_exists(path, "host library baseline")? else {
        return Err(KevError::Io {
            path: path_str,
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "host library baseline file not found",
            ),
        });
    };
    let file = File::open(path).map_err(|source| KevError::Io {
        path: path_str.clone(),
        source,
    })?;
    let meta = file.metadata().map_err(|source| KevError::Io {
        path: path_str.clone(),
        source,
    })?;
    if !meta.is_file() {
        return Err(KevError::Io {
            path: path_str,
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "baseline path is not a regular file",
            ),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.dev() != lmeta.dev() || meta.ino() != lmeta.ino() {
            return Err(KevError::Io {
                path: path_str,
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "baseline file changed identity between lstat and open (possible TOCTOU symlink swap)",
                ),
            });
        }
    }
    #[cfg(not(unix))]
    let _ = lmeta;
    if meta.len() > MAX_BASELINE_FILE_BYTES {
        return Err(KevError::InvalidBaseline {
            path: path_str,
            reason: format!(
                "baseline file size {} exceeds maximum bounded limit ({MAX_BASELINE_FILE_BYTES} bytes)",
                meta.len()
            ),
        });
    }

    let cap = usize::try_from(meta.len().min(MAX_BASELINE_FILE_BYTES)).unwrap_or(0);
    let mut raw = Vec::with_capacity(cap);
    (&file)
        .take(MAX_BASELINE_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|source| KevError::Io {
            path: path_str.clone(),
            source,
        })?;
    if (raw.len() as u64) > MAX_BASELINE_FILE_BYTES {
        return Err(KevError::InvalidBaseline {
            path: path_str,
            reason: format!(
                "baseline file grew past maximum bounded limit ({MAX_BASELINE_FILE_BYTES} bytes)"
            ),
        });
    }

    let text = String::from_utf8(raw).map_err(|err| KevError::InvalidBaseline {
        path: path_str.clone(),
        reason: format!("baseline file is not valid UTF-8: {err}"),
    })?;
    load_host_baseline_json(&text, &path_str)
}

/// Atomically persist `baseline` as pretty-printed JSON via `0o600` sibling temp file,
/// `sync_all()`, and `fs::rename()`. Refuses to overwrite symlinks or non-regular files.
pub fn save_host_baseline_file(
    baseline: &HostLibraryBaseline,
    path: &Path,
) -> Result<(), KevError> {
    let _ = check_baseline_path_regular_if_exists(path, "host library baseline destination")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent != Path::new(".") {
        fs::create_dir_all(parent).map_err(|source| KevError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    }

    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ram_kev_baseline.json");
    let pid = std::process::id();

    let mut tmp_pair = None;
    for _ in 0..64 {
        let seq = NEXT_BASELINE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = if seq == 0 {
            format!(".{base_name}.tmp.{pid}")
        } else {
            format!(".{base_name}.tmp.{pid}.{seq}")
        };
        let tmp_path = parent.join(tmp_name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        match opts.open(&tmp_path) {
            Ok(file) => {
                tmp_pair = Some((tmp_path, file));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(KevError::Io {
                    path: tmp_path.display().to_string(),
                    source,
                });
            }
        }
    }

    let Some((tmp_path, file)) = tmp_pair else {
        return Err(KevError::Io {
            path: path.display().to_string(),
            source: std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "failed to allocate unique temporary baseline file",
            ),
        });
    };

    let write_res: Result<(), KevError> = (|| {
        let mut writer = BufWriter::new(&file);
        serde_json::to_writer_pretty(&mut writer, baseline)?;
        writer.write_all(b"\n").map_err(|source| KevError::Io {
            path: tmp_path.display().to_string(),
            source,
        })?;
        writer.flush().map_err(|source| KevError::Io {
            path: tmp_path.display().to_string(),
            source,
        })?;
        file.sync_all().map_err(|source| KevError::Io {
            path: tmp_path.display().to_string(),
            source,
        })?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    drop(file);
    if let Err(source) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(KevError::Io {
            path: path.display().to_string(),
            source,
        });
    }
    Ok(())
}
