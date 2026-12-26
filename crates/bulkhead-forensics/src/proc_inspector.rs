//! Live Linux `/proc` & `memfd` fileless-execution inspector.
//!
//! Captures volatile process execution state atomically **before** a containment min-cut
//! terminates or freezes the process:
//! - `/proc/<pid>/exe` and `/proc/<pid>/maps` inspection for fileless execution markers:
//!   `memfd:` images, `(deleted)` executable binaries/shared libraries, anonymous `rwxp`/`r-xp`
//!   memory regions, and executable heap/stack mappings
//! - `/proc/<pid>/cmdline`, `/proc/<pid>/environ` (redacting secret/credential values while
//!   strictly preserving `CAPLOCK_LINEAGE`), `/proc/<pid>/status` (`Uid`/`PPid`/`CapEff`),
//!   and `/proc/<pid>/fd` targets (including `memfd:`, `(deleted)`, and `anon_inode:bpf-*`)
//! - Bounded streaming BLAKE3 + SHA-256 digests (plus optional bounded raw byte capture) of
//!   accessible deleted/`memfd`/binary images prior to process teardown.
//!
//! Supports both live Linux `/proc` (`ProcInspector::live()`) and configurable `proc_root: &Path`
//! (`ProcInspector::with_proc_root(...)`) for deterministic hermetic tests without root privileges.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use bulkhead_protocol::{
    LineageError, LineageTaintV1, OcsfSeverityId, PersistenceArtifactKind,
    PersistenceArtifactRecord, LINEAGE_ENV_VAR,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::ForensicsError;

/// Default maximum bytes hashed per binary/`memfd` image (64 MiB streaming, constant RAM).
pub const DEFAULT_MAX_IMAGE_HASH_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum raw image bytes retained in memory for forensic archive attachment (2 MiB).
pub const DEFAULT_MAX_IMAGE_CAPTURE_BYTES: usize = 2 * 1024 * 1024;
/// Default maximum bytes read from `/proc/<pid>/maps` (4 MiB).
pub const DEFAULT_MAX_MAPS_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum bytes read from `/proc/<pid>/environ` or `/proc/<pid>/cmdline` (512 KiB).
pub const DEFAULT_MAX_TEXT_FILE_BYTES: usize = 512 * 1024;
/// Default maximum open file descriptors enumerated per process.
pub const DEFAULT_MAX_FDS: usize = 1024;

/// Redaction placeholder inserted for sensitive environment variable values.
pub const REDACTED_ENV_VALUE: &str = "[REDACTED]";

/// Configuration controlling bounds and capture behavior of [`ProcInspector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcInspectorConfig {
    /// Root path to Linux procfs (`"/proc"` for live inspection, or a synthetic fixture dir).
    pub proc_root: PathBuf,
    /// Maximum bytes streamed through BLAKE3/SHA-256 when hashing an accessible image.
    pub max_image_hash_bytes: u64,
    /// Maximum raw bytes retained in [`CapturedBinaryImage::raw_bytes`] when `capture_raw_images` is true.
    pub max_image_capture_bytes: usize,
    /// Whether to retain bounded raw bytes of captured `memfd:` / `(deleted)` images for bundle archiving.
    pub capture_raw_images: bool,
    /// Maximum bytes read from `/proc/<pid>/maps`.
    pub max_maps_bytes: usize,
    /// Maximum bytes read from `/proc/<pid>/cmdline`, `environ`, and `status`.
    pub max_text_file_bytes: usize,
    /// Maximum number of `/proc/<pid>/fd/*` entries inspected per PID.
    pub max_fds: usize,
}

impl Default for ProcInspectorConfig {
    fn default() -> Self {
        Self {
            proc_root: PathBuf::from("/proc"),
            max_image_hash_bytes: DEFAULT_MAX_IMAGE_HASH_BYTES,
            max_image_capture_bytes: DEFAULT_MAX_IMAGE_CAPTURE_BYTES,
            capture_raw_images: true,
            max_maps_bytes: DEFAULT_MAX_MAPS_BYTES,
            max_text_file_bytes: DEFAULT_MAX_TEXT_FILE_BYTES,
            max_fds: DEFAULT_MAX_FDS,
        }
    }
}

/// Real, effective, saved-set, and filesystem UID/GID tuple parsed from `/proc/<pid>/status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CredIdQuad {
    /// Real ID.
    pub real: u32,
    /// Effective ID.
    pub effective: u32,
    /// Saved set-ID.
    pub saved: u32,
    /// Filesystem ID.
    pub fs: u32,
}

/// Parsed subset of `/proc/<pid>/status` relevant to privilege and lineage forensics.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProcessStatus {
    /// Process `comm` name (`Name:`).
    pub name: String,
    /// Process state string (`State:`).
    pub state: Option<String>,
    /// Thread group ID (`Tgid:`).
    pub tgid: Option<u32>,
    /// Parent PID (`PPid:`).
    pub ppid: u32,
    /// User IDs (`Uid:`).
    pub uid: CredIdQuad,
    /// Group IDs (`Gid:`).
    pub gid: CredIdQuad,
    /// Effective Linux capability bitmask (`CapEff:`) parsed as `u64`.
    pub cap_eff: u64,
    /// Raw 16-char lowercase hex string of `CapEff`.
    pub cap_eff_hex: String,
    /// Permitted capability bitmask (`CapPrm:`).
    pub cap_prm: u64,
    /// Bounding capability bitmask (`CapBnd:`).
    pub cap_bnd: u64,
    /// Ambient capability bitmask (`CapAmb:`).
    pub cap_amb: u64,
    /// Whether `NoNewPrivs` is set (`1`).
    pub no_new_privs: Option<bool>,
    /// Seccomp filter mode (`0` disabled, `1` strict, `2` filter).
    pub seccomp_mode: Option<u8>,
    /// High-risk Linux capabilities active in `cap_eff` (e.g. `CAP_SYS_ADMIN`, `CAP_BPF`).
    pub notable_effective_caps: Vec<String>,
}

/// Single virtual memory mapping parsed from `/proc/<pid>/maps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryMapRegion {
    /// Inclusive start virtual address.
    pub start_addr: u64,
    /// Exclusive end virtual address.
    pub end_addr: u64,
    /// Mapping size (`end_addr - start_addr`).
    pub size_bytes: u64,
    /// Permission string (e.g. `"r-xp"`, `"rwxp"`, `"rw-p"`).
    pub perms: String,
    /// File offset in bytes.
    pub offset: u64,
    /// Device major:minor string.
    pub dev: String,
    /// Backing inode number (`0` for anonymous mappings).
    pub inode: u64,
    /// Optional backing pathname or pseudo-region (`[heap]`, `[stack]`, `[vdso]`, `/memfd:...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pathname: Option<String>,
    /// True if permission bits include execute (`x`).
    pub is_executable: bool,
    /// True if permission bits include write (`w`).
    pub is_writable: bool,
    /// True if mapping is anonymous (no backing file pathname).
    pub is_anonymous: bool,
    /// True if pathname indicates an in-memory `memfd:` file descriptor.
    pub is_memfd: bool,
    /// True if pathname indicates an unlinked `(deleted)` backing file.
    pub is_deleted: bool,
}

/// Classification of a fileless or volatile execution anomaly observed in `/proc/<pid>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FilelessMarkerKind {
    /// Process executable or executable mapping backed by `memfd_create` (`memfd:`).
    MemfdExecution,
    /// Open file descriptor pointing to an in-memory `memfd:` object.
    MemfdOpenFd,
    /// Executable binary or shared library unlinked from disk (`(deleted)`).
    DeletedExecutable,
    /// Anonymous writable-and-executable (`rwxp`/`rwxs`) memory region (JIT shellcode / reflective loader).
    AnonymousRwxRegion,
    /// Anonymous read-executable (`r-xp`/`--xp`) memory region excluding kernel `[vdso]`/`[vsyscall]`.
    AnonymousExecRegion,
    /// Writable-and-executable (`rwxp`) file-backed mapping or executable `[stack]`/`[heap]`.
    WritableExecutableRegion,
    /// Open `anon_inode:bpf-*` file descriptor (eBPF program, map, or link handle).
    BpfAnonInode,
    /// Executable launched directly from volatile scratch storage (`/dev/shm`, `/tmp`, `/var/tmp`).
    EphemeralPathExecutable,
}

/// Structured fileless-execution finding discovered during `/proc/<pid>` inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilelessExecutionMarker {
    /// Category of fileless execution indicator.
    pub kind: FilelessMarkerKind,
    /// OCSF severity rating for this marker.
    pub severity: OcsfSeverityId,
    /// Source within `/proc/<pid>` (`"exe"`, `"maps"`, or `"fd/<n>"`).
    pub source: String,
    /// Target path, pseudo-label, or memory address range.
    pub target: String,
    /// Optional memory permission flags (for `maps` markers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perms: Option<String>,
    /// Optional size in bytes (mapping size or captured image size).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    /// Optional BLAKE3 digest if the backing image was accessible and hashed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    /// Optional SHA-256 digest if the backing image was accessible and hashed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Inspected open file descriptor from `/proc/<pid>/fd/<n>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenFdRecord {
    /// Numeric file descriptor.
    pub fd: u32,
    /// Symlink target string from `readlink("/proc/<pid>/fd/<n>")`.
    pub target: String,
    /// True if target references a `memfd:` object.
    pub is_memfd: bool,
    /// True if target ends with ` (deleted)`.
    pub is_deleted: bool,
    /// True if target is an `anon_inode:bpf-*` handle.
    pub is_bpf_anon_inode: bool,
    /// Optional BLAKE3 digest if this fd pointed to an accessible `memfd:` or `(deleted)` image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    /// Optional SHA-256 digest if hashed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Optional byte size hashed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
}

/// Cryptographically hashed (and optionally raw-captured) image read from `/proc/<pid>/exe`
/// or `/proc/<pid>/fd/<n>` before containment terminates the process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedBinaryImage {
    /// Logical identifier (e.g. `"exe"`, `"fd/3"`).
    pub source: String,
    /// Resolved path or `memfd:` label.
    pub label: String,
    /// Corresponding `bulkhead-protocol` persistence artifact kind.
    pub artifact_kind: PersistenceArtifactKind,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest over hashed bytes.
    pub blake3: String,
    /// Canonical `"sha256:<64-lowercase-hex>"` digest over hashed bytes.
    pub sha256: String,
    /// Total bytes hashed.
    pub size_bytes: u64,
    /// True if image exceeded `max_image_hash_bytes` and hashing stopped at the cap.
    pub hash_truncated: bool,
    /// True if bytes begin with the Linux ELF magic (`\x7fELF`).
    pub is_elf_image: bool,
    /// Capture timestamp in Unix milliseconds.
    pub captured_at_ms: u64,
    /// Bounded raw bytes retained for bundle archiving (omitted from JSON serialization).
    #[serde(skip)]
    pub raw_bytes: Option<Vec<u8>>,
    /// True if `raw_bytes` was truncated at `max_image_capture_bytes`.
    pub raw_capture_truncated: bool,
}

/// Complete forensic snapshot of a single Linux process captured from `/proc/<pid>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessForensicSnapshot {
    /// Linux numeric PID.
    pub pid: u32,
    /// Snapshot capture timestamp (Unix ms).
    pub captured_at_ms: u64,
    /// Resolved target of `/proc/<pid>/exe` (if readable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_path: Option<String>,
    /// True if `exe_path` ends with `(deleted)`.
    pub exe_deleted: bool,
    /// True if `exe_path` references `memfd:`.
    pub exe_is_memfd: bool,
    /// Parsed `/proc/<pid>/status` fields.
    pub status: ProcessStatus,
    /// NUL-delimited arguments from `/proc/<pid>/cmdline`.
    pub cmdline: Vec<String>,
    /// Redacted `/proc/<pid>/environ` map (`CAPLOCK_LINEAGE` strictly preserved).
    pub environ: BTreeMap<String, String>,
    /// Number of sensitive environment variables whose values were redacted.
    pub redacted_env_count: usize,
    /// Unredacted `CAPLOCK_LINEAGE` value extracted from `/proc/<pid>/environ` (if present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caplock_lineage: Option<String>,
    /// Parsed virtual memory regions from `/proc/<pid>/maps`.
    pub maps: Vec<MemoryMapRegion>,
    /// Fileless and volatile execution anomalies identified on this process.
    pub fileless_markers: Vec<FilelessExecutionMarker>,
    /// Open file descriptors enumerated from `/proc/<pid>/fd`.
    pub open_fds: Vec<OpenFdRecord>,
    /// Digested (and optionally raw-captured) executable/`memfd`/deleted images.
    pub captured_images: Vec<CapturedBinaryImage>,
    /// Non-fatal warnings encountered during best-effort `/proc` reads (e.g., `EACCES`).
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl ProcessForensicSnapshot {
    /// Returns `true` if any fileless or volatile execution anomaly was detected.
    #[must_use]
    pub fn has_fileless_execution(&self) -> bool {
        !self.fileless_markers.is_empty()
    }

    /// Returns `true` if any `memfd:` execution or open `memfd:` file descriptor was observed.
    #[must_use]
    pub fn has_memfd_activity(&self) -> bool {
        self.exe_is_memfd
            || self.fileless_markers.iter().any(|m| {
                matches!(
                    m.kind,
                    FilelessMarkerKind::MemfdExecution | FilelessMarkerKind::MemfdOpenFd
                )
            })
    }

    /// Decode and SipHash-2-4 authenticate the preserved `CAPLOCK_LINEAGE` environment variable
    /// (if present) using the node-local 16-byte `session_key`.
    pub fn verify_caplock_lineage(
        &self,
        session_key: &[u8; 16],
    ) -> Result<Option<(LineageTaintV1, u16)>, LineageError> {
        match self.caplock_lineage.as_deref() {
            Some(hex_val) => LineageTaintV1::decode_and_verify_hex(hex_val, session_key).map(Some),
            None => Ok(None),
        }
    }

    /// Convert captured volatile images and unbacked anonymous executable regions into
    /// canonical `bulkhead-protocol` [`PersistenceArtifactRecord`] entries for EU CRA bundling.
    #[must_use]
    pub fn to_persistence_records(&self) -> Vec<PersistenceArtifactRecord> {
        let mut records = Vec::new();
        for img in &self.captured_images {
            records.push(PersistenceArtifactRecord {
                kind: img.artifact_kind,
                path_or_id: format!("pid:{}:{}:{}", self.pid, img.source, img.label),
                sha256: img.sha256.clone(),
                size_bytes: img.size_bytes,
                captured_at_ms: img.captured_at_ms,
            });
        }
        // Also record anonymous RWX / R-X memory regions (metadata commitment when memory isn't dumped).
        for marker in &self.fileless_markers {
            if matches!(
                marker.kind,
                FilelessMarkerKind::AnonymousRwxRegion
                    | FilelessMarkerKind::AnonymousExecRegion
                    | FilelessMarkerKind::WritableExecutableRegion
            ) {
                let descriptor = format!(
                    "pid:{}|{}|{}|{}|{}",
                    self.pid,
                    marker.source,
                    marker.target,
                    marker.perms.as_deref().unwrap_or(""),
                    marker.size_bytes.unwrap_or(0)
                );
                let sha = format!(
                    "sha256:{}",
                    hex::encode(Sha256::digest(descriptor.as_bytes()))
                );
                records.push(PersistenceArtifactRecord {
                    kind: PersistenceArtifactKind::ProtExecDump,
                    path_or_id: format!("pid:{}:{}:{}", self.pid, marker.source, marker.target),
                    sha256: sha,
                    size_bytes: marker.size_bytes.unwrap_or(0),
                    captured_at_ms: self.captured_at_ms,
                });
            } else if marker.kind == FilelessMarkerKind::BpfAnonInode {
                let descriptor = format!("pid:{}|{}|{}", self.pid, marker.source, marker.target);
                let sha = format!(
                    "sha256:{}",
                    hex::encode(Sha256::digest(descriptor.as_bytes()))
                );
                records.push(PersistenceArtifactRecord {
                    kind: PersistenceArtifactKind::LoadedBpfProg,
                    path_or_id: format!("pid:{}:{}:{}", self.pid, marker.source, marker.target),
                    sha256: sha,
                    size_bytes: 0,
                    captured_at_ms: self.captured_at_ms,
                });
            }
        }
        records
    }
}

/// Live or hermetic Linux `/proc` & `memfd` forensic process inspector.
#[derive(Debug, Clone)]
pub struct ProcInspector {
    config: ProcInspectorConfig,
}

impl Default for ProcInspector {
    fn default() -> Self {
        Self::live()
    }
}

impl ProcInspector {
    /// Create an inspector targeting the live host `/proc` filesystem.
    #[must_use]
    pub fn live() -> Self {
        Self {
            config: ProcInspectorConfig::default(),
        }
    }

    /// Create an inspector targeting a custom `proc_root` directory (for hermetic testing).
    #[must_use]
    pub fn with_proc_root(proc_root: impl Into<PathBuf>) -> Self {
        Self {
            config: ProcInspectorConfig {
                proc_root: proc_root.into(),
                ..ProcInspectorConfig::default()
            },
        }
    }

    /// Create an inspector with explicit configuration bounds.
    #[must_use]
    pub fn with_config(config: ProcInspectorConfig) -> Self {
        Self { config }
    }

    /// Borrow the active inspector configuration.
    #[must_use]
    pub fn config(&self) -> &ProcInspectorConfig {
        &self.config
    }

    /// Inspect the current running process (`std::process::id()`) on the configured `proc_root`.
    pub fn inspect_self(&self) -> Result<ProcessForensicSnapshot, ForensicsError> {
        self.inspect_pid(std::process::id())
    }

    /// Enumerate all numeric PID directories currently present under `proc_root`, sorted ascending.
    pub fn list_pids(&self) -> Result<Vec<u32>, ForensicsError> {
        let mut pids = Vec::new();
        let entries = fs::read_dir(&self.config.proc_root)
            .map_err(|e| ForensicsError::io_path(self.config.proc_root.display().to_string(), e))?;
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                continue;
            }
            let name = entry.file_name();
            if let Some(s) = name.to_str() {
                if !s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(pid) = s.parse::<u32>() {
                        pids.push(pid);
                    }
                }
            }
        }
        pids.sort_unstable();
        pids.dedup();
        Ok(pids)
    }

    /// Inspect all visible processes under `proc_root`, collecting snapshots for readable PIDs
    /// (skipping transient processes that exited during enumeration).
    pub fn inspect_all_pids(&self) -> Result<Vec<ProcessForensicSnapshot>, ForensicsError> {
        let pids = self.list_pids()?;
        let mut snapshots = Vec::with_capacity(pids.len());
        for pid in pids {
            match self.inspect_pid(pid) {
                Ok(snap) => snapshots.push(snap),
                Err(ForensicsError::ProcessNotFound { .. }) => continue,
                Err(_) => continue,
            }
        }
        Ok(snapshots)
    }

    /// Capture an atomic, bounded forensic snapshot of `/proc/<pid>`.
    pub fn inspect_pid(&self, pid: u32) -> Result<ProcessForensicSnapshot, ForensicsError> {
        let pid_dir = self.config.proc_root.join(pid.to_string());
        if !fs::symlink_metadata(&pid_dir).is_ok_and(|m| m.file_type().is_dir()) {
            return Err(ForensicsError::ProcessNotFound {
                pid,
                proc_root: self.config.proc_root.display().to_string(),
            });
        }

        let captured_at_ms = now_unix_ms();
        let mut warnings = Vec::new();
        let mut fileless_markers = Vec::new();
        let mut captured_images = Vec::new();

        // 1. Inspect `/proc/<pid>/exe`
        let exe_file_path = pid_dir.join("exe");
        let exe_path = match fs::read_link(&exe_file_path) {
            Ok(target) => Some(target.to_string_lossy().into_owned()),
            Err(err) => {
                // Allow synthetic fixtures where `exe` is a plain text marker file only if symlink failed
                // with InvalidInput; otherwise record warning without panicking.
                warnings.push(format!("readlink exe failed: {err}"));
                None
            }
        };
        let exe_deleted = exe_path.as_deref().is_some_and(is_deleted_marker);
        let exe_is_memfd = exe_path.as_deref().is_some_and(is_memfd_marker);

        // Digest `/proc/<pid>/exe` if accessible (always valuable before containment cut,
        // especially critical when exe is memfd or deleted!)
        let mut exe_blake3 = None;
        let mut exe_sha256 = None;
        let mut exe_size = None;
        if exe_path.is_some() {
            let want_raw = self.config.capture_raw_images && (exe_is_memfd || exe_deleted);
            let kind = if exe_is_memfd {
                PersistenceArtifactKind::MemfdDump
            } else {
                PersistenceArtifactKind::ProtExecDump
            };
            let label = exe_path.clone().unwrap_or_else(|| "exe".to_owned());
            match self.hash_and_capture_file(
                &exe_file_path,
                "exe",
                &label,
                kind,
                captured_at_ms,
                want_raw,
            ) {
                Ok(img) => {
                    exe_blake3 = Some(img.blake3.clone());
                    exe_sha256 = Some(img.sha256.clone());
                    exe_size = Some(img.size_bytes);
                    captured_images.push(img);
                }
                Err(err) => {
                    warnings.push(format!("digest exe failed: {err}"));
                }
            }
        }

        if let Some(ref exe) = exe_path {
            if exe_is_memfd {
                fileless_markers.push(FilelessExecutionMarker {
                    kind: FilelessMarkerKind::MemfdExecution,
                    severity: OcsfSeverityId::Critical,
                    source: "exe".to_owned(),
                    target: exe.clone(),
                    perms: None,
                    size_bytes: exe_size,
                    blake3: exe_blake3.clone(),
                    sha256: exe_sha256.clone(),
                });
            } else if exe_deleted {
                fileless_markers.push(FilelessExecutionMarker {
                    kind: FilelessMarkerKind::DeletedExecutable,
                    severity: OcsfSeverityId::High,
                    source: "exe".to_owned(),
                    target: exe.clone(),
                    perms: None,
                    size_bytes: exe_size,
                    blake3: exe_blake3.clone(),
                    sha256: exe_sha256.clone(),
                });
            } else if is_ephemeral_exec_path(exe) {
                fileless_markers.push(FilelessExecutionMarker {
                    kind: FilelessMarkerKind::EphemeralPathExecutable,
                    severity: OcsfSeverityId::Medium,
                    source: "exe".to_owned(),
                    target: exe.clone(),
                    perms: None,
                    size_bytes: exe_size,
                    blake3: exe_blake3.clone(),
                    sha256: exe_sha256.clone(),
                });
            }
        }

        // 2. Inspect `/proc/<pid>/status`
        let status =
            match read_bounded_bytes(&pid_dir.join("status"), self.config.max_text_file_bytes) {
                Ok(bytes) => parse_proc_status(&String::from_utf8_lossy(&bytes)),
                Err(err) => {
                    warnings.push(format!("read status failed: {err}"));
                    ProcessStatus::default()
                }
            };

        // 3. Inspect `/proc/<pid>/cmdline`
        let cmdline =
            match read_bounded_bytes(&pid_dir.join("cmdline"), self.config.max_text_file_bytes) {
                Ok(bytes) => parse_proc_cmdline(&bytes),
                Err(err) => {
                    warnings.push(format!("read cmdline failed: {err}"));
                    Vec::new()
                }
            };

        // 4. Inspect `/proc/<pid>/environ` with strict secret redaction & CAPLOCK_LINEAGE preservation
        let (environ, redacted_env_count, caplock_lineage) =
            match read_bounded_bytes(&pid_dir.join("environ"), self.config.max_text_file_bytes) {
                Ok(bytes) => parse_and_redact_environ(&bytes),
                Err(err) => {
                    warnings.push(format!("read environ failed: {err}"));
                    (BTreeMap::new(), 0, None)
                }
            };

        // 5. Inspect `/proc/<pid>/maps`
        let maps = match read_bounded_bytes(&pid_dir.join("maps"), self.config.max_maps_bytes) {
            Ok(bytes) => parse_proc_maps(&String::from_utf8_lossy(&bytes)),
            Err(err) => {
                warnings.push(format!("read maps failed: {err}"));
                Vec::new()
            }
        };

        for region in &maps {
            if let Some(marker) = classify_map_region(region) {
                fileless_markers.push(marker);
            }
        }

        // 6. Inspect `/proc/<pid>/fd`
        let open_fds = self.inspect_open_fds(
            &pid_dir,
            captured_at_ms,
            &mut fileless_markers,
            &mut captured_images,
            &mut warnings,
        );

        Ok(ProcessForensicSnapshot {
            pid,
            captured_at_ms,
            exe_path,
            exe_deleted,
            exe_is_memfd,
            status,
            cmdline,
            environ,
            redacted_env_count,
            caplock_lineage,
            maps,
            fileless_markers,
            open_fds,
            captured_images,
            warnings,
        })
    }

    fn inspect_open_fds(
        &self,
        pid_dir: &Path,
        captured_at_ms: u64,
        markers: &mut Vec<FilelessExecutionMarker>,
        captured_images: &mut Vec<CapturedBinaryImage>,
        warnings: &mut Vec<String>,
    ) -> Vec<OpenFdRecord> {
        let fd_dir = pid_dir.join("fd");
        let entries = match fs::read_dir(&fd_dir) {
            Ok(rd) => rd,
            Err(err) => {
                warnings.push(format!("read_dir fd failed: {err}"));
                return Vec::new();
            }
        };

        let mut fd_nums = Vec::new();
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let name = entry.file_name();
            if let Some(s) = name.to_str() {
                if !s.is_empty()
                    && (s == "0" || !s.starts_with('0'))
                    && s.bytes().all(|b| b.is_ascii_digit())
                {
                    if let Ok(fd_num) = s.parse::<u32>() {
                        fd_nums.push(fd_num);
                    }
                }
            }
        }
        fd_nums.sort_unstable();
        fd_nums.dedup();
        if fd_nums.len() > self.config.max_fds {
            warnings.push(format!(
                "truncated fd enumeration from {} to {}",
                fd_nums.len(),
                self.config.max_fds
            ));
            fd_nums.truncate(self.config.max_fds);
        }

        let mut records = Vec::with_capacity(fd_nums.len());
        for fd in fd_nums {
            let fd_path = fd_dir.join(fd.to_string());
            let Ok(link_target) = fs::read_link(&fd_path) else {
                continue;
            };
            let target = link_target.to_string_lossy().into_owned();
            let is_memfd = is_memfd_marker(&target);
            let is_deleted = is_deleted_marker(&target);
            let is_bpf = target.contains("anon_inode:bpf-");

            let mut blake3_opt = None;
            let mut sha256_opt = None;
            let mut size_opt = None;

            if is_memfd || is_deleted {
                let source = format!("fd/{fd}");
                let kind = if is_memfd {
                    PersistenceArtifactKind::MemfdDump
                } else {
                    PersistenceArtifactKind::ProtExecDump
                };
                match self.hash_and_capture_file(
                    &fd_path,
                    &source,
                    &target,
                    kind,
                    captured_at_ms,
                    self.config.capture_raw_images,
                ) {
                    Ok(img) => {
                        blake3_opt = Some(img.blake3.clone());
                        sha256_opt = Some(img.sha256.clone());
                        size_opt = Some(img.size_bytes);
                        captured_images.push(img);
                    }
                    Err(err) => {
                        warnings.push(format!("digest {source} ({target}) failed: {err}"));
                    }
                }
            }

            if is_memfd {
                markers.push(FilelessExecutionMarker {
                    kind: FilelessMarkerKind::MemfdOpenFd,
                    severity: OcsfSeverityId::Critical,
                    source: format!("fd/{fd}"),
                    target: target.clone(),
                    perms: None,
                    size_bytes: size_opt,
                    blake3: blake3_opt.clone(),
                    sha256: sha256_opt.clone(),
                });
            } else if is_bpf {
                markers.push(FilelessExecutionMarker {
                    kind: FilelessMarkerKind::BpfAnonInode,
                    severity: OcsfSeverityId::High,
                    source: format!("fd/{fd}"),
                    target: target.clone(),
                    perms: None,
                    size_bytes: None,
                    blake3: None,
                    sha256: None,
                });
            }

            records.push(OpenFdRecord {
                fd,
                target,
                is_memfd,
                is_deleted,
                is_bpf_anon_inode: is_bpf,
                blake3: blake3_opt,
                sha256: sha256_opt,
                size_bytes: size_opt,
            });
        }

        records
    }

    fn hash_and_capture_file(
        &self,
        path: &Path,
        source: &str,
        label: &str,
        artifact_kind: PersistenceArtifactKind,
        captured_at_ms: u64,
        capture_raw: bool,
    ) -> Result<CapturedBinaryImage, ForensicsError> {
        let meta = fs::metadata(path)
            .map_err(|e| ForensicsError::io_path(path.display().to_string(), e))?;
        if !meta.is_file() {
            return Err(ForensicsError::IntegrityViolation(format!(
                "refusing to read non-regular file `{}`",
                path.display()
            )));
        }
        let mut file =
            File::open(path).map_err(|e| ForensicsError::io_path(path.display().to_string(), e))?;

        let mut blake3_hasher = blake3::Hasher::new();
        let mut sha256_hasher = Sha256::new();
        let mut raw_bytes = if capture_raw { Some(Vec::new()) } else { None };
        let mut raw_capture_truncated = false;
        let mut hash_truncated = false;
        let mut total_hashed: u64 = 0;
        let mut first_four = [0u8; 4];
        let mut first_four_len = 0usize;

        let mut buf = [0u8; 8192];
        loop {
            let remaining = self
                .config
                .max_image_hash_bytes
                .saturating_sub(total_hashed);
            if remaining == 0 {
                // Peek 1 byte to check if more data exists beyond the cap.
                let mut probe = [0u8; 1];
                if file.read(&mut probe).unwrap_or(0) > 0 {
                    hash_truncated = true;
                }
                break;
            }
            let to_read = usize::try_from(remaining)
                .unwrap_or(buf.len())
                .min(buf.len());
            let n = file
                .read(&mut buf[..to_read])
                .map_err(|e| ForensicsError::io_path(path.display().to_string(), e))?;
            if n == 0 {
                break;
            }
            let chunk = &buf[..n];
            if first_four_len < 4 {
                let take = (4 - first_four_len).min(chunk.len());
                first_four[first_four_len..first_four_len + take].copy_from_slice(&chunk[..take]);
                first_four_len += take;
            }
            blake3_hasher.update(chunk);
            sha256_hasher.update(chunk);
            total_hashed = total_hashed.saturating_add(n as u64);

            if let Some(ref mut captured) = raw_bytes {
                let cap_rem = self
                    .config
                    .max_image_capture_bytes
                    .saturating_sub(captured.len());
                if cap_rem > 0 {
                    let take = cap_rem.min(chunk.len());
                    captured.extend_from_slice(&chunk[..take]);
                    if take < chunk.len() {
                        raw_capture_truncated = true;
                    }
                } else {
                    raw_capture_truncated = true;
                }
            }
        }

        let is_elf_image = first_four_len == 4 && first_four == *b"\x7fELF";
        let blake3 = format!(
            "blake3:{}",
            hex::encode(blake3_hasher.finalize().as_bytes())
        );
        let sha256 = format!("sha256:{}", hex::encode(sha256_hasher.finalize()));

        Ok(CapturedBinaryImage {
            source: source.to_owned(),
            label: label.to_owned(),
            artifact_kind,
            blake3,
            sha256,
            size_bytes: total_hashed,
            hash_truncated,
            is_elf_image,
            captured_at_ms,
            raw_bytes,
            raw_capture_truncated,
        })
    }
}

/// Returns `true` if a path or symlink target denotes an in-memory `memfd:` object.
#[must_use]
pub fn is_memfd_marker(target: &str) -> bool {
    target.starts_with("memfd:") || target.starts_with("/memfd:") || target.contains("/memfd:")
}

/// Returns `true` if a path or symlink target ends with Linux's unlinked ` (deleted)` marker.
#[must_use]
pub fn is_deleted_marker(target: &str) -> bool {
    target.ends_with(" (deleted)") || target.ends_with("(deleted)")
}

/// Returns `true` if an executable path resides in volatile scratch directories (`/dev/shm`, `/tmp`, `/var/tmp`).
#[must_use]
pub fn is_ephemeral_exec_path(path: &str) -> bool {
    path.starts_with("/dev/shm/") || path.starts_with("/tmp/") || path.starts_with("/var/tmp/")
}

/// Parse NUL-delimited `/proc/<pid>/cmdline` bytes into argument strings.
#[must_use]
pub fn parse_proc_cmdline(raw: &[u8]) -> Vec<String> {
    if raw.is_empty() {
        return Vec::new();
    }
    let trimmed = raw.strip_suffix(b"\0").unwrap_or(raw);
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split(|&b| b == 0)
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

/// Parse NUL-delimited `/proc/<pid>/environ` bytes, redacting secret values while strictly
/// preserving `CAPLOCK_LINEAGE`.
///
/// Returns `(redacted_env_map, redacted_count, caplock_lineage_value)`.
#[must_use]
pub fn parse_and_redact_environ(raw: &[u8]) -> (BTreeMap<String, String>, usize, Option<String>) {
    let mut map = BTreeMap::new();
    let mut redacted_count = 0usize;
    let mut caplock_lineage = None;

    for entry in raw.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let lossy = String::from_utf8_lossy(entry);
        let Some((key, val)) = lossy.split_once('=') else {
            continue;
        };
        if key.is_empty() {
            continue;
        }
        if key == LINEAGE_ENV_VAR {
            caplock_lineage = Some(val.to_owned());
            map.insert(key.to_owned(), val.to_owned());
            continue;
        }
        if should_redact_env(key, val) {
            redacted_count += 1;
            map.insert(key.to_owned(), REDACTED_ENV_VALUE.to_owned());
        } else {
            map.insert(key.to_owned(), val.to_owned());
        }
    }

    (map, redacted_count, caplock_lineage)
}

/// Determine whether an environment variable `(key, value)` should be redacted.
///
/// Strictly NEVER redacts `CAPLOCK_LINEAGE`. Redacts credential/token/key/password keys
/// as well as values carrying recognizable credential/token prefixes or embedded URI passwords.
#[must_use]
pub fn should_redact_env(key: &str, value: &str) -> bool {
    if key == LINEAGE_ENV_VAR {
        return false;
    }

    let upper = key.to_ascii_uppercase();

    // Explicitly avoid redacting standard POSIX working-directory vars `PWD` / `OLDPWD`.
    if upper == "PWD" || upper == "OLDPWD" {
        return false;
    }

    const SENSITIVE_KEY_TOKENS: &[&str] = &[
        "SECRET",
        "TOKEN",
        "PASS",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "PRIVKEY",
        "ACCESS_KEY",
        "SESSION_KEY",
        "SIGNING_KEY",
        "MASTER_KEY",
        "ENCRYPTION_KEY",
        "AUTH",
        "CREDENTIAL",
        "CREDS",
        "COOKIE",
        "BEARER",
        "JWT",
        "OAUTH",
        "DSN",
        "DATABASE_URL",
        "DB_URL",
        "REDIS_URL",
        "MONGO_URI",
        "POSTGRES_URL",
        "MYSQL_URL",
        "CONN_STR",
        "CONNECTION_STRING",
        "OPENAI_",
        "ANTHROPIC_",
        "AWS_SECRET",
        "AWS_SESSION",
        "AWS_ACCESS",
        "GCP_KEY",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "AZURE_CLIENT_SECRET",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "NPM_TOKEN",
        "PYPI_TOKEN",
        "VAULT_TOKEN",
        "STRIPE_",
        "SLACK_TOKEN",
        "WEBHOOK_SECRET",
        "TLS_KEY",
        "SSL_KEY",
        "PEM",
        "GPG_KEY",
        "SSH_KEY",
        "_KEY",
        "_PWD",
    ];

    if SENSITIVE_KEY_TOKENS.iter().any(|tok| upper.contains(tok)) {
        return true;
    }

    // Value-based credential heuristics (catches misnamed env vars holding real tokens/keys).
    const SENSITIVE_VALUE_PREFIXES: &[&str] = &[
        "sk-",
        "sk_",
        "rk_",
        "pk_live_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "AKIA",
        "ASIA",
        "eyJhbGci",
        "Bearer ",
        "Basic ",
        "-----BEGIN ",
    ];
    if SENSITIVE_VALUE_PREFIXES
        .iter()
        .any(|prefix| value.starts_with(prefix))
    {
        return true;
    }

    // URI with embedded user:pass@host credentials.
    if let Some((_, rest)) = value.split_once("://") {
        if let Some((authority, _)) = rest.split_once('@') {
            if authority.contains(':') && !authority.contains('/') {
                return true;
            }
        }
    }

    false
}

/// Parse `/proc/<pid>/status` text into a structured [`ProcessStatus`].
#[must_use]
pub fn parse_proc_status(content: &str) -> ProcessStatus {
    let mut status = ProcessStatus::default();
    for line in content.lines() {
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        match key {
            "Name" => status.name = val.to_owned(),
            "State" => status.state = Some(val.to_owned()),
            "Tgid" => status.tgid = val.parse::<u32>().ok(),
            "PPid" => {
                if let Ok(ppid) = val.parse::<u32>() {
                    status.ppid = ppid;
                }
            }
            "Uid" => {
                if let Some(quad) = parse_cred_quad(val) {
                    status.uid = quad;
                }
            }
            "Gid" => {
                if let Some(quad) = parse_cred_quad(val) {
                    status.gid = quad;
                }
            }
            "CapEff" => {
                status.cap_eff_hex = val.to_ascii_lowercase();
                if let Ok(mask) = u64::from_str_radix(val, 16) {
                    status.cap_eff = mask;
                    status.notable_effective_caps = decode_notable_capabilities(mask);
                }
            }
            "CapPrm" => {
                if let Ok(mask) = u64::from_str_radix(val, 16) {
                    status.cap_prm = mask;
                }
            }
            "CapBnd" => {
                if let Ok(mask) = u64::from_str_radix(val, 16) {
                    status.cap_bnd = mask;
                }
            }
            "CapAmb" => {
                if let Ok(mask) = u64::from_str_radix(val, 16) {
                    status.cap_amb = mask;
                }
            }
            "NoNewPrivs" => {
                status.no_new_privs = match val {
                    "1" => Some(true),
                    "0" => Some(false),
                    _ => None,
                };
            }
            "Seccomp" => {
                status.seccomp_mode = val.parse::<u8>().ok();
            }
            _ => {}
        }
    }
    status
}

fn parse_cred_quad(val: &str) -> Option<CredIdQuad> {
    let mut iter = val.split_ascii_whitespace();
    let real = iter.next()?.parse::<u32>().ok()?;
    let effective = iter.next()?.parse::<u32>().ok()?;
    let saved = iter.next()?.parse::<u32>().ok()?;
    let fs = iter.next()?.parse::<u32>().ok()?;
    Some(CredIdQuad {
        real,
        effective,
        saved,
        fs,
    })
}

fn decode_notable_capabilities(mask: u64) -> Vec<String> {
    const NOTABLE_CAPS: &[(u32, &str)] = &[
        (0, "CAP_CHOWN"),
        (1, "CAP_DAC_OVERRIDE"),
        (7, "CAP_SETUID"),
        (12, "CAP_NET_ADMIN"),
        (13, "CAP_NET_RAW"),
        (16, "CAP_SYS_MODULE"),
        (17, "CAP_SYS_RAWIO"),
        (19, "CAP_SYS_PTRACE"),
        (21, "CAP_SYS_ADMIN"),
        (38, "CAP_PERFMON"),
        (39, "CAP_BPF"),
    ];
    NOTABLE_CAPS
        .iter()
        .filter(|(bit, _)| *bit < 64 && (mask & (1u64 << bit)) != 0)
        .map(|(_, name)| (*name).to_owned())
        .collect()
}

/// Parse `/proc/<pid>/maps` contents into structured [`MemoryMapRegion`] entries.
#[must_use]
pub fn parse_proc_maps(content: &str) -> Vec<MemoryMapRegion> {
    content.lines().filter_map(parse_maps_line).collect()
}

fn next_ascii_token<'a>(line: &'a str, pos: &mut usize) -> Option<&'a str> {
    let bytes = line.as_bytes();
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
    if *pos >= bytes.len() {
        return None;
    }
    let start = *pos;
    while *pos < bytes.len() && !bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
    Some(&line[start..*pos])
}

fn is_valid_maps_perms(perms: &str) -> bool {
    let b = perms.as_bytes();
    b.len() == 4
        && matches!(b[0], b'r' | b'-')
        && matches!(b[1], b'w' | b'-')
        && matches!(b[2], b'x' | b'-')
        && matches!(b[3], b'p' | b's')
}

fn is_valid_maps_dev(dev: &str) -> bool {
    let Some((maj, min)) = dev.split_once(':') else {
        return false;
    };
    !maj.is_empty()
        && !min.is_empty()
        && u32::from_str_radix(maj, 16).is_ok()
        && u32::from_str_radix(min, 16).is_ok()
}

fn parse_maps_line(line: &str) -> Option<MemoryMapRegion> {
    let mut pos = 0usize;
    let addr_range = next_ascii_token(line, &mut pos)?;
    let perms = next_ascii_token(line, &mut pos)?;
    let offset_hex = next_ascii_token(line, &mut pos)?;
    let dev = next_ascii_token(line, &mut pos)?;
    let inode_str = next_ascii_token(line, &mut pos)?;

    if !is_valid_maps_perms(perms) || !is_valid_maps_dev(dev) {
        return None;
    }

    let (start_hex, end_hex) = addr_range.split_once('-')?;
    let start_addr = u64::from_str_radix(start_hex, 16).ok()?;
    let end_addr = u64::from_str_radix(end_hex, 16).ok()?;
    if start_addr > end_addr {
        return None;
    }
    let offset = u64::from_str_radix(offset_hex, 16).ok()?;
    let inode = inode_str.parse::<u64>().ok()?;

    let remainder = line.get(pos..).unwrap_or("").trim();
    let pathname = if remainder.is_empty() {
        None
    } else {
        Some(remainder.to_owned())
    };

    let is_executable = perms.as_bytes().get(2) == Some(&b'x');
    let is_writable = perms.as_bytes().get(1) == Some(&b'w');
    let is_anonymous = pathname.is_none()
        || pathname
            .as_deref()
            .is_some_and(|p| p.starts_with("[anon:") || p == "[anon]");
    let is_memfd = pathname.as_deref().is_some_and(is_memfd_marker);
    let is_deleted = pathname.as_deref().is_some_and(is_deleted_marker);

    Some(MemoryMapRegion {
        start_addr,
        end_addr,
        size_bytes: end_addr.saturating_sub(start_addr),
        perms: perms.to_owned(),
        offset,
        dev: dev.to_owned(),
        inode,
        pathname,
        is_executable,
        is_writable,
        is_anonymous,
        is_memfd,
        is_deleted,
    })
}

fn classify_map_region(region: &MemoryMapRegion) -> Option<FilelessExecutionMarker> {
    if !region.is_executable {
        return None;
    }

    // Kernel-provided special executable regions on Linux are normal and must not false-positive.
    if matches!(
        region.pathname.as_deref(),
        Some("[vdso]" | "[vsyscall]" | "[vectors]" | "[sigpage]")
    ) {
        return None;
    }

    let addr_label = format!("{:016x}-{:016x}", region.start_addr, region.end_addr);

    if region.is_memfd {
        return Some(FilelessExecutionMarker {
            kind: FilelessMarkerKind::MemfdExecution,
            severity: OcsfSeverityId::Critical,
            source: "maps".to_owned(),
            target: region
                .pathname
                .clone()
                .unwrap_or_else(|| addr_label.clone()),
            perms: Some(region.perms.clone()),
            size_bytes: Some(region.size_bytes),
            blake3: None,
            sha256: None,
        });
    }

    if region.is_deleted {
        return Some(FilelessExecutionMarker {
            kind: FilelessMarkerKind::DeletedExecutable,
            severity: OcsfSeverityId::High,
            source: "maps".to_owned(),
            target: region
                .pathname
                .clone()
                .unwrap_or_else(|| addr_label.clone()),
            perms: Some(region.perms.clone()),
            size_bytes: Some(region.size_bytes),
            blake3: None,
            sha256: None,
        });
    }

    if region.is_anonymous && region.is_writable {
        return Some(FilelessExecutionMarker {
            kind: FilelessMarkerKind::AnonymousRwxRegion,
            severity: OcsfSeverityId::Critical,
            source: "maps".to_owned(),
            target: match &region.pathname {
                Some(p) => format!("{addr_label} {p}"),
                None => addr_label,
            },
            perms: Some(region.perms.clone()),
            size_bytes: Some(region.size_bytes),
            blake3: None,
            sha256: None,
        });
    }

    if region.is_anonymous {
        return Some(FilelessExecutionMarker {
            kind: FilelessMarkerKind::AnonymousExecRegion,
            severity: OcsfSeverityId::High,
            source: "maps".to_owned(),
            target: match &region.pathname {
                Some(p) => format!("{addr_label} {p}"),
                None => addr_label,
            },
            perms: Some(region.perms.clone()),
            size_bytes: Some(region.size_bytes),
            blake3: None,
            sha256: None,
        });
    }

    if region.is_writable || matches!(region.pathname.as_deref(), Some("[heap]" | "[stack]")) {
        return Some(FilelessExecutionMarker {
            kind: FilelessMarkerKind::WritableExecutableRegion,
            severity: OcsfSeverityId::High,
            source: "maps".to_owned(),
            target: region
                .pathname
                .clone()
                .unwrap_or_else(|| addr_label.clone()),
            perms: Some(region.perms.clone()),
            size_bytes: Some(region.size_bytes),
            blake3: None,
            sha256: None,
        });
    }

    None
}

fn read_bounded_bytes(path: &Path, max_bytes: usize) -> Result<Vec<u8>, ForensicsError> {
    let mut file =
        File::open(path).map_err(|e| ForensicsError::io_path(path.display().to_string(), e))?;
    let mut out = Vec::new();
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    file.by_ref()
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|e| ForensicsError::io_path(path.display().to_string(), e))?;
    Ok(out)
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
