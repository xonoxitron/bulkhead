//! Persistent cross-process disk cache for [`RamKevProfiler`].
//!
//! Serializes cached `(dev, ino, size, mtime_sec, mtime_nsec) -> ElfObjectInfo` records into an
//! integrity-protected JSON envelope (`"bulkhead.ram_kev.cache/v1"`) verified with a BLAKE3
//! digest over the canonical (RFC 8785 JCS) JSON representation of `entries`.
//!
//! Writes use an exclusive sibling `.tmp.<pid>.<seq>` file with `0o600` permissions, `sync_all()`,
//! and atomic `fs::rename()` so concurrent CLI invocations never observe torn or half-written
//! cache files.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{BufWriter, Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bulkhead_protocol::is_valid_blake3_digest;
use serde::{Deserialize, Serialize};

use crate::error::KevError;
use crate::ram_kev::{ElfCacheKey, ElfObjectInfo, RamKevProfiler};

/// Canonical schema URI for persistent RAM-KEV disk cache files.
pub const RAM_KEV_CACHE_SCHEMA_V1: &str = "bulkhead.ram_kev.cache/v1";

/// Envelope schema version number for [`RAM_KEV_CACHE_SCHEMA_V1`].
pub const RAM_KEV_CACHE_VERSION_V1: u32 = 1;

/// Maximum disk cache file size read into memory (32 MiB hard safety cap).
pub const MAX_DISK_CACHE_READ_BYTES: u64 = 32 * 1024 * 1024;

static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Single persisted ELF parse record inside [`RamKevDiskCacheEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskCacheEntry {
    /// Authoritative POSIX stat cache key `(dev, ino, size, mtime_sec, mtime_nsec)`.
    pub key: ElfCacheKey,
    /// Logical on-disk ELF file size in bytes.
    pub file_bytes: u64,
    /// `true` when the ELF header declared `e_type == ET_DYN`.
    pub is_et_dyn: bool,
    /// Parsed ELF metadata and dynamic symbol graph.
    pub info: ElfObjectInfo,
}

/// Integrity-protected on-disk RAM-KEV ELF cache envelope (`"bulkhead.ram_kev.cache/v1"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RamKevDiskCacheEnvelope {
    /// Canonical schema URI ([`RAM_KEV_CACHE_SCHEMA_V1`]).
    pub schema: String,
    /// Schema version (`1`).
    pub version: u32,
    /// Unix timestamp (seconds) when this cache file was persisted.
    pub saved_at_secs: u64,
    /// Number of records in `entries`.
    pub entry_count: usize,
    /// Deterministically sorted cached ELF records.
    pub entries: Vec<DiskCacheEntry>,
    /// Canonical `"blake3:<64-hex>"` digest over canonical JSON (RFC 8785 JCS) of `entries`.
    pub entries_blake3: String,
}

// Borrowed serialization views with fields strictly in alphabetical (UTF-16 code-unit) order so
// single-pass `serde_json::to_writer` into `blake3::Hasher` produces exact byte-for-byte RFC 8785
// JCS output with zero intermediate `serde_json::Value` DOM allocation.
#[derive(Serialize)]
struct CanonicalKeyView {
    dev: u64,
    ino: u64,
    mtime_nsec: i64,
    mtime_sec: i64,
    size: u64,
}

#[derive(Serialize)]
struct CanonicalElfInfoView<'a> {
    build_id: Option<&'a str>,
    dt_needed: &'a [String],
    dt_rpath: &'a [String],
    exported_symbols: &'a BTreeSet<String>,
    file_blake3: &'a str,
    imported_symbols: &'a BTreeSet<String>,
    is_64: bool,
    is_shared_library: bool,
    path: &'a str,
    selective_digest: bool,
    soname: Option<&'a str>,
}

#[derive(Serialize)]
struct CanonicalEntryView<'a> {
    file_bytes: u64,
    info: CanonicalElfInfoView<'a>,
    is_et_dyn: bool,
    key: CanonicalKeyView,
}

struct Blake3IoWriter<'a>(&'a mut blake3::Hasher);

impl std::io::Write for Blake3IoWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Compute the deterministic `"blake3:<64-hex>"` digest over the canonical (RFC 8785 JCS) JSON
/// encoding of `entries`.
pub fn compute_entries_blake3(entries: &[DiskCacheEntry]) -> Result<String, KevError> {
    let views: Vec<CanonicalEntryView<'_>> = entries
        .iter()
        .map(|e| CanonicalEntryView {
            file_bytes: e.file_bytes,
            info: CanonicalElfInfoView {
                build_id: e.info.build_id.as_deref(),
                dt_needed: &e.info.dt_needed,
                dt_rpath: &e.info.dt_rpath,
                exported_symbols: &e.info.exported_symbols,
                file_blake3: &e.info.file_blake3,
                imported_symbols: &e.info.imported_symbols,
                is_64: e.info.is_64,
                is_shared_library: e.info.is_shared_library,
                path: &e.info.path,
                selective_digest: e.info.selective_digest,
                soname: e.info.soname.as_deref(),
            },
            is_et_dyn: e.is_et_dyn,
            key: CanonicalKeyView {
                dev: e.key.dev,
                ino: e.key.ino,
                mtime_nsec: e.key.mtime_nsec,
                mtime_sec: e.key.mtime_sec,
                size: e.key.size,
            },
        })
        .collect();

    let mut hasher = blake3::Hasher::new();
    let mut writer = Blake3IoWriter(&mut hasher);
    serde_json::to_writer(&mut writer, &views)?;
    Ok(format!("blake3:{}", hasher.finalize().to_hex()))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn create_atomic_temp_file(target_path: &Path) -> Result<(PathBuf, File), KevError> {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent != Path::new(".") {
        fs::create_dir_all(parent).map_err(|source| KevError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    }

    let base_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ram_kev_cache.json");
    let pid = std::process::id();

    for _ in 0..64 {
        let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = if seq == 0 {
            format!(".{base_name}.tmp.{pid}")
        } else {
            format!(".{base_name}.tmp.{pid}.{seq}")
        };
        let tmp_path = parent.join(tmp_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
        {
            Ok(file) => {
                // Explicitly enforce 0o600 regardless of process umask.
                file.set_permissions(Permissions::from_mode(0o600))
                    .map_err(|source| {
                        let _ = fs::remove_file(&tmp_path);
                        KevError::Io {
                            path: tmp_path.display().to_string(),
                            source,
                        }
                    })?;
                return Ok((tmp_path, file));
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

    Err(KevError::Io {
        path: target_path.display().to_string(),
        source: std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary cache file after 64 attempts",
        ),
    })
}

/// Validate that `path` (if present) is a regular file and NOT a symlink, FIFO, socket, or
/// directory, without calling `File::open` (preventing symlink following and FIFO open deadlocks).
fn reject_symlink_or_non_regular_if_exists(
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

/// Read, validate, and decode a [`RamKevDiskCacheEnvelope`] from `path` with bounded I/O
/// (`<= 32 MiB`) and BLAKE3 integrity verification. Returns `Ok(None)` when `path` does not exist.
///
/// Refuses symlinks and non-regular files (such as FIFOs or directories) with a hard
/// [`KevError::Io`] (`InvalidInput`) error BEFORE opening, preventing symlink attacks and
/// blocking-open DoS.
pub fn read_cache_envelope(path: &Path) -> Result<Option<RamKevDiskCacheEnvelope>, KevError> {
    let path_str = path.display().to_string();
    let Some(lmeta) = reject_symlink_or_non_regular_if_exists(path, "RAM-KEV cache file")? else {
        return Ok(None);
    };

    let file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(KevError::Io {
                path: path_str,
                source,
            });
        }
    };

    let meta = file.metadata().map_err(|source| KevError::Io {
        path: path_str.clone(),
        source,
    })?;
    if !meta.is_file() {
        return Err(KevError::Io {
            path: path_str,
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "RAM-KEV cache path is not a regular file",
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
                    "RAM-KEV cache path changed identity between lstat and open (possible TOCTOU symlink swap)",
                ),
            });
        }
    }
    #[cfg(not(unix))]
    let _ = lmeta;
    if meta.len() > MAX_DISK_CACHE_READ_BYTES {
        return Err(KevError::CacheCorrupt {
            path: path_str,
            reason: format!(
                "cache file size {} exceeds maximum bounded limit ({MAX_DISK_CACHE_READ_BYTES} bytes)",
                meta.len()
            ),
        });
    }

    let cap = usize::try_from(meta.len().min(MAX_DISK_CACHE_READ_BYTES)).unwrap_or(0);
    let mut raw = Vec::with_capacity(cap);
    (&file)
        .take(MAX_DISK_CACHE_READ_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|source| KevError::Io {
            path: path_str.clone(),
            source,
        })?;
    if (raw.len() as u64) > MAX_DISK_CACHE_READ_BYTES {
        return Err(KevError::CacheCorrupt {
            path: path_str,
            reason: format!(
                "cache file grew past maximum bounded limit ({MAX_DISK_CACHE_READ_BYTES} bytes)"
            ),
        });
    }

    let envelope: RamKevDiskCacheEnvelope =
        serde_json::from_slice(&raw).map_err(|err| KevError::CacheCorrupt {
            path: path_str.clone(),
            reason: format!("invalid cache JSON: {err}"),
        })?;

    if envelope.schema != RAM_KEV_CACHE_SCHEMA_V1 {
        return Err(KevError::CacheCorrupt {
            path: path_str,
            reason: format!(
                "unsupported cache schema `{}` (expected `{RAM_KEV_CACHE_SCHEMA_V1}`)",
                envelope.schema
            ),
        });
    }
    if envelope.version != RAM_KEV_CACHE_VERSION_V1 {
        return Err(KevError::CacheCorrupt {
            path: path_str,
            reason: format!(
                "unsupported cache version {} (expected {RAM_KEV_CACHE_VERSION_V1})",
                envelope.version
            ),
        });
    }
    if envelope.entry_count != envelope.entries.len() {
        return Err(KevError::CacheCorrupt {
            path: path_str,
            reason: format!(
                "entry_count mismatch: header declares {}, payload has {}",
                envelope.entry_count,
                envelope.entries.len()
            ),
        });
    }
    if !is_valid_blake3_digest(&envelope.entries_blake3) {
        return Err(KevError::CacheCorrupt {
            path: path_str,
            reason: format!(
                "malformed entries_blake3 digest `{}`",
                envelope.entries_blake3
            ),
        });
    }

    let computed = compute_entries_blake3(&envelope.entries)?;
    if computed != envelope.entries_blake3 {
        return Err(KevError::CacheCorrupt {
            path: path_str,
            reason: format!(
                "BLAKE3 integrity digest mismatch: expected `{}`, computed `{computed}`",
                envelope.entries_blake3
            ),
        });
    }

    Ok(Some(envelope))
}

/// Atomically persist `envelope` to `path` using a `0o600` sibling `.tmp.<pid>` file,
/// `sync_all()`, and `fs::rename()`. Refuses to overwrite symlinks or non-regular files.
pub fn write_cache_envelope_atomic(
    envelope: &RamKevDiskCacheEnvelope,
    path: &Path,
) -> Result<(), KevError> {
    let _ = reject_symlink_or_non_regular_if_exists(path, "RAM-KEV cache destination")?;
    let (tmp_path, file) = create_atomic_temp_file(path)?;
    let write_res: Result<(), KevError> = (|| {
        let mut writer = BufWriter::new(&file);
        serde_json::to_writer(&mut writer, envelope)?;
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

impl RamKevProfiler {
    /// Load cached ELF parse records from a persistent disk cache file (`<= 32 MiB`), verifying
    /// schema, version, and BLAKE3 integrity digest over canonical JSON of `entries`.
    ///
    /// Returns `Ok(0)` if `path` does not exist yet. Returns [`KevError::CacheCorrupt`] on
    /// corruption, truncation, schema mismatch, oversized file, or digest tampering.
    pub fn load_cache_file(&self, path: &Path) -> Result<usize, KevError> {
        let Some(envelope) = read_cache_envelope(path)? else {
            return Ok(0);
        };
        Ok(self.load_disk_cache_entries(envelope.entries))
    }

    /// Atomically save the profiler's current in-memory ELF parse cache to `path` via a `0o600`
    /// sibling `.tmp.<pid>` file, `sync_all()`, and `fs::rename()`.
    ///
    /// Returns the number of cached ELF records written.
    pub fn save_cache_file(&self, path: &Path) -> Result<usize, KevError> {
        let mut entries = self.snapshot_disk_cache_entries();
        entries.sort_by(|a, b| {
            (
                a.key.dev,
                a.key.ino,
                a.key.size,
                a.key.mtime_sec,
                a.key.mtime_nsec,
            )
                .cmp(&(
                    b.key.dev,
                    b.key.ino,
                    b.key.size,
                    b.key.mtime_sec,
                    b.key.mtime_nsec,
                ))
        });

        let entry_count = entries.len();
        let entries_blake3 = compute_entries_blake3(&entries)?;
        let envelope = RamKevDiskCacheEnvelope {
            schema: RAM_KEV_CACHE_SCHEMA_V1.to_owned(),
            version: RAM_KEV_CACHE_VERSION_V1,
            saved_at_secs: now_unix_secs(),
            entry_count,
            entries,
            entries_blake3,
        };
        write_cache_envelope_atomic(&envelope, path)?;
        Ok(entry_count)
    }
}
