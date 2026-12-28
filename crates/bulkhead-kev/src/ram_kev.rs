//! Live Linux ELF & `/proc/<pid>/maps` RAM-KEV Reachability Profiler (`ram_kev.rs`).
//!
//! Uses `goblin` to parse real Linux ELF executables and shared libraries (`.so`), extracting:
//! - `NT_GNU_BUILD_ID` (from `PT_NOTE` program headers and `.note.gnu.build-id` sections)
//! - Dynamic library dependencies (`DT_NEEDED`) and `DT_SONAME`
//! - Exported and imported dynamic symbols (`dynsym` / `dynstrtab`)
//!
//! Parses live Linux `/proc/<pid>/maps` (including `/proc/self/maps` and configurable
//! `proc_root` + optional `sysroot` for hermetic testing) to determine which ELF objects are
//! actually mapped executable (`r-xp` / readable+executable) in live process RAM, and
//! cross-references against a KEV/CVE symbol advisory catalog plus `BuildTrustBundle/v1`'s
//! [`BulkheadHandoff`] (`kev_symbol_map` + `elf_build_ids`).
//!
//! Deterministically classifies findings into:
//! - [`KevReachabilityStatus::ReachableInRam`] (`REACHABLE_IN_RAM`)
//! - [`KevReachabilityStatus::LoadedSymbolUnused`] (`LOADED_SYMBOL_UNUSED`)
//! - [`KevReachabilityStatus::OnDiskNotMapped`] (`ON_DISK_NOT_MAPPED`)
//! - [`KevReachabilityStatus::UntrustedElfBuildId`] (`UNTRUSTED_ELF_BUILD_ID`)

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use bulkhead_protocol::{blake3_digest_str, BulkheadHandoff, KevSymbolEntry};
use goblin::container::{Container, Ctx, Endian};
use goblin::elf::dynamic::{DT_RPATH, DT_RUNPATH};
use goblin::elf::header::ET_DYN;
use goblin::elf::note::{NoteDataIterator, NT_GNU_BUILD_ID};
use goblin::elf::program_header::PT_NOTE;
use goblin::elf::section_header::{SHN_UNDEF, SHT_DYNSYM, SHT_NOTE};
use goblin::elf::sym::{STB_GLOBAL, STB_WEAK, STT_FILE, STT_SECTION};
use goblin::elf::{Dynamic, Elf, ProgramHeader, SectionHeader, Symtab};
use goblin::strtab::Strtab;
use parking_lot::RwLock;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::cache::DiskCacheEntry;
use crate::error::KevError;
use crate::selective_elf::{
    inspect_elf_file_selective, MAX_GNU_HASH_CHAIN_WALK, MAX_SELECTIVE_ELF_FILE_SIZE,
};

/// GNU unique symbol binding (`STB_GNU_UNIQUE = 10`).
const STB_GNU_UNIQUE: u8 = 10;

/// Default maximum number of parsed ELF objects retained in [`RamKevProfiler`]'s bounded FIFO cache.
pub const DEFAULT_MAX_ELF_CACHE_ENTRIES: usize = 4_096;

/// Maximum worker threads spawned during parallel multi-PID ELF discovery.
const MAX_PARALLEL_ELF_WORKERS: usize = 8;

/// Maximum ELF file size read into memory per mapped object (256 MiB safety cap).
pub const MAX_ELF_READ_BYTES: u64 = 256 * 1024 * 1024;

/// Cache key uniquely identifying an immutable on-disk ELF file state via POSIX stat metadata.
///
/// Capturing `(dev, ino, size, mtime_sec, mtime_nsec)` guarantees that both atomic package
/// upgrades (replace-by-rename changes `ino`) and in-place overwrites (changes `size` or `mtime`)
/// invalidate stale cache entries immediately with zero stale-read risk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ElfCacheKey {
    /// Backing filesystem device ID (`st_dev`).
    pub dev: u64,
    /// Inode number (`st_ino`).
    pub ino: u64,
    /// File length in bytes (`st_size`).
    pub size: u64,
    /// Last modification time seconds (`st_mtime`).
    pub mtime_sec: i64,
    /// Last modification time nanoseconds (`st_mtime_nsec`).
    pub mtime_nsec: i64,
}

/// Telemetry counters describing ELF parse cache efficiency inside [`RamKevProfiler`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfCacheStats {
    /// Total cache hits avoiding re-opening, hashing, and parsing an ELF file.
    pub hits: u64,
    /// Total cache misses requiring disk read, BLAKE3 hashing, and dynamic ELF parsing.
    pub misses: u64,
    /// Current number of cached ELF objects retained (bounded by `max_cache_entries`).
    pub cached_entries: usize,
    /// Total ELF file bytes actually read from disk on cache misses.
    pub bytes_read: u64,
    /// Total logical ELF file bytes avoided via cache hits.
    pub bytes_saved_by_cache: u64,
    /// Total logical ELF file bytes skipped on cold misses via bounded selective reading.
    #[serde(default)]
    pub selective_bytes_skipped: u64,
}

#[derive(Debug, Clone)]
struct CachedElfRecord {
    info: Arc<ElfObjectInfo>,
    file_bytes: u64,
    is_et_dyn: bool,
}

impl CachedElfRecord {
    fn for_logical_path(&self, logical_path: &str) -> Arc<ElfObjectInfo> {
        if self.info.path == logical_path {
            return Arc::clone(&self.info);
        }
        let mut cloned = (*self.info).clone();
        cloned.path = logical_path.to_owned();
        cloned.is_shared_library =
            cloned.soname.is_some() || (self.is_et_dyn && path_looks_like_shared_lib(logical_path));
        Arc::new(cloned)
    }
}

#[derive(Debug)]
struct ElfCacheInner {
    max_entries: usize,
    entries: FxHashMap<ElfCacheKey, CachedElfRecord>,
    fifo_order: VecDeque<ElfCacheKey>,
}

impl ElfCacheInner {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            entries: FxHashMap::default(),
            fifo_order: VecDeque::new(),
        }
    }

    fn insert_fifo(&mut self, key: ElfCacheKey, record: CachedElfRecord) {
        if self.max_entries == 0 {
            return;
        }
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.entries.entry(key) {
            e.insert(record);
            return;
        }
        while self.entries.len() >= self.max_entries {
            if let Some(evicted) = self.fifo_order.pop_front() {
                self.entries.remove(&evicted);
            } else {
                break;
            }
        }
        self.fifo_order.push_back(key);
        self.entries.insert(key, record);
    }
}

#[derive(Debug)]
struct ElfCache {
    inner: RwLock<ElfCacheInner>,
    hits: AtomicU64,
    misses: AtomicU64,
    bytes_read: AtomicU64,
    bytes_saved_by_cache: AtomicU64,
    selective_bytes_skipped: AtomicU64,
}

impl ElfCache {
    fn new(max_entries: usize) -> Self {
        Self {
            inner: RwLock::new(ElfCacheInner::new(max_entries)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
            bytes_saved_by_cache: AtomicU64::new(0),
            selective_bytes_skipped: AtomicU64::new(0),
        }
    }

    fn get(&self, key: &ElfCacheKey) -> Option<CachedElfRecord> {
        self.inner.read().entries.get(key).cloned()
    }

    fn record_hit(&self, file_bytes: u64) {
        self.hits.fetch_add(1, Ordering::Relaxed);
        self.bytes_saved_by_cache
            .fetch_add(file_bytes, Ordering::Relaxed);
    }

    fn record_miss_and_insert(
        &self,
        key: ElfCacheKey,
        record: CachedElfRecord,
        actual_bytes_read: u64,
        selective_bytes_skipped: u64,
    ) {
        self.misses.fetch_add(1, Ordering::Relaxed);
        self.bytes_read
            .fetch_add(actual_bytes_read, Ordering::Relaxed);
        self.selective_bytes_skipped
            .fetch_add(selective_bytes_skipped, Ordering::Relaxed);
        self.inner.write().insert_fifo(key, record);
    }

    fn record_miss_uncacheable(&self, actual_bytes_read: u64, selective_bytes_skipped: u64) {
        self.misses.fetch_add(1, Ordering::Relaxed);
        self.bytes_read
            .fetch_add(actual_bytes_read, Ordering::Relaxed);
        self.selective_bytes_skipped
            .fetch_add(selective_bytes_skipped, Ordering::Relaxed);
    }

    fn snapshot_disk_entries(&self) -> Vec<DiskCacheEntry> {
        let guard = self.inner.read();
        let mut out = Vec::with_capacity(guard.entries.len());
        for (&key, rec) in &guard.entries {
            out.push(DiskCacheEntry {
                key,
                file_bytes: rec.file_bytes,
                is_et_dyn: rec.is_et_dyn,
                info: (*rec.info).clone(),
            });
        }
        out
    }

    fn load_disk_entries(&self, entries: Vec<DiskCacheEntry>) -> usize {
        let mut guard = self.inner.write();
        if guard.max_entries == 0 {
            return 0;
        }
        let mut loaded = 0usize;
        for entry in entries {
            guard.insert_fifo(
                entry.key,
                CachedElfRecord {
                    info: Arc::new(entry.info),
                    file_bytes: entry.file_bytes,
                    is_et_dyn: entry.is_et_dyn,
                },
            );
            loaded += 1;
        }
        loaded.min(guard.entries.len())
    }

    fn stats(&self) -> ElfCacheStats {
        let cached_entries = self.inner.read().entries.len();
        ElfCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            cached_entries,
            bytes_read: self.bytes_read.load(Ordering::Relaxed),
            bytes_saved_by_cache: self.bytes_saved_by_cache.load(Ordering::Relaxed),
            selective_bytes_skipped: self.selective_bytes_skipped.load(Ordering::Relaxed),
        }
    }

    fn clear(&self) {
        let mut guard = self.inner.write();
        guard.entries.clear();
        guard.fifo_order.clear();
    }
}

mod arc_vec_serde {
    use std::sync::Arc;

    use serde::ser::SerializeSeq as _;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<S, T>(items: &[Arc<T>], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        T: Serialize,
    {
        let mut seq = serializer.serialize_seq(Some(items.len()))?;
        for item in items {
            seq.serialize_element(item.as_ref())?;
        }
        seq.end()
    }

    pub(super) fn deserialize<'de, D, T>(deserializer: D) -> Result<Vec<Arc<T>>, D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de>,
    {
        let items = Vec::<T>::deserialize(deserializer)?;
        Ok(items.into_iter().map(Arc::new).collect())
    }
}

/// Deterministic RAM-KEV reachability classification for CVE advisories and live binaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum KevReachabilityStatus {
    /// Vulnerable library is mapped executable in live RAM AND at least one vulnerable entry
    /// symbol is imported/called by a mapped executable in that process.
    #[serde(rename = "REACHABLE_IN_RAM")]
    ReachableInRam,
    /// Vulnerable library is mapped executable in live RAM, but none of the vulnerable entry
    /// symbols are imported by any mapped object in that process.
    #[serde(rename = "LOADED_SYMBOL_UNUSED")]
    LoadedSymbolUnused,
    /// Advisory package is not mapped executable into any live process (slashing static CVE noise).
    #[serde(rename = "ON_DISK_NOT_MAPPED")]
    OnDiskNotMapped,
    /// Live mapped ELF binary/library carries a `NT_GNU_BUILD_ID` absent from `BuildTrustBundle/v1`.
    #[serde(rename = "UNTRUSTED_ELF_BUILD_ID")]
    UntrustedElfBuildId,
}

/// Parsed virtual memory mapping region from `/proc/<pid>/maps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcMapRegion {
    /// Start virtual address (inclusive).
    pub start_addr: u64,
    /// End virtual address (exclusive).
    pub end_addr: u64,
    /// 4-character Linux permission flags (e.g., `r-xp`, `r--p`, `rw-p`).
    pub perms: String,
    /// File offset in bytes.
    pub offset: u64,
    /// Backing device `major:minor`.
    pub dev: String,
    /// Backing file inode (`0` for anonymous/pseudo mappings).
    pub inode: u64,
    /// Raw pathname field as reported by the kernel (if present).
    pub pathname: Option<String>,
    /// Canonical file path with any trailing `" (deleted)"` marker removed.
    pub canonical_path: Option<String>,
    /// True if the kernel marked this backing file as unlinked (`" (deleted)"`).
    pub is_deleted: bool,
}

impl ProcMapRegion {
    /// Returns `true` if this mapping has the execute (`x`) permission bit set.
    #[must_use]
    pub fn is_executable(&self) -> bool {
        self.perms.as_bytes().get(2) == Some(&b'x')
    }

    /// Returns `true` if this mapping is both readable and executable (e.g., `r-xp`, `rwxp`, `r-xs`).
    #[must_use]
    pub fn is_readable_executable(&self) -> bool {
        self.perms.as_bytes().first() == Some(&b'r') && self.is_executable()
    }

    /// Returns `true` if this mapping is strictly private read-execute (`r-xp`).
    #[must_use]
    pub fn is_rx_private(&self) -> bool {
        self.perms == "r-xp"
    }

    /// Returns `true` if this region maps an on-disk file-backed executable ELF candidate
    /// (excluding kernel pseudo-mappings like `[vdso]`, `[vsyscall]`, and anonymous `memfd:`).
    #[must_use]
    pub fn is_file_backed_exec_candidate(&self) -> bool {
        if !self.is_readable_executable() {
            return false;
        }
        let Some(path) = self.canonical_path.as_deref() else {
            return false;
        };
        path.starts_with('/') && !path.starts_with("/memfd:")
    }
}

/// Extracted metadata and dynamic symbol graph from a real Linux ELF executable or `.so`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfObjectInfo {
    /// Filesystem path of the inspected ELF object.
    pub path: String,
    /// Extracted lowercase hex `NT_GNU_BUILD_ID` (if present).
    pub build_id: Option<String>,
    /// Canonical `"blake3:<64-hex>"` digest of the ELF file bytes (or domain-separated selective
    /// metadata digest when `selective_digest == true`).
    pub file_blake3: String,
    /// `DT_SONAME` if declared by a shared library.
    pub soname: Option<String>,
    /// `DT_NEEDED` dynamic shared library dependencies.
    pub dt_needed: Vec<String>,
    /// `DT_RPATH` and `DT_RUNPATH` runtime library search paths (colon-split).
    #[serde(default)]
    pub dt_rpath: Vec<String>,
    /// Exported (defined global/weak/unique) dynamic symbols from `.dynsym`.
    pub exported_symbols: BTreeSet<String>,
    /// Imported (undefined `SHN_UNDEF` global/weak) dynamic symbols from `.dynsym`.
    pub imported_symbols: BTreeSet<String>,
    /// True if this ELF object is a shared library (`.so` / `DT_SONAME` / non-PIE `ET_DYN`).
    pub is_shared_library: bool,
    /// True if the ELF is 64-bit.
    pub is_64: bool,
    /// True when `file_blake3` is a domain-separated metadata digest produced by the bounded
    /// selective reader (`selective_elf`); `false` when computed over the full file bytes.
    #[serde(default)]
    pub selective_digest: bool,
}

impl ElfObjectInfo {
    /// Returns the filename component of `path` (e.g., `libc.so.6`).
    #[must_use]
    pub fn file_name(&self) -> &str {
        Path::new(&self.path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&self.path)
    }

    /// Returns `true` if this ELF imports `symbol` in `.dynsym`.
    #[must_use]
    pub fn imports_symbol(&self, symbol: &str) -> bool {
        self.imported_symbols.contains(symbol)
    }

    /// Returns `true` if this ELF exports `symbol` in `.dynsym`.
    #[must_use]
    pub fn exports_symbol(&self, symbol: &str) -> bool {
        self.exported_symbols.contains(symbol)
    }
}

/// Snapshot of a single live Linux process's executable RAM mappings and parsed ELF objects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRamSnapshot {
    /// Process ID (`0` when inspected via `/proc/self` and PID could not be resolved).
    pub pid: u32,
    /// Resolved executable path from `/proc/<pid>/exe` (if accessible).
    pub exe_path: Option<String>,
    /// All parsed virtual memory regions from `/proc/<pid>/maps`.
    pub map_regions: Vec<ProcMapRegion>,
    /// Parsed ELF objects mapped executable (`r-xp` / `r*x*`) in this process's address space.
    pub mapped_elfs: Vec<ElfObjectInfo>,
    /// Non-fatal regions that were mapped executable but could not be parsed as ELF
    /// (e.g., unlinked files, unreadable permissions, or non-ELF executable mappings).
    pub skipped_exec_paths: Vec<String>,
}

impl ProcessRamSnapshot {
    /// Returns all unique dynamic symbols imported by any executable ELF mapped in this process.
    #[must_use]
    pub fn all_imported_symbols(&self) -> BTreeSet<&str> {
        let mut syms = BTreeSet::new();
        for elf in &self.mapped_elfs {
            for sym in &elf.imported_symbols {
                syms.insert(sym.as_str());
            }
        }
        syms
    }

    /// Returns all unique dynamic symbols exported by any executable ELF mapped in this process.
    #[must_use]
    pub fn all_exported_symbols(&self) -> BTreeSet<&str> {
        let mut syms = BTreeSet::new();
        for elf in &self.mapped_elfs {
            for sym in &elf.exported_symbols {
                syms.insert(sym.as_str());
            }
        }
        syms
    }
}

/// Zero-clone snapshot of a live Linux process's executable ELF mappings sharing cached
/// `Arc<ElfObjectInfo>` records across processes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedProcessRamSnapshot {
    /// Process ID (`0` when inspected via `/proc/self` and PID could not be resolved).
    pub pid: u32,
    /// Resolved executable path from `/proc/<pid>/exe` (if accessible).
    pub exe_path: Option<String>,
    /// Shared parsed ELF objects mapped executable (`r-xp` / `r*x*`) in this process's RAM.
    #[serde(with = "arc_vec_serde")]
    pub mapped_elfs: Vec<Arc<ElfObjectInfo>>,
    /// Non-fatal regions mapped executable that could not be parsed as ELF.
    pub skipped_exec_paths: Vec<String>,
    /// Executable file-backed mappings marked `" (deleted)"` by the kernel (excluding `/memfd:`).
    #[serde(default)]
    pub deleted_exec_paths: Vec<String>,
    /// Anonymous executable `/memfd:*` mappings observed in `/proc/<pid>/maps`.
    #[serde(default)]
    pub memfd_exec_paths: Vec<String>,
}

/// Result of fast zero-allocation byte scanning of a `/proc/<pid>/maps` buffer for
/// readable+executable (`r*x*`) mappings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastExecMapsScan {
    /// Deduplicated, sorted canonical file paths of file-backed executable mappings
    /// (excluding `/memfd:` and kernel pseudo-mappings like `[vdso]`).
    pub exec_file_paths: Vec<String>,
    /// Deduplicated, sorted canonical paths of readable+executable file mappings marked
    /// `" (deleted)"` by the kernel (excluding `/memfd:`).
    pub deleted_exec_paths: Vec<String>,
    /// Deduplicated, sorted canonical paths of readable+executable `/memfd:*` anonymous
    /// mappings (with any trailing `" (deleted)"` marker removed).
    pub memfd_exec_paths: Vec<String>,
}

impl SharedProcessRamSnapshot {
    /// Returns all unique dynamic symbols imported by any executable ELF mapped in this process.
    #[must_use]
    pub fn all_imported_symbols(&self) -> BTreeSet<&str> {
        let mut syms = BTreeSet::new();
        for elf in &self.mapped_elfs {
            for sym in &elf.imported_symbols {
                syms.insert(sym.as_str());
            }
        }
        syms
    }

    /// Returns all unique dynamic symbols exported by any executable ELF mapped in this process.
    #[must_use]
    pub fn all_exported_symbols(&self) -> BTreeSet<&str> {
        let mut syms = BTreeSet::new();
        for elf in &self.mapped_elfs {
            for sym in &elf.exported_symbols {
                syms.insert(sym.as_str());
            }
        }
        syms
    }
}

/// A KEV / CVE symbol-level vulnerability advisory entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KevAdvisory {
    /// Public CVE identifier (e.g., `CVE-2026-41022`).
    pub cve_id: String,
    /// True if listed in CISA KEV catalog.
    pub kev_catalog_entry: bool,
    /// Package URL (e.g., `pkg:deb/debian/openssl@3.0.11`).
    pub purl: String,
    /// Shared library / binary filename patterns (e.g., `["libssl.so", "libcrypto.so"]`).
    /// If empty, a pattern is automatically derived from `purl`.
    #[serde(default)]
    pub library_patterns: Vec<String>,
    /// Vulnerable entry-point symbols indicating reachability when imported/called in RAM.
    pub vulnerable_symbols: Vec<String>,
    /// Optional specific vulnerable `NT_GNU_BUILD_ID` lowercase hex values.
    #[serde(default)]
    pub affected_build_ids: Vec<String>,
}

/// Catalog of KEV/CVE advisories plus optional `BuildTrustBundle/v1` trusted Build-ID allowlist.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KevCatalog {
    /// Optional schema URI identifying external catalog producers
    /// (e.g., `"xonoxitron.bulkhead.kev-catalog.v1"` exported by `BORESIGHT`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// Optional producer engine identifier (e.g., `"boresight/0.6.0"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_engine: Option<String>,
    /// Advisory records to evaluate against live RAM snapshots.
    pub advisories: Vec<KevAdvisory>,
    /// Optional allowlist of trusted ELF `NT_GNU_BUILD_ID` lowercase hex strings.
    #[serde(default)]
    pub trusted_elf_build_ids: BTreeSet<String>,
}

impl KevCatalog {
    /// Construct an empty KEV/CVE advisory catalog.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a CVE/KEV symbol advisory to the catalog.
    pub fn add_advisory(&mut self, advisory: KevAdvisory) {
        self.advisories.push(advisory);
    }

    /// Add a trusted ELF `NT_GNU_BUILD_ID` to the allowlist.
    pub fn add_trusted_build_id(&mut self, build_id: impl AsRef<str>) {
        let normalized = build_id.as_ref().trim().to_ascii_lowercase();
        if !normalized.is_empty() {
            self.trusted_elf_build_ids.insert(normalized);
        }
    }

    /// Ingest `elf_build_ids` and `kev_symbol_map` from a verified `BuildTrustBundle/v1`
    /// [`BulkheadHandoff`].
    ///
    /// Existing advisories whose `purl` matches a [`KevSymbolEntry`] have their
    /// `vulnerable_symbols` enriched with any newly listed `entry_symbols`; unmatched PURLs are
    /// added as synthetic bundle-sourced advisories so they are never silently dropped.
    pub fn merge_bulkhead_handoff(&mut self, handoff: &BulkheadHandoff) {
        for bid in &handoff.elf_build_ids {
            self.add_trusted_build_id(bid);
        }

        for entry in &handoff.kev_symbol_map {
            self.merge_kev_symbol_entry(entry);
        }
    }

    fn merge_kev_symbol_entry(&mut self, entry: &KevSymbolEntry) {
        let mut matched_existing = false;
        for adv in &mut self.advisories {
            if adv.purl == entry.purl {
                matched_existing = true;
                for sym in &entry.entry_symbols {
                    if !adv.vulnerable_symbols.contains(sym) {
                        adv.vulnerable_symbols.push(sym.clone());
                    }
                }
            }
        }
        if !matched_existing {
            self.advisories.push(KevAdvisory {
                cve_id: format!("BUNDLE-KEV:{}", entry.purl),
                kev_catalog_entry: true,
                purl: entry.purl.clone(),
                library_patterns: infer_library_patterns_from_purl(&entry.purl),
                vulnerable_symbols: entry.entry_symbols.clone(),
                affected_build_ids: Vec::new(),
            });
        }
    }
}

/// Deterministic reachability or trust verdict for a single CVE advisory or untrusted live ELF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RamKevFinding {
    /// Classification verdict.
    pub status: KevReachabilityStatus,
    /// Advisory CVE ID (present for CVE evaluations; `None` for untrusted-ELF-only findings).
    pub cve_id: Option<String>,
    /// Target package URL (if derived from a CVE/KEV advisory).
    pub purl: Option<String>,
    /// True if backed by a CISA KEV catalog advisory.
    pub kev_catalog_entry: bool,
    /// Live PIDs where the ELF was mapped executable.
    pub matched_pids: Vec<u32>,
    /// Live mapped ELF paths matching this finding.
    pub matched_elf_paths: Vec<String>,
    /// Observed `NT_GNU_BUILD_ID` hex values on matched live ELFs.
    pub matched_build_ids: Vec<String>,
    /// Vulnerable symbols actually imported by a live mapped executable (`REACHABLE_IN_RAM`).
    pub imported_vulnerable_symbols: Vec<String>,
    /// Vulnerable symbols exported by the mapped library but NOT imported (`LOADED_SYMBOL_UNUSED`).
    pub unused_vulnerable_symbols: Vec<String>,
    /// True if any matched live ELF failed the `BuildTrustBundle` `elf_build_ids` check.
    pub untrusted_build_id: bool,
    /// Concise deterministic explanation for operators / CLI / OCSF reporting.
    pub detail: String,
}

/// Aggregated report produced by [`RamKevProfiler::evaluate_reachability`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RamKevReport {
    /// Total live processes inspected.
    pub processes_scanned: usize,
    /// Total distinct executable ELF objects parsed across scanned processes.
    pub mapped_elf_objects: usize,
    /// Total CVE/KEV advisories evaluated.
    pub total_advisories_evaluated: usize,
    /// Count of advisories classified `REACHABLE_IN_RAM`.
    pub reachable_in_ram_count: usize,
    /// Count of advisories classified `LOADED_SYMBOL_UNUSED`.
    pub loaded_symbol_unused_count: usize,
    /// Count of advisories classified `ON_DISK_NOT_MAPPED`.
    pub on_disk_not_mapped_count: usize,
    /// Count of live mapped ELF objects classified `UNTRUSTED_ELF_BUILD_ID`.
    pub untrusted_elf_count: usize,
    /// Percentage of static CVE advisories eliminated from urgent remediation
    /// (`(LOADED_SYMBOL_UNUSED + ON_DISK_NOT_MAPPED) / total_advisories * 100.0`).
    pub noise_reduction_pct: f64,
    /// Per-advisory reachability findings (deterministic ordering).
    pub advisory_findings: Vec<RamKevFinding>,
    /// Untrusted live ELF Build-ID findings (`UNTRUSTED_ELF_BUILD_ID`).
    pub untrusted_elf_findings: Vec<RamKevFinding>,
}

impl RamKevReport {
    /// Returns all findings across both CVE advisories and untrusted ELF binaries.
    #[must_use]
    pub fn all_findings(&self) -> Vec<&RamKevFinding> {
        self.advisory_findings
            .iter()
            .chain(self.untrusted_elf_findings.iter())
            .collect()
    }

    /// Look up the reachability finding for a specific `cve_id`.
    #[must_use]
    pub fn finding_for_cve(&self, cve_id: &str) -> Option<&RamKevFinding> {
        self.advisory_findings
            .iter()
            .find(|f| f.cve_id.as_deref() == Some(cve_id))
    }
}

/// Live Linux `/proc` & ELF RAM-KEV reachability profiler with a bounded `(dev, ino, size, mtime)`
/// ELF parse cache and two-phase deduplicated parallel multi-PID scanning.
#[derive(Debug, Clone)]
pub struct RamKevProfiler {
    proc_root: PathBuf,
    sysroot: Option<PathBuf>,
    elf_cache: Arc<ElfCache>,
    full_file_hash: bool,
}

impl Default for RamKevProfiler {
    fn default() -> Self {
        Self::new()
    }
}

impl RamKevProfiler {
    /// Create a profiler inspecting the live host `/proc` filesystem with a bounded 4,096-entry
    /// ELF parse cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            proc_root: PathBuf::from("/proc"),
            sysroot: None,
            elf_cache: Arc::new(ElfCache::new(DEFAULT_MAX_ELF_CACHE_ENTRIES)),
            full_file_hash: false,
        }
    }

    /// Create a profiler bound to a custom `proc_root` (e.g., hermetic tempdir fixture).
    #[must_use]
    pub fn with_proc_root(proc_root: impl Into<PathBuf>) -> Self {
        Self {
            proc_root: proc_root.into(),
            sysroot: None,
            elf_cache: Arc::new(ElfCache::new(DEFAULT_MAX_ELF_CACHE_ENTRIES)),
            full_file_hash: false,
        }
    }

    /// Configure an optional `sysroot` prefix used to resolve absolute ELF paths found inside
    /// `/proc/<pid>/maps` during hermetic or container-rootfs profiling.
    #[must_use]
    pub fn with_sysroot(mut self, sysroot: impl Into<PathBuf>) -> Self {
        self.sysroot = Some(sysroot.into());
        self
    }

    /// Configure a custom maximum capacity for the bounded FIFO ELF parse cache (replaces this
    /// handle's cache with a fresh empty cache bounded to `max_entries`).
    #[must_use]
    pub fn with_max_cache_entries(mut self, max_entries: usize) -> Self {
        self.elf_cache = Arc::new(ElfCache::new(max_entries));
        self
    }

    /// Enable or disable strict full-file BLAKE3 hashing mode (default: `false`).
    ///
    /// When `false` (default), ELF files larger than 64 KiB (up to 2 GiB) use bounded selective
    /// `Seek + Read` parsing with a deterministic domain-separated metadata BLAKE3 digest
    /// (`selective_digest = true`). When `true`, ELFs up to [`MAX_ELF_READ_BYTES`] (256 MiB) are
    /// read in full and hashed end-to-end (`selective_digest = false`).
    #[must_use]
    pub fn with_full_file_hash(mut self, enabled: bool) -> Self {
        self.full_file_hash = enabled;
        self
    }

    /// Returns `true` if strict full-file BLAKE3 hashing mode is enabled.
    #[must_use]
    pub fn is_full_file_hash(&self) -> bool {
        self.full_file_hash
    }

    fn max_allowed_elf_file_size(&self) -> u64 {
        if self.full_file_hash {
            MAX_ELF_READ_BYTES
        } else {
            MAX_SELECTIVE_ELF_FILE_SIZE
        }
    }

    pub(crate) fn snapshot_disk_cache_entries(&self) -> Vec<DiskCacheEntry> {
        self.elf_cache.snapshot_disk_entries()
    }

    pub(crate) fn load_disk_cache_entries(&self, entries: Vec<DiskCacheEntry>) -> usize {
        self.elf_cache.load_disk_entries(entries)
    }

    /// Return the configured `/proc` root path.
    #[must_use]
    pub fn proc_root(&self) -> &Path {
        &self.proc_root
    }

    /// Return current ELF parse cache hit/miss and bytes-saved telemetry counters.
    #[must_use]
    pub fn cache_stats(&self) -> ElfCacheStats {
        self.elf_cache.stats()
    }

    /// Evict all cached ELF entries from the shared parse cache (setting `cached_entries` to `0`
    /// while preserving monotonic lifetime hit/miss telemetry counters).
    pub fn clear_cache(&self) {
        self.elf_cache.clear();
    }

    /// Inspect the current running process via `<proc_root>/self/maps` and `<proc_root>/self/exe`.
    pub fn inspect_self(&self) -> Result<ProcessRamSnapshot, KevError> {
        let self_dir = self.proc_root.join("self");
        let pid = std::process::id();
        self.inspect_proc_dir(&self_dir, pid)
    }

    /// Inspect the current running process returning a zero-clone [`SharedProcessRamSnapshot`].
    pub fn inspect_self_shared(&self) -> Result<SharedProcessRamSnapshot, KevError> {
        let self_dir = self.proc_root.join("self");
        let pid = std::process::id();
        self.inspect_proc_dir_shared(&self_dir, pid)
    }

    /// Inspect a specific process via `<proc_root>/<pid>/maps` and `<proc_root>/<pid>/exe`.
    pub fn inspect_pid(&self, pid: u32) -> Result<ProcessRamSnapshot, KevError> {
        let pid_dir = self.proc_root.join(pid.to_string());
        self.inspect_proc_dir(&pid_dir, pid)
    }

    /// Inspect a specific process returning a zero-clone [`SharedProcessRamSnapshot`].
    pub fn inspect_pid_shared(&self, pid: u32) -> Result<SharedProcessRamSnapshot, KevError> {
        let pid_dir = self.proc_root.join(pid.to_string());
        self.inspect_proc_dir_shared(&pid_dir, pid)
    }

    /// Scan all readable numeric PID directories under `proc_root` using a two-phase deduplicated
    /// parallel ELF parser backed by the shared `(dev, ino, size, mtime)` cache.
    ///
    /// Gracefully skips processes that exit mid-scan or require elevated privileges (`EACCES`).
    pub fn inspect_all_readable_pids(&self) -> Result<Vec<ProcessRamSnapshot>, KevError> {
        let discovered = self.discover_and_parse_all_pids(true)?;
        let mut snapshots = Vec::with_capacity(discovered.len());
        for proc_res in discovered {
            let mapped_elfs = proc_res
                .mapped_elfs
                .into_iter()
                .map(|arc| (*arc).clone())
                .collect();
            snapshots.push(ProcessRamSnapshot {
                pid: proc_res.pid,
                exe_path: proc_res.exe_path,
                map_regions: proc_res.map_regions,
                mapped_elfs,
                skipped_exec_paths: proc_res.skipped_exec_paths,
            });
        }
        Ok(snapshots)
    }

    /// Scan all readable numeric PID directories under `proc_root`, returning zero-clone
    /// [`SharedProcessRamSnapshot`] entries backed by shared `Arc<ElfObjectInfo>` cache records.
    pub fn inspect_all_readable_pids_shared(
        &self,
    ) -> Result<Vec<SharedProcessRamSnapshot>, KevError> {
        let discovered = self.discover_and_parse_all_pids(false)?;
        let mut snapshots = Vec::with_capacity(discovered.len());
        for proc_res in discovered {
            snapshots.push(SharedProcessRamSnapshot {
                pid: proc_res.pid,
                exe_path: proc_res.exe_path,
                mapped_elfs: proc_res.mapped_elfs,
                skipped_exec_paths: proc_res.skipped_exec_paths,
                deleted_exec_paths: proc_res.deleted_exec_paths,
                memfd_exec_paths: proc_res.memfd_exec_paths,
            });
        }
        Ok(snapshots)
    }

    fn discover_and_parse_all_pids(
        &self,
        keep_map_regions: bool,
    ) -> Result<Vec<AssembledPidSnapshot>, KevError> {
        let pids = self.list_readable_numeric_pids()?;
        if pids.is_empty() {
            return Ok(Vec::new());
        }

        // Phase 1A: Parallel lock-free `/proc/<pid>/maps` scanning with a single reusable `Vec<u8>`
        // buffer per worker thread. When `keep_map_regions == false`, uses zero-alloc byte
        // scanning (`scan_proc_maps_exec_bytes`) rejecting non-`r*x*` lines before UTF-8/allocs.
        let mut raw_pids: Vec<Option<RawPidDiscovery>> = (0..pids.len()).map(|_| None).collect();
        let phase1a_workers = std::thread::available_parallelism()
            .map_or(4, |n| n.get())
            .min(MAX_PARALLEL_ELF_WORKERS)
            .min(pids.len())
            .max(1);

        if pids.len() < 8 || phase1a_workers <= 1 {
            let mut maps_buf = Vec::with_capacity(32 * 1024);
            for (idx, &pid) in pids.iter().enumerate() {
                raw_pids[idx] =
                    discover_single_pid(&self.proc_root, pid, keep_map_regions, &mut maps_buf);
            }
        } else {
            let next_idx = AtomicUsize::new(0);
            let pids_ref = &pids;
            let proc_root_ref = &self.proc_root;
            let batches: Vec<Vec<(usize, Option<RawPidDiscovery>)>> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(phase1a_workers);
                for _ in 0..phase1a_workers {
                    let next_ref = &next_idx;
                    handles.push(scope.spawn(move || {
                        let mut maps_buf = Vec::with_capacity(32 * 1024);
                        let mut local = Vec::new();
                        loop {
                            let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= pids_ref.len() {
                                break;
                            }
                            let pid = pids_ref[idx];
                            let res = discover_single_pid(
                                proc_root_ref,
                                pid,
                                keep_map_regions,
                                &mut maps_buf,
                            );
                            local.push((idx, res));
                        }
                        local
                    }));
                }
                let mut out = Vec::with_capacity(phase1a_workers);
                for handle in handles {
                    if let Ok(batch) = handle.join() {
                        out.push(batch);
                    }
                }
                out
            });

            for batch in batches {
                for (idx, res) in batch {
                    raw_pids[idx] = res;
                }
            }
        }

        // Preserve deterministic sorted-PID order and collect unique mapped executable paths.
        let ordered_pids: Vec<RawPidDiscovery> = raw_pids.into_iter().flatten().collect();
        let mut unique_paths: Vec<String> = Vec::new();
        let mut seen_paths: FxHashSet<String> = FxHashSet::default();
        for disc in &ordered_pids {
            for p in &disc.exec_file_paths {
                if seen_paths.insert(p.clone()) {
                    unique_paths.push(p.clone());
                }
            }
        }

        // Phase 1B: Deduplicated `fs::metadata` ONCE per unique mapped path (parallel when >= 64).
        type StatCandidate = Option<(ElfCacheKey, PathBuf)>;
        let max_file_size = self.max_allowed_elf_file_size();
        let stat_map: FxHashMap<String, StatCandidate> = if unique_paths.len() >= 64 {
            let stat_workers = std::thread::available_parallelism()
                .map_or(4, |n| n.get())
                .min(MAX_PARALLEL_ELF_WORKERS)
                .min(unique_paths.len())
                .max(1);
            let next_idx = AtomicUsize::new(0);
            let paths_ref = &unique_paths;
            let batches: Vec<Vec<(usize, StatCandidate)>> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(stat_workers);
                for _ in 0..stat_workers {
                    let next_ref = &next_idx;
                    handles.push(scope.spawn(move || {
                        let mut local = Vec::new();
                        loop {
                            let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= paths_ref.len() {
                                break;
                            }
                            let mapped_path = &paths_ref[idx];
                            let disk_path = self.resolve_mapped_path(mapped_path);
                            let stat_res = stat_elf_candidate(&disk_path, max_file_size);
                            local.push((idx, stat_res));
                        }
                        local
                    }));
                }
                let mut out = Vec::with_capacity(stat_workers);
                for handle in handles {
                    if let Ok(batch) = handle.join() {
                        out.push(batch);
                    }
                }
                out
            });

            let mut map =
                FxHashMap::with_capacity_and_hasher(unique_paths.len(), Default::default());
            for batch in batches {
                for (idx, res) in batch {
                    map.insert(unique_paths[idx].clone(), res);
                }
            }
            map
        } else {
            let mut map =
                FxHashMap::with_capacity_and_hasher(unique_paths.len(), Default::default());
            for mapped_path in &unique_paths {
                let disk_path = self.resolve_mapped_path(mapped_path);
                let stat_res = stat_elf_candidate(&disk_path, max_file_size);
                map.insert(mapped_path.clone(), stat_res);
            }
            map
        };

        // Build per-PID mapping list and unique inode candidates in deterministic order.
        let mut discovered_pids: Vec<DiscoveredPid> = Vec::with_capacity(ordered_pids.len());
        let mut unique_candidates: Vec<(ElfCacheKey, PathBuf, String)> = Vec::new();
        let mut seen_candidate_keys: FxHashSet<ElfCacheKey> = FxHashSet::default();

        for disc in ordered_pids {
            let mut mappings = Vec::with_capacity(disc.exec_file_paths.len());
            for mapped_path in disc.exec_file_paths {
                match stat_map.get(&mapped_path).and_then(Option::as_ref) {
                    Some((key, disk_path)) => {
                        if seen_candidate_keys.insert(*key) {
                            unique_candidates.push((*key, disk_path.clone(), mapped_path.clone()));
                        }
                        mappings.push(DiscoveredMapping::Candidate {
                            logical_path: mapped_path,
                            key: *key,
                        });
                    }
                    None => {
                        debug!(
                            pid = disc.pid,
                            mapped_path = %mapped_path,
                            "skipping non-ELF, oversized, or unreadable executable mapping"
                        );
                        mappings.push(DiscoveredMapping::Skipped(mapped_path));
                    }
                }
            }

            discovered_pids.push(DiscoveredPid {
                pid: disc.pid,
                exe_path: disc.exe_path,
                map_regions: disc.map_regions,
                deleted_exec_paths: disc.deleted_exec_paths,
                memfd_exec_paths: disc.memfd_exec_paths,
                mappings,
            });
        }

        // Phase 1C: Brief pure-memory read lock to partition unique candidates into hits vs misses.
        let mut miss_work: Vec<(ElfCacheKey, PathBuf, String)> = Vec::new();
        let mut pre_cached: FxHashMap<ElfCacheKey, CachedElfRecord> = FxHashMap::default();
        {
            let cache_guard = self.elf_cache.inner.read();
            for (key, disk_path, mapped_path) in unique_candidates {
                if let Some(existing) = cache_guard.entries.get(&key) {
                    pre_cached.insert(key, existing.clone());
                } else {
                    miss_work.push((key, disk_path, mapped_path));
                }
            }
        }

        // Phase 2: Two-phase deduplicated parallel selective parse of unique cache-miss ELFs.
        // Each worker verifies post-read `fstat` matches pre-open `(dev, ino, size, mtime)` to
        // guarantee zero TOCTOU cache poisoning.
        let mut fresh_parsed: FxHashMap<ElfCacheKey, Option<CachedElfRecord>> =
            FxHashMap::default();
        if !miss_work.is_empty() {
            let workers = std::thread::available_parallelism()
                .map_or(4, |n| n.get())
                .min(MAX_PARALLEL_ELF_WORKERS)
                .min(miss_work.len())
                .max(1);
            let force_full_hash = self.full_file_hash;

            let mut indexed_results: Vec<Option<ParsedElfOutcome>> =
                (0..miss_work.len()).map(|_| None).collect();
            if workers <= 1 {
                for (idx, (_, disk_path, logical_path)) in miss_work.iter().enumerate() {
                    match parse_elf_record_from_open_fd(disk_path, logical_path, force_full_hash) {
                        Ok(res) => indexed_results[idx] = Some(res),
                        Err(err) => {
                            debug!(
                                mapped_path = %logical_path,
                                disk_path = %disk_path.display(),
                                error = %err,
                                "skipping non-ELF or unreadable executable mapping"
                            );
                        }
                    }
                }
            } else {
                let next_idx = AtomicUsize::new(0);
                let work_ref = &miss_work;
                let batches: Vec<Vec<(usize, Option<ParsedElfOutcome>)>> =
                    std::thread::scope(|scope| {
                        let mut handles = Vec::with_capacity(workers);
                        for _ in 0..workers {
                            let next_ref = &next_idx;
                            handles.push(scope.spawn(move || {
                                let mut local = Vec::new();
                                loop {
                                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                                    if idx >= work_ref.len() {
                                        break;
                                    }
                                    let (_, ref disk_path, ref logical_path) = work_ref[idx];
                                    let parsed = match parse_elf_record_from_open_fd(
                                        disk_path,
                                        logical_path,
                                        force_full_hash,
                                    ) {
                                        Ok(res) => Some(res),
                                        Err(err) => {
                                            debug!(
                                                mapped_path = %logical_path,
                                                disk_path = %disk_path.display(),
                                                error = %err,
                                                "skipping non-ELF or unreadable executable mapping"
                                            );
                                            None
                                        }
                                    };
                                    local.push((idx, parsed));
                                }
                                local
                            }));
                        }
                        let mut out = Vec::with_capacity(workers);
                        for handle in handles {
                            if let Ok(batch) = handle.join() {
                                out.push(batch);
                            }
                        }
                        out
                    });

                for batch in batches {
                    for (idx, parsed) in batch {
                        indexed_results[idx] = parsed;
                    }
                }
            }

            // Commit freshly parsed ELFs into the bounded FIFO cache strictly under their
            // post-read `fstat`-verified fd key (never under a stale pre-open `stat` key).
            for ((stat_key, _, _), parsed) in miss_work.into_iter().zip(indexed_results) {
                if let Some(outcome) = parsed {
                    if let Some(fd_key) = outcome.cacheable_fd_key {
                        self.elf_cache.record_miss_and_insert(
                            fd_key,
                            outcome.record.clone(),
                            outcome.actual_bytes_read,
                            outcome.selective_bytes_skipped,
                        );
                    } else {
                        self.elf_cache.record_miss_uncacheable(
                            outcome.actual_bytes_read,
                            outcome.selective_bytes_skipped,
                        );
                    }
                    fresh_parsed.insert(stat_key, Some(outcome.record));
                } else {
                    fresh_parsed.insert(stat_key, None);
                }
            }
        }

        // Phase 3: Assemble deterministic per-PID snapshots & exact cache-hit accounting.
        let mut first_miss_used: FxHashSet<ElfCacheKey> = FxHashSet::default();
        let mut assembled = Vec::with_capacity(discovered_pids.len());
        for disc in discovered_pids {
            let mut mapped_elfs = Vec::new();
            let mut skipped_exec_paths = Vec::new();

            for mapping in disc.mappings {
                match mapping {
                    DiscoveredMapping::Skipped(path) => skipped_exec_paths.push(path),
                    DiscoveredMapping::Candidate { logical_path, key } => {
                        if let Some(parsed_opt) = fresh_parsed.get(&key) {
                            match parsed_opt {
                                Some(rec) => {
                                    if !first_miss_used.insert(key) {
                                        self.elf_cache.record_hit(rec.file_bytes);
                                    }
                                    mapped_elfs.push(rec.for_logical_path(&logical_path));
                                }
                                None => skipped_exec_paths.push(logical_path),
                            }
                        } else if let Some(rec) = pre_cached.get(&key) {
                            self.elf_cache.record_hit(rec.file_bytes);
                            mapped_elfs.push(rec.for_logical_path(&logical_path));
                        } else {
                            skipped_exec_paths.push(logical_path);
                        }
                    }
                }
            }

            assembled.push(AssembledPidSnapshot {
                pid: disc.pid,
                exe_path: disc.exe_path,
                map_regions: disc.map_regions,
                mapped_elfs,
                skipped_exec_paths,
                deleted_exec_paths: disc.deleted_exec_paths,
                memfd_exec_paths: disc.memfd_exec_paths,
            });
        }

        Ok(assembled)
    }

    fn list_readable_numeric_pids(&self) -> Result<Vec<u32>, KevError> {
        let entries = fs::read_dir(&self.proc_root).map_err(|source| KevError::Io {
            path: self.proc_root.display().to_string(),
            source,
        })?;

        let mut pids = Vec::new();
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                continue;
            }
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !name_str.is_empty()
                && !name_str.starts_with('0')
                && name_str.bytes().all(|b| b.is_ascii_digit())
            {
                if let Ok(pid) = name_str.parse::<u32>() {
                    pids.push(pid);
                }
            }
        }
        pids.sort_unstable();
        pids.dedup();
        Ok(pids)
    }

    fn inspect_elf_file_cached(
        &self,
        disk_path: &Path,
        logical_path: &str,
    ) -> Result<Arc<ElfObjectInfo>, KevError> {
        let meta = fs::metadata(disk_path).map_err(|source| KevError::Io {
            path: disk_path.display().to_string(),
            source,
        })?;
        if !meta.is_file() {
            return Err(KevError::ElfParse {
                path: logical_path.to_owned(),
                reason: "refusing to parse non-regular file".to_owned(),
            });
        }
        let max_limit = self.max_allowed_elf_file_size();
        if meta.len() > max_limit {
            return Err(KevError::ElfParse {
                path: logical_path.to_owned(),
                reason: format!(
                    "file size {} exceeds maximum bounded ELF read limit ({max_limit} bytes)",
                    meta.len()
                ),
            });
        }

        let hint_key = elf_cache_key_from_metadata(&meta);
        if let Some(cached) = self.elf_cache.get(&hint_key) {
            self.elf_cache.record_hit(cached.file_bytes);
            return Ok(cached.for_logical_path(logical_path));
        }

        let outcome = parse_elf_record_from_open_fd(disk_path, logical_path, self.full_file_hash)?;
        let info = outcome.record.for_logical_path(logical_path);
        if let Some(fd_key) = outcome.cacheable_fd_key {
            self.elf_cache.record_miss_and_insert(
                fd_key,
                outcome.record,
                outcome.actual_bytes_read,
                outcome.selective_bytes_skipped,
            );
        } else {
            self.elf_cache.record_miss_uncacheable(
                outcome.actual_bytes_read,
                outcome.selective_bytes_skipped,
            );
        }
        Ok(info)
    }

    fn inspect_proc_dir(&self, pid_dir: &Path, pid: u32) -> Result<ProcessRamSnapshot, KevError> {
        let maps_path = pid_dir.join("maps");
        let maps_content = fs::read_to_string(&maps_path).map_err(|source| KevError::Io {
            path: maps_path.display().to_string(),
            source,
        })?;
        let map_regions = parse_proc_maps(&maps_content)?;

        let exe_link = pid_dir.join("exe");
        let exe_path = fs::read_link(&exe_link)
            .ok()
            .map(|p| p.to_string_lossy().into_owned());

        let mut unique_exec_paths = BTreeSet::new();
        for region in &map_regions {
            if region.is_file_backed_exec_candidate() {
                if let Some(canon) = &region.canonical_path {
                    unique_exec_paths.insert(canon.clone());
                }
            }
        }

        let mut mapped_elfs = Vec::new();
        let mut skipped_exec_paths = Vec::new();

        for mapped_path in unique_exec_paths {
            let disk_path = self.resolve_mapped_path(&mapped_path);
            match self.inspect_elf_file_cached(&disk_path, &mapped_path) {
                Ok(info) => mapped_elfs.push((*info).clone()),
                Err(err) => {
                    debug!(
                        pid,
                        mapped_path = %mapped_path,
                        disk_path = %disk_path.display(),
                        error = %err,
                        "skipping non-ELF or unreadable executable mapping"
                    );
                    skipped_exec_paths.push(mapped_path);
                }
            }
        }

        Ok(ProcessRamSnapshot {
            pid,
            exe_path,
            map_regions,
            mapped_elfs,
            skipped_exec_paths,
        })
    }

    fn inspect_proc_dir_shared(
        &self,
        pid_dir: &Path,
        pid: u32,
    ) -> Result<SharedProcessRamSnapshot, KevError> {
        let maps_path = pid_dir.join("maps");
        let maps_bytes = fs::read(&maps_path).map_err(|source| KevError::Io {
            path: maps_path.display().to_string(),
            source,
        })?;
        let scan = scan_proc_maps_exec_bytes(&maps_bytes);

        let exe_link = pid_dir.join("exe");
        let exe_path = fs::read_link(&exe_link)
            .ok()
            .map(|p| p.to_string_lossy().into_owned());

        let mut mapped_elfs = Vec::new();
        let mut skipped_exec_paths = Vec::new();

        for mapped_path in scan.exec_file_paths {
            let disk_path = self.resolve_mapped_path(&mapped_path);
            match self.inspect_elf_file_cached(&disk_path, &mapped_path) {
                Ok(info) => mapped_elfs.push(info),
                Err(err) => {
                    debug!(
                        pid,
                        mapped_path = %mapped_path,
                        disk_path = %disk_path.display(),
                        error = %err,
                        "skipping non-ELF or unreadable executable mapping"
                    );
                    skipped_exec_paths.push(mapped_path);
                }
            }
        }

        Ok(SharedProcessRamSnapshot {
            pid,
            exe_path,
            mapped_elfs,
            skipped_exec_paths,
            deleted_exec_paths: scan.deleted_exec_paths,
            memfd_exec_paths: scan.memfd_exec_paths,
        })
    }

    fn resolve_mapped_path(&self, mapped_path: &str) -> PathBuf {
        if let Some(sysroot) = &self.sysroot {
            let mut normalized = PathBuf::new();
            for comp in Path::new(mapped_path).components() {
                match comp {
                    Component::Normal(seg) => normalized.push(seg),
                    Component::ParentDir => {
                        normalized.pop();
                    }
                    Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
                }
            }
            return sysroot.join(normalized);
        }
        PathBuf::from(mapped_path)
    }

    /// Cross-reference live RAM process snapshots against a KEV/CVE symbol catalog and optional
    /// verified `BuildTrustBundle/v1` [`BulkheadHandoff`].
    #[must_use]
    pub fn evaluate_reachability(
        &self,
        snapshots: &[ProcessRamSnapshot],
        catalog: &KevCatalog,
        handoff: Option<&BulkheadHandoff>,
    ) -> RamKevReport {
        evaluate_reachability_impl(snapshots, catalog, handoff)
    }

    /// Cross-reference zero-clone [`SharedProcessRamSnapshot`] entries against a KEV/CVE symbol
    /// catalog and optional verified `BuildTrustBundle/v1` [`BulkheadHandoff`].
    #[must_use]
    pub fn evaluate_reachability_shared(
        &self,
        snapshots: &[SharedProcessRamSnapshot],
        catalog: &KevCatalog,
        handoff: Option<&BulkheadHandoff>,
    ) -> RamKevReport {
        evaluate_reachability_impl(snapshots, catalog, handoff)
    }
}

struct ParsedElfOutcome {
    record: CachedElfRecord,
    actual_bytes_read: u64,
    selective_bytes_skipped: u64,
    cacheable_fd_key: Option<ElfCacheKey>,
}

struct RawPidDiscovery {
    pid: u32,
    exe_path: Option<String>,
    map_regions: Vec<ProcMapRegion>,
    exec_file_paths: Vec<String>,
    deleted_exec_paths: Vec<String>,
    memfd_exec_paths: Vec<String>,
}

enum DiscoveredMapping {
    Skipped(String),
    Candidate {
        logical_path: String,
        key: ElfCacheKey,
    },
}

struct DiscoveredPid {
    pid: u32,
    exe_path: Option<String>,
    map_regions: Vec<ProcMapRegion>,
    deleted_exec_paths: Vec<String>,
    memfd_exec_paths: Vec<String>,
    mappings: Vec<DiscoveredMapping>,
}

struct AssembledPidSnapshot {
    pid: u32,
    exe_path: Option<String>,
    map_regions: Vec<ProcMapRegion>,
    mapped_elfs: Vec<Arc<ElfObjectInfo>>,
    skipped_exec_paths: Vec<String>,
    deleted_exec_paths: Vec<String>,
    memfd_exec_paths: Vec<String>,
}

fn stat_elf_candidate(disk_path: &Path, max_file_size: u64) -> Option<(ElfCacheKey, PathBuf)> {
    let meta = fs::metadata(disk_path).ok()?;
    if meta.is_file() && meta.len() <= max_file_size {
        Some((elf_cache_key_from_metadata(&meta), disk_path.to_path_buf()))
    } else {
        None
    }
}

fn discover_single_pid(
    proc_root: &Path,
    pid: u32,
    keep_map_regions: bool,
    maps_buf: &mut Vec<u8>,
) -> Option<RawPidDiscovery> {
    let pid_dir = proc_root.join(pid.to_string());
    let maps_path = pid_dir.join("maps");
    maps_buf.clear();
    let mut maps_file = match File::open(&maps_path) {
        Ok(f) => f,
        Err(err) => {
            debug!(pid, error = %err, "skipping unreadable or exited process");
            return None;
        }
    };
    if let Err(err) = maps_file.read_to_end(maps_buf) {
        debug!(pid, error = %err, "skipping unreadable or exited process");
        return None;
    }

    let (map_regions, exec_file_paths, deleted_exec_paths, memfd_exec_paths) = if keep_map_regions {
        let Ok(maps_content) = std::str::from_utf8(maps_buf) else {
            debug!(pid, "skipping process with non-UTF-8 maps");
            return None;
        };
        let regions = match parse_proc_maps(maps_content) {
            Ok(r) => r,
            Err(err) => {
                debug!(pid, error = %err, "skipping process with unparseable maps");
                return None;
            }
        };
        let mut exec_set = BTreeSet::new();
        let mut del_set = BTreeSet::new();
        let mut memfd_set = BTreeSet::new();
        for region in &regions {
            if !region.is_readable_executable() {
                continue;
            }
            let Some(canon) = region.canonical_path.as_deref() else {
                continue;
            };
            if canon.starts_with("/memfd:") {
                memfd_set.insert(canon.to_owned());
            } else if canon.starts_with('/') {
                exec_set.insert(canon.to_owned());
                if region.is_deleted {
                    del_set.insert(canon.to_owned());
                }
            }
        }
        (
            regions,
            exec_set.into_iter().collect(),
            del_set.into_iter().collect(),
            memfd_set.into_iter().collect(),
        )
    } else {
        let scan = scan_proc_maps_exec_bytes(maps_buf);
        (
            Vec::new(),
            scan.exec_file_paths,
            scan.deleted_exec_paths,
            scan.memfd_exec_paths,
        )
    };

    let exe_path = fs::read_link(pid_dir.join("exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());

    Some(RawPidDiscovery {
        pid,
        exe_path,
        map_regions,
        exec_file_paths,
        deleted_exec_paths,
        memfd_exec_paths,
    })
}

trait SnapshotView {
    fn pid(&self) -> u32;
    fn iter_mapped_elfs(&self) -> impl Iterator<Item = &ElfObjectInfo>;
}

impl SnapshotView for ProcessRamSnapshot {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn iter_mapped_elfs(&self) -> impl Iterator<Item = &ElfObjectInfo> {
        self.mapped_elfs.iter()
    }
}

impl SnapshotView for SharedProcessRamSnapshot {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn iter_mapped_elfs(&self) -> impl Iterator<Item = &ElfObjectInfo> {
        self.mapped_elfs.iter().map(Arc::as_ref)
    }
}

fn evaluate_reachability_impl<S: SnapshotView>(
    snapshots: &[S],
    catalog: &KevCatalog,
    handoff: Option<&BulkheadHandoff>,
) -> RamKevReport {
    let mut effective_catalog = catalog.clone();
    if let Some(h) = handoff {
        effective_catalog.merge_bulkhead_handoff(h);
    }

    let trusted_build_ids = &effective_catalog.trusted_elf_build_ids;

    // Track distinct mapped ELF objects and detect untrusted Build-IDs across all processes.
    let mut distinct_elf_keys = BTreeSet::new();
    // Map (path, build_id) -> set of PIDs where untrusted binary is mapped executable.
    let mut untrusted_map: BTreeMap<(String, Option<String>), BTreeSet<u32>> = BTreeMap::new();

    for snap in snapshots {
        for elf in snap.iter_mapped_elfs() {
            distinct_elf_keys.insert((elf.path.clone(), elf.build_id.clone()));
            if !trusted_build_ids.is_empty() && !is_elf_build_id_trusted(elf, trusted_build_ids) {
                untrusted_map
                    .entry((elf.path.clone(), elf.build_id.clone()))
                    .or_default()
                    .insert(snap.pid());
            }
        }
    }

    let mut untrusted_elf_findings = Vec::new();
    for ((elf_path, build_id), pids) in untrusted_map {
        let build_id_label = build_id
            .clone()
            .unwrap_or_else(|| "<missing NT_GNU_BUILD_ID>".to_owned());
        let matched_build_ids = build_id.into_iter().collect::<Vec<_>>();
        let pid_vec: Vec<u32> = pids.into_iter().collect();
        untrusted_elf_findings.push(RamKevFinding {
            status: KevReachabilityStatus::UntrustedElfBuildId,
            cve_id: None,
            purl: None,
            kev_catalog_entry: false,
            matched_pids: pid_vec,
            matched_elf_paths: vec![elf_path.clone()],
            matched_build_ids,
            imported_vulnerable_symbols: Vec::new(),
            unused_vulnerable_symbols: Vec::new(),
            untrusted_build_id: true,
            detail: format!(
                "live mapped ELF `{elf_path}` build_id `{build_id_label}` absent from BuildTrustBundle elf_build_ids"
            ),
        });
    }

    // Lazily pre-index per-process imported symbol sets once across all advisories.
    let mut proc_imports_cache: Vec<Option<FxHashSet<&str>>> = vec![None; snapshots.len()];

    // Evaluate every CVE/KEV advisory deterministically.
    let mut advisory_findings = Vec::with_capacity(effective_catalog.advisories.len());
    let mut reachable_in_ram_count = 0usize;
    let mut loaded_symbol_unused_count = 0usize;
    let mut on_disk_not_mapped_count = 0usize;

    for advisory in &effective_catalog.advisories {
        let finding = evaluate_single_advisory(
            advisory,
            snapshots,
            &mut proc_imports_cache,
            trusted_build_ids,
        );
        match finding.status {
            KevReachabilityStatus::ReachableInRam => reachable_in_ram_count += 1,
            KevReachabilityStatus::LoadedSymbolUnused => loaded_symbol_unused_count += 1,
            KevReachabilityStatus::OnDiskNotMapped => on_disk_not_mapped_count += 1,
            KevReachabilityStatus::UntrustedElfBuildId => {}
        }
        advisory_findings.push(finding);
    }

    let total_advisories = effective_catalog.advisories.len();
    let eliminated = loaded_symbol_unused_count.saturating_add(on_disk_not_mapped_count);
    let noise_reduction_pct = if total_advisories == 0 {
        0.0
    } else {
        (eliminated as f64 * 100.0) / total_advisories as f64
    };

    RamKevReport {
        processes_scanned: snapshots.len(),
        mapped_elf_objects: distinct_elf_keys.len(),
        total_advisories_evaluated: total_advisories,
        reachable_in_ram_count,
        loaded_symbol_unused_count,
        on_disk_not_mapped_count,
        untrusted_elf_count: untrusted_elf_findings.len(),
        noise_reduction_pct,
        advisory_findings,
        untrusted_elf_findings,
    }
}

pub(crate) fn elf_cache_key_from_metadata(meta: &fs::Metadata) -> ElfCacheKey {
    ElfCacheKey {
        dev: meta.dev(),
        ino: meta.ino(),
        size: meta.len(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
    }
}

#[inline]
fn trim_ascii_bytes(mut slice: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = slice.split_first() {
        if first.is_ascii_whitespace() {
            slice = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = slice.split_last() {
        if last.is_ascii_whitespace() {
            slice = rest;
        } else {
            break;
        }
    }
    slice
}

/// Fast zero-allocation byte scanner over raw `/proc/<pid>/maps` bytes that rejects non-`r*x*`
/// lines before UTF-8 validation or heap allocations, deduplicating executable file paths,
/// `" (deleted)"` executable file mappings, and `/memfd:*` anonymous executions.
#[must_use]
pub fn scan_proc_maps_exec_bytes(bytes: &[u8]) -> FastExecMapsScan {
    let mut seen_exec: FxHashSet<&[u8]> = FxHashSet::default();
    let mut seen_deleted: FxHashSet<&[u8]> = FxHashSet::default();
    let mut seen_memfd: FxHashSet<&[u8]> = FxHashSet::default();
    let mut exec_file_paths = Vec::new();
    let mut deleted_exec_paths = Vec::new();
    let mut memfd_exec_paths = Vec::new();

    for raw_line in bytes.split(|&b| b == b'\n') {
        let line = trim_ascii_bytes(raw_line);
        if line.is_empty() {
            continue;
        }

        // Token 1: `start-end` address range.
        let mut pos = 0usize;
        while pos < line.len() && !line[pos].is_ascii_whitespace() {
            pos += 1;
        }
        while pos < line.len() && line[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= line.len() {
            continue;
        }

        // Token 2: 4-byte permissions column (`r-xp`, `rwxp`, `r-xs`, ...).
        let perm_start = pos;
        while pos < line.len() && !line[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let perms = &line[perm_start..pos];
        if perms.len() != 4
            || perms[0] != b'r'
            || !matches!(perms[1], b'w' | b'-')
            || perms[2] != b'x'
            || !matches!(perms[3], b'p' | b's')
        {
            continue;
        }

        // Skip tokens 3, 4, 5: `offset`, `dev`, `inode`.
        let mut missing_col = false;
        for _ in 0..3 {
            while pos < line.len() && line[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= line.len() {
                missing_col = true;
                break;
            }
            while pos < line.len() && !line[pos].is_ascii_whitespace() {
                pos += 1;
            }
        }
        if missing_col || pos >= line.len() {
            continue;
        }

        let path_bytes = trim_ascii_bytes(&line[pos..]);
        if path_bytes.is_empty() || path_bytes[0] != b'/' {
            continue;
        }

        let (canon_bytes, is_deleted) = match path_bytes.strip_suffix(b" (deleted)") {
            Some(stripped) => (stripped, true),
            None => (path_bytes, false),
        };

        if canon_bytes.starts_with(b"/memfd:") {
            if seen_memfd.insert(canon_bytes) {
                memfd_exec_paths.push(String::from_utf8_lossy(canon_bytes).into_owned());
            }
        } else {
            if seen_exec.insert(canon_bytes) {
                exec_file_paths.push(String::from_utf8_lossy(canon_bytes).into_owned());
            }
            if is_deleted && seen_deleted.insert(canon_bytes) {
                deleted_exec_paths.push(String::from_utf8_lossy(canon_bytes).into_owned());
            }
        }
    }

    exec_file_paths.sort_unstable();
    exec_file_paths.dedup();
    deleted_exec_paths.sort_unstable();
    deleted_exec_paths.dedup();
    memfd_exec_paths.sort_unstable();
    memfd_exec_paths.dedup();

    FastExecMapsScan {
        exec_file_paths,
        deleted_exec_paths,
        memfd_exec_paths,
    }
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

/// Parse a Linux `/proc/<pid>/maps` text buffer into structured [`ProcMapRegion`] entries.
pub fn parse_proc_maps(content: &str) -> Result<Vec<ProcMapRegion>, KevError> {
    let mut regions = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_number = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        // Format: `start-end perms offset dev inode [pathname...]`
        let mut pos = 0usize;
        let addr_range =
            next_ascii_token(line, &mut pos).ok_or_else(|| KevError::ProcMapsParse {
                line_number,
                reason: "missing address range".to_owned(),
            })?;
        let perms = next_ascii_token(line, &mut pos).ok_or_else(|| KevError::ProcMapsParse {
            line_number,
            reason: "missing permissions column".to_owned(),
        })?;
        let offset_hex =
            next_ascii_token(line, &mut pos).ok_or_else(|| KevError::ProcMapsParse {
                line_number,
                reason: "missing offset column".to_owned(),
            })?;
        let dev = next_ascii_token(line, &mut pos).ok_or_else(|| KevError::ProcMapsParse {
            line_number,
            reason: "missing device column".to_owned(),
        })?;
        let inode_str =
            next_ascii_token(line, &mut pos).ok_or_else(|| KevError::ProcMapsParse {
                line_number,
                reason: "missing inode column".to_owned(),
            })?;
        let rest = line.get(pos..).map(str::trim).filter(|s| !s.is_empty());

        let (start_hex, end_hex) =
            addr_range
                .split_once('-')
                .ok_or_else(|| KevError::ProcMapsParse {
                    line_number,
                    reason: format!("malformed address range `{addr_range}`"),
                })?;

        let start_addr =
            u64::from_str_radix(start_hex, 16).map_err(|_| KevError::ProcMapsParse {
                line_number,
                reason: format!("invalid hex start address `{start_hex}`"),
            })?;
        let end_addr = u64::from_str_radix(end_hex, 16).map_err(|_| KevError::ProcMapsParse {
            line_number,
            reason: format!("invalid hex end address `{end_hex}`"),
        })?;
        if start_addr > end_addr {
            return Err(KevError::ProcMapsParse {
                line_number,
                reason: format!(
                    "inverted address range: start 0x{start_addr:x} > end 0x{end_addr:x}"
                ),
            });
        }

        if !is_valid_maps_perms(perms) {
            return Err(KevError::ProcMapsParse {
                line_number,
                reason: format!("expected valid 4-char perms, got `{perms}`"),
            });
        }
        if !is_valid_maps_dev(dev) {
            return Err(KevError::ProcMapsParse {
                line_number,
                reason: format!("invalid device major:minor `{dev}`"),
            });
        }

        let offset = u64::from_str_radix(offset_hex, 16).map_err(|_| KevError::ProcMapsParse {
            line_number,
            reason: format!("invalid hex offset `{offset_hex}`"),
        })?;
        let inode = inode_str
            .parse::<u64>()
            .map_err(|_| KevError::ProcMapsParse {
                line_number,
                reason: format!("invalid decimal inode `{inode_str}`"),
            })?;

        let pathname = rest.map(str::to_owned);
        let (canonical_path, is_deleted) = match pathname.as_deref() {
            Some(p) => match p.strip_suffix(" (deleted)") {
                Some(stripped) => (Some(stripped.to_owned()), true),
                None => (Some(p.to_owned()), false),
            },
            None => (None, false),
        };

        regions.push(ProcMapRegion {
            start_addr,
            end_addr,
            perms: perms.to_owned(),
            offset,
            dev: dev.to_owned(),
            inode,
            pathname,
            canonical_path,
            is_deleted,
        });
    }
    Ok(regions)
}

/// Inspect an on-disk Linux ELF file via bounded selective `Seek + Read` (`> 64 KiB` up to
/// `2 GiB`) or single-read fast path (`<= 64 KiB`), extracting `NT_GNU_BUILD_ID`, `DT_NEEDED`,
/// `DT_SONAME`, `DT_RPATH`/`DT_RUNPATH`, and exported/imported dynamic symbols (`dynsym`).
pub fn inspect_elf_file(path: &Path) -> Result<ElfObjectInfo, KevError> {
    let logical = path.to_string_lossy().into_owned();
    let (res, _) = inspect_elf_file_selective(path, &logical, false)?;
    Ok(res.info)
}

/// Open `disk_path`, inspect `fstat` (`file.metadata()`) on the opened descriptor, parse the ELF
/// via bounded selective `Seek + Read` (or full-file read when `<= 64 KiB` / `force_full_file_hash`),
/// and verify post-read `fstat` stability so the returned `Option<ElfCacheKey>` can never poison
/// the cache under a stale pre-open `stat` key (eliminates TOCTOU).
fn parse_elf_record_from_open_fd(
    disk_path: &Path,
    logical_path: &str,
    force_full_file_hash: bool,
) -> Result<ParsedElfOutcome, KevError> {
    let (res, cacheable_fd_key) =
        inspect_elf_file_selective(disk_path, logical_path, force_full_file_hash)?;
    Ok(ParsedElfOutcome {
        record: CachedElfRecord {
            info: Arc::new(res.info),
            file_bytes: res.file_size,
            is_et_dyn: res.is_et_dyn,
        },
        actual_bytes_read: res.actual_bytes_read,
        selective_bytes_skipped: res.selective_bytes_skipped,
        cacheable_fd_key,
    })
}

/// Parse raw ELF bytes via surgical dynamic-only `goblin` parsing (`Header`, `ProgramHeader`,
/// `PT_NOTE`, `PT_DYNAMIC`, and `SHT_DYNSYM`/`SHT_NOTE` only - skipping static `SHT_SYMTAB`,
/// relocations, and `.debug_*`), extracting `NT_GNU_BUILD_ID`, `DT_NEEDED`, `DT_SONAME`,
/// `DT_RPATH`/`DT_RUNPATH`, and exported/imported dynamic symbols (`dynsym`) with full-file
/// BLAKE3 hashing (`selective_digest = false`).
pub fn inspect_elf_bytes(path: impl Into<String>, bytes: &[u8]) -> Result<ElfObjectInfo, KevError> {
    let (info, _) = inspect_elf_bytes_detailed(path, bytes)?;
    Ok(info)
}

pub(crate) fn inspect_elf_bytes_detailed(
    path: impl Into<String>,
    bytes: &[u8],
) -> Result<(ElfObjectInfo, bool), KevError> {
    let path_str = path.into();
    let map_err = |err: goblin::error::Error| KevError::ElfParse {
        path: path_str.clone(),
        reason: err.to_string(),
    };

    // 1. Parse ELF header and establish 32/64-bit container + endianness context.
    let header = Elf::parse_header(bytes).map_err(map_err)?;
    let container = header.container().map_err(map_err)?;
    let le = header.endianness().map_err(map_err)?;
    let is_64 = container.is_big();
    let ctx = Ctx::new(container, le);

    // 2. Parse program headers -> PT_NOTE (NT_GNU_BUILD_ID) & PT_DYNAMIC (DT_SONAME/DT_NEEDED/DT_RPATH/DT_RUNPATH/DT_STRTAB).
    let phoff = usize::try_from(header.e_phoff).map_err(|_| KevError::ElfParse {
        path: path_str.clone(),
        reason: "ELF program header offset exceeds usize".to_owned(),
    })?;
    let program_headers =
        ProgramHeader::parse(bytes, phoff, usize::from(header.e_phnum), ctx).map_err(map_err)?;

    let mut build_id = extract_gnu_build_id_from_phdrs(&program_headers, bytes, ctx);

    let dynamic = Dynamic::parse(bytes, &program_headers, ctx).map_err(map_err)?;
    let mut dynstrtab = Strtab::default();
    let mut has_dynstrtab = false;
    let mut soname = None;
    let mut dt_needed = Vec::new();
    let mut dt_rpath = Vec::new();

    if let Some(ref dyn_sec) = dynamic {
        let dyn_info = &dyn_sec.info;
        dynstrtab = Strtab::parse(bytes, dyn_info.strtab, dyn_info.strsz, 0x0).map_err(map_err)?;
        has_dynstrtab = dyn_info.strsz > 0;
        if dyn_info.soname != 0 {
            soname = dynstrtab.get_at(dyn_info.soname).map(str::to_owned);
        }
        if dyn_info.needed_count > 0 {
            dt_needed = dyn_sec
                .get_libraries(&dynstrtab)
                .into_iter()
                .map(str::to_owned)
                .collect();
        }
        for dyn_entry in &dyn_sec.dyns {
            if dyn_entry.d_tag == DT_RPATH {
                if let Ok(idx) = usize::try_from(dyn_entry.d_val) {
                    if let Some(raw) = dynstrtab.get_at(idx) {
                        push_colon_paths(raw, &mut dt_rpath);
                    }
                }
            }
        }
        for dyn_entry in &dyn_sec.dyns {
            if dyn_entry.d_tag == DT_RUNPATH {
                if let Ok(idx) = usize::try_from(dyn_entry.d_val) {
                    if let Some(raw) = dynstrtab.get_at(idx) {
                        push_colon_paths(raw, &mut dt_rpath);
                    }
                }
            }
        }
    }

    // 3. Parse section headers ONLY to locate `SHT_DYNSYM` and optional `SHT_NOTE` fallback.
    //    Static `SHT_SYMTAB`, `SHT_RELA`, `SHT_REL`, `.gnu.version*`, and `.debug_*` are NEVER parsed.
    let mut dynsyms = Symtab::default();
    let mut parsed_dynsyms_from_shdr = false;

    if header.e_shnum > 0 {
        let shoff = usize::try_from(header.e_shoff).map_err(|_| KevError::ElfParse {
            path: path_str.clone(),
            reason: "ELF section header offset exceeds usize".to_owned(),
        })?;
        let section_headers = SectionHeader::parse(bytes, shoff, usize::from(header.e_shnum), ctx)
            .map_err(map_err)?;

        if build_id.is_none() {
            build_id = extract_gnu_build_id_from_shdrs(&section_headers, bytes, ctx);
        }

        if let Some(shdr) = section_headers.iter().rfind(|sh| sh.sh_type == SHT_DYNSYM) {
            let count = match shdr.sh_size.checked_div(shdr.sh_entsize) {
                None => 0usize,
                Some(n) => usize::try_from(n).map_err(|_| KevError::ElfParse {
                    path: path_str.clone(),
                    reason: "SHT_DYNSYM entry count exceeds usize".to_owned(),
                })?,
            };
            if count > 0 {
                let sym_off = usize::try_from(shdr.sh_offset).map_err(|_| KevError::ElfParse {
                    path: path_str.clone(),
                    reason: "SHT_DYNSYM offset exceeds usize".to_owned(),
                })?;
                dynsyms = Symtab::parse(bytes, sym_off, count, ctx).map_err(map_err)?;
            }
            if !has_dynstrtab {
                if let Some(str_shdr) = section_headers.get(shdr.sh_link as usize) {
                    let str_off =
                        usize::try_from(str_shdr.sh_offset).map_err(|_| KevError::ElfParse {
                            path: path_str.clone(),
                            reason: "SHT_DYNSYM sh_link strtab offset exceeds usize".to_owned(),
                        })?;
                    let str_sz =
                        usize::try_from(str_shdr.sh_size).map_err(|_| KevError::ElfParse {
                            path: path_str.clone(),
                            reason: "SHT_DYNSYM sh_link strtab size exceeds usize".to_owned(),
                        })?;
                    dynstrtab = Strtab::parse(bytes, str_off, str_sz, 0x0).map_err(map_err)?;
                }
            }
            parsed_dynsyms_from_shdr = true;
        }
    }

    // 4. Fallback for stripped sectionless ELFs (`e_shnum == 0` / no `SHT_DYNSYM`): derive `.dynsym`
    //    count directly from `PT_DYNAMIC` (`DT_GNU_HASH` or SysV `DT_HASH`).
    if !parsed_dynsyms_from_shdr {
        if let Some(ref dyn_sec) = dynamic {
            let dyn_info = &dyn_sec.info;
            let num_syms = if let Some(gnu_hash_off) = dyn_info.gnu_hash {
                let off = usize::try_from(gnu_hash_off).map_err(|_| KevError::ElfParse {
                    path: path_str.clone(),
                    reason: "DT_GNU_HASH offset exceeds usize".to_owned(),
                })?;
                gnu_hash_dynsym_count(bytes, off, container, le).map_err(|reason| {
                    KevError::ElfParse {
                        path: path_str.clone(),
                        reason,
                    }
                })?
            } else if let Some(hash_off) = dyn_info.hash {
                let off = usize::try_from(hash_off).map_err(|_| KevError::ElfParse {
                    path: path_str.clone(),
                    reason: "DT_HASH offset exceeds usize".to_owned(),
                })?;
                sysv_hash_dynsym_count(bytes, off, le).map_err(|reason| KevError::ElfParse {
                    path: path_str.clone(),
                    reason,
                })?
            } else {
                0
            };
            if num_syms > 0 {
                dynsyms = Symtab::parse(bytes, dyn_info.symtab, num_syms, ctx).map_err(map_err)?;
            }
        }
    }

    let (exported_symbols, imported_symbols) = extract_dynamic_symbols(&dynsyms, &dynstrtab);

    let is_et_dyn = header.e_type == ET_DYN;
    let is_shared_library =
        soname.is_some() || (is_et_dyn && path_looks_like_shared_lib(&path_str));

    Ok((
        ElfObjectInfo {
            path: path_str,
            build_id,
            file_blake3: blake3_digest_str(bytes),
            soname,
            dt_needed,
            dt_rpath,
            exported_symbols,
            imported_symbols,
            is_shared_library,
            is_64,
            selective_digest: false,
        },
        is_et_dyn,
    ))
}

pub(crate) fn push_colon_paths(raw: &str, out: &mut Vec<String>) {
    for seg in raw.split(':') {
        if !seg.is_empty() {
            out.push(seg.to_owned());
        }
    }
}

pub(crate) fn extract_dynamic_symbols(
    dynsyms: &Symtab<'_>,
    dynstrtab: &Strtab<'_>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut exported_symbols = BTreeSet::new();
    let mut imported_symbols = BTreeSet::new();

    for sym in dynsyms {
        let Some(raw_name) = dynstrtab.get_at(sym.st_name) else {
            continue;
        };
        if raw_name.is_empty() {
            continue;
        }
        let bind = sym.st_bind();
        if bind != STB_GLOBAL && bind != STB_WEAK && bind != STB_GNU_UNIQUE {
            continue;
        }
        let st_type = sym.st_type();
        if st_type == STT_SECTION || st_type == STT_FILE {
            continue;
        }

        let symbol_name = raw_name.split('@').next().unwrap_or(raw_name);
        if symbol_name.is_empty() {
            continue;
        }

        if sym.st_shndx == SHN_UNDEF as usize {
            imported_symbols.insert(symbol_name.to_owned());
        } else {
            exported_symbols.insert(symbol_name.to_owned());
        }
    }

    (exported_symbols, imported_symbols)
}

fn read_u32_endian(bytes: &[u8], offset: usize, le: Endian) -> Result<u32, String> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| "integer overflow reading u32 in ELF dynamic table".to_owned())?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| format!("ELF table truncated at offset {offset:#x}"))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| "failed converting 4-byte slice".to_owned())?;
    Ok(match le {
        Endian::Little => u32::from_le_bytes(arr),
        Endian::Big => u32::from_be_bytes(arr),
    })
}

fn gnu_hash_dynsym_count(
    bytes: &[u8],
    offset: usize,
    container: Container,
    le: Endian,
) -> Result<usize, String> {
    let buckets_num = read_u32_endian(bytes, offset, le)? as usize;
    let min_chain = read_u32_endian(bytes, offset.saturating_add(4), le)? as usize;
    let bloom_size = read_u32_endian(bytes, offset.saturating_add(8), le)? as usize;
    if buckets_num == 0 || min_chain == 0 || bloom_size == 0 {
        return Err(format!(
            "invalid DT_GNU_HASH header: buckets={buckets_num} symoffset={min_chain} bloom={bloom_size}"
        ));
    }
    let word_size = if container.is_big() { 8usize } else { 4usize };
    let bloom_bytes = bloom_size
        .checked_mul(word_size)
        .ok_or_else(|| "DT_GNU_HASH bloom size overflow".to_owned())?;
    let buckets_offset = offset
        .checked_add(16)
        .and_then(|v| v.checked_add(bloom_bytes))
        .ok_or_else(|| "DT_GNU_HASH buckets offset overflow".to_owned())?;

    let mut max_chain = 0usize;
    for bucket in 0..buckets_num {
        let b_off = buckets_offset
            .checked_add(bucket.saturating_mul(4))
            .ok_or_else(|| "DT_GNU_HASH bucket offset overflow".to_owned())?;
        let chain = read_u32_endian(bytes, b_off, le)? as usize;
        if chain > max_chain {
            max_chain = chain;
        }
    }
    if max_chain < min_chain {
        return Ok(min_chain);
    }

    let mut chain_offset = buckets_offset
        .checked_add(buckets_num.saturating_mul(4))
        .and_then(|v| v.checked_add((max_chain - min_chain).saturating_mul(4)))
        .ok_or_else(|| "DT_GNU_HASH chain offset overflow".to_owned())?;
    let mut walked = 0usize;
    loop {
        if walked >= MAX_GNU_HASH_CHAIN_WALK {
            return Err(format!(
                "DT_GNU_HASH chain walk exceeded MAX_GNU_HASH_CHAIN_WALK ({MAX_GNU_HASH_CHAIN_WALK}) without stop-bit"
            ));
        }
        let hash = read_u32_endian(bytes, chain_offset, le)?;
        max_chain = max_chain.saturating_add(1);
        walked += 1;
        chain_offset = chain_offset
            .checked_add(4)
            .ok_or_else(|| "DT_GNU_HASH chain walk overflow".to_owned())?;
        if (hash & 1) != 0 {
            return Ok(max_chain);
        }
    }
}

fn sysv_hash_dynsym_count(bytes: &[u8], offset: usize, le: Endian) -> Result<usize, String> {
    let nchain = read_u32_endian(bytes, offset.saturating_add(4), le)? as usize;
    Ok(nchain)
}

fn extract_gnu_build_id_from_phdrs(
    program_headers: &[ProgramHeader],
    bytes: &[u8],
    ctx: Ctx,
) -> Option<String> {
    for phdr in program_headers {
        if phdr.p_type != PT_NOTE {
            continue;
        }
        let Ok(offset) = usize::try_from(phdr.p_offset) else {
            continue;
        };
        let Ok(filesz) = usize::try_from(phdr.p_filesz) else {
            continue;
        };
        let alignment = usize::try_from(phdr.p_align).unwrap_or(4);
        let iter = NoteDataIterator {
            data: bytes,
            offset,
            size: offset.saturating_add(filesz),
            ctx: (alignment, ctx),
        };
        for note in iter.flatten() {
            if note.n_type == NT_GNU_BUILD_ID
                && note.name.trim_end_matches('\0') == "GNU"
                && !note.desc.is_empty()
            {
                return Some(hex::encode(note.desc));
            }
        }
    }
    None
}

fn extract_gnu_build_id_from_shdrs(
    section_headers: &[SectionHeader],
    bytes: &[u8],
    ctx: Ctx,
) -> Option<String> {
    for sect in section_headers {
        if sect.sh_type != SHT_NOTE {
            continue;
        }
        let Ok(offset) = usize::try_from(sect.sh_offset) else {
            continue;
        };
        let Ok(size) = usize::try_from(sect.sh_size) else {
            continue;
        };
        let alignment = usize::try_from(sect.sh_addralign).unwrap_or(4);
        let iter = NoteDataIterator {
            data: bytes,
            offset,
            size: offset.saturating_add(size),
            ctx: (alignment, ctx),
        };
        for note in iter.flatten() {
            if note.n_type == NT_GNU_BUILD_ID
                && note.name.trim_end_matches('\0') == "GNU"
                && !note.desc.is_empty()
            {
                return Some(hex::encode(note.desc));
            }
        }
    }
    None
}

pub(crate) fn path_looks_like_shared_lib(path: &str) -> bool {
    let fname = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path);
    fname.ends_with(".so") || fname.contains(".so.")
}

fn is_elf_build_id_trusted(elf: &ElfObjectInfo, trusted_build_ids: &BTreeSet<String>) -> bool {
    match elf.build_id.as_deref() {
        Some(bid) => trusted_build_ids.contains(&bid.to_ascii_lowercase()),
        None => false,
    }
}

fn evaluate_single_advisory<'a, S: SnapshotView>(
    advisory: &KevAdvisory,
    snapshots: &'a [S],
    proc_imports_cache: &mut [Option<FxHashSet<&'a str>>],
    trusted_build_ids: &BTreeSet<String>,
) -> RamKevFinding {
    let patterns = if advisory.library_patterns.is_empty() {
        infer_library_patterns_from_purl(&advisory.purl)
    } else {
        advisory.library_patterns.clone()
    };

    let mut matched_pids = BTreeSet::new();
    let mut matched_elf_paths = BTreeSet::new();
    let mut matched_build_ids = BTreeSet::new();
    let mut imported_vuln_syms = BTreeSet::new();
    let mut unused_vuln_syms = BTreeSet::new();
    let mut untrusted_build_id = false;

    for (snap_idx, snap) in snapshots.iter().enumerate() {
        let mut proc_matched_elfs = Vec::new();
        for elf in snap.iter_mapped_elfs() {
            if elf_matches_advisory(elf, advisory, &patterns) {
                proc_matched_elfs.push(elf);
            }
        }
        if proc_matched_elfs.is_empty() {
            continue;
        }

        matched_pids.insert(snap.pid());
        let proc_imports = proc_imports_cache[snap_idx].get_or_insert_with(|| {
            let mut syms = FxHashSet::default();
            for elf in snap.iter_mapped_elfs() {
                for sym in &elf.imported_symbols {
                    syms.insert(sym.as_str());
                }
            }
            syms
        });

        for elf in proc_matched_elfs {
            matched_elf_paths.insert(elf.path.clone());
            if let Some(bid) = &elf.build_id {
                matched_build_ids.insert(bid.clone());
            }
            if !trusted_build_ids.is_empty() && !is_elf_build_id_trusted(elf, trusted_build_ids) {
                untrusted_build_id = true;
            }

            for vuln_sym in &advisory.vulnerable_symbols {
                let symbol_imported_in_proc = proc_imports.contains(vuln_sym.as_str());
                let provider_compatible =
                    if elf.is_shared_library && !elf.exported_symbols.is_empty() {
                        elf.exports_symbol(vuln_sym)
                    } else {
                        true
                    };

                if symbol_imported_in_proc && provider_compatible {
                    imported_vuln_syms.insert(vuln_sym.clone());
                } else if provider_compatible {
                    unused_vuln_syms.insert(vuln_sym.clone());
                }
            }
        }
    }

    // Any symbol proven imported in at least one matched process is not unused overall.
    for sym in &imported_vuln_syms {
        unused_vuln_syms.remove(sym);
    }

    let status = if matched_pids.is_empty() {
        KevReachabilityStatus::OnDiskNotMapped
    } else if !imported_vuln_syms.is_empty() {
        KevReachabilityStatus::ReachableInRam
    } else {
        KevReachabilityStatus::LoadedSymbolUnused
    };

    let detail = match status {
        KevReachabilityStatus::ReachableInRam => format!(
            "{} is REACHABLE_IN_RAM across {} PID(s); imported vulnerable symbol(s): {}",
            advisory.cve_id,
            matched_pids.len(),
            imported_vuln_syms
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ),
        KevReachabilityStatus::LoadedSymbolUnused => format!(
            "{} library mapped executable across {} PID(s), but 0 vulnerable symbols are imported",
            advisory.cve_id,
            matched_pids.len()
        ),
        KevReachabilityStatus::OnDiskNotMapped => format!(
            "{} ({}) is not mapped executable in any inspected live process",
            advisory.cve_id, advisory.purl
        ),
        KevReachabilityStatus::UntrustedElfBuildId => String::new(),
    };

    RamKevFinding {
        status,
        cve_id: Some(advisory.cve_id.clone()),
        purl: Some(advisory.purl.clone()),
        kev_catalog_entry: advisory.kev_catalog_entry,
        matched_pids: matched_pids.into_iter().collect(),
        matched_elf_paths: matched_elf_paths.into_iter().collect(),
        matched_build_ids: matched_build_ids.into_iter().collect(),
        imported_vulnerable_symbols: imported_vuln_syms.into_iter().collect(),
        unused_vulnerable_symbols: unused_vuln_syms.into_iter().collect(),
        untrusted_build_id,
        detail,
    }
}

fn elf_matches_advisory(elf: &ElfObjectInfo, advisory: &KevAdvisory, patterns: &[String]) -> bool {
    // 1. Exact Build-ID match if advisory pins affected_build_ids.
    if !advisory.affected_build_ids.is_empty() {
        if let Some(bid) = elf.build_id.as_deref() {
            let bid_lc = bid.to_ascii_lowercase();
            if advisory
                .affected_build_ids
                .iter()
                .any(|a| a.trim().to_ascii_lowercase() == bid_lc)
            {
                return true;
            }
        }
    }

    // 2. Pattern match against ELF filename, full path, or DT_SONAME.
    let fname_lc = elf.file_name().to_ascii_lowercase();
    let soname_lc = elf.soname.as_deref().map(str::to_ascii_lowercase);

    for pat in patterns {
        let pat_lc = pat.to_ascii_lowercase();
        if pat_lc.is_empty() {
            continue;
        }
        if fname_lc.contains(&pat_lc) {
            return true;
        }
        if let Some(ref so) = soname_lc {
            if so.contains(&pat_lc) {
                return true;
            }
        }
    }

    false
}

/// Infer common shared library filename patterns from a PURL such as
/// `pkg:deb/debian/openssl@3.0.11` -> `["libssl.so", "libcrypto.so", "openssl"]`.
#[must_use]
pub fn infer_library_patterns_from_purl(purl: &str) -> Vec<String> {
    let without_qualifiers = purl.split('?').next().unwrap_or(purl);
    let without_version = without_qualifiers
        .split('@')
        .next()
        .unwrap_or(without_qualifiers);
    let pkg_name = without_version
        .rsplit('/')
        .next()
        .unwrap_or(without_version)
        .to_ascii_lowercase();

    if pkg_name.is_empty() {
        return Vec::new();
    }

    let mut patterns = Vec::new();
    match pkg_name.as_str() {
        "openssl" | "libssl" | "libssl3" => {
            patterns.push("libssl.so".to_owned());
            patterns.push("libcrypto.so".to_owned());
        }
        "glibc" | "libc6" | "libc" => {
            patterns.push("libc.so".to_owned());
        }
        "zlib" | "zlib1g" => {
            patterns.push("libz.so".to_owned());
        }
        "curl" | "libcurl" | "libcurl4" => {
            patterns.push("libcurl.so".to_owned());
        }
        "xz" | "xz-utils" | "liblzma" | "liblzma5" => {
            patterns.push("liblzma.so".to_owned());
        }
        _ => {
            if pkg_name.starts_with("lib") {
                patterns.push(format!("{pkg_name}.so"));
            } else {
                patterns.push(format!("lib{pkg_name}.so"));
            }
            patterns.push(pkg_name);
        }
    }
    patterns
}
