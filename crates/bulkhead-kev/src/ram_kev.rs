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

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use bulkhead_protocol::{blake3_digest_str, BulkheadHandoff, KevSymbolEntry};
use goblin::elf::header::ET_DYN;
use goblin::elf::note::NT_GNU_BUILD_ID;
use goblin::elf::section_header::SHN_UNDEF;
use goblin::elf::sym::{STB_GLOBAL, STB_WEAK, STT_FILE, STT_SECTION};
use goblin::elf::Elf;
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::error::KevError;

/// GNU unique symbol binding (`STB_GNU_UNIQUE = 10`).
const STB_GNU_UNIQUE: u8 = 10;

/// Maximum ELF file size read into memory per mapped object (256 MiB safety cap).
pub const MAX_ELF_READ_BYTES: u64 = 256 * 1024 * 1024;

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
    /// Canonical `"blake3:<64-hex>"` digest of the ELF file bytes.
    pub file_blake3: String,
    /// `DT_SONAME` if declared by a shared library.
    pub soname: Option<String>,
    /// `DT_NEEDED` dynamic shared library dependencies.
    pub dt_needed: Vec<String>,
    /// Exported (defined global/weak/unique) dynamic symbols from `.dynsym`.
    pub exported_symbols: BTreeSet<String>,
    /// Imported (undefined `SHN_UNDEF` global/weak) dynamic symbols from `.dynsym`.
    pub imported_symbols: BTreeSet<String>,
    /// True if this ELF object is a shared library (`.so` / `DT_SONAME` / non-PIE `ET_DYN`).
    pub is_shared_library: bool,
    /// True if the ELF is 64-bit.
    pub is_64: bool,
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
    /// Advisory records to evaluate against live RAM snapshots.
    pub advisories: Vec<KevAdvisory>,
    /// Optional allowlist of trusted ELF `NT_GNU_BUILD_ID` lowercase hex strings.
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

/// Live Linux `/proc` & ELF RAM-KEV reachability profiler.
#[derive(Debug, Clone)]
pub struct RamKevProfiler {
    proc_root: PathBuf,
    sysroot: Option<PathBuf>,
}

impl Default for RamKevProfiler {
    fn default() -> Self {
        Self::new()
    }
}

impl RamKevProfiler {
    /// Create a profiler inspecting the live host `/proc` filesystem.
    #[must_use]
    pub fn new() -> Self {
        Self {
            proc_root: PathBuf::from("/proc"),
            sysroot: None,
        }
    }

    /// Create a profiler bound to a custom `proc_root` (e.g., hermetic tempdir fixture).
    #[must_use]
    pub fn with_proc_root(proc_root: impl Into<PathBuf>) -> Self {
        Self {
            proc_root: proc_root.into(),
            sysroot: None,
        }
    }

    /// Configure an optional `sysroot` prefix used to resolve absolute ELF paths found inside
    /// `/proc/<pid>/maps` during hermetic or container-rootfs profiling.
    #[must_use]
    pub fn with_sysroot(mut self, sysroot: impl Into<PathBuf>) -> Self {
        self.sysroot = Some(sysroot.into());
        self
    }

    /// Return the configured `/proc` root path.
    #[must_use]
    pub fn proc_root(&self) -> &Path {
        &self.proc_root
    }

    /// Inspect the current running process via `<proc_root>/self/maps` and `<proc_root>/self/exe`.
    pub fn inspect_self(&self) -> Result<ProcessRamSnapshot, KevError> {
        let self_dir = self.proc_root.join("self");
        let pid = std::process::id();
        self.inspect_proc_dir(&self_dir, pid)
    }

    /// Inspect a specific process via `<proc_root>/<pid>/maps` and `<proc_root>/<pid>/exe`.
    pub fn inspect_pid(&self, pid: u32) -> Result<ProcessRamSnapshot, KevError> {
        let pid_dir = self.proc_root.join(pid.to_string());
        self.inspect_proc_dir(&pid_dir, pid)
    }

    /// Scan all readable numeric PID directories under `proc_root`.
    ///
    /// Gracefully skips processes that exit mid-scan or require elevated privileges (`EACCES`).
    pub fn inspect_all_readable_pids(&self) -> Result<Vec<ProcessRamSnapshot>, KevError> {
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

        let mut snapshots = Vec::new();
        for pid in pids {
            match self.inspect_pid(pid) {
                Ok(snap) => snapshots.push(snap),
                Err(err) => {
                    debug!(pid, error = %err, "skipping unreadable or exited process");
                }
            }
        }
        Ok(snapshots)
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
            match inspect_elf_file_with_logical_path(&disk_path, &mapped_path) {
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

        Ok(ProcessRamSnapshot {
            pid,
            exe_path,
            map_regions,
            mapped_elfs,
            skipped_exec_paths,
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
            for elf in &snap.mapped_elfs {
                distinct_elf_keys.insert((elf.path.clone(), elf.build_id.clone()));
                if !trusted_build_ids.is_empty() && !is_elf_build_id_trusted(elf, trusted_build_ids)
                {
                    untrusted_map
                        .entry((elf.path.clone(), elf.build_id.clone()))
                        .or_default()
                        .insert(snap.pid);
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

        // Evaluate every CVE/KEV advisory deterministically.
        let mut advisory_findings = Vec::with_capacity(effective_catalog.advisories.len());
        let mut reachable_in_ram_count = 0usize;
        let mut loaded_symbol_unused_count = 0usize;
        let mut on_disk_not_mapped_count = 0usize;

        for advisory in &effective_catalog.advisories {
            let finding = evaluate_single_advisory(advisory, snapshots, trusted_build_ids);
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

/// Inspect an on-disk Linux ELF file via `goblin`, extracting `NT_GNU_BUILD_ID`, `DT_NEEDED`,
/// and exported/imported dynamic symbols (`dynsym`).
pub fn inspect_elf_file(path: &Path) -> Result<ElfObjectInfo, KevError> {
    let logical = path.to_string_lossy().into_owned();
    inspect_elf_file_with_logical_path(path, &logical)
}

fn inspect_elf_file_with_logical_path(
    disk_path: &Path,
    logical_path: &str,
) -> Result<ElfObjectInfo, KevError> {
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
    if meta.len() > MAX_ELF_READ_BYTES {
        return Err(KevError::ElfParse {
            path: logical_path.to_owned(),
            reason: format!(
                "file size {} exceeds maximum bounded ELF read limit ({MAX_ELF_READ_BYTES} bytes)",
                meta.len()
            ),
        });
    }
    let file = File::open(disk_path).map_err(|source| KevError::Io {
        path: disk_path.display().to_string(),
        source,
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_ELF_READ_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| KevError::Io {
            path: disk_path.display().to_string(),
            source,
        })?;
    if (bytes.len() as u64) > MAX_ELF_READ_BYTES {
        return Err(KevError::ElfParse {
            path: logical_path.to_owned(),
            reason: format!(
                "file grew past maximum bounded ELF read limit ({MAX_ELF_READ_BYTES} bytes)"
            ),
        });
    }
    inspect_elf_bytes(logical_path, &bytes)
}

/// Parse raw ELF bytes via `goblin`, extracting `NT_GNU_BUILD_ID`, `DT_NEEDED`, `DT_SONAME`,
/// and exported/imported dynamic symbols (`dynsym`).
pub fn inspect_elf_bytes(path: impl Into<String>, bytes: &[u8]) -> Result<ElfObjectInfo, KevError> {
    let path_str = path.into();
    let elf = Elf::parse(bytes).map_err(|err| KevError::ElfParse {
        path: path_str.clone(),
        reason: err.to_string(),
    })?;

    let build_id = extract_gnu_build_id(&elf, bytes);
    let soname = elf.soname.map(str::to_owned);
    let dt_needed = elf.libraries.iter().map(|s| (*s).to_owned()).collect();

    let mut exported_symbols = BTreeSet::new();
    let mut imported_symbols = BTreeSet::new();

    for sym in &elf.dynsyms {
        let Some(raw_name) = elf.dynstrtab.get_at(sym.st_name) else {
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

    let is_shared_library =
        soname.is_some() || (elf.header.e_type == ET_DYN && path_looks_like_shared_lib(&path_str));

    Ok(ElfObjectInfo {
        path: path_str,
        build_id,
        file_blake3: blake3_digest_str(bytes),
        soname,
        dt_needed,
        exported_symbols,
        imported_symbols,
        is_shared_library,
        is_64: elf.is_64,
    })
}

fn extract_gnu_build_id(elf: &Elf<'_>, bytes: &[u8]) -> Option<String> {
    // 1. Prefer PT_NOTE program headers (works even on stripped binaries without section headers).
    if let Some(notes) = elf.iter_note_headers(bytes) {
        for note in notes.flatten() {
            if note.n_type == NT_GNU_BUILD_ID
                && note.name.trim_end_matches('\0') == "GNU"
                && !note.desc.is_empty()
            {
                return Some(hex::encode(note.desc));
            }
        }
    }

    // 2. Fallback to SHT_NOTE section headers (e.g., `.note.gnu.build-id`).
    if let Some(notes) = elf.iter_note_sections(bytes, None) {
        for note in notes.flatten() {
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

fn path_looks_like_shared_lib(path: &str) -> bool {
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

fn evaluate_single_advisory(
    advisory: &KevAdvisory,
    snapshots: &[ProcessRamSnapshot],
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

    for snap in snapshots {
        let mut proc_matched_elfs = Vec::new();
        for elf in &snap.mapped_elfs {
            if elf_matches_advisory(elf, advisory, &patterns) {
                proc_matched_elfs.push(elf);
            }
        }
        if proc_matched_elfs.is_empty() {
            continue;
        }

        matched_pids.insert(snap.pid);
        let proc_imports = snap.all_imported_symbols();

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
