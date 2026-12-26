//! Pure safe Rust (`#![forbid(unsafe_code)]`) bounded selective `Seek + Read` ELF64/ELF32 parser.
//!
//! Instead of reading entire multi-hundred-megabyte binaries into memory (which previously read
//! `1.48+ GiB` across a live Linux host and skipped `>256 MiB` executables), this module reads
//! strictly bounded metadata slices via `Seek + Read`:
//! - **Small-file fast path (`<= 64 KiB`):** Single `read_to_end` + existing dynamic-only parser
//!   (`selective_digest = false`, exact full-file BLAKE3 digest and `bytes_read == file_size`).
//! - **Selective path (`64 KiB < file_size <= 2 GiB`):** Bounded reads (`<= 16 MiB` cumulative)
//!   of ONLY `Ehdr`, `Phdrs` (`<= 128 KiB`), `PT_NOTE` (`<= 256 KiB`), `PT_DYNAMIC` (`<= 512 KiB`),
//!   `Shdrs` (`<= 1 MiB`), `SHT_NOTE`, `SHT_DYNSYM` (`<= 8 MiB`), and `.dynstr` (`<= 8 MiB`),
//!   with stripped sectionless fallback (`DT_GNU_HASH` with strict `MAX_GNU_HASH_CHAIN_WALK` cap
//!   or `DT_HASH`) and exotic-layout fallback (`SHN_XINDEX` / unresolved dynamic for files
//!   `<= 16 MiB`).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use goblin::container::{Container, Ctx, Endian};
use goblin::elf::dynamic::{
    DT_GNU_HASH, DT_HASH, DT_NEEDED, DT_NULL, DT_RPATH, DT_RUNPATH, DT_SONAME, DT_STRSZ, DT_STRTAB,
    DT_SYMENT, DT_SYMTAB,
};
use goblin::elf::header::ET_DYN;
use goblin::elf::note::{NoteDataIterator, NT_GNU_BUILD_ID};
use goblin::elf::program_header::{PT_DYNAMIC, PT_LOAD, PT_NOTE};
use goblin::elf::section_header::{SHT_DYNSYM, SHT_NOTE};
use goblin::elf::{Elf, ProgramHeader, SectionHeader, Symtab};
use goblin::strtab::Strtab;

use crate::error::KevError;
use crate::ram_kev::{
    elf_cache_key_from_metadata, extract_dynamic_symbols, inspect_elf_bytes_detailed,
    path_looks_like_shared_lib, push_colon_paths, ElfCacheKey, ElfObjectInfo, MAX_ELF_READ_BYTES,
};

/// File-size threshold at or below which a single full read is faster than multiple seeks (64 KiB).
pub const SELECTIVE_ELF_THRESHOLD_BYTES: u64 = 64 * 1024;

/// Maximum logical ELF file size supported by the bounded selective reader (2 GiB).
pub const MAX_SELECTIVE_ELF_FILE_SIZE: u64 = 2 * 1024 * 1024 * 1024;

/// Cumulative byte read cap enforced per ELF object during selective parsing (16 MiB).
pub const MAX_SELECTIVE_ELF_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum chain entries walked when sizing `.dynsym` from `DT_GNU_HASH`, preventing infinite
/// loops on malicious ELFs with missing stop bits (`hash & 1`).
pub const MAX_GNU_HASH_CHAIN_WALK: usize = 262_144;

/// Domain separation prefix for selective ELF metadata BLAKE3 digests.
pub const SELECTIVE_ELF_META_DOMAIN_SEP: &[u8] = b"bulkhead.elf.meta/v1\0";

/// Maximum bytes read for ELF program headers (128 KiB).
const MAX_PHDRS_BYTES: u64 = 128 * 1024;
/// Maximum bytes read per `PT_NOTE` segment or `SHT_NOTE` section (256 KiB).
const MAX_NOTE_BYTES: u64 = 256 * 1024;
/// Maximum bytes read for `PT_DYNAMIC` (512 KiB).
const MAX_DYNAMIC_BYTES: u64 = 512 * 1024;
/// Maximum bytes read for ELF section headers (1 MiB).
const MAX_SHDRS_BYTES: u64 = 1024 * 1024;
/// Maximum bytes read for `SHT_DYNSYM` / `DT_SYMTAB` (8 MiB).
const MAX_DYNSYM_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum bytes read for `.dynstr` (8 MiB).
const MAX_DYNSTR_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum bytes read for `DT_GNU_HASH` buckets or `DT_HASH` header (4 MiB).
const MAX_HASH_TABLE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum file size eligible for full-buffer fallback on exotic layouts (`SHN_XINDEX`, etc.).
const EXOTIC_FALLBACK_MAX_FILE_SIZE: u64 = 16 * 1024 * 1024;
/// Chunk size used when walking `DT_GNU_HASH` chains (4 KiB = 1,024 `u32` entries).
const GNU_HASH_CHUNK_BYTES: u64 = 4096;
/// Minimum valid ELF header size (ELF32 = 52 bytes; ELF64 = 64 bytes).
const MIN_ELF_HEADER_BYTES: u64 = 52;
/// Reserved section-index threshold (`SHN_LORESERVE` / `SHN_XINDEX` boundary).
const SHN_LORESERVE: u16 = 0xFF00;
/// Extended program-header count sentinel (`PN_XNUM`).
const PN_XNUM: u16 = 0xFFFF;

/// Outcome of inspecting an ELF file or stream via the bounded selective reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectiveElfResult {
    /// Extracted ELF metadata, dependencies, and dynamic symbol tables.
    pub info: ElfObjectInfo,
    /// Full logical ELF file size in bytes.
    pub file_size: u64,
    /// Actual bytes read from the underlying file/reader.
    pub actual_bytes_read: u64,
    /// Logical file bytes skipped via selective seeking (`file_size - actual_bytes_read`).
    pub selective_bytes_skipped: u64,
    /// `true` when the ELF header declared `e_type == ET_DYN`.
    pub is_et_dyn: bool,
}

/// Safe `Seek + Read` wrapper enforcing strict checked bounds, `end <= file_size`, and a hard
/// cumulative byte budget (`max_total_bytes`) on every read.
#[derive(Debug)]
pub struct BoundedElfReader<R: Read + Seek> {
    reader: R,
    file_size: u64,
    total_bytes_read: u64,
    max_total_bytes: u64,
    path: String,
}

impl<R: Read + Seek> BoundedElfReader<R> {
    /// Construct a bounded reader over `reader` with known `file_size` and cumulative read cap.
    #[must_use]
    pub fn new(reader: R, file_size: u64, max_total_bytes: u64, path: impl Into<String>) -> Self {
        Self {
            reader,
            file_size,
            total_bytes_read: 0,
            max_total_bytes,
            path: path.into(),
        }
    }

    /// Returns total bytes read from the underlying stream so far.
    #[must_use]
    pub fn total_bytes_read(&self) -> u64 {
        self.total_bytes_read
    }

    /// Returns the declared logical file size.
    #[must_use]
    pub fn file_size(&self) -> u64 {
        self.file_size
    }

    /// Seek to `offset` and read exactly `len` bytes, verifying checked arithmetic,
    /// `len <= cap`, `offset + len <= file_size`, and `total_bytes_read + len <= max_total_bytes`.
    pub fn read_range(
        &mut self,
        offset: u64,
        len: u64,
        cap: u64,
        region_name: &str,
    ) -> Result<Vec<u8>, KevError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if len > cap {
            return Err(KevError::ElfParse {
                path: self.path.clone(),
                reason: format!("{region_name} size {len} exceeds cap ({cap} bytes)"),
            });
        }
        let end = offset.checked_add(len).ok_or_else(|| KevError::ElfParse {
            path: self.path.clone(),
            reason: format!("{region_name} offset {offset:#x} + len {len} overflows u64"),
        })?;
        if end > self.file_size {
            return Err(KevError::ElfParse {
                path: self.path.clone(),
                reason: format!(
                    "{region_name} range {offset:#x}..{end:#x} exceeds file size {}",
                    self.file_size
                ),
            });
        }
        let new_total =
            self.total_bytes_read
                .checked_add(len)
                .ok_or_else(|| KevError::ElfParse {
                    path: self.path.clone(),
                    reason: format!("{region_name} cumulative read counter overflow"),
                })?;
        if new_total > self.max_total_bytes {
            return Err(KevError::ElfParse {
                path: self.path.clone(),
                reason: format!(
                    "{region_name} cumulative read {new_total} exceeds selective cap ({} bytes)",
                    self.max_total_bytes
                ),
            });
        }
        let len_usize = usize::try_from(len).map_err(|_| KevError::ElfParse {
            path: self.path.clone(),
            reason: format!("{region_name} length {len} exceeds usize"),
        })?;

        self.reader
            .seek(SeekFrom::Start(offset))
            .map_err(|source| KevError::Io {
                path: self.path.clone(),
                source,
            })?;
        let mut buf = vec![0u8; len_usize];
        self.reader
            .read_exact(&mut buf)
            .map_err(|source| KevError::Io {
                path: self.path.clone(),
                source,
            })?;
        self.total_bytes_read = new_total;
        Ok(buf)
    }

    /// Consume the bounded wrapper and return the inner reader along with cumulative bytes read.
    #[must_use]
    pub fn into_inner(self) -> (R, u64) {
        (self.reader, self.total_bytes_read)
    }
}

#[derive(Debug, Clone, Copy)]
struct PtLoadSegment {
    p_vaddr: u64,
    p_filesz: u64,
    p_offset: u64,
}

#[derive(Debug, Clone, Default)]
struct PtLoadMap {
    segments: Vec<PtLoadSegment>,
}

impl PtLoadMap {
    fn from_phdrs(phdrs: &[ProgramHeader]) -> Self {
        let mut segments = Vec::new();
        for ph in phdrs {
            if ph.p_type == PT_LOAD && ph.p_filesz > 0 {
                segments.push(PtLoadSegment {
                    p_vaddr: ph.p_vaddr,
                    p_filesz: ph.p_filesz,
                    p_offset: ph.p_offset,
                });
            }
        }
        Self { segments }
    }

    fn vaddr_to_offset(&self, vaddr: u64) -> Option<u64> {
        for seg in &self.segments {
            if vaddr >= seg.p_vaddr {
                let delta = vaddr - seg.p_vaddr;
                if delta < seg.p_filesz {
                    return seg.p_offset.checked_add(delta);
                }
            }
        }
        None
    }

    /// Translate a virtual address through `PT_LOAD`, falling back to raw `vaddr` if no
    /// `PT_LOAD` matched and `vaddr < file_size` (matching minimal/synthetic ELF layouts).
    fn resolve_vaddr(&self, vaddr: u64, file_size: u64) -> Option<u64> {
        if let Some(off) = self.vaddr_to_offset(vaddr) {
            return Some(off);
        }
        if vaddr > 0 && vaddr < file_size {
            return Some(vaddr);
        }
        None
    }
}

#[derive(Debug, Default)]
struct ParsedDynamicTags {
    needed_offsets: Vec<u64>,
    soname_offset: Option<u64>,
    rpath_offsets: Vec<u64>,
    runpath_offsets: Vec<u64>,
    strtab_vaddr: Option<u64>,
    strsz: Option<u64>,
    symtab_vaddr: Option<u64>,
    syment: Option<u64>,
    gnu_hash_vaddr: Option<u64>,
    hash_vaddr: Option<u64>,
}

/// Open `disk_path`, validate `fstat`, parse the ELF using the small-file fast path
/// (`<= 64 KiB` or `force_full_file_hash`) or the bounded selective `Seek + Read` path
/// (`64 KiB < file_size <= 2 GiB`), and verify post-read `fstat` matches pre-open
/// `(dev, ino, size, mtime_sec, mtime_nsec)` before returning a cacheable [`ElfCacheKey`].
pub fn inspect_elf_file_selective(
    disk_path: &Path,
    logical_path: &str,
    force_full_file_hash: bool,
) -> Result<(SelectiveElfResult, Option<ElfCacheKey>), KevError> {
    // Check file type via `stat` BEFORE `File::open` (resolving `.so` symlinks while
    // preventing blocking-open deadlocks on FIFOs or device nodes).
    let path_meta = std::fs::metadata(disk_path).map_err(|source| KevError::Io {
        path: disk_path.display().to_string(),
        source,
    })?;
    if !path_meta.is_file() {
        return Err(KevError::ElfParse {
            path: logical_path.to_owned(),
            reason: "refusing to parse non-regular file".to_owned(),
        });
    }

    let mut file = File::open(disk_path).map_err(|source| KevError::Io {
        path: disk_path.display().to_string(),
        source,
    })?;
    let pre_meta = file.metadata().map_err(|source| KevError::Io {
        path: disk_path.display().to_string(),
        source,
    })?;
    if !pre_meta.is_file() {
        return Err(KevError::ElfParse {
            path: logical_path.to_owned(),
            reason: "refusing to parse non-regular file".to_owned(),
        });
    }

    let max_limit = if force_full_file_hash {
        MAX_ELF_READ_BYTES
    } else {
        MAX_SELECTIVE_ELF_FILE_SIZE
    };
    let file_size = pre_meta.len();
    if file_size > max_limit {
        return Err(KevError::ElfParse {
            path: logical_path.to_owned(),
            reason: format!(
                "file size {file_size} exceeds maximum bounded ELF read limit ({max_limit} bytes)"
            ),
        });
    }

    let pre_key = elf_cache_key_from_metadata(&pre_meta);
    let result = inspect_elf_reader(logical_path, &mut file, file_size, force_full_file_hash)?;

    // Post-read fstat check guarantees zero TOCTOU cache poisoning if the file mutated mid-read.
    let cacheable_key = file
        .metadata()
        .ok()
        .filter(|post_meta| {
            result.file_size == pre_meta.len() && elf_cache_key_from_metadata(post_meta) == pre_key
        })
        .map(|_| pre_key);

    Ok((result, cacheable_key))
}

/// Inspect an ELF from any `Read + Seek` stream of known `file_size`.
///
/// Uses the single-read fast path when `force_full_file_hash || file_size <= 64 KiB`, and the
/// bounded selective `Seek + Read` parser for larger ELFs up to `2 GiB`.
pub fn inspect_elf_reader<R: Read + Seek>(
    path: impl Into<String>,
    mut reader: R,
    file_size: u64,
    force_full_file_hash: bool,
) -> Result<SelectiveElfResult, KevError> {
    let path_str = path.into();
    if force_full_file_hash || file_size <= SELECTIVE_ELF_THRESHOLD_BYTES {
        let cap_limit = if force_full_file_hash {
            MAX_ELF_READ_BYTES
        } else {
            SELECTIVE_ELF_THRESHOLD_BYTES
        };
        if file_size > cap_limit {
            return Err(KevError::ElfParse {
                path: path_str,
                reason: format!(
                    "file size {file_size} exceeds maximum full-read limit ({cap_limit} bytes)"
                ),
            });
        }
        return read_full_and_parse(&path_str, &mut reader, file_size, cap_limit, 0);
    }

    if file_size > MAX_SELECTIVE_ELF_FILE_SIZE {
        return Err(KevError::ElfParse {
            path: path_str,
            reason: format!(
                "file size {file_size} exceeds maximum selective ELF limit ({MAX_SELECTIVE_ELF_FILE_SIZE} bytes)"
            ),
        });
    }

    inspect_elf_reader_selective_only(path_str, reader, file_size)
}

/// Always execute the bounded selective `Seek + Read` ELF64/ELF32 parser regardless of
/// `SELECTIVE_ELF_THRESHOLD_BYTES` (also useful for deterministic differential testing on small
/// synthetic fixtures).
pub fn inspect_elf_reader_selective_only<R: Read + Seek>(
    path: impl Into<String>,
    reader: R,
    file_size: u64,
) -> Result<SelectiveElfResult, KevError> {
    let path_str = path.into();
    if file_size < MIN_ELF_HEADER_BYTES {
        return Err(KevError::ElfParse {
            path: path_str,
            reason: format!(
                "file size {file_size} is smaller than minimum ELF header ({MIN_ELF_HEADER_BYTES} bytes)"
            ),
        });
    }
    if file_size > MAX_SELECTIVE_ELF_FILE_SIZE {
        return Err(KevError::ElfParse {
            path: path_str,
            reason: format!(
                "file size {file_size} exceeds maximum selective ELF limit ({MAX_SELECTIVE_ELF_FILE_SIZE} bytes)"
            ),
        });
    }

    let mut bounded = BoundedElfReader::new(reader, file_size, MAX_SELECTIVE_ELF_BYTES, &path_str);
    let map_err = |err: goblin::error::Error| KevError::ElfParse {
        path: path_str.clone(),
        reason: err.to_string(),
    };

    // Step 1: Read and decode ELF64 or ELF32 header (LE or BE).
    let ehdr_read_len = file_size.min(64);
    let ehdr_buf = bounded.read_range(0, ehdr_read_len, 64, "ELF header")?;
    if ehdr_buf.len() < 16 || &ehdr_buf[0..4] != b"\x7fELF" {
        return Err(KevError::ElfParse {
            path: path_str,
            reason: "invalid ELF magic".to_owned(),
        });
    }
    if ehdr_buf[4] == 2 && ehdr_buf.len() < 64 {
        return Err(KevError::ElfParse {
            path: path_str,
            reason: "truncated ELF64 header (< 64 bytes)".to_owned(),
        });
    }
    let header = Elf::parse_header(&ehdr_buf).map_err(map_err)?;
    let container = header.container().map_err(map_err)?;
    let le = header.endianness().map_err(map_err)?;
    let is_64 = container.is_big();
    let ctx = Ctx::new(container, le);

    let ph_entsize: u64 = if is_64 { 56 } else { 32 };
    let sh_entsize: u64 = if is_64 { 64 } else { 40 };
    let sym_entsize: u64 = if is_64 { 24 } else { 16 };

    let mut exotic_layout = header.e_phnum == PN_XNUM || header.e_shnum >= SHN_LORESERVE;
    if header.e_phnum > 0
        && header.e_phnum != PN_XNUM
        && header.e_phentsize != 0
        && u64::from(header.e_phentsize) != ph_entsize
    {
        return Err(KevError::ElfParse {
            path: path_str,
            reason: format!(
                "unexpected ELF program header entry size {} (expected {ph_entsize})",
                header.e_phentsize
            ),
        });
    }

    // Step 2: Bounded read of Program Headers -> PtLoadMap.
    let mut phdrs_buf = Vec::new();
    let mut program_headers = Vec::new();
    if header.e_phnum > 0 && !exotic_layout {
        let ph_bytes_len = u64::from(header.e_phnum)
            .checked_mul(ph_entsize)
            .ok_or_else(|| KevError::ElfParse {
                path: path_str.clone(),
                reason: "program header table size overflow".to_owned(),
            })?;
        phdrs_buf = bounded.read_range(
            header.e_phoff,
            ph_bytes_len,
            MAX_PHDRS_BYTES,
            "program headers",
        )?;
        program_headers = ProgramHeader::parse(&phdrs_buf, 0, usize::from(header.e_phnum), ctx)
            .map_err(map_err)?;
    }
    let pt_load_map = PtLoadMap::from_phdrs(&program_headers);

    // Step 3: PT_NOTE -> NT_GNU_BUILD_ID.
    let mut build_id: Option<String> = None;
    let mut note_bufs: Vec<Vec<u8>> = Vec::new();
    if !exotic_layout {
        for phdr in &program_headers {
            if phdr.p_type != PT_NOTE || phdr.p_filesz == 0 || phdr.p_filesz > MAX_NOTE_BYTES {
                continue;
            }
            let Some(end) = phdr.p_offset.checked_add(phdr.p_filesz) else {
                continue;
            };
            if end > file_size {
                continue;
            }
            let Ok(note_buf) =
                bounded.read_range(phdr.p_offset, phdr.p_filesz, MAX_NOTE_BYTES, "PT_NOTE")
            else {
                continue;
            };
            let found = extract_gnu_build_id_from_note_slice(&note_buf, phdr.p_align, ctx);
            note_bufs.push(note_buf);
            if found.is_some() {
                build_id = found;
                break;
            }
        }
    }

    // Step 4: PT_DYNAMIC -> DT_NEEDED, DT_SONAME, DT_RPATH, DT_RUNPATH, DT_STRTAB/SZ,
    //         DT_SYMTAB, DT_GNU_HASH, DT_HASH.
    let mut dyn_buf = Vec::new();
    let mut has_dynamic = false;
    let mut dyn_tags = ParsedDynamicTags::default();
    let mut unresolved_dynamic = false;

    if !exotic_layout {
        if let Some(dyn_phdr) = program_headers.iter().find(|ph| ph.p_type == PT_DYNAMIC) {
            has_dynamic = true;
            if dyn_phdr.p_filesz > MAX_DYNAMIC_BYTES {
                unresolved_dynamic = true;
            } else if dyn_phdr.p_filesz > 0 {
                dyn_buf = bounded.read_range(
                    dyn_phdr.p_offset,
                    dyn_phdr.p_filesz,
                    MAX_DYNAMIC_BYTES,
                    "PT_DYNAMIC",
                )?;
                dyn_tags = decode_dynamic_entries(&dyn_buf, is_64, le)?;
            }
        }
    }

    // Resolve dynamic table offsets via PtLoadMap.
    let strtab_off = dyn_tags
        .strtab_vaddr
        .and_then(|va| pt_load_map.resolve_vaddr(va, file_size));
    let symtab_off = dyn_tags
        .symtab_vaddr
        .and_then(|va| pt_load_map.resolve_vaddr(va, file_size));
    let gnu_hash_off = dyn_tags
        .gnu_hash_vaddr
        .and_then(|va| pt_load_map.resolve_vaddr(va, file_size));
    let hash_off = dyn_tags
        .hash_vaddr
        .and_then(|va| pt_load_map.resolve_vaddr(va, file_size));

    if dyn_tags.strtab_vaddr.is_some() && strtab_off.is_none() {
        unresolved_dynamic = true;
    }
    if dyn_tags.symtab_vaddr.is_some() && symtab_off.is_none() {
        unresolved_dynamic = true;
    }

    let mut dynstr_buf = Vec::new();
    let mut has_dynstr = false;
    if !exotic_layout {
        if let (Some(off), Some(sz)) = (strtab_off, dyn_tags.strsz) {
            if sz > 0 {
                match bounded.read_range(off, sz, MAX_DYNSTR_BYTES, ".dynstr") {
                    Ok(buf) => {
                        dynstr_buf = buf;
                        has_dynstr = true;
                    }
                    Err(err) => {
                        if file_size <= EXOTIC_FALLBACK_MAX_FILE_SIZE {
                            unresolved_dynamic = true;
                        } else {
                            return Err(err);
                        }
                    }
                }
            }
        }
    }

    // Step 5: Section headers (non-SHN_XINDEX) -> SHT_NOTE fallback, SHT_DYNSYM, sh_link .dynstr.
    let mut dynsym_buf = Vec::new();
    let mut dynsyms = Symtab::default();
    let mut parsed_dynsyms_from_shdr = false;

    if !exotic_layout && header.e_shnum > 0 && header.e_shoff > 0 {
        if header.e_shentsize != 0 && u64::from(header.e_shentsize) != sh_entsize {
            exotic_layout = true;
        } else {
            let sh_bytes_len = u64::from(header.e_shnum)
                .checked_mul(sh_entsize)
                .ok_or_else(|| KevError::ElfParse {
                    path: path_str.clone(),
                    reason: "section header table size overflow".to_owned(),
                })?;
            let shdrs_buf = bounded.read_range(
                header.e_shoff,
                sh_bytes_len,
                MAX_SHDRS_BYTES,
                "section headers",
            )?;
            let section_headers =
                SectionHeader::parse_from(&shdrs_buf, 0, usize::from(header.e_shnum), ctx)
                    .map_err(map_err)?;

            if build_id.is_none() {
                for sect in &section_headers {
                    if sect.sh_type != SHT_NOTE
                        || sect.sh_size == 0
                        || sect.sh_size > MAX_NOTE_BYTES
                    {
                        continue;
                    }
                    let Some(end) = sect.sh_offset.checked_add(sect.sh_size) else {
                        continue;
                    };
                    if end > file_size {
                        continue;
                    }
                    let Ok(note_buf) = bounded.read_range(
                        sect.sh_offset,
                        sect.sh_size,
                        MAX_NOTE_BYTES,
                        "SHT_NOTE",
                    ) else {
                        continue;
                    };
                    let found =
                        extract_gnu_build_id_from_note_slice(&note_buf, sect.sh_addralign, ctx);
                    note_bufs.push(note_buf);
                    if found.is_some() {
                        build_id = found;
                        break;
                    }
                }
            }

            if let Some(shdr) = section_headers.iter().rfind(|sh| sh.sh_type == SHT_DYNSYM) {
                let count = if shdr.sh_entsize == 0 {
                    0u64
                } else {
                    if shdr.sh_entsize != sym_entsize {
                        return Err(KevError::ElfParse {
                            path: path_str,
                            reason: format!(
                                "unexpected SHT_DYNSYM sh_entsize {} (expected {sym_entsize})",
                                shdr.sh_entsize
                            ),
                        });
                    }
                    shdr.sh_size / shdr.sh_entsize
                };
                if count > 0 {
                    let count_usize = usize::try_from(count).map_err(|_| KevError::ElfParse {
                        path: path_str.clone(),
                        reason: "SHT_DYNSYM entry count exceeds usize".to_owned(),
                    })?;
                    let sym_bytes_len =
                        count
                            .checked_mul(sym_entsize)
                            .ok_or_else(|| KevError::ElfParse {
                                path: path_str.clone(),
                                reason: "SHT_DYNSYM byte size overflow".to_owned(),
                            })?;
                    dynsym_buf = bounded.read_range(
                        shdr.sh_offset,
                        sym_bytes_len,
                        MAX_DYNSYM_BYTES,
                        "SHT_DYNSYM",
                    )?;
                    dynsyms = Symtab::parse(&dynsym_buf, 0, count_usize, ctx).map_err(map_err)?;
                }

                if !has_dynstr {
                    if let Some(str_shdr) = section_headers.get(shdr.sh_link as usize) {
                        if str_shdr.sh_size > 0 {
                            dynstr_buf = bounded.read_range(
                                str_shdr.sh_offset,
                                str_shdr.sh_size,
                                MAX_DYNSTR_BYTES,
                                "SHT_DYNSYM sh_link strtab",
                            )?;
                            has_dynstr = true;
                        }
                    }
                }
                parsed_dynsyms_from_shdr = true;
            }
        }
    }

    // Step 6: Stripped sectionless fallback (`e_shnum == 0` / no `SHT_DYNSYM`) via
    //         `DT_GNU_HASH` (strictly capped) or SysV `DT_HASH`.
    if !exotic_layout && !parsed_dynsyms_from_shdr && has_dynamic {
        if let Some(s_off) = symtab_off {
            if let Some(ent) = dyn_tags.syment {
                if ent != 0 && ent != sym_entsize {
                    return Err(KevError::ElfParse {
                        path: path_str,
                        reason: format!("unexpected DT_SYMENT {ent} (expected {sym_entsize})"),
                    });
                }
            }
            let num_syms = if let Some(gh_off) = gnu_hash_off {
                gnu_hash_dynsym_count_bounded(&mut bounded, gh_off, container, le)?
            } else if let Some(h_off) = hash_off {
                sysv_hash_dynsym_count_bounded(&mut bounded, h_off, le)?
            } else {
                0
            };
            if num_syms > 0 {
                let sym_bytes_len =
                    (num_syms as u64).checked_mul(sym_entsize).ok_or_else(|| {
                        KevError::ElfParse {
                            path: path_str.clone(),
                            reason: "DT_SYMTAB byte size overflow".to_owned(),
                        }
                    })?;
                dynsym_buf =
                    bounded.read_range(s_off, sym_bytes_len, MAX_DYNSYM_BYTES, "DT_SYMTAB")?;
                dynsyms = Symtab::parse(&dynsym_buf, 0, num_syms, ctx).map_err(map_err)?;
            }
        }
    }

    // Step 7: Exotic layout fallback (`SHN_XINDEX` / `PN_XNUM` / unresolved dynamic for <= 16 MiB).
    let needs_exotic_fallback =
        exotic_layout || (unresolved_dynamic && !parsed_dynsyms_from_shdr && !has_dynstr);
    if needs_exotic_fallback {
        if file_size <= EXOTIC_FALLBACK_MAX_FILE_SIZE {
            let (mut inner_reader, prior_bytes_read) = bounded.into_inner();
            return read_full_and_parse(
                &path_str,
                &mut inner_reader,
                file_size,
                EXOTIC_FALLBACK_MAX_FILE_SIZE,
                prior_bytes_read,
            );
        }
        return Err(KevError::ElfParse {
            path: path_str,
            reason: format!(
                "exotic or unresolved ELF layout exceeds {EXOTIC_FALLBACK_MAX_FILE_SIZE}-byte fallback cap"
            ),
        });
    }

    // Step 8: Resolve strings, dynamic symbols, and deterministic metadata BLAKE3 digest.
    let dynstrtab = if dynstr_buf.is_empty() {
        Strtab::default()
    } else {
        Strtab::parse(&dynstr_buf, 0, dynstr_buf.len(), 0x0).map_err(map_err)?
    };

    let soname = dyn_tags
        .soname_offset
        .and_then(|off| usize::try_from(off).ok())
        .and_then(|idx| dynstrtab.get_at(idx))
        .map(str::to_owned);

    let mut dt_needed = Vec::with_capacity(dyn_tags.needed_offsets.len());
    for off in &dyn_tags.needed_offsets {
        if let Ok(idx) = usize::try_from(*off) {
            if let Some(lib) = dynstrtab.get_at(idx) {
                dt_needed.push(lib.to_owned());
            }
        }
    }

    let mut dt_rpath = Vec::new();
    for off in dyn_tags
        .rpath_offsets
        .iter()
        .chain(dyn_tags.runpath_offsets.iter())
    {
        if let Ok(idx) = usize::try_from(*off) {
            if let Some(raw) = dynstrtab.get_at(idx) {
                push_colon_paths(raw, &mut dt_rpath);
            }
        }
    }

    let (exported_symbols, imported_symbols) = extract_dynamic_symbols(&dynsyms, &dynstrtab);

    let file_blake3 = compute_selective_meta_blake3(
        file_size,
        &ehdr_buf,
        &phdrs_buf,
        &note_bufs,
        &dyn_buf,
        &dynsym_buf,
        &dynstr_buf,
    );

    let is_et_dyn = header.e_type == ET_DYN;
    let is_shared_library =
        soname.is_some() || (is_et_dyn && path_looks_like_shared_lib(&path_str));
    let actual_bytes_read = bounded.total_bytes_read();

    Ok(SelectiveElfResult {
        info: ElfObjectInfo {
            path: path_str,
            build_id,
            file_blake3,
            soname,
            dt_needed,
            dt_rpath,
            exported_symbols,
            imported_symbols,
            is_shared_library,
            is_64,
            selective_digest: true,
        },
        file_size,
        actual_bytes_read,
        selective_bytes_skipped: file_size.saturating_sub(actual_bytes_read),
        is_et_dyn,
    })
}

fn read_full_and_parse<R: Read + Seek>(
    path_str: &str,
    reader: &mut R,
    declared_file_size: u64,
    max_limit: u64,
    prior_bytes_read: u64,
) -> Result<SelectiveElfResult, KevError> {
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|source| KevError::Io {
            path: path_str.to_owned(),
            source,
        })?;
    let cap = usize::try_from(declared_file_size.min(max_limit)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(cap);
    reader
        .take(max_limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| KevError::Io {
            path: path_str.to_owned(),
            source,
        })?;
    let read_len = bytes.len() as u64;
    if read_len > max_limit {
        return Err(KevError::ElfParse {
            path: path_str.to_owned(),
            reason: format!("file grew past maximum bounded ELF read limit ({max_limit} bytes)"),
        });
    }
    let (info, is_et_dyn) = inspect_elf_bytes_detailed(path_str, &bytes)?;
    let total_read = prior_bytes_read.saturating_add(read_len);
    Ok(SelectiveElfResult {
        info,
        file_size: read_len,
        actual_bytes_read: total_read,
        selective_bytes_skipped: read_len.saturating_sub(total_read),
        is_et_dyn,
    })
}

fn compute_selective_meta_blake3(
    file_size: u64,
    ehdr: &[u8],
    phdrs: &[u8],
    note_bufs: &[Vec<u8>],
    dyn_buf: &[u8],
    dynsym_buf: &[u8],
    dynstr_buf: &[u8],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SELECTIVE_ELF_META_DOMAIN_SEP);
    hasher.update(&file_size.to_le_bytes());

    let feed = |h: &mut blake3::Hasher, chunk: &[u8]| {
        h.update(&(chunk.len() as u64).to_le_bytes());
        h.update(chunk);
    };

    feed(&mut hasher, ehdr);
    feed(&mut hasher, phdrs);
    hasher.update(&(note_bufs.len() as u64).to_le_bytes());
    for note in note_bufs {
        feed(&mut hasher, note);
    }
    feed(&mut hasher, dyn_buf);
    feed(&mut hasher, dynsym_buf);
    feed(&mut hasher, dynstr_buf);

    format!("blake3:{}", hasher.finalize().to_hex())
}

fn extract_gnu_build_id_from_note_slice(buf: &[u8], raw_align: u64, ctx: Ctx) -> Option<String> {
    // ELF notes use 4-byte or 8-byte alignment; clamp abnormal alignment values safely.
    let alignment = if raw_align == 8 { 8 } else { 4 };
    let iter = NoteDataIterator {
        data: buf,
        offset: 0,
        size: buf.len(),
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
    None
}

fn read_u32_at(buf: &[u8], offset: usize, le: Endian) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let arr: [u8; 4] = buf.get(offset..end)?.try_into().ok()?;
    Some(match le {
        Endian::Little => u32::from_le_bytes(arr),
        Endian::Big => u32::from_be_bytes(arr),
    })
}

fn read_u64_at(buf: &[u8], offset: usize, le: Endian) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let arr: [u8; 8] = buf.get(offset..end)?.try_into().ok()?;
    Some(match le {
        Endian::Little => u64::from_le_bytes(arr),
        Endian::Big => u64::from_be_bytes(arr),
    })
}

fn decode_dynamic_entries(
    dyn_buf: &[u8],
    is_64: bool,
    le: Endian,
) -> Result<ParsedDynamicTags, KevError> {
    let entry_size = if is_64 { 16usize } else { 8usize };
    let count = dyn_buf.len() / entry_size;
    let mut tags = ParsedDynamicTags::default();

    for i in 0..count {
        let base = i * entry_size;
        let (d_tag, d_val) = if is_64 {
            let Some(t) = read_u64_at(dyn_buf, base, le) else {
                break;
            };
            let Some(v) = read_u64_at(dyn_buf, base + 8, le) else {
                break;
            };
            (t, v)
        } else {
            let Some(t) = read_u32_at(dyn_buf, base, le) else {
                break;
            };
            let Some(v) = read_u32_at(dyn_buf, base + 4, le) else {
                break;
            };
            (u64::from(t), u64::from(v))
        };

        if d_tag == DT_NULL {
            break;
        }
        match d_tag {
            DT_NEEDED => tags.needed_offsets.push(d_val),
            DT_SONAME if d_val != 0 => tags.soname_offset = Some(d_val),
            DT_RPATH => tags.rpath_offsets.push(d_val),
            DT_RUNPATH => tags.runpath_offsets.push(d_val),
            DT_STRTAB => tags.strtab_vaddr = Some(d_val),
            DT_STRSZ => tags.strsz = Some(d_val),
            DT_SYMTAB => tags.symtab_vaddr = Some(d_val),
            DT_SYMENT => tags.syment = Some(d_val),
            DT_GNU_HASH => tags.gnu_hash_vaddr = Some(d_val),
            DT_HASH => tags.hash_vaddr = Some(d_val),
            _ => {}
        }
    }

    Ok(tags)
}

fn gnu_hash_dynsym_count_bounded<R: Read + Seek>(
    reader: &mut BoundedElfReader<R>,
    offset: u64,
    container: Container,
    le: Endian,
) -> Result<usize, KevError> {
    let hdr = reader.read_range(offset, 16, 16, "DT_GNU_HASH header")?;
    let buckets_num = read_u32_at(&hdr, 0, le).unwrap_or(0);
    let min_chain = read_u32_at(&hdr, 4, le).unwrap_or(0);
    let bloom_size = read_u32_at(&hdr, 8, le).unwrap_or(0);

    if buckets_num == 0 || min_chain == 0 || bloom_size == 0 {
        return Err(KevError::ElfParse {
            path: reader.path.clone(),
            reason: format!(
                "invalid DT_GNU_HASH header: buckets={buckets_num} symoffset={min_chain} bloom={bloom_size}"
            ),
        });
    }

    let word_size: u64 = if container.is_big() { 8 } else { 4 };
    let bloom_bytes = u64::from(bloom_size)
        .checked_mul(word_size)
        .ok_or_else(|| KevError::ElfParse {
            path: reader.path.clone(),
            reason: "DT_GNU_HASH bloom size overflow".to_owned(),
        })?;
    let buckets_offset = offset
        .checked_add(16)
        .and_then(|v| v.checked_add(bloom_bytes))
        .ok_or_else(|| KevError::ElfParse {
            path: reader.path.clone(),
            reason: "DT_GNU_HASH buckets offset overflow".to_owned(),
        })?;
    let buckets_bytes =
        u64::from(buckets_num)
            .checked_mul(4)
            .ok_or_else(|| KevError::ElfParse {
                path: reader.path.clone(),
                reason: "DT_GNU_HASH buckets byte size overflow".to_owned(),
            })?;

    let buckets_buf = reader.read_range(
        buckets_offset,
        buckets_bytes,
        MAX_HASH_TABLE_BYTES,
        "DT_GNU_HASH buckets",
    )?;

    let mut max_chain = 0u64;
    for i in 0..(buckets_num as usize) {
        let chain = u64::from(read_u32_at(&buckets_buf, i * 4, le).unwrap_or(0));
        if chain > max_chain {
            max_chain = chain;
        }
    }

    let min_chain_u64 = u64::from(min_chain);
    if max_chain < min_chain_u64 {
        return usize::try_from(min_chain_u64).map_err(|_| KevError::ElfParse {
            path: reader.path.clone(),
            reason: "DT_GNU_HASH symoffset exceeds usize".to_owned(),
        });
    }

    let chains_base =
        buckets_offset
            .checked_add(buckets_bytes)
            .ok_or_else(|| KevError::ElfParse {
                path: reader.path.clone(),
                reason: "DT_GNU_HASH chains base overflow".to_owned(),
            })?;
    let start_rel_bytes =
        (max_chain - min_chain_u64)
            .checked_mul(4)
            .ok_or_else(|| KevError::ElfParse {
                path: reader.path.clone(),
                reason: "DT_GNU_HASH chain offset overflow".to_owned(),
            })?;
    let mut cur_offset =
        chains_base
            .checked_add(start_rel_bytes)
            .ok_or_else(|| KevError::ElfParse {
                path: reader.path.clone(),
                reason: "DT_GNU_HASH chain start overflow".to_owned(),
            })?;

    let mut walked = 0usize;
    while walked < MAX_GNU_HASH_CHAIN_WALK {
        if cur_offset >= reader.file_size() {
            return Err(KevError::ElfParse {
                path: reader.path.clone(),
                reason: "DT_GNU_HASH chain truncated before stop-bit".to_owned(),
            });
        }
        let remaining_steps = MAX_GNU_HASH_CHAIN_WALK - walked;
        let max_step_bytes = (remaining_steps as u64).saturating_mul(4);
        let avail_bytes = reader.file_size() - cur_offset;
        let chunk_bytes = avail_bytes.min(GNU_HASH_CHUNK_BYTES).min(max_step_bytes) & !3u64;
        if chunk_bytes < 4 {
            return Err(KevError::ElfParse {
                path: reader.path.clone(),
                reason: "DT_GNU_HASH chain truncated before stop-bit".to_owned(),
            });
        }

        let chunk = reader.read_range(
            cur_offset,
            chunk_bytes,
            GNU_HASH_CHUNK_BYTES,
            "DT_GNU_HASH chain",
        )?;
        let entries = chunk.len() / 4;
        for idx in 0..entries {
            let hash = read_u32_at(&chunk, idx * 4, le).unwrap_or(0);
            max_chain = max_chain.checked_add(1).ok_or_else(|| KevError::ElfParse {
                path: reader.path.clone(),
                reason: "DT_GNU_HASH symbol count overflow".to_owned(),
            })?;
            walked += 1;
            if (hash & 1) != 0 {
                return usize::try_from(max_chain).map_err(|_| KevError::ElfParse {
                    path: reader.path.clone(),
                    reason: "DT_GNU_HASH symbol count exceeds usize".to_owned(),
                });
            }
            if walked >= MAX_GNU_HASH_CHAIN_WALK {
                break;
            }
        }
        cur_offset = cur_offset
            .checked_add(chunk_bytes)
            .ok_or_else(|| KevError::ElfParse {
                path: reader.path.clone(),
                reason: "DT_GNU_HASH chain walk offset overflow".to_owned(),
            })?;
    }

    Err(KevError::ElfParse {
        path: reader.path.clone(),
        reason: format!(
            "DT_GNU_HASH chain walk exceeded MAX_GNU_HASH_CHAIN_WALK ({MAX_GNU_HASH_CHAIN_WALK}) without stop-bit"
        ),
    })
}

fn sysv_hash_dynsym_count_bounded<R: Read + Seek>(
    reader: &mut BoundedElfReader<R>,
    offset: u64,
    le: Endian,
) -> Result<usize, KevError> {
    let hdr = reader.read_range(offset, 8, 8, "DT_HASH header")?;
    let nchain = read_u32_at(&hdr, 4, le).unwrap_or(0);
    Ok(nchain as usize)
}
