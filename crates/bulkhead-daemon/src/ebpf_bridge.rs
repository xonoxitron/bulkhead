//! Real Linux eBPF `.bpf.o` CO-RE ELF/BTF Verifier, Capability Probe & `bpf(2)` / Userspace
//! Adapter Bridge (`ebpf_bridge.rs`).
//!
//! 100% `#![forbid(unsafe_code)]` across every platform:
//! - **Cross-platform pure-Rust ELF `.bpf.o` CO-RE inspector** (powered by `goblin`): validates
//!   `EM_BPF` (`e_machine == 247`), `ET_REL`, `.BTF` + `.BTF.ext` CO-RE relocation sections,
//!   GPL-compatible `license` section, `.maps` declarations, program section names (`lsm/*`,
//!   `uprobe/*`, `uretprobe/*`, `kprobe/*`, `tp_btf/*`, `xdp`, `sockops`), static TCB
//!   instruction ceiling (`<= 4,096` insns/section), and canonical BLAKE3 digest.
//! - **Linux `bpf(2)` Kernel Loader (`#[cfg(target_os = "linux")]`)**: backed by pure-Rust
//!   `aya::EbpfLoader` (`Btf::from_sys_fs()`, `Lsm::load/attach`, `RingBuf` async consumer, and
//!   zero-unsafe `[u8; N]` `Pod` map updates for `bulkhead_bee_shields`, `bulkhead_bee_watchdog`,
//!   and `bulkhead_siphash_key`).
//! - **Honest Non-Root / macOS Userspace Adapter**: whenever `CAP_BPF`/`CAP_PERFMON`/BTF/BPF LSM
//!   are unavailable or `EbpfMode::Userspace` is selected, retains verified `.bpf.o` audit state
//!   and mirrors kernel map updates cleanly in userspace without ever falsely claiming kernel
//!   attachment (`ebpf_attached_programs == 0`).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use bulkhead_kev::{BeeShieldParam, BeeWatchdogCtrl, BEE_SCAN_SLOTS};
use bulkhead_protocol::blake3_digest_str;
use goblin::elf::{header, Elf};
use serde::{Deserialize, Serialize};

use crate::error::DaemonError;
use crate::preflight::{EbpfMode, EbpfPreflightReport};

/// Maximum permitted `.bpf.o` ELF object file size (`4 MiB`).
pub const MAX_BPF_OBJECT_BYTES: u64 = 4 * 1024 * 1024;

/// Static TCB instruction cap per eBPF program section (matching `bpf/verifier_audit.py`).
pub const MAX_BPF_SECTION_INSNS: usize = 4_096;

/// Linux `EM_BPF` ELF machine identifier (`247`).
pub const ELF_MACHINE_BPF: u16 = 247;

/// Exact Linux kernel GPL-compatible license allowlist (`include/linux/license.h`).
const KERNEL_GPL_LICENSES: &[&str] = &[
    "GPL",
    "GPL v2",
    "GPL and additional rights",
    "Dual BSD/GPL",
    "Dual MIT/GPL",
    "Dual MPL/GPL",
];

/// Verified CO-RE program section discovered inside a `.bpf.o` ELF object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedBpfProgramSection {
    /// ELF section name (e.g., `"lsm/socket_connect"`, `"uprobe/SSL_write"`).
    pub section_name: String,
    /// Number of 8-byte BPF instructions (`section_size / 8 <= 4096`).
    pub insn_count: usize,
}

/// Pure-Rust ELF + BTF CO-RE verification report for a single `.bpf.o` object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedBpfObject {
    /// Object filename or display path.
    pub file_name: String,
    /// Exact ELF byte length.
    pub byte_len: usize,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of the `.bpf.o` bytes.
    pub blake3: String,
    /// Extracted GPL-compatible `SEC("license")` string.
    pub license: String,
    /// `true` iff `.BTF` section is present and non-empty.
    pub has_btf: bool,
    /// `true` iff `.BTF.ext` CO-RE relocation section is present and non-empty.
    pub has_btf_ext: bool,
    /// `true` iff `.maps` section is present.
    pub has_maps_section: bool,
    /// Declared BPF map symbol names discovered in `.maps` (sorted deterministically).
    pub map_names: Vec<String>,
    /// Verified BPF program sections discovered in this object.
    pub programs: Vec<VerifiedBpfProgramSection>,
    /// Cumulative BPF instruction count across all program sections.
    pub total_insns: usize,
}

/// Active operational state of [`EbpfBridge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EbpfAttachmentMode {
    /// Linux kernel `bpf(2)` programs loaded and attached via `aya` (`ebpf_attached_programs > 0`).
    KernelBpfAttached,
    /// `.bpf.o` objects verified via ELF/BTF inspector; running deterministic userspace adapter
    /// (e.g., non-root host, missing `CAP_BPF`/`bpf` LSM, or non-Linux OS).
    VerifiedUserspaceAdapter,
    /// Explicitly configured `EbpfMode::Userspace` without kernel eBPF attachment.
    UserspaceOnly,
    /// No `.bpf.o` directory configured or discovered; running userspace `/proc` + UDS path.
    UnloadedUserspaceFallback,
}

impl EbpfAttachmentMode {
    /// Canonical snake_case string label for metrics & status JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KernelBpfAttached => "kernel_bpf_attached",
            Self::VerifiedUserspaceAdapter => "verified_userspace_adapter",
            Self::UserspaceOnly => "userspace_only",
            Self::UnloadedUserspaceFallback => "unloaded_userspace_fallback",
        }
    }
}

/// Serializable status snapshot of [`EbpfBridge`] surfaced in `DaemonStatusSnapshot`,
/// `/readyz?detail=1`, `/metrics`, and `bulkhead doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfBridgeStatus {
    /// Current attachment mode (`kernel_bpf_attached`, `verified_userspace_adapter`, etc.).
    pub attachment_mode: EbpfAttachmentMode,
    /// Optional configured directory containing compiled `*.bpf.o` objects.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bpf_dir: Option<String>,
    /// Number of `.bpf.o` ELF/BTF objects statically verified.
    pub verified_objects_count: usize,
    /// Number of kernel eBPF programs actively attached via `bpf(2)` (honest `0` when unattached!).
    pub attached_programs_count: usize,
    /// Attached kernel program names (empty when running userspace adapter).
    pub attached_programs: Vec<String>,
    /// Number of `.bee` shield slots synced to kernel/adapter map (`0..=8`).
    pub synced_bee_shield_slots: usize,
    /// Whether the 128-bit SipHash-2-4 lineage session key has been synced to kernel/adapter map.
    pub siphash_key_synced: bool,
    /// Verified `.bpf.o` object inspection summaries.
    pub verified_objects: Vec<VerifiedBpfObject>,
    /// Optional non-fatal fallback diagnostic (e.g., `CAP_BPF` missing or non-Linux host).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
}

/// Pure-Rust ELF + CO-RE BTF verifier for a single `.bpf.o` byte buffer.
pub fn inspect_bpf_object_bytes(
    file_name: impl Into<String>,
    bytes: &[u8],
) -> Result<VerifiedBpfObject, DaemonError> {
    let name = file_name.into();
    if bytes.is_empty() {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "`{name}` is empty (expected ELF64 EM_BPF relocatable object)"
        )));
    }
    if (bytes.len() as u64) > MAX_BPF_OBJECT_BYTES {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "`{name}` size {} exceeds hard limit {MAX_BPF_OBJECT_BYTES} bytes",
            bytes.len()
        )));
    }

    let elf = Elf::parse(bytes).map_err(|e| {
        DaemonError::EbpfLoadFailed(format!("failed parsing ELF header for `{name}`: {e}"))
    })?;
    if !elf.is_64 {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "`{name}` must be ELF64 (eBPF CO-RE requires 64-bit ELF)"
        )));
    }
    if elf.header.e_type != header::ET_REL {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "`{name}` ELF type {} is not ET_REL ({})",
            elf.header.e_type,
            header::ET_REL
        )));
    }
    if elf.header.e_machine != ELF_MACHINE_BPF {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "`{name}` ELF machine {} is not EM_BPF ({ELF_MACHINE_BPF})",
            elf.header.e_machine
        )));
    }

    let mut has_btf = false;
    let mut has_btf_ext = false;
    let mut has_maps_section = false;
    let mut maps_shndx: Option<usize> = None;
    let mut license_str: Option<String> = None;
    let mut programs: Vec<VerifiedBpfProgramSection> = Vec::new();
    let mut total_insns: usize = 0;

    for (idx, shdr) in elf.section_headers.iter().enumerate() {
        let sec_name = elf.shdr_strtab.get_at(shdr.sh_name).unwrap_or("");
        let sec_off = usize::try_from(shdr.sh_offset).unwrap_or(usize::MAX);
        let sec_sz = usize::try_from(shdr.sh_size).unwrap_or(usize::MAX);
        let sec_end = sec_off.saturating_add(sec_sz);

        match sec_name {
            ".BTF" => {
                if sec_sz > 0 && sec_end <= bytes.len() {
                    has_btf = true;
                }
            }
            ".BTF.ext" => {
                if sec_sz > 0 && sec_end <= bytes.len() {
                    has_btf_ext = true;
                }
            }
            ".maps" => {
                has_maps_section = true;
                maps_shndx = Some(idx);
            }
            "license" => {
                if sec_end <= bytes.len() {
                    let raw_slice = &bytes[sec_off..sec_end];
                    let nul_end = raw_slice
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(raw_slice.len());
                    let parsed = std::str::from_utf8(&raw_slice[..nul_end]).map_err(|_| {
                        DaemonError::EbpfLoadFailed(format!(
                            "`{name}` license section is not valid UTF-8"
                        ))
                    })?;
                    license_str = Some(parsed.to_owned());
                }
            }
            other if is_valid_bpf_program_section(other) => {
                if sec_sz == 0 || sec_sz % 8 != 0 || sec_end > bytes.len() {
                    return Err(DaemonError::EbpfLoadFailed(format!(
                        "`{name}` program section `{other}` has invalid byte size {sec_sz} (must be non-zero multiple of 8)"
                    )));
                }
                let insn_count = sec_sz / 8;
                if insn_count > MAX_BPF_SECTION_INSNS {
                    return Err(DaemonError::EbpfLoadFailed(format!(
                        "`{name}` program section `{other}` has {insn_count} insns > hard TCB cap {MAX_BPF_SECTION_INSNS}"
                    )));
                }
                total_insns = total_insns.saturating_add(insn_count);
                programs.push(VerifiedBpfProgramSection {
                    section_name: other.to_owned(),
                    insn_count,
                });
            }
            _ => {}
        }
    }

    let license = license_str.ok_or_else(|| {
        DaemonError::EbpfLoadFailed(format!("`{name}` missing required `license` section"))
    })?;
    if !KERNEL_GPL_LICENSES.contains(&license.as_str()) {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "`{name}` license `{license}` is not GPL-compatible for Linux BPF helpers"
        )));
    }
    if !has_btf {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "`{name}` missing required CO-RE `.BTF` section"
        )));
    }
    if !has_btf_ext {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "`{name}` missing required CO-RE `.BTF.ext` relocation section"
        )));
    }
    if !has_maps_section {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "`{name}` missing required `.maps` section"
        )));
    }
    if programs.is_empty() {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "`{name}` declares zero valid BPF program sections (`lsm/*`, `uprobe/*`, etc.)"
        )));
    }
    if total_insns > MAX_BPF_SECTION_INSNS {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "`{name}` total instruction count {total_insns} exceeds static TCB cap {MAX_BPF_SECTION_INSNS}"
        )));
    }

    let mut map_names: Vec<String> = Vec::new();
    if let Some(m_idx) = maps_shndx {
        for sym in elf.syms.iter() {
            if sym.st_shndx == m_idx {
                if let Some(sym_name) = elf.strtab.get_at(sym.st_name) {
                    if !sym_name.is_empty() && !sym_name.starts_with('.') {
                        map_names.push(sym_name.to_owned());
                    }
                }
            }
        }
        map_names.sort();
        map_names.dedup();
    }

    programs.sort_by(|a, b| a.section_name.cmp(&b.section_name));

    Ok(VerifiedBpfObject {
        file_name: name,
        byte_len: bytes.len(),
        blake3: blake3_digest_str(bytes),
        license,
        has_btf,
        has_btf_ext,
        has_maps_section,
        map_names,
        programs,
        total_insns,
    })
}

/// Safely read and verify a `.bpf.o` file on disk (rejecting symlinks, FIFOs, and >4 MiB files).
pub fn inspect_bpf_object_file(path: &Path) -> Result<(VerifiedBpfObject, Vec<u8>), DaemonError> {
    let lmeta = fs::symlink_metadata(path).map_err(|e| DaemonError::io(path, e))?;
    if lmeta.file_type().is_symlink() {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "refusing to load `.bpf.o` through symlink `{}`",
            path.display()
        )));
    }
    if !lmeta.file_type().is_file() {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "refusing to load non-regular `.bpf.o` path `{}`",
            path.display()
        )));
    }
    if lmeta.len() > MAX_BPF_OBJECT_BYTES {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "`.bpf.o` `{}` size {} exceeds hard limit {MAX_BPF_OBJECT_BYTES} bytes",
            path.display(),
            lmeta.len()
        )));
    }
    let file = File::open(path).map_err(|e| DaemonError::io(path, e))?;
    let fmeta = file.metadata().map_err(|e| DaemonError::io(path, e))?;
    if !fmeta.is_file() {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "`.bpf.o` `{}` changed to non-regular file during open",
            path.display()
        )));
    }
    #[cfg(unix)]
    if (fmeta.dev(), fmeta.ino()) != (lmeta.dev(), lmeta.ino()) {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "`.bpf.o` `{}` changed identity between lstat and open (possible TOCTOU swap)",
            path.display()
        )));
    }

    let mut bytes = Vec::new();
    file.take(MAX_BPF_OBJECT_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| DaemonError::io(path, e))?;
    if (bytes.len() as u64) > MAX_BPF_OBJECT_BYTES {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "`.bpf.o` `{}` exceeded {MAX_BPF_OBJECT_BYTES} bytes while reading",
            path.display()
        )));
    }

    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown.bpf.o")
        .to_owned();
    let verified = inspect_bpf_object_bytes(fname, &bytes)?;
    Ok((verified, bytes))
}

/// Inspect and verify every `*.bpf.o` object inside `dir` in deterministic filename order.
pub fn inspect_bpf_dir(dir: &Path) -> Result<Vec<(VerifiedBpfObject, Vec<u8>)>, DaemonError> {
    if !dir.is_dir() {
        return Err(DaemonError::EbpfLoadFailed(format!(
            "configured bpf_dir `{}` is not an accessible directory",
            dir.display()
        )));
    }
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry_res in fs::read_dir(dir).map_err(|e| DaemonError::io(dir, e))? {
        let entry = entry_res.map_err(|e| DaemonError::io(dir, e))?;
        let path = entry.path();
        if path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.ends_with(".bpf.o"))
        {
            paths.push(path);
        }
    }
    paths.sort();

    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        out.push(inspect_bpf_object_file(&p)?);
    }
    Ok(out)
}

fn is_valid_bpf_program_section(sec: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "lsm/",
        "lsm.s/",
        "uprobe/",
        "uretprobe/",
        "kprobe/",
        "kretprobe/",
        "fentry/",
        "fexit/",
        "tp_btf/",
    ];
    matches!(sec, "xdp" | "sockops") || PREFIXES.iter().any(|p| sec.starts_with(p))
}

/// Serialize a 48-byte `BeeShieldParam` into exact little-endian C-ABI bytes (`zero unsafe`)
/// matching `struct bee_shield_param` in `bpf/include/bulkhead_common.h`.
#[must_use]
pub fn encode_bee_shield_param_abi(param: &BeeShieldParam) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[0..8].copy_from_slice(&param.shield_id_hash.to_le_bytes());
    out[8..16].copy_from_slice(&param.expires_ns.to_le_bytes());
    out[16..24].copy_from_slice(&param.match_obj_id.to_le_bytes());
    out[24..28].copy_from_slice(&param.match_ipv4_be.to_le_bytes());
    out[28..32].copy_from_slice(&param.match_ipv4_mask_be.to_le_bytes());
    out[32..36].copy_from_slice(&param.match_flags_mask.to_le_bytes());
    out[36..38].copy_from_slice(&param.match_port_be.to_le_bytes());
    out[38..40].copy_from_slice(&param.match_taint_i_mask.to_le_bytes());
    out[40] = param.pred_kind;
    out[41] = param.addr_family;
    out[42] = param.enforce_deny;
    out[43] = param.active;
    out[44..48].copy_from_slice(&param.hit_count.to_le_bytes());
    out
}

/// Serialize a 24-byte `BeeWatchdogCtrl` into exact little-endian C-ABI bytes (`zero unsafe`)
/// matching `struct bee_watchdog_ctrl` in `bpf/include/bulkhead_common.h`.
#[must_use]
pub fn encode_bee_watchdog_ctrl_abi(ctrl: &BeeWatchdogCtrl) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[0..4].copy_from_slice(&ctrl.global_disable.to_le_bytes());
    out[4..8].copy_from_slice(&ctrl.active_shield_cnt.to_le_bytes());
    out[8..16].copy_from_slice(&ctrl.last_heartbeat_ns.to_le_bytes());
    out[16..24].copy_from_slice(&ctrl.max_stale_ns.to_le_bytes());
    out
}

/// Serialize a 128-bit SipHash-2-4 lineage session key into exact 24-byte `struct siphash_key_cfg`
/// C-ABI bytes matching `bpf/include/bulkhead_common.h`.
#[must_use]
pub fn encode_siphash_key_cfg_abi(key: &[u8; 16], strict_fail_closed: bool) -> [u8; 24] {
    let k0 = u64::from_le_bytes([
        key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
    ]);
    let k1 = u64::from_le_bytes([
        key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15],
    ]);
    let mut out = [0u8; 24];
    out[0..8].copy_from_slice(&k0.to_le_bytes());
    out[8..16].copy_from_slice(&k1.to_le_bytes());
    out[16..20].copy_from_slice(&1u32.to_le_bytes()); // configured = 1
    out[20..24].copy_from_slice(&u32::from(strict_fail_closed).to_le_bytes());
    out
}

/// Linux eBPF CO-RE kernel attachment handle (keeps loaded `aya::Ebpf` instances & LSM links alive).
#[cfg(target_os = "linux")]
struct LinuxKernelHandles {
    loaded_objects: Vec<aya::Ebpf>,
    attached_program_names: Vec<String>,
}

/// Unified eBPF CO-RE `.bpf.o` loader, verifier bridge, and deterministic userspace adapter.
pub struct EbpfBridge {
    attachment_mode: EbpfAttachmentMode,
    bpf_dir: Option<PathBuf>,
    verified_objects: Vec<VerifiedBpfObject>,
    attached_programs: Vec<String>,
    fallback_reason: Option<String>,
    /// Mirrored kernel/adapter `.bee` shield map slots (`slot_idx -> 48B ABI`).
    synced_bee_slots: BTreeMap<u32, [u8; 48]>,
    /// Mirrored kernel/adapter 24B `BeeWatchdogCtrl` state.
    synced_watchdog_ctrl: Option<[u8; 24]>,
    /// Mirrored kernel/adapter 24B `siphash_key_cfg` state.
    synced_siphash_key: Option<[u8; 24]>,
    #[cfg(target_os = "linux")]
    kernel: Option<LinuxKernelHandles>,
}

impl std::fmt::Debug for EbpfBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EbpfBridge")
            .field("attachment_mode", &self.attachment_mode)
            .field("bpf_dir", &self.bpf_dir)
            .field("verified_objects", &self.verified_objects.len())
            .field("attached_programs", &self.attached_programs.len())
            .finish()
    }
}

impl EbpfBridge {
    /// Initialize the eBPF `.bpf.o` bridge according to `ebpf_mode`, host `preflight`, and
    /// optional `bpf_dir`.
    ///
    /// - When `ebpf_mode == EbpfMode::Userspace`, never loads or attaches kernel programs.
    /// - When `bpf_dir` is provided, strictly verifies every `*.bpf.o` file via pure-Rust ELF/BTF
    ///   inspection (`EM_BPF`, `.BTF`, `.BTF.ext`, `.maps`, GPL license, `<= 4096` insns).
    /// - On live Linux hosts (`proc_root == /proc && sys_root == /sys`) when `preflight.is_full_ebpf_ready()`
    ///   and verified `.bpf.o` objects exist, loads & attaches kernel BPF LSM programs via `aya`
    ///   (`bpf(2)` syscall). Fails closed in `EbpfMode::Strict` if kernel load/attach fails;
    ///   gracefully falls back to `VerifiedUserspaceAdapter` in `EbpfMode::Auto`.
    pub fn initialize(
        ebpf_mode: EbpfMode,
        preflight: &EbpfPreflightReport,
        bpf_dir: Option<&Path>,
        is_live_host_roots: bool,
    ) -> Result<Self, DaemonError> {
        if ebpf_mode == EbpfMode::Userspace {
            return Ok(Self {
                attachment_mode: EbpfAttachmentMode::UserspaceOnly,
                bpf_dir: bpf_dir.map(Path::to_path_buf),
                verified_objects: Vec::new(),
                attached_programs: Vec::new(),
                fallback_reason: Some("ebpf_mode=userspace configured".to_owned()),
                synced_bee_slots: BTreeMap::new(),
                synced_watchdog_ctrl: None,
                synced_siphash_key: None,
                #[cfg(target_os = "linux")]
                kernel: None,
            });
        }

        let Some(dir) = bpf_dir else {
            return Ok(Self {
                attachment_mode: EbpfAttachmentMode::UnloadedUserspaceFallback,
                bpf_dir: None,
                verified_objects: Vec::new(),
                attached_programs: Vec::new(),
                fallback_reason: Some(
                    "no bpf_dir configured; running userspace /proc + UDS adapter".to_owned(),
                ),
                synced_bee_slots: BTreeMap::new(),
                synced_watchdog_ctrl: None,
                synced_siphash_key: None,
                #[cfg(target_os = "linux")]
                kernel: None,
            });
        };

        let verified_pairs = inspect_bpf_dir(dir)?;
        if verified_pairs.is_empty() {
            let msg = format!(
                "no `*.bpf.o` CO-RE objects found in bpf_dir `{}`",
                dir.display()
            );
            if ebpf_mode == EbpfMode::Strict && is_live_host_roots {
                return Err(DaemonError::EbpfLoadFailed(msg));
            }
            return Ok(Self {
                attachment_mode: EbpfAttachmentMode::UnloadedUserspaceFallback,
                bpf_dir: Some(dir.to_path_buf()),
                verified_objects: Vec::new(),
                attached_programs: Vec::new(),
                fallback_reason: Some(msg),
                synced_bee_slots: BTreeMap::new(),
                synced_watchdog_ctrl: None,
                synced_siphash_key: None,
                #[cfg(target_os = "linux")]
                kernel: None,
            });
        }

        let verified_objects: Vec<VerifiedBpfObject> =
            verified_pairs.iter().map(|(v, _)| v.clone()).collect();

        if !is_live_host_roots || !preflight.is_full_ebpf_ready() {
            let reason = if !is_live_host_roots {
                "hermetic non-live /proc or /sys root configured; verified .bpf.o objects on userspace adapter".to_owned()
            } else {
                format!(
                    "kernel prerequisites unmet for bpf(2) attach ({}); verified {} .bpf.o object(s) on userspace adapter",
                    preflight.strict_failure_reasons().join("; "),
                    verified_objects.len()
                )
            };
            return Ok(Self {
                attachment_mode: EbpfAttachmentMode::VerifiedUserspaceAdapter,
                bpf_dir: Some(dir.to_path_buf()),
                verified_objects,
                attached_programs: Vec::new(),
                fallback_reason: Some(reason),
                synced_bee_slots: BTreeMap::new(),
                synced_watchdog_ctrl: None,
                synced_siphash_key: None,
                #[cfg(target_os = "linux")]
                kernel: None,
            });
        }

        #[cfg(target_os = "linux")]
        {
            match attach_verified_objects_linux(&verified_pairs) {
                Ok(handles) => {
                    let attached_programs = handles.attached_program_names.clone();
                    let mode = if attached_programs.is_empty() {
                        EbpfAttachmentMode::VerifiedUserspaceAdapter
                    } else {
                        EbpfAttachmentMode::KernelBpfAttached
                    };
                    Ok(Self {
                        attachment_mode: mode,
                        bpf_dir: Some(dir.to_path_buf()),
                        verified_objects,
                        attached_programs,
                        fallback_reason: None,
                        synced_bee_slots: BTreeMap::new(),
                        synced_watchdog_ctrl: None,
                        synced_siphash_key: None,
                        kernel: Some(handles),
                    })
                }
                Err(err) => {
                    if ebpf_mode == EbpfMode::Strict {
                        return Err(err);
                    }
                    Ok(Self {
                        attachment_mode: EbpfAttachmentMode::VerifiedUserspaceAdapter,
                        bpf_dir: Some(dir.to_path_buf()),
                        verified_objects,
                        attached_programs: Vec::new(),
                        fallback_reason: Some(format!(
                            "bpf(2) kernel load fell back to userspace adapter: {err}"
                        )),
                        synced_bee_slots: BTreeMap::new(),
                        synced_watchdog_ctrl: None,
                        synced_siphash_key: None,
                        kernel: None,
                    })
                }
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            Ok(Self {
                attachment_mode: EbpfAttachmentMode::VerifiedUserspaceAdapter,
                bpf_dir: Some(dir.to_path_buf()),
                verified_objects,
                attached_programs: Vec::new(),
                fallback_reason: Some(
                    "non-Linux host OS: verified .bpf.o ELF/BTF objects via userspace adapter"
                        .to_owned(),
                ),
                synced_bee_slots: BTreeMap::new(),
                synced_watchdog_ctrl: None,
                synced_siphash_key: None,
            })
        }
    }

    /// Return a serializable status snapshot of this bridge.
    #[must_use]
    pub fn status(&self) -> EbpfBridgeStatus {
        EbpfBridgeStatus {
            attachment_mode: self.attachment_mode,
            bpf_dir: self.bpf_dir.as_ref().map(|p| p.display().to_string()),
            verified_objects_count: self.verified_objects.len(),
            attached_programs_count: self.attached_programs.len(),
            attached_programs: self.attached_programs.clone(),
            synced_bee_shield_slots: self.synced_bee_slots.len(),
            siphash_key_synced: self.synced_siphash_key.is_some(),
            verified_objects: self.verified_objects.clone(),
            fallback_reason: self.fallback_reason.clone(),
        }
    }

    /// Return the exact count of actively attached Linux kernel eBPF programs.
    #[must_use]
    pub fn attached_programs_count(&self) -> usize {
        self.attached_programs.len()
    }

    /// Sync a bounded `.bee` shield parameter slot (`0..8`) into both the kernel BPF map
    /// (`bulkhead_bee_shields` when attached on Linux) and the userspace shadow mirror.
    pub fn sync_bee_shield_slot(&mut self, slot_idx: u32, param: &BeeShieldParam) {
        if (slot_idx as usize) >= BEE_SCAN_SLOTS {
            return;
        }
        let encoded = encode_bee_shield_param_abi(param);
        if param.active == 0 {
            self.synced_bee_slots.remove(&slot_idx);
        } else {
            self.synced_bee_slots.insert(slot_idx, encoded);
        }

        #[cfg(target_os = "linux")]
        if let Some(ref mut handles) = self.kernel {
            for ebpf in &mut handles.loaded_objects {
                if let Some(map) = ebpf.map_mut("bulkhead_bee_shields") {
                    if let Ok(mut hash_map) = aya::maps::HashMap::<_, u32, [u8; 48]>::try_from(map)
                    {
                        if param.active == 0 {
                            let _ = hash_map.remove(&slot_idx);
                        } else {
                            let _ = hash_map.insert(slot_idx, encoded, 0);
                        }
                    }
                }
            }
        }
    }

    /// Sync the 24-byte atomic watchdog control struct into `bulkhead_bee_watchdog` (kernel + mirror).
    pub fn sync_watchdog_ctrl(&mut self, ctrl: &BeeWatchdogCtrl) {
        let encoded = encode_bee_watchdog_ctrl_abi(ctrl);
        self.synced_watchdog_ctrl = Some(encoded);

        #[cfg(target_os = "linux")]
        if let Some(ref mut handles) = self.kernel {
            for ebpf in &mut handles.loaded_objects {
                if let Some(map) = ebpf.map_mut("bulkhead_bee_watchdog") {
                    if let Ok(mut arr) = aya::maps::Array::<_, [u8; 24]>::try_from(map) {
                        let _ = arr.set(0, encoded, 0);
                    }
                }
            }
        }
    }

    /// Sync the 128-bit SipHash-2-4 lineage session key into `bulkhead_siphash_key` (kernel + mirror).
    pub fn sync_siphash_key(&mut self, key: &[u8; 16], strict_fail_closed: bool) {
        let encoded = encode_siphash_key_cfg_abi(key, strict_fail_closed);
        self.synced_siphash_key = Some(encoded);

        #[cfg(target_os = "linux")]
        if let Some(ref mut handles) = self.kernel {
            for ebpf in &mut handles.loaded_objects {
                if let Some(map) = ebpf.map_mut("bulkhead_siphash_key") {
                    if let Ok(mut arr) = aya::maps::Array::<_, [u8; 24]>::try_from(map) {
                        let _ = arr.set(0, encoded, 0);
                    }
                }
            }
        }
    }

    /// Non-blocking drain of up to `max_edges` real 64-byte [`bulkhead_protocol::CausalEdge`]
    /// frames from the kernel `bulkhead_events` `BPF_MAP_TYPE_RINGBUF` (when attached on Linux).
    #[must_use]
    pub fn drain_kernel_ringbuf_edges(
        &mut self,
        max_edges: usize,
    ) -> Vec<bulkhead_protocol::CausalEdge> {
        let mut out = Vec::new();
        #[cfg(target_os = "linux")]
        if let Some(ref mut handles) = self.kernel {
            for ebpf in &mut handles.loaded_objects {
                if let Some(map) = ebpf.map_mut("bulkhead_events") {
                    if let Ok(mut rb) = aya::maps::RingBuf::try_from(map) {
                        while out.len() < max_edges {
                            let Some(item) = rb.next() else {
                                break;
                            };
                            if let Ok(edge) = bulkhead_protocol::CausalEdge::from_ne_slice(&item) {
                                out.push(edge);
                            }
                        }
                    }
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = max_edges;
        out
    }
}

#[cfg(target_os = "linux")]
fn attach_verified_objects_linux(
    verified_pairs: &[(VerifiedBpfObject, Vec<u8>)],
) -> Result<LinuxKernelHandles, DaemonError> {
    use aya::programs::Lsm;
    use aya::{Btf, EbpfLoader};

    let btf = Btf::from_sys_fs().map_err(|e| {
        DaemonError::EbpfLoadFailed(format!(
            "failed loading kernel BTF from /sys/kernel/btf/vmlinux: {e}"
        ))
    })?;

    let pin_root = Path::new("/sys/fs/bpf/bulkhead");
    let _ = fs::create_dir_all(pin_root);

    let mut loaded_objects = Vec::with_capacity(verified_pairs.len());
    let mut attached_program_names = Vec::new();

    for (meta, raw_bytes) in verified_pairs {
        let mut loader = EbpfLoader::new();
        loader.btf(Some(&btf));
        if pin_root.is_dir() {
            loader.map_pin_path(pin_root);
        }
        let mut ebpf = loader.load(raw_bytes).map_err(|e| {
            DaemonError::EbpfLoadFailed(format!(
                "bpf(2) load failed for `{}` (check CAP_BPF/CAP_PERFMON & verifier): {e}",
                meta.file_name
            ))
        })?;

        let prog_names: Vec<String> = ebpf.programs().map(|(name, _)| name.to_owned()).collect();

        for prog_name in prog_names {
            if let Some(prog) = ebpf.program_mut(&prog_name) {
                if let Ok(lsm) = <&mut Lsm>::try_from(prog) {
                    let hook_name = infer_lsm_hook_name(&meta.programs, &prog_name);
                    lsm.load(&hook_name, &btf).map_err(|e| {
                        DaemonError::EbpfLoadFailed(format!(
                            "BPF LSM verifier load failed for `{}:{prog_name}` (hook `{hook_name}`): {e}",
                            meta.file_name
                        ))
                    })?;
                    lsm.attach().map_err(|e| {
                        DaemonError::EbpfLoadFailed(format!(
                            "BPF LSM attach failed for `{}:{prog_name}` (hook `{hook_name}`): {e}",
                            meta.file_name
                        ))
                    })?;
                    attached_program_names.push(format!("{}:{hook_name}", meta.file_name));
                }
            }
        }
        loaded_objects.push(ebpf);
    }

    Ok(LinuxKernelHandles {
        loaded_objects,
        attached_program_names,
    })
}

#[cfg(target_os = "linux")]
fn infer_lsm_hook_name(programs: &[VerifiedBpfProgramSection], prog_name: &str) -> String {
    for p in programs {
        if let Some(hook) = p
            .section_name
            .strip_prefix("lsm/")
            .or_else(|| p.section_name.strip_prefix("lsm.s/"))
        {
            if prog_name.contains(hook) {
                return hook.to_owned();
            }
        }
    }
    prog_name.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid pure-Rust ELF64 `EM_BPF` relocatable object with `.BTF`, `.BTF.ext`,
    /// `.maps`, GPL `license`, and `lsm/socket_connect` program section for hermetic unit tests.
    fn build_synthetic_bpf_object(license: &str, include_btf_ext: bool, insns: usize) -> Vec<u8> {
        let mut buf = vec![0u8; 64]; // ELF64 header
        let mut shstrtab = vec![0u8];
        let add_str = |tbl: &mut Vec<u8>, s: &str| -> u32 {
            let off = tbl.len() as u32;
            tbl.extend_from_slice(s.as_bytes());
            tbl.push(0);
            off
        };

        let sh_shstrtab = add_str(&mut shstrtab, ".shstrtab");
        let sh_license = add_str(&mut shstrtab, "license");
        let sh_btf = add_str(&mut shstrtab, ".BTF");
        let sh_btf_ext = add_str(&mut shstrtab, ".BTF.ext");
        let sh_maps = add_str(&mut shstrtab, ".maps");
        let sh_prog = add_str(&mut shstrtab, "lsm/socket_connect");

        let lic_off = buf.len();
        buf.extend_from_slice(license.as_bytes());
        buf.push(0);
        let lic_sz = buf.len() - lic_off;

        let btf_off = buf.len();
        buf.extend_from_slice(&[0x9f, 0xeb, 0x01, 0x00, 0x18, 0x00, 0x00, 0x00]); // BTF magic header
        let btf_sz = buf.len() - btf_off;

        let btf_ext_off = buf.len();
        if include_btf_ext {
            buf.extend_from_slice(&[0x9f, 0xeb, 0x01, 0x00, 0x20, 0x00, 0x00, 0x00]);
        }
        let btf_ext_sz = buf.len() - btf_ext_off;

        let maps_off = buf.len();
        buf.extend_from_slice(&[0u8; 32]);
        let maps_sz = buf.len() - maps_off;

        // 8-byte aligned BPF instructions (`r0 = 0; exit` = `b7 00 ...; 95 00 ...`)
        while buf.len() % 8 != 0 {
            buf.push(0);
        }
        let prog_off = buf.len();
        for i in 0..insns {
            if i + 1 == insns {
                buf.extend_from_slice(&[0x95, 0, 0, 0, 0, 0, 0, 0]); // BPF_EXIT
            } else {
                buf.extend_from_slice(&[0xb7, 0, 0, 0, 0, 0, 0, 0]); // mov r0, 0
            }
        }
        let prog_sz = buf.len() - prog_off;

        let shstrtab_off = buf.len();
        buf.extend_from_slice(&shstrtab);
        let shstrtab_sz = shstrtab.len();

        while buf.len() % 8 != 0 {
            buf.push(0);
        }
        let shoff = buf.len();

        let push_shdr = |out: &mut Vec<u8>, name: u32, sh_type: u32, off: usize, sz: usize| {
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&sh_type.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes()); // flags
            out.extend_from_slice(&0u64.to_le_bytes()); // addr
            out.extend_from_slice(&(off as u64).to_le_bytes());
            out.extend_from_slice(&(sz as u64).to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // link
            out.extend_from_slice(&0u32.to_le_bytes()); // info
            out.extend_from_slice(&8u64.to_le_bytes()); // align
            out.extend_from_slice(&0u64.to_le_bytes()); // entsize
        };

        let shnum: u16 = if include_btf_ext { 7 } else { 6 };
        let shstrndx: u16 = shnum - 1;
        push_shdr(&mut buf, 0, 0, 0, 0); // SHT_NULL
        push_shdr(&mut buf, sh_license, 1, lic_off, lic_sz);
        push_shdr(&mut buf, sh_btf, 1, btf_off, btf_sz);
        if include_btf_ext {
            push_shdr(&mut buf, sh_btf_ext, 1, btf_ext_off, btf_ext_sz);
        }
        push_shdr(&mut buf, sh_maps, 1, maps_off, maps_sz);
        push_shdr(&mut buf, sh_prog, 1, prog_off, prog_sz);
        push_shdr(&mut buf, sh_shstrtab, 3, shstrtab_off, shstrtab_sz);

        let mut ehdr = Vec::with_capacity(64);
        ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        ehdr.extend_from_slice(&1u16.to_le_bytes()); // ET_REL
        ehdr.extend_from_slice(&ELF_MACHINE_BPF.to_le_bytes());
        ehdr.extend_from_slice(&1u32.to_le_bytes());
        ehdr.extend_from_slice(&0u64.to_le_bytes());
        ehdr.extend_from_slice(&0u64.to_le_bytes());
        ehdr.extend_from_slice(&(shoff as u64).to_le_bytes());
        ehdr.extend_from_slice(&0u32.to_le_bytes());
        ehdr.extend_from_slice(&64u16.to_le_bytes());
        ehdr.extend_from_slice(&0u16.to_le_bytes());
        ehdr.extend_from_slice(&0u16.to_le_bytes());
        ehdr.extend_from_slice(&64u16.to_le_bytes());
        ehdr.extend_from_slice(&shnum.to_le_bytes());
        ehdr.extend_from_slice(&shstrndx.to_le_bytes());
        buf[0..64].copy_from_slice(&ehdr);
        buf
    }

    #[test]
    fn bpf_elf_core_verifier_accepts_valid_and_rejects_bad_license_missing_btf_ext_and_oversized() {
        let valid = build_synthetic_bpf_object("Dual BSD/GPL", true, 32);
        let parsed = inspect_bpf_object_bytes("bpfence_fsm.bpf.o", &valid).expect("valid bpf.o");
        assert_eq!(parsed.license, "Dual BSD/GPL");
        assert!(parsed.has_btf);
        assert!(parsed.has_btf_ext);
        assert!(parsed.has_maps_section);
        assert_eq!(parsed.total_insns, 32);
        assert_eq!(parsed.programs.len(), 1);
        assert_eq!(parsed.programs[0].section_name, "lsm/socket_connect");
        assert!(parsed.blake3.starts_with("blake3:"));

        // Non-GPL license rejected
        let bad_lic = build_synthetic_bpf_object("Proprietary", true, 16);
        assert!(inspect_bpf_object_bytes("bad_lic.bpf.o", &bad_lic).is_err());

        // Missing .BTF.ext rejected
        let no_ext = build_synthetic_bpf_object("GPL", false, 16);
        assert!(inspect_bpf_object_bytes("no_ext.bpf.o", &no_ext).is_err());

        // > 4096 instruction static TCB cap rejected
        let huge = build_synthetic_bpf_object("GPL", true, MAX_BPF_SECTION_INSNS + 1);
        assert!(inspect_bpf_object_bytes("huge.bpf.o", &huge).is_err());
    }

    #[test]
    fn ebpf_bridge_verifies_dir_falls_back_honestly_and_syncs_abi_maps() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let valid = build_synthetic_bpf_object("Dual BSD/GPL", true, 16);
        fs::write(tmp.path().join("bpfence_fsm.bpf.o"), &valid).expect("write");

        let preflight = EbpfPreflightReport::probe_from_roots(
            &tmp.path().join("no_proc"),
            &tmp.path().join("no_sys"),
        );
        let mut bridge =
            EbpfBridge::initialize(EbpfMode::Auto, &preflight, Some(tmp.path()), false)
                .expect("init bridge");
        let st = bridge.status();
        assert_eq!(
            st.attachment_mode,
            EbpfAttachmentMode::VerifiedUserspaceAdapter
        );
        assert_eq!(st.verified_objects_count, 1);
        assert_eq!(st.attached_programs_count, 0);

        let mut slot = BeeShieldParam::empty();
        slot.active = 1;
        slot.shield_id_hash = 0x1122_3344_5566_7788;
        bridge.sync_bee_shield_slot(0, &slot);
        bridge.sync_siphash_key(&[0x55; 16], true);
        let st2 = bridge.status();
        assert_eq!(st2.synced_bee_shield_slots, 1);
        assert!(st2.siphash_key_synced);

        // Detach slot -> removes active slot cleanly
        slot.active = 0;
        bridge.sync_bee_shield_slot(0, &slot);
        assert_eq!(bridge.status().synced_bee_shield_slots, 0);
    }
}
