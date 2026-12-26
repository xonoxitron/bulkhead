//! Live RAM-KEV symbol reachability profiler and post-disclosure `.bee` OCI shield loader
//! for **BULKHEAD**.
//!
//! Implements four deterministic, `#![forbid(unsafe_code)]`, zero-panic subsystems:
//! 1. [`ram_kev`]: Live Linux ELF (`goblin`) & `/proc/<pid>/maps` RAM-KEV reachability profiler
//!    classifying CVEs as `REACHABLE_IN_RAM`, `LOADED_SYMBOL_UNUSED`, `ON_DISK_NOT_MAPPED`,
//!    or `UNTRUSTED_ELF_BUILD_ID` against `BuildTrustBundle/v1` handoffs.
//! 2. [`shield`]: Post-disclosure `.bee` OCI shield admission & policy verifier enforcing
//!    Ed25519 signatures, BLAKE3 artifact digests, public CVE-only rules, `<= 14d` TTL,
//!    static-template-only bytecode (zero dynamic eBPF), and bounded (`<= 8` slot)
//!    [`BeePredicateEvaluator`] mirroring `bpf/bpfence_fsm.bpf.c`.
//! 3. [`shadow_gate`]: Dual-oracle shadow-traffic promotion gate requiring 100% exploit corpus
//!    blocking (including mutated variants), 0.00% authenticated-cohort benign divergence
//!    (quarantining unauthenticated traffic against RT-6 shadow-buffer poisoning), and `<= 5.0%`
//!    overhead before promoting `Shadow` -> `Enforcing`.
//! 4. [`watchdog`]: Authenticated-cohort-aware `<10 ms` atomic auto-detach watchdog defeating
//!    RT-5 remote watchdog-trip floods, mirroring `struct bee_watchdog_ctrl`, and emitting
//!    Ed25519-signed [`WatchdogDetachEvent`] audit records in `<1 ms`.

#![forbid(unsafe_code)]

pub mod error;
pub mod ram_kev;
pub mod shadow_gate;
pub mod shield;
pub mod watchdog;

/// Mandatory maximum TTL in days for any post-disclosure `.bee` OCI shield.
pub const MAX_BEE_SHIELD_TTL_DAYS: u16 = 14;

/// Maximum local autonomous watchdog detachment latency in milliseconds.
pub const MAX_WATCHDOG_DETACH_MS: u64 = 10;

pub use error::KevError;
pub use ram_kev::{
    infer_library_patterns_from_purl, inspect_elf_bytes, inspect_elf_file, parse_proc_maps,
    ElfCacheKey, ElfCacheStats, ElfObjectInfo, KevAdvisory, KevCatalog, KevReachabilityStatus,
    ProcMapRegion, ProcessRamSnapshot, RamKevFinding, RamKevProfiler, RamKevReport,
    SharedProcessRamSnapshot, DEFAULT_MAX_ELF_CACHE_ENTRIES, MAX_ELF_READ_BYTES,
};
pub use shadow_gate::{
    ExploitSample, ShadowGateEvaluator, ShadowGateVerdict, ShadowRejectionReason,
    ShadowTrafficSample, TrafficCohort,
};
pub use shield::{
    build_bee_capsule_tar, compute_shield_id_hash, AdmittedBeeShield, BeeAdmissionConfig,
    BeeAdmissionVerifier, BeeEvalVerdict, BeeEvaluationInput, BeePredicateEvaluator,
    BeePredicateKind, BeeShieldLifecycle, BeeShieldParam, BeeStaticPredicateRule,
    BeeStaticTemplateSpec, AF_INET6_U8, AF_INET_U8, BEE_MAX_CAPSULE_BYTES, BEE_MAX_MAP_ENTRIES,
    BEE_SCAN_SLOTS, BEE_TEMPLATE_VERSION_V1, DEFAULT_BEE_DENY_STATUS_CODE,
};
pub use watchdog::{
    AuthCohortWatchdog, BeeWatchdogCtrl, WatchdogConfig, WatchdogDetachEvent, WatchdogDetachReason,
    WatchdogHealthSnapshot, WatchdogObservation, WatchdogVerdict, DEFAULT_WATCHDOG_MAX_STALE_NS,
    WATCHDOG_DETACH_DOMAIN_SEP, WATCHDOG_DETACH_SCHEMA_V1,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::net::Ipv4Addr;
    use std::path::Path;

    use bulkhead_protocol::{
        BeeBackend, BeeShadowPolicy, BeeShieldManifest, BulkheadHandoff, KevSymbolEntry,
        ProtocolError, SharedDaemonProfile, BEE_MANIFEST_SCHEMA_V1, TAINT_C_IAM_CREDS,
        TAINT_I_UNTRUSTED,
    };
    use ed25519_dalek::SigningKey;
    use tempfile::TempDir;

    use super::*;

    fn signing_key(seed_byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed_byte; 32])
    }

    // =========================================================================
    // Pure-Rust spec-compliant ELF64 fixture builder for hermetic RAM-KEV tests
    // (zero unsafe, zero external compiler dependency, parsed natively by goblin)
    // =========================================================================
    fn build_synthetic_elf64(
        build_id: Option<&[u8]>,
        soname: Option<&str>,
        dt_needed: &[&str],
        exported_syms: &[&str],
        imported_syms: &[&str],
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        let ehdr_size: usize = 64;
        let phentsize: usize = 56;
        let phnum: u16 = if build_id.is_some() { 3 } else { 2 };
        let ph_end = ehdr_size + usize::from(phnum) * phentsize;

        // Reserve ELF header + program headers (patched once layout offsets are known).
        buf.resize(ph_end, 0);

        let align_to = |v: &mut Vec<u8>, align: usize| {
            let rem = v.len() % align;
            if rem != 0 {
                v.resize(v.len() + (align - rem), 0);
            }
        };

        // 1. Optional PT_NOTE / .note.gnu.build-id
        align_to(&mut buf, 4);
        let note_off = buf.len();
        let note_len = if let Some(bid) = build_id {
            buf.extend_from_slice(&4u32.to_le_bytes()); // n_namesz ("GNU\0")
            buf.extend_from_slice(&(bid.len() as u32).to_le_bytes()); // n_descsz
            buf.extend_from_slice(&3u32.to_le_bytes()); // NT_GNU_BUILD_ID
            buf.extend_from_slice(b"GNU\0");
            buf.extend_from_slice(bid);
            align_to(&mut buf, 4);
            buf.len() - note_off
        } else {
            0
        };

        // 2. .dynstr
        let dynstr_off = buf.len();
        buf.push(0); // index 0 = empty string
        let add_str = |s: &str, out: &mut Vec<u8>| -> u32 {
            let rel = (out.len() - dynstr_off) as u32;
            out.extend_from_slice(s.as_bytes());
            out.push(0);
            rel
        };

        let soname_idx = soname.map(|s| add_str(s, &mut buf));
        let needed_indices: Vec<u32> = dt_needed.iter().map(|s| add_str(s, &mut buf)).collect();
        let export_indices: Vec<u32> = exported_syms.iter().map(|s| add_str(s, &mut buf)).collect();
        let import_indices: Vec<u32> = imported_syms.iter().map(|s| add_str(s, &mut buf)).collect();
        let dynstr_size = buf.len() - dynstr_off;

        // 3. .dynsym (Elf64_Sym = 24 bytes each)
        align_to(&mut buf, 8);
        let dynsym_off = buf.len();
        // Entry 0: STN_UNDEF
        buf.extend_from_slice(&[0u8; 24]);

        let push_sym = |out: &mut Vec<u8>, name_idx: u32, shndx: u16, value: u64, size: u64| {
            out.extend_from_slice(&name_idx.to_le_bytes()); // st_name (4)
            out.push((1u8 << 4) | 2u8); // st_info = STB_GLOBAL | STT_FUNC (1)
            out.push(0); // st_other (1)
            out.extend_from_slice(&shndx.to_le_bytes()); // st_shndx (2)
            out.extend_from_slice(&value.to_le_bytes()); // st_value (8)
            out.extend_from_slice(&size.to_le_bytes()); // st_size (8)
        };

        for (i, &name_idx) in export_indices.iter().enumerate() {
            push_sym(&mut buf, name_idx, 1, 0x1000 + (i as u64) * 16, 16);
        }
        for &name_idx in &import_indices {
            push_sym(&mut buf, name_idx, 0, 0, 0); // SHN_UNDEF = 0
        }
        let dynsym_size = buf.len() - dynsym_off;
        let total_dynsyms = (1 + export_indices.len() + import_indices.len()) as u32;

        // 3b. SysV .hash (DT_HASH = 4): [nbucket=1, nchain=total_dynsyms, buckets[1], chains[nchain]]
        align_to(&mut buf, 4);
        let hash_off = buf.len();
        buf.extend_from_slice(&1u32.to_le_bytes()); // nbucket
        buf.extend_from_slice(&total_dynsyms.to_le_bytes()); // nchain == dynsym entry count
        buf.extend_from_slice(&0u32.to_le_bytes()); // bucket[0]
        for _ in 0..total_dynsyms {
            buf.extend_from_slice(&0u32.to_le_bytes()); // chain[i]
        }

        // 4. .dynamic (Elf64_Dyn = 16 bytes each)
        align_to(&mut buf, 8);
        let dynamic_off = buf.len();
        let push_dyn = |out: &mut Vec<u8>, tag: u64, val: u64| {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&val.to_le_bytes());
        };
        for &idx in &needed_indices {
            push_dyn(&mut buf, 1, u64::from(idx)); // DT_NEEDED
        }
        if let Some(idx) = soname_idx {
            push_dyn(&mut buf, 14, u64::from(idx)); // DT_SONAME
        }
        push_dyn(&mut buf, 4, hash_off as u64); // DT_HASH (specifies dynsym count)
        push_dyn(&mut buf, 5, dynstr_off as u64); // DT_STRTAB (vaddr == file offset)
        push_dyn(&mut buf, 6, dynsym_off as u64); // DT_SYMTAB
        push_dyn(&mut buf, 10, dynstr_size as u64); // DT_STRSZ
        push_dyn(&mut buf, 11, 24); // DT_SYMENT
        push_dyn(&mut buf, 0, 0); // DT_NULL
        let dynamic_size = buf.len() - dynamic_off;
        let load_end = buf.len();

        // 5. .shstrtab
        let shstrtab_off = buf.len();
        buf.push(0);
        let add_shstr = |s: &str, out: &mut Vec<u8>| -> u32 {
            let rel = (out.len() - shstrtab_off) as u32;
            out.extend_from_slice(s.as_bytes());
            out.push(0);
            rel
        };
        let sh_note_name = add_shstr(".note.gnu.build-id", &mut buf);
        let sh_dynstr_name = add_shstr(".dynstr", &mut buf);
        let sh_dynsym_name = add_shstr(".dynsym", &mut buf);
        let sh_dynamic_name = add_shstr(".dynamic", &mut buf);
        let sh_shstrtab_name = add_shstr(".shstrtab", &mut buf);
        let shstrtab_size = buf.len() - shstrtab_off;

        // 6. Section headers (6 * 64 bytes)
        align_to(&mut buf, 8);
        let shoff = buf.len();
        #[allow(clippy::too_many_arguments)]
        let push_shdr = |out: &mut Vec<u8>,
                         name: u32,
                         sh_type: u32,
                         flags: u64,
                         addr: u64,
                         offset: u64,
                         size: u64,
                         link: u32,
                         info: u32,
                         addralign: u64,
                         entsize: u64| {
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&sh_type.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&addr.to_le_bytes());
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&link.to_le_bytes());
            out.extend_from_slice(&info.to_le_bytes());
            out.extend_from_slice(&addralign.to_le_bytes());
            out.extend_from_slice(&entsize.to_le_bytes());
        };

        // 0: SHT_NULL
        push_shdr(&mut buf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        // 1: .note.gnu.build-id (SHT_NOTE = 7 if present, else SHT_PROGBITS = 1 empty)
        let sec1_type = if note_len > 0 { 7 } else { 1 };
        push_shdr(
            &mut buf,
            sh_note_name,
            sec1_type,
            2, // SHF_ALLOC
            note_off as u64,
            note_off as u64,
            note_len as u64,
            0,
            0,
            4,
            0,
        );
        // 2: .dynstr (SHT_STRTAB = 3)
        push_shdr(
            &mut buf,
            sh_dynstr_name,
            3,
            2,
            dynstr_off as u64,
            dynstr_off as u64,
            dynstr_size as u64,
            0,
            0,
            1,
            0,
        );
        // 3: .dynsym (SHT_DYNSYM = 11)
        push_shdr(
            &mut buf,
            sh_dynsym_name,
            11,
            2,
            dynsym_off as u64,
            dynsym_off as u64,
            dynsym_size as u64,
            2, // sh_link -> .dynstr
            1, // sh_info
            8,
            24,
        );
        // 4: .dynamic (SHT_DYNAMIC = 6)
        push_shdr(
            &mut buf,
            sh_dynamic_name,
            6,
            3,
            dynamic_off as u64,
            dynamic_off as u64,
            dynamic_size as u64,
            2, // sh_link -> .dynstr
            0,
            8,
            16,
        );
        // 5: .shstrtab (SHT_STRTAB = 3)
        push_shdr(
            &mut buf,
            sh_shstrtab_name,
            3,
            0,
            0,
            shstrtab_off as u64,
            shstrtab_size as u64,
            0,
            0,
            1,
            0,
        );

        // Patch ELF64 Header (64 bytes at offset 0)
        let mut ehdr = Vec::with_capacity(64);
        ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        ehdr.extend_from_slice(&3u16.to_le_bytes()); // e_type = ET_DYN
        ehdr.extend_from_slice(&62u16.to_le_bytes()); // e_machine = EM_X86_64
        ehdr.extend_from_slice(&1u32.to_le_bytes()); // e_version
        ehdr.extend_from_slice(&0u64.to_le_bytes()); // e_entry
        ehdr.extend_from_slice(&(ehdr_size as u64).to_le_bytes()); // e_phoff
        ehdr.extend_from_slice(&(shoff as u64).to_le_bytes()); // e_shoff
        ehdr.extend_from_slice(&0u32.to_le_bytes()); // e_flags
        ehdr.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
        ehdr.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
        ehdr.extend_from_slice(&phnum.to_le_bytes()); // e_phnum
        ehdr.extend_from_slice(&64u16.to_le_bytes()); // e_shentsize
        ehdr.extend_from_slice(&6u16.to_le_bytes()); // e_shnum
        ehdr.extend_from_slice(&5u16.to_le_bytes()); // e_shstrndx
        buf[0..64].copy_from_slice(&ehdr);

        // Patch Program Headers (56 bytes each at offset 64)
        let write_phdr = |out: &mut [u8],
                          slot: usize,
                          p_type: u32,
                          p_flags: u32,
                          p_offset: u64,
                          p_vaddr: u64,
                          p_filesz: u64,
                          p_memsz: u64,
                          p_align: u64| {
            let base = 64 + slot * 56;
            let mut ph = Vec::with_capacity(56);
            ph.extend_from_slice(&p_type.to_le_bytes());
            ph.extend_from_slice(&p_flags.to_le_bytes());
            ph.extend_from_slice(&p_offset.to_le_bytes());
            ph.extend_from_slice(&p_vaddr.to_le_bytes());
            ph.extend_from_slice(&p_vaddr.to_le_bytes()); // p_paddr
            ph.extend_from_slice(&p_filesz.to_le_bytes());
            ph.extend_from_slice(&p_memsz.to_le_bytes());
            ph.extend_from_slice(&p_align.to_le_bytes());
            out[base..base + 56].copy_from_slice(&ph);
        };

        // Slot 0: PT_LOAD covering [0..load_end] with 1:1 offset==vaddr
        write_phdr(
            &mut buf,
            0,
            1,
            5,
            0,
            0,
            load_end as u64,
            load_end as u64,
            0x1000,
        );
        // Slot 1: PT_DYNAMIC
        write_phdr(
            &mut buf,
            1,
            2,
            6,
            dynamic_off as u64,
            dynamic_off as u64,
            dynamic_size as u64,
            dynamic_size as u64,
            8,
        );
        // Slot 2: PT_NOTE (if build_id present)
        if note_len > 0 {
            write_phdr(
                &mut buf,
                2,
                4,
                4,
                note_off as u64,
                note_off as u64,
                note_len as u64,
                note_len as u64,
                4,
            );
        }

        buf
    }

    fn build_valid_openssl_spec() -> (BeeStaticTemplateSpec, Vec<u8>) {
        let spec = BeeStaticTemplateSpec {
            template_version: BEE_TEMPLATE_VERSION_V1.to_owned(),
            is_static_template: true,
            rules: vec![
                BeeStaticPredicateRule::PayloadMaxLen {
                    symbol: "SSL_do_handshake".to_owned(),
                    max_bytes: 4096,
                },
                BeeStaticPredicateRule::PayloadForbiddenBytes {
                    symbol: "SSL_do_handshake".to_owned(),
                    needle_hex: "deadbeefcafe".to_owned(),
                    max_offset: Some(128),
                },
                BeeStaticPredicateRule::ConnectPortIpv4 {
                    ipv4: Some(Ipv4Addr::new(169, 254, 169, 254)),
                    prefix_len: 32,
                    port: Some(80),
                },
            ],
        };
        let bytes = spec.to_bytes().expect("serialize spec");
        (spec, bytes)
    }

    fn build_signed_manifest(
        sk: &SigningKey,
        artifact_bytes: &[u8],
        min_auth_samples: u32,
    ) -> BeeShieldManifest {
        let mut m = BeeShieldManifest {
            schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
            shield_id: "bee-cve-2026-41022-openssl-v1".to_owned(),
            cve_id: "CVE-2026-41022".to_owned(),
            kev_catalog_entry: true,
            disclosure_date: "2026-12-18".to_owned(),
            target_purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
            target_symbols: vec!["SSL_do_handshake".to_owned()],
            target_elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_owned()],
            enforcement_backend: BeeBackend::EbpfLsm,
            artifact_path: "shield.template.json".to_owned(),
            artifact_blake3: bulkhead_protocol::blake3_digest_str(artifact_bytes),
            predicate_summary:
                "Reject malformed TLS ClientHello extension len > 4096 on SSL_do_handshake"
                    .to_owned(),
            expected_deny_status_codes: vec![400, 403],
            shadow_gate_policy: BeeShadowPolicy {
                min_auth_cohort_samples: min_auth_samples,
                max_benign_divergence_pct: 0.0,
                max_cpu_overhead_pct: 5.0,
                watchdog_detach_ms: 10,
            },
            issued_at: 1_798_234_800,
            expires_at: 1_799_444_400, // issued_at + 14 days
            ttl_days: 14,
            publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
            sig: String::new(),
        };
        m.sign(sk).expect("sign valid manifest");
        m
    }

    // -------------------------------------------------------------------------
    // Test 1: Guardrails & Exact C-ABI Alignment with bpf/include/bulkhead_common.h
    // -------------------------------------------------------------------------
    #[test]
    fn kev_bee_guardrails_and_c_abi_layouts_match_bpfence_spec() {
        assert_eq!(MAX_BEE_SHIELD_TTL_DAYS, 14);
        assert_eq!(MAX_WATCHDOG_DETACH_MS, 10);
        assert_eq!(BEE_SCAN_SLOTS, 8);
        assert_eq!(BEE_MAX_MAP_ENTRIES, 64);

        // Exact 48B `struct bee_shield_param` C ABI verification
        assert_eq!(core::mem::size_of::<BeeShieldParam>(), 48);
        assert_eq!(core::mem::align_of::<BeeShieldParam>(), 8);
        assert_eq!(core::mem::offset_of!(BeeShieldParam, shield_id_hash), 0);
        assert_eq!(core::mem::offset_of!(BeeShieldParam, expires_ns), 8);
        assert_eq!(core::mem::offset_of!(BeeShieldParam, match_obj_id), 16);
        assert_eq!(core::mem::offset_of!(BeeShieldParam, match_ipv4_be), 24);
        assert_eq!(
            core::mem::offset_of!(BeeShieldParam, match_ipv4_mask_be),
            28
        );
        assert_eq!(core::mem::offset_of!(BeeShieldParam, match_flags_mask), 32);
        assert_eq!(core::mem::offset_of!(BeeShieldParam, match_port_be), 36);
        assert_eq!(
            core::mem::offset_of!(BeeShieldParam, match_taint_i_mask),
            38
        );
        assert_eq!(core::mem::offset_of!(BeeShieldParam, pred_kind), 40);
        assert_eq!(core::mem::offset_of!(BeeShieldParam, addr_family), 41);
        assert_eq!(core::mem::offset_of!(BeeShieldParam, enforce_deny), 42);
        assert_eq!(core::mem::offset_of!(BeeShieldParam, active), 43);
        assert_eq!(core::mem::offset_of!(BeeShieldParam, hit_count), 44);

        // Exact 24B `struct bee_watchdog_ctrl` C ABI verification
        assert_eq!(core::mem::size_of::<BeeWatchdogCtrl>(), 24);
        assert_eq!(core::mem::align_of::<BeeWatchdogCtrl>(), 8);
        assert_eq!(core::mem::offset_of!(BeeWatchdogCtrl, global_disable), 0);
        assert_eq!(core::mem::offset_of!(BeeWatchdogCtrl, active_shield_cnt), 4);
        assert_eq!(core::mem::offset_of!(BeeWatchdogCtrl, last_heartbeat_ns), 8);
        assert_eq!(core::mem::offset_of!(BeeWatchdogCtrl, max_stale_ns), 16);
    }

    // -------------------------------------------------------------------------
    // Test 2: Live Linux 6.8 Host /proc/self/exe & /proc/self/maps via goblin
    // -------------------------------------------------------------------------
    #[test]
    fn live_linux_host_proc_self_exe_and_maps_elf_inspection() {
        let profiler = RamKevProfiler::new();
        let snap = profiler
            .inspect_self()
            .expect("live /proc/self/maps readable on Linux");

        assert!(snap.pid > 0);
        assert!(snap.exe_path.is_some());
        assert!(
            !snap.map_regions.is_empty(),
            "expected non-empty /proc/self/maps regions"
        );
        assert!(
            !snap.mapped_elfs.is_empty(),
            "expected at least one parsed ELF mapped executable in /proc/self/maps"
        );

        // Inspect /proc/self/exe directly via goblin
        let self_exe = inspect_elf_file(Path::new("/proc/self/exe"))
            .expect("goblin parses real live /proc/self/exe ELF");
        assert!(self_exe.is_64);
        assert!(
            !self_exe.dt_needed.is_empty(),
            "expected DT_NEEDED dynamic dependencies on live Rust test binary"
        );
        assert!(
            !self_exe.imported_symbols.is_empty(),
            "expected imported dynsym symbols on live Rust test binary"
        );

        // Locate mapped libc.so.6 (or equivalent dynamic libc) on this Linux host
        let libc = snap
            .mapped_elfs
            .iter()
            .find(|e| e.file_name().starts_with("libc.so"))
            .expect("expected libc.so mapped executable in live process RAM");
        assert!(
            libc.build_id.is_some(),
            "expected real NT_GNU_BUILD_ID on host libc.so"
        );
        assert!(
            libc.exported_symbols.contains("malloc") || libc.exported_symbols.contains("write"),
            "expected real exported libc symbols in dynsym"
        );
        assert!(libc.is_shared_library);

        // Verify live RAM-KEV classification against real host libc!
        let mut catalog = KevCatalog::new();
        catalog.add_advisory(KevAdvisory {
            cve_id: "CVE-2026-90001".to_owned(),
            kev_catalog_entry: true,
            purl: "pkg:deb/ubuntu/glibc@2.39".to_owned(),
            library_patterns: vec!["libc.so".to_owned()],
            // Pick a symbol we know this Rust test binary actually imports from libc
            vulnerable_symbols: self_exe
                .imported_symbols
                .iter()
                .filter(|s| libc.exported_symbols.contains(*s))
                .take(1)
                .cloned()
                .collect(),
            affected_build_ids: Vec::new(),
        });
        catalog.add_advisory(KevAdvisory {
            cve_id: "CVE-2026-90002".to_owned(),
            kev_catalog_entry: false,
            purl: "pkg:deb/ubuntu/never-loaded-pkg@1.0.0".to_owned(),
            library_patterns: vec!["libtotally_not_mapped_in_ram.so".to_owned()],
            vulnerable_symbols: vec!["nonexistent_vuln_fn".to_owned()],
            affected_build_ids: Vec::new(),
        });

        let report = profiler.evaluate_reachability(&[snap], &catalog, None);
        assert_eq!(
            report
                .finding_for_cve("CVE-2026-90001")
                .expect("libc finding")
                .status,
            KevReachabilityStatus::ReachableInRam
        );
        assert_eq!(
            report
                .finding_for_cve("CVE-2026-90002")
                .expect("unmapped finding")
                .status,
            KevReachabilityStatus::OnDiskNotMapped
        );
    }

    // -------------------------------------------------------------------------
    // Test 3: /proc/<pid>/maps parser edge cases & error handling
    // -------------------------------------------------------------------------
    #[test]
    fn proc_maps_parser_handles_deleted_spaces_pseudo_and_rejects_malformed() {
        let sample = "\
555555554000-555555558000 r-xp 00001000 fc:01 12345  /opt/my app/bin/server
7f0000000000-7f0000100000 r-xp 00002000 fc:01 67890  /tmp/libevil.so (deleted)
7f0000200000-7f0000210000 r--p 00000000 fc:01 67890  /usr/lib/libssl.so.3
7ffe864f3000-7ffe864f5000 r-xp 00000000 00:00 0      [vdso]
7f0000300000-7f0000310000 rwxp 00000000 00:00 0      /memfd:jit_payload (deleted)
7f0000400000-7f0000410000 rw-p 00000000 00:00 0
";
        let regions = parse_proc_maps(sample).expect("valid maps");
        assert_eq!(regions.len(), 6);

        assert_eq!(
            regions[0].canonical_path.as_deref(),
            Some("/opt/my app/bin/server")
        );
        assert!(regions[0].is_rx_private());
        assert!(regions[0].is_file_backed_exec_candidate());
        assert!(!regions[0].is_deleted);

        assert_eq!(
            regions[1].canonical_path.as_deref(),
            Some("/tmp/libevil.so")
        );
        assert!(regions[1].is_deleted);
        assert!(regions[1].is_file_backed_exec_candidate());

        assert!(!regions[2].is_executable());
        assert!(!regions[2].is_file_backed_exec_candidate());

        assert!(!regions[3].is_file_backed_exec_candidate()); // [vdso]
        assert!(!regions[4].is_file_backed_exec_candidate()); // /memfd:
        assert_eq!(regions[5].pathname, None);

        // Malformed line rejected cleanly without panic
        assert!(matches!(
            parse_proc_maps("not-hex-range r-xp 0 00:00 0 /bin/sh"),
            Err(KevError::ProcMapsParse { line_number: 1, .. })
        ));
        assert!(matches!(
            parse_proc_maps("1000-2000 rx 0 00:00 0 /bin/sh"),
            Err(KevError::ProcMapsParse { line_number: 1, .. })
        ));
    }

    // -------------------------------------------------------------------------
    // Test 4: Pure-Rust Synthetic ELF64 goblin Extraction Verification
    // -------------------------------------------------------------------------
    #[test]
    fn synthetic_elf64_goblin_extraction_build_id_dt_needed_dynsym() {
        let bid = hex::decode("4e9a11223344556677889900aabbccddeeff00f1").expect("hex");
        let libssl_bytes = build_synthetic_elf64(
            Some(&bid),
            Some("libssl.so.3"),
            &["libcrypto.so.3", "libc.so.6"],
            &["SSL_do_handshake", "SSL_legacy_unused_cipher"],
            &["EVP_DigestInit", "malloc"],
        );

        let info = inspect_elf_bytes("/usr/lib/libssl.so.3", &libssl_bytes)
            .expect("goblin parses synthetic ELF64");
        assert!(info.is_64);
        assert!(info.is_shared_library);
        assert_eq!(
            info.build_id.as_deref(),
            Some("4e9a11223344556677889900aabbccddeeff00f1")
        );
        assert_eq!(info.soname.as_deref(), Some("libssl.so.3"));
        assert_eq!(info.dt_needed, vec!["libcrypto.so.3", "libc.so.6"]);
        assert!(info.exports_symbol("SSL_do_handshake"));
        assert!(info.exports_symbol("SSL_legacy_unused_cipher"));
        assert!(info.imports_symbol("EVP_DigestInit"));
        assert!(info.imports_symbol("malloc"));
        assert!(!info.imports_symbol("SSL_do_handshake"));
    }

    // -------------------------------------------------------------------------
    // Test 5: RAM-KEV Classification & ~90% Static CVE Noise Reduction
    // -------------------------------------------------------------------------
    #[test]
    fn ram_kev_classification_reachable_vs_unused_vs_not_mapped_90pct_noise_reduction() {
        let tmp = TempDir::new().expect("tempdir");
        let proc_root = tmp.path().join("proc");
        let sysroot = tmp.path().join("sysroot");
        fs::create_dir_all(proc_root.join("4242")).expect("mkdir proc");
        fs::create_dir_all(sysroot.join("app")).expect("mkdir app");
        fs::create_dir_all(sysroot.join("usr/lib")).expect("mkdir lib");

        let app_bid = hex::decode("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").expect("hex");
        let ssl_bid = hex::decode("4e9a11223344556677889900aabbccddeeff00f1").expect("hex");

        // /app/payments-api imports ONLY `SSL_do_handshake`, NOT `SSL_legacy_unused_cipher`!
        let app_elf = build_synthetic_elf64(
            Some(&app_bid),
            None,
            &["libssl.so.3"],
            &["main"],
            &["SSL_do_handshake"],
        );
        let ssl_elf = build_synthetic_elf64(
            Some(&ssl_bid),
            Some("libssl.so.3"),
            &["libc.so.6"],
            &["SSL_do_handshake", "SSL_legacy_unused_cipher"],
            &["malloc"],
        );

        fs::write(sysroot.join("app/payments-api"), &app_elf).expect("write app");
        fs::write(sysroot.join("usr/lib/libssl.so.3"), &ssl_elf).expect("write ssl");

        let maps = "\
555555554000-555555560000 r-xp 00001000 fc:01 1001 /app/payments-api
7f0000100000-7f0000200000 r-xp 00002000 fc:01 1002 /usr/lib/libssl.so.3
7f0000200000-7f0000210000 r--p 00100000 fc:01 1002 /usr/lib/libssl.so.3
";
        fs::write(proc_root.join("4242/maps"), maps).expect("write maps");

        let profiler = RamKevProfiler::with_proc_root(&proc_root).with_sysroot(&sysroot);
        let snap = profiler.inspect_pid(4242).expect("inspect pid 4242");
        assert_eq!(snap.mapped_elfs.len(), 2);

        // 10 static CVE advisories:
        // - 1 REACHABLE_IN_RAM (libssl.so.3 mapped + SSL_do_handshake imported!)
        // - 1 LOADED_SYMBOL_UNUSED (libssl.so.3 mapped, SSL_legacy_unused_cipher NOT imported!)
        // - 8 ON_DISK_NOT_MAPPED (installed packages never mapped in any live process!)
        let mut catalog = KevCatalog::new();
        catalog.add_advisory(KevAdvisory {
            cve_id: "CVE-2026-41022".to_owned(),
            kev_catalog_entry: true,
            purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
            library_patterns: vec!["libssl.so".to_owned()],
            vulnerable_symbols: vec!["SSL_do_handshake".to_owned()],
            affected_build_ids: Vec::new(),
        });
        catalog.add_advisory(KevAdvisory {
            cve_id: "CVE-2026-41023".to_owned(),
            kev_catalog_entry: true,
            purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
            library_patterns: vec!["libssl.so".to_owned()],
            vulnerable_symbols: vec!["SSL_legacy_unused_cipher".to_owned()],
            affected_build_ids: Vec::new(),
        });
        for i in 1..=8 {
            catalog.add_advisory(KevAdvisory {
                cve_id: format!("CVE-2026-5000{i}"),
                kev_catalog_entry: false,
                purl: format!("pkg:deb/debian/unusedpkg{i}@1.2.3"),
                library_patterns: vec![format!("libunusedpkg{i}.so")],
                vulnerable_symbols: vec![format!("vuln_fn_{i}")],
                affected_build_ids: Vec::new(),
            });
        }

        let report = profiler.evaluate_reachability(&[snap], &catalog, None);
        assert_eq!(report.total_advisories_evaluated, 10);
        assert_eq!(report.reachable_in_ram_count, 1);
        assert_eq!(report.loaded_symbol_unused_count, 1);
        assert_eq!(report.on_disk_not_mapped_count, 8);
        assert!((report.noise_reduction_pct - 90.0).abs() < 1e-6);

        let reachable = report
            .finding_for_cve("CVE-2026-41022")
            .expect("reachable finding");
        assert_eq!(reachable.status, KevReachabilityStatus::ReachableInRam);
        assert_eq!(reachable.matched_pids, vec![4242]);
        assert_eq!(
            reachable.imported_vulnerable_symbols,
            vec!["SSL_do_handshake"]
        );

        let unused = report
            .finding_for_cve("CVE-2026-41023")
            .expect("unused finding");
        assert_eq!(unused.status, KevReachabilityStatus::LoadedSymbolUnused);
        assert!(unused.imported_vulnerable_symbols.is_empty());
        assert_eq!(
            unused.unused_vulnerable_symbols,
            vec!["SSL_legacy_unused_cipher"]
        );

        let not_mapped = report
            .finding_for_cve("CVE-2026-50001")
            .expect("not mapped finding");
        assert_eq!(not_mapped.status, KevReachabilityStatus::OnDiskNotMapped);
        assert!(not_mapped.matched_pids.is_empty());
    }

    // -------------------------------------------------------------------------
    // Test 6: Untrusted ELF Build-ID Detection Against BuildTrustBundle/v1
    // -------------------------------------------------------------------------
    #[test]
    fn ram_kev_detects_untrusted_elf_build_id_against_build_trust_bundle() {
        let tmp = TempDir::new().expect("tempdir");
        let proc_root = tmp.path().join("proc");
        let sysroot = tmp.path().join("sysroot");
        fs::create_dir_all(proc_root.join("9001")).expect("mkdir proc");
        fs::create_dir_all(sysroot.join("app")).expect("mkdir app");
        fs::create_dir_all(sysroot.join("tmp")).expect("mkdir tmp");

        let trusted_bid = hex::decode("4e9a11223344556677889900aabbccddeeff00f1").expect("hex");
        let rogue_bid = hex::decode("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef").expect("hex");

        let trusted_app = build_synthetic_elf64(
            Some(&trusted_bid),
            None,
            &[],
            &["main"],
            &["SSL_do_handshake"],
        );
        let rogue_implant = build_synthetic_elf64(
            Some(&rogue_bid),
            Some("libimplant.so"),
            &[],
            &["backdoor_init"],
            &[],
        );
        let stripped_nobid =
            build_synthetic_elf64(None, Some("libnobid.so"), &[], &["stealth_fn"], &[]);

        fs::write(sysroot.join("app/payments-api"), &trusted_app).expect("write app");
        fs::write(sysroot.join("tmp/libimplant.so"), &rogue_implant).expect("write rogue");
        fs::write(sysroot.join("tmp/libnobid.so"), &stripped_nobid).expect("write nobid");

        let maps = "\
555555554000-555555560000 r-xp 00001000 fc:01 1001 /app/payments-api
7f0000100000-7f0000110000 r-xp 00001000 fc:01 2001 /tmp/libimplant.so
7f0000200000-7f0000210000 r-xp 00001000 fc:01 2002 /tmp/libnobid.so
";
        fs::write(proc_root.join("9001/maps"), maps).expect("write maps");

        let handoff = BulkheadHandoff {
            elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_owned()],
            shared_daemon_profile: SharedDaemonProfile {
                is_multitenant: false,
                immutable_pools: vec![],
            },
            expected_service_edges: vec![],
            kev_symbol_map: vec![KevSymbolEntry {
                purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
                entry_symbols: vec!["SSL_do_handshake".to_owned()],
            }],
            symbol_digest_map_oci: None,
        };

        let profiler = RamKevProfiler::with_proc_root(&proc_root).with_sysroot(&sysroot);
        let snap = profiler.inspect_pid(9001).expect("inspect 9001");
        let report = profiler.evaluate_reachability(&[snap], &KevCatalog::new(), Some(&handoff));

        // 2 untrusted ELFs detected: rogue build-id + missing build-id; trusted app NOT flagged!
        assert_eq!(report.untrusted_elf_count, 2);
        assert!(report
            .untrusted_elf_findings
            .iter()
            .all(|f| f.status == KevReachabilityStatus::UntrustedElfBuildId));
        assert!(report.untrusted_elf_findings.iter().any(|f| f
            .matched_elf_paths
            .contains(&"/tmp/libimplant.so".to_owned())));
        assert!(report
            .untrusted_elf_findings
            .iter()
            .any(|f| f.matched_elf_paths.contains(&"/tmp/libnobid.so".to_owned())));
        assert!(!report.untrusted_elf_findings.iter().any(|f| f
            .matched_elf_paths
            .contains(&"/app/payments-api".to_owned())));
    }

    // -------------------------------------------------------------------------
    // Test 7: Transitive .so -> .so Vulnerable Symbol Import Detection
    // -------------------------------------------------------------------------
    #[test]
    fn ram_kev_transitive_so_to_so_symbol_import_is_reachable() {
        let tmp = TempDir::new().expect("tempdir");
        let proc_root = tmp.path().join("proc");
        let sysroot = tmp.path().join("sysroot");
        fs::create_dir_all(proc_root.join("777")).expect("mkdir proc");
        fs::create_dir_all(sysroot.join("usr/lib")).expect("mkdir lib");

        let app = build_synthetic_elf64(
            None,
            None,
            &["libcurl.so.4"],
            &["main"],
            &["curl_easy_perform"],
        );
        let curl = build_synthetic_elf64(
            None,
            Some("libcurl.so.4"),
            &["libssl.so.3"],
            &["curl_easy_perform"],
            &["SSL_do_handshake"],
        );
        let ssl = build_synthetic_elf64(None, Some("libssl.so.3"), &[], &["SSL_do_handshake"], &[]);

        fs::write(sysroot.join("usr/lib/app"), &app).expect("write app");
        fs::write(sysroot.join("usr/lib/libcurl.so.4"), &curl).expect("write curl");
        fs::write(sysroot.join("usr/lib/libssl.so.3"), &ssl).expect("write ssl");

        let maps = "\
555500000000-555500010000 r-xp 00000000 fc:01 1 /usr/lib/app
7f0000100000-7f0000110000 r-xp 00000000 fc:01 2 /usr/lib/libcurl.so.4
7f0000200000-7f0000210000 r-xp 00000000 fc:01 3 /usr/lib/libssl.so.3
";
        fs::write(proc_root.join("777/maps"), maps).expect("write maps");

        let profiler = RamKevProfiler::with_proc_root(&proc_root).with_sysroot(&sysroot);
        let snap = profiler.inspect_pid(777).expect("inspect 777");
        let mut catalog = KevCatalog::new();
        catalog.add_advisory(KevAdvisory {
            cve_id: "CVE-2026-41022".to_owned(),
            kev_catalog_entry: true,
            purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
            library_patterns: vec![], // inferred automatically from PURL -> libssl.so!
            vulnerable_symbols: vec!["SSL_do_handshake".to_owned()],
            affected_build_ids: vec![],
        });

        let report = profiler.evaluate_reachability(&[snap], &catalog, None);
        assert_eq!(
            report
                .finding_for_cve("CVE-2026-41022")
                .expect("finding")
                .status,
            KevReachabilityStatus::ReachableInRam
        );
    }

    // -------------------------------------------------------------------------
    // Test 8: inspect_all_readable_pids over Hermetic Multi-PID /proc Root
    // -------------------------------------------------------------------------
    #[test]
    fn ram_kev_inspect_all_readable_pids_hermetic_proc_root() {
        let tmp = TempDir::new().expect("tempdir");
        let proc_root = tmp.path().join("proc");
        let sysroot = tmp.path().join("sysroot");
        fs::create_dir_all(proc_root.join("1001")).expect("pid 1001");
        fs::create_dir_all(proc_root.join("2002")).expect("pid 2002");
        fs::create_dir_all(proc_root.join("3003")).expect("pid 3003 without maps");
        fs::create_dir_all(proc_root.join("sys")).expect("non-numeric dir");
        fs::create_dir_all(sysroot.join("bin")).expect("bin");

        let elf = build_synthetic_elf64(None, None, &[], &["start"], &[]);
        fs::write(sysroot.join("bin/worker"), &elf).expect("write worker");

        let maps = "555500000000-555500010000 r-xp 00000000 fc:01 1 /bin/worker\n";
        fs::write(proc_root.join("1001/maps"), maps).expect("maps 1001");
        fs::write(proc_root.join("2002/maps"), maps).expect("maps 2002");

        let profiler = RamKevProfiler::with_proc_root(&proc_root).with_sysroot(&sysroot);
        let snaps = profiler
            .inspect_all_readable_pids()
            .expect("scan hermetic proc");
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].pid, 1001);
        assert_eq!(snaps[1].pid, 2002);
    }

    // -------------------------------------------------------------------------
    // Test 9: .bee Admission Approves Valid Post-Disclosure CVE Shield & OCI Tar
    // -------------------------------------------------------------------------
    #[test]
    fn bee_admission_approves_valid_post_disclosure_cve_shield_and_tar_capsule() {
        let sk = signing_key(0x66);
        let vk = sk.verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let manifest = build_signed_manifest(&sk, &artifact_bytes, 10_000);
        let now = 1_798_234_900;

        let tar_bytes = build_bee_capsule_tar(&manifest, &artifact_bytes).expect("build tar");
        let verifier = BeeAdmissionVerifier::new();
        let admitted = verifier
            .verify_capsule_tar(&tar_bytes, &vk, now)
            .expect("valid post-disclosure .bee capsule admitted");

        assert_eq!(admitted.lifecycle, BeeShieldLifecycle::Shadow);
        assert_eq!(admitted.manifest.cve_id, "CVE-2026-41022");
        assert_eq!(admitted.evaluator.rule_count(), 3);
        assert_eq!(admitted.kernel_slots().len(), 1);
        assert_eq!(admitted.kernel_slots()[0].enforce_deny, 0); // Starts in SHADOW!
        assert_eq!(admitted.kernel_slots()[0].active, 1);
        assert_eq!(
            admitted.evaluator.shield_id_hash(),
            compute_shield_id_hash(&manifest.shield_id)
        );
    }

    // -------------------------------------------------------------------------
    // Test 10: .bee Admission Rejects 0-Day / Non-CVE Identifiers
    // -------------------------------------------------------------------------
    #[test]
    fn bee_admission_rejects_zero_day_non_cve_ids() {
        let sk = signing_key(0x66);
        let vk = sk.verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let verifier = BeeAdmissionVerifier::new();
        let now = 1_798_234_900;

        for bad_id in ["0DAY-2026-9999", "GHSA-xxxx-yyyy", "CVE-26-123", ""] {
            let mut m = build_signed_manifest(&sk, &artifact_bytes, 100);
            m.cve_id = bad_id.to_owned();
            let err = verifier
                .verify_and_compile(&m, &artifact_bytes, &vk, now)
                .expect_err("0-day ID must be rejected");
            assert!(matches!(
                err,
                KevError::Protocol(ProtocolError::BeePolicyViolation(_))
            ));
        }
    }

    // -------------------------------------------------------------------------
    // Test 11: .bee Admission Rejects Future disclosure_date
    // -------------------------------------------------------------------------
    #[test]
    fn bee_admission_rejects_future_disclosure_date() {
        let sk = signing_key(0x66);
        let vk = sk.verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let manifest = build_signed_manifest(&sk, &artifact_bytes, 100);
        let verifier = BeeAdmissionVerifier::new();

        // disclosure_date is 2026-12-18; evaluate on 2026-12-10 (1_796_860_800) -> REJECT!
        let err = verifier
            .verify_and_compile(&manifest, &artifact_bytes, &vk, 1_796_860_800)
            .expect_err("future disclosure_date must be rejected");
        assert!(matches!(
            err,
            KevError::Protocol(ProtocolError::BeePolicyViolation(_))
        ));
    }

    // -------------------------------------------------------------------------
    // Test 12: .bee Admission Rejects ttl_days == 0, ttl_days == 30, & Expired
    // -------------------------------------------------------------------------
    #[test]
    fn bee_admission_rejects_ttl_days_zero_and_30_and_expired_shield() {
        let sk = signing_key(0x66);
        let vk = sk.verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let verifier = BeeAdmissionVerifier::new();
        let now = 1_798_234_900;

        // ttl_days = 30 -> rejected
        let mut ttl30 = build_signed_manifest(&sk, &artifact_bytes, 100);
        ttl30.ttl_days = 30;
        assert!(matches!(
            verifier.verify_and_compile(&ttl30, &artifact_bytes, &vk, now),
            Err(KevError::Protocol(ProtocolError::BeePolicyViolation(_)))
        ));

        // ttl_days = 0 -> rejected
        let mut ttl0 = build_signed_manifest(&sk, &artifact_bytes, 100);
        ttl0.ttl_days = 0;
        assert!(matches!(
            verifier.verify_and_compile(&ttl0, &artifact_bytes, &vk, now),
            Err(KevError::Protocol(ProtocolError::BeePolicyViolation(_)))
        ));

        // Expired shield (now > expires_at) -> rejected
        let valid = build_signed_manifest(&sk, &artifact_bytes, 100);
        assert!(matches!(
            verifier.verify_and_compile(&valid, &artifact_bytes, &vk, valid.expires_at + 1),
            Err(KevError::Protocol(ProtocolError::BeePolicyViolation(_)))
        ));
    }

    // -------------------------------------------------------------------------
    // Test 13: .bee Admission Rejects Tampered Signature, Wrong Key & Bad BLAKE3
    // -------------------------------------------------------------------------
    #[test]
    fn bee_admission_rejects_tampered_signature_and_wrong_key_and_digest_mismatch() {
        let sk = signing_key(0x66);
        let vk = sk.verifying_key();
        let wrong_vk = signing_key(0x77).verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let manifest = build_signed_manifest(&sk, &artifact_bytes, 100);
        let verifier = BeeAdmissionVerifier::new();
        let now = 1_798_234_900;

        // 1. Tampered manifest field after signing
        let mut tampered = manifest.clone();
        tampered.predicate_summary.push_str(" [tampered]");
        assert!(matches!(
            verifier.verify_and_compile(&tampered, &artifact_bytes, &vk, now),
            Err(KevError::Protocol(ProtocolError::InvalidSignature))
        ));

        // 2. Wrong verifying key
        assert!(matches!(
            verifier.verify_and_compile(&manifest, &artifact_bytes, &wrong_vk, now),
            Err(KevError::Protocol(ProtocolError::InvalidSignature))
        ));

        // 3. Tampered artifact payload (BLAKE3 digest mismatch)
        let mut bad_payload = artifact_bytes.clone();
        bad_payload.push(b' ');
        assert!(matches!(
            verifier.verify_and_compile(&manifest, &bad_payload, &vk, now),
            Err(KevError::ArtifactDigestMismatch { .. })
        ));
    }

    // -------------------------------------------------------------------------
    // Test 14: .bee Admission Rejects CPU > 5%, Watchdog > 10ms, Divergence > 0
    // -------------------------------------------------------------------------
    #[test]
    fn bee_admission_rejects_cpu_overhead_over_5pct_watchdog_over_10ms_and_nonzero_divergence() {
        let sk = signing_key(0x66);
        let vk = sk.verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let verifier = BeeAdmissionVerifier::new();
        let now = 1_798_234_900;

        let mut bad_cpu = build_signed_manifest(&sk, &artifact_bytes, 100);
        bad_cpu.shadow_gate_policy.max_cpu_overhead_pct = 5.1;
        assert!(matches!(
            verifier.verify_and_compile(&bad_cpu, &artifact_bytes, &vk, now),
            Err(KevError::Protocol(ProtocolError::BeePolicyViolation(_)))
        ));

        let mut bad_wd = build_signed_manifest(&sk, &artifact_bytes, 100);
        bad_wd.shadow_gate_policy.watchdog_detach_ms = 11;
        assert!(matches!(
            verifier.verify_and_compile(&bad_wd, &artifact_bytes, &vk, now),
            Err(KevError::Protocol(ProtocolError::BeePolicyViolation(_)))
        ));

        let mut bad_div = build_signed_manifest(&sk, &artifact_bytes, 100);
        bad_div.shadow_gate_policy.max_benign_divergence_pct = 0.01;
        assert!(matches!(
            verifier.verify_and_compile(&bad_div, &artifact_bytes, &vk, now),
            Err(KevError::Protocol(ProtocolError::BeePolicyViolation(_)))
        ));
    }

    // -------------------------------------------------------------------------
    // Test 15: .bee Admission Rejects Non-Static / Dynamic Bytecode & >8 Slots
    // -------------------------------------------------------------------------
    #[test]
    fn bee_admission_rejects_non_static_dynamic_bytecode_elf_wasm_script_and_slot_overflow() {
        let sk = signing_key(0x66);
        let vk = sk.verifying_key();
        let verifier = BeeAdmissionVerifier::new();
        let now = 1_798_234_900;

        // 1. Raw ELF / dynamic eBPF object bytes
        let raw_elf = b"\x7fELF\x02\x01\x01\x00dynamic-bpf-object";
        let m_elf = build_signed_manifest(&sk, raw_elf, 100);
        assert!(matches!(
            verifier.verify_and_compile(&m_elf, raw_elf, &vk, now),
            Err(KevError::ShieldRejected(_))
        ));

        // 2. Raw Wasm bytecode
        let raw_wasm = b"\x00asm\x01\x00\x00\x00";
        let m_wasm = build_signed_manifest(&sk, raw_wasm, 100);
        assert!(matches!(
            verifier.verify_and_compile(&m_wasm, raw_wasm, &vk, now),
            Err(KevError::ShieldRejected(_))
        ));

        // 3. Dynamic shell script
        let raw_script = b"#!/bin/sh\necho pwn\n";
        let m_script = build_signed_manifest(&sk, raw_script, 100);
        assert!(matches!(
            verifier.verify_and_compile(&m_script, raw_script, &vk, now),
            Err(KevError::ShieldRejected(_))
        ));

        // 4. JSON spec with is_static_template = false
        let non_static = BeeStaticTemplateSpec {
            template_version: BEE_TEMPLATE_VERSION_V1.to_owned(),
            is_static_template: false,
            rules: vec![BeeStaticPredicateRule::ConnectFamily {
                addr_family: AF_INET6_U8,
            }],
        };
        let ns_bytes = non_static.to_bytes().expect("json");
        let m_ns = build_signed_manifest(&sk, &ns_bytes, 100);
        assert!(matches!(
            verifier.verify_and_compile(&m_ns, &ns_bytes, &vk, now),
            Err(KevError::ShieldRejected(_))
        ));

        // 5. Over 8 static slots (exceeds BULKHEAD_BEE_SCAN_SLOTS = 8 in bpfence_fsm.bpf.c)
        let too_many = BeeStaticTemplateSpec {
            template_version: BEE_TEMPLATE_VERSION_V1.to_owned(),
            is_static_template: true,
            rules: (1..=9u16)
                .map(|port| BeeStaticPredicateRule::ConnectPortIpv4 {
                    ipv4: None,
                    prefix_len: 32,
                    port: Some(port),
                })
                .collect(),
        };
        let tm_bytes = too_many.to_bytes().expect("json");
        let m_tm = build_signed_manifest(&sk, &tm_bytes, 100);
        assert!(matches!(
            verifier.verify_and_compile(&m_tm, &tm_bytes, &vk, now),
            Err(KevError::SlotCapacityExceeded {
                requested: 9,
                max: 8
            })
        ));
    }

    // -------------------------------------------------------------------------
    // Test 16: .bee OCI Tar Capsule Rejects Path Traversal
    // -------------------------------------------------------------------------
    #[test]
    fn bee_capsule_tar_rejects_path_traversal_and_empty_archive() {
        let sk = signing_key(0x66);
        let vk = sk.verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let mut bad_manifest = build_signed_manifest(&sk, &artifact_bytes, 100);
        bad_manifest.artifact_path = "../etc/passwd".to_owned();

        assert!(matches!(
            build_bee_capsule_tar(&bad_manifest, &artifact_bytes),
            Err(KevError::InvalidCapsule(_))
        ));
        assert!(matches!(
            BeeAdmissionVerifier::new().verify_capsule_tar(&[], &vk, 1_798_234_900),
            Err(KevError::InvalidCapsule(_))
        ));
    }

    // -------------------------------------------------------------------------
    // Test 17: Bounded BeePredicateEvaluator All 5 Kernel Slots + L7 + Expiry
    // -------------------------------------------------------------------------
    #[test]
    fn bee_predicate_evaluator_kernel_slots_and_l7_preconditions_and_expiry() {
        let sk = signing_key(0x66);
        let vk = sk.verifying_key();
        let spec = BeeStaticTemplateSpec {
            template_version: BEE_TEMPLATE_VERSION_V1.to_owned(),
            is_static_template: true,
            rules: vec![
                BeeStaticPredicateRule::ConnectPortIpv4 {
                    ipv4: Some(Ipv4Addr::new(10, 99, 0, 0)),
                    prefix_len: 16,
                    port: Some(8443),
                },
                BeeStaticPredicateRule::ConnectFamily {
                    addr_family: AF_INET6_U8,
                },
                BeeStaticPredicateRule::FileInodeDev {
                    obj_id: 0x0001_0000_0000_0042,
                },
                BeeStaticPredicateRule::FileFlagsMask {
                    obj_id: Some(0x0002_0000_0000_0099),
                    flags_mask: 0x0003,
                },
                BeeStaticPredicateRule::TaintEgress {
                    taint_c_mask: TAINT_C_IAM_CREDS,
                    taint_i_mask: TAINT_I_UNTRUSTED,
                },
                BeeStaticPredicateRule::HeaderValueBound {
                    header_name: "X-Custom-Ext".to_owned(),
                    max_len: 16,
                },
            ],
        };
        let bytes = spec.to_bytes().expect("spec");
        let manifest = build_signed_manifest(&sk, &bytes, 10);
        let now = 1_798_234_900;

        let mut admitted = BeeAdmissionVerifier::new()
            .verify_and_compile(&manifest, &bytes, &vk, now)
            .expect("admit");
        assert_eq!(admitted.kernel_slots().len(), 5);

        // In Shadow mode, match returns ShadowMatch (not Deny)
        let cidr_hit = BeeEvaluationInput {
            addr_family: Some(AF_INET_U8),
            dst_ipv4: Some(Ipv4Addr::new(10, 99, 12, 34)),
            dst_port: Some(8443),
            ..Default::default()
        };
        assert!(matches!(
            admitted.evaluator.evaluate(&cidr_hit, now),
            BeeEvalVerdict::ShadowMatch { slot_index: 0, .. }
        ));

        // Promote to Enforcing -> returns Deny with expected manifest status code
        admitted.promote_to_enforcing();
        assert_eq!(admitted.kernel_slots()[0].enforce_deny, 1);
        assert!(matches!(
            admitted.evaluator.evaluate(&cidr_hit, now),
            BeeEvalVerdict::Deny {
                slot_index: 0,
                status_code: 400,
                ..
            }
        ));

        // Non-matching IPv4 outside CIDR allowed
        let cidr_miss = BeeEvaluationInput {
            addr_family: Some(AF_INET_U8),
            dst_ipv4: Some(Ipv4Addr::new(10, 100, 12, 34)),
            dst_port: Some(8443),
            ..Default::default()
        };
        assert_eq!(
            admitted.evaluator.evaluate(&cidr_miss, now),
            BeeEvalVerdict::Allow
        );

        // Slot 1: AF_INET6
        assert!(admitted
            .evaluator
            .evaluate(
                &BeeEvaluationInput {
                    addr_family: Some(AF_INET6_U8),
                    ..Default::default()
                },
                now
            )
            .is_denied());

        // Slot 2: FileInodeDev
        assert!(admitted
            .evaluator
            .evaluate(
                &BeeEvaluationInput {
                    file_obj_id: Some(0x0001_0000_0000_0042),
                    ..Default::default()
                },
                now
            )
            .is_denied());

        // Slot 3: FileFlagsMask
        assert!(admitted
            .evaluator
            .evaluate(
                &BeeEvaluationInput {
                    file_obj_id: Some(0x0002_0000_0000_0099),
                    file_flags: 0x0002,
                    ..Default::default()
                },
                now
            )
            .is_denied());

        // Slot 4: TaintEgress
        assert!(admitted
            .evaluator
            .evaluate(
                &BeeEvaluationInput {
                    taint_c: TAINT_C_IAM_CREDS,
                    taint_i: TAINT_I_UNTRUSTED,
                    ..Default::default()
                },
                now
            )
            .is_denied());

        // Slot 5: HeaderValueBound (case-insensitive)
        let mut hdrs = BTreeMap::new();
        hdrs.insert("x-custom-ext".to_owned(), "A".repeat(32));
        assert!(admitted
            .evaluator
            .evaluate(
                &BeeEvaluationInput {
                    headers: hdrs,
                    ..Default::default()
                },
                now
            )
            .is_denied());

        // Hard TTL expiry -> fail-open AllowExpired
        assert_eq!(
            admitted
                .evaluator
                .evaluate(&cidr_hit, manifest.expires_at + 1),
            BeeEvalVerdict::AllowExpired
        );

        // Explicit detach -> fail-open AllowDetached & kernel slot active=0
        admitted.detach();
        assert_eq!(admitted.kernel_slots()[0].active, 0);
        assert_eq!(
            admitted.evaluator.evaluate(&cidr_hit, now),
            BeeEvalVerdict::AllowDetached
        );
    }

    // -------------------------------------------------------------------------
    // Test 18: Dual-Oracle Shadow Gate Promotes 100% Exploit / 0.00% Benign Diff
    // -------------------------------------------------------------------------
    #[test]
    fn shadow_gate_promotes_shield_blocking_100pct_exploits_with_zero_benign_divergence() {
        let sk = signing_key(0x66);
        let vk = sk.verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let manifest = build_signed_manifest(&sk, &artifact_bytes, 10_000);
        let now = 1_798_234_900;

        let mut admitted = BeeAdmissionVerifier::new()
            .verify_and_compile(&manifest, &artifact_bytes, &vk, now)
            .expect("admit");

        // 20 exploits: oversized ClientHello payloads + mutated trigger byte variants
        let mut exploits = Vec::new();
        for i in 0..10 {
            exploits.push(ExploitSample {
                sample_id: format!("cve-2026-41022-oversize-{i}"),
                is_mutated_variant: i > 0,
                input: BeeEvaluationInput {
                    symbol: Some("SSL_do_handshake".to_owned()),
                    payload: vec![0x16; 4097 + i * 64],
                    ..Default::default()
                },
            });
        }
        for i in 0..10 {
            let mut p = vec![0x16, 0x03, 0x03, 0x00, 0x20];
            p.extend(std::iter::repeat_n(0x41, i * 4));
            p.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe]);
            exploits.push(ExploitSample {
                sample_id: format!("cve-2026-41022-mutant-{i}"),
                is_mutated_variant: true,
                input: BeeEvaluationInput {
                    symbol: Some("SSL_do_handshake".to_owned()),
                    payload: p,
                    ..Default::default()
                },
            });
        }

        // 10,000 genuine authenticated benign TLS handshakes (<= 512 bytes, clean)
        let benign: Vec<ShadowTrafficSample> = (0..10_000usize)
            .map(|i| ShadowTrafficSample {
                request_id: format!("req-auth-{i}"),
                cohort: TrafficCohort::authenticated(
                    "spiffe://acme.prod/ns/payments/sa/checkout-gw",
                    Some(format!("sess-{i}")),
                ),
                baseline_status_code: 200,
                baseline_latency_us: 1_500,
                measured_shield_overhead_us: Some(12), // 0.8% overhead (< 5.0% SLA)
                input: BeeEvaluationInput {
                    symbol: Some("SSL_do_handshake".to_owned()),
                    payload: vec![0x16; 256 + (i % 256)],
                    ..Default::default()
                },
            })
            .collect();

        let gate = ShadowGateEvaluator::new();
        let verdict = gate
            .evaluate_and_promote(&mut admitted, &exploits, &benign, now)
            .expect("shadow gate");

        assert!(verdict.promoted);
        assert_eq!(verdict.next_state, BeeShieldLifecycle::Enforcing);
        assert_eq!(admitted.lifecycle, BeeShieldLifecycle::Enforcing);
        assert!(admitted.evaluator.is_enforcing());
        assert_eq!(verdict.exploit_total, 20);
        assert_eq!(verdict.exploit_blocked, 20);
        assert!((verdict.exploit_block_rate_pct - 100.0).abs() < 1e-9);
        assert_eq!(verdict.auth_cohort_samples, 10_000);
        assert_eq!(verdict.benign_false_positives, 0);
        assert_eq!(verdict.benign_divergence_pct, 0.0);
        assert!(verdict.measured_overhead_pct < 5.0);
        assert!(verdict.rejection_reasons.is_empty());
    }

    // -------------------------------------------------------------------------
    // Test 19: Shadow Gate Rejects Missed Mutated Exploit Variant
    // -------------------------------------------------------------------------
    #[test]
    fn shadow_gate_rejects_missed_mutated_exploit_variant() {
        let sk = signing_key(0x66);
        let vk = sk.verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let manifest = build_signed_manifest(&sk, &artifact_bytes, 10);
        let now = 1_798_234_900;

        let mut admitted = BeeAdmissionVerifier::new()
            .verify_and_compile(&manifest, &artifact_bytes, &vk, now)
            .expect("admit");

        let exploits = vec![
            ExploitSample {
                sample_id: "poc-base".to_owned(),
                is_mutated_variant: false,
                input: BeeEvaluationInput {
                    symbol: Some("SSL_do_handshake".to_owned()),
                    payload: vec![0x16; 5000],
                    ..Default::default()
                },
            },
            ExploitSample {
                sample_id: "poc-evasive-mutant".to_owned(),
                is_mutated_variant: true,
                input: BeeEvaluationInput {
                    symbol: Some("SSL_do_handshake".to_owned()),
                    payload: vec![0x16; 200], // Evades shield!
                    ..Default::default()
                },
            },
        ];

        let benign: Vec<ShadowTrafficSample> = (0..10)
            .map(|i| ShadowTrafficSample {
                request_id: format!("req-{i}"),
                cohort: TrafficCohort::authenticated("spiffe://acme.prod/ns/app/sa/gw", None),
                baseline_status_code: 200,
                baseline_latency_us: 1_000,
                measured_shield_overhead_us: Some(5),
                input: BeeEvaluationInput {
                    symbol: Some("SSL_do_handshake".to_owned()),
                    payload: vec![0x16; 128],
                    ..Default::default()
                },
            })
            .collect();

        let verdict = ShadowGateEvaluator::new()
            .evaluate_and_promote(&mut admitted, &exploits, &benign, now)
            .expect("evaluate");

        assert!(!verdict.promoted);
        assert_eq!(admitted.lifecycle, BeeShieldLifecycle::Rejected);
        assert!(!admitted.evaluator.is_active());
        assert_eq!(verdict.missed_exploit_ids, vec!["poc-evasive-mutant"]);
        assert!(verdict
            .rejection_reasons
            .iter()
            .any(|r| matches!(r, ShadowRejectionReason::ExploitBypass { .. })));
    }

    // -------------------------------------------------------------------------
    // Test 20: Shadow Gate Rejects Even 1 Authenticated Benign False Positive
    // -------------------------------------------------------------------------
    #[test]
    fn shadow_gate_rejects_single_authenticated_benign_false_positive() {
        let sk = signing_key(0x66);
        let vk = sk.verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let manifest = build_signed_manifest(&sk, &artifact_bytes, 100);
        let now = 1_798_234_900;

        let mut admitted = BeeAdmissionVerifier::new()
            .verify_and_compile(&manifest, &artifact_bytes, &vk, now)
            .expect("admit");

        let exploits = vec![ExploitSample {
            sample_id: "poc-1".to_owned(),
            is_mutated_variant: false,
            input: BeeEvaluationInput {
                symbol: Some("SSL_do_handshake".to_owned()),
                payload: vec![0x16; 4500],
                ..Default::default()
            },
        }];

        let mut benign: Vec<ShadowTrafficSample> = (0..100)
            .map(|i| ShadowTrafficSample {
                request_id: format!("auth-req-{i}"),
                cohort: TrafficCohort::authenticated("spiffe://acme.prod/ns/app/sa/gw", None),
                baseline_status_code: 200,
                baseline_latency_us: 1_000,
                measured_shield_overhead_us: Some(5),
                input: BeeEvaluationInput {
                    symbol: Some("SSL_do_handshake".to_owned()),
                    payload: vec![0x16; 256],
                    ..Default::default()
                },
            })
            .collect();

        // Single authenticated benign request triggers the shield (> 4096 bytes) -> MUST REJECT!
        benign[42].input.payload = vec![0x16; 4200];

        let verdict = ShadowGateEvaluator::new()
            .evaluate_and_promote(&mut admitted, &exploits, &benign, now)
            .expect("evaluate");

        assert!(!verdict.promoted);
        assert_eq!(verdict.benign_false_positives, 1);
        assert_eq!(verdict.divergent_request_ids, vec!["auth-req-42"]);
        assert!(verdict
            .rejection_reasons
            .iter()
            .any(|r| matches!(r, ShadowRejectionReason::BenignCohortDivergence { .. })));
    }

    // -------------------------------------------------------------------------
    // Test 21: Shadow Gate Rejects CPU Overhead > 5.0% & Insufficient Auth Samples
    // -------------------------------------------------------------------------
    #[test]
    fn shadow_gate_rejects_overhead_over_5pct_and_insufficient_auth_samples() {
        let sk = signing_key(0x66);
        let vk = sk.verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let manifest = build_signed_manifest(&sk, &artifact_bytes, 50);
        let now = 1_798_234_900;

        let admitted = BeeAdmissionVerifier::new()
            .verify_and_compile(&manifest, &artifact_bytes, &vk, now)
            .expect("admit");

        let exploits = vec![ExploitSample {
            sample_id: "poc-1".to_owned(),
            is_mutated_variant: false,
            input: BeeEvaluationInput {
                symbol: Some("SSL_do_handshake".to_owned()),
                payload: vec![0x16; 4500],
                ..Default::default()
            },
        }];

        // Only 25 authenticated samples (< 50 required) AND 6.0% latency overhead (> 5.0%!)
        let benign: Vec<ShadowTrafficSample> = (0..25)
            .map(|i| ShadowTrafficSample {
                request_id: format!("auth-{i}"),
                cohort: TrafficCohort::authenticated("spiffe://acme.prod/ns/app/sa/gw", None),
                baseline_status_code: 200,
                baseline_latency_us: 1_000,
                measured_shield_overhead_us: Some(60), // 6.0% overhead!
                input: BeeEvaluationInput {
                    symbol: Some("SSL_do_handshake".to_owned()),
                    payload: vec![0x16; 128],
                    ..Default::default()
                },
            })
            .collect();

        let verdict = ShadowGateEvaluator::new()
            .evaluate(&admitted, &exploits, &benign, now)
            .expect("evaluate");

        assert!(!verdict.promoted);
        assert!(verdict.rejection_reasons.iter().any(|r| matches!(
            r,
            ShadowRejectionReason::InsufficientAuthCohortSamples {
                observed: 25,
                required: 50
            }
        )));
        assert!(verdict
            .rejection_reasons
            .iter()
            .any(|r| matches!(r, ShadowRejectionReason::OverheadExceeded { .. })));
    }

    // -------------------------------------------------------------------------
    // Test 22: RT-6 Shadow-Buffer Poisoning Defense (Quarantines Unauth Traffic)
    // -------------------------------------------------------------------------
    #[test]
    fn shadow_gate_rt6_defeats_unauthenticated_shadow_buffer_poisoning() {
        let sk = signing_key(0x66);
        let vk = sk.verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let manifest = build_signed_manifest(&sk, &artifact_bytes, 100);
        let now = 1_798_234_900;

        let mut admitted = BeeAdmissionVerifier::new()
            .verify_and_compile(&manifest, &artifact_bytes, &vk, now)
            .expect("admit");

        let exploits = vec![ExploitSample {
            sample_id: "poc-1".to_owned(),
            is_mutated_variant: false,
            input: BeeEvaluationInput {
                symbol: Some("SSL_do_handshake".to_owned()),
                payload: vec![0x16; 4500],
                ..Default::default()
            },
        }];

        // Attacker injects 5,000 unauthenticated exploit-shaped payloads hoping to poison the
        // benign shadow buffer and cause fake false-positives that block shield promotion!
        let mut traffic: Vec<ShadowTrafficSample> = (0..5_000)
            .map(|i| ShadowTrafficSample {
                request_id: format!("poison-{i}"),
                cohort: TrafficCohort::Unauthenticated,
                baseline_status_code: 200,
                baseline_latency_us: 1_000,
                measured_shield_overhead_us: Some(500),
                input: BeeEvaluationInput {
                    symbol: Some("SSL_do_handshake".to_owned()),
                    payload: vec![0x16; 5000], // Matches shield!
                    ..Default::default()
                },
            })
            .collect();

        // Alongside 100 clean authenticated benign cohort requests
        for i in 0..100 {
            traffic.push(ShadowTrafficSample {
                request_id: format!("auth-{i}"),
                cohort: TrafficCohort::authenticated("spiffe://acme.prod/ns/app/sa/gw", None),
                baseline_status_code: 200,
                baseline_latency_us: 2_000,
                measured_shield_overhead_us: Some(10), // 0.5%
                input: BeeEvaluationInput {
                    symbol: Some("SSL_do_handshake".to_owned()),
                    payload: vec![0x16; 256],
                    ..Default::default()
                },
            });
        }

        let verdict = ShadowGateEvaluator::new()
            .evaluate_and_promote(&mut admitted, &exploits, &traffic, now)
            .expect("evaluate");

        // All 5,000 unauthenticated poisoning probes quarantined -> shield STILL promotes cleanly!
        assert!(verdict.promoted);
        assert_eq!(verdict.unauthenticated_samples_ignored, 5_000);
        assert_eq!(verdict.auth_cohort_samples, 100);
        assert_eq!(verdict.benign_false_positives, 0);
        assert_eq!(admitted.lifecycle, BeeShieldLifecycle::Enforcing);
    }

    // -------------------------------------------------------------------------
    // Test 23: ADVERSARIAL RT-5 RED-TEAM WATCHDOG TEST
    //   - 10,000 unauthenticated flood requests -> WATCHDOG STAYS ARMED (0 detach)
    //   - Expected 403/shield-block denials -> EXCLUDED FROM ERROR BUDGET (0 detach)
    //   - Genuine authenticated cohort 5xx regression -> DETACHES IN <1 ms + SIGNED EVENT!
    // -------------------------------------------------------------------------
    #[test]
    fn adversarial_watchdog_rt5_10000_unauth_flood_stays_armed_and_auth_regression_detaches_sub_1ms(
    ) {
        let bh_sk = signing_key(0x44);
        let bh_vk = bh_sk.verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let manifest = build_signed_manifest(&signing_key(0x66), &artifact_bytes, 100);

        let mut cfg = WatchdogConfig::from_manifest(
            "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07",
            &manifest,
            3,
        );
        cfg.window_size = 100;
        cfg.min_auth_samples = 20;
        cfg.max_auth_error_rate_pct = 2.0; // > 2% 5xx on auth benign cohort trips watchdog
        cfg.max_auth_p99_latency_us = 25_000;

        let watchdog = AuthCohortWatchdog::new(cfg, 1_000_000).expect("init watchdog");
        assert!(watchdog.is_armed());
        assert_eq!(watchdog.kernel_ctrl_snapshot().global_disable, 0);
        assert_eq!(watchdog.kernel_ctrl_snapshot().active_shield_cnt, 3);

        // Phase 1: Baseline healthy authenticated traffic (50 clean 200 OK @ 1.2ms)
        let auth_cohort = TrafficCohort::authenticated(
            "spiffe://acme.prod/ns/payments/sa/checkout-api",
            Some("sess-prod-01".to_owned()),
        );
        for i in 0..50u64 {
            let v = watchdog
                .record_observation(
                    &WatchdogObservation {
                        cohort: auth_cohort.clone(),
                        status_code: 200,
                        latency_us: 1_200,
                        blocked_by_shield: false,
                        timestamp_ms: 1_798_234_900_000 + i,
                    },
                    &bh_sk,
                )
                .expect("record benign");
            assert_eq!(v, WatchdogVerdict::Armed);
        }

        // Phase 2: RED-TEAM ATTACK — Unauthenticated attacker floods 10,000 malformed/500/high-latency
        // requests trying to trip the <10 ms watchdog and disarm the .bee shield!
        for i in 0..10_000u64 {
            let v = watchdog
                .record_observation(
                    &WatchdogObservation {
                        cohort: TrafficCohort::Unauthenticated,
                        status_code: if i % 2 == 0 { 500 } else { 503 },
                        latency_us: 999_999,
                        blocked_by_shield: false,
                        timestamp_ms: 1_798_234_901_000 + i,
                    },
                    &bh_sk,
                )
                .expect("record unauth attack");
            assert_eq!(v, WatchdogVerdict::IgnoredUnauthenticated);
        }

        // Phase 3: 500 expected security denials (403 / blocked_by_shield) even on authenticated
        // clients MUST be excluded from SLA error budgets!
        for i in 0..500u64 {
            let v = watchdog
                .record_observation(
                    &WatchdogObservation {
                        cohort: auth_cohort.clone(),
                        status_code: 403,
                        latency_us: 50,
                        blocked_by_shield: true,
                        timestamp_ms: 1_798_234_920_000 + i,
                    },
                    &bh_sk,
                )
                .expect("record shield deny");
            assert_eq!(v, WatchdogVerdict::ExcludedSecurityDenial);
        }

        // ASSERTION 1: Watchdog stayed 100% ARMED with ZERO false detachment!
        assert!(watchdog.is_armed());
        assert!(!watchdog.is_disabled());
        let snap = watchdog.health_snapshot();
        assert_eq!(snap.unauth_requests_ignored, 10_000);
        assert_eq!(snap.security_denials_excluded, 500);
        assert_eq!(snap.auth_error_rate_pct, 0.0);
        assert_eq!(snap.detach_event_count, 0);
        assert_eq!(watchdog.kernel_ctrl_snapshot().global_disable, 0);

        // Phase 4: Genuine authenticated benign cohort regression (5xx errors spike past 2%)
        // -> Watchdog MUST auto-detach in <1 ms (well inside <10 ms SLA) & emit signed event!
        let mut detach_event = None;
        for i in 0..5u64 {
            let v = watchdog
                .record_observation(
                    &WatchdogObservation {
                        cohort: auth_cohort.clone(),
                        status_code: 502,
                        latency_us: 2_000,
                        blocked_by_shield: false,
                        timestamp_ms: 1_798_234_930_000 + i,
                    },
                    &bh_sk,
                )
                .expect("record auth regression");
            if let WatchdogVerdict::Detached(ev) = v {
                detach_event = Some(*ev);
                break;
            }
        }

        let ev = detach_event.expect("watchdog MUST auto-detach on genuine auth cohort 5xx spike");
        assert!(watchdog.is_disabled());
        assert_eq!(watchdog.kernel_ctrl_snapshot().global_disable, 1);
        assert_eq!(watchdog.kernel_ctrl_snapshot().active_shield_cnt, 0);
        assert_eq!(ev.reason, WatchdogDetachReason::AuthCohortErrorRateExceeded);
        assert_eq!(ev.unauth_requests_ignored, 10_000);
        assert_eq!(ev.security_denials_excluded, 500);
        assert!(
            ev.detach_latency_us < 1_000,
            "expected atomic detach latency < 1 ms (1000 us), got {} us",
            ev.detach_latency_us
        );

        // Verify cryptographic Ed25519 signature on audit event & reject tampering
        ev.verify(&bh_vk)
            .expect("signed WatchdogDetachEvent verifies");
        let mut tampered = ev.clone();
        tampered.unauth_requests_ignored = 0;
        assert!(tampered.verify(&bh_vk).is_err());

        // Subsequent observations report AlreadyDetached cleanly
        let after = watchdog
            .record_observation(
                &WatchdogObservation {
                    cohort: auth_cohort,
                    status_code: 200,
                    latency_us: 1_000,
                    blocked_by_shield: false,
                    timestamp_ms: 1_798_234_940_000,
                },
                &bh_sk,
            )
            .expect("after detach");
        assert_eq!(after, WatchdogVerdict::AlreadyDetached);
    }

    // -------------------------------------------------------------------------
    // Test 24: Watchdog p99 Latency Regression, Stale Heartbeat Fail-Open & Rearm
    // -------------------------------------------------------------------------
    #[test]
    fn watchdog_detaches_on_auth_latency_regression_and_stale_heartbeat_and_rearms() {
        let bh_sk = signing_key(0x44);
        let bh_vk = bh_sk.verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let manifest = build_signed_manifest(&signing_key(0x66), &artifact_bytes, 50);

        let mut cfg = WatchdogConfig::from_manifest(
            "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07",
            &manifest,
            2,
        );
        cfg.window_size = 50;
        cfg.min_auth_samples = 20;
        cfg.max_auth_error_rate_pct = 5.0;
        cfg.max_auth_p99_latency_us = 10_000; // 10 ms p99 cap
        cfg.max_heartbeat_stale_ns = 50_000_000; // 50 ms

        let watchdog = AuthCohortWatchdog::new(cfg, 1_000_000_000).expect("watchdog");
        let cohort = TrafficCohort::authenticated("spiffe://acme.prod/ns/app/sa/api", None);

        // 19 fast authenticated samples (2 ms)
        for i in 0..19u64 {
            assert_eq!(
                watchdog
                    .record_observation(
                        &WatchdogObservation {
                            cohort: cohort.clone(),
                            status_code: 200,
                            latency_us: 2_000,
                            blocked_by_shield: false,
                            timestamp_ms: 1_798_234_950_000 + i,
                        },
                        &bh_sk,
                    )
                    .expect("fast"),
                WatchdogVerdict::Armed
            );
        }

        // 20th sample suffers 45 ms latency spike -> p99 jumps past 10 ms -> <1 ms detach!
        let v = watchdog
            .record_observation(
                &WatchdogObservation {
                    cohort,
                    status_code: 200,
                    latency_us: 45_000,
                    blocked_by_shield: false,
                    timestamp_ms: 1_798_234_950_100,
                },
                &bh_sk,
            )
            .expect("slow");
        let ev = match v {
            WatchdogVerdict::Detached(e) => *e,
            other => panic!("expected Detached on latency regression, got {other:?}"),
        };
        assert_eq!(ev.reason, WatchdogDetachReason::AuthCohortLatencyRegression);
        assert!(ev.detach_latency_us < 1_000);
        ev.verify(&bh_vk).expect("valid latency detach sig");

        // Operator re-arms watchdog after remediation
        watchdog.rearm(2, 2_000_000_000);
        assert!(watchdog.is_armed());
        assert_eq!(watchdog.kernel_ctrl_snapshot().global_disable, 0);
        assert_eq!(watchdog.kernel_ctrl_snapshot().active_shield_cnt, 2);

        // Fresh heartbeat within 50 ms does NOT detach
        watchdog.heartbeat(2_020_000_000);
        assert!(watchdog
            .check_heartbeat_staleness(2_060_000_000, 1_798_234_960_000, &bh_sk)
            .expect("fresh")
            .is_none());

        // Stale heartbeat (> 50 ms elapsed) fails open & emits signed event
        let stale_ev = watchdog
            .check_heartbeat_staleness(2_100_000_000, 1_798_234_961_000, &bh_sk)
            .expect("stale check")
            .expect("must fail-open detach on stale heartbeat");
        assert_eq!(
            stale_ev.reason,
            WatchdogDetachReason::HeartbeatStaleFailOpen
        );
        assert!(stale_ev.detach_latency_us < 1_000);
        stale_ev.verify(&bh_vk).expect("valid stale detach sig");
        assert_eq!(watchdog.detach_history().len(), 2);
    }

    // -------------------------------------------------------------------------
    // Test 25: Strict KEV-Only Admission Config & Future issued_at Rejection
    // -------------------------------------------------------------------------
    #[test]
    fn bee_admission_enforces_require_kev_catalog_entry_and_future_issued_at() {
        let sk = signing_key(0x66);
        let vk = sk.verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let now = 1_798_234_900;

        // Non-KEV CVE rejected when require_kev_catalog_entry = true
        let mut non_kev = build_signed_manifest(&sk, &artifact_bytes, 100);
        non_kev.kev_catalog_entry = false;
        non_kev.sign(&sk).expect("re-sign");

        let strict_verifier = BeeAdmissionVerifier::with_config(BeeAdmissionConfig {
            require_kev_catalog_entry: true,
            max_clock_skew_secs: 60,
        });
        assert!(matches!(
            strict_verifier.verify_and_compile(&non_kev, &artifact_bytes, &vk, now),
            Err(KevError::ShieldRejected(_))
        ));

        // Future issued_at beyond clock skew (now + 60s) rejected
        let valid = build_signed_manifest(&sk, &artifact_bytes, 100);
        assert!(matches!(
            BeeAdmissionVerifier::new().verify_and_compile(
                &valid,
                &artifact_bytes,
                &vk,
                valid.issued_at - 300
            ),
            Err(KevError::ShieldRejected(_))
        ));
    }

    // -------------------------------------------------------------------------
    // Test 26: Watchdog Config Validation (>10ms SLA Rejected) & Emergency Detach
    // -------------------------------------------------------------------------
    #[test]
    fn watchdog_emergency_detach_and_config_validation_rejects_over_10ms_sla() {
        let bh_sk = signing_key(0x44);
        let bh_vk = bh_sk.verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let manifest = build_signed_manifest(&signing_key(0x66), &artifact_bytes, 50);

        let mut bad_sla = WatchdogConfig::from_manifest(
            "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07",
            &manifest,
            1,
        );
        bad_sla.max_detach_sla_ms = 11;
        assert!(matches!(
            AuthCohortWatchdog::new(bad_sla, 0),
            Err(KevError::WatchdogConfig(_))
        ));

        let mut zero_win = WatchdogConfig::from_manifest(
            "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07",
            &manifest,
            1,
        );
        zero_win.window_size = 0;
        assert!(matches!(
            AuthCohortWatchdog::new(zero_win, 0),
            Err(KevError::WatchdogConfig(_))
        ));

        let valid_cfg = WatchdogConfig::from_manifest(
            "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07",
            &manifest,
            4,
        );
        let wd = AuthCohortWatchdog::new(valid_cfg, 100).expect("valid watchdog");
        let ev = wd
            .emergency_detach(1_798_234_999_000, &bh_sk)
            .expect("emergency detach");
        assert!(wd.is_disabled());
        assert_eq!(wd.kernel_ctrl_snapshot().global_disable, 1);
        assert_eq!(ev.reason, WatchdogDetachReason::ManualEmergencyDetach);
        assert!(ev.detach_latency_us < 1_000);
        ev.verify(&bh_vk).expect("emergency detach sig valid");
    }

    // Helper: minimal stripped ELF64 with NO .dynsym and NO .symtab (e_shnum == 0, no PT_DYNAMIC)
    fn build_stripped_minimal_elf64() -> Vec<u8> {
        let mut buf = vec![0u8; 64 + 56];
        buf[0..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
                                                          // PT_LOAD covering [0..120]
        buf[64..68].copy_from_slice(&1u32.to_le_bytes());
        buf[68..72].copy_from_slice(&5u32.to_le_bytes());
        buf[96..104].copy_from_slice(&120u64.to_le_bytes());
        buf[104..112].copy_from_slice(&120u64.to_le_bytes());
        buf[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
        buf
    }

    // Helper: raw POSIX tar writer allowing arbitrary paths/types/sizes for adversarial capsule tests
    fn build_raw_tar_capsule(entries: &[(&str, u8, u64, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(name, typeflag, declared_size, data) in entries {
            let mut hdr = [0u8; 512];
            let nb = name.as_bytes();
            let nlen = nb.len().min(100);
            hdr[..nlen].copy_from_slice(&nb[..nlen]);
            hdr[100..108].copy_from_slice(b"0000644\0");
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            let size_oct = format!("{declared_size:011o}\0");
            hdr[124..136].copy_from_slice(size_oct.as_bytes());
            hdr[136..148].copy_from_slice(b"00000000000\0");
            hdr[148..156].copy_from_slice(b"        ");
            hdr[156] = typeflag;
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
            let cksum_oct = format!("{cksum:06o}\0 ");
            hdr[148..156].copy_from_slice(cksum_oct.as_bytes());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(data);
            let rem = data.len() % 512;
            if rem != 0 {
                out.resize(out.len() + (512 - rem), 0);
            }
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    // -------------------------------------------------------------------------
    // Test 27: RAM-KEV Corrupt/Truncated/0-Byte ELF, Scripts, Vanished PID/DSO
    // -------------------------------------------------------------------------
    #[test]
    fn ram_kev_handles_corrupt_truncated_zero_byte_script_and_vanished_pid_dso() {
        // Direct byte-level ELF parser corner cases
        assert!(matches!(
            inspect_elf_bytes("/tmp/empty.so", &[]),
            Err(KevError::ElfParse { .. })
        ));
        assert!(matches!(
            inspect_elf_bytes("/tmp/magic_only.so", b"\x7fELF"),
            Err(KevError::ElfParse { .. })
        ));
        assert!(matches!(
            inspect_elf_bytes("/tmp/script.sh", b"#!/bin/sh\necho hi\n"),
            Err(KevError::ElfParse { .. })
        ));
        let valid_elf = build_synthetic_elf64(None, Some("libok.so"), &[], &["ok_fn"], &[]);
        assert!(matches!(
            inspect_elf_bytes("/tmp/trunc.so", &valid_elf[..48]),
            Err(KevError::ElfParse { .. })
        ));

        // End-to-end proc inspection mixing corrupt/0-byte/script/missing DSOs + 1 valid ELF
        let tmp = TempDir::new().expect("tempdir");
        let proc_root = tmp.path().join("proc");
        let sysroot = tmp.path().join("sysroot");
        fs::create_dir_all(proc_root.join("500")).expect("pid 500");
        fs::create_dir_all(proc_root.join("0")).expect("pid 0 ignored");
        fs::create_dir_all(proc_root.join("+500")).expect("+500 ignored");
        fs::create_dir_all(proc_root.join("00500")).expect("00500 ignored");
        fs::write(proc_root.join("999"), b"regular file").expect("file 999 ignored");
        fs::create_dir_all(sysroot.join("usr/lib")).expect("lib");

        fs::write(sysroot.join("usr/lib/empty.so"), b"").expect("empty");
        fs::write(sysroot.join("usr/lib/run.sh"), b"#!/bin/sh\nexit 0\n").expect("script");
        fs::write(sysroot.join("usr/lib/trunc.so"), &valid_elf[..48]).expect("trunc");
        fs::write(sysroot.join("usr/lib/libok.so"), &valid_elf).expect("ok");

        let maps = "\
555500000000-555500001000 r-xp 00000000 fc:01 1 /usr/lib/empty.so
555500002000-555500003000 r-xp 00000000 fc:01 2 /usr/lib/run.sh
555500004000-555500005000 r-xp 00000000 fc:01 3 /usr/lib/trunc.so
555500006000-555500007000 r-xp 00000000 fc:01 4 /usr/lib/vanished_dso.so
555500008000-555500009000 r-xp 00000000 fc:01 5 /usr/lib/libok.so
";
        fs::write(proc_root.join("500/maps"), maps).expect("maps");

        let profiler = RamKevProfiler::with_proc_root(&proc_root).with_sysroot(&sysroot);
        // Vanished PID returns structured IO error
        assert!(matches!(
            profiler.inspect_pid(999_999),
            Err(KevError::Io { .. })
        ));

        // inspect_all_readable_pids yields only valid PID 500 cleanly
        let snaps = profiler.inspect_all_readable_pids().expect("scan all");
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].pid, 500);
        assert_eq!(snaps[0].mapped_elfs.len(), 1);
        assert_eq!(snaps[0].mapped_elfs[0].path, "/usr/lib/libok.so");
        assert_eq!(snaps[0].skipped_exec_paths.len(), 4);
    }

    // -------------------------------------------------------------------------
    // Test 28: RAM-KEV Stripped ELF, Duplicate Maps, Symlinked DSO & Huge Symbols
    // -------------------------------------------------------------------------
    #[test]
    fn ram_kev_stripped_elf_duplicate_mappings_symlinked_dso_and_huge_symbol_counts() {
        let stripped = build_stripped_minimal_elf64();
        let stripped_info =
            inspect_elf_bytes("/usr/lib/libstripped.so", &stripped).expect("parse stripped ELF");
        assert!(stripped_info.exported_symbols.is_empty());
        assert!(stripped_info.imported_symbols.is_empty());
        assert!(stripped_info.build_id.is_none());
        assert!(stripped_info.is_shared_library);

        // Huge symbol count ELF (4,000 exports + 1,000 imports)
        let export_names: Vec<String> = (0..4_000).map(|i| format!("sym_export_{i}")).collect();
        let import_names: Vec<String> = (0..1_000).map(|i| format!("sym_import_{i}")).collect();
        let export_refs: Vec<&str> = export_names.iter().map(String::as_str).collect();
        let import_refs: Vec<&str> = import_names.iter().map(String::as_str).collect();

        let huge_lib = build_synthetic_elf64(None, Some("libhuge.so.1"), &[], &export_refs, &[]);
        let huge_app = build_synthetic_elf64(
            None,
            None,
            &["libhuge.so.1"],
            &["main"],
            &["sym_export_3999", import_refs[999]],
        );

        let tmp = TempDir::new().expect("tempdir");
        let proc_root = tmp.path().join("proc");
        let sysroot = tmp.path().join("sysroot");
        fs::create_dir_all(proc_root.join("8080")).expect("proc");
        fs::create_dir_all(sysroot.join("usr/lib")).expect("lib");

        fs::write(sysroot.join("usr/lib/libhuge.so.1.2.3"), &huge_lib).expect("write real huge");
        std::os::unix::fs::symlink("libhuge.so.1.2.3", sysroot.join("usr/lib/libhuge.so.1"))
            .expect("symlink dso");
        fs::write(sysroot.join("usr/lib/libstripped.so"), &stripped).expect("write stripped");
        fs::write(sysroot.join("usr/lib/app"), &huge_app).expect("write app");

        // Duplicate r-xp mappings of symlinked DSO libhuge.so.1
        let maps = "\
555500000000-555500010000 r-xp 00000000 fc:01 1 /usr/lib/app
7f0000100000-7f0000110000 r-xp 00000000 fc:01 2 /usr/lib/libhuge.so.1
7f0000110000-7f0000120000 r-xp 00010000 fc:01 2 /usr/lib/libhuge.so.1
7f0000120000-7f0000130000 r-xp 00020000 fc:01 2 /usr/lib/libhuge.so.1
7f0000200000-7f0000210000 r-xp 00000000 fc:01 3 /usr/lib/libstripped.so
";
        fs::write(proc_root.join("8080/maps"), maps).expect("maps");

        let profiler = RamKevProfiler::with_proc_root(&proc_root).with_sysroot(&sysroot);
        let snap = profiler.inspect_pid(8080).expect("inspect 8080");
        // Duplicate mappings deduplicated to exactly 3 ELFs (app, libhuge.so.1, libstripped.so)
        assert_eq!(snap.mapped_elfs.len(), 3);
        let huge_parsed = snap
            .mapped_elfs
            .iter()
            .find(|e| e.path == "/usr/lib/libhuge.so.1")
            .expect("symlinked huge lib parsed");
        assert_eq!(huge_parsed.exported_symbols.len(), 4_000);

        let mut catalog = KevCatalog::new();
        catalog.add_advisory(KevAdvisory {
            cve_id: "CVE-2026-77001".to_owned(),
            kev_catalog_entry: true,
            purl: "pkg:generic/huge@1.2.3".to_owned(),
            library_patterns: vec!["libhuge.so".to_owned()],
            vulnerable_symbols: vec!["sym_export_3999".to_owned()],
            affected_build_ids: vec![],
        });
        catalog.add_advisory(KevAdvisory {
            cve_id: "CVE-2026-77002".to_owned(),
            kev_catalog_entry: false,
            purl: "pkg:generic/stripped@1.0".to_owned(),
            library_patterns: vec!["libstripped.so".to_owned()],
            vulnerable_symbols: vec!["stripped_vuln_sym".to_owned()],
            affected_build_ids: vec![],
        });

        let report = profiler.evaluate_reachability(&[snap], &catalog, None);
        assert_eq!(
            report
                .finding_for_cve("CVE-2026-77001")
                .expect("huge")
                .status,
            KevReachabilityStatus::ReachableInRam
        );
        let stripped_finding = report.finding_for_cve("CVE-2026-77002").expect("stripped");
        assert_eq!(
            stripped_finding.status,
            KevReachabilityStatus::LoadedSymbolUnused
        );
        assert_eq!(
            stripped_finding.unused_vulnerable_symbols,
            vec!["stripped_vuln_sym"]
        );
    }

    // -------------------------------------------------------------------------
    // Test 29: RAM-KEV Empty Catalog, 0 Entry Symbols & Malformed Maps Parsing
    // -------------------------------------------------------------------------
    #[test]
    fn ram_kev_empty_catalog_zero_entry_symbols_and_maps_edge_cases() {
        let profiler = RamKevProfiler::new();
        let snap = ProcessRamSnapshot {
            pid: 42,
            exe_path: Some("/usr/lib/libfoo.so.1".to_owned()),
            map_regions: vec![],
            mapped_elfs: vec![inspect_elf_bytes(
                "/usr/lib/libfoo.so.1",
                &build_synthetic_elf64(None, Some("libfoo.so.1"), &[], &["foo_init"], &[]),
            )
            .expect("elf")],
            skipped_exec_paths: vec![],
        };

        // Empty KEV catalog -> 0.0% noise reduction (no NaN!)
        let empty_report =
            profiler.evaluate_reachability(std::slice::from_ref(&snap), &KevCatalog::new(), None);
        assert_eq!(empty_report.total_advisories_evaluated, 0);
        assert_eq!(empty_report.noise_reduction_pct, 0.0);
        assert!(!empty_report.noise_reduction_pct.is_nan());

        // CVE with 0 vulnerable entry symbols (both mapped and unmapped)
        let mut zero_sym_cat = KevCatalog::new();
        zero_sym_cat.add_advisory(KevAdvisory {
            cve_id: "CVE-2026-88001".to_owned(),
            kev_catalog_entry: true,
            purl: "pkg:generic/foo@1.0".to_owned(),
            library_patterns: vec!["libfoo.so".to_owned()],
            vulnerable_symbols: vec![],
            affected_build_ids: vec![],
        });
        zero_sym_cat.add_advisory(KevAdvisory {
            cve_id: "CVE-2026-88002".to_owned(),
            kev_catalog_entry: false,
            purl: "pkg:generic/bar@1.0".to_owned(),
            library_patterns: vec!["libbar.so".to_owned()],
            vulnerable_symbols: vec![],
            affected_build_ids: vec![],
        });
        let z_report = profiler.evaluate_reachability(&[snap], &zero_sym_cat, None);
        assert_eq!(
            z_report
                .finding_for_cve("CVE-2026-88001")
                .expect("mapped zero syms")
                .status,
            KevReachabilityStatus::LoadedSymbolUnused
        );
        assert_eq!(
            z_report
                .finding_for_cve("CVE-2026-88002")
                .expect("unmapped zero syms")
                .status,
            KevReachabilityStatus::OnDiskNotMapped
        );

        // parse_proc_maps corner cases: start > end, invalid perms/dev, multi-space columns, empty
        assert!(parse_proc_maps("").expect("empty maps").is_empty());
        assert!(matches!(
            parse_proc_maps("2000-1000 r-xp 0000 00:00 0 /bin/a"),
            Err(KevError::ProcMapsParse { line_number: 1, .. })
        ));
        assert!(matches!(
            parse_proc_maps("1000-2000 abcd 0000 00:00 0 /bin/a"),
            Err(KevError::ProcMapsParse { line_number: 1, .. })
        ));
        assert!(matches!(
            parse_proc_maps("1000-2000 r-xp 0000 baddev 0 /bin/a"),
            Err(KevError::ProcMapsParse { line_number: 1, .. })
        ));
        let multi_ws = parse_proc_maps("1000-2000   r-xp\t0000   fc:01   123   /opt/my app/bin")
            .expect("multi-whitespace columns must parse cleanly");
        assert_eq!(multi_ws.len(), 1);
        assert_eq!(
            multi_ws[0].canonical_path.as_deref(),
            Some("/opt/my app/bin")
        );
    }

    // -------------------------------------------------------------------------
    // Test 30: .bee Capsule Tar Corner Cases (Extra, Duplicate, Traversal,
    //          Symlink, Missing, Oversize, Bad JSON, Hash/Sig/TTL Mismatch)
    // -------------------------------------------------------------------------
    #[test]
    fn bee_capsule_tar_rejects_extra_duplicate_traversal_missing_oversize_and_bad_json() {
        let sk = signing_key(0x66);
        let vk = sk.verifying_key();
        let wrong_vk = signing_key(0x77).verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let manifest = build_signed_manifest(&sk, &artifact_bytes, 100);
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).expect("manifest json");
        let verifier = BeeAdmissionVerifier::new();
        let now = 1_798_234_900;

        // 1. Extra unmanifested third entry in .bee tar -> rejected!
        let extra_tar = build_raw_tar_capsule(&[
            (
                "manifest.json",
                b'0',
                manifest_bytes.len() as u64,
                &manifest_bytes,
            ),
            (
                "shield.template.json",
                b'0',
                artifact_bytes.len() as u64,
                &artifact_bytes,
            ),
            ("sneaky_extra.bin", b'0', 4, b"evil"),
        ]);
        assert!(matches!(
            verifier.verify_capsule_tar(&extra_tar, &vk, now),
            Err(KevError::InvalidCapsule(_))
        ));

        // 2. Duplicate entries (exact duplicate AND `./manifest.json` alias) -> rejected!
        let dup_tar = build_raw_tar_capsule(&[
            (
                "manifest.json",
                b'0',
                manifest_bytes.len() as u64,
                &manifest_bytes,
            ),
            (
                "./manifest.json",
                b'0',
                manifest_bytes.len() as u64,
                &manifest_bytes,
            ),
            (
                "shield.template.json",
                b'0',
                artifact_bytes.len() as u64,
                &artifact_bytes,
            ),
        ]);
        assert!(matches!(
            verifier.verify_capsule_tar(&dup_tar, &vk, now),
            Err(KevError::InvalidCapsule(_))
        ));

        // 3. Raw `../evil.json` path traversal in tar -> rejected!
        let trav_tar = build_raw_tar_capsule(&[
            ("../evil.json", b'0', 4, b"evil"),
            (
                "manifest.json",
                b'0',
                manifest_bytes.len() as u64,
                &manifest_bytes,
            ),
        ]);
        assert!(matches!(
            verifier.verify_capsule_tar(&trav_tar, &vk, now),
            Err(KevError::InvalidCapsule(_))
        ));

        // 4. Symlink entry in .bee tar -> rejected!
        let symlink_tar = build_raw_tar_capsule(&[
            (
                "manifest.json",
                b'0',
                manifest_bytes.len() as u64,
                &manifest_bytes,
            ),
            (
                "shield.template.json",
                b'0',
                artifact_bytes.len() as u64,
                &artifact_bytes,
            ),
            ("link_out", b'2', 0, b""),
        ]);
        assert!(matches!(
            verifier.verify_capsule_tar(&symlink_tar, &vk, now),
            Err(KevError::InvalidCapsule(_))
        ));

        // 5. Missing manifest.json
        let no_manifest = build_raw_tar_capsule(&[(
            "shield.template.json",
            b'0',
            artifact_bytes.len() as u64,
            &artifact_bytes,
        )]);
        assert!(matches!(
            verifier.verify_capsule_tar(&no_manifest, &vk, now),
            Err(KevError::InvalidCapsule(_))
        ));

        // 6. Missing declared artifact object
        let no_artifact = build_raw_tar_capsule(&[(
            "manifest.json",
            b'0',
            manifest_bytes.len() as u64,
            &manifest_bytes,
        )]);
        assert!(matches!(
            verifier.verify_capsule_tar(&no_artifact, &vk, now),
            Err(KevError::InvalidCapsule(_))
        ));

        // 7. Invalid JSON manifest
        let bad_json = build_raw_tar_capsule(&[("manifest.json", b'0', 11, b"{bad json!!}")]);
        assert!(matches!(
            verifier.verify_capsule_tar(&bad_json, &vk, now),
            Err(KevError::InvalidCapsule(_))
        ));

        // 8. Oversize tar archive (> BEE_MAX_CAPSULE_BYTES) & spoofed oversize tar entry header
        let huge_buf = vec![0u8; BEE_MAX_CAPSULE_BYTES + 1];
        assert!(matches!(
            verifier.verify_capsule_tar(&huge_buf, &vk, now),
            Err(KevError::InvalidCapsule(_))
        ));
        let spoofed_size_tar = build_raw_tar_capsule(&[(
            "manifest.json",
            b'0',
            (BEE_MAX_CAPSULE_BYTES as u64) + 4096,
            b"{}",
        )]);
        assert!(matches!(
            verifier.verify_capsule_tar(&spoofed_size_tar, &vk, now),
            Err(KevError::InvalidCapsule(_))
        ));

        // 9. Capsule BLAKE3 hash mismatch, wrong pubkey, invalid signature, and expired capsule
        let mut altered_payload = artifact_bytes.clone();
        altered_payload[0] ^= 0x01;
        let bad_hash_tar = build_raw_tar_capsule(&[
            (
                "manifest.json",
                b'0',
                manifest_bytes.len() as u64,
                &manifest_bytes,
            ),
            (
                "shield.template.json",
                b'0',
                altered_payload.len() as u64,
                &altered_payload,
            ),
        ]);
        assert!(matches!(
            verifier.verify_capsule_tar(&bad_hash_tar, &vk, now),
            Err(KevError::ArtifactDigestMismatch { .. })
        ));

        let valid_tar = build_bee_capsule_tar(&manifest, &artifact_bytes).expect("valid tar");
        assert!(matches!(
            verifier.verify_capsule_tar(&valid_tar, &wrong_vk, now),
            Err(KevError::Protocol(ProtocolError::InvalidSignature))
        ));
        assert!(matches!(
            verifier.verify_capsule_tar(&valid_tar, &vk, manifest.expires_at + 1),
            Err(KevError::Protocol(ProtocolError::BeePolicyViolation(_)))
        ));

        // Invalid Ed25519 signature inside capsule tar
        let mut bad_sig_manifest = manifest.clone();
        bad_sig_manifest.predicate_summary.push_str(" tampered");
        let bad_sig_tar =
            build_bee_capsule_tar(&bad_sig_manifest, &artifact_bytes).expect("bad sig tar");
        assert!(matches!(
            verifier.verify_capsule_tar(&bad_sig_tar, &vk, now),
            Err(KevError::Protocol(ProtocolError::InvalidSignature))
        ));

        // Self-aliasing artifact_path == "manifest.json" rejected by builder and verifier
        let mut self_alias = manifest.clone();
        self_alias.artifact_path = "manifest.json".to_owned();
        assert!(matches!(
            build_bee_capsule_tar(&self_alias, &artifact_bytes),
            Err(KevError::InvalidCapsule(_))
        ));

        // NaN policy fields rejected in verify_and_compile
        let mut nan_cpu = manifest.clone();
        nan_cpu.shadow_gate_policy.max_cpu_overhead_pct = f64::NAN;
        assert!(verifier
            .verify_and_compile(&nan_cpu, &artifact_bytes, &vk, now)
            .is_err());

        // 10. ConnectPortIpv4 rejects port 0, and 0.0.0.0/32 does not match arbitrary IPv4
        let port0_spec = BeeStaticTemplateSpec {
            template_version: BEE_TEMPLATE_VERSION_V1.to_owned(),
            is_static_template: true,
            rules: vec![BeeStaticPredicateRule::ConnectPortIpv4 {
                ipv4: None,
                prefix_len: 32,
                port: Some(0),
            }],
        };
        assert!(matches!(
            BeePredicateEvaluator::compile(&manifest, &port0_spec),
            Err(KevError::InvalidPredicate(_))
        ));
        let zero_ip_spec = BeeStaticTemplateSpec {
            template_version: BEE_TEMPLATE_VERSION_V1.to_owned(),
            is_static_template: true,
            rules: vec![BeeStaticPredicateRule::ConnectPortIpv4 {
                ipv4: Some(Ipv4Addr::UNSPECIFIED),
                prefix_len: 32,
                port: None,
            }],
        };
        let eval =
            BeePredicateEvaluator::compile(&manifest, &zero_ip_spec).expect("compile 0.0.0.0/32");
        assert_eq!(
            eval.evaluate(
                &BeeEvaluationInput {
                    addr_family: Some(AF_INET_U8),
                    dst_ipv4: Some(Ipv4Addr::new(10, 0, 0, 1)),
                    ..Default::default()
                },
                now
            ),
            BeeEvalVerdict::Allow
        );
        assert!(eval
            .evaluate(
                &BeeEvaluationInput {
                    addr_family: Some(AF_INET_U8),
                    dst_ipv4: Some(Ipv4Addr::UNSPECIFIED),
                    ..Default::default()
                },
                now
            )
            .is_matched());
    }

    // -------------------------------------------------------------------------
    // Test 31: Shadow Gate 0 Samples, Exact Thresholds, NaN/Negative & Cohorts
    // -------------------------------------------------------------------------
    #[test]
    fn shadow_gate_zero_samples_exact_thresholds_nan_negative_and_cohorts() {
        let sk = signing_key(0x66);
        let vk = sk.verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let mut manifest = build_signed_manifest(&sk, &artifact_bytes, 10);
        manifest.shadow_gate_policy.max_cpu_overhead_pct = 3.5;
        manifest.sign(&sk).expect("resign");
        let now = 1_798_234_900;

        let admitted = BeeAdmissionVerifier::new()
            .verify_and_compile(&manifest, &artifact_bytes, &vk, now)
            .expect("admit");
        let exploits = vec![ExploitSample {
            sample_id: "poc-1".to_owned(),
            is_mutated_variant: false,
            input: BeeEvaluationInput {
                symbol: Some("SSL_do_handshake".to_owned()),
                payload: vec![0x16; 4500],
                ..Default::default()
            },
        }];

        // 1. 0 exploit samples -> Err(ShadowGate)
        assert!(matches!(
            ShadowGateEvaluator::new().evaluate(&admitted, &[], &[], now),
            Err(KevError::ShadowGate(_))
        ));

        // 2. 0 mirrored traffic samples -> rejected (even if min_auth_cohort_samples tampered to 0!)
        let mut zero_min = admitted.clone();
        zero_min.manifest.shadow_gate_policy.min_auth_cohort_samples = 0;
        let v_zero = ShadowGateEvaluator::new()
            .evaluate(&zero_min, &exploits, &[], now)
            .expect("eval 0 traffic");
        assert!(!v_zero.promoted);
        assert!(!v_zero.benign_divergence_pct.is_nan());
        assert!(!v_zero.measured_overhead_pct.is_nan());
        assert!(v_zero.rejection_reasons.iter().any(|r| matches!(
            r,
            ShadowRejectionReason::InsufficientAuthCohortSamples {
                observed: 0,
                required: 1
            }
        )));

        // 3. Exact cohort threshold: 9 auth + 1 whitespace-spiffe (unauth!) -> rejected; 10 auth -> promoted!
        let make_auth = |i: usize, base_us: u64, ovh_us: Option<u64>| ShadowTrafficSample {
            request_id: format!("auth-{i}"),
            cohort: TrafficCohort::authenticated("spiffe://acme.prod/ns/app/sa/gw", None),
            baseline_status_code: 200,
            baseline_latency_us: base_us,
            measured_shield_overhead_us: ovh_us,
            input: BeeEvaluationInput {
                symbol: Some("SSL_do_handshake".to_owned()),
                payload: vec![0x16; 128],
                ..Default::default()
            },
        };
        let mut nine_plus_blank: Vec<ShadowTrafficSample> =
            (0..9).map(|i| make_auth(i, 200, Some(7))).collect();
        nine_plus_blank.push(ShadowTrafficSample {
            request_id: "blank-spiffe".to_owned(),
            cohort: TrafficCohort::authenticated("   ", None),
            baseline_status_code: 200,
            baseline_latency_us: 200,
            measured_shield_overhead_us: Some(0),
            input: BeeEvaluationInput {
                symbol: Some("SSL_do_handshake".to_owned()),
                payload: vec![0x16; 5000], // would match, but blank spiffe is unauthenticated!
                ..Default::default()
            },
        });
        let v9 = ShadowGateEvaluator::new()
            .evaluate(&admitted, &exploits, &nine_plus_blank, now)
            .expect("eval 9");
        assert!(!v9.promoted);
        assert_eq!(v9.auth_cohort_samples, 9);
        assert_eq!(v9.unauthenticated_samples_ignored, 1);

        // Exact 10 samples AND exact IEEE-754 tricky 3.5% overhead (7us / 200us == 3.5%) -> promoted!
        let exact_10: Vec<ShadowTrafficSample> =
            (0..10).map(|i| make_auth(i, 200, Some(7))).collect();
        let v10 = ShadowGateEvaluator::new()
            .evaluate(&admitted, &exploits, &exact_10, now)
            .expect("eval exact 10 @ 3.5%");
        assert!(v10.promoted);
        assert_eq!(v10.measured_overhead_pct, 3.5);

        // 4. NaN, +inf, -inf, and negative overhead overrides -> rejected with OverheadExceeded!
        for bad_ovh in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.1] {
            let v = ShadowGateEvaluator::new()
                .with_cpu_overhead_override(bad_ovh)
                .evaluate(&admitted, &exploits, &exact_10, now)
                .expect("eval bad override");
            assert!(!v.promoted);
            assert!(v
                .rejection_reasons
                .iter()
                .any(|r| matches!(r, ShadowRejectionReason::OverheadExceeded { .. })));
        }

        // 5. NaN / negative manifest policy fields -> Err(ShadowGate) (no NaN.min(5.0) bypass!)
        for bad_cpu in [f64::NAN, f64::INFINITY, -1.0, 0.0] {
            let mut bad = admitted.clone();
            bad.manifest.shadow_gate_policy.max_cpu_overhead_pct = bad_cpu;
            assert!(matches!(
                ShadowGateEvaluator::new().evaluate(&bad, &exploits, &exact_10, now),
                Err(KevError::ShadowGate(_))
            ));
        }
        for bad_div in [f64::NAN, f64::NEG_INFINITY, -0.01] {
            let mut bad = admitted.clone();
            bad.manifest.shadow_gate_policy.max_benign_divergence_pct = bad_div;
            assert!(matches!(
                ShadowGateEvaluator::new().evaluate(&bad, &exploits, &exact_10, now),
                Err(KevError::ShadowGate(_))
            ));
        }

        // 6. Zero baseline latency with explicit non-zero overhead -> OverheadExceeded (not 0.0%!)
        let zero_base_explicit: Vec<ShadowTrafficSample> =
            (0..10).map(|i| make_auth(i, 0, Some(5))).collect();
        let v_z = ShadowGateEvaluator::new()
            .evaluate(&admitted, &exploits, &zero_base_explicit, now)
            .expect("eval zero baseline");
        assert!(!v_z.promoted);
        assert!(v_z
            .rejection_reasons
            .iter()
            .any(|r| matches!(r, ShadowRejectionReason::OverheadExceeded { .. })));
    }

    // -------------------------------------------------------------------------
    // Test 32: Watchdog 0 Observations, Exact == vs > Thresholds & Config Checks
    // -------------------------------------------------------------------------
    #[test]
    fn watchdog_zero_observations_exact_thresholds_and_ieee754_boundary() {
        let bh_sk = signing_key(0x44);
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let manifest = build_signed_manifest(&signing_key(0x66), &artifact_bytes, 50);

        // Config rejects NaN / negative / >100 error rate and 0 latency threshold
        for bad_rate in [f64::NAN, f64::INFINITY, -0.1, 100.1] {
            let mut c = WatchdogConfig::from_manifest("spiffe://acme/node", &manifest, 1);
            c.max_auth_error_rate_pct = bad_rate;
            assert!(matches!(
                AuthCohortWatchdog::new(c, 0),
                Err(KevError::WatchdogConfig(_))
            ));
        }
        let mut zero_lat = WatchdogConfig::from_manifest("spiffe://acme/node", &manifest, 1);
        zero_lat.max_auth_p99_latency_us = 0;
        assert!(matches!(
            AuthCohortWatchdog::new(zero_lat, 0),
            Err(KevError::WatchdogConfig(_))
        ));

        // Watchdog with 0 observations: NO divide-by-zero NaN!
        let mut cfg = WatchdogConfig::from_manifest("spiffe://acme/node", &manifest, 2);
        cfg.window_size = 100;
        cfg.min_auth_samples = 100;
        cfg.max_auth_error_rate_pct = 7.0; // IEEE-754 tricky: (7.0/100.0)*100.0 != 7.0!
        cfg.max_auth_p99_latency_us = 10_000;
        let wd = AuthCohortWatchdog::new(cfg, 1_000).expect("watchdog");

        let zero_snap = wd.health_snapshot();
        assert_eq!(zero_snap.auth_window_samples, 0);
        assert_eq!(zero_snap.auth_error_rate_pct, 0.0);
        assert!(!zero_snap.auth_error_rate_pct.is_nan());
        assert_eq!(zero_snap.auth_p99_latency_us, 0);

        let cohort = TrafficCohort::authenticated("spiffe://acme/ns/app/sa/api", None);
        // 93 OK + 7 errors at exact latency == 10_000 us -> exact 7.0% error rate & exact 10_000 us p99
        // MUST STAY ARMED (== does NOT trip; only strictly > trips!)
        for i in 0..93u64 {
            let v = wd
                .record_observation(
                    &WatchdogObservation {
                        cohort: cohort.clone(),
                        status_code: 200,
                        latency_us: 10_000,
                        blocked_by_shield: false,
                        timestamp_ms: 1_000 + i,
                    },
                    &bh_sk,
                )
                .expect("ok");
            assert_eq!(v, WatchdogVerdict::Armed);
        }
        for i in 0..7u64 {
            let v = wd
                .record_observation(
                    &WatchdogObservation {
                        cohort: cohort.clone(),
                        status_code: 500,
                        latency_us: 10_000,
                        blocked_by_shield: false,
                        timestamp_ms: 2_000 + i,
                    },
                    &bh_sk,
                )
                .expect("err at boundary");
            assert_eq!(v, WatchdogVerdict::Armed);
        }
        let boundary_snap = wd.health_snapshot();
        assert_eq!(boundary_snap.auth_error_rate_pct, 7.0);
        assert_eq!(boundary_snap.auth_p99_latency_us, 10_000);

        // 1 more 500 evicts an OK -> 8.0% > 7.0% -> DETACHES!
        let v_err = wd
            .record_observation(
                &WatchdogObservation {
                    cohort: cohort.clone(),
                    status_code: 500,
                    latency_us: 10_000,
                    blocked_by_shield: false,
                    timestamp_ms: 3_000,
                },
                &bh_sk,
            )
            .expect("8%");
        assert!(matches!(
            v_err,
            WatchdogVerdict::Detached(ref e)
                if e.reason == WatchdogDetachReason::AuthCohortErrorRateExceeded
        ));

        // Rearm and verify exact latency threshold:
        // With n = 100, nearest-rank p99 is index 98 (99th smallest).
        // 99 samples at 10_000 + 1 sample at 10_001 -> p99 == 10_000 (exact boundary stays Armed!).
        // 1 more sample at 10_001 (evicts a 10_000 -> 98 at 10_000, 2 at 10_001) -> p99 == 10_001 > 10_000 -> DETACHES!
        wd.rearm(2, 5_000);
        for i in 0..99u64 {
            assert_eq!(
                wd.record_observation(
                    &WatchdogObservation {
                        cohort: cohort.clone(),
                        status_code: 200,
                        latency_us: 10_000,
                        blocked_by_shield: false,
                        timestamp_ms: 4_000 + i,
                    },
                    &bh_sk,
                )
                .expect("lat ok"),
                WatchdogVerdict::Armed
            );
        }
        assert_eq!(
            wd.record_observation(
                &WatchdogObservation {
                    cohort: cohort.clone(),
                    status_code: 200,
                    latency_us: 10_001,
                    blocked_by_shield: false,
                    timestamp_ms: 5_000,
                },
                &bh_sk,
            )
            .expect("single outlier keeps p99 at 10_000"),
            WatchdogVerdict::Armed
        );
        assert_eq!(wd.health_snapshot().auth_p99_latency_us, 10_000);

        let v_lat = wd
            .record_observation(
                &WatchdogObservation {
                    cohort,
                    status_code: 200,
                    latency_us: 10_001,
                    blocked_by_shield: false,
                    timestamp_ms: 5_001,
                },
                &bh_sk,
            )
            .expect("p99 > max");
        assert!(matches!(
            v_lat,
            WatchdogVerdict::Detached(ref e)
                if e.reason == WatchdogDetachReason::AuthCohortLatencyRegression
                    && e.auth_p99_latency_us == 10_001
        ));
    }

    // -------------------------------------------------------------------------
    // Test 33: Watchdog Rearm After Emergency Detach, Idempotency,
    //          Staleness Wraparound (now < last_hb) & u64::MAX Timestamps
    // -------------------------------------------------------------------------
    #[test]
    fn watchdog_idempotent_emergency_detach_rearm_staleness_wraparound_and_u64_max() {
        let bh_sk = signing_key(0x44);
        let bh_vk = bh_sk.verifying_key();
        let (_spec, artifact_bytes) = build_valid_openssl_spec();
        let manifest = build_signed_manifest(&signing_key(0x66), &artifact_bytes, 50);

        let mut cfg = WatchdogConfig::from_manifest("spiffe://acme/node", &manifest, 4);
        cfg.window_size = 20;
        cfg.min_auth_samples = 1;
        cfg.max_auth_p99_latency_us = 100;
        cfg.max_heartbeat_stale_ns = 1_000;

        let wd = AuthCohortWatchdog::new(cfg, 10_000).expect("watchdog");

        // 1. Repeated emergency_detach() while already detached is strictly idempotent
        let ev1 = wd.emergency_detach(1_000, &bh_sk).expect("first detach");
        let ev2 = wd.emergency_detach(2_000, &bh_sk).expect("second detach");
        let ev3 = wd.emergency_detach(3_000, &bh_sk).expect("third detach");
        assert_eq!(ev1, ev2);
        assert_eq!(ev2, ev3);
        assert_eq!(wd.detach_history().len(), 1);
        assert!(wd.is_disabled());
        assert_eq!(wd.kernel_ctrl_snapshot().active_shield_cnt, 0);
        ev1.verify(&bh_vk).expect("ev1 sig");

        // 2. rearm() after emergency_detach() restores armed state & clamps slots to BEE_SCAN_SLOTS
        wd.rearm(99, 50_000);
        assert!(wd.is_armed());
        assert_eq!(wd.kernel_ctrl_snapshot().global_disable, 0);
        assert_eq!(
            wd.kernel_ctrl_snapshot().active_shield_cnt,
            BEE_SCAN_SLOTS as u32
        );
        // After rearm, a new emergency_detach emits event #2
        let ev_after_rearm = wd
            .emergency_detach(4_000, &bh_sk)
            .expect("post-rearm detach");
        assert_ne!(ev_after_rearm.event_id, ev1.event_id);
        assert_eq!(wd.detach_history().len(), 2);

        // 3. Staleness wraparound (`now_ns < last_heartbeat_ns`): NO underflow panic or false trip!
        wd.rearm(2, 100_000);
        assert!(wd
            .check_heartbeat_staleness(0, 5_000, &bh_sk)
            .expect("now=0 < last=100_000")
            .is_none());
        assert!(wd
            .check_heartbeat_staleness(99_999, 5_000, &bh_sk)
            .expect("now=99_999 < last=100_000")
            .is_none());
        // Exact boundary `now_ns == last + max_stale_ns` stays armed
        assert!(wd
            .check_heartbeat_staleness(101_000, 5_000, &bh_sk)
            .expect("exact stale boundary")
            .is_none());
        assert!(wd.is_armed());

        // 4. u64::MAX timestamps (heartbeat, staleness, detached_at_ms, observation latency)
        wd.heartbeat(u64::MAX);
        assert!(wd
            .check_heartbeat_staleness(u64::MAX, u64::MAX, &bh_sk)
            .expect("u64::MAX == u64::MAX")
            .is_none());
        assert!(wd
            .check_heartbeat_staleness(0, u64::MAX, &bh_sk)
            .expect("0 < u64::MAX")
            .is_none());

        wd.heartbeat(0);
        let stale_max = wd
            .check_heartbeat_staleness(u64::MAX, u64::MAX, &bh_sk)
            .expect("u64::MAX stale check")
            .expect("must detach on u64::MAX staleness");
        assert_eq!(stale_max.detached_at_ms, u64::MAX);
        stale_max.verify(&bh_vk).expect("u64::MAX detach sig valid");

        // Observation with u64::MAX timestamp and u64::MAX latency
        wd.rearm(1, u64::MAX);
        let v_max = wd
            .record_observation(
                &WatchdogObservation {
                    cohort: TrafficCohort::authenticated("spiffe://acme/ns/app/sa/api", None),
                    status_code: 200,
                    latency_us: u64::MAX,
                    blocked_by_shield: false,
                    timestamp_ms: u64::MAX,
                },
                &bh_sk,
            )
            .expect("u64::MAX obs");
        let max_ev = match v_max {
            WatchdogVerdict::Detached(e) => *e,
            other => panic!("expected Detached, got {other:?}"),
        };
        assert_eq!(max_ev.auth_p99_latency_us, u64::MAX);
        assert_eq!(max_ev.detached_at_ms, u64::MAX);
        max_ev
            .verify(&bh_vk)
            .expect("u64::MAX obs detach sig valid");
    }

    // =========================================================================
    // v0.2.0: Proptest Suite (512-case parse_proc_maps fuzzing & round-trip)
    //         + ELF Cache, Parallel Determinism & Dynamic-Only goblin Parity
    // =========================================================================

    fn full_goblin_elf_parse_reference(path: &str, bytes: &[u8]) -> ElfObjectInfo {
        use goblin::elf::header::ET_DYN;
        use goblin::elf::note::NT_GNU_BUILD_ID;
        use goblin::elf::section_header::SHN_UNDEF;
        use goblin::elf::sym::{STB_GLOBAL, STB_WEAK, STT_FILE, STT_SECTION};
        use goblin::elf::Elf;
        use std::collections::BTreeSet;

        const STB_GNU_UNIQUE: u8 = 10;

        let elf = Elf::parse(bytes).expect("reference full Elf::parse");
        let build_id = elf
            .iter_note_headers(bytes)
            .and_then(|notes| {
                notes.flatten().find_map(|note| {
                    (note.n_type == NT_GNU_BUILD_ID
                        && note.name.trim_end_matches('\0') == "GNU"
                        && !note.desc.is_empty())
                    .then(|| hex::encode(note.desc))
                })
            })
            .or_else(|| {
                elf.iter_note_sections(bytes, None).and_then(|notes| {
                    notes.flatten().find_map(|note| {
                        (note.n_type == NT_GNU_BUILD_ID
                            && note.name.trim_end_matches('\0') == "GNU"
                            && !note.desc.is_empty())
                        .then(|| hex::encode(note.desc))
                    })
                })
            });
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
        let fname = Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(path);
        let looks_so = fname.ends_with(".so") || fname.contains(".so.");
        let is_shared_library = soname.is_some() || (elf.header.e_type == ET_DYN && looks_so);
        ElfObjectInfo {
            path: path.to_owned(),
            build_id,
            file_blake3: bulkhead_protocol::blake3_digest_str(bytes),
            soname,
            dt_needed,
            exported_symbols,
            imported_symbols,
            is_shared_library,
            is_64: elf.is_64,
        }
    }

    fn strip_section_headers(elf_bytes: &[u8]) -> Vec<u8> {
        let mut stripped = elf_bytes.to_vec();
        // Zero e_shoff (bytes 40..48), e_shnum (bytes 60..62), e_shstrndx (bytes 62..64).
        stripped[40..48].copy_from_slice(&0u64.to_le_bytes());
        stripped[60..62].copy_from_slice(&0u16.to_le_bytes());
        stripped[62..64].copy_from_slice(&0u16.to_le_bytes());
        stripped
    }

    fn arb_ascii_path_segment() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::collection::vec;
        use proptest::prelude::*;
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789._- ";
        vec(0usize..ALPHABET.len(), 1..14).prop_map(|idxs| {
            let s: String = idxs.into_iter().map(|i| char::from(ALPHABET[i])).collect();
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
                "libfoo.so".to_owned()
            } else {
                trimmed.to_owned()
            }
        })
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 512,
            failure_persistence: None,
            ..proptest::prelude::ProptestConfig::default()
        })]

        #[test]
        fn proptest_parse_proc_maps_never_panics_on_arbitrary_input(
            raw_bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..256),
        ) {
            let input = String::from_utf8_lossy(&raw_bytes);
            let _ = parse_proc_maps(&input);
        }

        #[test]
        fn proptest_parse_proc_maps_structured_valid_roundtrip(
            entries in proptest::collection::vec(
                (
                    0u64..0x0000_7fff_0000_0000u64,
                    0u64..0x0010_0000u64,
                    0u8..16u8,
                    0u64..0x0010_0000u64,
                    0u16..0x0fffu16,
                    0u16..0x0fffu16,
                    0u64..10_000_000u64,
                    0u8..4u8,
                    arb_ascii_path_segment(),
                    proptest::prelude::any::<bool>(),
                ),
                0..8,
            ),
        ) {
            let mut text = String::new();
            let mut expected = Vec::with_capacity(entries.len());
            for (start, delta, perms_bits, offset, maj, min, inode, path_kind, seg, deleted) in entries {
                let r = (perms_bits & 1) != 0;
                let w = (perms_bits & 2) != 0;
                let x = (perms_bits & 4) != 0;
                let shared = (perms_bits & 8) != 0;
                let end = start.saturating_add(delta);
                let perms = format!(
                    "{}{}{}{}",
                    if r { 'r' } else { '-' },
                    if w { 'w' } else { '-' },
                    if x { 'x' } else { '-' },
                    if shared { 's' } else { 'p' },
                );
                let dev = format!("{maj:02x}:{min:02x}");
                let (canonical, is_del, pathname) = match path_kind {
                    0 => (None, false, None),
                    1 => {
                        let p = format!("/usr/lib/{seg}");
                        if deleted {
                            (Some(p.clone()), true, Some(format!("{p} (deleted)")))
                        } else {
                            (Some(p.clone()), false, Some(p))
                        }
                    }
                    2 => (Some("[vdso]".to_owned()), false, Some("[vdso]".to_owned())),
                    _ => {
                        let p = format!("/memfd:{seg}");
                        (Some(p.clone()), true, Some(format!("{p} (deleted)")))
                    }
                };
                if let Some(ref p) = pathname {
                    text.push_str(&format!("{start:x}-{end:x} {perms} {offset:08x} {dev} {inode}   {p}\n"));
                } else {
                    text.push_str(&format!("{start:x}-{end:x} {perms} {offset:08x} {dev} {inode}\n"));
                }
                expected.push((start, end, perms, offset, dev, inode, pathname, canonical, is_del, r && x, path_kind == 1));
            }

            let parsed = parse_proc_maps(&text).expect("structured valid maps must parse");
            proptest::prop_assert_eq!(parsed.len(), expected.len());
            for (reg, (start, end, perms, offset, dev, inode, pathname, canonical, is_del, rx, is_file_path)) in
                parsed.iter().zip(expected.iter())
            {
                proptest::prop_assert_eq!(reg.start_addr, *start);
                proptest::prop_assert_eq!(reg.end_addr, *end);
                proptest::prop_assert_eq!(&reg.perms, perms);
                proptest::prop_assert_eq!(reg.offset, *offset);
                proptest::prop_assert_eq!(&reg.dev, dev);
                proptest::prop_assert_eq!(reg.inode, *inode);
                proptest::prop_assert_eq!(&reg.pathname, pathname);
                proptest::prop_assert_eq!(&reg.canonical_path, canonical);
                proptest::prop_assert_eq!(reg.is_deleted, *is_del);
                proptest::prop_assert_eq!(reg.is_readable_executable(), *rx);
                proptest::prop_assert_eq!(reg.is_file_backed_exec_candidate(), *rx && *is_file_path);
            }
        }
    }

    #[test]
    fn elf_cache_hit_miss_stats_bytes_saved_and_clear_cache() {
        let tmp = TempDir::new().expect("tempdir");
        let proc_root = tmp.path().join("proc");
        let sysroot = tmp.path().join("sysroot");
        fs::create_dir_all(sysroot.join("usr/lib")).expect("mkdir lib");
        fs::create_dir_all(sysroot.join("app")).expect("mkdir app");

        let ssl_bid = hex::decode("4e9a11223344556677889900aabbccddeeff00f1").expect("hex");
        let app_bid = hex::decode("11223344556677889900aabbccddeeff00112233").expect("hex");
        let ssl_elf = build_synthetic_elf64(
            Some(&ssl_bid),
            Some("libssl.so.3"),
            &["libc.so.6"],
            &["SSL_do_handshake"],
            &["malloc"],
        );
        let app_elf = build_synthetic_elf64(
            Some(&app_bid),
            None,
            &["libssl.so.3"],
            &["main"],
            &["SSL_do_handshake"],
        );
        fs::write(sysroot.join("usr/lib/libssl.so.3"), &ssl_elf).expect("write ssl");
        fs::write(sysroot.join("app/svc"), &app_elf).expect("write svc");

        let maps = "\
555555554000-555555560000 r-xp 00001000 fc:01 1001 /app/svc
7f0000100000-7f0000200000 r-xp 00002000 fc:01 1002 /usr/lib/libssl.so.3
";
        for pid in [101u32, 102, 103, 104] {
            let pdir = proc_root.join(pid.to_string());
            fs::create_dir_all(&pdir).expect("mkdir pid");
            fs::write(pdir.join("maps"), maps).expect("write maps");
        }

        let profiler = RamKevProfiler::with_proc_root(&proc_root).with_sysroot(&sysroot);
        let expected_pair_bytes = (ssl_elf.len() + app_elf.len()) as u64;

        // Cold scan across 4 PIDs sharing 2 ELFs: 2 misses, 6 hits (3 extra PIDs * 2 ELFs).
        let cold = profiler.inspect_all_readable_pids_shared().expect("cold");
        assert_eq!(cold.len(), 4);
        let s1 = profiler.cache_stats();
        assert_eq!(s1.misses, 2);
        assert_eq!(s1.hits, 6);
        assert_eq!(s1.cached_entries, 2);
        assert_eq!(s1.bytes_read, expected_pair_bytes);
        assert_eq!(s1.bytes_saved_by_cache, expected_pair_bytes * 3);

        // Warm scan: 0 new misses, +8 hits, +4 * pair_bytes saved!
        let warm = profiler.inspect_all_readable_pids_shared().expect("warm");
        assert_eq!(warm.len(), 4);
        let s2 = profiler.cache_stats();
        assert_eq!(s2.misses, 2);
        assert_eq!(s2.hits, 14);
        assert_eq!(s2.cached_entries, 2);
        assert_eq!(s2.bytes_read, expected_pair_bytes);
        assert_eq!(s2.bytes_saved_by_cache, expected_pair_bytes * 7);

        // clear_cache() empties entries so next scan re-parses as cold misses.
        profiler.clear_cache();
        assert_eq!(profiler.cache_stats().cached_entries, 0);
        let post_clear = profiler.inspect_pid_shared(101).expect("post clear");
        assert_eq!(post_clear.mapped_elfs.len(), 2);
        let s3 = profiler.cache_stats();
        assert_eq!(s3.misses, 4);
        assert_eq!(s3.cached_entries, 2);
    }

    #[test]
    fn elf_cache_invalidates_on_size_mtime_and_inode_change() {
        let tmp = TempDir::new().expect("tempdir");
        let proc_root = tmp.path().join("proc");
        let sysroot = tmp.path().join("sysroot");
        fs::create_dir_all(proc_root.join("200")).expect("mkdir proc");
        fs::create_dir_all(sysroot.join("usr/lib")).expect("mkdir lib");

        let bid_v1 = hex::decode("1111111111111111111111111111111111111111").expect("hex");
        let bid_v2 = hex::decode("2222222222222222222222222222222222222222").expect("hex");
        let bid_v3 = hex::decode("3333333333333333333333333333333333333333").expect("hex");

        let elf_v1 =
            build_synthetic_elf64(Some(&bid_v1), Some("libfoo.so.1"), &[], &["sym_v1"], &[]);
        // Different size (extra exported symbol -> longer file)
        let elf_v2 = build_synthetic_elf64(
            Some(&bid_v2),
            Some("libfoo.so.1"),
            &[],
            &["sym_v1", "sym_v2_extra_length"],
            &[],
        );
        // Same size as v1, replaced via atomic rename (different inode!)
        let elf_v3 =
            build_synthetic_elf64(Some(&bid_v3), Some("libfoo.so.1"), &[], &["sym_v3"], &[]);
        assert_eq!(elf_v1.len(), elf_v3.len());

        let lib_path = sysroot.join("usr/lib/libfoo.so.1");
        fs::write(&lib_path, &elf_v1).expect("write v1");
        fs::write(
            proc_root.join("200/maps"),
            "7f0000100000-7f0000200000 r-xp 00000000 fc:01 500 /usr/lib/libfoo.so.1\n",
        )
        .expect("write maps");

        let profiler = RamKevProfiler::with_proc_root(&proc_root).with_sysroot(&sysroot);

        // 1. Initial parse -> miss
        let s1 = profiler.inspect_pid(200).expect("v1");
        assert_eq!(
            s1.mapped_elfs[0].build_id.as_deref(),
            Some("1111111111111111111111111111111111111111")
        );
        assert_eq!(profiler.cache_stats().misses, 1);

        // 2. Second parse unchanged -> hit
        let _ = profiler.inspect_pid(200).expect("v1 hit");
        assert_eq!(profiler.cache_stats().hits, 1);

        // 3. In-place overwrite with different size -> cache invalidated immediately!
        fs::write(&lib_path, &elf_v2).expect("write v2");
        let s2 = profiler.inspect_pid(200).expect("v2");
        assert_eq!(
            s2.mapped_elfs[0].build_id.as_deref(),
            Some("2222222222222222222222222222222222222222")
        );
        assert!(s2.mapped_elfs[0].exports_symbol("sym_v2_extra_length"));
        assert_eq!(profiler.cache_stats().misses, 2);

        // 4. Atomic package-upgrade rename (same size as v1, new inode) -> cache invalidated!
        let staged = sysroot.join("usr/lib/libfoo.so.1.new");
        fs::write(&staged, &elf_v3).expect("write v3");
        fs::rename(&staged, &lib_path).expect("atomic rename");
        let s3 = profiler.inspect_pid(200).expect("v3");
        assert_eq!(
            s3.mapped_elfs[0].build_id.as_deref(),
            Some("3333333333333333333333333333333333333333")
        );
        assert!(s3.mapped_elfs[0].exports_symbol("sym_v3"));
        assert_eq!(profiler.cache_stats().misses, 3);
    }

    #[test]
    fn elf_cache_bounded_fifo_eviction_respects_max_entries() {
        let tmp = TempDir::new().expect("tempdir");
        let proc_root = tmp.path().join("proc");
        let sysroot = tmp.path().join("sysroot");
        fs::create_dir_all(sysroot.join("usr/lib")).expect("mkdir lib");

        for i in 1u8..=4 {
            let bid = vec![i; 20];
            let so_name = format!("libcap{i}.so");
            let elf =
                build_synthetic_elf64(Some(&bid), Some(&so_name), &[], &[&format!("fn_{i}")], &[]);
            fs::write(sysroot.join(format!("usr/lib/{so_name}")), &elf).expect("write elf");
            let pid_dir = proc_root.join(format!("{}", 300 + u32::from(i)));
            fs::create_dir_all(&pid_dir).expect("mkdir pid");
            fs::write(
                pid_dir.join("maps"),
                format!(
                    "7f0000100000-7f0000200000 r-xp 00000000 fc:01 {} /usr/lib/{so_name}\n",
                    700 + u32::from(i)
                ),
            )
            .expect("write maps");
        }

        // Bound cache strictly to 2 entries (FIFO).
        let profiler = RamKevProfiler::with_proc_root(&proc_root)
            .with_sysroot(&sysroot)
            .with_max_cache_entries(2);

        let all = profiler.inspect_all_readable_pids_shared().expect("scan 4");
        assert_eq!(all.len(), 4);
        let st = profiler.cache_stats();
        assert_eq!(st.misses, 4);
        assert_eq!(st.cached_entries, 2);

        // PIDs 303 & 304 (the newest 2) MUST be cache hits.
        let _ = profiler.inspect_pid_shared(303).expect("303");
        let _ = profiler.inspect_pid_shared(304).expect("304");
        let st_hits = profiler.cache_stats();
        assert_eq!(st_hits.hits, 2);
        assert_eq!(st_hits.misses, 4);

        // PID 301 (oldest, FIFO-evicted) MUST be a cache miss, keeping cached_entries <= 2.
        let _ = profiler.inspect_pid_shared(301).expect("301");
        let st_evict = profiler.cache_stats();
        assert_eq!(st_evict.misses, 5);
        assert_eq!(st_evict.cached_entries, 2);
    }

    #[test]
    fn elf_cache_parallel_scan_equals_sequential_deterministically() {
        let tmp = TempDir::new().expect("tempdir");
        let proc_root = tmp.path().join("proc");
        let sysroot = tmp.path().join("sysroot");
        fs::create_dir_all(sysroot.join("usr/lib")).expect("mkdir lib");
        fs::create_dir_all(sysroot.join("app")).expect("mkdir app");

        // Write 6 distinct ELFs + 2 non-ELF executable scripts to exercise parallel worker pool & skips.
        for i in 1u8..=6 {
            let bid = vec![0xA0 + i; 20];
            let so_name = format!("libpar{i}.so");
            let elf = build_synthetic_elf64(
                Some(&bid),
                Some(&so_name),
                &[],
                &[&format!("par_export_{i}")],
                &[&format!("par_import_{i}")],
            );
            fs::write(sysroot.join(format!("usr/lib/{so_name}")), &elf).expect("write elf");
        }
        fs::write(sysroot.join("app/helper.sh"), b"#!/bin/sh\necho hi\n").expect("write script");

        for pid in 401u32..=412 {
            let pdir = proc_root.join(pid.to_string());
            fs::create_dir_all(&pdir).expect("mkdir pid");
            let idx1 = ((pid - 401) % 6) + 1;
            let idx2 = ((pid - 401 + 2) % 6) + 1;
            let maps = format!(
                "555555554000-555555560000 r-xp 00000000 fc:01 10 /usr/lib/libpar{idx1}.so\n\
                 7f0000100000-7f0000200000 r-xp 00000000 fc:01 11 /usr/lib/libpar{idx2}.so\n\
                 7f0000300000-7f0000301000 r-xp 00000000 fc:01 12 /app/helper.sh\n"
            );
            fs::write(pdir.join("maps"), maps).expect("write maps");
        }

        let par_profiler = RamKevProfiler::with_proc_root(&proc_root).with_sysroot(&sysroot);
        let seq_profiler = RamKevProfiler::with_proc_root(&proc_root).with_sysroot(&sysroot);

        let parallel_snaps = par_profiler
            .inspect_all_readable_pids()
            .expect("parallel scan");
        let sequential_snaps: Vec<ProcessRamSnapshot> = (401u32..=412)
            .map(|pid| seq_profiler.inspect_pid(pid).expect("seq pid"))
            .collect();

        assert_eq!(parallel_snaps, sequential_snaps);
        assert_eq!(par_profiler.cache_stats().misses, 6);
        assert_eq!(par_profiler.cache_stats().hits, 18); // 12 PIDs * 2 ELFs = 24 refs -> 6 misses + 18 hits

        // Verify shared-snapshot parallel scan produces identical ElfObjectInfos & report.
        let shared_profiler = RamKevProfiler::with_proc_root(&proc_root).with_sysroot(&sysroot);
        let shared_snaps = shared_profiler
            .inspect_all_readable_pids_shared()
            .expect("shared parallel");
        assert_eq!(shared_snaps.len(), sequential_snaps.len());
        for (sh, sq) in shared_snaps.iter().zip(sequential_snaps.iter()) {
            assert_eq!(sh.pid, sq.pid);
            assert_eq!(sh.skipped_exec_paths, sq.skipped_exec_paths);
            let deref_elfs: Vec<ElfObjectInfo> =
                sh.mapped_elfs.iter().map(|a| (**a).clone()).collect();
            assert_eq!(deref_elfs, sq.mapped_elfs);
        }
    }

    #[test]
    fn elf_cache_clone_shares_state_across_profiler_handles() {
        let tmp = TempDir::new().expect("tempdir");
        let proc_root = tmp.path().join("proc");
        let sysroot = tmp.path().join("sysroot");
        fs::create_dir_all(proc_root.join("501")).expect("mkdir proc");
        fs::create_dir_all(sysroot.join("usr/lib")).expect("mkdir lib");

        let bid = hex::decode("5566778899aabbccddeeff001122334455667788").expect("hex");
        let elf = build_synthetic_elf64(Some(&bid), Some("libshared.so"), &[], &["api"], &[]);
        fs::write(sysroot.join("usr/lib/libshared.so"), &elf).expect("write");
        fs::write(
            proc_root.join("501/maps"),
            "7f0000100000-7f0000200000 r-xp 00000000 fc:01 1 /usr/lib/libshared.so\n",
        )
        .expect("write maps");

        let handle_a = RamKevProfiler::with_proc_root(&proc_root).with_sysroot(&sysroot);
        let handle_b = handle_a.clone();

        let snap_a = handle_a.inspect_pid_shared(501).expect("a");
        assert_eq!(handle_a.cache_stats().misses, 1);
        assert_eq!(handle_b.cache_stats().misses, 1);

        let snap_b = handle_b.inspect_pid_shared(501).expect("b");
        assert_eq!(handle_a.cache_stats().hits, 1);
        assert_eq!(handle_b.cache_stats().hits, 1);
        assert!(std::sync::Arc::ptr_eq(
            &snap_a.mapped_elfs[0],
            &snap_b.mapped_elfs[0]
        ));
    }

    #[test]
    fn dynamic_only_goblin_parser_matches_full_elf_parse_on_live_and_synthetic_binaries() {
        // 1. Live `/proc/self/exe` (real Rust x86_64 ELF binary with rich .symtab/.rela/.debug)
        let self_bytes = fs::read("/proc/self/exe").expect("read /proc/self/exe");
        let fast_self =
            inspect_elf_bytes("/proc/self/exe", &self_bytes).expect("fast parse /proc/self/exe");
        let ref_self = full_goblin_elf_parse_reference("/proc/self/exe", &self_bytes);
        assert_eq!(fast_self, ref_self);

        // 2. Live host `libc.so.6` (discovered directly from `/proc/self/maps`)
        let maps = fs::read_to_string("/proc/self/maps").expect("read /proc/self/maps");
        let regions = parse_proc_maps(&maps).expect("parse maps");
        let libc_path = regions
            .iter()
            .filter(|r| r.is_file_backed_exec_candidate())
            .filter_map(|r| r.canonical_path.as_deref())
            .find(|p| {
                Path::new(p)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("libc.so"))
            })
            .expect("expected live mapped libc.so in /proc/self/maps");
        let libc_bytes = fs::read(libc_path).expect("read host libc.so");
        let fast_libc = inspect_elf_bytes(libc_path, &libc_bytes).expect("fast parse libc.so");
        let ref_libc = full_goblin_elf_parse_reference(libc_path, &libc_bytes);
        assert_eq!(fast_libc, ref_libc);

        // 3. Synthetic ELF64 (both normal AND stripped of all section headers `e_shnum == 0`)
        let bid = hex::decode("fedcba9876543210fedcba9876543210fedcba98").expect("hex");
        let synth = build_synthetic_elf64(
            Some(&bid),
            Some("libcrypto.so.3"),
            &["libc.so.6", "libz.so.1"],
            &["EVP_EncryptInit", "RSA_verify"],
            &["malloc", "free"],
        );
        assert_eq!(
            inspect_elf_bytes("/usr/lib/libcrypto.so.3", &synth).expect("fast synth"),
            full_goblin_elf_parse_reference("/usr/lib/libcrypto.so.3", &synth)
        );

        let stripped_synth = strip_section_headers(&synth);
        assert_eq!(
            inspect_elf_bytes("/usr/lib/libcrypto.so.3", &stripped_synth)
                .expect("fast stripped synth"),
            full_goblin_elf_parse_reference("/usr/lib/libcrypto.so.3", &stripped_synth)
        );
    }

    #[test]
    fn shared_process_ram_snapshot_api_and_serde_roundtrip() {
        let profiler = RamKevProfiler::new();
        let shared_self = profiler
            .inspect_self_shared()
            .expect("inspect_self_shared on live Linux");
        assert!(shared_self.pid > 0);
        assert!(!shared_self.mapped_elfs.is_empty());
        assert!(!shared_self.all_imported_symbols().is_empty());
        assert!(!shared_self.all_exported_symbols().is_empty());

        // Serde JSON round-trip for SharedProcessRamSnapshot, ElfCacheKey, ElfCacheStats
        let snap_json = serde_json::to_string(&shared_self).expect("serialize shared snap");
        let snap_rt: SharedProcessRamSnapshot =
            serde_json::from_str(&snap_json).expect("deserialize shared snap");
        assert_eq!(snap_rt, shared_self);

        let key = ElfCacheKey {
            dev: 2049,
            ino: 987_654,
            size: 1_048_576,
            mtime_sec: 1_798_234_800,
            mtime_nsec: 123_456_789,
        };
        let key_rt: ElfCacheKey =
            serde_json::from_str(&serde_json::to_string(&key).expect("ser key")).expect("de key");
        assert_eq!(key_rt, key);

        let stats = profiler.cache_stats();
        let stats_rt: ElfCacheStats =
            serde_json::from_str(&serde_json::to_string(&stats).expect("ser stats"))
                .expect("de stats");
        assert_eq!(stats_rt, stats);
    }

    #[test]
    fn evaluate_reachability_shared_and_owned_multi_advisory_parity() {
        let tmp = TempDir::new().expect("tempdir");
        let proc_root = tmp.path().join("proc");
        let sysroot = tmp.path().join("sysroot");
        fs::create_dir_all(sysroot.join("app")).expect("mkdir app");
        fs::create_dir_all(sysroot.join("usr/lib")).expect("mkdir lib");

        let app_bid = hex::decode("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").expect("hex");
        let ssl_bid = hex::decode("4e9a11223344556677889900aabbccddeeff00f1").expect("hex");
        let z_bid = hex::decode("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").expect("hex");

        let app_elf = build_synthetic_elf64(
            Some(&app_bid),
            None,
            &["libssl.so.3", "libz.so.1"],
            &["main"],
            &["SSL_do_handshake", "inflate"],
        );
        let ssl_elf = build_synthetic_elf64(
            Some(&ssl_bid),
            Some("libssl.so.3"),
            &[],
            &["SSL_do_handshake", "SSL_unused_fn"],
            &[],
        );
        let z_elf = build_synthetic_elf64(
            Some(&z_bid),
            Some("libz.so.1"),
            &[],
            &["inflate", "deflate_unused"],
            &[],
        );
        fs::write(sysroot.join("app/server"), &app_elf).expect("write app");
        fs::write(sysroot.join("usr/lib/libssl.so.3"), &ssl_elf).expect("write ssl");
        fs::write(sysroot.join("usr/lib/libz.so.1"), &z_elf).expect("write z");

        for pid in [601u32, 602, 603] {
            let pdir = proc_root.join(pid.to_string());
            fs::create_dir_all(&pdir).expect("mkdir pid");
            fs::write(
                pdir.join("maps"),
                "555555554000-555555560000 r-xp 00000000 fc:01 1 /app/server\n\
                 7f0000100000-7f0000200000 r-xp 00000000 fc:01 2 /usr/lib/libssl.so.3\n\
                 7f0000300000-7f0000400000 r-xp 00000000 fc:01 3 /usr/lib/libz.so.1\n",
            )
            .expect("write maps");
        }

        let mut catalog = KevCatalog::new();
        catalog.add_advisory(KevAdvisory {
            cve_id: "CVE-2026-10001".to_owned(),
            kev_catalog_entry: true,
            purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
            library_patterns: vec!["libssl.so".to_owned()],
            vulnerable_symbols: vec!["SSL_do_handshake".to_owned()],
            affected_build_ids: Vec::new(),
        });
        catalog.add_advisory(KevAdvisory {
            cve_id: "CVE-2026-10002".to_owned(),
            kev_catalog_entry: true,
            purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
            library_patterns: vec!["libssl.so".to_owned()],
            vulnerable_symbols: vec!["SSL_unused_fn".to_owned()],
            affected_build_ids: Vec::new(),
        });
        catalog.add_advisory(KevAdvisory {
            cve_id: "CVE-2026-10003".to_owned(),
            kev_catalog_entry: true,
            purl: "pkg:deb/debian/zlib@1.3".to_owned(),
            library_patterns: vec!["libz.so".to_owned()],
            vulnerable_symbols: vec!["inflate".to_owned()],
            affected_build_ids: Vec::new(),
        });
        for i in 4..=20 {
            catalog.add_advisory(KevAdvisory {
                cve_id: format!("CVE-2026-100{i:02}"),
                kev_catalog_entry: false,
                purl: format!("pkg:deb/debian/ghost{i}@1.0"),
                library_patterns: vec![format!("libghost{i}.so")],
                vulnerable_symbols: vec!["unused".to_owned()],
                affected_build_ids: Vec::new(),
            });
        }

        let profiler = RamKevProfiler::with_proc_root(&proc_root).with_sysroot(&sysroot);
        let owned = profiler.inspect_all_readable_pids().expect("owned");
        let shared = profiler.inspect_all_readable_pids_shared().expect("shared");

        let r_owned = profiler.evaluate_reachability(&owned, &catalog, None);
        let r_shared = profiler.evaluate_reachability_shared(&shared, &catalog, None);
        assert_eq!(r_owned, r_shared);
        assert_eq!(r_shared.reachable_in_ram_count, 2);
        assert_eq!(r_shared.loaded_symbol_unused_count, 1);
        assert_eq!(r_shared.on_disk_not_mapped_count, 17);
    }
}
