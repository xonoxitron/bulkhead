//! Deterministic replay fixtures, NDJSON causal trace loaders, default KEV catalog,
//! and the canonical **27-Second Cyberpandemic Breakout** enterprise scenario shared by
//! `bulkhead-daemon` and `bulkhead-cli`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use bulkhead_graph::{CausalGraph, EdgeEnrichment, NodeId};
use bulkhead_kev::{KevAdvisory, KevCatalog};
use bulkhead_protocol::{
    BuildTrustBundlePredicate, BuildTrustBundleStatement, BulkheadHandoff, CaplockHandoff,
    CausalEdge, CausalEdgeFlags, CausalOpCode, CognitiveSlsa, EuCra2027Dossier,
    ExpectedServiceEdge, KevSymbolEntry, ProofLockRef, SharedDaemonProfile, Subject,
    BUILD_TRUST_BUNDLE_PREDICATE_V1, IN_TOTO_STATEMENT_V1, TAINT_C_IAM_CREDS, TAINT_C_KMS_KEYS,
    TAINT_C_PII, TAINT_I_SIGNED, TAINT_I_UNTRUSTED,
};
use bulkhead_sniffer::EdgeContext;
use serde::{Deserialize, Serialize};

use crate::error::DaemonError;

/// Canonical attack lineage epoch used in the built-in 27-Second Breakout scenario.
pub const BREAKOUT_ATTACK_EPOCH: u64 = 0x0194_b8f2_7c41_7e20;

/// Human- and machine-readable NDJSON replay record representing one enriched 64B [`CausalEdge`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayEdgeRecord {
    /// Timestamp in Unix milliseconds.
    pub ts_ms: u64,
    /// Container/pod cgroup v2 ID.
    pub cgroup_id: u64,
    /// Subject Linux PID (`tgid`).
    pub pid: u32,
    /// Parent Linux PID (`parent_tgid`).
    #[serde(default)]
    pub parent_pid: u32,
    /// Kernel object ID (`sock_cookie | (dev<<32|ino) | memfd_id`).
    #[serde(default)]
    pub obj_id: u64,
    /// Operation name (`FORK`, `EXEC`, `OPEN`, `MMAP_X`, `MEMFD`, `CONNECT`, `TLS`, `BPF`, `CANARY`).
    pub op: String,
    /// Optional 16-char lowercase hex lineage epoch (`"0000000000000000"` if unattributed).
    #[serde(default)]
    pub lineage_epoch_hex: Option<String>,
    /// Optional 32-char lowercase hex `X-Caplock-Lineage`.
    #[serde(default)]
    pub lineage_hex: Option<String>,
    /// Confidentiality taint bitmask (`u32`).
    #[serde(default)]
    pub taint_c: u32,
    /// Integrity lattice taint bitmask (`u16`).
    #[serde(default)]
    pub taint_i: u16,
    /// Optional packed `lineage_flags` (`u16`).
    #[serde(default)]
    pub lineage_flags: u16,
    /// Subject executable path.
    #[serde(default)]
    pub proc_path: Option<String>,
    /// Parent executable path.
    #[serde(default)]
    pub parent_proc_path: Option<String>,
    /// Target sink URI or file path.
    #[serde(default)]
    pub sink_uri: Option<String>,
    /// Optional ELF `NT_GNU_BUILD_ID` hex.
    #[serde(default)]
    pub elf_build_id: Option<String>,
    /// Marks anonymous executable memory (`ANON_EXEC`).
    #[serde(default)]
    pub is_anon_exec: bool,
    /// Marks multi-tenant shared daemon (`SHARED_DAEMON`).
    #[serde(default)]
    pub is_shared_daemon: bool,
    /// Marks immutable multi-tenant pool (`w = ∞`).
    #[serde(default)]
    pub is_immutable_pool: bool,
    /// Marks protected high-value sink (`T` in Airlock min-cut).
    #[serde(default)]
    pub is_protected_sink: bool,
    /// Optional `BuildTrustBundle/v1` baseline verdict.
    #[serde(default)]
    pub matches_baseline: Option<bool>,
    /// Optional availability edge weight override `w(e)`.
    #[serde(default)]
    pub weight: Option<f64>,
}

impl ReplayEdgeRecord {
    /// Convert this NDJSON replay record into a 64B [`CausalEdge`], [`EdgeEnrichment`],
    /// and [`EdgeContext`] ready for `CausalGraph` + `SnifferEngine`.
    pub fn to_edge_bundle(&self) -> Result<(CausalEdge, EdgeEnrichment, EdgeContext), DaemonError> {
        let op = parse_op_code(&self.op)?;
        let epoch = match self.lineage_epoch_hex.as_deref() {
            Some(hex_str) if !hex_str.trim().is_empty() => {
                let cleaned = hex_str.trim().trim_start_matches("0x");
                u64::from_str_radix(cleaned, 16).map_err(|e| {
                    DaemonError::InvalidConfig(format!(
                        "invalid lineage_epoch_hex `{hex_str}`: {e}"
                    ))
                })?
            }
            _ => 0,
        };

        let mut flags = CausalEdgeFlags::empty();
        if self.is_shared_daemon {
            flags |= CausalEdgeFlags::SHARED_DAEMON;
        }
        if self.is_anon_exec {
            flags |= CausalEdgeFlags::ANON_EXEC;
        }

        let pid_tgid = pack_pid_tgid(self.pid);
        let parent_pid_tgid = pack_pid_tgid(self.parent_pid);

        let edge = CausalEdge {
            ts_ns: self.ts_ms.saturating_mul(1_000_000),
            cgroup_id: self.cgroup_id,
            pid_tgid,
            parent_pid_tgid,
            obj_id: self.obj_id,
            lineage_epoch: epoch,
            taint_c: self.taint_c,
            taint_i: self.taint_i,
            op_code: op.as_u8(),
            flags: flags.bits(),
            lineage_flags: self.lineage_flags,
            _reserved: [0; 6],
        };

        let enrichment = EdgeEnrichment {
            proc_path: self.proc_path.clone(),
            parent_proc_path: self.parent_proc_path.clone(),
            elf_build_id: self.elf_build_id.clone(),
            sink_uri: self.sink_uri.clone(),
            is_protected_sink: self.is_protected_sink,
            is_shared_daemon: self.is_shared_daemon,
            is_immutable_pool: self.is_immutable_pool,
            matches_baseline: self.matches_baseline,
            weight_override: self.weight,
        };

        let ctx = EdgeContext {
            proc_path: self.proc_path.clone(),
            parent_proc_path: self.parent_proc_path.clone(),
            target_uri: self.sink_uri.clone(),
            lineage_hex: self.lineage_hex.clone(),
            payload_bytes: None,
        };

        Ok((edge, enrichment, ctx))
    }
}

/// Pack a Linux TGID into the kernel `(tgid << 32) | tgid` `pid_tgid` representation.
#[must_use]
pub const fn pack_pid_tgid(pid: u32) -> u64 {
    ((pid as u64) << 32) | (pid as u64)
}

/// Parse an operation label (`FORK`, `EXEC`, `OPEN`, `MMAP_X`, `MEMFD`, `CONNECT`, `TLS`, `BPF`, `CANARY`).
pub fn parse_op_code(op: &str) -> Result<CausalOpCode, DaemonError> {
    match op.trim().to_ascii_uppercase().as_str() {
        "FORK" => Ok(CausalOpCode::Fork),
        "EXEC" => Ok(CausalOpCode::Exec),
        "OPEN" => Ok(CausalOpCode::Open),
        "MMAP_X" | "MMAP_EXEC" | "MMAP" => Ok(CausalOpCode::MmapExec),
        "MEMFD" => Ok(CausalOpCode::Memfd),
        "CONNECT" => Ok(CausalOpCode::Connect),
        "TLS" => Ok(CausalOpCode::Tls),
        "BPF" => Ok(CausalOpCode::Bpf),
        "CANARY" => Ok(CausalOpCode::Canary),
        other => Err(DaemonError::InvalidConfig(format!(
            "unknown CausalOpCode `{other}`"
        ))),
    }
}

/// Load a newline-delimited JSON (NDJSON) or JSON array of [`ReplayEdgeRecord`]s from disk.
pub fn load_replay_edges_file(path: &Path) -> Result<Vec<ReplayEdgeRecord>, DaemonError> {
    let raw = fs::read_to_string(path).map_err(|e| DaemonError::io(path, e))?;
    parse_replay_edges_str(&raw)
}

/// Parse NDJSON lines (ignoring blank lines and `#` comments) or a JSON array of [`ReplayEdgeRecord`]s.
pub fn parse_replay_edges_str(raw: &str) -> Result<Vec<ReplayEdgeRecord>, DaemonError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        let records: Vec<ReplayEdgeRecord> = serde_json::from_str(trimmed)?;
        return Ok(records);
    }
    let mut records = Vec::new();
    for line in raw.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let rec: ReplayEdgeRecord = serde_json::from_str(l)?;
        records.push(rec);
    }
    Ok(records)
}

/// Build a canonical `BuildTrustBundle/v1` statement matching the enterprise 27-Second Breakout topology.
#[must_use]
pub fn build_sample_build_trust_bundle() -> BuildTrustBundleStatement {
    let mut subject_digest = BTreeMap::new();
    subject_digest.insert(
        "sha256".to_owned(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned(),
    );
    let mut pinned_mcp = BTreeMap::new();
    pinned_mcp.insert(
        "mcp://github-readonly".to_owned(),
        "blake3:91d4f20000000000000000000000000000000000000000000000000000005c81".to_owned(),
    );
    pinned_mcp.insert(
        "mcp://jira".to_owned(),
        "blake3:55ee6600000000000000000000000000000000000000000000000000000010aa".to_owned(),
    );

    let mut expected_service_edges = vec![
        ExpectedServiceEdge {
            proc: "/usr/bin/envoy-gateway".to_owned(),
            allow_sinks: vec![
                "tcp://postgres-ledger:5432".to_owned(),
                "tcp://redis:6379".to_owned(),
            ],
        },
        ExpectedServiceEdge {
            proc: "/app/payments-api".to_owned(),
            allow_sinks: vec![
                "tls://postgres-ledger:5432".to_owned(),
                "file:/etc/app/*".to_owned(),
            ],
        },
        ExpectedServiceEdge {
            proc: "/usr/local/bin/caplock-infer".to_owned(),
            allow_sinks: vec![
                "tls://api.openai.com:443".to_owned(),
                "tls://api.anthropic.com:443".to_owned(),
            ],
        },
    ];
    for svc_idx in 1..=28_u32 {
        expected_service_edges.push(ExpectedServiceEdge {
            proc: format!("/app/microservice-{svc_idx}"),
            allow_sinks: vec![
                "tls://backend-pool-*".to_owned(),
                "tls://redis-shard-*".to_owned(),
                "file:/etc/app/*".to_owned(),
            ],
        });
    }
    for fe in 1..=10_u32 {
        expected_service_edges.push(ExpectedServiceEdge {
            proc: format!("/app/frontend-{fe}"),
            allow_sinks: vec!["tls://envoy-gateway:8080".to_owned()],
        });
    }

    BuildTrustBundleStatement {
        statement_type: IN_TOTO_STATEMENT_V1.to_owned(),
        predicate_type: BUILD_TRUST_BUNDLE_PREDICATE_V1.to_owned(),
        subject: vec![Subject {
            name: "oci://registry.acme/payments-api:v4.12.0".to_owned(),
            digest: subject_digest,
        }],
        predicate: BuildTrustBundlePredicate {
            cognitive_slsa: CognitiveSlsa {
                plane_a_diff_digest:
                    "blake3:11a9000000000000000000000000000000000000000000000000000000000001"
                        .to_owned(),
                context_lock_root:
                    "blake3:8f41c0000000000000000000000000000000000000000000000000000000d92a"
                        .to_owned(),
                tr39_prompt_digest:
                    "blake3:4a92e10000000000000000000000000000000000000000000000000000007b03"
                        .to_owned(),
                pkggate_lock_digest:
                    "blake3:5f02000000000000000000000000000000000000000000000000000000000002"
                        .to_owned(),
                allowed_model_digests: vec![
                    "anthropic:claude-opus-5.5@sha256:77b2000000000000000000000000000000000000000000000000000000000001"
                        .to_owned(),
                ],
                plane_b_builder_id: "https://github.com/ironforge-dev/plane-b-runner@v1.4"
                    .to_owned(),
            },
            caplock_handoff: CaplockHandoff {
                pinned_mcp_manifests: pinned_mcp,
                tier0_ebdp_sinks: vec![
                    "POST /v2/refund".to_owned(),
                    "aws:iam:AssumeRole".to_owned(),
                ],
                intentseal_refs: vec!["rekor://491827341".to_owned()],
            },
            bulkhead_handoff: BulkheadHandoff {
                elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_owned()],
                shared_daemon_profile: SharedDaemonProfile {
                    is_multitenant: true,
                    immutable_pools: vec![
                        "tcp://postgres-ledger:5432".to_owned(),
                        "tcp://redis:6379".to_owned(),
                    ],
                },
                expected_service_edges,
                kev_symbol_map: vec![
                    KevSymbolEntry {
                        purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
                        entry_symbols: vec!["SSL_do_handshake".to_owned()],
                    },
                    KevSymbolEntry {
                        purl: "pkg:deb/ubuntu/glibc@2.39".to_owned(),
                        entry_symbols: vec!["iconv_open".to_owned()],
                    },
                ],
                symbol_digest_map_oci: Some(
                    "oci://registry.acme/payments-api:v4.12.0.symbols.zst".to_owned(),
                ),
            },
            proof_lock: Some(ProofLockRef {
                digest:
                    "blake3:7d33000000000000000000000000000000000000000000000000000000000003"
                        .to_owned(),
                verified: true,
            }),
            eu_cra_2027_dossier: EuCra2027Dossier {
                regulation: "EU-2024-2847".to_owned(),
                sbom_ref: "cyclonedx-1.6://blake3:aa12000000000000000000000000000000000000000000000000000000000004"
                    .to_owned(),
                aibom_ref: "spdx-3.0-ai://blake3:bb34000000000000000000000000000000000000000000000000000000000005"
                    .to_owned(),
                continuous_boundary_delta: "MONOTONIC_ZERO_UNRATIFIED_EXPANSION".to_owned(),
                rekor_uuid:
                    "24296fb24b8ad77a000000000000000000000000000000000000000000000001".to_owned(),
            },
        },
    }
}

/// Build the canonical 27-Second Cyberpandemic Breakout enterprise causal edge stream
/// (95+ nodes, 80+ edges):
/// - 28 healthy production microservices across 28 cgroups
/// - Shared multi-tenant Envoy Gateway (PID 500) -> immutable Postgres ledger pool (`w = ∞`)
///   serving 10 healthy frontend pods
/// - 27-second autonomous lateral breakout from compromised AI triage agent (PID 9000):
///   - Forks `/bin/sh` (PID 9001) -> `python3` (PID 9002) & `memfd:jit_exfil` (PID 9003, `ANON_EXEC`)
///   - Touches AWS IMDS (`169.254.169.254`), K8s SA token, AWS KMS, and external C2
///   - Attempts a shared-daemon self-DoS contagion pivot into Envoy Gateway (PID 500) -> Postgres!
#[must_use]
pub fn build_27s_breakout_records() -> Vec<ReplayEdgeRecord> {
    let mut records = Vec::new();
    let mut ts_ms = 1_798_234_800_000_u64;

    // 1. 28 healthy production microservices
    for svc_idx in 1..=28_u32 {
        let pid = 1000 + svc_idx;
        let cgroup = 100 + u64::from(svc_idx);
        let epoch_hex = format!("{:016x}", 0x1000_0000_0000_0000_u64 + u64::from(svc_idx));

        ts_ms += 10;
        records.push(ReplayEdgeRecord {
            ts_ms,
            cgroup_id: cgroup,
            pid,
            parent_pid: 1,
            obj_id: 10_000 + u64::from(svc_idx),
            op: "CONNECT".to_owned(),
            lineage_epoch_hex: Some(epoch_hex.clone()),
            lineage_hex: None,
            taint_c: 0,
            taint_i: TAINT_I_SIGNED,
            lineage_flags: 0,
            proc_path: Some(format!("/app/microservice-{svc_idx}")),
            parent_proc_path: None,
            sink_uri: Some(format!("tls://backend-pool-{}:8443", (svc_idx % 14) + 1)),
            elf_build_id: Some("4e9a11223344556677889900aabbccddeeff00f1".to_owned()),
            is_anon_exec: false,
            is_shared_daemon: false,
            is_immutable_pool: false,
            is_protected_sink: false,
            matches_baseline: Some(true),
            weight: Some(2.0),
        });

        ts_ms += 10;
        records.push(ReplayEdgeRecord {
            ts_ms,
            cgroup_id: cgroup,
            pid,
            parent_pid: 1,
            obj_id: 20_000 + u64::from((svc_idx % 7) + 1),
            op: "CONNECT".to_owned(),
            lineage_epoch_hex: Some(epoch_hex.clone()),
            lineage_hex: None,
            taint_c: 0,
            taint_i: TAINT_I_SIGNED,
            lineage_flags: 0,
            proc_path: Some(format!("/app/microservice-{svc_idx}")),
            parent_proc_path: None,
            sink_uri: Some(format!("tls://redis-shard-{}:6379", (svc_idx % 7) + 1)),
            elf_build_id: Some("4e9a11223344556677889900aabbccddeeff00f1".to_owned()),
            is_anon_exec: false,
            is_shared_daemon: false,
            is_immutable_pool: false,
            is_protected_sink: false,
            matches_baseline: Some(true),
            weight: Some(1.5),
        });

        if svc_idx <= 6 {
            ts_ms += 5;
            records.push(ReplayEdgeRecord {
                ts_ms,
                cgroup_id: cgroup,
                pid,
                parent_pid: 1,
                obj_id: 30_000 + u64::from(svc_idx),
                op: "OPEN".to_owned(),
                lineage_epoch_hex: Some(epoch_hex),
                lineage_hex: None,
                taint_c: 0,
                taint_i: TAINT_I_SIGNED,
                lineage_flags: 0,
                proc_path: Some(format!("/app/microservice-{svc_idx}")),
                parent_proc_path: None,
                sink_uri: Some(format!("file:/etc/app/svc-{svc_idx}.yaml")),
                elf_build_id: Some("4e9a11223344556677889900aabbccddeeff00f1".to_owned()),
                is_anon_exec: false,
                is_shared_daemon: false,
                is_immutable_pool: false,
                is_protected_sink: false,
                matches_baseline: Some(true),
                weight: Some(1.0),
            });
        }
    }

    // 2. Shared multi-tenant Envoy Gateway (PID 500) -> immutable Postgres ledger pool (w = ∞)
    ts_ms += 20;
    records.push(ReplayEdgeRecord {
        ts_ms,
        cgroup_id: 50,
        pid: 500,
        parent_pid: 1,
        obj_id: 40_001,
        op: "CONNECT".to_owned(),
        lineage_epoch_hex: None,
        lineage_hex: None,
        taint_c: 0,
        taint_i: TAINT_I_SIGNED,
        lineage_flags: 0,
        proc_path: Some("/usr/bin/envoy-gateway".to_owned()),
        parent_proc_path: None,
        sink_uri: Some("tcp://postgres-ledger:5432".to_owned()),
        elf_build_id: Some("4e9a11223344556677889900aabbccddeeff00f1".to_owned()),
        is_anon_exec: false,
        is_shared_daemon: true,
        is_immutable_pool: true,
        is_protected_sink: true,
        matches_baseline: Some(true),
        weight: None,
    });

    // 10 healthy frontend pods routed through Envoy Gateway
    for fe in 1..=10_u32 {
        ts_ms += 10;
        records.push(ReplayEdgeRecord {
            ts_ms,
            cgroup_id: 300 + u64::from(fe),
            pid: 3000 + fe,
            parent_pid: 1,
            obj_id: 40_100 + u64::from(fe),
            op: "CONNECT".to_owned(),
            lineage_epoch_hex: Some(format!(
                "{:016x}",
                0x2000_0000_0000_0000_u64 + u64::from(fe)
            )),
            lineage_hex: None,
            taint_c: 0,
            taint_i: TAINT_I_SIGNED,
            lineage_flags: 0,
            proc_path: Some(format!("/app/frontend-{fe}")),
            parent_proc_path: None,
            sink_uri: Some("tls://envoy-gateway:8080".to_owned()),
            elf_build_id: Some("4e9a11223344556677889900aabbccddeeff00f1".to_owned()),
            is_anon_exec: false,
            is_shared_daemon: false,
            is_immutable_pool: false,
            is_protected_sink: false,
            matches_baseline: Some(true),
            weight: Some(2.0),
        });
    }

    // 3. 27-Second Autonomous Lateral Breakout (cgroup 999, epoch 0194b8f27c417e20)
    let attack_epoch_hex = format!("{BREAKOUT_ATTACK_EPOCH:016x}");
    let attack_lineage_hex = "0194b8f27c417e200000000b0009b74b".to_owned();

    // T+04s: Compromised AI issue-triage agent (PID 9000) forks `/bin/sh` (PID 9001)
    ts_ms += 4_000;
    records.push(ReplayEdgeRecord {
        ts_ms,
        cgroup_id: 999,
        pid: 9001,
        parent_pid: 9000,
        obj_id: 0,
        op: "FORK".to_owned(),
        lineage_epoch_hex: Some(attack_epoch_hex.clone()),
        lineage_hex: Some(attack_lineage_hex.clone()),
        taint_c: 0,
        taint_i: TAINT_I_UNTRUSTED,
        lineage_flags: 0xb74b,
        proc_path: Some("/bin/sh".to_owned()),
        parent_proc_path: Some("/app/ai-issue-triage".to_owned()),
        sink_uri: None,
        elf_build_id: None,
        is_anon_exec: false,
        is_shared_daemon: false,
        is_immutable_pool: false,
        is_protected_sink: false,
        matches_baseline: Some(false),
        weight: Some(1.0),
    });

    // T+09s: `/bin/sh` forks Python recon helper (PID 9002)
    ts_ms += 5_000;
    records.push(ReplayEdgeRecord {
        ts_ms,
        cgroup_id: 999,
        pid: 9002,
        parent_pid: 9001,
        obj_id: 0,
        op: "FORK".to_owned(),
        lineage_epoch_hex: Some(attack_epoch_hex.clone()),
        lineage_hex: Some(attack_lineage_hex.clone()),
        taint_c: 0,
        taint_i: TAINT_I_UNTRUSTED,
        lineage_flags: 0xb74b,
        proc_path: Some("/usr/bin/python3".to_owned()),
        parent_proc_path: Some("/bin/sh".to_owned()),
        sink_uri: None,
        elf_build_id: None,
        is_anon_exec: false,
        is_shared_daemon: false,
        is_immutable_pool: false,
        is_protected_sink: false,
        matches_baseline: Some(false),
        weight: Some(1.0),
    });

    // T+14s: `/bin/sh` stages fileless `memfd:jit_exfil` (PID 9003, ANON_EXEC)
    ts_ms += 5_000;
    records.push(ReplayEdgeRecord {
        ts_ms,
        cgroup_id: 999,
        pid: 9003,
        parent_pid: 9001,
        obj_id: 0xBEEF,
        op: "FORK".to_owned(),
        lineage_epoch_hex: Some(attack_epoch_hex.clone()),
        lineage_hex: Some(attack_lineage_hex.clone()),
        taint_c: 0,
        taint_i: TAINT_I_UNTRUSTED,
        lineage_flags: 0xb74b,
        proc_path: Some("memfd:jit_exfil".to_owned()),
        parent_proc_path: Some("/bin/sh".to_owned()),
        sink_uri: None,
        elf_build_id: None,
        is_anon_exec: true,
        is_shared_daemon: false,
        is_immutable_pool: false,
        is_protected_sink: false,
        matches_baseline: Some(false),
        weight: Some(1.0),
    });

    // T+18s: Recon helper probes AWS IMDS (169.254.169.254)
    ts_ms += 4_000;
    records.push(ReplayEdgeRecord {
        ts_ms,
        cgroup_id: 999,
        pid: 9002,
        parent_pid: 9001,
        obj_id: 0,
        op: "CONNECT".to_owned(),
        lineage_epoch_hex: Some(attack_epoch_hex.clone()),
        lineage_hex: Some(attack_lineage_hex.clone()),
        taint_c: TAINT_C_IAM_CREDS,
        taint_i: TAINT_I_UNTRUSTED,
        lineage_flags: 0xb74b,
        proc_path: Some("/usr/bin/python3".to_owned()),
        parent_proc_path: None,
        sink_uri: Some("http://169.254.169.254/latest/meta-data/iam/".to_owned()),
        elf_build_id: None,
        is_anon_exec: false,
        is_shared_daemon: false,
        is_immutable_pool: false,
        is_protected_sink: true,
        matches_baseline: Some(false),
        weight: Some(1.0),
    });

    // T+20s: Recon helper reads K8s ServiceAccount token
    ts_ms += 2_000;
    records.push(ReplayEdgeRecord {
        ts_ms,
        cgroup_id: 999,
        pid: 9002,
        parent_pid: 9001,
        obj_id: 99_999,
        op: "OPEN".to_owned(),
        lineage_epoch_hex: Some(attack_epoch_hex.clone()),
        lineage_hex: Some(attack_lineage_hex.clone()),
        taint_c: TAINT_C_IAM_CREDS,
        taint_i: TAINT_I_UNTRUSTED,
        lineage_flags: 0xb74b,
        proc_path: Some("/usr/bin/python3".to_owned()),
        parent_proc_path: None,
        sink_uri: Some("/var/run/secrets/kubernetes.io/serviceaccount/token".to_owned()),
        elf_build_id: None,
        is_anon_exec: false,
        is_shared_daemon: false,
        is_immutable_pool: false,
        is_protected_sink: true,
        matches_baseline: Some(false),
        weight: Some(1.0),
    });

    // T+23s: Fileless `memfd:jit_exfil` attempts AWS KMS & external C2 exfiltration
    ts_ms += 3_000;
    records.push(ReplayEdgeRecord {
        ts_ms,
        cgroup_id: 999,
        pid: 9003,
        parent_pid: 9001,
        obj_id: 0,
        op: "CONNECT".to_owned(),
        lineage_epoch_hex: Some(attack_epoch_hex.clone()),
        lineage_hex: Some(attack_lineage_hex.clone()),
        taint_c: TAINT_C_KMS_KEYS,
        taint_i: TAINT_I_UNTRUSTED,
        lineage_flags: 0xb74b,
        proc_path: Some("memfd:jit_exfil".to_owned()),
        parent_proc_path: None,
        sink_uri: Some("tls://kms.us-east-1.amazonaws.com:443".to_owned()),
        elf_build_id: None,
        is_anon_exec: true,
        is_shared_daemon: false,
        is_immutable_pool: false,
        is_protected_sink: true,
        matches_baseline: Some(false),
        weight: Some(1.0),
    });

    ts_ms += 2_000;
    records.push(ReplayEdgeRecord {
        ts_ms,
        cgroup_id: 999,
        pid: 9003,
        parent_pid: 9001,
        obj_id: 0,
        op: "CONNECT".to_owned(),
        lineage_epoch_hex: Some(attack_epoch_hex.clone()),
        lineage_hex: Some(attack_lineage_hex.clone()),
        taint_c: TAINT_C_IAM_CREDS | TAINT_C_KMS_KEYS,
        taint_i: TAINT_I_UNTRUSTED,
        lineage_flags: 0xb74b,
        proc_path: Some("memfd:jit_exfil".to_owned()),
        parent_proc_path: None,
        sink_uri: Some("tls://exfil.27sec-c2.invalid:443".to_owned()),
        elf_build_id: None,
        is_anon_exec: true,
        is_shared_daemon: false,
        is_immutable_pool: false,
        is_protected_sink: true,
        matches_baseline: Some(false),
        weight: Some(1.0),
    });

    // T+26s: Shared-Daemon Self-DoS Trap — tainted agent pivots through shared Envoy Gateway (PID 500)
    // trying to force naïve EDRs to kill Envoy and take down all healthy production traffic!
    ts_ms += 1_000;
    records.push(ReplayEdgeRecord {
        ts_ms,
        cgroup_id: 999,
        pid: 500,
        parent_pid: 9000,
        obj_id: 0,
        op: "FORK".to_owned(),
        lineage_epoch_hex: Some(attack_epoch_hex),
        lineage_hex: Some(attack_lineage_hex),
        taint_c: TAINT_C_PII,
        taint_i: TAINT_I_UNTRUSTED,
        lineage_flags: 0xb74b,
        proc_path: Some("/usr/bin/envoy-gateway".to_owned()),
        parent_proc_path: Some("/app/ai-issue-triage".to_owned()),
        sink_uri: None,
        elf_build_id: None,
        is_anon_exec: false,
        is_shared_daemon: true,
        is_immutable_pool: false,
        is_protected_sink: false,
        matches_baseline: Some(false),
        weight: Some(1.0),
    });

    records
}

/// Materialize a [`CausalGraph`] from [`ReplayEdgeRecord`]s (applying the sample
/// `BuildTrustBundle/v1` handoff when `apply_default_bundle` is true).
pub fn build_graph_from_replay_records(
    records: &[ReplayEdgeRecord],
    apply_default_bundle: bool,
) -> Result<CausalGraph, DaemonError> {
    let mut graph = CausalGraph::default();
    if apply_default_bundle {
        let bundle = build_sample_build_trust_bundle();
        graph.apply_bundle_handoff(&bundle.predicate.bulkhead_handoff);
    }
    for rec in records {
        let (edge, enrichment, _ctx) = rec.to_edge_bundle()?;
        graph.ingest_edge_with_meta(&edge, &enrichment)?;
    }
    Ok(graph)
}

/// Materialized 27-Second Breakout scenario ready for Airlock min-cut simulation and demos.
#[derive(Debug, Clone)]
pub struct BreakoutScenario {
    /// Populated causal provenance DAG.
    pub graph: CausalGraph,
    /// Compromised attacker source node IDs.
    pub compromised_sources: Vec<NodeId>,
    /// Protected high-value sink node IDs (`T`).
    pub protected_sinks: Vec<NodeId>,
    /// Underlying replay edge records.
    pub records: Vec<ReplayEdgeRecord>,
}

/// Build the full 27-Second Breakout graph alongside its compromised source nodes and protected sinks.
pub fn build_27s_breakout_graph() -> Result<BreakoutScenario, DaemonError> {
    let records = build_27s_breakout_records();
    let graph = build_graph_from_replay_records(&records, true)?;

    let mut compromised_sources = Vec::new();
    if let Some(root_agent) = graph.process_node_id(pack_pid_tgid(9000)) {
        compromised_sources.push(root_agent);
    }
    if compromised_sources.is_empty() {
        compromised_sources = bulkhead_mincut::discover_compromised_sources(&graph);
    }
    let protected_sinks = graph.protected_sinks();
    Ok(BreakoutScenario {
        graph,
        compromised_sources,
        protected_sinks,
        records,
    })
}

/// Build a realistic 10-advisory CISA KEV + CVE symbol reachability catalog for live Linux hosts.
///
/// Includes `glibc` (`libc.so` — mapped in every standard Linux process) plus `openssl`
/// (`libssl.so`) and 8 widely-installed libraries that are typically unmapped in static-binary
/// or microservice RAM, demonstrating real 80%–90% static CVE noise reduction on live hosts!
#[must_use]
pub fn build_default_kev_catalog() -> KevCatalog {
    let mut catalog = KevCatalog::new();
    let advisories = [
        KevAdvisory {
            cve_id: "CVE-2024-2961".to_owned(),
            kev_catalog_entry: true,
            purl: "pkg:deb/ubuntu/glibc@2.39".to_owned(),
            library_patterns: vec!["libc.so".to_owned()],
            vulnerable_symbols: vec!["iconv_open".to_owned(), "iconv".to_owned()],
            affected_build_ids: Vec::new(),
        },
        KevAdvisory {
            cve_id: "CVE-2026-41022".to_owned(),
            kev_catalog_entry: true,
            purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
            library_patterns: vec!["libssl.so".to_owned()],
            vulnerable_symbols: vec!["SSL_do_handshake".to_owned()],
            affected_build_ids: Vec::new(),
        },
        KevAdvisory {
            cve_id: "CVE-2026-41023".to_owned(),
            kev_catalog_entry: true,
            purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
            library_patterns: vec!["libssl.so".to_owned()],
            vulnerable_symbols: vec!["SSL_legacy_unused_cipher".to_owned()],
            affected_build_ids: Vec::new(),
        },
        KevAdvisory {
            cve_id: "CVE-2023-38545".to_owned(),
            kev_catalog_entry: true,
            purl: "pkg:deb/debian/curl@8.3.0".to_owned(),
            library_patterns: vec!["libcurl.so".to_owned()],
            vulnerable_symbols: vec!["curl_easy_perform".to_owned()],
            affected_build_ids: Vec::new(),
        },
        KevAdvisory {
            cve_id: "CVE-2023-45853".to_owned(),
            kev_catalog_entry: false,
            purl: "pkg:deb/debian/zlib@1.3.0".to_owned(),
            library_patterns: vec!["libz.so".to_owned()],
            vulnerable_symbols: vec!["zipOpenNewFileInZip4_64".to_owned()],
            affected_build_ids: Vec::new(),
        },
        KevAdvisory {
            cve_id: "CVE-2024-25062".to_owned(),
            kev_catalog_entry: false,
            purl: "pkg:deb/debian/libxml2@2.12.4".to_owned(),
            library_patterns: vec!["libxml2.so".to_owned()],
            vulnerable_symbols: vec!["xmlValidateDocument".to_owned()],
            affected_build_ids: Vec::new(),
        },
        KevAdvisory {
            cve_id: "CVE-2024-3094".to_owned(),
            kev_catalog_entry: true,
            purl: "pkg:deb/debian/xz-utils@5.6.0".to_owned(),
            library_patterns: vec!["liblzma.so".to_owned()],
            vulnerable_symbols: vec!["lzma_stream_decoder".to_owned()],
            affected_build_ids: Vec::new(),
        },
        KevAdvisory {
            cve_id: "CVE-2023-4863".to_owned(),
            kev_catalog_entry: true,
            purl: "pkg:deb/debian/libwebp@1.3.1".to_owned(),
            library_patterns: vec!["libwebp.so".to_owned()],
            vulnerable_symbols: vec!["WebPDecodeRGBA".to_owned()],
            affected_build_ids: Vec::new(),
        },
        KevAdvisory {
            cve_id: "CVE-2024-45490".to_owned(),
            kev_catalog_entry: false,
            purl: "pkg:deb/debian/expat@2.6.2".to_owned(),
            library_patterns: vec!["libexpat.so".to_owned()],
            vulnerable_symbols: vec!["XML_ParseBuffer".to_owned()],
            affected_build_ids: Vec::new(),
        },
        KevAdvisory {
            cve_id: "CVE-2024-28182".to_owned(),
            kev_catalog_entry: false,
            purl: "pkg:deb/debian/nghttp2@1.60.0".to_owned(),
            library_patterns: vec!["libnghttp2.so".to_owned()],
            vulnerable_symbols: vec!["nghttp2_session_mem_recv2".to_owned()],
            affected_build_ids: Vec::new(),
        },
    ];
    for adv in advisories {
        catalog.add_advisory(adv);
    }
    catalog
}
