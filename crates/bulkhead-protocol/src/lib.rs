//! Canonical wire contracts for **BULKHEAD**.
//!
//! Defines the shared ABI and protocol envelopes used across the 3-tool stack
//! (`IRONFORGE`, `CAPLOCK`, `BULKHEAD`) strictly obeying `docs/protocols/AIRLOCK_MINCUT_AND_BEE.md` v1.0:
//! - Exact 64-byte `#[repr(C, align(8))]` [`CausalEdge`] kernel ringbuf record
//! - Exact 16-byte `X-Caplock-Lineage` ([`LineageTaintV1`]) codec + SipHash-2-4 MAC12 verifier
//! - [`BuildTrustBundleStatement`] + DSSE v1.0 PAE verifier (`bulkhead_handoff`)
//! - Signed [`KillSignalV1`], [`ContainmentTriggerV1`], 92-byte [`EpochRevocationFrameV1`],
//!   and bounded 64 KiB [`NdjsonCodec`] for Unix Domain Socket bridges
//! - OCSF v1.3.0 [`OcsfSecurityFinding`], [`CausalSubgraph`], [`ObservedEdgeV1`] + DSSE exporter,
//!   and EU CRA (`EU-2024-2847`) `<24h` [`EuCraIncidentBundleV1`]
//! - Post-disclosure `.bee` shield manifest ([`BeeShieldManifest`]) with strict `ttl_days <= 14`

#![forbid(unsafe_code)]

pub mod bee;
pub mod bundle;
pub mod causal_edge;
pub mod control;
pub mod error;
pub mod jcs;
pub mod lineage;
pub mod ocsf;

/// Semantic version of the BULKHEAD wire protocol crate.
pub const PROTOCOL_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use bee::{
    BeeBackend, BeeShadowPolicy, BeeShieldManifest, BEE_MANIFEST_DOMAIN_SEP,
    BEE_MANIFEST_SCHEMA_V1, BEE_MAX_CPU_OVERHEAD_PCT, BEE_MAX_TTL_DAYS, BEE_MAX_TTL_SECS,
    BEE_MAX_WATCHDOG_DETACH_MS, BEE_MEDIA_TYPE_V1,
};
pub use bundle::{
    compute_agent_checksum, compute_bundle_digest, compute_mcp_root, dsse_pae,
    sign_build_trust_bundle, sign_dsse_statement, verify_build_trust_bundle,
    verify_build_trust_bundle_with_key, verify_dsse_envelope, BuildTrustBundlePredicate,
    BuildTrustBundleStatement, BulkheadHandoff, CaplockHandoff, CognitiveSlsa, DsseEnvelope,
    DsseSignature, EuCra2027Dossier, ExpectedServiceEdge, KevSymbolEntry, ProofLockRef,
    SharedDaemonProfile, Subject, VerifiedBuildTrustBundle, VerifiedDssePayload,
    BUILD_TRUST_BUNDLE_PREDICATE_V1, CAPLOCK_CHECKSUM_DOMAIN_SEP, DSSE_IN_TOTO_PAYLOAD_TYPE,
    IN_TOTO_STATEMENT_V1,
};
pub use causal_edge::{CausalEdge, CausalEdgeFlags, CausalOpCode, CAUSAL_EDGE_SIZE_BYTES};
pub use control::{
    resolve_socket_path, ContainmentTriggerReason, ContainmentTriggerV1, EpochRevocationCommand,
    EpochRevocationFrameV1, EpochRevocationReason, KillSignalV1, KillTriggerReason, NdjsonCodec,
    UdsAck, CONTAINMENT_TRIGGER_DOMAIN_SEP, CONTAINMENT_TRIGGER_SCHEMA_V1,
    DEFAULT_BULKHEAD_LINEAGE_SOCK, DEFAULT_BULKHEAD_TRIGGER_SOCK, DEFAULT_CAPLOCK_CONTROL_SOCK,
    DEFAULT_CONTROL_FRESHNESS_MS, ENV_BULKHEAD_LINEAGE_SOCK, ENV_BULKHEAD_TRIGGER_SOCK,
    ENV_CAPLOCK_CONTROL_SOCK, EPOCH_FLAG_PROPAGATE_BULKHEAD, EPOCH_FLAG_TIER0_FAIL_CLOSED,
    EPOCH_REVOCATION_FRAME_LEN, EPOCH_REVOCATION_HEADER_LEN, EPOCH_REVOCATION_VERSION,
    KILLSIGNAL_DOMAIN_SEP, KILLSIGNAL_SCHEMA_V1, MAX_UDS_FRAME_BYTES,
};
pub use error::{LineageError, ProtocolError};
pub use jcs::{
    blake3_digest_str, build_domain_jcs_input, canonicalize_jcs, canonicalize_jcs_value,
    canonicalize_without_fields, decode_ed25519_sig_str, ed25519_keyid, is_lowercase_hex_len,
    is_valid_blake3_digest, is_valid_sha256_digest, sha256_digest_str, sign_domain_jcs,
    verify_domain_jcs, ED25519_B64URL_SIG_LEN, ED25519_SIG_PREFIX,
};
pub use lineage::{
    LineageTaint, LineageTaintV1, FLAG_CANARY_ON, FLAG_EBDP_OK, FLAG_OOB_SEAL, FLAG_SANDBOXED,
    LINEAGE_BAGGAGE_KEY, LINEAGE_ENV_VAR, LINEAGE_HEADER_NAME, LINEAGE_HEADER_SIZE_BYTES,
    LINEAGE_HEX_LEN, TAINT_C_CLEAN, TAINT_C_FIN_LEDGER, TAINT_C_HEALTH_PHI, TAINT_C_IAM_CREDS,
    TAINT_C_KMS_KEYS, TAINT_C_PII, TAINT_C_PROD_DB, TAINT_C_PROPRIETARY_SRC, TAINT_C_SSH_KEYS,
    TAINT_I_INTERNAL_DB, TAINT_I_ROOT, TAINT_I_SIGNED, TAINT_I_UNTRUSTED, TAINT_I_VIOLATION,
};
pub use ocsf::{
    decode_observed_edges_ndjson, encode_observed_edges_ndjson, sign_observed_edges_dsse,
    verify_observed_edges_dsse, CausalSubgraph, CausalSubgraphEdge, CausalSubgraphNode,
    EuCraIncidentBundleV1, ObservedEdge, ObservedEdgeV1, ObservedEdgesPredicate,
    ObservedEdgesStatement, ObservedSinkKind, OcsfSecurityFinding, OcsfSeverityId,
    PersistenceArtifactKind, PersistenceArtifactRecord, CAUSAL_SUBGRAPH_DOMAIN_SEP,
    EU_CRA_EARLY_WARNING_HOURS, EU_CRA_INCIDENT_DOMAIN_SEP, EU_CRA_INCIDENT_SCHEMA_V1,
    EU_CRA_REGULATION, OBSERVED_EDGES_PREDICATE_V1, OCSF_CLASS_DETECTION_FINDING,
    OCSF_CLASS_NETWORK_ACTIVITY, OCSF_CLASS_PROCESS_ACTIVITY, OCSF_CLASS_SECURITY_FINDING,
    OCSF_OBSERVED_EDGE_SCHEMA_V1, OCSF_SECURITY_FINDING_SCHEMA_V1, OCSF_VERSION,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Cursor;

    use ed25519_dalek::SigningKey;

    use super::*;

    fn key_from_byte(b: u8) -> SigningKey {
        SigningKey::from_bytes(&[b; 32])
    }

    fn golden_session_key() -> [u8; 16] {
        [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ]
    }

    fn golden_build_trust_bundle() -> BuildTrustBundleStatement {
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
                    expected_service_edges: vec![ExpectedServiceEdge {
                        proc: "/app/payments-api".to_owned(),
                        allow_sinks: vec![
                            "tls://postgres-ledger:5432".to_owned(),
                            "file:/etc/app/cfg.yaml".to_owned(),
                        ],
                    }],
                    kev_symbol_map: vec![KevSymbolEntry {
                        purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
                        entry_symbols: vec!["SSL_do_handshake".to_owned()],
                    }],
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
                        "24296fb24b8ad77a000000000000000000000000000000000000000000000001"
                            .to_owned(),
                },
            },
        }
    }

    fn golden_bee_manifest() -> BeeShieldManifest {
        BeeShieldManifest {
            schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
            shield_id: "bee-cve-2026-41022-openssl-v1".to_owned(),
            cve_id: "CVE-2026-41022".to_owned(),
            kev_catalog_entry: true,
            disclosure_date: "2026-12-18".to_owned(),
            target_purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
            target_symbols: vec!["SSL_do_handshake".to_owned()],
            target_elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_owned()],
            enforcement_backend: BeeBackend::EbpfLsm,
            artifact_path: "shield.bpf.o".to_owned(),
            artifact_blake3:
                "blake3:cc77000000000000000000000000000000000000000000000000000000000007".to_owned(),
            predicate_summary:
                "Reject malformed TLS ClientHello extension len > 4096 on SSL_do_handshake"
                    .to_owned(),
            expected_deny_status_codes: vec![400, 403],
            shadow_gate_policy: BeeShadowPolicy {
                min_auth_cohort_samples: 10_000,
                max_benign_divergence_pct: 0.0,
                max_cpu_overhead_pct: 5.0,
                watchdog_detach_ms: 10,
            },
            issued_at: 1_798_234_800,
            expires_at: 1_799_444_400,
            ttl_days: 14,
            publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
            sig: "ed25519:base64url:AYq3wCz79XyUnT-xJYsJU_j36ygd68SUeoO3gvycmHSt1GcJBOBtvLPE2UUscTn7IlDCGWscBiBSn7g12SKJAw"
                .to_owned(),
        }
    }

    #[test]
    fn protocol_constants_and_causal_edge_64b_abi_layout() {
        assert_eq!(CAUSAL_EDGE_SIZE_BYTES, 64);
        assert_eq!(LINEAGE_HEADER_SIZE_BYTES, 16);
        assert!(!PROTOCOL_VERSION.is_empty());

        assert_eq!(core::mem::size_of::<CausalEdge>(), 64);
        assert_eq!(core::mem::align_of::<CausalEdge>(), 8);
        assert_eq!(core::mem::offset_of!(CausalEdge, ts_ns), 0);
        assert_eq!(core::mem::offset_of!(CausalEdge, cgroup_id), 8);
        assert_eq!(core::mem::offset_of!(CausalEdge, pid_tgid), 16);
        assert_eq!(core::mem::offset_of!(CausalEdge, parent_pid_tgid), 24);
        assert_eq!(core::mem::offset_of!(CausalEdge, obj_id), 32);
        assert_eq!(core::mem::offset_of!(CausalEdge, lineage_epoch), 40);
        assert_eq!(core::mem::offset_of!(CausalEdge, taint_c), 48);
        assert_eq!(core::mem::offset_of!(CausalEdge, taint_i), 52);
        assert_eq!(core::mem::offset_of!(CausalEdge, op_code), 54);
        assert_eq!(core::mem::offset_of!(CausalEdge, flags), 55);
        assert_eq!(core::mem::offset_of!(CausalEdge, lineage_flags), 56);
        assert_eq!(core::mem::offset_of!(CausalEdge, _reserved), 58);

        let edge = CausalEdge {
            ts_ns: 123_456_789,
            cgroup_id: 42,
            pid_tgid: (1001u64 << 32) | 1002u64,
            parent_pid_tgid: (500u64 << 32) | 500u64,
            obj_id: 0xDEAD_BEEF,
            lineage_epoch: 0x0194_b8f2_7c41_7e20,
            taint_c: TAINT_C_PII | TAINT_C_IAM_CREDS | TAINT_C_PROD_DB,
            taint_i: TAINT_I_ROOT | TAINT_I_UNTRUSTED,
            op_code: CausalOpCode::Tls.as_u8(),
            flags: CausalEdgeFlags::SHARED_DAEMON.bits(),
            lineage_flags: 0xb74b,
            _reserved: [0; 6],
        };
        let bytes = edge.to_ne_bytes();
        let decoded = CausalEdge::from_ne_slice(&bytes).expect("valid 64B slice");
        assert_eq!(edge, decoded);
        assert_eq!(decoded.tgid(), 1001);
        assert_eq!(decoded.tid(), 1002);
        assert_eq!(decoded.parent_tgid(), 500);
        assert!(decoded.is_shared_daemon());
        assert!(decoded.has_taint_violation());
        assert!(CausalEdge::from_ne_slice(&bytes[..63]).is_err());
    }

    #[test]
    fn golden_vector_3_lineage_taint_v1_siphash_and_forgery_rejection() {
        let key = golden_session_key();
        let lineage = LineageTaintV1 {
            epoch_prefix: 0x0194_b8f2_7c41_7e20,
            taint_c: 0x0000_000b,
            taint_i: 0x0009,
            cap_bits: 0x0b,
        };

        assert_eq!(
            hex::encode(lineage.mac_input()),
            "0194b8f27c417e200000000b00090b"
        );
        assert_eq!(lineage.compute_siphash64(&key), 0x1b21_27f9_e047_3b74);
        assert_eq!(lineage.compute_mac12(&key), 0x0b74);
        assert_eq!(lineage.packed_flags(&key), 0xb74b);

        let encoded = lineage.encode_hex(&key);
        assert_eq!(encoded, "0194b8f27c417e200000000b0009b74b");

        let (decoded, flags) =
            LineageTaintV1::decode_and_verify_hex(&encoded, &key).expect("golden vector valid");
        assert_eq!(decoded, lineage);
        assert_eq!(flags, 0xb74b);
        assert!(decoded.is_hard_context_split_violation());

        // W3C baggage & HTTP header extraction
        let baggage = "tenant=acme, caplock-lineage=0194b8f27c417e200000000b0009b74b;v=1";
        let (from_baggage, b_flags) = LineageTaintV1::parse_from_baggage(baggage, &key)
            .expect("valid baggage")
            .expect("present");
        assert_eq!(from_baggage, lineage);
        assert_eq!(b_flags, 0xb74b);

        let headers = [("x-caplock-lineage", "0194b8f27c417e200000000b0009b74b")];
        let (from_hdr, _) = LineageTaintV1::parse_from_http_headers(headers, &key)
            .expect("valid header")
            .expect("present");
        assert_eq!(from_hdr, lineage);

        // Negative tamper vector for LineageTaint/v1: changing taint_i 0x09 -> 0x01
        let forged = "0194b8f27c417e200000000b0001b74b";
        assert_eq!(
            LineageTaintV1::decode_and_verify_hex(forged, &key),
            Err(LineageError::InvalidMac)
        );
        // Reject uppercase, 0x prefix, wrong length, wrong key
        assert_eq!(
            LineageTaintV1::decode_and_verify_hex("0194B8F27C417E200000000B0009B74B", &key),
            Err(LineageError::InvalidHexFormat)
        );
        assert_eq!(
            LineageTaintV1::decode_and_verify_hex("0x0194b8f27c417e200000000b0009b74b", &key),
            Err(LineageError::InvalidHexFormat)
        );
        let wrong_key = [0xFFu8; 16];
        assert_eq!(
            LineageTaintV1::decode_and_verify_hex(&encoded, &wrong_key),
            Err(LineageError::InvalidMac)
        );
    }

    #[test]
    fn golden_vector_2_build_trust_bundle_v1_dsse_pae_and_checksum() {
        let plane_b_sk = key_from_byte(0x33);
        let plane_b_vk = plane_b_sk.verifying_key();
        assert_eq!(
            hex::encode(plane_b_vk.as_bytes()),
            "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce"
        );
        assert_eq!(
            ed25519_keyid(&plane_b_vk),
            "blake3:af3da09f0f0b45c64f3259fb3870249e810be4383c4c5c89eeeb5f14a2723e51"
        );

        let stmt = golden_build_trust_bundle();
        let jcs = canonicalize_jcs(&stmt).expect("jcs");
        assert_eq!(jcs.len(), 2213);
        assert_eq!(
            compute_bundle_digest(&stmt).expect("digest"),
            "blake3:de32e242fb1a6cbf0dee353fc9f151d4070d99d087d87038d8f65ce6840dc1cd"
        );

        let pae = dsse_pae(DSSE_IN_TOTO_PAYLOAD_TYPE, jcs.as_bytes());
        assert_eq!(
            hex::encode(blake3::hash(&pae).as_bytes()),
            "5a61f08f0230db912ceccdef2a8d81eb4c8c7c14c5fb2d7ec153b6adf6281a25"
        );

        let env = sign_build_trust_bundle(&stmt, &plane_b_sk).expect("sign dsse");
        assert_eq!(env.payload.len(), 2952);
        assert_eq!(
            env.signatures[0].sig,
            "v7Gm+mHCOqtu/LCBxwVJsm6JmGmPJE5fOrBJ4EYie8Mhv1FXu4UA59m016IQXa1Nz7gbYEa/nt0HnM6XwW1iAw=="
        );

        let verified = verify_build_trust_bundle_with_key(&env, &plane_b_vk).expect("verify dsse");
        assert_eq!(
            verified.bundle_digest,
            "blake3:de32e242fb1a6cbf0dee353fc9f151d4070d99d087d87038d8f65ce6840dc1cd"
        );
        assert_eq!(
            verified.bulkhead_handoff().elf_build_ids,
            vec!["4e9a11223344556677889900aabbccddeeff00f1"]
        );
        assert!(
            verified
                .bulkhead_handoff()
                .shared_daemon_profile
                .is_multitenant
        );

        // mcp_root & agent_checksum golden vectors
        assert_eq!(
            compute_mcp_root(&stmt.predicate.caplock_handoff.pinned_mcp_manifests)
                .expect("mcp_root"),
            "blake3:c5dd006fc16f6654b1361d26808aea79c38baa39390fdc74de342465b3ffc3dc"
        );
        assert_eq!(
            compute_agent_checksum(
                &stmt,
                &stmt.predicate.cognitive_slsa.allowed_model_digests[0]
            )
            .expect("agent_checksum"),
            "blake3:9ced235689a6ca753f0e85bf45103e244bdd2080ad6537e987bfa200713916fe"
        );

        // Wrong key rejected
        let wrong_vk = key_from_byte(0x44).verifying_key();
        assert!(verify_build_trust_bundle_with_key(&env, &wrong_vk).is_err());
    }

    #[test]
    fn golden_vector_4a_killsignal_v1() {
        let bh_sk = key_from_byte(0x44);
        let bh_vk = bh_sk.verifying_key();
        assert_eq!(
            hex::encode(bh_vk.as_bytes()),
            "d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48"
        );

        let ks = KillSignalV1::new_signed(
            "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07",
            "0194b8f27c417e20",
            "spiffe://acme.prod/ns/agents/sa/issue-triage",
            "0194b8f9-22a1-7c00-9102-8b3d1e4a5c6d",
            KillTriggerReason::AirlockMincut,
            "sha256:7f91e20000000000000000000000000000000000000000000000000000000001",
            1_798_234_810_412,
            &bh_sk,
        )
        .expect("sign killsignal");

        assert_eq!(
            ks.sig,
            "ed25519:base64url:C1siJgQykwPlTmOn-UOo-REpW2ahFOQxibn9jqoLPzN6Tax6wMBmIrwuas6b5VNl7U0MA8X9srqKj7-CQ7beDw"
        );
        ks.verify(
            &bh_vk,
            Some(1_798_234_815_000),
            DEFAULT_CONTROL_FRESHNESS_MS,
        )
        .expect("fresh killsignal verifies");

        // Stale timestamp rejected
        assert!(matches!(
            ks.verify(
                &bh_vk,
                Some(1_798_234_900_000),
                DEFAULT_CONTROL_FRESHNESS_MS
            ),
            Err(ProtocolError::StaleTimestamp { .. })
        ));

        // Tampered reason rejected
        let mut tampered = ks.clone();
        tampered.trigger_reason = KillTriggerReason::CheatCanary;
        assert!(matches!(
            tampered.verify(&bh_vk, None, DEFAULT_CONTROL_FRESHNESS_MS),
            Err(ProtocolError::InvalidSignature)
        ));
    }

    #[test]
    fn golden_vector_4b_containment_trigger_v1() {
        let cl_sk = key_from_byte(0x55);
        let cl_vk = cl_sk.verifying_key();
        assert_eq!(
            hex::encode(cl_vk.as_bytes()),
            "c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242"
        );

        let ct = ContainmentTriggerV1::new_signed(
            "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07",
            "0194b8f27c417e20",
            "spiffe://acme.prod/ns/agents/sa/issue-triage",
            482_910_442,
            ContainmentTriggerReason::CheatCanaryHit,
            "sha256:9b12c40000000000000000000000000000000000000000000000000000000002",
            1_798_234_810_105,
            &cl_sk,
        )
        .expect("sign containment trigger");

        assert_eq!(
            ct.sig,
            "ed25519:base64url:CtamTi965KrNNEh_8Dwqh7AAxzf4Pt1ilf0FpVYYAnx3-ZDg1AaNCMc4_HX7yJhlygAJTE0VFpo9gy3XXguzDg"
        );
        ct.verify(
            &cl_vk,
            Some(1_798_234_810_200),
            DEFAULT_CONTROL_FRESHNESS_MS,
        )
        .expect("containment trigger verifies");
    }

    #[test]
    fn golden_vector_4c_epoch_revocation_frame_v1() {
        let cl_sk = key_from_byte(0x55);
        let cl_vk = cl_sk.verifying_key();

        let frame = EpochRevocationFrameV1::new_signed(
            EpochRevocationCommand::RevokePrefix,
            EpochRevocationReason::AirlockMincut,
            42,
            4091,
            0x0194_b8f2_7c41_7e20,
            64,
            EPOCH_FLAG_TIER0_FAIL_CLOSED | EPOCH_FLAG_PROPAGATE_BULKHEAD,
            1_798_234_810_412,
            &cl_sk,
        )
        .expect("sign epoch frame");

        assert_eq!(
            hex::encode(frame.header_bytes()),
            "1101002a00000ffb0194b8f27c417e2040030000000001a2af25a82c"
        );
        let raw = frame.encode();
        assert_eq!(raw.len(), 92);
        assert_eq!(
            hex::encode(raw),
            "1101002a00000ffb0194b8f27c417e2040030000000001a2af25a82cfb864b75e30c5cf2b566c59f044a15e3eee177c4610fab9f2872e52dbb7bfb31ced98d2ae3e903b77489fd397baa85ce47d469e8924ccf5bc4b147caa2dbce02"
        );

        let decoded =
            EpochRevocationFrameV1::decode_and_verify(&raw, &cl_vk).expect("verify 92B frame");
        assert_eq!(decoded, frame);
        assert!(decoded.matches_epoch_prefix(0x0194_b8f2_7c41_7e20));
        assert!(!decoded.matches_epoch_prefix(0x0194_b8f2_7c41_7e21));

        // Tamper 1 bit -> rejected
        let mut tampered = raw;
        tampered[15] ^= 0x01;
        assert!(EpochRevocationFrameV1::decode_and_verify(&tampered, &cl_vk).is_err());
    }

    #[test]
    fn golden_vector_4d_bee_manifest_and_strict_policy_enforcement() {
        let pub_sk = key_from_byte(0x66);
        let pub_vk = pub_sk.verifying_key();
        assert_eq!(
            hex::encode(pub_vk.as_bytes()),
            "34b4d9043156cb6dcf0beb0a2949b7559c940d2bcb6dbe8c53a9b30278e3a746"
        );

        let mut manifest = golden_bee_manifest();
        // Verify pre-computed golden signature matches fresh signing
        let golden_sig = manifest.sig.clone();
        manifest.sig.clear();
        manifest.sign(&pub_sk).expect("sign bee manifest");
        assert_eq!(manifest.sig, golden_sig);

        // Verify valid within disclosure & TTL window (2026-12-25T21:00:00Z = 1798232400..1798234900)
        manifest
            .verify(&pub_vk, Some(1_798_234_900))
            .expect("golden bee manifest verifies");

        // Enforce strict ttl_days <= 14
        let mut bad_ttl = golden_bee_manifest();
        bad_ttl.ttl_days = 15;
        assert!(matches!(
            bad_ttl.validate_policy(None),
            Err(ProtocolError::BeePolicyViolation(_))
        ));

        let mut zero_ttl = golden_bee_manifest();
        zero_ttl.ttl_days = 0;
        assert!(matches!(
            zero_ttl.validate_policy(None),
            Err(ProtocolError::BeePolicyViolation(_))
        ));

        // Enforce expires_at - issued_at <= 14 days
        let mut bad_window = golden_bee_manifest();
        bad_window.expires_at = bad_window.issued_at + (15 * 86_400);
        assert!(matches!(
            bad_window.validate_policy(None),
            Err(ProtocolError::BeePolicyViolation(_))
        ));

        // Enforce public CVE-YYYY-NNNN+ (reject 0-day IDs)
        let mut zero_day = golden_bee_manifest();
        zero_day.cve_id = "0DAY-2026-9999".to_owned();
        assert!(matches!(
            zero_day.validate_policy(None),
            Err(ProtocolError::BeePolicyViolation(_))
        ));

        // Reject future disclosure date (2026-12-18 > 2026-12-10)
        assert!(matches!(
            golden_bee_manifest().validate_policy(Some(1_796_860_800)),
            Err(ProtocolError::BeePolicyViolation(_))
        ));

        // Reject benign divergence > 0.0
        let mut bad_div = golden_bee_manifest();
        bad_div.shadow_gate_policy.max_benign_divergence_pct = 0.01;
        assert!(matches!(
            bad_div.validate_policy(None),
            Err(ProtocolError::BeePolicyViolation(_))
        ));

        // Reject CPU > 5.0%
        let mut bad_cpu = golden_bee_manifest();
        bad_cpu.shadow_gate_policy.max_cpu_overhead_pct = 5.5;
        assert!(matches!(
            bad_cpu.validate_policy(None),
            Err(ProtocolError::BeePolicyViolation(_))
        ));

        // Reject watchdog > 10ms
        let mut bad_wd = golden_bee_manifest();
        bad_wd.shadow_gate_policy.watchdog_detach_ms = 11;
        assert!(matches!(
            bad_wd.validate_policy(None),
            Err(ProtocolError::BeePolicyViolation(_))
        ));
    }

    #[test]
    fn ndjson_uds_codec_enforces_64kib_cap_and_roundtrips() {
        let bh_sk = key_from_byte(0x44);
        let ks = KillSignalV1::new_signed(
            "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07",
            "0194b8f27c417e20",
            "spiffe://acme.prod/ns/agents/sa/issue-triage",
            "0194b8f9-22a1-7c00-9102-8b3d1e4a5c6d",
            KillTriggerReason::AirlockMincut,
            "sha256:7f91e20000000000000000000000000000000000000000000000000000000001",
            1_798_234_810_412,
            &bh_sk,
        )
        .expect("sign");

        let mut wire = Vec::new();
        NdjsonCodec::write_frame(&mut wire, &ks).expect("write frame");
        let mut cursor = Cursor::new(wire);
        let decoded: KillSignalV1 = NdjsonCodec::read_frame_bounded(&mut cursor)
            .expect("read")
            .expect("some");
        assert_eq!(decoded, ks);
        let eof: Option<KillSignalV1> = NdjsonCodec::read_frame_bounded(&mut cursor).expect("eof");
        assert!(eof.is_none());

        // Oversized > 64 KiB rejected without OOM
        let mut oversized = vec![b'a'; MAX_UDS_FRAME_BYTES + 10];
        oversized.push(b'\n');
        let mut big_cursor = Cursor::new(oversized);
        let err = NdjsonCodec::read_frame_bounded::<_, UdsAck>(&mut big_cursor).unwrap_err();
        assert!(matches!(err, ProtocolError::FrameTooLarge { .. }));
    }

    #[test]
    fn ocsf_observed_edge_dsse_and_eu_cra_24h_bundle_roundtrip() {
        let bh_sk = key_from_byte(0x44);
        let bh_vk = bh_sk.verifying_key();

        let edge = ObservedEdgeV1 {
            schema: OCSF_OBSERVED_EDGE_SCHEMA_V1.to_owned(),
            ocsf_version: OCSF_VERSION.to_owned(),
            class_uid: OCSF_CLASS_NETWORK_ACTIVITY,
            trace_id: "0194b8f27c417e200000000b0009b74b".to_owned(),
            observed_at_ms: 1_798_234_810_000,
            node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_owned(),
            source_proc: "/app/payments-api".to_owned(),
            source_elf_build_id: Some("4e9a11223344556677889900aabbccddeeff00f1".to_owned()),
            source_entry_hint: Some("POST /v2/refund".to_owned()),
            sink_uri: "tls://169.254.169.254:443".to_owned(),
            sink_kind: ObservedSinkKind::CloudApi,
            lineage_hex: Some("0194b8f27c417e200000000b0009b74b".to_owned()),
            taint_c: TAINT_C_IAM_CREDS,
            taint_i: TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
            count: 4,
            first_seen_ms: 1_798_234_809_000,
            last_seen_ms: 1_798_234_810_000,
            matches_bundle_baseline: false,
            reproducer_ref: Some("cra://repro-001".to_owned()),
        };

        let ndjson = encode_observed_edges_ndjson(core::slice::from_ref(&edge)).expect("ndjson");
        let parsed = decode_observed_edges_ndjson(&ndjson).expect("decode ndjson");
        assert_eq!(parsed, vec![edge.clone()]);

        let dsse = sign_observed_edges_dsse(
            "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07",
            1_798_234_811_000,
            vec![edge.clone()],
            &bh_sk,
        )
        .expect("sign observed edges dsse");
        let verified_stmt = verify_observed_edges_dsse(&dsse, &bh_vk).expect("verify dsse");
        assert_eq!(verified_stmt.predicate.observed_edges, vec![edge.clone()]);

        let mut subgraph = CausalSubgraph {
            subgraph_id: "0194b8f9-22a1-7c00-9102-8b3d1e4a5c6d".to_owned(),
            node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_owned(),
            window_start_ms: 1_798_234_800_000,
            window_end_ms: 1_798_234_810_000,
            root_pids: vec![1001],
            lineage_epochs: vec!["0194b8f27c417e20".to_owned()],
            nodes: vec![],
            edges: vec![],
            raw_events_ingested: 10_000,
            compressed_edges_emitted: 2_500,
            compression_ratio: 0.75,
            ancestor_pinned_count: 1,
            sig: None,
        };
        subgraph.sign(&bh_sk).expect("sign subgraph");
        subgraph.verify(&bh_vk).expect("verify subgraph");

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
            title: "Airlock Min-Cut arrested tainted IMDS exfiltration".to_owned(),
            message: "Untrusted agent lineage attempted IMDS access".to_owned(),
            node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_owned(),
            trace_id: "0194b8f27c417e200000000b0009b74b".to_owned(),
            lineage_hex: Some("0194b8f27c417e200000000b0009b74b".to_owned()),
            taint_c: TAINT_C_IAM_CREDS,
            taint_i: TAINT_I_UNTRUSTED | TAINT_I_VIOLATION,
            trigger_reason: Some("AIRLOCK_MINCUT".to_owned()),
            causal_subgraph: Some(subgraph.clone()),
            evidence_digests: BTreeMap::new(),
            remediation: Some("SPLIT_ISOLATION".to_owned()),
        };
        assert!(is_valid_sha256_digest(
            &finding.sha256_digest().expect("finding digest")
        ));

        let mut cra = EuCraIncidentBundleV1 {
            schema: EU_CRA_INCIDENT_SCHEMA_V1.to_owned(),
            regulation: EU_CRA_REGULATION.to_owned(),
            bundle_id: "0194b8f9-9999-7c00-9102-8b3d1e4a5c6d".to_owned(),
            early_warning_deadline_hours: EU_CRA_EARLY_WARNING_HOURS,
            detected_at_ms: 1_798_234_810_000,
            generated_at_ms: 1_798_234_815_000,
            within_24h_sla: true,
            node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_owned(),
            build_trust_bundle_digest: Some(
                "blake3:de32e242fb1a6cbf0dee353fc9f151d4070d99d087d87038d8f65ce6840dc1cd"
                    .to_owned(),
            ),
            affected_elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_owned()],
            causal_cut_id: Some("0194b8f9-22a1-7c00-9102-8b3d1e4a5c6d".to_owned()),
            security_finding: finding,
            causal_subgraph: subgraph,
            persistence_artifacts: vec![PersistenceArtifactRecord {
                kind: PersistenceArtifactKind::MemfdDump,
                path_or_id: "memfd:jit_payload".to_owned(),
                sha256: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_owned(),
                size_bytes: 4096,
                captured_at_ms: 1_798_234_812_000,
            }],
            observed_edges: vec![edge],
            reproducer_ref: Some("cra://repro-001".to_owned()),
            bundle_sha256: String::new(),
            sig: String::new(),
        };
        cra.seal_and_sign(&bh_sk).expect("seal cra");
        assert!(cra.within_24h_sla);
        cra.verify(&bh_vk).expect("verify cra");

        // Tampering with bundle payload invalidates verification
        let mut tampered_cra = cra.clone();
        tampered_cra.reproducer_ref = Some("cra://tampered".to_owned());
        assert!(tampered_cra.verify(&bh_vk).is_err());

        // SLA flag flips false when generation exceeds 24h after detection
        let mut late_cra = cra;
        late_cra.generated_at_ms =
            late_cra.detected_at_ms + EuCraIncidentBundleV1::MAX_24H_SLA_MS + 1;
        late_cra.seal_and_sign(&bh_sk).expect("seal late cra");
        assert!(!late_cra.within_24h_sla);
        late_cra
            .verify(&bh_vk)
            .expect("late bundle still cryptographically valid");
    }

    #[test]
    fn rfc8785_jcs_utf16_key_order_and_number_edge_cases() {
        // RFC 8785 §3.2.2.3: -0.0 -> "0", integer floats -> no trailing ".0"
        let v = serde_json::json!({
            "z": 25.0_f64,
            "a": -0.0_f64,
            "\u{E000}": 1,
            "\u{10000}": 2
        });
        // UTF-16 code units: U+10000 encodes as surrogate pair 0xD800 0xDC00, which sorts BEFORE U+E000!
        let jcs = canonicalize_jcs_value(&v).expect("jcs");
        assert_eq!(jcs, "{\"a\":0,\"z\":25,\"\u{10000}\":2,\"\u{E000}\":1}");
    }

    #[test]
    fn lineage_lattice_join_and_component_extraction() {
        let a = LineageTaintV1::new(
            0x0194_b8f2_7c41_7e20,
            TAINT_C_PII,
            TAINT_I_SIGNED,
            FLAG_OOB_SEAL | FLAG_EBDP_OK,
        );
        assert_eq!(a.tenant_epoch_low16(), 0x0194);
        assert_eq!(a.mandate_hash32(), 0xb8f2_7c41);
        assert_eq!(a.branch_prefix16(), 0x7e20);
        assert!(!a.is_hard_context_split_violation());

        let b = LineageTaintV1::new(0, 0, TAINT_I_UNTRUSTED, FLAG_EBDP_OK | FLAG_CANARY_ON);
        let joined = a.lattice_join(b);
        assert_eq!(joined.epoch_prefix, 0x0194_b8f2_7c41_7e20);
        assert_eq!(joined.taint_c, TAINT_C_PII);
        assert_eq!(
            joined.taint_i,
            TAINT_I_SIGNED | TAINT_I_UNTRUSTED | TAINT_I_VIOLATION
        );
        assert_eq!(joined.cap_bits, FLAG_EBDP_OK);
        assert!(joined.is_hard_context_split_violation());
    }

    #[test]
    fn epoch_revocation_frame_prefix_matching_and_validation() {
        let sk = key_from_byte(0x55);
        let vk = sk.verifying_key();

        let frame = EpochRevocationFrameV1::new_signed(
            EpochRevocationCommand::RevokePrefix,
            EpochRevocationReason::JitLlmExec,
            7,
            100,
            0x0194_b8f2_0000_0000,
            32,
            EPOCH_FLAG_TIER0_FAIL_CLOSED,
            1_798_234_810_000,
            &sk,
        )
        .expect("sign 32-bit prefix frame");
        let raw = frame.encode();
        let decoded = EpochRevocationFrameV1::decode_and_verify(&raw, &vk).expect("verify");
        assert!(decoded.matches_epoch_prefix(0x0194_b8f2_ffff_ffff));
        assert!(decoded.matches_epoch_prefix(0x0194_b8f2_7c41_7e20));
        assert!(!decoded.matches_epoch_prefix(0x0194_b8f3_0000_0000));

        // Reject bad frame length and prefix_bit_len == 0
        assert!(matches!(
            EpochRevocationFrameV1::decode_and_verify(&raw[..91], &vk),
            Err(ProtocolError::InvalidFrameLength {
                expected: 92,
                actual: 91
            })
        ));
        assert!(EpochRevocationFrameV1::new_signed(
            EpochRevocationCommand::RevokePrefix,
            EpochRevocationReason::ManualOperator,
            1,
            1,
            0,
            0,
            0,
            1_798_234_810_000,
            &sk,
        )
        .is_err());
    }

    #[test]
    fn bee_manifest_rejects_expired_and_ttl_mismatch_and_bad_digest() {
        let mut expired = golden_bee_manifest();
        // now > expires_at (1_799_444_400)
        assert!(matches!(
            expired.validate_policy(Some(1_799_444_401)),
            Err(ProtocolError::BeePolicyViolation(_))
        ));

        // expires_at - issued_at exceeds declared ttl_days = 7 (actual is 14d)
        expired.ttl_days = 7;
        assert!(matches!(
            expired.validate_policy(None),
            Err(ProtocolError::BeePolicyViolation(_))
        ));

        // Bad blake3 digest rejected
        let mut bad_digest = golden_bee_manifest();
        bad_digest.artifact_blake3 = "sha256:0000".to_owned();
        assert!(matches!(
            bad_digest.validate_policy(None),
            Err(ProtocolError::BeePolicyViolation(_))
        ));

        // Empty target_symbols rejected
        let mut no_syms = golden_bee_manifest();
        no_syms.target_symbols.clear();
        assert!(matches!(
            no_syms.validate_policy(None),
            Err(ProtocolError::BeePolicyViolation(_))
        ));
    }
}
