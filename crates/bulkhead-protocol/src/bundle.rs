//! `BuildTrustBundle/v1` (`in-toto` Statement v1 + DSSE v1.0 PAE verifier).
//!
//! Producer → Consumer: `IRONFORGE` (`ironforge-protocol`) → `BULKHEAD` (`bulkhead-protocol`,
//! `bulkhead-graph`, `bulkhead-mincut`, `bulkhead-kev`, `bulkhead-daemon`).
//!
//! Obeys the `BuildTrustBundle/v1` DSSE v1.0 wire specification byte-for-byte:
//! - RFC 8785 JCS canonicalized `BuildTrustBundleStatement`
//! - Standard padded Base64 (RFC 4648 §4) for DSSE `payload` and `signatures[].sig`
//! - Exact DSSE v1.0 PAE: `"DSSEv1 " + len(type) + " " + type + " " + len(payload) + " " + payload`
//! - Ed25519 verification strictly via `VerifyingKey::verify_strict`

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::ProtocolError;
use crate::jcs::{blake3_digest_str, canonicalize_jcs, ed25519_keyid};

/// Canonical `in-toto` Statement v1 `_type` URI.
pub const IN_TOTO_STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";

/// Canonical `IRONFORGE` `BuildTrustBundle/v1` `predicateType` URI.
pub const BUILD_TRUST_BUNDLE_PREDICATE_V1: &str = "https://ironforge.dev/BuildTrustBundle/v1";

/// Canonical DSSE v1.0 `payloadType` for `in-toto` statements.
pub const DSSE_IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// Domain prefix used when deriving `agent_checksum` from a verified `BuildTrustBundle/v1`.
pub const CAPLOCK_CHECKSUM_DOMAIN_SEP: &[u8] = b"caplock.checksum.v1\0";

/// Top-level `in-toto` Statement v1 wrapping a `BuildTrustBundle/v1` predicate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildTrustBundleStatement {
    /// Must equal [`IN_TOTO_STATEMENT_V1`].
    #[serde(rename = "_type")]
    pub statement_type: String,
    /// Must equal [`BUILD_TRUST_BUNDLE_PREDICATE_V1`].
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    /// Artifact subjects covered by this trust bundle (must be non-empty).
    pub subject: Vec<Subject>,
    /// Verified build, CAPLOCK, BULKHEAD, proof, and EU CRA handoff payload.
    pub predicate: BuildTrustBundlePredicate,
}

/// Artifact subject entry inside an `in-toto` Statement v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    /// Artifact name or OCI reference (e.g., `oci://registry.acme/payments-api:v4.12.0`).
    pub name: String,
    /// Algorithm-to-hex digest map (deterministic `BTreeMap` ordering).
    pub digest: BTreeMap<String, String>,
}

/// Predicate body of `https://ironforge.dev/BuildTrustBundle/v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildTrustBundlePredicate {
    /// Cognitive-SLSA build provenance from `IRONFORGE` Plane A/B.
    pub cognitive_slsa: CognitiveSlsa,
    /// Handoff data consumed by `CAPLOCK`.
    pub caplock_handoff: CaplockHandoff,
    /// Handoff data consumed by `BULKHEAD`.
    pub bulkhead_handoff: BulkheadHandoff,
    /// Optional formal proof-lock reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_lock: Option<ProofLockRef>,
    /// EU Cyber Resilience Act (Reg. 2024/2847) compliance dossier.
    pub eu_cra_2027_dossier: EuCra2027Dossier,
}

/// Cognitive-SLSA provenance commitments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CognitiveSlsa {
    /// Digest of Plane A untrusted AI diff.
    pub plane_a_diff_digest: String,
    /// BLAKE3 Merkle root of hermetic `context.lock`.
    pub context_lock_root: String,
    /// Digest of TR39-normalized system prompt rules.
    pub tr39_prompt_digest: String,
    /// Digest of per-version `PkgGate` dependency lock.
    pub pkggate_lock_digest: String,
    /// Allowlisted model identifiers/digests permitted for this build.
    pub allowed_model_digests: Vec<String>,
    /// Trusted `IRONFORGE` Plane B runner identity URI.
    pub plane_b_builder_id: String,
}

/// `IRONFORGE` → `CAPLOCK` handoff commitments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaplockHandoff {
    /// Pinned MCP server URI → manifest BLAKE3 digest map (`BTreeMap` for canonical order).
    pub pinned_mcp_manifests: BTreeMap<String, String>,
    /// Tier-0 mutating / sensitive sinks requiring single-use `EBDP/v1` permits.
    pub tier0_ebdp_sinks: Vec<String>,
    /// Associated `IntentSeal/v1` transparency log references.
    pub intentseal_refs: Vec<String>,
}

/// Multi-tenant shared daemon declaration for `BULKHEAD` Shared-Daemon Split-Isolation (`w = ∞`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedDaemonProfile {
    /// True if this workload hosts multiple tenants in one OS process (NGINX/Envoy/JVM/Redis).
    pub is_multitenant: bool,
    /// Immutable ingress/database connection pool URIs that Dinic min-cut MUST NEVER sever.
    pub immutable_pools: Vec<String>,
}

/// Expected benign runtime edge declared at build time by `IRONFORGE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedServiceEdge {
    /// Process executable path (e.g., `/app/payments-api`).
    pub proc: String,
    /// Allowlisted downstream sink URIs (e.g., `tls://postgres-ledger:5432`, `file:/etc/app/cfg.yaml`).
    pub allow_sinks: Vec<String>,
}

/// Mapping from package PURL to vulnerable entry symbols for live RAM-KEV profiling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KevSymbolEntry {
    /// Package URL (e.g., `pkg:deb/debian/openssl@3.0.11`).
    pub purl: String,
    /// Entry-point symbols indicating active reachability when loaded in RAM.
    pub entry_symbols: Vec<String>,
}

/// `IRONFORGE` → `BULKHEAD` handoff payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkheadHandoff {
    /// Trusted ELF `NT_GNU_BUILD_ID` lowercase hex strings for binaries in this artifact.
    pub elf_build_ids: Vec<String>,
    /// Multi-tenant shared daemon profile (`w = ∞` immutable pools).
    pub shared_daemon_profile: SharedDaemonProfile,
    /// Expected service-to-sink edges forming the benign causal baseline.
    pub expected_service_edges: Vec<ExpectedServiceEdge>,
    /// Known-Exploited-Vulnerability symbol reachability entries.
    pub kev_symbol_map: Vec<KevSymbolEntry>,
    /// Optional OCI reference to compressed symbol digest map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_digest_map_oci: Option<String>,
}

/// Optional `PROOFLOCK` formal verification commitment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofLockRef {
    /// BLAKE3 digest of the proof bundle.
    pub digest: String,
    /// Whether the proof verified cleanly in Plane B.
    pub verified: bool,
}

/// EU Cyber Resilience Act (`EU-2024-2847`) compliance references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EuCra2027Dossier {
    /// Regulatory identifier (e.g., `EU-2024-2847`).
    pub regulation: String,
    /// CycloneDX SBOM reference URI.
    pub sbom_ref: String,
    /// SPDX 3.0 AI-BOM reference URI.
    pub aibom_ref: String,
    /// Continuous trust-boundary delta verdict.
    pub continuous_boundary_delta: String,
    /// Sigstore Rekor transparency log entry UUID.
    pub rekor_uuid: String,
}

/// Standard `in-toto` DSSE v1.0 envelope (`payload` and `signatures[].sig` use standard padded Base64).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseEnvelope {
    /// Media type of the raw decoded payload (e.g., `application/vnd.in-toto+json`).
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    /// Standard padded Base64 (RFC 4648 §4) of the canonical raw payload bytes.
    pub payload: String,
    /// One or more cryptographic signatures over `dsse_pae(payload_type, raw_payload)`.
    pub signatures: Vec<DsseSignature>,
}

/// Signature entry inside a DSSE v1.0 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignature {
    /// Key identifier: `"blake3:<64-lowercase-hex-of-32B-ed25519-verifying-key>"`.
    pub keyid: String,
    /// Standard padded Base64 (RFC 4648 §4) of the 64-byte Ed25519 signature over DSSE PAE.
    pub sig: String,
}

/// Verified raw DSSE payload returned by [`verify_dsse_envelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDssePayload {
    /// Decoded raw payload bytes.
    pub raw_payload: Vec<u8>,
    /// Canonical `"blake3:<64-hex>"` digest of `raw_payload`.
    pub payload_digest: String,
    /// Key ID of the trusted key that passed `verify_strict`.
    pub verified_keyid: String,
}

/// Verified `BuildTrustBundle/v1` statement with computed bundle digest and signing key ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBuildTrustBundle {
    /// Parsed and structurally validated `in-toto` Statement v1.
    pub statement: BuildTrustBundleStatement,
    /// Canonical `"blake3:<64-hex>"` digest of the JCS statement bytes.
    pub bundle_digest: String,
    /// Key ID of the trusted `IRONFORGE` Plane B key that passed `verify_strict`.
    pub verified_keyid: String,
}

impl VerifiedBuildTrustBundle {
    /// Borrow the `BULKHEAD` handoff section (`elf_build_ids`, `shared_daemon_profile`,
    /// `expected_service_edges`, `kev_symbol_map`).
    #[must_use]
    pub fn bulkhead_handoff(&self) -> &BulkheadHandoff {
        &self.statement.predicate.bulkhead_handoff
    }
}

/// Compute the exact DSSE v1.0 Pre-Authentication Encoding (PAE):
/// `DSSEv1 <len(payload_type)> <payload_type> <len(raw_payload)> <raw_payload>`.
#[must_use]
pub fn dsse_pae(payload_type: &str, raw_payload: &[u8]) -> Vec<u8> {
    let prefix = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        raw_payload.len()
    );
    let mut out = Vec::with_capacity(prefix.len() + raw_payload.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(raw_payload);
    out
}

/// Compute the canonical `"blake3:<64-hex>"` digest of a `BuildTrustBundleStatement`
/// serialized via RFC 8785 JCS.
pub fn compute_bundle_digest(
    statement: &BuildTrustBundleStatement,
) -> Result<String, ProtocolError> {
    let jcs = canonicalize_jcs(statement)?;
    Ok(blake3_digest_str(jcs.as_bytes()))
}

/// Compute `mcp_root = "blake3:" + hex(BLAKE3(JCS(pinned_mcp_manifests)))`.
pub fn compute_mcp_root(
    pinned_mcp_manifests: &BTreeMap<String, String>,
) -> Result<String, ProtocolError> {
    let jcs = canonicalize_jcs(pinned_mcp_manifests)?;
    Ok(blake3_digest_str(jcs.as_bytes()))
}

/// Compute deterministic `agent_checksum` (`IRONFORGE` → `CAPLOCK`) per `BuildTrustBundle/v1`.
pub fn compute_agent_checksum(
    statement: &BuildTrustBundleStatement,
    model_id_digest: &str,
) -> Result<String, ProtocolError> {
    let subject0 = statement
        .subject
        .first()
        .ok_or_else(|| ProtocolError::InvalidField {
            field: "subject",
            reason: "BuildTrustBundleStatement must contain at least one subject".to_owned(),
        })?;
    let sha256_hex = subject0
        .digest
        .get("sha256")
        .ok_or_else(|| ProtocolError::InvalidField {
            field: "subject[0].digest.sha256",
            reason: "missing required sha256 digest on primary subject".to_owned(),
        })?;
    let artifact_digest = format!("sha256:{sha256_hex}");
    let mcp_root = compute_mcp_root(&statement.predicate.caplock_handoff.pinned_mcp_manifests)?;
    let tr39_prompt_digest = &statement.predicate.cognitive_slsa.tr39_prompt_digest;

    let mut hasher = blake3::Hasher::new();
    hasher.update(CAPLOCK_CHECKSUM_DOMAIN_SEP);
    hasher.update(tr39_prompt_digest.as_bytes());
    hasher.update(b"\0");
    hasher.update(mcp_root.as_bytes());
    hasher.update(b"\0");
    hasher.update(model_id_digest.as_bytes());
    hasher.update(b"\0");
    hasher.update(artifact_digest.as_bytes());
    Ok(format!(
        "blake3:{}",
        hex::encode(hasher.finalize().as_bytes())
    ))
}

/// Sign any `Serialize` statement into a canonical DSSE v1.0 envelope using RFC 8785 JCS
/// and standard padded Base64 (RFC 4648 §4).
pub fn sign_dsse_statement<T: Serialize>(
    payload_type: &str,
    statement: &T,
    signing_key: &SigningKey,
) -> Result<DsseEnvelope, ProtocolError> {
    let raw_payload = canonicalize_jcs(statement)?.into_bytes();
    let pae = dsse_pae(payload_type, &raw_payload);
    let sig = signing_key.sign(&pae);
    let keyid = ed25519_keyid(&signing_key.verifying_key());
    Ok(DsseEnvelope {
        payload_type: payload_type.to_owned(),
        payload: STANDARD.encode(&raw_payload),
        signatures: vec![DsseSignature {
            keyid,
            sig: STANDARD.encode(sig.to_bytes()),
        }],
    })
}

/// Sign a `BuildTrustBundleStatement` into a DSSE v1.0 envelope (`application/vnd.in-toto+json`).
pub fn sign_build_trust_bundle(
    statement: &BuildTrustBundleStatement,
    signing_key: &SigningKey,
) -> Result<DsseEnvelope, ProtocolError> {
    sign_dsse_statement(DSSE_IN_TOTO_PAYLOAD_TYPE, statement, signing_key)
}

/// Verify a DSSE v1.0 envelope against a map of trusted `keyid -> VerifyingKey`.
///
/// Requires `envelope.payload_type == expected_payload_type` and at least one signature whose
/// `keyid` is present in `trusted_keys` and passes `VerifyingKey::verify_strict(&pae, &sig)`.
pub fn verify_dsse_envelope(
    envelope: &DsseEnvelope,
    expected_payload_type: &str,
    trusted_keys: &BTreeMap<String, VerifyingKey>,
) -> Result<VerifiedDssePayload, ProtocolError> {
    if envelope.payload_type != expected_payload_type {
        return Err(ProtocolError::SchemaMismatch {
            expected: expected_payload_type.to_owned(),
            actual: envelope.payload_type.clone(),
        });
    }
    if envelope.signatures.is_empty() {
        return Err(ProtocolError::UntrustedKey);
    }

    let raw_payload = STANDARD.decode(&envelope.payload)?;
    let pae = dsse_pae(&envelope.payload_type, &raw_payload);

    let mut tried_valid_sig_format = false;
    let mut first_decode_err: Option<ProtocolError> = None;
    for entry in &envelope.signatures {
        let Some(vk) = trusted_keys.get(&entry.keyid) else {
            continue;
        };
        let sig_bytes = match STANDARD.decode(&entry.sig) {
            Ok(bytes) => bytes,
            Err(err) => {
                if first_decode_err.is_none() {
                    first_decode_err = Some(ProtocolError::Base64(err));
                }
                continue;
            }
        };
        let raw_sig: [u8; 64] = match sig_bytes.try_into() {
            Ok(raw) => raw,
            Err(_) => {
                if first_decode_err.is_none() {
                    first_decode_err = Some(ProtocolError::MalformedSignature(
                        "DSSE Ed25519 signature must be 64 bytes".to_owned(),
                    ));
                }
                continue;
            }
        };
        tried_valid_sig_format = true;
        let sig = Signature::from_bytes(&raw_sig);
        if vk.verify_strict(&pae, &sig).is_ok() {
            return Ok(VerifiedDssePayload {
                payload_digest: blake3_digest_str(&raw_payload),
                raw_payload,
                verified_keyid: entry.keyid.clone(),
            });
        }
    }

    if tried_valid_sig_format {
        Err(ProtocolError::InvalidSignature)
    } else if let Some(err) = first_decode_err {
        Err(err)
    } else {
        Err(ProtocolError::UntrustedKey)
    }
}

/// Verify a DSSE-wrapped `BuildTrustBundle/v1` envelope against a map of trusted `IRONFORGE`
/// Plane B verifying keys, returning the validated `BuildTrustBundleStatement` and its
/// `bulkhead_handoff`.
pub fn verify_build_trust_bundle(
    envelope: &DsseEnvelope,
    trusted_keys: &BTreeMap<String, VerifyingKey>,
) -> Result<VerifiedBuildTrustBundle, ProtocolError> {
    let verified = verify_dsse_envelope(envelope, DSSE_IN_TOTO_PAYLOAD_TYPE, trusted_keys)?;
    let statement: BuildTrustBundleStatement = serde_json::from_slice(&verified.raw_payload)?;

    if statement.statement_type != IN_TOTO_STATEMENT_V1 {
        return Err(ProtocolError::SchemaMismatch {
            expected: IN_TOTO_STATEMENT_V1.to_owned(),
            actual: statement.statement_type,
        });
    }
    if statement.predicate_type != BUILD_TRUST_BUNDLE_PREDICATE_V1 {
        return Err(ProtocolError::SchemaMismatch {
            expected: BUILD_TRUST_BUNDLE_PREDICATE_V1.to_owned(),
            actual: statement.predicate_type,
        });
    }
    if statement.subject.is_empty() {
        return Err(ProtocolError::InvalidField {
            field: "subject",
            reason: "BuildTrustBundleStatement must contain at least one subject".to_owned(),
        });
    }

    Ok(VerifiedBuildTrustBundle {
        statement,
        bundle_digest: verified.payload_digest,
        verified_keyid: verified.verified_keyid,
    })
}

/// Convenience wrapper verifying a `BuildTrustBundle/v1` DSSE envelope against a single trusted key.
pub fn verify_build_trust_bundle_with_key(
    envelope: &DsseEnvelope,
    verifying_key: &VerifyingKey,
) -> Result<VerifiedBuildTrustBundle, ProtocolError> {
    let mut keys = BTreeMap::new();
    keys.insert(ed25519_keyid(verifying_key), *verifying_key);
    verify_build_trust_bundle(envelope, &keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jcs::tests::{
        identity_forged_sig_bytes, malleable_sig_add_l, small_order_identity_vk,
    };

    fn minimal_statement() -> BuildTrustBundleStatement {
        let mut digest = BTreeMap::new();
        digest.insert("sha256".to_owned(), "a".repeat(64));
        BuildTrustBundleStatement {
            statement_type: IN_TOTO_STATEMENT_V1.to_owned(),
            predicate_type: BUILD_TRUST_BUNDLE_PREDICATE_V1.to_owned(),
            subject: vec![Subject {
                name: "oci://registry.acme/app:v1".to_owned(),
                digest,
            }],
            predicate: BuildTrustBundlePredicate {
                cognitive_slsa: CognitiveSlsa {
                    plane_a_diff_digest: format!("blake3:{}", "1".repeat(64)),
                    context_lock_root: format!("blake3:{}", "2".repeat(64)),
                    tr39_prompt_digest: format!("blake3:{}", "3".repeat(64)),
                    pkggate_lock_digest: format!("blake3:{}", "4".repeat(64)),
                    allowed_model_digests: vec!["model@sha256:00".to_owned()],
                    plane_b_builder_id: "https://ironforge.dev/runner".to_owned(),
                },
                caplock_handoff: CaplockHandoff {
                    pinned_mcp_manifests: BTreeMap::new(),
                    tier0_ebdp_sinks: vec![],
                    intentseal_refs: vec![],
                },
                bulkhead_handoff: BulkheadHandoff {
                    elf_build_ids: vec![],
                    shared_daemon_profile: SharedDaemonProfile {
                        is_multitenant: false,
                        immutable_pools: vec![],
                    },
                    expected_service_edges: vec![],
                    kev_symbol_map: vec![],
                    symbol_digest_map_oci: None,
                },
                proof_lock: None,
                eu_cra_2027_dossier: EuCra2027Dossier {
                    regulation: "EU-2024-2847".to_owned(),
                    sbom_ref: "cyclonedx://00".to_owned(),
                    aibom_ref: "spdx://00".to_owned(),
                    continuous_boundary_delta: "MONOTONIC".to_owned(),
                    rekor_uuid: "00".to_owned(),
                },
            },
        }
    }

    #[test]
    fn dsse_ed25519_malleability_small_order_and_signature_length_checks() {
        let sk = SigningKey::from_bytes(&[0x33; 32]);
        let vk = sk.verifying_key();
        let stmt = minimal_statement();
        let env = sign_build_trust_bundle(&stmt, &sk).expect("sign");

        // Malleable signature (S' = S + L >= L) rejected by verify_strict
        let sig_bytes: [u8; 64] = STANDARD
            .decode(&env.signatures[0].sig)
            .expect("b64")
            .try_into()
            .expect("64 bytes");
        let mut malleable_env = env.clone();
        malleable_env.signatures[0].sig = STANDARD.encode(malleable_sig_add_l(sig_bytes));
        assert!(matches!(
            verify_build_trust_bundle_with_key(&malleable_env, &vk),
            Err(ProtocolError::InvalidSignature)
        ));

        // Small-order public key with forged (R = identity, S = 0) rejected
        let small_vk = small_order_identity_vk();
        let mut forged_env = env.clone();
        forged_env.signatures[0].keyid = ed25519_keyid(&small_vk);
        forged_env.signatures[0].sig = STANDARD.encode(identity_forged_sig_bytes());
        assert!(matches!(
            verify_build_trust_bundle_with_key(&forged_env, &small_vk),
            Err(ProtocolError::InvalidSignature)
        ));

        // Wrong signature lengths (63B, 65B) rejected with MalformedSignature
        for bad_len in [0usize, 63, 65] {
            let mut bad_len_env = env.clone();
            bad_len_env.signatures[0].sig = STANDARD.encode(vec![0u8; bad_len]);
            assert!(matches!(
                verify_build_trust_bundle_with_key(&bad_len_env, &vk),
                Err(ProtocolError::MalformedSignature(_))
            ));
        }

        // Unpadded base64 rejected
        let mut unpadded_env = env.clone();
        unpadded_env.signatures[0].sig = unpadded_env.signatures[0]
            .sig
            .trim_end_matches('=')
            .to_owned();
        assert!(matches!(
            verify_build_trust_bundle_with_key(&unpadded_env, &vk),
            Err(ProtocolError::Base64(_))
        ));

        // Empty signatures -> UntrustedKey; wrong payload_type -> SchemaMismatch
        let mut no_sigs = env.clone();
        no_sigs.signatures.clear();
        assert!(matches!(
            verify_build_trust_bundle_with_key(&no_sigs, &vk),
            Err(ProtocolError::UntrustedKey)
        ));
        let mut wrong_pt = env;
        wrong_pt.payload_type = "application/json".to_owned();
        assert!(matches!(
            verify_build_trust_bundle_with_key(&wrong_pt, &vk),
            Err(ProtocolError::SchemaMismatch { .. })
        ));
    }

    #[test]
    fn dsse_multi_signature_key_rotation_and_statement_structural_errors() {
        let sk1 = SigningKey::from_bytes(&[0x11; 32]);
        let sk2 = SigningKey::from_bytes(&[0x22; 32]);
        let vk1 = sk1.verifying_key();
        let vk2 = sk2.verifying_key();

        let stmt = minimal_statement();
        let env2 = sign_build_trust_bundle(&stmt, &sk2).expect("sign with sk2");

        // Multi-key envelope: first signature matches trusted vk1 but is malformed/corrupt;
        // second signature matches trusted vk2 and is valid -> MUST succeed via vk2!
        let mut multi_env = env2.clone();
        multi_env.signatures.insert(
            0,
            DsseSignature {
                keyid: ed25519_keyid(&vk1),
                sig: "!!!not-base64!!!".to_owned(),
            },
        );
        let mut trusted = BTreeMap::new();
        trusted.insert(ed25519_keyid(&vk1), vk1);
        trusted.insert(ed25519_keyid(&vk2), vk2);

        let verified = verify_build_trust_bundle(&multi_env, &trusted).expect("fallback to vk2");
        assert_eq!(verified.verified_keyid, ed25519_keyid(&vk2));

        // Structural validation failures on signed payloads
        let mut bad_stmt_type = minimal_statement();
        bad_stmt_type.statement_type = "https://example.com/wrong".to_owned();
        let env_bad_type = sign_build_trust_bundle(&bad_stmt_type, &sk1).expect("sign");
        assert!(matches!(
            verify_build_trust_bundle_with_key(&env_bad_type, &vk1),
            Err(ProtocolError::SchemaMismatch { .. })
        ));

        let mut bad_pred_type = minimal_statement();
        bad_pred_type.predicate_type = "https://example.com/wrong-pred".to_owned();
        let env_bad_pred = sign_build_trust_bundle(&bad_pred_type, &sk1).expect("sign");
        assert!(matches!(
            verify_build_trust_bundle_with_key(&env_bad_pred, &vk1),
            Err(ProtocolError::SchemaMismatch { .. })
        ));

        let mut empty_subj = minimal_statement();
        empty_subj.subject.clear();
        let env_no_subj = sign_build_trust_bundle(&empty_subj, &sk1).expect("sign");
        assert!(matches!(
            verify_build_trust_bundle_with_key(&env_no_subj, &vk1),
            Err(ProtocolError::InvalidField {
                field: "subject",
                ..
            })
        ));
        assert!(matches!(
            compute_agent_checksum(&empty_subj, "model"),
            Err(ProtocolError::InvalidField {
                field: "subject",
                ..
            })
        ));

        let mut no_sha = minimal_statement();
        no_sha.subject[0].digest.clear();
        assert!(matches!(
            compute_agent_checksum(&no_sha, "model"),
            Err(ProtocolError::InvalidField {
                field: "subject[0].digest.sha256",
                ..
            })
        ));
    }
}
