//! `BuildTrustBundle/v1` Expected-Edge Matcher & `ObservedEdgeV1` Exporter (`BULKHEAD` → `IRONFORGE`).
//!
//! Classifies runtime service edges against `IRONFORGE`'s signed `bulkhead_handoff`:
//! - `expected_service_edges`: benign baseline allowlist (supports exact URI & `*` suffix prefix rules)
//! - `shared_daemon_profile.immutable_pools`: shared multi-tenant pools (`w = ∞` in Dinic min-cut)
//! - `elf_build_ids`: trusted binary `NT_GNU_BUILD_ID` allowlist
//! - `kev_symbol_map`: package PURL → vulnerable entry-point symbols for RAM-KEV profiling
//!
//! Aggregates runtime observations into deduplicated [`ObservedEdgeV1`] records and exports
//! compact NDJSON or DSSE v1.0 signed statements back to `IRONFORGE`.

use std::collections::{BTreeMap, BTreeSet};

use bulkhead_protocol::{
    encode_observed_edges_ndjson, sign_observed_edges_dsse, BuildTrustBundleStatement,
    BulkheadHandoff, DsseEnvelope, ObservedEdgeV1, ObservedSinkKind, OCSF_CLASS_DETECTION_FINDING,
    OCSF_CLASS_NETWORK_ACTIVITY, OCSF_CLASS_PROCESS_ACTIVITY, OCSF_OBSERVED_EDGE_SCHEMA_V1,
    OCSF_VERSION, TAINT_I_UNTRUSTED, TAINT_I_VIOLATION,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::error::GraphError;

/// Reason an observed runtime edge was classified as unexpected / anomalous.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnomalyReason {
    /// Subject executable path was not declared in `expected_service_edges`.
    UnregisteredProcess {
        /// Observed process path.
        proc_path: String,
    },
    /// Subject executable contacted a sink URI outside its `allow_sinks` baseline.
    UnexpectedSink {
        /// Observed process path.
        proc_path: String,
        /// Observed sink URI.
        sink_uri: String,
    },
    /// Subject binary carried an ELF `NT_GNU_BUILD_ID` absent from `elf_build_ids`.
    UntrustedElfBuildId {
        /// Observed untrusted build ID.
        build_id: String,
    },
    /// Edge carried a confirmed `(C, I)` Hard Context Split taint violation.
    TaintViolation,
    /// Edge involved anonymous in-memory executable code (`memfd_create` / `PROT_EXEC`).
    AnonymousExecution,
}

/// Classification verdict for a runtime edge evaluated against `BuildTrustBundle/v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeClassification {
    /// Edge matches a build-time expected baseline rule (`expected_service_edges`).
    ExpectedBaseline {
        /// Matched `proc` rule.
        matched_proc: String,
        /// Matched `allow_sinks` pattern.
        matched_sink_rule: String,
    },
    /// Edge traverses a declared multi-tenant shared immutable pool (`w = ∞` in Dinic min-cut).
    SharedImmutablePool {
        /// Matched immutable pool URI.
        pool_uri: String,
    },
    /// Edge deviates from the verified `BuildTrustBundle/v1` baseline or violates security invariants.
    UnexpectedAnomalous {
        /// Specific reason for anomaly classification.
        reason: AnomalyReason,
    },
}

impl EdgeClassification {
    /// Returns `true` if the edge is consistent with the verified build baseline.
    #[must_use]
    pub const fn matches_baseline(&self) -> bool {
        matches!(
            self,
            Self::ExpectedBaseline { .. } | Self::SharedImmutablePool { .. }
        )
    }

    /// Returns `true` if this edge targets a shared immutable pool (`w = ∞`).
    #[must_use]
    pub const fn is_immutable_pool(&self) -> bool {
        matches!(self, Self::SharedImmutablePool { .. })
    }
}

/// Input parameters for recording a runtime observation into [`ExpectedEdgeMatcher`].
#[derive(Debug, Clone)]
pub struct ObservationInput<'a> {
    /// 32-char lowercase hex OpenTelemetry `trace_id`.
    pub trace_id: &'a str,
    /// Observation timestamp in Unix milliseconds.
    pub observed_at_ms: u64,
    /// Source executable path (e.g., `/app/payments-api`).
    pub source_proc: &'a str,
    /// Optional ELF `NT_GNU_BUILD_ID` lowercase hex.
    pub source_elf_build_id: Option<&'a str>,
    /// Optional entry-point / route hint for `IRONFORGE`.
    pub source_entry_hint: Option<&'a str>,
    /// Destination sink URI (e.g., `tls://postgres-ledger:5432`).
    pub sink_uri: &'a str,
    /// Sink category.
    pub sink_kind: ObservedSinkKind,
    /// Optional verified 32-char lowercase hex `X-Caplock-Lineage`.
    pub lineage_hex: Option<&'a str>,
    /// Confidentiality taint bitmask.
    pub taint_c: u32,
    /// Integrity taint lattice bitmask.
    pub taint_i: u16,
    /// True if observed from anonymous executable memory (`memfd`/`PROT_EXEC`).
    pub is_anon_exec: bool,
    /// Optional atomic forensics reproducer artifact reference.
    pub reproducer_ref: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ObservedAggKey {
    source_proc: String,
    sink_uri: String,
    sink_kind: String,
    matches_baseline: bool,
}

/// Matches live runtime edges against `BuildTrustBundle/v1` `bulkhead_handoff` profiles
/// and exports aggregated `ObservedEdgeV1` records back to `IRONFORGE`.
#[derive(Debug, Clone)]
pub struct ExpectedEdgeMatcher {
    node_spiffe_id: String,
    trusted_elf_build_ids: BTreeSet<String>,
    immutable_pools: BTreeSet<String>,
    is_multitenant: bool,
    expected_edges: BTreeMap<String, Vec<String>>,
    kev_symbol_map: BTreeMap<String, Vec<String>>,
    observed: BTreeMap<ObservedAggKey, ObservedEdgeV1>,
}

impl ExpectedEdgeMatcher {
    /// Construct an empty matcher bound to `node_spiffe_id`.
    #[must_use]
    pub fn new(node_spiffe_id: impl Into<String>) -> Self {
        Self {
            node_spiffe_id: node_spiffe_id.into(),
            trusted_elf_build_ids: BTreeSet::new(),
            immutable_pools: BTreeSet::new(),
            is_multitenant: false,
            expected_edges: BTreeMap::new(),
            kev_symbol_map: BTreeMap::new(),
            observed: BTreeMap::new(),
        }
    }

    /// Load a verified `BuildTrustBundle/v1` statement's `bulkhead_handoff`.
    pub fn load_bundle(&mut self, statement: &BuildTrustBundleStatement) {
        self.load_handoff(&statement.predicate.bulkhead_handoff);
    }

    /// Load a [`BulkheadHandoff`] directly (additive across multiple workloads on one host).
    pub fn load_handoff(&mut self, handoff: &BulkheadHandoff) {
        for bid in &handoff.elf_build_ids {
            self.trusted_elf_build_ids.insert(bid.to_ascii_lowercase());
        }
        if handoff.shared_daemon_profile.is_multitenant {
            self.is_multitenant = true;
        }
        for pool in &handoff.shared_daemon_profile.immutable_pools {
            self.immutable_pools.insert(pool.clone());
        }
        for rule in &handoff.expected_service_edges {
            let sinks = self.expected_edges.entry(rule.proc.clone()).or_default();
            for s in &rule.allow_sinks {
                if !sinks.contains(s) {
                    sinks.push(s.clone());
                }
            }
        }
        for kev in &handoff.kev_symbol_map {
            let syms = self.kev_symbol_map.entry(kev.purl.clone()).or_default();
            for sym in &kev.entry_symbols {
                if !syms.contains(sym) {
                    syms.push(sym.clone());
                }
            }
        }
    }

    /// Returns `true` if `build_id` is in the verified `elf_build_ids` allowlist.
    #[must_use]
    pub fn is_trusted_elf_build_id(&self, build_id: &str) -> bool {
        if build_id.bytes().all(|b| !b.is_ascii_uppercase()) {
            self.trusted_elf_build_ids.contains(build_id)
        } else {
            self.trusted_elf_build_ids
                .contains(&build_id.to_ascii_lowercase())
        }
    }

    /// Returns `true` if `sink_uri` is declared in `shared_daemon_profile.immutable_pools`.
    #[must_use]
    pub fn is_immutable_pool(&self, sink_uri: &str) -> bool {
        self.immutable_pools
            .iter()
            .any(|pool| sink_matches_pattern(sink_uri, pool))
    }

    /// Returns `true` if any loaded workload declares `shared_daemon_profile.is_multitenant == true`.
    #[must_use]
    pub const fn is_multitenant_host(&self) -> bool {
        self.is_multitenant
    }

    /// Look up vulnerable KEV entry symbols declared for a package PURL (`bh-kev` helper).
    #[must_use]
    pub fn kev_symbols_for_purl(&self, purl: &str) -> Option<&[String]> {
        self.kev_symbol_map.get(purl).map(Vec::as_slice)
    }

    /// Iterate all `(purl, entry_symbol)` pairs loaded from `BuildTrustBundle/v1` `kev_symbol_map`.
    #[must_use]
    pub fn all_kev_symbols(&self) -> Vec<(&str, &str)> {
        let mut pairs = Vec::new();
        for (purl, syms) in &self.kev_symbol_map {
            for sym in syms {
                pairs.push((purl.as_str(), sym.as_str()));
            }
        }
        pairs
    }

    /// Classify a runtime edge deterministically against loaded `BuildTrustBundle/v1` rules.
    #[must_use]
    pub fn classify(
        &self,
        proc_path: &str,
        elf_build_id: Option<&str>,
        sink_uri: &str,
        taint_c: u32,
        taint_i: u16,
        is_anon_exec: bool,
    ) -> EdgeClassification {
        // 1. Anonymous execution (`memfd_create` / `PROT_EXEC`) is always anomalous.
        if is_anon_exec {
            return EdgeClassification::UnexpectedAnomalous {
                reason: AnomalyReason::AnonymousExecution,
            };
        }

        // 2. Hard Context Split taint violation is always anomalous.
        if (taint_c != 0 && (taint_i & TAINT_I_UNTRUSTED) != 0)
            || (taint_i & TAINT_I_VIOLATION) != 0
        {
            return EdgeClassification::UnexpectedAnomalous {
                reason: AnomalyReason::TaintViolation,
            };
        }

        // 3. When trusted ELF build IDs are loaded and the process reports a build ID, verify it.
        if !self.trusted_elf_build_ids.is_empty() {
            if let Some(bid) = elf_build_id {
                if !self.is_trusted_elf_build_id(bid) {
                    return EdgeClassification::UnexpectedAnomalous {
                        reason: AnomalyReason::UntrustedElfBuildId {
                            build_id: bid.to_owned(),
                        },
                    };
                }
            }
        }

        // 4. Shared immutable pool check (`w = ∞` in Dinic min-cut).
        if let Some(pool) = self
            .immutable_pools
            .iter()
            .find(|p| sink_matches_pattern(sink_uri, p))
        {
            return EdgeClassification::SharedImmutablePool {
                pool_uri: pool.clone(),
            };
        }

        // 5. Expected service edge allowlist check.
        let Some(allowed_sinks) = self.expected_edges.get(proc_path) else {
            return EdgeClassification::UnexpectedAnomalous {
                reason: AnomalyReason::UnregisteredProcess {
                    proc_path: proc_path.to_owned(),
                },
            };
        };

        if let Some(rule) = allowed_sinks
            .iter()
            .find(|pattern| sink_matches_pattern(sink_uri, pattern))
        {
            EdgeClassification::ExpectedBaseline {
                matched_proc: proc_path.to_owned(),
                matched_sink_rule: rule.clone(),
            }
        } else {
            EdgeClassification::UnexpectedAnomalous {
                reason: AnomalyReason::UnexpectedSink {
                    proc_path: proc_path.to_owned(),
                    sink_uri: sink_uri.to_owned(),
                },
            }
        }
    }

    /// Classify and aggregate a runtime observation into the internal `ObservedEdgeV1` table
    /// ready for export back to `IRONFORGE`.
    pub fn record_observation(
        &mut self,
        input: &ObservationInput<'_>,
    ) -> (EdgeClassification, &ObservedEdgeV1) {
        let classification = self.classify(
            input.source_proc,
            input.source_elf_build_id,
            input.sink_uri,
            input.taint_c,
            input.taint_i,
            input.is_anon_exec,
        );
        let matches_baseline = classification.matches_baseline();
        let class_uid = if !matches_baseline {
            OCSF_CLASS_DETECTION_FINDING
        } else {
            match input.sink_kind {
                ObservedSinkKind::NetworkTls
                | ObservedSinkKind::NetworkTcp
                | ObservedSinkKind::CloudApi
                | ObservedSinkKind::AsyncBus => OCSF_CLASS_NETWORK_ACTIVITY,
                ObservedSinkKind::FileRead
                | ObservedSinkKind::FileWrite
                | ObservedSinkKind::IpcPipe
                | ObservedSinkKind::MemfdExec => OCSF_CLASS_PROCESS_ACTIVITY,
            }
        };

        let key = ObservedAggKey {
            source_proc: input.source_proc.to_owned(),
            sink_uri: input.sink_uri.to_owned(),
            sink_kind: format!("{:?}", input.sink_kind),
            matches_baseline,
        };

        let entry = self
            .observed
            .entry(key)
            .and_modify(|existing| {
                existing.count = existing.count.saturating_add(1);
                existing.observed_at_ms = existing.observed_at_ms.max(input.observed_at_ms);
                existing.first_seen_ms = existing.first_seen_ms.min(input.observed_at_ms);
                existing.last_seen_ms = existing.last_seen_ms.max(input.observed_at_ms);
                existing.taint_c |= input.taint_c;
                existing.taint_i |= input.taint_i;
                if existing.source_elf_build_id.is_none() {
                    existing.source_elf_build_id = input.source_elf_build_id.map(str::to_owned);
                }
                if existing.source_entry_hint.is_none() {
                    existing.source_entry_hint = input.source_entry_hint.map(str::to_owned);
                }
                if existing.lineage_hex.is_none() {
                    existing.lineage_hex = input.lineage_hex.map(str::to_owned);
                }
                if existing.reproducer_ref.is_none() {
                    existing.reproducer_ref = input.reproducer_ref.map(str::to_owned);
                }
            })
            .or_insert_with(|| ObservedEdgeV1 {
                schema: OCSF_OBSERVED_EDGE_SCHEMA_V1.to_owned(),
                ocsf_version: OCSF_VERSION.to_owned(),
                class_uid,
                trace_id: input.trace_id.to_owned(),
                observed_at_ms: input.observed_at_ms,
                node_spiffe_id: self.node_spiffe_id.clone(),
                source_proc: input.source_proc.to_owned(),
                source_elf_build_id: input.source_elf_build_id.map(str::to_owned),
                source_entry_hint: input.source_entry_hint.map(str::to_owned),
                sink_uri: input.sink_uri.to_owned(),
                sink_kind: input.sink_kind,
                lineage_hex: input.lineage_hex.map(str::to_owned),
                taint_c: input.taint_c,
                taint_i: input.taint_i,
                count: 1,
                first_seen_ms: input.observed_at_ms,
                last_seen_ms: input.observed_at_ms,
                matches_bundle_baseline: matches_baseline,
                reproducer_ref: input.reproducer_ref.map(str::to_owned),
            });

        (classification, entry)
    }

    /// Return aggregated [`ObservedEdgeV1`] records (optionally filtering to anomalous edges only).
    #[must_use]
    pub fn export_observed_edges(&self, unexpected_only: bool) -> Vec<ObservedEdgeV1> {
        self.observed
            .values()
            .filter(|e| !unexpected_only || !e.matches_bundle_baseline)
            .cloned()
            .collect()
    }

    /// Export aggregated [`ObservedEdgeV1`] records as compact NDJSON (`ObservedEdge/v1`).
    pub fn export_ndjson(&self, unexpected_only: bool) -> Result<String, GraphError> {
        let edges = self.export_observed_edges(unexpected_only);
        Ok(encode_observed_edges_ndjson(&edges)?)
    }

    /// Export aggregated [`ObservedEdgeV1`] records wrapped in a signed DSSE v1.0 `in-toto`
    /// envelope for cryptographically authenticated ingestion by `IRONFORGE`.
    pub fn export_dsse(
        &self,
        signing_key: &SigningKey,
        exported_at_ms: u64,
        unexpected_only: bool,
    ) -> Result<DsseEnvelope, GraphError> {
        let edges = self.export_observed_edges(unexpected_only);
        Ok(sign_observed_edges_dsse(
            &self.node_spiffe_id,
            exported_at_ms,
            edges,
            signing_key,
        )?)
    }

    /// Clear accumulated observation counters while preserving loaded `BuildTrustBundle/v1` rules.
    pub fn clear_observations(&mut self) {
        self.observed.clear();
    }
}

pub(crate) fn sink_matches_pattern(sink_uri: &str, pattern: &str) -> bool {
    if pattern == sink_uri {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        if let Some(suffix) = sink_uri.strip_prefix(prefix) {
            // Prevent directory traversal bypasses like `file:/etc/app/../../etc/shadow`
            // from matching a prefix wildcard rule such as `file:/etc/app/*`.
            return !suffix.split(['/', '\\']).any(|seg| seg == "..");
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use bulkhead_protocol::{
        verify_observed_edges_dsse, ExpectedServiceEdge, KevSymbolEntry, SharedDaemonProfile,
        TAINT_C_PII, TAINT_I_SIGNED,
    };

    use super::*;

    fn empty_handoff() -> BulkheadHandoff {
        BulkheadHandoff {
            elf_build_ids: vec![],
            shared_daemon_profile: SharedDaemonProfile {
                is_multitenant: false,
                immutable_pools: vec![],
            },
            expected_service_edges: vec![],
            kev_symbol_map: vec![],
            symbol_digest_map_oci: None,
        }
    }

    #[test]
    fn matcher_empty_bundle_dedup_wildcards_traversal_and_tampered_edges() {
        let sk = SigningKey::from_bytes(&[0x44; 32]);
        let vk = sk.verifying_key();

        // 1. Empty matcher & empty BuildTrustBundle handoff fail closed
        let mut matcher = ExpectedEdgeMatcher::new("spiffe://node");
        matcher.load_handoff(&empty_handoff());
        assert!(!matcher.is_multitenant_host());
        assert!(matcher.all_kev_symbols().is_empty());
        assert!(matches!(
            matcher.classify("/app/svc", None, "tls://db:5432", 0, TAINT_I_SIGNED, false),
            EdgeClassification::UnexpectedAnomalous {
                reason: AnomalyReason::UnregisteredProcess { .. }
            }
        ));
        assert_eq!(matcher.export_ndjson(false).expect("empty ndjson"), "");
        let empty_dsse = matcher.export_dsse(&sk, 0, false).expect("empty dsse");
        let verified_empty = verify_observed_edges_dsse(&empty_dsse, &vk).expect("verify");
        assert!(verified_empty.predicate.observed_edges.is_empty());

        // 2. Load handoff twice (additive dedup of rules & KEV symbols + case-insensitive ELF ID)
        let handoff = BulkheadHandoff {
            elf_build_ids: vec!["ABCDEF0123456789".to_owned()],
            shared_daemon_profile: SharedDaemonProfile {
                is_multitenant: true,
                immutable_pools: vec!["tcp://redis-*".to_owned()],
            },
            expected_service_edges: vec![
                ExpectedServiceEdge {
                    proc: "/app/svc".to_owned(),
                    allow_sinks: vec!["tls://db:5432".to_owned(), "file:/etc/app/*".to_owned()],
                },
                ExpectedServiceEdge {
                    proc: "/app/catchall".to_owned(),
                    allow_sinks: vec!["*".to_owned()],
                },
            ],
            kev_symbol_map: vec![KevSymbolEntry {
                purl: "pkg:deb/openssl@3.0".to_owned(),
                entry_symbols: vec!["SSL_do_handshake".to_owned()],
            }],
            symbol_digest_map_oci: None,
        };
        matcher.load_handoff(&handoff);
        matcher.load_handoff(&handoff);
        assert!(matcher.is_trusted_elf_build_id("abcdef0123456789"));
        assert!(matcher.is_trusted_elf_build_id("ABCDEF0123456789"));
        assert!(!matcher.is_trusted_elf_build_id(""));
        assert_eq!(matcher.all_kev_symbols().len(), 1);
        assert!(matcher.is_immutable_pool("tcp://redis-cluster:6379"));

        // 3. Exact, wildcard, catch-all, sibling prefix rejection, and path traversal rejection!
        assert!(matches!(
            matcher.classify(
                "/app/svc",
                Some("abcdef0123456789"),
                "tls://db:5432",
                0,
                0,
                false
            ),
            EdgeClassification::ExpectedBaseline { .. }
        ));
        assert!(matches!(
            matcher.classify("/app/svc", None, "file:/etc/app/v1..v2.yaml", 0, 0, false),
            EdgeClassification::ExpectedBaseline { .. }
        ));
        assert!(matches!(
            matcher.classify("/app/catchall", None, "https://any.example/v1", 0, 0, false),
            EdgeClassification::ExpectedBaseline { .. }
        ));
        // Sibling prefix must NOT match `file:/etc/app/*`
        assert!(matches!(
            matcher.classify("/app/svc", None, "file:/etc/app2/cfg.yaml", 0, 0, false),
            EdgeClassification::UnexpectedAnomalous {
                reason: AnomalyReason::UnexpectedSink { .. }
            }
        ));
        // Path traversal bypasses MUST NOT match `file:/etc/app/*`!
        for trav in [
            "file:/etc/app/../../etc/shadow",
            "file:/etc/app/..",
            "file:/etc/app/sub/..\\..\\etc\\shadow",
        ] {
            assert!(
                matches!(
                    matcher.classify("/app/svc", None, trav, 0, 0, false),
                    EdgeClassification::UnexpectedAnomalous {
                        reason: AnomalyReason::UnexpectedSink { .. }
                    }
                ),
                "expected traversal `{trav}` to be rejected"
            );
        }

        // 4. ObservedEdge deduplication merges counts, min/max timestamps, taint, and backfills
        let (c1, _) = matcher.record_observation(&ObservationInput {
            trace_id: "00000000000000000000000000000001",
            observed_at_ms: 2_000,
            source_proc: "/app/svc",
            source_elf_build_id: None,
            source_entry_hint: None,
            sink_uri: "tls://db:5432",
            sink_kind: ObservedSinkKind::NetworkTls,
            lineage_hex: None,
            taint_c: 0,
            taint_i: TAINT_I_SIGNED,
            is_anon_exec: false,
            reproducer_ref: None,
        });
        assert!(c1.matches_baseline());

        let (c2, merged) = matcher.record_observation(&ObservationInput {
            trace_id: "00000000000000000000000000000002",
            observed_at_ms: 1_000, // out-of-order earlier timestamp
            source_proc: "/app/svc",
            source_elf_build_id: Some("abcdef0123456789"),
            source_entry_hint: Some("POST /pay"),
            sink_uri: "tls://db:5432",
            sink_kind: ObservedSinkKind::NetworkTls,
            lineage_hex: Some("0194b8f27c417e200000000b0009b74b"),
            taint_c: TAINT_C_PII,
            taint_i: TAINT_I_SIGNED,
            is_anon_exec: false,
            reproducer_ref: Some("cra://r1"),
        });
        assert!(c2.matches_baseline());
        assert_eq!(merged.count, 2);
        assert_eq!(merged.first_seen_ms, 1_000);
        assert_eq!(merged.last_seen_ms, 2_000);
        assert_eq!(merged.observed_at_ms, 2_000);
        assert_eq!(merged.taint_c, TAINT_C_PII);
        assert_eq!(
            merged.source_elf_build_id.as_deref(),
            Some("abcdef0123456789")
        );
        assert_eq!(merged.source_entry_hint.as_deref(), Some("POST /pay"));
        assert_eq!(
            merged.lineage_hex.as_deref(),
            Some("0194b8f27c417e200000000b0009b74b")
        );
        assert_eq!(merged.reproducer_ref.as_deref(), Some("cra://r1"));

        // Same (proc, sink, kind) with taint violation creates SEPARATE anomalous record
        let (c3, _) = matcher.record_observation(&ObservationInput {
            trace_id: "00000000000000000000000000000003",
            observed_at_ms: 3_000,
            source_proc: "/app/svc",
            source_elf_build_id: Some("abcdef0123456789"),
            source_entry_hint: None,
            sink_uri: "tls://db:5432",
            sink_kind: ObservedSinkKind::NetworkTls,
            lineage_hex: None,
            taint_c: TAINT_C_PII,
            taint_i: TAINT_I_UNTRUSTED,
            is_anon_exec: false,
            reproducer_ref: None,
        });
        assert!(!c3.matches_baseline());
        assert_eq!(matcher.export_observed_edges(false).len(), 2);
        assert_eq!(matcher.export_observed_edges(true).len(), 1);

        // clear_observations clears records while keeping loaded bundle rules intact
        matcher.clear_observations();
        assert!(matcher.export_observed_edges(false).is_empty());
        assert!(matcher.is_trusted_elf_build_id("abcdef0123456789"));
    }

    mod prop_tests {
        use proptest::prelude::*;

        use super::*;

        fn arb_path_seg() -> impl Strategy<Value = String> {
            let ch = prop_oneof![
                prop::char::range('a', 'z'),
                prop::char::range('0', '9'),
                Just('-'),
                Just('_'),
                Just('.'),
            ];
            proptest::collection::vec(ch, 1..10)
                .prop_map(|v| v.into_iter().collect::<String>())
                .prop_filter("segment must not be ..", |s| s != "..")
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 128,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            #[test]
            fn prop_matcher_rejects_all_dotdot_path_traversal_variants(
                prefix_segs in proptest::collection::vec(arb_path_seg(), 1..4),
                before_segs in proptest::collection::vec(arb_path_seg(), 0..3),
                after_segs in proptest::collection::vec(arb_path_seg(), 0..3),
                use_backslash in any::<bool>(),
            ) {
                let sep = if use_backslash { "\\" } else { "/" };
                let base_prefix = format!("file:/{}/", prefix_segs.join("/"));
                let pattern = format!("{base_prefix}*");

                let mut suffix_parts = before_segs;
                suffix_parts.push("..".to_owned());
                suffix_parts.extend(after_segs);
                let traversal_uri = format!("{base_prefix}{}", suffix_parts.join(sep));

                prop_assert!(!sink_matches_pattern(&traversal_uri, &pattern));

                let mut matcher = ExpectedEdgeMatcher::new("spiffe://node");
                matcher.load_handoff(&BulkheadHandoff {
                    elf_build_ids: vec![],
                    shared_daemon_profile: SharedDaemonProfile {
                        is_multitenant: false,
                        immutable_pools: vec![],
                    },
                    expected_service_edges: vec![ExpectedServiceEdge {
                        proc: "/app/svc".to_owned(),
                        allow_sinks: vec![pattern],
                    }],
                    kev_symbol_map: vec![],
                    symbol_digest_map_oci: None,
                });
                let cls = matcher.classify("/app/svc", None, &traversal_uri, 0, TAINT_I_SIGNED, false);
                let rejected_sink = matches!(
                    cls,
                    EdgeClassification::UnexpectedAnomalous {
                        reason: AnomalyReason::UnexpectedSink { .. }
                    }
                );
                prop_assert!(rejected_sink, "expected UnexpectedSink for traversal {}", traversal_uri);
            }

            #[test]
            fn prop_matcher_wildcard_prefix_and_exact_semantics(
                prefix_segs in proptest::collection::vec(arb_path_seg(), 1..4),
                child_segs in proptest::collection::vec(arb_path_seg(), 1..4),
            ) {
                let base = format!("file:/{}/", prefix_segs.join("/"));
                let pattern = format!("{base}*");
                let safe_uri = format!("{base}{}", child_segs.join("/"));
                prop_assert!(sink_matches_pattern(&safe_uri, &pattern));
                prop_assert!(sink_matches_pattern(&safe_uri, &safe_uri));

                // Unrelated sibling root must never match the wildcard rule
                let other_uri = format!("file:/unrelated/{}", child_segs.join("/"));
                if !other_uri.starts_with(&base) {
                    prop_assert!(!sink_matches_pattern(&other_uri, &pattern));
                }
            }

            #[test]
            fn prop_matcher_taint_and_anon_exec_always_override_baseline(
                taint_c in 1u32..=u32::MAX,
                is_anon_exec in any::<bool>(),
                has_violation_bit in any::<bool>(),
                use_pool in any::<bool>(),
            ) {
                let mut matcher = ExpectedEdgeMatcher::new("spiffe://node");
                matcher.load_handoff(&BulkheadHandoff {
                    elf_build_ids: vec!["0123456789abcdef".to_owned()],
                    shared_daemon_profile: SharedDaemonProfile {
                        is_multitenant: true,
                        immutable_pools: vec!["tcp://postgres:5432".to_owned()],
                    },
                    expected_service_edges: vec![ExpectedServiceEdge {
                        proc: "/app/svc".to_owned(),
                        allow_sinks: vec!["tls://allowed:443".to_owned()],
                    }],
                    kev_symbol_map: vec![],
                    symbol_digest_map_oci: None,
                });

                let sink = if use_pool {
                    "tcp://postgres:5432"
                } else {
                    "tls://allowed:443"
                };
                let taint_i = if has_violation_bit {
                    TAINT_I_VIOLATION
                } else {
                    TAINT_I_UNTRUSTED
                };
                let cls = matcher.classify(
                    "/app/svc",
                    Some("0123456789abcdef"),
                    sink,
                    taint_c,
                    taint_i,
                    is_anon_exec,
                );
                if is_anon_exec {
                    let is_anon = matches!(
                        cls,
                        EdgeClassification::UnexpectedAnomalous {
                            reason: AnomalyReason::AnonymousExecution
                        }
                    );
                    prop_assert!(is_anon, "expected AnonymousExecution");
                } else {
                    let is_taint = matches!(
                        cls,
                        EdgeClassification::UnexpectedAnomalous {
                            reason: AnomalyReason::TaintViolation
                        }
                    );
                    prop_assert!(is_taint, "expected TaintViolation");
                }
            }
        }
    }
}
