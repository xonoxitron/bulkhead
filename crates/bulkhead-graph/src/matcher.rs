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
        self.trusted_elf_build_ids
            .contains(&build_id.to_ascii_lowercase())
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

    /// Export aggregated [`ObservedEdgeV1`] records as compact NDJSON (`wire_contracts_v1.md` §4.5).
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

fn sink_matches_pattern(sink_uri: &str, pattern: &str) -> bool {
    if pattern == sink_uri {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return sink_uri.starts_with(prefix);
    }
    false
}
