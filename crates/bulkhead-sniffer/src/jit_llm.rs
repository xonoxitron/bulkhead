//! Multi-Signal Behavioral Host JIT-LLM Egress Sniffer (`HONESTCUE`, `PROMPTSTEAL`, `PROMPTFLUX`).
//!
//! Catches fileless JIT-compiling / LLM-backed malware, linked local model implants, and
//! shadow-AI workloads attempting to bypass `CAPLOCK` via direct cloud inference APIs, raw IP /
//! CDN worker proxies, or unauthorized local inference servers (`11434` Ollama, `8000` vLLM,
//! `8080` llama.cpp).
//!
//! **NEVER relies solely on easily-spoofed TLS SNI.** Instead fuses three independent signal classes:
//! 1. **Endpoint / Port / HTTP Path / Header Fingerprinting** (`/v1/chat/completions`, `/v1/messages`,
//!    `/v1/responses`, `/api/generate`, `/api/chat`, `openai-version`, `anthropic-version`,
//!    `x-api-key`, `Bearer sk-`, raw-IP-without-SNI, local inference ports).
//! 2. **SSE Token-Stream Cadence & JSON-Chunk Structural Analysis** (`data: {"choices":[{"delta":`,
//!    `event: content_block_delta`, Ollama NDJSON, steady 15–120 ms inter-chunk token cadence).
//! 3. **Execution-Chain Correlation** (`CausalEdge` ancestry correlation): flags when an unapproved
//!    process (neither registered in `BuildTrustBundle` `allowed_llm_callers` nor carrying a
//!    cryptographically verified `X-Caplock-Lineage` header) performs inference and subsequently
//!    spawns a shell, compiler, `memfd`, anonymous `mmap(PROT_EXEC)`, or `bpf` load within the
//!    correlation window.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use bulkhead_protocol::{
    BuildTrustBundleStatement, BulkheadHandoff, CausalEdge, CausalOpCode, LineageTaintV1,
    OcsfSeverityId, TAINT_I_UNTRUSTED, TAINT_I_VIOLATION,
};
use serde::{Deserialize, Serialize};

use crate::alert::{AlertBuildParams, AlertKind, SnifferAlert};

/// Default lower bound (ms) of steady LLM token-streaming inter-chunk cadence.
pub const DEFAULT_CADENCE_MIN_MS: u64 = 15;
/// Default upper bound (ms) of steady LLM token-streaming inter-chunk cadence.
pub const DEFAULT_CADENCE_MAX_MS: u64 = 120;
/// Default minimum inter-chunk intervals required to classify a steady token cadence (4 chunks).
pub const DEFAULT_MIN_CADENCE_INTERVALS: usize = 3;
/// Default minimum fraction of intervals inside `[15, 120]` ms to classify steady token streaming.
pub const DEFAULT_MIN_IN_BAND_RATIO: f64 = 0.70;
/// Default maximum coefficient of variation (std_dev / mean) for steady token cadence.
pub const DEFAULT_MAX_CADENCE_CV: f64 = 0.85;
/// Default execution-chain correlation window in milliseconds (30 seconds).
pub const DEFAULT_CORRELATION_WINDOW_MS: u64 = 30_000;
/// Default maximum pending unauthorized inference records tracked in bounded memory.
pub const DEFAULT_MAX_PENDING_INFERENCES: usize = 4_096;
/// Default maximum tracked parent-child process ancestry links.
pub const DEFAULT_MAX_TRACKED_PROCESSES: usize = 16_384;
/// Default maximum active streaming flows buffered for incremental SSE analysis.
pub const DEFAULT_MAX_STREAMING_FLOWS: usize = 1_024;
/// Default maximum chunks retained per incremental streaming flow.
pub const DEFAULT_MAX_CHUNKS_PER_FLOW: usize = 32;
/// Default maximum ancestor walk depth when correlating child execution to parent inference.
pub const DEFAULT_MAX_ANCESTRY_DEPTH: usize = 8;
/// Default minimum local weight-blob mmap size (64 MiB) for RT-9 linked `llama.cpp` detection.
pub const DEFAULT_MIN_WEIGHT_MMAP_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum HTTP request body bytes inspected for structural LLM JSON cues.
const MAX_REQUEST_BODY_INSPECT_BYTES: usize = 65_536;
/// Maximum total SSE bytes reassembled across split TCP chunks per inspection call.
const MAX_STREAM_REASSEMBLY_BYTES: usize = 262_144;

/// Known commercial / cloud LLM inference API hostnames (used as corroborating signal, never alone).
pub const KNOWN_CLOUD_LLM_HOSTS: &[&str] = &[
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "openrouter.ai",
    "api.deepseek.com",
    "api.groq.com",
    "api.together.xyz",
    "api.mistral.ai",
    "api.x.ai",
    "api.fireworks.ai",
    "api.cohere.com",
];

/// Known local LLM inference server ports and their canonical service labels.
pub const KNOWN_LOCAL_INFERENCE_PORTS: &[(u16, &str)] =
    &[(11_434, "ollama"), (8_000, "vllm"), (8_080, "llamacpp")];

/// Unmistakable LLM inference HTTP API path patterns.
pub const KNOWN_LLM_API_PATHS: &[&str] = &[
    "/v1/chat/completions",
    "/v1/messages",
    "/v1/responses",
    "/v1/completions",
    "/api/generate",
    "/api/chat",
    ":generatecontent",
    ":streamgeneratecontent",
];

/// Shells, script interpreters, dynamic compilers, and stagers high-risk after unauthorized inference.
pub const SUSPICIOUS_EXEC_BINARIES: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "zsh",
    "ash",
    "ksh",
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
    "php",
    "gcc",
    "g++",
    "clang",
    "cc",
    "rustc",
    "go",
    "javac",
    "dotnet",
    "csc",
    "mcs",
    "powershell",
    "pwsh",
    "curl",
    "wget",
    "nc",
    "ncat",
    "socat",
    "chmod",
    "base64",
];

/// Local model weight file extensions tracked under RT-9 embedded inference detection.
const MODEL_WEIGHT_EXTENSIONS: &[&str] = &[".gguf", ".ggml", ".safetensors", ".onnx"];

/// Executable/code-synthesis cues observed inside streamed LLM token chunks.
const JIT_CODE_SYNTHESIS_MARKERS: &[&str] = &[
    "#!/bin/",
    "using system",
    "csharpcodeprovider",
    "import os",
    "subprocess",
    "os.system",
    "memfd_create",
    "chmod +x",
    "powershell",
    "eval(",
    "exec(",
];

/// Configuration for [`JitLlmSniffer`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JitLlmConfig {
    /// SPIFFE ID of the reporting `BULKHEAD` host node.
    pub node_spiffe_id: String,
    /// Optional 16-byte node-local SipHash-2-4 key authenticating `X-Caplock-Lineage` headers.
    /// When `None`, `X-Caplock-Lineage` headers are NEVER trusted (fail-closed against forgery).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_session_key: Option<[u8; 16]>,
    /// Allowlisted executable paths permitted to invoke LLM inference directly
    /// (seeded from `BuildTrustBundle/v1` and/or operator configuration).
    #[serde(default)]
    pub allowed_llm_callers: BTreeSet<String>,
    /// Optional trusted ELF `NT_GNU_BUILD_ID` set loaded from `BuildTrustBundle/v1`.
    /// When non-empty, an allowlisted caller presenting an untrusted ELF Build-ID is NOT exempted.
    #[serde(default)]
    pub trusted_elf_build_ids: BTreeSet<String>,
    /// Additional operator-configured cloud LLM hostnames.
    #[serde(default)]
    pub extra_llm_hosts: BTreeSet<String>,
    /// Additional operator-configured local inference ports.
    #[serde(default)]
    pub extra_local_ports: BTreeMap<u16, String>,
    /// Lower bound of steady token-streaming cadence in ms (default `15`).
    pub cadence_min_ms: u64,
    /// Upper bound of steady token-streaming cadence in ms (default `120`).
    pub cadence_max_ms: u64,
    /// Minimum number of inter-chunk intervals needed for cadence detection (default `3`).
    pub min_cadence_intervals: usize,
    /// Minimum fraction of intervals inside `[cadence_min_ms, cadence_max_ms]` (default `0.70`).
    pub min_in_band_ratio: f64,
    /// Maximum coefficient of variation (`std_dev / mean`) for steady cadence (default `0.85`).
    pub max_cadence_cv: f64,
    /// Execution-chain correlation window in milliseconds (default `30_000`).
    pub correlation_window_ms: u64,
    /// Hard cap on pending unauthorized inference records.
    pub max_pending_inferences: usize,
    /// Hard cap on tracked process parent-child edges.
    pub max_tracked_processes: usize,
    /// Hard cap on active incremental SSE streaming flows.
    pub max_streaming_flows: usize,
    /// Hard cap on buffered chunks per incremental SSE flow.
    pub max_chunks_per_flow: usize,
    /// Maximum ancestor depth walked during Signal 3 execution-chain correlation.
    pub max_ancestry_depth: usize,
    /// Minimum local weight-blob mmap size in bytes for RT-9 embedded model detection.
    pub min_weight_mmap_bytes: u64,
}

impl Default for JitLlmConfig {
    fn default() -> Self {
        Self {
            node_spiffe_id: "spiffe://bulkhead.local/ns/sec/sa/bulkheadd".to_owned(),
            lineage_session_key: None,
            allowed_llm_callers: BTreeSet::new(),
            trusted_elf_build_ids: BTreeSet::new(),
            extra_llm_hosts: BTreeSet::new(),
            extra_local_ports: BTreeMap::new(),
            cadence_min_ms: DEFAULT_CADENCE_MIN_MS,
            cadence_max_ms: DEFAULT_CADENCE_MAX_MS,
            min_cadence_intervals: DEFAULT_MIN_CADENCE_INTERVALS,
            min_in_band_ratio: DEFAULT_MIN_IN_BAND_RATIO,
            max_cadence_cv: DEFAULT_MAX_CADENCE_CV,
            correlation_window_ms: DEFAULT_CORRELATION_WINDOW_MS,
            max_pending_inferences: DEFAULT_MAX_PENDING_INFERENCES,
            max_tracked_processes: DEFAULT_MAX_TRACKED_PROCESSES,
            max_streaming_flows: DEFAULT_MAX_STREAMING_FLOWS,
            max_chunks_per_flow: DEFAULT_MAX_CHUNKS_PER_FLOW,
            max_ancestry_depth: DEFAULT_MAX_ANCESTRY_DEPTH,
            min_weight_mmap_bytes: DEFAULT_MIN_WEIGHT_MMAP_BYTES,
        }
    }
}

/// Recognized streaming token response protocol format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SseFormat {
    /// OpenAI / vLLM / OpenRouter / DeepSeek / Groq / Together `data: {"choices":[{"delta":...}]}`.
    #[serde(rename = "OPENAI_CHAT_DELTA")]
    OpenAiChatDelta,
    /// OpenAI Responses API `event: response.output_text.delta`.
    #[serde(rename = "OPENAI_RESPONSES_DELTA")]
    OpenAiResponsesDelta,
    /// Anthropic Messages API `event: content_block_delta`.
    #[serde(rename = "ANTHROPIC_CONTENT_BLOCK_DELTA")]
    AnthropicContentBlockDelta,
    /// Google Gemini `candidates[].content.parts[]` stream.
    #[serde(rename = "GEMINI_CANDIDATE_STREAM")]
    GeminiCandidateStream,
    /// Ollama NDJSON `{"model":...,"response|message":...,"done":...}`.
    #[serde(rename = "OLLAMA_NDJSON")]
    OllamaNdjson,
    /// llama.cpp server `data: {"content":...,"stop":...}`.
    #[serde(rename = "LLAMACPP_SSE")]
    LlamaCppSse,
}

impl SseFormat {
    /// Canonical uppercase signal label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiChatDelta => "SSE_OPENAI_DELTA",
            Self::OpenAiResponsesDelta => "SSE_OPENAI_RESPONSES_DELTA",
            Self::AnthropicContentBlockDelta => "SSE_ANTHROPIC_DELTA",
            Self::GeminiCandidateStream => "SSE_GEMINI_CANDIDATES",
            Self::OllamaNdjson => "STREAM_OLLAMA_NDJSON",
            Self::LlamaCppSse => "SSE_LLAMACPP_DELTA",
        }
    }
}

/// Single observed response chunk with arrival timestamp (ms).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseChunkObservation {
    /// Arrival timestamp in Unix or monotonic milliseconds.
    pub ts_ms: u64,
    /// UTF-8 SSE or NDJSON chunk bytes.
    pub payload: String,
}

/// Statistical summary of inter-chunk streaming cadence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CadenceStats {
    /// Total chunks observed.
    pub chunk_count: usize,
    /// Total valid non-negative inter-chunk intervals evaluated.
    pub interval_count: usize,
    /// Fraction of intervals falling inside `[cadence_min_ms, cadence_max_ms]`.
    pub in_band_ratio: f64,
    /// Mean inter-chunk interval in milliseconds.
    pub mean_interval_ms: f64,
    /// Minimum observed inter-chunk interval in milliseconds.
    pub min_interval_ms: u64,
    /// Maximum observed inter-chunk interval in milliseconds.
    pub max_interval_ms: u64,
    /// Coefficient of variation (`std_dev / mean`).
    pub coefficient_of_variation: f64,
    /// `true` if the chunk timing matches a steady LLM token-streaming pattern.
    pub matches_token_cadence: bool,
}

/// Signal Class 1 evaluation result: endpoint, port, HTTP path, headers, and lineage status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointFingerprint {
    /// Matched unmistakable LLM inference HTTP path, if any.
    pub matched_llm_path: Option<String>,
    /// Matched LLM-specific HTTP headers (normalized signal names).
    pub matched_llm_headers: Vec<String>,
    /// Matched known cloud LLM host (via `dst_addr` or `sni` — corroborating only).
    pub matched_llm_host: Option<String>,
    /// Matched known local inference port `(port, label)` (e.g. `(11434, "ollama")`).
    pub matched_local_port: Option<(u16, String)>,
    /// Destination address is loopback (`127.0.0.1`, `::1`, `localhost`).
    pub is_loopback: bool,
    /// Destination is a raw non-loopback IP literal with empty/missing SNI (SNI bypass evasion).
    pub raw_ip_without_sni: bool,
    /// Request body contained structured LLM JSON keys (`"model"` + `"messages"`/`"prompt"`).
    pub matched_llm_body_keys: bool,
    /// Caller presented a syntactically invalid or MAC-forged `X-Caplock-Lineage` header.
    pub forged_caplock_lineage: bool,
}

impl EndpointFingerprint {
    /// Returns `true` if Signal Class 1 strongly identifies an LLM inference endpoint
    /// *without* relying solely on SNI or generic ports like `8080`/`8000`.
    #[must_use]
    pub fn is_strong(&self) -> bool {
        if let Some(ref path) = self.matched_llm_path {
            // `/completion` alone is generic unless paired with local port, headers, or body keys.
            if path != "/completion" {
                return true;
            }
            if self.matched_local_port.is_some()
                || !self.matched_llm_headers.is_empty()
                || self.matched_llm_body_keys
            {
                return true;
            }
        }
        if self.matched_llm_headers.iter().any(|h| {
            matches!(
                h.as_str(),
                "HEADER_OPENAI_VERSION"
                    | "HEADER_ANTHROPIC_VERSION"
                    | "HEADER_AUTH_BEARER_SK"
                    | "HEADER_X_API_KEY_SK"
                    | "HEADER_X_GOOG_API_KEY"
            )
        }) {
            return true;
        }
        if !self.matched_llm_headers.is_empty()
            && (self.matched_llm_host.is_some()
                || self.matched_local_port.is_some()
                || self.matched_llm_body_keys
                || self.raw_ip_without_sni)
        {
            return true;
        }
        if let Some((port, _)) = self.matched_local_port {
            if port == 11_434 && (self.is_loopback || self.matched_llm_body_keys) {
                return true;
            }
        }
        if self.matched_llm_body_keys
            && (self.matched_llm_host.is_some()
                || self.matched_local_port.is_some()
                || self.raw_ip_without_sni)
        {
            return true;
        }
        if self.forged_caplock_lineage
            && (self.matched_llm_host.is_some()
                || self.matched_local_port.is_some()
                || self.matched_llm_path.is_some()
                || self.matched_llm_body_keys
                || self.raw_ip_without_sni)
        {
            return true;
        }
        false
    }

    /// Returns `true` if Signal Class 1 saw a weak corroborating LLM hint (never sufficient alone
    /// to emit a standalone alert, preventing SNI-only or generic port-8080 false positives).
    #[must_use]
    pub fn is_corroborating(&self) -> bool {
        self.matched_llm_host.is_some()
            || self.matched_llm_body_keys
            || self.matched_llm_path.is_some()
            || !self.matched_llm_headers.is_empty()
            || self.forged_caplock_lineage
            || matches!(self.matched_local_port, Some((11_434, _)))
    }
}

/// Signal Class 2 evaluation result: SSE/NDJSON chunk structure and inter-chunk cadence.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StreamFingerprint {
    /// Recognized LLM token stream wire format, if any.
    pub matched_format: Option<SseFormat>,
    /// Number of chunks matching recognized LLM delta structure.
    pub structured_chunk_hits: usize,
    /// Inter-chunk timing cadence analysis (requires >= `min_cadence_intervals + 1` chunks).
    pub cadence: Option<CadenceStats>,
    /// `true` if streamed tokens contain executable / JIT code-synthesis markers.
    pub contains_jit_code_markers: bool,
}

impl StreamFingerprint {
    /// Returns `true` if either structural SSE delta parsing or steady 15–120 ms cadence matched.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.matched_format.is_some()
            || self
                .cadence
                .as_ref()
                .is_some_and(|c| c.matches_token_cadence)
    }

    /// Returns `true` when BOTH structural LLM SSE delta markers AND steady token cadence matched
    /// (strong enough to catch SNI/path/header-obfuscated Cloudflare Worker proxies on its own!).
    #[must_use]
    pub fn is_strong_standalone(&self) -> bool {
        self.matched_format.is_some()
            && (self
                .cadence
                .as_ref()
                .is_some_and(|c| c.matches_token_cadence)
                || self.structured_chunk_hits >= 2
                || self.contains_jit_code_markers)
    }
}

/// HTTP/TLS/socket inference observation fed from `AgentSight` uprobes or L7 proxy telemetry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferenceObservation {
    /// Timestamp in Unix or monotonic milliseconds (same clock domain as `CausalEdge::ts_ns / 1_000_000`).
    pub ts_ms: u64,
    /// Subject task (`tgid << 32 | tid`).
    pub pid_tgid: u64,
    /// Causal parent task (`parent_tgid << 32 | parent_tid`).
    pub parent_pid_tgid: u64,
    /// Container/pod cgroup v2 ID.
    pub cgroup_id: u64,
    /// Socket cookie / kernel `obj_id`.
    pub sock_cookie: u64,
    /// Executable path of the calling process (e.g. `"/app/web-worker"`, `"/tmp/implant"`).
    pub proc_path: Option<String>,
    /// Optional ELF `NT_GNU_BUILD_ID` hex of the calling process.
    pub elf_build_id: Option<String>,
    /// Destination IP literal or hostname (e.g. `"203.0.113.55"`, `"127.0.0.1"`, `"api.openai.com"`).
    pub dst_addr: String,
    /// Destination TCP port (e.g. `443`, `11434`, `8000`, `8080`).
    pub dst_port: u16,
    /// Optional TLS SNI hostname (never relied upon in isolation).
    pub sni: Option<String>,
    /// Optional destination Autonomous System Number (ASN).
    pub dst_asn: Option<u32>,
    /// Optional HTTP method (e.g. `"POST"`).
    pub http_method: Option<String>,
    /// Optional HTTP request path (e.g. `"/v1/chat/completions"`, `"/api/generate"`).
    pub http_path: Option<String>,
    /// Observed HTTP request headers `(name, value)`.
    pub http_headers: Vec<(String, String)>,
    /// Optional HTTP request body snippet (bounded to 64 KiB during analysis).
    pub request_body: Option<String>,
    /// Observed SSE or NDJSON response chunks with arrival timestamps.
    pub sse_chunks: Vec<SseChunkObservation>,
    /// Pre-populated `lineage_epoch` from kernel `TASK_STORAGE` (`0` if none).
    pub lineage_epoch: u64,
    /// Confidentiality taint bitmask from kernel `TASK_STORAGE`.
    pub taint_c: u32,
    /// Integrity lattice taint bitmask from kernel `TASK_STORAGE`.
    pub taint_i: u16,
}

/// RT-9 observation of an unauthorized process memory-mapping a large local model weight blob
/// (`.gguf`, `.safetensors`, `.ggml`, `.onnx`) for linked `llama.cpp` / embedded inference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeightMmapObservation {
    /// Timestamp in milliseconds.
    pub ts_ms: u64,
    /// Subject task (`tgid << 32 | tid`).
    pub pid_tgid: u64,
    /// Parent task.
    pub parent_pid_tgid: u64,
    /// Cgroup v2 ID.
    pub cgroup_id: u64,
    /// Subject executable path.
    pub proc_path: Option<String>,
    /// Optional ELF `NT_GNU_BUILD_ID`.
    pub elf_build_id: Option<String>,
    /// Path of the mapped weight file (e.g. `"/tmp/qwen-7b-abliterated.gguf"`).
    pub file_path: String,
    /// Mapped region size in bytes.
    pub size_bytes: u64,
}

/// Optional userspace metadata accompanying a [`CausalEdge`] during Signal 3 correlation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessEdgeMeta {
    /// Executable path of `pid_tgid` (or newly exec'd binary on `CausalOpCode::Exec`).
    pub proc_path: Option<String>,
    /// Executable path of `parent_pid_tgid`.
    pub parent_proc_path: Option<String>,
    /// Target sink URI or file path (e.g. `"memfd:jit_payload"`, `"/bin/sh"`).
    pub target_uri: Option<String>,
    /// Optional verified 32-char lowercase hex `X-Caplock-Lineage`.
    pub lineage_hex: Option<String>,
}

/// Telemetry counters exported by [`JitLlmSniffer`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JitLlmStats {
    /// Total inference observations inspected.
    pub inferences_seen: u64,
    /// Authorized inferences exempted via valid `X-Caplock-Lineage` or `BuildTrustBundle`.
    pub authorized_bypassed: u64,
    /// Invalid or tampered `X-Caplock-Lineage` headers rejected.
    pub forged_lineages: u64,
    /// Unauthorized LLM beacons detected (Signal 1/2).
    pub beacons_detected: u64,
    /// Full execution-chain correlations detected (Signal 1/2 + Signal 3).
    pub exec_chains_detected: u64,
    /// Local embedded model weight-blob `mmap` seeds recorded (RT-9).
    pub weight_mmaps_recorded: u64,
    /// Currently active pending inference windows held in bounded memory.
    pub pending_inferences: usize,
    /// Currently tracked process ancestry entries held in bounded memory.
    pub tracked_processes: usize,
}

/// Internal bounded record remembering an unauthorized inference call for Signal 3 correlation.
#[derive(Debug, Clone)]
struct PendingInference {
    ts_ms: u64,
    pid_tgid: u64,
    parent_pid_tgid: u64,
    cgroup_id: u64,
    proc_path: Option<String>,
    sink_uri: String,
    lineage_epoch: u64,
    taint_c: u32,
    taint_i: u16,
    signals: Vec<String>,
    evidence_digests: BTreeMap<String, String>,
    strong_inference: bool,
}

/// Internal bounded chunk buffer for incremental streaming SSE observations.
#[derive(Debug, Clone)]
struct StreamingFlowState {
    base_obs: InferenceObservation,
    chunks: VecDeque<SseChunkObservation>,
    alerted: bool,
}

/// Lineage authorization outcome for an [`InferenceObservation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthDecision {
    /// Authorized via verified `X-Caplock-Lineage` (with no taint violation) or `BuildTrustBundle`.
    Authorized,
    /// Unauthorized (missing valid lineage and not in `allowed_llm_callers`).
    Unauthorized,
    /// Unauthorized AND presented a forged/invalid `X-Caplock-Lineage` header.
    ForgedLineage,
}

/// Multi-signal behavioral Host JIT-LLM Sniffer (`HONESTCUE` / `PROMPTSTEAL` / `PROMPTFLUX`).
#[derive(Debug, Clone)]
pub struct JitLlmSniffer {
    config: JitLlmConfig,
    /// Bounded map: `tgid -> PendingInference`.
    pending_inferences: HashMap<u64, PendingInference>,
    pending_order: VecDeque<u64>,
    /// Bounded map: `child_tgid -> parent_tgid` for multi-hop Signal 3 correlation.
    parent_map: HashMap<u64, u64>,
    parent_order: VecDeque<u64>,
    /// Bounded map: `flow_key -> StreamingFlowState` for incremental chunk-by-chunk SSE tracking.
    streaming_flows: HashMap<u64, StreamingFlowState>,
    streaming_order: VecDeque<u64>,
    stats: JitLlmStats,
}

impl Default for JitLlmSniffer {
    fn default() -> Self {
        Self::new(JitLlmConfig::default())
    }
}

impl JitLlmSniffer {
    /// Create a new [`JitLlmSniffer`] with the supplied bounded-memory configuration.
    #[must_use]
    pub fn new(config: JitLlmConfig) -> Self {
        Self {
            config,
            pending_inferences: HashMap::new(),
            pending_order: VecDeque::new(),
            parent_map: HashMap::new(),
            parent_order: VecDeque::new(),
            streaming_flows: HashMap::new(),
            streaming_order: VecDeque::new(),
            stats: JitLlmStats::default(),
        }
    }

    /// Borrow the active configuration.
    #[must_use]
    pub fn config(&self) -> &JitLlmConfig {
        &self.config
    }

    /// Borrow current telemetry counters.
    #[must_use]
    pub fn stats(&self) -> &JitLlmStats {
        &self.stats
    }

    /// Configure or rotate the 16-byte node-local SipHash-2-4 `X-Caplock-Lineage` verification key.
    pub fn set_lineage_session_key(&mut self, key: [u8; 16]) {
        self.config.lineage_session_key = Some(key);
    }

    /// Explicitly register an allowlisted executable path permitted to call LLM endpoints directly.
    pub fn register_allowed_llm_caller(&mut self, proc_path: impl Into<String>) {
        let p = proc_path.into();
        if !p.trim().is_empty() {
            self.config.allowed_llm_callers.insert(p);
        }
    }

    /// Load trusted ELF Build-IDs and any declared LLM callers from a verified
    /// `IRONFORGE` [`BuildTrustBundleStatement`].
    pub fn load_build_trust_bundle(&mut self, bundle: &BuildTrustBundleStatement) {
        self.load_bulkhead_handoff(&bundle.predicate.bulkhead_handoff);
    }

    /// Load trusted ELF Build-IDs and `expected_service_edges` targeting LLM sinks from a
    /// [`BulkheadHandoff`].
    pub fn load_bulkhead_handoff(&mut self, handoff: &BulkheadHandoff) {
        for build_id in &handoff.elf_build_ids {
            let norm = build_id.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                self.config.trusted_elf_build_ids.insert(norm);
            }
        }
        for edge in &handoff.expected_service_edges {
            if edge
                .allow_sinks
                .iter()
                .any(|sink| self.is_llm_sink_uri(sink))
            {
                self.config.allowed_llm_callers.insert(edge.proc.clone());
            }
        }
    }

    /// Run Signal Class 1 (Endpoint / Port / Path / Header / Body) fingerprinting without mutating state.
    #[must_use]
    pub fn analyze_endpoint(&self, obs: &InferenceObservation) -> EndpointFingerprint {
        let mut fp = EndpointFingerprint::default();
        let dst_norm = normalize_host(&obs.dst_addr);
        let sni_norm = obs
            .sni
            .as_deref()
            .map(normalize_host)
            .filter(|s| !s.is_empty());

        // Check loopback & raw IP without SNI (supports IPv4, bare/bracketed IPv6, port suffixes, trailing dots).
        if dst_norm == "localhost" {
            fp.is_loopback = true;
        } else if let Ok(ip) = IpAddr::from_str(&dst_norm) {
            if is_ip_loopback(ip) {
                fp.is_loopback = true;
            } else if sni_norm.is_none() {
                fp.raw_ip_without_sni = true;
            }
        }

        // Check cloud LLM hosts against dst_addr or SNI (corroborating only, never sole trigger).
        if let Some(host) = self.match_cloud_llm_host(&dst_norm) {
            fp.matched_llm_host = Some(host);
        } else if let Some(ref sni) = sni_norm {
            if let Some(host) = self.match_cloud_llm_host(sni) {
                fp.matched_llm_host = Some(host);
            }
        }

        // Check known local inference server ports (11434 Ollama, 8000 vLLM, 8080 llama.cpp).
        if let Some(label) = self.match_local_port(obs.dst_port) {
            fp.matched_local_port = Some((obs.dst_port, label));
        }

        // Check HTTP path against LLM inference endpoints.
        if let Some(ref raw_path) = obs.http_path {
            let path_norm = normalize_http_path(raw_path);
            for &known in KNOWN_LLM_API_PATHS {
                if path_norm.contains(known) {
                    fp.matched_llm_path = Some(known.to_owned());
                    break;
                }
            }
            if fp.matched_llm_path.is_none()
                && (path_norm == "/completion" || path_norm.ends_with("/completion"))
            {
                fp.matched_llm_path = Some("/completion".to_owned());
            }
        }

        // Check HTTP headers against LLM API conventions (including case-insensitive `Host:`).
        let mut header_tags = BTreeSet::new();
        for (name, val) in &obs.http_headers {
            let n = name.trim().to_ascii_lowercase();
            let v = val.trim();
            match n.as_str() {
                "host" => {
                    if fp.matched_llm_host.is_none() {
                        let host_norm = normalize_host(v);
                        if let Some(host) = self.match_cloud_llm_host(&host_norm) {
                            fp.matched_llm_host = Some(host);
                        }
                    }
                }
                "openai-version" | "openai-organization" | "openai-beta" => {
                    header_tags.insert("HEADER_OPENAI_VERSION".to_owned());
                }
                "anthropic-version" | "anthropic-beta" => {
                    header_tags.insert("HEADER_ANTHROPIC_VERSION".to_owned());
                }
                "x-goog-api-key" => {
                    header_tags.insert("HEADER_X_GOOG_API_KEY".to_owned());
                }
                "x-api-key" => {
                    if v.starts_with("sk-") || v.starts_with("gsk_") {
                        header_tags.insert("HEADER_X_API_KEY_SK".to_owned());
                    } else if !v.is_empty() {
                        header_tags.insert("HEADER_X_API_KEY".to_owned());
                    }
                }
                "authorization" => {
                    if let Some((scheme, rest)) = v.split_once(char::is_whitespace) {
                        if scheme.eq_ignore_ascii_case("bearer") {
                            let tok = rest.trim().to_ascii_lowercase();
                            if tok.starts_with("sk-") || tok.starts_with("gsk_") {
                                header_tags.insert("HEADER_AUTH_BEARER_SK".to_owned());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        fp.matched_llm_headers = header_tags.into_iter().collect();

        // Check bounded HTTP request body for LLM JSON structure (`model` + `messages`/`prompt`).
        if let Some(ref body) = obs.request_body {
            fp.matched_llm_body_keys = inspect_llm_request_body(body);
        }

        fp
    }

    /// Run Signal Class 2 (SSE JSON-chunk structure + 15–120 ms token cadence) without mutating state.
    #[must_use]
    pub fn analyze_stream(&self, chunks: &[SseChunkObservation]) -> StreamFingerprint {
        let mut fp = StreamFingerprint::default();
        if chunks.is_empty() {
            return fp;
        }

        let mut per_chunk_hits = 0usize;
        let reassembled_cow: Cow<'_, str>;

        if chunks.len() == 1 {
            // Single-chunk fast path: zero `timestamps` Vec and zero `reassembled` String allocs.
            let payload = &chunks[0].payload;
            if let Some(fmt) = detect_sse_chunk_format(payload) {
                fp.matched_format = Some(fmt);
                per_chunk_hits = 1;
            }
            if contains_jit_code_marker(payload) {
                fp.contains_jit_code_markers = true;
            }
            let take = floor_char_boundary(payload, MAX_STREAM_REASSEMBLY_BYTES);
            reassembled_cow = Cow::Borrowed(&payload[..take]);
        } else {
            let mut timestamps = Vec::with_capacity(chunks.len());
            let total_cap = chunks
                .iter()
                .map(|c| c.payload.len())
                .fold(0usize, usize::saturating_add)
                .min(MAX_STREAM_REASSEMBLY_BYTES);
            let mut reassembled = String::with_capacity(total_cap);

            for chunk in chunks {
                timestamps.push(chunk.ts_ms);
                if let Some(fmt) = detect_sse_chunk_format(&chunk.payload) {
                    if fp.matched_format.is_none() {
                        fp.matched_format = Some(fmt);
                    }
                    per_chunk_hits = per_chunk_hits.saturating_add(1);
                }
                if !fp.contains_jit_code_markers && contains_jit_code_marker(&chunk.payload) {
                    fp.contains_jit_code_markers = true;
                }
                if reassembled.len() < MAX_STREAM_REASSEMBLY_BYTES && !chunk.payload.is_empty() {
                    let remaining = MAX_STREAM_REASSEMBLY_BYTES - reassembled.len();
                    let take = floor_char_boundary(&chunk.payload, remaining);
                    reassembled.push_str(&chunk.payload[..take]);
                }
            }

            fp.cadence = self.analyze_cadence(&timestamps);
            reassembled_cow = Cow::Owned(reassembled);
        }

        // Reassemble raw TCP-split SSE frames (`\r\n\r\n` or `\n\n`, plus NDJSON lines) so
        // `data:` prefixes or JSON keys split across adjacent TCP chunks cannot evade Signal 2.
        let mut reassembled_hits = 0usize;
        if !reassembled_cow.is_empty() {
            let normalized: Cow<'_, str> = if reassembled_cow.contains("\r\n") {
                Cow::Owned(reassembled_cow.replace("\r\n", "\n"))
            } else {
                Cow::Borrowed(reassembled_cow.as_ref())
            };
            if !fp.contains_jit_code_markers
                && contains_jit_code_marker_bounded(&normalized, MAX_STREAM_REASSEMBLY_BYTES)
            {
                fp.contains_jit_code_markers = true;
            }
            for frame in normalized.split("\n\n") {
                let trimmed = frame.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let mut frame_line_hits = 0usize;
                for line in trimmed.lines() {
                    let lt = line.trim();
                    if lt.is_empty() {
                        continue;
                    }
                    let json_candidate =
                        if let Some(rest) = strip_ascii_prefix_ignore_case(lt, "data:") {
                            let data_val = rest.trim();
                            if data_val.eq_ignore_ascii_case("[done]") {
                                continue;
                            }
                            data_val
                        } else {
                            lt
                        };
                    if let Some(fmt) = detect_sse_json_object(json_candidate) {
                        if fp.matched_format.is_none() {
                            fp.matched_format = Some(fmt);
                        }
                        frame_line_hits = frame_line_hits.saturating_add(1);
                    }
                }
                if frame_line_hits > 0 {
                    reassembled_hits = reassembled_hits.saturating_add(frame_line_hits);
                } else if let Some(fmt) = detect_sse_chunk_format(trimmed) {
                    if fp.matched_format.is_none() {
                        fp.matched_format = Some(fmt);
                    }
                    reassembled_hits = reassembled_hits.saturating_add(1);
                }
            }
        }

        fp.structured_chunk_hits = per_chunk_hits.max(reassembled_hits);
        fp
    }

    /// Analyze arrival timestamps (ms) for steady LLM token-streaming inter-chunk cadence
    /// (default 15–120 ms band, >=70% in-band, bounded jitter).
    #[must_use]
    pub fn analyze_cadence(&self, timestamps_ms: &[u64]) -> Option<CadenceStats> {
        let min_intervals = self.config.min_cadence_intervals.max(1);
        if timestamps_ms.len() < min_intervals.saturating_add(1) {
            return None;
        }

        let mut intervals = Vec::with_capacity(timestamps_ms.len().saturating_sub(1));
        for pair in timestamps_ms.windows(2) {
            if pair[1] >= pair[0] {
                intervals.push(pair[1] - pair[0]);
            }
        }

        if intervals.len() < min_intervals {
            return None;
        }

        let mut in_band_count = 0usize;
        let mut min_dt = u64::MAX;
        let mut max_dt = 0u64;
        let mut sum = 0.0f64;

        for &dt in &intervals {
            if dt >= self.config.cadence_min_ms && dt <= self.config.cadence_max_ms {
                in_band_count = in_band_count.saturating_add(1);
            }
            if dt < min_dt {
                min_dt = dt;
            }
            if dt > max_dt {
                max_dt = dt;
            }
            sum += dt as f64;
        }

        let n = intervals.len() as f64;
        let mean = sum / n;
        let variance = intervals
            .iter()
            .map(|&dt| {
                let diff = (dt as f64) - mean;
                diff * diff
            })
            .sum::<f64>()
            / n;
        let std_dev = variance.sqrt();
        let cv = if mean > f64::EPSILON {
            std_dev / mean
        } else {
            f64::INFINITY
        };
        let in_band_ratio = (in_band_count as f64) / n;

        let matches_token_cadence = in_band_ratio >= self.config.min_in_band_ratio
            && mean >= (self.config.cadence_min_ms as f64)
            && mean <= (self.config.cadence_max_ms as f64)
            && cv <= self.config.max_cadence_cv;

        Some(CadenceStats {
            chunk_count: timestamps_ms.len(),
            interval_count: intervals.len(),
            in_band_ratio,
            mean_interval_ms: mean,
            min_interval_ms: min_dt,
            max_interval_ms: max_dt,
            coefficient_of_variation: cv,
            matches_token_cadence,
        })
    }

    /// Inspect an outbound LLM inference observation via multi-signal fusion (Signals 1 + 2),
    /// exempting cryptographically verified `CAPLOCK`-proxied lineages and `BuildTrustBundle`
    /// allowlisted callers.
    ///
    /// Records an active bounded correlation window for Signal 3 (`correlate_edge`) whenever an
    /// unauthorized workload exhibits LLM endpoint or token-stream signals.
    pub fn inspect_inference(&mut self, obs: &InferenceObservation) -> Option<SnifferAlert> {
        self.stats.inferences_seen = self.stats.inferences_seen.saturating_add(1);

        // Update parent-child process map if parent_pid_tgid is present.
        let tgid = pid_tgid_to_tgid(obs.pid_tgid);
        let parent_tgid = pid_tgid_to_tgid(obs.parent_pid_tgid);
        if tgid != 0 && parent_tgid != 0 && tgid != parent_tgid {
            self.record_parent_link(tgid, parent_tgid);
        }

        // Check authorization first: valid `X-Caplock-Lineage` or `BuildTrustBundle` allowlist.
        let auth = self.evaluate_authorization(obs);
        if auth == AuthDecision::Authorized {
            self.stats.authorized_bypassed = self.stats.authorized_bypassed.saturating_add(1);
            return None;
        }

        let mut ep = self.analyze_endpoint(obs);
        if auth == AuthDecision::ForgedLineage {
            ep.forged_caplock_lineage = true;
            self.stats.forged_lineages = self.stats.forged_lineages.saturating_add(1);
        }
        let stream = self.analyze_stream(&obs.sse_chunks);

        let sig1_strong = ep.is_strong();
        let sig1_corr = ep.is_corroborating();
        let sig2_active = stream.is_active();
        let sig2_standalone = stream.is_strong_standalone();

        // Completely ignore benign non-LLM traffic (e.g., regular HTTP on port 8080 `/healthz`).
        if !sig1_strong && !sig1_corr && !sig2_active {
            return None;
        }

        // Multi-signal alert gate: NEVER alert or seed Signal 3 on SNI-only or non-LLM
        // cadence-only traffic without corroboration!
        let should_alert = sig1_strong || sig2_standalone || (sig1_corr && sig2_active);
        if !should_alert {
            return None;
        }

        let sink_uri = format_inference_sink_uri(obs);
        let (signals, evidence_digests) = build_inference_signals_and_evidence(obs, &ep, &stream);

        // Record bounded pending inference window for Signal 3 execution-chain correlation.
        if tgid != 0 {
            self.insert_pending_inference(
                tgid,
                PendingInference {
                    ts_ms: obs.ts_ms,
                    pid_tgid: obs.pid_tgid,
                    parent_pid_tgid: obs.parent_pid_tgid,
                    cgroup_id: obs.cgroup_id,
                    proc_path: obs.proc_path.clone(),
                    sink_uri: sink_uri.clone(),
                    lineage_epoch: obs.lineage_epoch,
                    taint_c: obs.taint_c,
                    taint_i: obs.taint_i,
                    signals: signals.clone(),
                    evidence_digests: evidence_digests.clone(),
                    strong_inference: sig1_strong || sig2_standalone,
                },
            );
        }

        self.stats.beacons_detected = self.stats.beacons_detected.saturating_add(1);

        let (severity, confidence_bps) = compute_beacon_severity_confidence(&ep, &stream);
        let proc_label = obs.proc_path.as_deref().unwrap_or("<unknown-proc>");
        let title = if ep.matched_local_port.is_some() && ep.is_loopback {
            format!("Unauthorized local LLM inference beacon ({sink_uri})")
        } else if ep.raw_ip_without_sni {
            format!("Unauthorized direct-IP JIT-LLM beacon bypassing SNI ({sink_uri})")
        } else {
            format!("Unauthorized host JIT-LLM inference beacon ({sink_uri})")
        };
        let summary = format!(
            "Unapproved process `{proc_label}` (tgid={tgid}) contacted LLM inference target `{sink_uri}` without verified CAPLOCK lineage (signals: {})",
            signals.join(", ")
        );

        Some(SnifferAlert::build(AlertBuildParams {
            detected_at_ms: obs.ts_ms,
            node_spiffe_id: self.config.node_spiffe_id.clone(),
            kind: AlertKind::JitLlmBeacon,
            severity,
            confidence_bps,
            pid_tgid: obs.pid_tgid,
            parent_pid_tgid: obs.parent_pid_tgid,
            cgroup_id: obs.cgroup_id,
            lineage_epoch: obs.lineage_epoch,
            lineage_hex: None,
            taint_c: obs.taint_c,
            taint_i: obs.taint_i,
            proc_path: obs.proc_path.clone(),
            sink_uri: Some(sink_uri),
            title,
            summary,
            signals,
            evidence_digests,
            remediation: "SOFT_FENCE_AND_MINCUT".to_owned(),
        }))
    }

    /// Incrementally feed live SSE/NDJSON response chunks for an ongoing flow (`flow_key`, e.g.,
    /// kernel `sock_cookie`). Evaluates multi-signal fusion as soon as enough chunks arrive.
    pub fn record_sse_chunk(
        &mut self,
        flow_key: u64,
        base_obs: &InferenceObservation,
        chunk: SseChunkObservation,
    ) -> Option<SnifferAlert> {
        if !self.streaming_flows.contains_key(&flow_key) {
            self.evict_streaming_flows_if_needed();
            self.streaming_order.push_back(flow_key);
            self.streaming_flows.insert(
                flow_key,
                StreamingFlowState {
                    base_obs: base_obs.clone(),
                    chunks: VecDeque::new(),
                    alerted: false,
                },
            );
        }

        let eval_obs = {
            let state = self.streaming_flows.get_mut(&flow_key)?;
            let max_chunks = self.config.max_chunks_per_flow.max(1);
            while state.chunks.len() >= max_chunks {
                state.chunks.pop_front();
            }
            state.chunks.push_back(chunk);
            if state.alerted {
                return None;
            }
            let mut snapshot = state.base_obs.clone();
            snapshot.sse_chunks = state.chunks.iter().cloned().collect();
            if let Some(last) = snapshot.sse_chunks.last() {
                if last.ts_ms > snapshot.ts_ms {
                    snapshot.ts_ms = last.ts_ms;
                }
            }
            snapshot
        };

        let alert = self.inspect_inference(&eval_obs);
        if alert.is_some() {
            if let Some(state) = self.streaming_flows.get_mut(&flow_key) {
                state.alerted = true;
            }
        }
        alert
    }

    /// Record an RT-9 local embedded model weight-blob `mmap` (`.gguf` / `.safetensors` / `.onnx`
    /// >= `min_weight_mmap_bytes`) from an unauthorized process as a correlation seed for Signal 3.
    pub fn record_weight_mmap(&mut self, obs: &WeightMmapObservation) -> bool {
        if obs.size_bytes < self.config.min_weight_mmap_bytes {
            return false;
        }
        let lower_path = obs.file_path.trim().to_ascii_lowercase();
        let is_model_weight = MODEL_WEIGHT_EXTENSIONS
            .iter()
            .any(|ext| lower_path.ends_with(ext));
        if !is_model_weight {
            return false;
        }
        if self.is_allowed_caller(obs.proc_path.as_deref(), obs.elf_build_id.as_deref()) {
            return false;
        }

        let tgid = pid_tgid_to_tgid(obs.pid_tgid);
        let parent_tgid = pid_tgid_to_tgid(obs.parent_pid_tgid);
        if tgid != 0 && parent_tgid != 0 && tgid != parent_tgid {
            self.record_parent_link(tgid, parent_tgid);
        }
        if tgid == 0 {
            return false;
        }

        let mut evidence_digests = BTreeMap::new();
        evidence_digests.insert(
            "weight_file_path_blake3".to_owned(),
            format!(
                "blake3:{}",
                hex::encode(blake3::hash(obs.file_path.as_bytes()).as_bytes())
            ),
        );

        self.insert_pending_inference(
            tgid,
            PendingInference {
                ts_ms: obs.ts_ms,
                pid_tgid: obs.pid_tgid,
                parent_pid_tgid: obs.parent_pid_tgid,
                cgroup_id: obs.cgroup_id,
                proc_path: obs.proc_path.clone(),
                sink_uri: format!("file:{}", obs.file_path),
                lineage_epoch: 0,
                taint_c: 0,
                taint_i: 0,
                signals: vec![
                    "RT9_LOCAL_MODEL_WEIGHT_MMAP".to_owned(),
                    format!("WEIGHT_SIZE_MIB_{}", obs.size_bytes / (1024 * 1024)),
                ],
                evidence_digests,
                strong_inference: true,
            },
        );
        self.stats.weight_mmaps_recorded = self.stats.weight_mmaps_recorded.saturating_add(1);
        true
    }

    /// Signal Class 3: Correlate an incoming 64-byte kernel [`CausalEdge`] against recent
    /// unauthorized inference observations on the same process or its ancestor chain.
    ///
    /// Escalates to **`Critical`** [`AlertKind::JitLlmExecChain`] (`KillTriggerReason::JitLlmExec`)
    /// when a post-inference process (or descendant) performs `memfd`, anonymous `mmap(PROT_EXEC)`,
    /// shell/compiler `exec`, `bpf` load, or sensitive credential boundary access within
    /// `correlation_window_ms`.
    pub fn correlate_edge(
        &mut self,
        edge: &CausalEdge,
        meta: Option<&ProcessEdgeMeta>,
    ) -> Option<SnifferAlert> {
        let op = edge.op().ok()?;
        let tgid = edge.tgid() as u64;
        let parent_tgid = edge.parent_tgid() as u64;

        // Track original causal parent-child ancestry continuously on Fork (immutable across
        // double-fork reparenting to PID 1!) and on Exec only when no prior Fork parent exists.
        if tgid != 0
            && parent_tgid != 0
            && tgid != parent_tgid
            && (op == CausalOpCode::Fork
                || (op == CausalOpCode::Exec && !self.parent_map.contains_key(&tgid)))
        {
            self.record_parent_link(tgid, parent_tgid);
        }

        let exec_signal = classify_post_inference_edge(edge, op, meta)?;
        let edge_ms = edge.ts_ns / 1_000_000;

        // Walk current process and ancestor chain up to `max_ancestry_depth`.
        let matched_pending =
            self.find_pending_inference_for_ancestry(tgid, parent_tgid, edge_ms)?;

        self.stats.exec_chains_detected = self.stats.exec_chains_detected.saturating_add(1);

        let delta_ms = edge_ms.saturating_sub(matched_pending.ts_ms);
        let mut signals = matched_pending.signals.clone();
        signals.push(exec_signal.to_owned());
        signals.push("EXEC_CHAIN_CORRELATED".to_owned());
        if edge.is_anon_exec() && !signals.iter().any(|s| s == "EDGE_FLAG_ANON_EXEC") {
            signals.push("EDGE_FLAG_ANON_EXEC".to_owned());
        }

        let mut evidence_digests = matched_pending.evidence_digests.clone();
        let chain_summary = format!(
            "inf_tgid={}|exec_tgid={}|op={}|delta_ms={}",
            pid_tgid_to_tgid(matched_pending.pid_tgid),
            tgid,
            op.as_str(),
            delta_ms
        );
        evidence_digests.insert(
            "exec_chain_blake3".to_owned(),
            format!(
                "blake3:{}",
                hex::encode(blake3::hash(chain_summary.as_bytes()).as_bytes())
            ),
        );

        let exec_proc = meta
            .and_then(|m| m.proc_path.clone())
            .or_else(|| matched_pending.proc_path.clone());
        let exec_proc_label = exec_proc.as_deref().unwrap_or("<unknown-proc>");
        let target_label = meta
            .and_then(|m| m.target_uri.as_deref())
            .unwrap_or(&matched_pending.sink_uri);

        let confidence_bps = if matched_pending.strong_inference {
            9_900
        } else {
            9_400
        };

        let title = format!(
            "JIT-LLM execution chain detected ({exec_signal} within {delta_ms}ms of inference)"
        );
        let summary = format!(
            "Process `{exec_proc_label}` (tgid={tgid}) executed `{exec_signal}` ({} -> `{target_label}`) {delta_ms}ms after unauthorized LLM inference to `{}` by ancestor tgid={}",
            op.as_str(),
            matched_pending.sink_uri,
            pid_tgid_to_tgid(matched_pending.pid_tgid),
        );

        let lineage_epoch = if edge.lineage_epoch != 0 {
            edge.lineage_epoch
        } else {
            matched_pending.lineage_epoch
        };

        let parent_pid_tgid = if edge.parent_pid_tgid != 0 {
            edge.parent_pid_tgid
        } else {
            matched_pending.parent_pid_tgid
        };
        let cgroup_id = if edge.cgroup_id != 0 {
            edge.cgroup_id
        } else {
            matched_pending.cgroup_id
        };

        Some(SnifferAlert::build(AlertBuildParams {
            detected_at_ms: edge_ms,
            node_spiffe_id: self.config.node_spiffe_id.clone(),
            kind: AlertKind::JitLlmExecChain,
            severity: OcsfSeverityId::Critical,
            confidence_bps,
            pid_tgid: edge.pid_tgid,
            parent_pid_tgid,
            cgroup_id,
            lineage_epoch,
            lineage_hex: meta.and_then(|m| m.lineage_hex.clone()),
            taint_c: edge.taint_c | matched_pending.taint_c,
            taint_i: edge.taint_i | matched_pending.taint_i,
            proc_path: exec_proc,
            sink_uri: Some(matched_pending.sink_uri),
            title,
            summary,
            signals,
            evidence_digests,
            remediation: "IMMEDIATE_MINCUT_AND_EPOCH_REVOKE".to_owned(),
        }))
    }

    fn evaluate_authorization(&self, obs: &InferenceObservation) -> AuthDecision {
        // 1. Zero-alloc header pre-scan: avoid allocating/normalizing headers unless a
        //    `X-Caplock-Lineage` or W3C `baggage` caplock-lineage entry is actually present.
        let has_lineage_header = obs.http_headers.iter().any(|(k, v)| {
            let key = k.trim();
            key.eq_ignore_ascii_case("x-caplock-lineage")
                || (key.eq_ignore_ascii_case("baggage") && baggage_has_caplock_lineage(v))
        });

        if has_lineage_header {
            if let Some(ref session_key) = self.config.lineage_session_key {
                let normalized_headers: Vec<(&str, Cow<'_, str>)> = obs
                    .http_headers
                    .iter()
                    .filter_map(|(k, v)| {
                        let key = k.trim();
                        if key.eq_ignore_ascii_case("x-caplock-lineage") {
                            Some((key, Cow::Borrowed(v.as_str())))
                        } else if key.eq_ignore_ascii_case("baggage") {
                            Some((key, Cow::Owned(normalize_baggage_caplock_key(v))))
                        } else {
                            None
                        }
                    })
                    .collect();

                let hdr_iter = normalized_headers.iter().map(|(k, v)| (*k, v.as_ref()));
                match LineageTaintV1::parse_from_http_headers(hdr_iter, session_key) {
                    Ok(Some((lineage, _flags))) => {
                        let joined_c = obs.taint_c | lineage.taint_c;
                        let joined_i = obs.taint_i | lineage.taint_i;
                        let has_split_violation = (joined_c != 0
                            && (joined_i & TAINT_I_UNTRUSTED) != 0)
                            || (joined_i & TAINT_I_VIOLATION) != 0;
                        if !has_split_violation {
                            return AuthDecision::Authorized;
                        }
                        // Valid signature, but Hard Context Split is violated -> NEVER exempt!
                        return AuthDecision::Unauthorized;
                    }
                    Ok(None) | Err(_) => return AuthDecision::ForgedLineage,
                }
            }
        }

        // 2. Check `BuildTrustBundle` / operator `allowed_llm_callers` allowlist.
        if self.is_allowed_caller(obs.proc_path.as_deref(), obs.elf_build_id.as_deref()) {
            return AuthDecision::Authorized;
        }

        AuthDecision::Unauthorized
    }

    fn is_allowed_caller(&self, proc_path: Option<&str>, elf_build_id: Option<&str>) -> bool {
        let Some(proc_str) = proc_path else {
            return false;
        };
        if !self.config.allowed_llm_callers.contains(proc_str) {
            return false;
        }
        // Anti-spoofing: if trusted ELF Build-IDs were loaded and the caller provides an ELF
        // Build-ID, it MUST match the trusted BuildTrustBundle Build-ID set.
        if !self.config.trusted_elf_build_ids.is_empty() {
            if let Some(bid) = elf_build_id {
                let norm = bid.trim().to_ascii_lowercase();
                if !self.config.trusted_elf_build_ids.contains(&norm) {
                    return false;
                }
            }
        }
        true
    }

    fn match_cloud_llm_host(&self, candidate: &str) -> Option<String> {
        let host = normalize_host(candidate);
        if host.is_empty() {
            return None;
        }
        for &known in KNOWN_CLOUD_LLM_HOSTS {
            if host == known || host.ends_with(&format!(".{known}")) {
                return Some(host);
            }
        }
        if host.ends_with(".openai.azure.com")
            || (host.starts_with("bedrock-runtime.") && host.ends_with(".amazonaws.com"))
        {
            return Some(host);
        }
        if self.config.extra_llm_hosts.iter().any(|h| {
            let norm = normalize_host(h);
            !norm.is_empty() && (host == norm || host.ends_with(&format!(".{norm}")))
        }) {
            return Some(host);
        }
        None
    }

    fn match_local_port(&self, port: u16) -> Option<String> {
        for &(known_port, label) in KNOWN_LOCAL_INFERENCE_PORTS {
            if port == known_port {
                return Some(label.to_owned());
            }
        }
        self.config.extra_local_ports.get(&port).cloned()
    }

    fn is_llm_sink_uri(&self, uri: &str) -> bool {
        let lower = uri.trim().to_ascii_lowercase();
        if lower.starts_with("llm://") {
            return true;
        }
        for &host in KNOWN_CLOUD_LLM_HOSTS {
            if lower.contains(host) {
                return true;
            }
        }
        for &(port, _) in KNOWN_LOCAL_INFERENCE_PORTS {
            if lower.contains(&format!(":{port}")) {
                return true;
            }
        }
        self.config
            .extra_llm_hosts
            .iter()
            .any(|h| lower.contains(&h.to_ascii_lowercase()))
    }

    fn record_parent_link(&mut self, child_tgid: u64, parent_tgid: u64) {
        if !self.parent_map.contains_key(&child_tgid) {
            let cap = self.config.max_tracked_processes.max(1);
            while self.parent_map.len() >= cap {
                if let Some(oldest) = self.parent_order.pop_front() {
                    self.parent_map.remove(&oldest);
                } else {
                    break;
                }
            }
            self.parent_order.push_back(child_tgid);
        }
        self.parent_map.insert(child_tgid, parent_tgid);
        self.stats.tracked_processes = self.parent_map.len();
    }

    fn insert_pending_inference(&mut self, tgid: u64, record: PendingInference) {
        if !self.pending_inferences.contains_key(&tgid) {
            let cap = self.config.max_pending_inferences.max(1);
            while self.pending_inferences.len() >= cap {
                if let Some(oldest) = self.pending_order.pop_front() {
                    self.pending_inferences.remove(&oldest);
                } else {
                    break;
                }
            }
            self.pending_order.push_back(tgid);
        }
        self.pending_inferences.insert(tgid, record);
        self.stats.pending_inferences = self.pending_inferences.len();
    }

    fn evict_streaming_flows_if_needed(&mut self) {
        let cap = self.config.max_streaming_flows.max(1);
        while self.streaming_flows.len() >= cap {
            if let Some(oldest) = self.streaming_order.pop_front() {
                self.streaming_flows.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn find_pending_inference_for_ancestry(
        &self,
        tgid: u64,
        direct_parent_tgid: u64,
        edge_ms: u64,
    ) -> Option<PendingInference> {
        let mut queue = VecDeque::new();
        let mut visited = BTreeSet::new();
        if tgid != 0 {
            queue.push_back((tgid, 0usize));
        }

        while let Some((cursor, depth)) = queue.pop_front() {
            if cursor == 0 || !visited.insert(cursor) {
                continue;
            }
            if let Some(rec) = self.pending_inferences.get(&cursor) {
                if edge_ms >= rec.ts_ms
                    && (edge_ms - rec.ts_ms) <= self.config.correlation_window_ms
                {
                    return Some(rec.clone());
                }
            }
            if depth >= self.config.max_ancestry_depth {
                continue;
            }
            // Prefer the recorded original FORK parent (defeats double-fork reparenting to PID 1!),
            // and also explore direct_parent_tgid at depth 0 if it differs.
            if let Some(&recorded_parent) = self.parent_map.get(&cursor) {
                if recorded_parent != 0 && !visited.contains(&recorded_parent) {
                    queue.push_back((recorded_parent, depth + 1));
                }
            }
            if depth == 0 && direct_parent_tgid != 0 && !visited.contains(&direct_parent_tgid) {
                queue.push_back((direct_parent_tgid, depth + 1));
            }
        }
        None
    }
}

fn pid_tgid_to_tgid(pid_tgid: u64) -> u64 {
    pid_tgid >> 32
}

#[inline]
fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if needle_lower.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

fn inspect_llm_request_body(body: &str) -> bool {
    let slice = if body.len() > MAX_REQUEST_BODY_INSPECT_BYTES {
        &body.as_bytes()[..MAX_REQUEST_BODY_INSPECT_BYTES]
    } else {
        body.as_bytes()
    };
    // Zero-alloc ASCII-CI pre-check skips `serde_json::from_slice` on non-LLM HTTP bodies.
    if !contains_ascii_ci(slice, b"\"model\"") {
        return false;
    }
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(slice) {
        if let Some(obj) = val.as_object() {
            let has_model = obj.contains_key("model");
            let has_prompt_or_messages = obj.contains_key("messages")
                || obj.contains_key("prompt")
                || obj.contains_key("input")
                || obj.contains_key("contents");
            if has_model && has_prompt_or_messages {
                return true;
            }
        }
    }
    // Zero-alloc fallback for truncated uprobe slices: check canonical JSON field pairs.
    contains_ascii_ci(slice, b"\"messages\"")
        || contains_ascii_ci(slice, b"\"prompt\"")
        || contains_ascii_ci(slice, b"\"contents\"")
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let inner = match after_open.find(']') {
            Some(close_idx) => &after_open[..close_idx],
            None => after_open,
        };
        return inner.trim().trim_end_matches('.').to_owned();
    }
    let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
    let without_port = if colon_count == 1 {
        if let Some((h, p)) = trimmed.split_once(':') {
            if p.is_empty() || p.bytes().all(|b| b.is_ascii_digit()) {
                h
            } else {
                trimmed.as_str()
            }
        } else {
            trimmed.as_str()
        }
    } else {
        trimmed.as_str()
    };
    without_port.trim().trim_end_matches('.').to_owned()
}

fn is_ip_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn normalize_http_path(raw_path: &str) -> String {
    let no_frag = raw_path.split('#').next().unwrap_or(raw_path);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag).trim();
    let lower = no_query.to_ascii_lowercase();
    let mut collapsed = String::with_capacity(lower.len());
    let mut prev_slash = false;
    for ch in lower.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    if collapsed.len() > 1 {
        collapsed.trim_end_matches('/').to_owned()
    } else {
        collapsed
    }
}

fn baggage_has_caplock_lineage(val: &str) -> bool {
    val.split(',').any(|member| {
        member
            .split_once('=')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("caplock-lineage"))
    })
}

fn normalize_baggage_caplock_key(val: &str) -> String {
    val.split(',')
        .map(|member| {
            if let Some((k, rest)) = member.split_once('=') {
                if k.trim().eq_ignore_ascii_case("caplock-lineage") {
                    return format!("caplock-lineage={rest}");
                }
            }
            member.to_owned()
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let prefix_bytes = prefix.as_bytes();
    if s.as_bytes()
        .get(..prefix_bytes.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix_bytes))
    {
        Some(&s[prefix_bytes.len()..])
    } else {
        None
    }
}

fn detect_sse_json_object(json_candidate: &str) -> Option<SseFormat> {
    if !json_candidate.starts_with('{') {
        return None;
    }
    let val = serde_json::from_str::<serde_json::Value>(json_candidate).ok()?;
    let obj = val.as_object()?;
    if obj
        .get("choices")
        .and_then(|c| c.as_array())
        .is_some_and(|arr| {
            arr.iter()
                .any(|item| item.get("delta").is_some() || item.get("text").is_some())
        })
    {
        return Some(SseFormat::OpenAiChatDelta);
    }
    if obj
        .get("type")
        .and_then(|t| t.as_str())
        .is_some_and(|t| t == "content_block_delta")
    {
        return Some(SseFormat::AnthropicContentBlockDelta);
    }
    if obj
        .get("type")
        .and_then(|t| t.as_str())
        .is_some_and(|t| t == "response.output_text.delta")
    {
        return Some(SseFormat::OpenAiResponsesDelta);
    }
    if obj
        .get("candidates")
        .and_then(|c| c.as_array())
        .is_some_and(|arr| arr.iter().any(|item| item.get("content").is_some()))
    {
        return Some(SseFormat::GeminiCandidateStream);
    }
    if obj.contains_key("model")
        && obj.get("done").and_then(|d| d.as_bool()).is_some()
        && (obj.contains_key("response") || obj.contains_key("message"))
    {
        return Some(SseFormat::OllamaNdjson);
    }
    if obj.contains_key("content") && obj.get("stop").and_then(|s| s.as_bool()).is_some() {
        return Some(SseFormat::LlamaCppSse);
    }
    None
}

fn detect_sse_chunk_format(payload: &str) -> Option<SseFormat> {
    let bounded = &payload[..floor_char_boundary(payload, MAX_REQUEST_BODY_INSPECT_BYTES)];
    let bytes = bounded.as_bytes();

    if contains_ascii_ci(bytes, b"event: content_block_delta")
        || contains_ascii_ci(bytes, b"event:content_block_delta")
        || contains_ascii_ci(bytes, b"\"type\":\"content_block_delta\"")
        || contains_ascii_ci(bytes, b"\"type\": \"content_block_delta\"")
    {
        return Some(SseFormat::AnthropicContentBlockDelta);
    }

    if contains_ascii_ci(bytes, b"event: response.output_text.delta")
        || contains_ascii_ci(bytes, b"event:response.output_text.delta")
        || contains_ascii_ci(bytes, b"\"type\":\"response.output_text.delta\"")
        || contains_ascii_ci(bytes, b"\"type\": \"response.output_text.delta\"")
    {
        return Some(SseFormat::OpenAiResponsesDelta);
    }

    let mut joined_data = String::new();
    for line in bounded.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(evt) = strip_ascii_prefix_ignore_case(trimmed, "event:") {
            let evt_trimmed = evt.trim();
            if evt_trimmed.eq_ignore_ascii_case("content_block_delta") {
                return Some(SseFormat::AnthropicContentBlockDelta);
            }
            if evt_trimmed.eq_ignore_ascii_case("response.output_text.delta") {
                return Some(SseFormat::OpenAiResponsesDelta);
            }
            continue;
        }

        let json_candidate = if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "data:") {
            let data_val = rest.trim();
            if data_val.eq_ignore_ascii_case("[done]") {
                continue;
            }
            if !joined_data.is_empty() {
                joined_data.push('\n');
            }
            joined_data.push_str(data_val);
            data_val
        } else {
            trimmed
        };

        if let Some(fmt) = detect_sse_json_object(json_candidate) {
            return Some(fmt);
        }
    }

    // W3C SSE allows multi-line `data:` fields within a single event frame.
    if !joined_data.is_empty() {
        if let Some(fmt) = detect_sse_json_object(&joined_data) {
            return Some(fmt);
        }
    }

    // Truncated uprobe fallback (handles partial JSON slices captured by kernel probes).
    if contains_ascii_ci(bytes, b"\"choices\"") && contains_ascii_ci(bytes, b"\"delta\"") {
        return Some(SseFormat::OpenAiChatDelta);
    }
    if contains_ascii_ci(bytes, b"\"candidates\"") && contains_ascii_ci(bytes, b"\"parts\"") {
        return Some(SseFormat::GeminiCandidateStream);
    }
    if contains_ascii_ci(bytes, b"\"model\"")
        && contains_ascii_ci(bytes, b"\"done\"")
        && (contains_ascii_ci(bytes, b"\"response\"") || contains_ascii_ci(bytes, b"\"message\""))
    {
        return Some(SseFormat::OllamaNdjson);
    }
    None
}

fn jit_code_markers_ac() -> Option<&'static AhoCorasick> {
    static AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(JIT_CODE_SYNTHESIS_MARKERS)
            .ok()
    })
    .as_ref()
}

fn contains_jit_code_marker(payload: &str) -> bool {
    contains_jit_code_marker_bounded(payload, MAX_REQUEST_BODY_INSPECT_BYTES)
}

fn contains_jit_code_marker_bounded(payload: &str, max_bytes: usize) -> bool {
    let bounded = &payload[..floor_char_boundary(payload, max_bytes)];
    let bytes = bounded.as_bytes();
    if let Some(ac) = jit_code_markers_ac() {
        ac.is_match(bytes)
    } else {
        JIT_CODE_SYNTHESIS_MARKERS
            .iter()
            .any(|marker| contains_ascii_ci(bytes, marker.as_bytes()))
    }
}

fn classify_post_inference_edge(
    edge: &CausalEdge,
    op: CausalOpCode,
    meta: Option<&ProcessEdgeMeta>,
) -> Option<&'static str> {
    if edge.is_anon_exec() || op == CausalOpCode::Memfd {
        return Some("EXEC_MEMFD_ANON");
    }
    match op {
        CausalOpCode::MmapExec => Some("EXEC_MMAP_PROT_EXEC"),
        CausalOpCode::Bpf => Some("EXEC_BPF_LOAD"),
        CausalOpCode::Exec => {
            let bin = meta
                .and_then(|m| m.proc_path.as_deref().or(m.target_uri.as_deref()))
                .and_then(extract_basename)?;
            let bin_lower = bin.to_ascii_lowercase();
            if SUSPICIOUS_EXEC_BINARIES
                .iter()
                .any(|&s| bin_lower == s || bin_lower.starts_with("python3."))
            {
                Some("EXEC_SHELL_OR_COMPILER")
            } else {
                None
            }
        }
        CausalOpCode::Open | CausalOpCode::Connect | CausalOpCode::Tls if edge.taint_c != 0 => {
            Some("POST_INFERENCE_SECRET_ACCESS")
        }
        _ => None,
    }
}

fn extract_basename(path: &str) -> Option<&str> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let clean = trimmed
        .strip_prefix("file://")
        .or_else(|| trimmed.strip_prefix("file:"))
        .unwrap_or(trimmed);
    clean.rsplit('/').next().filter(|s| !s.is_empty())
}

fn format_inference_sink_uri(obs: &InferenceObservation) -> String {
    let scheme = if obs.dst_port == 443 || obs.sni.is_some() {
        "tls"
    } else {
        "http"
    };
    let raw_host = if obs.dst_addr.trim().is_empty() {
        obs.sni.as_deref().unwrap_or("unknown").trim()
    } else {
        obs.dst_addr.trim()
    };
    let path = obs.http_path.as_deref().unwrap_or("");
    let norm = normalize_host(raw_host);
    let display_host = if norm.is_empty() {
        "unknown".to_owned()
    } else if norm.contains(':') {
        format!("[{norm}]")
    } else {
        norm
    };
    format!("{scheme}://{display_host}:{}{path}", obs.dst_port)
}

fn build_inference_signals_and_evidence(
    obs: &InferenceObservation,
    ep: &EndpointFingerprint,
    stream: &StreamFingerprint,
) -> (Vec<String>, BTreeMap<String, String>) {
    let mut signals = Vec::new();
    let mut evidence = BTreeMap::new();

    if let Some(ref path) = ep.matched_llm_path {
        let tag = path
            .trim_start_matches('/')
            .replace(['/', ':', '-'], "_")
            .to_ascii_uppercase();
        signals.push(format!("PATH_{tag}"));
    }
    for hdr in &ep.matched_llm_headers {
        signals.push(hdr.clone());
    }
    if let Some(ref host) = ep.matched_llm_host {
        signals.push(format!(
            "HOST_{}",
            host.replace(['.', '-'], "_").to_ascii_uppercase()
        ));
    }
    if let Some((port, ref label)) = ep.matched_local_port {
        signals.push(format!(
            "LOCAL_PORT_{}_{}",
            port,
            label.to_ascii_uppercase()
        ));
    }
    if ep.raw_ip_without_sni {
        signals.push("RAW_IP_BYPASS_SNI".to_owned());
    }
    if ep.matched_llm_body_keys {
        signals.push("BODY_LLM_JSON_SCHEMA".to_owned());
    }
    if ep.forged_caplock_lineage {
        signals.push("FORGED_CAPLOCK_LINEAGE".to_owned());
    }
    if let Some(asn) = obs.dst_asn {
        signals.push(format!("DST_ASN_{asn}"));
    }
    if let Some(fmt) = stream.matched_format {
        signals.push(fmt.as_str().to_owned());
    }
    if let Some(ref cadence) = stream.cadence {
        if cadence.matches_token_cadence {
            signals.push("SSE_CADENCE_STEADY_15_120MS".to_owned());
        }
    }
    if stream.contains_jit_code_markers {
        signals.push("STREAM_JIT_CODE_SYNTHESIS".to_owned());
    }

    let endpoint_fingerprint_str = format!(
        "{}:{}|sni={}|path={}",
        obs.dst_addr,
        obs.dst_port,
        obs.sni.as_deref().unwrap_or(""),
        obs.http_path.as_deref().unwrap_or("")
    );
    evidence.insert(
        "endpoint_blake3".to_owned(),
        format!(
            "blake3:{}",
            hex::encode(blake3::hash(endpoint_fingerprint_str.as_bytes()).as_bytes())
        ),
    );
    if !obs.sse_chunks.is_empty() {
        let mut h = blake3::Hasher::new();
        for c in &obs.sse_chunks {
            h.update(&c.ts_ms.to_be_bytes());
            h.update(c.payload.as_bytes());
        }
        evidence.insert(
            "sse_stream_blake3".to_owned(),
            format!("blake3:{}", hex::encode(h.finalize().as_bytes())),
        );
    }

    (signals, evidence)
}

fn compute_beacon_severity_confidence(
    ep: &EndpointFingerprint,
    stream: &StreamFingerprint,
) -> (OcsfSeverityId, u16) {
    let mut score: u16 = 6_500;
    if ep.is_strong() {
        score = score.saturating_add(1_500);
    }
    if ep.raw_ip_without_sni {
        score = score.saturating_add(500);
    }
    if ep.forged_caplock_lineage {
        score = score.saturating_add(1_000);
    }
    if stream.matched_format.is_some() {
        score = score.saturating_add(1_000);
    }
    if stream
        .cadence
        .as_ref()
        .is_some_and(|c| c.matches_token_cadence)
    {
        score = score.saturating_add(500);
    }
    if stream.contains_jit_code_markers {
        score = score.saturating_add(500);
    }
    let confidence = score.min(9_800);
    let severity = if ep.forged_caplock_lineage
        || (ep.is_strong() && stream.is_active() && stream.contains_jit_code_markers)
    {
        OcsfSeverityId::Critical
    } else {
        OcsfSeverityId::High
    };
    (severity, confidence)
}
