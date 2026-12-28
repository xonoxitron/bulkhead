//! Native zero-dependency stdio JSON-RPC 2.0 Model Context Protocol (MCP) server (`bulkhead mcp`).
//!
//! Security guardrails:
//! - `#![forbid(unsafe_code)]`, zero external MCP crates, pure stdlib + workspace crates
//! - Strictly bounded stdio line reader (`MAX_MCP_LINE_BYTES = 1 MiB`) preventing unbounded OOM reads
//! - Embedded NUL byte rejection on every frame and path argument
//! - Strict workspace path confinement (`--workspace <DIR>`) blocking `..` traversal and symlink escapes
//! - Structured MCP tool error responses (`isError: true`) without crashing the stdio session
//!
//! Exposed tools:
//! 1. `inspect_config` - strict `#[serde(deny_unknown_fields)]` config validator (`bulkhead.toml`)
//! 2. `simulate_mincut` - collateral-capped Airlock Dinic min-cut simulation
//! 3. `verify_bee_shield` - cryptographic `.bee` manifest/payload or OCI tar capsule verifier
//! 4. `shadow_test_shield` - real `wasmi` `EnvoyWasm` or static-template dual-oracle shadow test + RT-5 watchdog
//! 5. `check_ram_kev` - live host `/proc/<pid>/maps` ELF RAM-KEV reachability audit
//! 6. `inspect_forensic_bundle` - EU CRA forensic bundle cryptographic audit + timeline reconstruction
//! 7. `init_config` - zero-friction `bulkhead.toml` preset generator (`linux-server|k8s-node|ai-host|gpu-farm`)
//!
//! Exposed `bulkhead://` resources:
//! - `bulkhead://doctor`
//! - `bulkhead://presets`
//! - `bulkhead://schema/config`
//! - `bulkhead://protocol/abi`

use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use bulkhead_daemon::{
    build_27s_breakout_graph, build_default_kev_catalog, build_graph_from_replay_records,
    load_build_trust_bundle_file, load_replay_edges_file, load_verifying_key_from_arg_or_file,
    now_unix_ms, now_unix_secs, EbpfPreflightReport,
};
use bulkhead_forensics::{
    load_forensic_bundle_for_analysis, reconstruct_forensic_timeline, render_forensic_html_report,
};
use bulkhead_kev::{
    build_reference_http_guard_envoy_wasm, AuthCohortWatchdog, BeeAdmissionConfig,
    BeeAdmissionVerifier, BeeEvaluationInput, BeeStaticPredicateRule, BeeStaticTemplateSpec,
    ExploitSample, KevCatalog, RamKevProfiler, ShadowGateEvaluator, ShadowTrafficSample,
    TrafficCohort, WatchdogConfig, WatchdogObservation, WatchdogVerdict, BEE_MAX_CAPSULE_BYTES,
    BEE_TEMPLATE_VERSION_V1, DEFAULT_ENVOY_WASM_MAX_FUEL, MAX_BEE_SHIELD_TTL_DAYS,
};
use bulkhead_mincut::{
    discover_compromised_sources, simulate_shadow_containment, AirlockConfig, ContainmentRequest,
};
use bulkhead_protocol::{
    BeeBackend, BeeShadowPolicy, BeeShieldManifest, CausalEdge, BEE_MANIFEST_SCHEMA_V1,
    PROTOCOL_VERSION,
};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::init::{validate_config_str, InitPreset};

/// Hard maximum size of a single stdio JSON-RPC line (`1 MiB`).
pub const MAX_MCP_LINE_BYTES: usize = 1024 * 1024;

/// Preferred MCP protocol version supported by `bulkhead mcp`.
pub const MCP_PROTOCOL_VERSION_PRIMARY: &str = "2025-11-25";

/// Previous MCP protocol version supported for backwards-compatible negotiation.
pub const MCP_PROTOCOL_VERSION_COMPAT: &str = "2025-06-18";

/// Options for `bulkhead mcp`.
#[derive(Debug, Clone)]
pub struct McpOptions {
    pub workspace: Option<PathBuf>,
}

/// Zero-dependency stdio MCP server instance anchored to a canonical workspace root.
#[derive(Debug, Clone)]
pub struct McpServer {
    workspace_root: PathBuf,
}

impl McpServer {
    /// Construct a new `McpServer` confined to `workspace_root` (canonicalized on startup).
    pub fn new(workspace_root: PathBuf) -> Result<Self> {
        let canonical = fs::canonicalize(&workspace_root).with_context(|| {
            format!(
                "failed canonicalizing MCP workspace `{}`",
                workspace_root.display()
            )
        })?;
        if !canonical.is_dir() {
            bail!("MCP workspace `{}` is not a directory", canonical.display());
        }
        Ok(Self {
            workspace_root: canonical,
        })
    }

    /// Confine an existing path strictly inside `workspace_root` (rejecting NULs, `..`, and symlink escapes).
    pub fn resolve_existing_path(&self, raw: &str) -> Result<PathBuf> {
        validate_raw_path_token(raw)?;
        let candidate = Path::new(raw);
        let joined = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            self.workspace_root.join(candidate)
        };
        let canonical = fs::canonicalize(&joined)
            .with_context(|| format!("path `{raw}` does not exist or cannot be resolved"))?;
        if !canonical.starts_with(&self.workspace_root) {
            bail!(
                "path `{raw}` escapes confined MCP workspace `{}`",
                self.workspace_root.display()
            );
        }
        Ok(canonical)
    }

    /// Confine a destination write path strictly inside `workspace_root` (handles non-existent leaf).
    pub fn resolve_write_path(&self, raw: &str) -> Result<PathBuf> {
        validate_raw_path_token(raw)?;
        let candidate = Path::new(raw);
        for comp in candidate.components() {
            if matches!(comp, Component::ParentDir) {
                bail!("path `{raw}` must not contain `..` parent traversal");
            }
        }
        let joined = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            self.workspace_root.join(candidate)
        };

        // Find deepest existing ancestor and verify it stays strictly within workspace_root.
        let mut cursor = joined.clone();
        let mut trailing: Vec<std::ffi::OsString> = Vec::new();
        while !cursor.exists() {
            let Some(name) = cursor.file_name() else {
                bail!("cannot resolve ancestor for `{raw}`");
            };
            trailing.push(name.to_os_string());
            let Some(parent) = cursor.parent() else {
                bail!("cannot resolve parent directory for `{raw}`");
            };
            cursor = parent.to_path_buf();
        }
        let mut resolved = fs::canonicalize(&cursor)
            .with_context(|| format!("failed canonicalizing ancestor for `{raw}`"))?;
        if !resolved.starts_with(&self.workspace_root) {
            bail!(
                "write path `{raw}` escapes confined MCP workspace `{}`",
                self.workspace_root.display()
            );
        }
        // Reject writing through an existing symlink leaf that points outside the workspace.
        if trailing.is_empty() {
            let meta = fs::symlink_metadata(&joined)?;
            if meta.file_type().is_symlink() {
                bail!("refusing to write through symlink `{raw}`");
            }
        }
        for name in trailing.into_iter().rev() {
            resolved.push(name);
        }
        if !resolved.starts_with(&self.workspace_root) {
            bail!(
                "write path `{raw}` escapes confined MCP workspace `{}`",
                self.workspace_root.display()
            );
        }
        Ok(resolved)
    }

    /// Resolve a pubkey argument: either 64-char hex directly OR a workspace-confined file path.
    fn resolve_verifying_key(
        &self,
        raw: &str,
        label: &'static str,
    ) -> Result<ed25519_dalek::VerifyingKey> {
        let trimmed = raw.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(load_verifying_key_from_arg_or_file(trimmed, label)?);
        }
        let confined = self.resolve_existing_path(trimmed)?;
        Ok(load_verifying_key_from_arg_or_file(
            confined
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("non-UTF8 key path"))?,
            label,
        )?)
    }

    /// Process a single raw JSON-RPC 2.0 request line.
    ///
    /// Returns `None` for notifications (no `id` field), or `Some(Value)` for a JSON-RPC response.
    pub fn handle_line(&self, line: &str) -> Option<Value> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.bytes().any(|b| b == 0) {
            return Some(jsonrpc_error(
                Value::Null,
                -32600,
                "invalid request: embedded NUL byte rejected",
            ));
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(err) => {
                return Some(jsonrpc_error(
                    Value::Null,
                    -32700,
                    &format!("parse error: {err}"),
                ));
            }
        };
        if req.jsonrpc.as_deref() != Some("2.0") {
            let id = req.id.unwrap_or(Value::Null);
            return Some(jsonrpc_error(
                id,
                -32600,
                "invalid request: jsonrpc must be \"2.0\"",
            ));
        }

        // JSON-RPC notifications (no `id`) MUST NOT produce a response.
        let id = req.id?;

        let params = req.params.unwrap_or_else(|| json!({}));
        let response = match req.method.as_str() {
            "initialize" => self.handle_initialize(&params),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(self.handle_tools_list()),
            "tools/call" => self.handle_tools_call(&params),
            "resources/list" => Ok(self.handle_resources_list()),
            "resources/read" => self.handle_resources_read(&params),
            other => {
                return Some(jsonrpc_error(
                    id,
                    -32601,
                    &format!("method not found: {other}"),
                ));
            }
        };

        match response {
            Ok(result) => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result
            })),
            Err(RpcDispatchError::InvalidParams(msg)) => Some(jsonrpc_error(id, -32602, &msg)),
            Err(RpcDispatchError::Internal(msg)) => Some(jsonrpc_error(id, -32603, &msg)),
        }
    }

    /// Run the stdio JSON-RPC loop over arbitrary `BufRead` + `Write` streams.
    pub fn serve_streams<R: BufRead, W: Write>(&self, mut reader: R, mut writer: W) -> Result<()> {
        let mut buf = Vec::with_capacity(4096);
        loop {
            buf.clear();
            match read_line_bounded(&mut reader, &mut buf, MAX_MCP_LINE_BYTES)? {
                LineReadStatus::Eof => break,
                LineReadStatus::Oversized => {
                    let err_resp = jsonrpc_error(
                        Value::Null,
                        -32600,
                        &format!(
                            "invalid request: line exceeds hard limit of {MAX_MCP_LINE_BYTES} bytes"
                        ),
                    );
                    writeln!(writer, "{}", serde_json::to_string(&err_resp)?)?;
                    writer.flush()?;
                    continue;
                }
                LineReadStatus::Line => {
                    let line = match std::str::from_utf8(&buf) {
                        Ok(s) => s,
                        Err(_) => {
                            let err_resp = jsonrpc_error(
                                Value::Null,
                                -32700,
                                "parse error: input frame is not valid UTF-8",
                            );
                            writeln!(writer, "{}", serde_json::to_string(&err_resp)?)?;
                            writer.flush()?;
                            continue;
                        }
                    };
                    if let Some(resp) = self.handle_line(line) {
                        writeln!(writer, "{}", serde_json::to_string(&resp)?)?;
                        writer.flush()?;
                    }
                }
            }
        }
        Ok(())
    }

    fn handle_initialize(&self, params: &Value) -> std::result::Result<Value, RpcDispatchError> {
        let requested = params
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or(MCP_PROTOCOL_VERSION_PRIMARY);
        let negotiated = match requested {
            MCP_PROTOCOL_VERSION_PRIMARY => MCP_PROTOCOL_VERSION_PRIMARY,
            MCP_PROTOCOL_VERSION_COMPAT => MCP_PROTOCOL_VERSION_COMPAT,
            _ => MCP_PROTOCOL_VERSION_PRIMARY,
        };
        Ok(json!({
            "protocolVersion": negotiated,
            "capabilities": {
                "tools": { "listChanged": false },
                "resources": { "subscribe": false, "listChanged": false }
            },
            "serverInfo": {
                "name": "bulkhead",
                "title": "BULKHEAD eBPF Containment, RAM-KEV, .bee Shield & Forensics MCP Server",
                "version": env!("CARGO_PKG_VERSION")
            },
            "instructions": "Confined BULKHEAD security operator server. Use inspect_config, simulate_mincut, verify_bee_shield, shadow_test_shield, check_ram_kev, inspect_forensic_bundle, and init_config. All filesystem paths are strictly confined to the server workspace."
        }))
    }

    fn handle_tools_list(&self) -> Value {
        json!({
            "tools": [
                {
                    "name": "inspect_config",
                    "description": "Strictly validate a bulkhead.toml configuration (inline TOML or workspace file) using #[serde(deny_unknown_fields)] and SHEARWALL v0.2.0 schema rules.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string", "description": "Workspace-confined path to bulkhead.toml" },
                            "toml": { "type": "string", "description": "Inline TOML configuration string to validate" }
                        },
                        "additionalProperties": false
                    },
                    "annotations": {
                        "readOnlyHint": true,
                        "destructiveHint": false,
                        "idempotentHint": true,
                        "openWorldHint": false
                    }
                },
                {
                    "name": "simulate_mincut",
                    "description": "Run collateral-capped Airlock Dinic min-cut simulation vs Naive Process-Kill and Naive Host Quarantine on the built-in 27s Breakout DAG or a workspace NDJSON trace.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "builtin_27s_breakout": { "type": "boolean", "default": true },
                            "graph_path": { "type": "string", "description": "Optional workspace-confined NDJSON/JSON causal edge graph path" },
                            "max_collateral": { "type": "number", "minimum": 0.0, "maximum": 1.0, "default": 0.05 }
                        },
                        "additionalProperties": false
                    },
                    "annotations": {
                        "readOnlyHint": true,
                        "destructiveHint": false,
                        "idempotentHint": true,
                        "openWorldHint": false
                    }
                },
                {
                    "name": "verify_bee_shield",
                    "description": "Cryptographically verify a post-disclosure .bee shield (OCI tar capsule or manifest + payload) with Ed25519, BLAKE3, public CVE/KEV, TTL <= 14d, and optional Wasm MVP checks.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "capsule_path": { "type": "string", "description": "Workspace-confined path to .bee OCI tar capsule" },
                            "manifest_path": { "type": "string", "description": "Workspace-confined path to BeeShieldManifest JSON" },
                            "payload_path": { "type": "string", "description": "Workspace-confined path to shield payload file" },
                            "pubkey": { "type": "string", "description": "Publisher Ed25519 verifying key (64-char hex or workspace path)" },
                            "allow_envoy_wasm": { "type": "boolean", "default": false },
                            "now": { "type": "integer", "description": "Optional Unix timestamp override (seconds)" }
                        },
                        "required": ["pubkey"],
                        "additionalProperties": false
                    },
                    "annotations": {
                        "readOnlyHint": true,
                        "destructiveHint": false,
                        "idempotentHint": true,
                        "openWorldHint": false
                    }
                },
                {
                    "name": "shadow_test_shield",
                    "description": "Execute real bounded wasmi EnvoyWasm bytecode (caisson_inspect_frame) or static-template dual-oracle shadow gate + RT-5 watchdog proof against exploit and benign payloads.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "mode": { "type": "string", "enum": ["envoy_wasm", "static_template"], "default": "envoy_wasm" },
                            "capsule_path": { "type": "string", "description": "Optional workspace-confined EnvoyWasm .bee OCI tar capsule" },
                            "pubkey": { "type": "string", "description": "Publisher Ed25519 verifying key when capsule_path is specified" },
                            "exploit_payloads_utf8": { "type": "array", "items": { "type": "string" }, "description": "UTF-8 exploit test payloads expected to be DENIED" },
                            "benign_payloads_utf8": { "type": "array", "items": { "type": "string" }, "description": "UTF-8 benign test payloads expected to be ALLOWED" },
                            "max_fuel": { "type": "integer", "minimum": 1, "maximum": 50000, "default": 10000 },
                            "auth_samples": { "type": "integer", "minimum": 1, "default": 500 },
                            "unauth_flood": { "type": "integer", "minimum": 0, "default": 500 }
                        },
                        "additionalProperties": false
                    },
                    "annotations": {
                        "readOnlyHint": true,
                        "destructiveHint": false,
                        "idempotentHint": true,
                        "openWorldHint": false
                    }
                },
                {
                    "name": "check_ram_kev",
                    "description": "Run live read-only Linux /proc/<pid>/maps ELF symbol reachability RAM-KEV audit with optional workspace KEV catalog and BuildTrustBundle/v1.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "pid": { "type": "integer", "minimum": 1, "description": "Optional Linux PID (defaults to /proc/self)" },
                            "catalog_path": { "type": "string", "description": "Optional workspace-confined KEV catalog JSON path" },
                            "bundle_path": { "type": "string", "description": "Optional workspace-confined BuildTrustBundle/v1 DSSE JSON path" },
                            "ironforge_pubkey": { "type": "string", "description": "Optional IRONFORGE Ed25519 verifying key" }
                        },
                        "additionalProperties": false
                    },
                    "annotations": {
                        "readOnlyHint": true,
                        "destructiveHint": false,
                        "idempotentHint": true,
                        "openWorldHint": false
                    }
                },
                {
                    "name": "inspect_forensic_bundle",
                    "description": "Verify and inspect a signed EU CRA <24h forensic .tar.gz bundle or snapshot directory, reconstructing chronological timeline, blast radius, persistence artifacts, and optional Mermaid or zero-JS HTML.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "bundle_path": { "type": "string", "description": "Workspace-confined path to .tar.gz forensic bundle or snapshot dir" },
                            "pubkey": { "type": "string", "description": "Optional Ed25519 verifying key to enforce strict DSSE verification" },
                            "include_mermaid": { "type": "boolean", "default": false },
                            "include_html": { "type": "boolean", "default": false }
                        },
                        "required": ["bundle_path"],
                        "additionalProperties": false
                    },
                    "annotations": {
                        "readOnlyHint": true,
                        "destructiveHint": false,
                        "idempotentHint": true,
                        "openWorldHint": false
                    }
                },
                {
                    "name": "init_config",
                    "description": "Generate a strict-schema-validated bulkhead.toml configuration for one of the four presets (linux-server, k8s-node, ai-host, gpu-farm), optionally writing it inside the confined workspace.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "preset": { "type": "string", "enum": ["linux-server", "k8s-node", "ai-host", "gpu-farm"], "default": "linux-server" },
                            "out_path": { "type": "string", "description": "Optional workspace-confined output path; if omitted, returns TOML without writing" },
                            "force": { "type": "boolean", "default": false }
                        },
                        "additionalProperties": false
                    },
                    "annotations": {
                        "readOnlyHint": false,
                        "destructiveHint": false,
                        "idempotentHint": true,
                        "openWorldHint": false
                    }
                }
            ]
        })
    }

    fn handle_resources_list(&self) -> Value {
        json!({
            "resources": [
                {
                    "uri": "bulkhead://doctor",
                    "name": "Host Kernel & eBPF Pre-Flight Diagnostics",
                    "description": "Live Linux kernel version, CO-RE BTF, BPF LSM, bpffs, capabilities, and bpf_jit_harden status.",
                    "mimeType": "application/json"
                },
                {
                    "uri": "bulkhead://presets",
                    "name": "Zero-Friction Config Presets",
                    "description": "All four strict-validated bulkhead.toml presets (linux-server, k8s-node, ai-host, gpu-farm).",
                    "mimeType": "application/json"
                },
                {
                    "uri": "bulkhead://schema/config",
                    "name": "Strict bulkhead.toml Schema Specification",
                    "description": "Complete SHEARWALL v0.2.0-aligned strict #[serde(deny_unknown_fields)] schema for bulkheadd & bulkhead serve.",
                    "mimeType": "application/json"
                },
                {
                    "uri": "bulkhead://protocol/abi",
                    "name": "BULKHEAD Binary & eBPF ABI Constants",
                    "description": "Wire & kernel ABI constants: CausalEdge 48B, X-Caplock-Lineage 16B SipHash-2-4, EnvoyWasm caisson_inspect_frame, .bee TTL limits.",
                    "mimeType": "application/json"
                }
            ]
        })
    }

    fn handle_resources_read(
        &self,
        params: &Value,
    ) -> std::result::Result<Value, RpcDispatchError> {
        let uri = params
            .get("uri")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcDispatchError::InvalidParams("missing required `uri`".to_owned()))?;

        let payload = match uri {
            "bulkhead://doctor" => serde_json::to_value(EbpfPreflightReport::probe_live())
                .map_err(|e| RpcDispatchError::Internal(e.to_string()))?,
            "bulkhead://presets" => {
                let items: Vec<Value> = InitPreset::all()
                    .into_iter()
                    .map(|p| {
                        json!({
                            "preset": p.as_str(),
                            "description": p.description(),
                            "toml": p.render_toml(),
                        })
                    })
                    .collect();
                json!({ "presets": items })
            }
            "bulkhead://schema/config" => json!({
                "schema_version": "bulkhead.config/v0.5.0",
                "deny_unknown_fields": true,
                "shearwall_v02_compatible": true,
                "sections": {
                    "daemon": ["mode", "ebpf_mode", "shadow_sim", "ram_kev", "max_blast_pct", "max_collateral_ratio", "ringbuf_backpressure_pct", "arena_max_mb", "node_spiffe_id", "proc_root", "sys_root", "bpf_dir", "bundle_path"],
                    "ipc": ["trigger_socket", "caplock_control_socket"],
                    "shields": ["post_disclosure_bee_enabled", "max_ttl_days", "require_auth_cohort_shadow", "auth_cohort_watchdog_ms"],
                    "telemetry": ["ocsf_export_endpoint", "siem_compression_enabled", "metrics_addr"],
                    "kspp_alignment": ["unprivileged_bpf_disabled", "bpf_jit_harden", "scoped_capabilities", "conflict_dag_note"],
                    "frontier_vault": ["monitor_weight_mmap_reads", "block_unauthorized_checkpoint_egress", "enforce_gpu_hbm_epilog_verification", "rand_sl_tier"]
                }
            }),
            "bulkhead://protocol/abi" => json!({
                "version": env!("CARGO_PKG_VERSION"),
                "protocol_version": PROTOCOL_VERSION,
                "causal_edge_bytes": std::mem::size_of::<CausalEdge>(),
                "x_caplock_lineage_bytes": 16,
                "x_caplock_lineage_mac": "SipHash-2-4-12bit",
                "bpf_peak_stack_budget_bytes": 48,
                "bee_max_ttl_days": MAX_BEE_SHIELD_TTL_DAYS,
                "bee_max_capsule_bytes": BEE_MAX_CAPSULE_BYTES,
                "envoy_wasm_entrypoint": "caisson_inspect_frame(ptr: i32, len: i32) -> i32",
                "wasmi_default_max_fuel": DEFAULT_ENVOY_WASM_MAX_FUEL,
                "wasmi_max_memory_bytes": 1024 * 1024,
            }),
            other => {
                return Err(RpcDispatchError::InvalidParams(format!(
                    "unknown resource URI `{other}`"
                )));
            }
        };

        let text = serde_json::to_string_pretty(&payload)
            .map_err(|e| RpcDispatchError::Internal(e.to_string()))?;
        Ok(json!({
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": text
                }
            ]
        }))
    }

    fn handle_tools_call(&self, params: &Value) -> std::result::Result<Value, RpcDispatchError> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcDispatchError::InvalidParams("missing tool `name`".to_owned()))?;
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let outcome = match name {
            "inspect_config" => self.tool_inspect_config(&args),
            "simulate_mincut" => self.tool_simulate_mincut(&args),
            "verify_bee_shield" => self.tool_verify_bee_shield(&args),
            "shadow_test_shield" => self.tool_shadow_test_shield(&args),
            "check_ram_kev" => self.tool_check_ram_kev(&args),
            "inspect_forensic_bundle" => self.tool_inspect_forensic_bundle(&args),
            "init_config" => self.tool_init_config(&args),
            other => {
                return Err(RpcDispatchError::InvalidParams(format!(
                    "unknown tool `{other}`"
                )));
            }
        };

        match outcome {
            Ok(structured) => {
                let text = serde_json::to_string_pretty(&structured)
                    .map_err(|e| RpcDispatchError::Internal(e.to_string()))?;
                Ok(json!({
                    "content": [{ "type": "text", "text": text }],
                    "structuredContent": structured,
                    "isError": false
                }))
            }
            Err(err) => Ok(json!({
                "content": [{ "type": "text", "text": format!("error: {err}") }],
                "isError": true
            })),
        }
    }

    fn tool_inspect_config(&self, args: &Value) -> Result<Value> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            path: Option<String>,
            toml: Option<String>,
        }
        let parsed: Args = serde_json::from_value(args.clone())?;
        let (content, label) = match (parsed.path, parsed.toml) {
            (Some(p), None) => {
                let confined = self.resolve_existing_path(&p)?;
                let raw = fs::read_to_string(&confined)?;
                (raw, Some(confined))
            }
            (None, Some(t)) => (t, None),
            (Some(_), Some(_)) => bail!("provide either `path` or `toml`, not both"),
            (None, None) => bail!("provide either `path` or `toml`"),
        };
        let summary = validate_config_str(&content, label.as_deref())?;
        Ok(serde_json::to_value(summary)?)
    }

    fn tool_simulate_mincut(&self, args: &Value) -> Result<Value> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            #[serde(default = "default_true")]
            builtin_27s_breakout: bool,
            graph_path: Option<String>,
            #[serde(default = "default_max_collateral")]
            max_collateral: f64,
        }
        let parsed: Args = serde_json::from_value(args.clone())?;
        if !parsed.max_collateral.is_finite() || !(0.0..=1.0).contains(&parsed.max_collateral) {
            bail!(
                "max_collateral must be finite in 0.0..=1.0, got {}",
                parsed.max_collateral
            );
        }
        let (scenario, graph, sources, sinks) = if let Some(ref gp) = parsed.graph_path {
            let confined = self.resolve_existing_path(gp)?;
            let records = load_replay_edges_file(&confined)?;
            let g = build_graph_from_replay_records(&records, true)?;
            let srcs = discover_compromised_sources(&g);
            let snks = g.protected_sinks();
            (format!("file:{}", confined.display()), g, srcs, snks)
        } else {
            let _ = parsed.builtin_27s_breakout;
            let sc = build_27s_breakout_graph()?;
            (
                "builtin-27s-breakout".to_owned(),
                sc.graph,
                sc.compromised_sources,
                sc.protected_sinks,
            )
        };
        let stats = graph.stats();
        let mut csprng = OsRng;
        let sk = SigningKey::generate(&mut csprng);
        let cfg = AirlockConfig {
            max_collateral_ratio: parsed.max_collateral,
            ..AirlockConfig::default()
        };
        let report = simulate_shadow_containment(
            &graph,
            &ContainmentRequest {
                compromised_sources: sources,
                protected_sinks: sinks,
                now_ms: now_unix_ms(),
                target_spiffe_id: Some(
                    "spiffe://acme.prod/ns/agents/sa/ai-issue-triage".to_owned(),
                ),
                ..Default::default()
            },
            &cfg,
            Some(&sk),
        )?;
        Ok(json!({
            "scenario": scenario,
            "max_collateral_ratio": parsed.max_collateral,
            "graph_nodes": stats.node_count,
            "graph_edges": stats.edge_count,
            "report": report,
        }))
    }

    fn tool_verify_bee_shield(&self, args: &Value) -> Result<Value> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            capsule_path: Option<String>,
            manifest_path: Option<String>,
            payload_path: Option<String>,
            pubkey: String,
            #[serde(default)]
            allow_envoy_wasm: bool,
            now: Option<u64>,
        }
        let parsed: Args = serde_json::from_value(args.clone())?;
        let vk = self.resolve_verifying_key(&parsed.pubkey, "pubkey")?;
        let now_sec = parsed.now.unwrap_or_else(now_unix_secs);

        if let Some(ref cap) = parsed.capsule_path {
            let confined = self.resolve_existing_path(cap)?;
            let tar_bytes = fs::read(&confined)?;
            if parsed.allow_envoy_wasm {
                let verifier = BeeAdmissionVerifier::with_config(BeeAdmissionConfig {
                    allow_verified_envoy_wasm: true,
                    ..BeeAdmissionConfig::default()
                });
                let admitted = verifier.verify_envoy_wasm_capsule_tar(&tar_bytes, &vk, now_sec)?;
                return Ok(json!({
                    "verified": true,
                    "shield_id": admitted.manifest.shield_id,
                    "cve_id": admitted.manifest.cve_id,
                    "ttl_days": admitted.manifest.ttl_days,
                    "enforcement_backend": admitted.manifest.enforcement_backend,
                    "artifact_blake3": admitted.manifest.artifact_blake3,
                    "wasm_summary": admitted.wasm_summary,
                }));
            }
            let admitted =
                BeeAdmissionVerifier::new().verify_capsule_tar(&tar_bytes, &vk, now_sec)?;
            return Ok(json!({
                "verified": true,
                "shield_id": admitted.manifest.shield_id,
                "cve_id": admitted.manifest.cve_id,
                "ttl_days": admitted.manifest.ttl_days,
                "enforcement_backend": admitted.manifest.enforcement_backend,
                "compiled_rule_count": admitted.evaluator.rule_count(),
                "kernel_bpf_slots": admitted.kernel_slots().len(),
                "artifact_blake3": admitted.manifest.artifact_blake3,
            }));
        }

        let (Some(mp), Some(pp)) = (parsed.manifest_path, parsed.payload_path) else {
            bail!("provide either `capsule_path` or both `manifest_path` and `payload_path`");
        };
        let manifest_bytes = fs::read(self.resolve_existing_path(&mp)?)?;
        let payload_bytes = fs::read(self.resolve_existing_path(&pp)?)?;
        let manifest: BeeShieldManifest = serde_json::from_slice(&manifest_bytes)?;
        if manifest.enforcement_backend == BeeBackend::EnvoyWasm {
            let verifier = BeeAdmissionVerifier::with_config(BeeAdmissionConfig {
                allow_verified_envoy_wasm: parsed.allow_envoy_wasm,
                ..BeeAdmissionConfig::default()
            });
            let admitted =
                verifier.verify_envoy_wasm_and_admit(&manifest, &payload_bytes, &vk, now_sec)?;
            Ok(json!({
                "verified": true,
                "shield_id": admitted.manifest.shield_id,
                "cve_id": admitted.manifest.cve_id,
                "ttl_days": admitted.manifest.ttl_days,
                "enforcement_backend": admitted.manifest.enforcement_backend,
                "artifact_blake3": admitted.manifest.artifact_blake3,
                "wasm_summary": admitted.wasm_summary,
            }))
        } else {
            let admitted = BeeAdmissionVerifier::new().verify_and_compile(
                &manifest,
                &payload_bytes,
                &vk,
                now_sec,
            )?;
            Ok(json!({
                "verified": true,
                "shield_id": admitted.manifest.shield_id,
                "cve_id": admitted.manifest.cve_id,
                "ttl_days": admitted.manifest.ttl_days,
                "enforcement_backend": admitted.manifest.enforcement_backend,
                "compiled_rule_count": admitted.evaluator.rule_count(),
                "kernel_bpf_slots": admitted.kernel_slots().len(),
                "artifact_blake3": admitted.manifest.artifact_blake3,
            }))
        }
    }

    fn tool_shadow_test_shield(&self, args: &Value) -> Result<Value> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            #[serde(default = "default_envoy_wasm_mode")]
            mode: String,
            capsule_path: Option<String>,
            pubkey: Option<String>,
            #[serde(default)]
            exploit_payloads_utf8: Vec<String>,
            #[serde(default)]
            benign_payloads_utf8: Vec<String>,
            #[serde(default = "default_fuel")]
            max_fuel: u64,
            #[serde(default = "default_mcp_samples")]
            auth_samples: usize,
            #[serde(default = "default_mcp_flood")]
            unauth_flood: u64,
        }
        let parsed: Args = serde_json::from_value(args.clone())?;
        let now_secs = now_unix_secs();
        let now_ms = now_unix_ms();
        let node_sk = SigningKey::from_bytes(&[0x44; 32]);

        if parsed.mode == "envoy_wasm" || parsed.capsule_path.is_some() {
            let mut admitted = if let Some(ref cap_path) = parsed.capsule_path {
                let pk = parsed.pubkey.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("`pubkey` is required when `capsule_path` is provided")
                })?;
                let vk = self.resolve_verifying_key(pk, "pubkey")?;
                let tar_bytes = fs::read(self.resolve_existing_path(cap_path)?)?;
                let verifier = BeeAdmissionVerifier::with_config(BeeAdmissionConfig {
                    allow_verified_envoy_wasm: true,
                    ..BeeAdmissionConfig::default()
                });
                verifier.verify_envoy_wasm_capsule_tar(&tar_bytes, &vk, now_secs)?
            } else {
                let pub_sk = SigningKey::from_bytes(&[0x66; 32]);
                let wasm_bytes = build_reference_http_guard_envoy_wasm();
                let mut manifest = BeeShieldManifest {
                    schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
                    shield_id: "bee-envoy-wasm-http-guard-v1".to_owned(),
                    cve_id: "CVE-2026-41099".to_owned(),
                    kev_catalog_entry: true,
                    disclosure_date: "2026-12-18".to_owned(),
                    target_purl: "pkg:generic/envoy@1.32.0".to_owned(),
                    target_symbols: vec!["caisson_inspect_frame".to_owned()],
                    target_elf_build_ids: vec![],
                    enforcement_backend: BeeBackend::EnvoyWasm,
                    artifact_path: "shield.wasm".to_owned(),
                    artifact_blake3: bulkhead_protocol::blake3_digest_str(&wasm_bytes),
                    predicate_summary:
                        "Bounded wasmi HTTP guard blocking Transfer-Encoding smuggling on caisson_inspect_frame"
                            .to_owned(),
                    expected_deny_status_codes: vec![400, 403],
                    shadow_gate_policy: BeeShadowPolicy {
                        min_auth_cohort_samples: parsed.auth_samples.max(1) as u32,
                        max_benign_divergence_pct: 0.0,
                        max_cpu_overhead_pct: 5.0,
                        watchdog_detach_ms: 10,
                    },
                    issued_at: now_secs.saturating_sub(300),
                    expires_at: now_secs + 14 * 86_400 - 300,
                    ttl_days: 14,
                    publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
                    sig: String::new(),
                };
                manifest.sign(&pub_sk)?;
                let verifier = BeeAdmissionVerifier::with_config(BeeAdmissionConfig {
                    allow_verified_envoy_wasm: true,
                    ..BeeAdmissionConfig::default()
                });
                verifier.verify_envoy_wasm_and_admit(
                    &manifest,
                    &wasm_bytes,
                    &pub_sk.verifying_key(),
                    now_secs,
                )?
            };

            let exploits: Vec<ExploitSample> = if parsed.exploit_payloads_utf8.is_empty() {
                vec![
                    ExploitSample {
                        sample_id: "exploit-http-smuggle-te-01".to_owned(),
                        is_mutated_variant: false,
                        input: BeeEvaluationInput {
                            symbol: Some("caisson_inspect_frame".to_owned()),
                            payload: b"POST /api/v1/checkout HTTP/1.1\r\nHost: prod\r\nTransfer-Encoding: chunked\r\nContent-Length: 42\r\n\r\n"
                                .to_vec(),
                            ..Default::default()
                        },
                    },
                    ExploitSample {
                        sample_id: "exploit-http-smuggle-mixedcase-02".to_owned(),
                        is_mutated_variant: true,
                        input: BeeEvaluationInput {
                            symbol: Some("caisson_inspect_frame".to_owned()),
                            payload: b"POST /api/v1/proxy HTTP/1.1\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n"
                                .to_vec(),
                            ..Default::default()
                        },
                    },
                ]
            } else {
                parsed
                    .exploit_payloads_utf8
                    .iter()
                    .enumerate()
                    .map(|(i, s)| ExploitSample {
                        sample_id: format!("exploit-{i}"),
                        is_mutated_variant: i > 0,
                        input: BeeEvaluationInput {
                            symbol: Some("caisson_inspect_frame".to_owned()),
                            payload: s.as_bytes().to_vec(),
                            ..Default::default()
                        },
                    })
                    .collect()
            };

            let auth_cohort =
                TrafficCohort::authenticated("spiffe://acme.prod/ns/app/sa/gateway", None);
            let mut benign: Vec<ShadowTrafficSample> = Vec::new();
            let benign_templates: Vec<Vec<u8>> = if parsed.benign_payloads_utf8.is_empty() {
                vec![
                    b"GET /healthz HTTP/1.1\r\nHost: prod\r\n\r\n".to_vec(),
                    b"GET /api/v1/orders/42 HTTP/1.1\r\nHost: prod\r\n\r\n".to_vec(),
                ]
            } else {
                parsed
                    .benign_payloads_utf8
                    .iter()
                    .map(|s| s.as_bytes().to_vec())
                    .collect()
            };
            let min_needed = (admitted.manifest.shadow_gate_policy.min_auth_cohort_samples
                as usize)
                .max(parsed.auth_samples.max(1));
            for i in 0..min_needed {
                benign.push(ShadowTrafficSample {
                    request_id: format!("auth-benign-{i}"),
                    cohort: auth_cohort.clone(),
                    baseline_status_code: 200,
                    baseline_latency_us: 1_200,
                    measured_shield_overhead_us: Some(5),
                    input: BeeEvaluationInput {
                        symbol: Some("caisson_inspect_frame".to_owned()),
                        payload: benign_templates[i % benign_templates.len()].clone(),
                        ..Default::default()
                    },
                });
            }
            // Include unauth poison samples to prove RT-6 quarantine inside EnvoyWasm shadow gate.
            for i in 0..16usize {
                benign.push(ShadowTrafficSample {
                    request_id: format!("rt6-unauth-{i}"),
                    cohort: TrafficCohort::Unauthenticated,
                    baseline_status_code: 200,
                    baseline_latency_us: 1_200,
                    measured_shield_overhead_us: Some(5),
                    input: BeeEvaluationInput {
                        symbol: Some("caisson_inspect_frame".to_owned()),
                        payload: exploits[0].input.payload.clone(),
                        ..Default::default()
                    },
                });
            }

            let verdict = ShadowGateEvaluator::new().evaluate_and_promote_envoy_wasm(
                &mut admitted,
                &exploits,
                &benign,
                now_secs,
                Some(parsed.max_fuel),
            )?;

            return Ok(json!({
                "mode": "envoy_wasm",
                "shield_id": admitted.manifest.shield_id,
                "cve_id": admitted.manifest.cve_id,
                "wasm_bytes": admitted.wasm_summary.byte_len,
                "wasmi_max_fuel": parsed.max_fuel,
                "verdict": verdict,
            }));
        }

        // Static-template dual-oracle shadow gate + RT-5 watchdog proof
        let pub_sk = SigningKey::from_bytes(&[0x66; 32]);
        let spec = BeeStaticTemplateSpec {
            template_version: BEE_TEMPLATE_VERSION_V1.to_owned(),
            is_static_template: true,
            rules: vec![BeeStaticPredicateRule::PayloadMaxLen {
                symbol: "SSL_do_handshake".to_owned(),
                max_bytes: 4096,
            }],
        };
        let spec_bytes = spec.to_bytes()?;
        let mut manifest = BeeShieldManifest {
            schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
            shield_id: "bee-cve-2026-41022-openssl-v1".to_owned(),
            cve_id: "CVE-2026-41022".to_owned(),
            kev_catalog_entry: true,
            disclosure_date: "2026-12-18".to_owned(),
            target_purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
            target_symbols: vec!["SSL_do_handshake".to_owned()],
            target_elf_build_ids: vec![],
            enforcement_backend: BeeBackend::EbpfLsm,
            artifact_path: "shield.template.json".to_owned(),
            artifact_blake3: bulkhead_protocol::blake3_digest_str(&spec_bytes),
            predicate_summary: "Reject malformed TLS ClientHello > 4096B".to_owned(),
            expected_deny_status_codes: vec![400, 403],
            shadow_gate_policy: BeeShadowPolicy {
                min_auth_cohort_samples: parsed.auth_samples.max(1) as u32,
                max_benign_divergence_pct: 0.0,
                max_cpu_overhead_pct: 5.0,
                watchdog_detach_ms: 10,
            },
            issued_at: now_secs.saturating_sub(300),
            expires_at: now_secs + 14 * 86_400 - 300,
            ttl_days: 14,
            publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
            sig: String::new(),
        };
        manifest.sign(&pub_sk)?;
        let mut admitted = BeeAdmissionVerifier::new().verify_and_compile(
            &manifest,
            &spec_bytes,
            &pub_sk.verifying_key(),
            now_secs,
        )?;
        let exploits = vec![ExploitSample {
            sample_id: "cve-2026-41022-poc-01".to_owned(),
            is_mutated_variant: false,
            input: BeeEvaluationInput {
                symbol: Some("SSL_do_handshake".to_owned()),
                payload: vec![0x41; 5_000],
                ..Default::default()
            },
        }];
        let auth_cohort =
            TrafficCohort::authenticated("spiffe://acme.prod/ns/app/sa/payments", None);
        let traffic: Vec<ShadowTrafficSample> = (0..parsed.auth_samples.max(1))
            .map(|i| ShadowTrafficSample {
                request_id: format!("auth-{i}"),
                cohort: auth_cohort.clone(),
                baseline_status_code: 200,
                baseline_latency_us: 1_200,
                measured_shield_overhead_us: Some(5),
                input: BeeEvaluationInput {
                    symbol: Some("SSL_do_handshake".to_owned()),
                    payload: vec![0x16, 0x03, 0x03, 0x00, 0x38],
                    ..Default::default()
                },
            })
            .collect();
        let verdict = ShadowGateEvaluator::new()
            .with_cpu_overhead_override(0.35)
            .evaluate_and_promote(&mut admitted, &exploits, &traffic, now_secs)?;

        let wd = AuthCohortWatchdog::new(
            WatchdogConfig::from_manifest(
                "spiffe://acme.prod/ns/sec/sa/bulkhead-mcp",
                &manifest,
                1,
            ),
            now_secs.saturating_mul(1_000_000_000),
        )?;
        for i in 0..parsed.unauth_flood {
            let _ = wd.record_observation(
                &WatchdogObservation {
                    cohort: TrafficCohort::Unauthenticated,
                    status_code: 500,
                    latency_us: 500_000,
                    blocked_by_shield: false,
                    timestamp_ms: now_ms + i,
                },
                &node_sk,
            )?;
        }
        let remained_armed = wd.is_armed();
        let mut detach_us = None;
        for i in 0..30u64 {
            if let WatchdogVerdict::Detached(ev) = wd.record_observation(
                &WatchdogObservation {
                    cohort: auth_cohort.clone(),
                    status_code: 503,
                    latency_us: 120_000,
                    blocked_by_shield: false,
                    timestamp_ms: now_ms + parsed.unauth_flood + i,
                },
                &node_sk,
            )? {
                detach_us = Some(ev.detach_latency_us);
                break;
            }
        }
        Ok(json!({
            "mode": "static_template",
            "shield_id": manifest.shield_id,
            "cve_id": manifest.cve_id,
            "verdict": verdict,
            "rt5_unauth_flood_sent": parsed.unauth_flood,
            "rt5_remained_armed": remained_armed,
            "auth_regression_detach_us": detach_us,
        }))
    }

    fn tool_check_ram_kev(&self, args: &Value) -> Result<Value> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            pid: Option<u32>,
            catalog_path: Option<String>,
            bundle_path: Option<String>,
            ironforge_pubkey: Option<String>,
        }
        let parsed: Args = serde_json::from_value(args.clone())?;
        let profiler = RamKevProfiler::new();
        let (scope, snap) = if let Some(pid) = parsed.pid {
            (format!("pid:{pid}"), profiler.inspect_pid_shared(pid)?)
        } else {
            ("self".to_owned(), profiler.inspect_self_shared()?)
        };
        let mut catalog = match parsed.catalog_path {
            Some(ref cp) => {
                let raw = fs::read_to_string(self.resolve_existing_path(cp)?)?;
                serde_json::from_str::<KevCatalog>(&raw)?
            }
            None => build_default_kev_catalog(),
        };
        let loaded_bundle = match parsed.bundle_path {
            Some(ref bp) => {
                let confined = self.resolve_existing_path(bp)?;
                let vk = match parsed.ironforge_pubkey {
                    Some(ref pk) => Some(self.resolve_verifying_key(pk, "ironforge_pubkey")?),
                    None => None,
                };
                Some(load_build_trust_bundle_file(&confined, vk.as_ref())?)
            }
            None => None,
        };
        let handoff = loaded_bundle
            .as_ref()
            .map(|b| &b.statement.predicate.bulkhead_handoff);
        if let Some(h) = handoff {
            catalog.merge_bulkhead_handoff(h);
        }
        let report = profiler.evaluate_reachability_shared(&[snap], &catalog, handoff);
        Ok(json!({
            "scope": scope,
            "bundle_digest": loaded_bundle.as_ref().map(|b| b.bundle_digest.clone()),
            "cache_stats": profiler.cache_stats(),
            "report": report,
        }))
    }

    fn tool_inspect_forensic_bundle(&self, args: &Value) -> Result<Value> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            bundle_path: String,
            pubkey: Option<String>,
            #[serde(default)]
            include_mermaid: bool,
            #[serde(default)]
            include_html: bool,
        }
        let parsed: Args = serde_json::from_value(args.clone())?;
        let confined = self.resolve_existing_path(&parsed.bundle_path)?;
        let vk = match parsed.pubkey {
            Some(ref pk) => Some(self.resolve_verifying_key(pk, "pubkey")?),
            None => None,
        };
        let loaded = load_forensic_bundle_for_analysis(&confined, vk.as_ref())?;
        let timeline = reconstruct_forensic_timeline(&loaded);
        let mermaid = parsed.include_mermaid.then(|| timeline.render_mermaid());
        let html = parsed
            .include_html
            .then(|| render_forensic_html_report(&timeline, Some(&loaded), None));
        Ok(json!({
            "bundle_path": confined.display().to_string(),
            "signature_verified": timeline.blast_radius.signature_verified,
            "timeline": timeline,
            "mermaid": mermaid,
            "html": html,
        }))
    }

    fn tool_init_config(&self, args: &Value) -> Result<Value> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            #[serde(default = "default_preset")]
            preset: String,
            out_path: Option<String>,
            #[serde(default)]
            force: bool,
        }
        let parsed: Args = serde_json::from_value(args.clone())?;
        let preset: InitPreset = parsed.preset.parse()?;
        let toml_text = preset.render_toml();
        let summary = validate_config_str(&toml_text, None)?;
        let written_path = if let Some(ref out_p) = parsed.out_path {
            let resolved = self.resolve_write_path(out_p)?;
            if resolved.exists() && !parsed.force {
                bail!(
                    "refusing to overwrite existing `{}` without `force: true`",
                    resolved.display()
                );
            }
            if let Some(parent) = resolved.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            fs::write(&resolved, &toml_text)?;
            Some(resolved.display().to_string())
        } else {
            None
        };
        Ok(json!({
            "preset": preset.as_str(),
            "description": preset.description(),
            "written_path": written_path,
            "config_blake3": summary.config_blake3,
            "validated_strict": true,
            "toml": toml_text,
        }))
    }
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    params: Option<Value>,
}

#[derive(Debug)]
enum RpcDispatchError {
    InvalidParams(String),
    Internal(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineReadStatus {
    Line,
    Oversized,
    Eof,
}

fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<LineReadStatus> {
    let mut oversized = false;
    let mut read_any = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if !read_any {
                return Ok(LineReadStatus::Eof);
            }
            return Ok(if oversized {
                LineReadStatus::Oversized
            } else {
                LineReadStatus::Line
            });
        }
        read_any = true;
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..nl_pos];
            if !oversized {
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    oversized = true;
                    out.clear();
                } else {
                    out.extend_from_slice(chunk);
                }
            }
            reader.consume(nl_pos + 1);
            return Ok(if oversized {
                LineReadStatus::Oversized
            } else {
                LineReadStatus::Line
            });
        }
        let len = available.len();
        if !oversized {
            if out.len().saturating_add(len) > max_bytes {
                oversized = true;
                out.clear();
            } else {
                out.extend_from_slice(available);
            }
        }
        reader.consume(len);
    }
}

fn validate_raw_path_token(raw: &str) -> Result<()> {
    if raw.trim().is_empty() {
        bail!("path must not be empty");
    }
    if raw.bytes().any(|b| b == 0) {
        bail!("path must not contain NUL bytes");
    }
    Ok(())
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

const fn default_true() -> bool {
    true
}

const fn default_max_collateral() -> f64 {
    0.05
}

fn default_envoy_wasm_mode() -> String {
    "envoy_wasm".to_owned()
}

const fn default_fuel() -> u64 {
    DEFAULT_ENVOY_WASM_MAX_FUEL
}

const fn default_mcp_samples() -> usize {
    250
}

const fn default_mcp_flood() -> u64 {
    500
}

fn default_preset() -> String {
    "linux-server".to_owned()
}

/// Entry point for `bulkhead mcp [--workspace <DIR>]`.
pub fn cmd_mcp(opts: McpOptions) -> Result<()> {
    let workspace = match opts.workspace {
        Some(dir) => dir,
        None => std::env::current_dir().context("failed determining current working directory")?,
    };
    let server = McpServer::new(workspace)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = BufWriter::new(stdout.lock());
    server.serve_streams(reader, writer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bulkhead_forensics::{ForensicBundleBuilder, ProcInspector};
    use bulkhead_graph::SiemCompressor;
    use bulkhead_protocol::{
        OcsfSecurityFinding, OcsfSeverityId, OCSF_CLASS_SECURITY_FINDING,
        OCSF_SECURITY_FINDING_SCHEMA_V1, OCSF_VERSION,
    };
    use tempfile::TempDir;
    use uuid::Uuid;

    #[test]
    fn mcp_initialize_tools_resources_and_all_seven_tools_work_end_to_end() {
        let tmp = TempDir::new().expect("tempdir");
        let server = McpServer::new(tmp.path().to_path_buf()).expect("mcp server");

        // 1. Initialize + version negotiation
        let init_resp = server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"test","version":"1.0"}}}"#,
            )
            .expect("init response");
        assert_eq!(init_resp["result"]["protocolVersion"], "2025-11-25");
        assert_eq!(init_resp["result"]["serverInfo"]["name"], "bulkhead");

        // Notification produces no response
        assert!(server
            .handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .is_none());

        // 2. tools/list exposes all 7 required tools
        let tools_resp = server
            .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .expect("tools list");
        let names: Vec<&str> = tools_resp["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        for expected in [
            "inspect_config",
            "simulate_mincut",
            "verify_bee_shield",
            "shadow_test_shield",
            "check_ram_kev",
            "inspect_forensic_bundle",
            "init_config",
        ] {
            assert!(names.contains(&expected), "missing MCP tool `{expected}`");
        }

        // 3. resources/list & resources/read for all 4 URIs
        let res_list = server
            .handle_line(r#"{"jsonrpc":"2.0","id":3,"method":"resources/list"}"#)
            .expect("resources list");
        assert_eq!(res_list["result"]["resources"].as_array().unwrap().len(), 4);
        for uri in [
            "bulkhead://doctor",
            "bulkhead://presets",
            "bulkhead://schema/config",
            "bulkhead://protocol/abi",
        ] {
            let req = json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": { "uri": uri }
            });
            let r = server.handle_line(&req.to_string()).expect("resource read");
            assert!(r["result"]["contents"][0]["text"].is_string());
        }

        // 4. init_config writes a strict preset inside workspace + inspect_config validates it
        let init_cfg = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "init_config",
                        "arguments": { "preset": "gpu-farm", "out_path": "cfg/bulkhead.toml" }
                    }
                })
                .to_string(),
            )
            .expect("init_config");
        assert_eq!(init_cfg["result"]["isError"], false);
        assert!(tmp.path().join("cfg/bulkhead.toml").is_file());

        let inspect_ok = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {
                        "name": "inspect_config",
                        "arguments": { "path": "cfg/bulkhead.toml" }
                    }
                })
                .to_string(),
            )
            .expect("inspect_config");
        assert_eq!(inspect_ok["result"]["isError"], false);
        assert_eq!(
            inspect_ok["result"]["structuredContent"]["shield_max_ttl_days"],
            7
        );

        // Unknown field fails closed cleanly with isError: true
        let inspect_bad = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {
                        "name": "inspect_config",
                        "arguments": { "toml": "[daemon]\nunknown_key = true\n" }
                    }
                })
                .to_string(),
            )
            .expect("inspect bad");
        assert_eq!(inspect_bad["result"]["isError"], true);

        // 5. simulate_mincut runs builtin 27s breakout cleanly
        let sim = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/call",
                    "params": {
                        "name": "simulate_mincut",
                        "arguments": { "builtin_27s_breakout": true, "max_collateral": 0.05 }
                    }
                })
                .to_string(),
            )
            .expect("simulate_mincut");
        assert_eq!(sim["result"]["isError"], false);
        assert_eq!(
            sim["result"]["structuredContent"]["report"]["airlock"]["leaks_remaining"],
            0
        );

        // 6. shadow_test_shield executes real wasmi EnvoyWasm bytecode!
        let wasm_shadow = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {
                        "name": "shadow_test_shield",
                        "arguments": { "mode": "envoy_wasm", "auth_samples": 120, "max_fuel": 25000 }
                    }
                })
                .to_string(),
            )
            .expect("shadow_test_shield");
        assert_eq!(
            wasm_shadow["result"]["isError"], false,
            "wasm_shadow={wasm_shadow}"
        );
        assert_eq!(
            wasm_shadow["result"]["structuredContent"]["verdict"]["shadow_gate"]["promoted"],
            true
        );

        // 7. verify_bee_shield verifies a real signed EnvoyWasm shield inside workspace
        let bee_sk = SigningKey::from_bytes(&[0x77; 32]);
        let wasm_bytes = build_reference_http_guard_envoy_wasm();
        let now = now_unix_secs();
        let mut manifest = BeeShieldManifest {
            schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
            shield_id: "bee-mcp-verify-v1".to_owned(),
            cve_id: "CVE-2026-41099".to_owned(),
            kev_catalog_entry: true,
            disclosure_date: "2026-12-18".to_owned(),
            target_purl: "pkg:generic/envoy@1.32.0".to_owned(),
            target_symbols: vec!["caisson_inspect_frame".to_owned()],
            target_elf_build_ids: vec![],
            enforcement_backend: BeeBackend::EnvoyWasm,
            artifact_path: "shield.wasm".to_owned(),
            artifact_blake3: bulkhead_protocol::blake3_digest_str(&wasm_bytes),
            predicate_summary: "HTTP guard".to_owned(),
            expected_deny_status_codes: vec![403],
            shadow_gate_policy: BeeShadowPolicy {
                min_auth_cohort_samples: 100,
                max_benign_divergence_pct: 0.0,
                max_cpu_overhead_pct: 5.0,
                watchdog_detach_ms: 10,
            },
            issued_at: now.saturating_sub(60),
            expires_at: now + 7 * 86_400 - 60,
            ttl_days: 7,
            publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
            sig: String::new(),
        };
        manifest.sign(&bee_sk).expect("sign bee");
        fs::write(
            tmp.path().join("bee.manifest.json"),
            serde_json::to_vec(&manifest).expect("json"),
        )
        .expect("write manifest");
        fs::write(tmp.path().join("shield.wasm"), &wasm_bytes).expect("write wasm");
        let verify_resp = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "verify_bee_shield",
                        "arguments": {
                            "manifest_path": "bee.manifest.json",
                            "payload_path": "shield.wasm",
                            "pubkey": hex::encode(bee_sk.verifying_key().as_bytes()),
                            "allow_envoy_wasm": true,
                            "now": now
                        }
                    }
                })
                .to_string(),
            )
            .expect("verify_bee_shield");
        assert_eq!(verify_resp["result"]["isError"], false);
        assert_eq!(verify_resp["result"]["structuredContent"]["verified"], true);

        // 8. check_ram_kev runs live /proc/self inspection
        let kev_resp = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": { "name": "check_ram_kev", "arguments": {} }
                })
                .to_string(),
            )
            .expect("check_ram_kev");
        assert_eq!(kev_resp["result"]["isError"], false);
        assert_eq!(
            kev_resp["result"]["structuredContent"]["report"]["processes_scanned"],
            1
        );

        // 9. inspect_forensic_bundle verifies & renders timeline + HTML for a workspace bundle
        let sk = SigningKey::from_bytes(&[0x44; 32]);
        let g = bulkhead_graph::CausalGraph::default();
        let (sg, _) = SiemCompressor::compress_graph(&g, "spiffe://test/sa/node", Some(&sk))
            .expect("compress");
        let now_ms = now_unix_ms();
        let finding = OcsfSecurityFinding {
            schema: OCSF_SECURITY_FINDING_SCHEMA_V1.to_owned(),
            ocsf_version: OCSF_VERSION.to_owned(),
            class_uid: OCSF_CLASS_SECURITY_FINDING,
            category_uid: 2,
            activity_id: 1,
            severity_id: OcsfSeverityId::High as u8,
            status_id: 1,
            time_ms: now_ms,
            finding_uid: Uuid::now_v7().to_string(),
            title: "MCP Test Forensic Finding".to_owned(),
            message: "Unit test bundle".to_owned(),
            node_spiffe_id: "spiffe://test/sa/node".to_owned(),
            trace_id: "0123456789abcdef0123456789abcdef".to_owned(),
            lineage_hex: None,
            taint_c: 0,
            taint_i: 0,
            trigger_reason: Some("MCP_TEST".to_owned()),
            causal_subgraph: None,
            evidence_digests: std::collections::BTreeMap::new(),
            remediation: None,
        };
        let bundle_path = tmp.path().join("incident.tar.gz");
        let proc_snap = ProcInspector::live().inspect_self().expect("self snap");
        let _ = ForensicBundleBuilder::new("spiffe://test/sa/node", now_ms, finding, sg)
            .with_generated_at_ms(now_ms + 10)
            .add_process_snapshot(proc_snap)
            .write_tar_gz_atomic(&bundle_path, &sk)
            .expect("write bundle");

        let bundle_resp = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {
                        "name": "inspect_forensic_bundle",
                        "arguments": {
                            "bundle_path": "incident.tar.gz",
                            "pubkey": hex::encode(sk.verifying_key().as_bytes()),
                            "include_html": true
                        }
                    }
                })
                .to_string(),
            )
            .expect("inspect_forensic_bundle");
        assert_eq!(bundle_resp["result"]["isError"], false);
        assert_eq!(
            bundle_resp["result"]["structuredContent"]["signature_verified"],
            true
        );
        let html = bundle_resp["result"]["structuredContent"]["html"]
            .as_str()
            .expect("html string");
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(!html.contains("<script"));
    }

    #[test]
    fn mcp_enforces_workspace_confinement_and_bounded_line_reads() {
        let tmp = TempDir::new().expect("tempdir");
        let server = McpServer::new(tmp.path().to_path_buf()).expect("mcp server");

        // Escape attempts via absolute path and `..` MUST be rejected cleanly.
        for bad_path in ["/etc/passwd", "../outside.toml", "../../etc/hosts"] {
            let resp = server
                .handle_line(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 20,
                        "method": "tools/call",
                        "params": {
                            "name": "inspect_config",
                            "arguments": { "path": bad_path }
                        }
                    })
                    .to_string(),
                )
                .expect("escape resp");
            assert_eq!(
                resp["result"]["isError"], true,
                "expected confinement error for `{bad_path}`"
            );
        }

        // Write escape via `..` MUST fail closed.
        let write_esc = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 21,
                    "method": "tools/call",
                    "params": {
                        "name": "init_config",
                        "arguments": { "preset": "linux-server", "out_path": "../escaped.toml" }
                    }
                })
                .to_string(),
            )
            .expect("write escape");
        assert_eq!(write_esc["result"]["isError"], true);

        // Oversized line (> 1 MiB) MUST return JSON-RPC -32600 without crashing the stream.
        let mut stream_input = vec![b'A'; MAX_MCP_LINE_BYTES + 128];
        stream_input.push(b'\n');
        stream_input.extend_from_slice(br#"{"jsonrpc":"2.0","id":22,"method":"ping"}"#);
        stream_input.push(b'\n');

        let mut output = Vec::new();
        server
            .serve_streams(&stream_input[..], &mut output)
            .expect("serve_streams");
        let out_str = String::from_utf8(output).expect("utf8");
        let lines: Vec<&str> = out_str.lines().collect();
        assert_eq!(lines.len(), 2);
        let first: Value = serde_json::from_str(lines[0]).expect("err json");
        assert_eq!(first["error"]["code"], -32600);
        let second: Value = serde_json::from_str(lines[1]).expect("ping json");
        assert_eq!(second["id"], 22);
        assert!(second["result"].is_object());
    }
}
