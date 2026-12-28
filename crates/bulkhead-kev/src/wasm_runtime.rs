//! Bounded, deterministic pure-Rust `wasmi` execution runtime for `CAISSON`-compiled
//! `EnvoyWasm` `.bee` shields (`wasm_runtime.rs`).
//!
//! Enforces strict runtime containment invariants (`#![forbid(unsafe_code)]`):
//! - Deterministic `wasmi::Engine` (`consume_fuel(true)`, `CompilationMode::Eager`,
//!   `allow_start_fn(false)`, pure Wasm MVP feature profile, bounded recursion depth).
//! - Fresh `wasmi::Store` per evaluated payload (zero mutable state across requests) with
//!   strict `StoreLimits` (`<= 16` pages = `1 MiB` linear memory, `trap_on_grow_failure(true)`).
//! - Hard per-request instruction fuel ceiling (`1..=50_000`): `OutOfFuel` or ANY Wasm trap
//!   unconditionally fails **CLOSED** (`allowed = false`).
//! - Executes `caisson_inspect_frame(ptr: i32, len: i32) -> i32` with non-overlapping linear
//!   memory placement respecting both `caisson-dsl` high-address `.data` (`>= 0xC000`) and
//!   `Clang-WASI` low-address `.rodata`.

use serde::{Deserialize, Serialize};
use wasmi::{
    CompilationMode, Config, Engine, Linker, Memory, Module, Store, StoreLimits,
    StoreLimitsBuilder, TrapCode,
};

use crate::error::KevError;
use crate::shield::{
    validate_envoy_wasm_mvp, AdmittedEnvoyWasmShield, VerifiedWasmSummary,
    BEE_MAX_ENVOY_WASM_MEMORY_PAGES, DEFAULT_BEE_DENY_STATUS_CODE,
};

/// Canonical export name invoked on `CAISSON`-compiled `EnvoyWasm` `.bee` shields.
pub const ENVOY_WASM_INSPECT_EXPORT: &str = "caisson_inspect_frame";

/// Default per-frame deterministic Wasm instruction fuel ceiling matching `CAISSON` bounds.
pub const DEFAULT_ENVOY_WASM_MAX_FUEL: u64 = 50_000;

/// Hard maximum per-frame fuel budget permitted in `bulkhead shield shadow-test`.
pub const MAX_ENVOY_WASM_FUEL_BUDGET: u64 = 50_000;

/// Maximum Wasm function-pointer table entries permitted in `StoreLimits`.
const MAX_WASM_TABLE_ELEMENTS: usize = 64;

/// Maximum Wasm linear memory bytes (`16` pages = `1 MiB`).
const MAX_WASM_MEMORY_BYTES: usize = (BEE_MAX_ENVOY_WASM_MEMORY_PAGES as usize) * 65_536;

/// Deterministic execution verdict returned by [`CompiledEnvoyWasmShield::eval_frame`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmExecVerdict {
    /// `true` iff `caisson_inspect_frame` returned `0` with zero traps.
    pub allowed: bool,
    /// `0` on ALLOW; normalized HTTP fail-closed status code (e.g., `400` or `403`) on DENY.
    pub status_code: u16,
    /// Deterministic Wasm instruction fuel consumed during this frame invocation.
    pub fuel_consumed: u64,
    /// `true` iff execution trapped due to exhausting `max_fuel` (always fails CLOSED).
    pub trapped_out_of_fuel: bool,
    /// Optional trap or memory-bounds diagnostic message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trap_reason: Option<String>,
}

struct FrameHostState {
    limits: StoreLimits,
}

/// Pre-validated, eagerly compiled `EnvoyWasm` `.bee` shield ready for deterministic
/// stateless per-frame execution inside `wasmi`.
pub struct CompiledEnvoyWasmShield {
    engine: Engine,
    module: Module,
    summary: VerifiedWasmSummary,
    max_memory_bytes: usize,
    default_deny_status: u16,
}

impl std::fmt::Debug for CompiledEnvoyWasmShield {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledEnvoyWasmShield")
            .field("wasm_blake3", &self.summary.wasm_blake3)
            .field("byte_len", &self.summary.byte_len)
            .field("max_memory_bytes", &self.max_memory_bytes)
            .field("default_deny_status", &self.default_deny_status)
            .finish()
    }
}

fn build_strict_mvp_engine() -> Engine {
    let mut config = Config::default();
    config
        .consume_fuel(true)
        .compilation_mode(CompilationMode::Eager)
        .allow_start_fn(false)
        .set_max_recursion_depth(64)
        .wasm_mutable_global(false)
        .wasm_sign_extension(false)
        .wasm_saturating_float_to_int(false)
        .wasm_multi_value(false)
        .wasm_multi_memory(false)
        .wasm_bulk_memory(false)
        .wasm_reference_types(false)
        .wasm_tail_call(false)
        .wasm_extended_const(false)
        .wasm_custom_page_sizes(false)
        .wasm_wide_arithmetic(false);
    Engine::new(&config)
}

fn make_frame_store(
    engine: &Engine,
    max_memory_bytes: usize,
    max_fuel: u64,
) -> Result<Store<FrameHostState>, KevError> {
    let limits = StoreLimitsBuilder::new()
        .memory_size(max_memory_bytes)
        .memories(1)
        .instances(1)
        .tables(1)
        .table_elements(MAX_WASM_TABLE_ELEMENTS)
        .trap_on_grow_failure(true)
        .build();
    let mut store = Store::new(engine, FrameHostState { limits });
    store.limiter(|state| &mut state.limits);
    store
        .set_fuel(max_fuel)
        .map_err(|e| KevError::WasmRuntime(format!("failed to set fuel budget: {e}")))?;
    Ok(store)
}

fn register_allowlisted_proxy_stubs(linker: &mut Linker<FrameHostState>) -> Result<(), KevError> {
    linker
        .func_wrap(
            "env",
            "proxy_get_buffer_bytes",
            |_ty: i32, _start: i32, _len: i32, _ret_ptr: i32, _ret_size: i32| -> i32 { 0 },
        )
        .map_err(|e| KevError::WasmRuntime(format!("linker registration failed: {e}")))?;
    linker
        .func_wrap(
            "env",
            "proxy_get_header_map_value",
            |_ty: i32, _k_ptr: i32, _k_len: i32, _v_ptr: i32, _v_len: i32| -> i32 { 0 },
        )
        .map_err(|e| KevError::WasmRuntime(format!("linker registration failed: {e}")))?;
    linker
        .func_wrap(
            "env",
            "proxy_send_local_response",
            |_status: i32,
             _det_ptr: i32,
             _det_len: i32,
             _body_ptr: i32,
             _body_len: i32,
             _hdr_ptr: i32,
             _hdr_len: i32,
             _grpc: i32|
             -> i32 { 0 },
        )
        .map_err(|e| KevError::WasmRuntime(format!("linker registration failed: {e}")))?;
    linker
        .func_wrap("env", "proxy_continue_stream", |_ty: i32| -> i32 { 0 })
        .map_err(|e| KevError::WasmRuntime(format!("linker registration failed: {e}")))?;
    linker
        .func_wrap(
            "env",
            "proxy_log",
            |_level: i32, _msg_ptr: i32, _msg_len: i32| -> i32 { 0 },
        )
        .map_err(|e| KevError::WasmRuntime(format!("linker registration failed: {e}")))?;
    linker
        .func_wrap(
            "env",
            "proxy_get_property",
            |_path_ptr: i32, _path_len: i32, _val_ptr: i32, _val_len: i32| -> i32 { 0 },
        )
        .map_err(|e| KevError::WasmRuntime(format!("linker registration failed: {e}")))?;
    Ok(())
}

const fn align_up_16(val: usize) -> usize {
    (val.saturating_add(15)) & !15usize
}

fn select_scratch_window(summary: &VerifiedWasmSummary, mem_size: usize) -> (usize, usize) {
    match summary.min_data_segment_start {
        None => (0, mem_size),
        Some(min_start) if (min_start as usize) >= 0xC000 => {
            (0, (min_start as usize).min(mem_size))
        }
        Some(_) => {
            let start = align_up_16((summary.max_data_segment_end as usize).max(1024));
            (start.min(mem_size), mem_size)
        }
    }
}

fn is_out_of_fuel_error(err: &wasmi::Error) -> bool {
    matches!(err.as_trap_code(), Some(TrapCode::OutOfFuel))
        || matches!(
            err.kind(),
            wasmi::errors::ErrorKind::Fuel(wasmi::errors::FuelError::OutOfFuel { .. })
                | wasmi::errors::ErrorKind::Memory(wasmi::errors::MemoryError::OutOfFuel { .. })
                | wasmi::errors::ErrorKind::Table(wasmi::errors::TableError::OutOfFuel { .. })
        )
}

fn normalize_deny_status(raw: i32, default_code: u16) -> u16 {
    let abs = raw.unsigned_abs();
    if (100..=599).contains(&abs) {
        u16::try_from(abs).unwrap_or(default_code)
    } else {
        default_code
    }
}

impl CompiledEnvoyWasmShield {
    /// Validate and eagerly compile an [`AdmittedEnvoyWasmShield`] for bounded `wasmi` execution.
    pub fn from_admitted(admitted: &AdmittedEnvoyWasmShield) -> Result<Self, KevError> {
        let default_deny = admitted
            .manifest
            .expected_deny_status_codes
            .first()
            .copied()
            .unwrap_or(DEFAULT_BEE_DENY_STATUS_CODE);
        Self::from_bytes(admitted.wasm_bytes(), default_deny)
    }

    /// Validate pure Wasm MVP constraints and eagerly compile `wasm_bytes` inside `wasmi`.
    pub fn from_bytes(wasm_bytes: &[u8], default_deny_status: u16) -> Result<Self, KevError> {
        let summary = validate_envoy_wasm_mvp(wasm_bytes)?;
        let engine = build_strict_mvp_engine();
        let module = Module::new(&engine, wasm_bytes)
            .map_err(|e| KevError::WasmRuntime(format!("wasmi module compilation failed: {e}")))?;

        let declared_pages = summary
            .max_memory_pages
            .or(summary.initial_memory_pages)
            .unwrap_or(BEE_MAX_ENVOY_WASM_MEMORY_PAGES)
            .clamp(1, BEE_MAX_ENVOY_WASM_MEMORY_PAGES);
        let max_memory_bytes = (declared_pages as usize)
            .saturating_mul(65_536)
            .min(MAX_WASM_MEMORY_BYTES);

        // Verify the module exposes the required `memory` + `caisson_inspect_frame(i32, i32) -> i32`
        // execution contract eagerly before admitting into shadow-test loops.
        let mut probe_store = make_frame_store(&engine, max_memory_bytes, 1_000)?;
        let mut linker = Linker::new(&engine);
        register_allowlisted_proxy_stubs(&mut linker)?;
        let instance = linker
            .instantiate_and_start(&mut probe_store, &module)
            .map_err(|e| KevError::WasmRuntime(format!("wasmi instantiation failed: {e}")))?;
        if instance.get_memory(&probe_store, "memory").is_none() {
            return Err(KevError::WasmRuntime(
                "EnvoyWasm module missing required `memory` export".to_owned(),
            ));
        }
        instance
            .get_typed_func::<(i32, i32), i32>(&probe_store, ENVOY_WASM_INSPECT_EXPORT)
            .map_err(|e| {
                KevError::WasmRuntime(format!(
                    "EnvoyWasm module missing required `{ENVOY_WASM_INSPECT_EXPORT}(i32, i32) -> i32` export: {e}"
                ))
            })?;

        Ok(Self {
            engine,
            module,
            summary,
            max_memory_bytes,
            default_deny_status,
        })
    }

    /// Return the static Wasm MVP structural summary for this compiled shield.
    #[must_use]
    pub fn summary(&self) -> &VerifiedWasmSummary {
        &self.summary
    }

    /// Return the enforced linear memory byte ceiling (`<= 1 MiB`).
    #[must_use]
    pub const fn max_memory_bytes(&self) -> usize {
        self.max_memory_bytes
    }

    /// Execute `caisson_inspect_frame(ptr, len) -> i32` on a fresh stateless `wasmi::Store`.
    ///
    /// Any trap (including `OutOfFuel`) or memory-window violation fails **CLOSED** (`allowed = false`).
    pub fn eval_frame(&self, payload: &[u8], max_fuel: u64) -> Result<WasmExecVerdict, KevError> {
        if max_fuel == 0 || max_fuel > MAX_ENVOY_WASM_FUEL_BUDGET {
            return Err(KevError::WasmRuntime(format!(
                "max_fuel={max_fuel} must be in 1..={MAX_ENVOY_WASM_FUEL_BUDGET}"
            )));
        }

        let mut store = make_frame_store(&self.engine, self.max_memory_bytes, max_fuel)?;
        let mut linker = Linker::new(&self.engine);
        register_allowlisted_proxy_stubs(&mut linker)?;

        let instance = linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|e| KevError::WasmRuntime(format!("wasmi instantiation failed: {e}")))?;

        let memory: Memory = instance.get_memory(&store, "memory").ok_or_else(|| {
            KevError::WasmRuntime("EnvoyWasm module missing `memory` export".to_owned())
        })?;
        let inspect_fn = instance
            .get_typed_func::<(i32, i32), i32>(&store, ENVOY_WASM_INSPECT_EXPORT)
            .map_err(|e| {
                KevError::WasmRuntime(format!(
                    "EnvoyWasm module missing `{ENVOY_WASM_INSPECT_EXPORT}`: {e}"
                ))
            })?;

        let mem_size = memory.data_size(&store);
        let (win_start, win_end) = select_scratch_window(&self.summary, mem_size);
        let preferred_ptr = if win_start == 0 && win_end >= 1024usize.saturating_add(payload.len())
        {
            1024usize
        } else {
            win_start
        };

        let in_end = preferred_ptr.saturating_add(payload.len());
        if in_end > win_end
            || i32::try_from(preferred_ptr).is_err()
            || i32::try_from(payload.len()).is_err()
        {
            return Ok(WasmExecVerdict {
                allowed: false,
                status_code: self.default_deny_status,
                fuel_consumed: 0,
                trapped_out_of_fuel: false,
                trap_reason: Some(format!(
                    "payload length {} exceeds linear memory window ({preferred_ptr}..{win_end})",
                    payload.len()
                )),
            });
        }

        if let Err(err) = memory.write(&mut store, preferred_ptr, payload) {
            return Ok(WasmExecVerdict {
                allowed: false,
                status_code: self.default_deny_status,
                fuel_consumed: 0,
                trapped_out_of_fuel: false,
                trap_reason: Some(format!("linear memory write failed: {err}")),
            });
        }

        store
            .set_fuel(max_fuel)
            .map_err(|e| KevError::WasmRuntime(format!("failed resetting fuel: {e}")))?;

        let ptr_i32 = i32::try_from(preferred_ptr).unwrap_or(0);
        let len_i32 = i32::try_from(payload.len()).unwrap_or(0);

        match inspect_fn.call(&mut store, (ptr_i32, len_i32)) {
            Ok(code) => {
                let remaining = store.get_fuel().unwrap_or(0);
                let fuel_consumed = max_fuel.saturating_sub(remaining);
                if code == 0 {
                    Ok(WasmExecVerdict {
                        allowed: true,
                        status_code: 0,
                        fuel_consumed,
                        trapped_out_of_fuel: false,
                        trap_reason: None,
                    })
                } else {
                    Ok(WasmExecVerdict {
                        allowed: false,
                        status_code: normalize_deny_status(code, self.default_deny_status),
                        fuel_consumed,
                        trapped_out_of_fuel: false,
                        trap_reason: None,
                    })
                }
            }
            Err(err) => {
                let is_oof = is_out_of_fuel_error(&err);
                let fuel_consumed = if is_oof {
                    max_fuel
                } else {
                    max_fuel.saturating_sub(store.get_fuel().unwrap_or(0))
                };
                Ok(WasmExecVerdict {
                    allowed: false,
                    status_code: self.default_deny_status,
                    fuel_consumed,
                    trapped_out_of_fuel: is_oof,
                    trap_reason: Some(if is_oof {
                        "OutOfFuel trap: fail-closed DENY".to_owned()
                    } else {
                        format!("Wasm trap (fail-closed DENY): {err}")
                    }),
                })
            }
        }
    }
}

/// Build a real, zero-import pure Wasm MVP reference `EnvoyWasm` `.bee` binary implementing
/// `caisson_inspect_frame(ptr: i32, len: i32) -> i32` for deterministic self-tests and demos.
///
/// The emitted Wasm bytecode performs real linear-memory byte inspection:
/// - Rejects (`400`) negative length or `len > 4096` bytes
/// - Scans the linear-memory frame byte-by-byte in `O(len)` time and rejects (`400`) any
///   payload containing `Transfer-Encoding` (`"Transfer-"` prefix) or NUL (`0x00`) bytes
/// - Returns `0` (ALLOW) on clean frames
#[must_use]
pub fn build_reference_http_guard_envoy_wasm() -> Vec<u8> {
    fn push_uleb(out: &mut Vec<u8>, mut val: u32) {
        loop {
            let mut byte = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if val == 0 {
                break;
            }
        }
    }
    fn push_sleb(out: &mut Vec<u8>, mut val: i32) {
        loop {
            let mut byte = (val & 0x7f) as u8;
            val >>= 7;
            let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
            if !done {
                byte |= 0x80;
            }
            out.push(byte);
            if done {
                break;
            }
        }
    }
    fn push_section(wasm: &mut Vec<u8>, id: u8, payload: &[u8]) {
        wasm.push(id);
        push_uleb(wasm, payload.len() as u32);
        wasm.extend_from_slice(payload);
    }
    fn push_name(out: &mut Vec<u8>, name: &str) {
        push_uleb(out, name.len() as u32);
        out.extend_from_slice(name.as_bytes());
    }

    let mut wasm = Vec::new();
    // Wasm v1 preamble
    wasm.extend_from_slice(b"\x00asm\x01\x00\x00\x00");

    // Section 1: Type section
    //   type 0: () -> ()
    //   type 1: (i32, i32) -> i32
    let mut types = Vec::new();
    push_uleb(&mut types, 2);
    types.extend_from_slice(&[0x60, 0x00, 0x00]);
    types.extend_from_slice(&[0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f]);
    push_section(&mut wasm, 1, &types);

    // Section 3: Function section (func 0: type 0, func 1: type 1)
    let mut funcs = Vec::new();
    push_uleb(&mut funcs, 2);
    push_uleb(&mut funcs, 0);
    push_uleb(&mut funcs, 1);
    push_section(&mut wasm, 3, &funcs);

    // Section 5: Memory section (1 memory, min=1 page, max=2 pages = 128 KiB)
    let mut mem = Vec::new();
    push_uleb(&mut mem, 1);
    mem.push(0x01); // flags = has max
    push_uleb(&mut mem, 1);
    push_uleb(&mut mem, 2);
    push_section(&mut wasm, 5, &mem);

    // Section 7: Export section
    let mut exports = Vec::new();
    push_uleb(&mut exports, 4);
    push_name(&mut exports, "memory");
    exports.push(0x02);
    push_uleb(&mut exports, 0);
    push_name(&mut exports, "proxy_abi_version_0_2_1");
    exports.push(0x00);
    push_uleb(&mut exports, 0);
    push_name(&mut exports, "caisson_abi_v1");
    exports.push(0x00);
    push_uleb(&mut exports, 0);
    push_name(&mut exports, ENVOY_WASM_INSPECT_EXPORT);
    exports.push(0x00);
    push_uleb(&mut exports, 1);
    push_section(&mut wasm, 7, &exports);

    // Section 10: Code section
    // func 0 body: nop; end
    let body0 = vec![0x00u8, 0x0b];

    // func 1: caisson_inspect_frame(ptr: local 0, len: local 1) -> i32
    // local 2 (i32): loop index i
    // local 3 (i32): current byte b
    // Logic:
    //   if len < 0 || len > 4096 { return 400; }
    //   i = 0;
    //   loop:
    //     if i >= len { break; }
    //     b = mem[ptr + i];
    //     if b == 0 { return 400; }
    //     // Check for "Transfer-" (9 bytes: 54 72 61 6e 73 66 65 72 2d) or case-folded 't'/'T'
    //     if (b | 0x20) == 't' && (i + 9 <= len) {
    //        if (mem[ptr+i+1]|0x20)=='r' && (mem[ptr+i+2]|0x20)=='a' && (mem[ptr+i+3]|0x20)=='n'
    //           && (mem[ptr+i+4]|0x20)=='s' && (mem[ptr+i+5]|0x20)=='f' && (mem[ptr+i+6]|0x20)=='e'
    //           && (mem[ptr+i+7]|0x20)=='r' && mem[ptr+i+8]=='-' { return 400; }
    //     }
    //     i += 1;
    //     br loop;
    //   return 0;
    let mut f1 = Vec::new();
    // 1 local declaration group: 2 x i32 (locals 2 and 3)
    push_uleb(&mut f1, 1);
    push_uleb(&mut f1, 2);
    f1.push(0x7f);

    // if len < 0 (lt_s) -> return 400
    f1.extend_from_slice(&[0x20, 0x01, 0x41, 0x00, 0x48, 0x04, 0x40]);
    f1.push(0x41);
    push_sleb(&mut f1, 400);
    f1.extend_from_slice(&[0x0f, 0x0b]);

    // if len > 4096 (gt_s) -> return 400
    f1.extend_from_slice(&[0x20, 0x01, 0x41]);
    push_sleb(&mut f1, 4096);
    f1.extend_from_slice(&[0x4a, 0x04, 0x40]);
    f1.push(0x41);
    push_sleb(&mut f1, 400);
    f1.extend_from_slice(&[0x0f, 0x0b]);

    // local.set 2 (i = 0)
    f1.extend_from_slice(&[0x41, 0x00, 0x21, 0x02]);

    // block $done (0x02 0x40)
    //   loop $scan (0x03 0x40)
    f1.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);

    // if i >= len (ge_s) -> br 1 ($done)
    f1.extend_from_slice(&[0x20, 0x02, 0x20, 0x01, 0x4e, 0x0d, 0x01]);

    // b = i32.load8_u (ptr + i) -> local.tee 3
    f1.extend_from_slice(&[0x20, 0x00, 0x20, 0x02, 0x6a, 0x2d, 0x00, 0x00, 0x22, 0x03]);

    // if b == 0 -> return 400
    f1.extend_from_slice(&[0x45, 0x04, 0x40, 0x41]);
    push_sleb(&mut f1, 400);
    f1.extend_from_slice(&[0x0f, 0x0b]);

    // if (b | 0x20) == 't' (0x74)
    f1.extend_from_slice(&[0x20, 0x03, 0x41, 0x20, 0x72, 0x41]);
    push_sleb(&mut f1, i32::from(b't'));
    f1.extend_from_slice(&[0x46, 0x04, 0x40]);

    //   if (i + 9) <= len (le_s)
    f1.extend_from_slice(&[0x20, 0x02, 0x41, 0x09, 0x6a, 0x20, 0x01, 0x4c, 0x04, 0x40]);

    //     Check offsets +1..+8 against "ransfer-"
    let check_match = |off: u32, expected: u8, fold_case: bool, buf: &mut Vec<u8>| {
        buf.extend_from_slice(&[0x20, 0x00, 0x20, 0x02, 0x6a, 0x2d, 0x00]);
        push_uleb(buf, off);
        if fold_case {
            buf.extend_from_slice(&[0x41, 0x20, 0x72]);
        }
        buf.push(0x41);
        push_sleb(buf, i32::from(expected));
        buf.push(0x46); // i32.eq
    };
    check_match(1, b'r', true, &mut f1);
    for (off, ch, fold) in [
        (2, b'a', true),
        (3, b'n', true),
        (4, b's', true),
        (5, b'f', true),
        (6, b'e', true),
        (7, b'r', true),
        (8, b'-', false),
    ] {
        check_match(off, ch, fold, &mut f1);
        f1.push(0x71); // i32.and
    }
    // if matched -> return 400
    f1.extend_from_slice(&[0x04, 0x40, 0x41]);
    push_sleb(&mut f1, 400);
    f1.extend_from_slice(&[0x0f, 0x0b]);

    // end if (i + 9 <= len), end if ((b | 0x20) == 't')
    f1.extend_from_slice(&[0x0b, 0x0b]);

    // i = i + 1; br 0 ($scan)
    f1.extend_from_slice(&[0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02, 0x0c, 0x00]);
    // end $scan, end $done
    f1.extend_from_slice(&[0x0b, 0x0b]);
    // return 0; end
    f1.extend_from_slice(&[0x41, 0x00, 0x0b]);

    let mut code = Vec::new();
    push_uleb(&mut code, 2);
    push_uleb(&mut code, body0.len() as u32);
    code.extend_from_slice(&body0);
    push_uleb(&mut code, f1.len() as u32);
    code.extend_from_slice(&f1);
    push_section(&mut wasm, 10, &code);

    wasm
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_envoy_wasm_executes_real_wasmi_allow_reject_and_out_of_fuel() {
        let wasm = build_reference_http_guard_envoy_wasm();
        let compiled = CompiledEnvoyWasmShield::from_bytes(&wasm, 400).expect("compile wasmi");

        // Benign HTTP/1.1 GET -> ALLOW (0) with deterministic fuel > 0
        let benign =
            b"GET /v1/health HTTP/1.1\r\nHost: api.acme.internal\r\nContent-Length: 0\r\n\r\n";
        let ok_res = compiled
            .eval_frame(benign, DEFAULT_ENVOY_WASM_MAX_FUEL)
            .expect("eval benign");
        assert!(ok_res.allowed, "benign frame should be allowed: {ok_res:?}");
        assert_eq!(ok_res.status_code, 0);
        assert!(ok_res.fuel_consumed > 0);
        assert!(!ok_res.trapped_out_of_fuel);

        // HTTP/1.1 CL.TE smuggling exploit -> REJECT (400)
        let exploit = b"POST /api/transfer HTTP/1.1\r\nHost: api.acme.internal\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let deny_res = compiled
            .eval_frame(exploit, DEFAULT_ENVOY_WASM_MAX_FUEL)
            .expect("eval exploit");
        assert!(
            !deny_res.allowed,
            "smuggling frame must be rejected: {deny_res:?}"
        );
        assert_eq!(deny_res.status_code, 400);
        assert!(deny_res.fuel_consumed > 0);
        assert!(!deny_res.trapped_out_of_fuel);

        // NUL-byte injection -> REJECT (400)
        let nul_payload = b"GET /admin\x00.png HTTP/1.1\r\n\r\n";
        let nul_res = compiled
            .eval_frame(nul_payload, DEFAULT_ENVOY_WASM_MAX_FUEL)
            .expect("eval nul");
        assert!(!nul_res.allowed);
        assert_eq!(nul_res.status_code, 400);

        // Oversized > 4096B payload -> REJECT (400)
        let huge = vec![b'A'; 4_097];
        let huge_res = compiled
            .eval_frame(&huge, DEFAULT_ENVOY_WASM_MAX_FUEL)
            .expect("eval huge");
        assert!(!huge_res.allowed);
        assert_eq!(huge_res.status_code, 400);

        // Starved fuel budget -> OutOfFuel traps and fails CLOSED (allowed = false)!
        let oof_res = compiled.eval_frame(benign, 20).expect("eval oof");
        assert!(!oof_res.allowed, "OutOfFuel MUST fail closed");
        assert!(oof_res.trapped_out_of_fuel);
        assert_eq!(oof_res.fuel_consumed, 20);
        assert_eq!(oof_res.status_code, 400);
    }
}
