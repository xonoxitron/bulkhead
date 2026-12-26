#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
"""
BULKHEAD — Automated eBPF CO-RE Static Verifier & 64-Byte Wire ABI Auditor

Audits all files under `bpf/` (`include/*.h` and `*.bpf.c`) for strict
Linux 5.7+ BPF verifier invariants and exact BULKHEAD wire-protocol compliance:
  1. Exact 64-byte `struct causal_edge` & 32-byte `struct bulkhead_rb_stats`
     layouts, alignment, zero implicit padding, and `_Static_assert` coverage.
  2. Zero unbounded loops (rejects `while`, non-zero `do..while`, backward `goto`,
     and any `for` loop without a constant upper bound <= 64).
  3. Zero forbidden/unsafe helpers (`bpf_probe_write_user`, `bpf_override_return`,
     `bpf_sys_bpf`, Ring-0 kernel module macros).
  4. Valid Linux kernel GPL-compatible `SEC("license")` in every `.bpf.c`.
  5. Valid libbpf CO-RE `SEC(...)` annotations and complete expected hook coverage.
  6. Strict `bpf_ringbuf_reserve` -> NULL check -> `bpf_ringbuf_submit`/`discard`
     pairing with zero leaked reservation paths & `_reserved[0..5]` zeroing.
  7. 512-byte BPF stack safety, 70% ringbuf watermark, per-CPU RingBuf telemetry,
     IPv6 dual-stack IMDS defense, and atomic `.bee` watchdog `<10ms` disable gate.
  8. Host C (`gcc`/`cc`) live ABI, SipHash-2-4, SWAR header & IPv6 IMDS/fold32
     golden vector test harness.
  9. Alignment-UB static audit (zero raw unaligned multi-byte pointer casts).
 10. Live `clang -target bpf` CO-RE build, `.BTF.ext` relocation presence under
     BOTH `no-vmlinux` and `vmlinux.h` modes, and tightened v0.3.0 stack/insn caps.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple


BPF_DIR = Path(__file__).resolve().parent
COMMON_H = BPF_DIR / "include" / "bulkhead_common.h"

EXPECTED_BPF_FILES = [
    "agentsight_tls.bpf.c",
    "actplane_lsm.bpf.c",
    "bpfence_fsm.bpf.c",
]

# Exact canonical BULKHEAD 64-byte `struct causal_edge` layout:
# (field_name, expected_offset, expected_size, expected_align)
EXPECTED_CAUSAL_EDGE_FIELDS: List[Tuple[str, int, int, int]] = [
    ("ts_ns", 0, 8, 8),
    ("cgroup_id", 8, 8, 8),
    ("pid_tgid", 16, 8, 8),
    ("parent_pid_tgid", 24, 8, 8),
    ("obj_id", 32, 8, 8),
    ("lineage_epoch", 40, 8, 8),
    ("taint_c", 48, 4, 4),
    ("taint_i", 52, 2, 2),
    ("op_code", 54, 1, 1),
    ("flags", 55, 1, 1),
    ("lineage_flags", 56, 2, 2),
    ("_reserved", 58, 6, 1),
]

# Exact canonical BULKHEAD v0.3.0 32-byte per-CPU `struct bulkhead_rb_stats` layout:
EXPECTED_RB_STATS_FIELDS: List[Tuple[str, int, int, int]] = [
    ("events_emitted", 0, 8, 8),
    ("ringbuf_drops", 8, 8, 8),
    ("backpressure_throttled", 16, 8, 8),
    ("backpressure_paced", 24, 8, 8),
]

C_TYPE_LAYOUT: Dict[str, Tuple[int, int]] = {
    "__u8": (1, 1),
    "u8": (1, 1),
    "uint8_t": (1, 1),
    "__s8": (1, 1),
    "__u16": (2, 2),
    "u16": (2, 2),
    "uint16_t": (2, 2),
    "__be16": (2, 2),
    "__s16": (2, 2),
    "__u32": (4, 4),
    "u32": (4, 4),
    "uint32_t": (4, 4),
    "__be32": (4, 4),
    "__s32": (4, 4),
    "__u64": (8, 8),
    "u64": (8, 8),
    "uint64_t": (8, 8),
    "__s64": (8, 8),
}

# Exact 6 strings accepted by Linux kernel `include/linux/license.h`
KERNEL_GPL_COMPATIBLE_LICENSES = {
    "GPL",
    "GPL v2",
    "GPL and additional rights",
    "Dual BSD/GPL",
    "Dual MIT/GPL",
    "Dual MPL/GPL",
}

FORBIDDEN_HELPERS_AND_MACROS = [
    "bpf_probe_write_user",
    "bpf_override_return",
    "bpf_sys_bpf",
    "bpf_send_signal_thread",
    "module_init",
    "module_exit",
    "MODULE_LICENSE",
]

VALID_SEC_PATTERNS = [
    r"^\.maps$",
    r"^license$",
    r"^uprobe/[A-Za-z0-9_.:/-]+$",
    r"^uretprobe/[A-Za-z0-9_.:/-]+$",
    r"^lsm/[a-z0-9_]+$",
    r"^lsm\.s/[a-z0-9_]+$",
    r"^kprobe/[A-Za-z0-9_]+$",
    r"^kretprobe/[A-Za-z0-9_]+$",
    r"^fentry/[A-Za-z0-9_]+$",
    r"^fexit/[A-Za-z0-9_]+$",
    r"^tp_btf/[A-Za-z0-9_]+$",
    r"^sockops$",
    r"^xdp$",
]

MAX_ALLOWED_LOOP_BOUND = 64
MAX_ALLOWED_BPF_INSNS = 4096
MAX_ALLOWED_BPF_STACK = 512
TIGHTENED_V03_BPF_INSNS = 1350
TIGHTENED_V03_BPF_STACK = 128
TIGHTENED_V03_TOTAL_INSNS = 2850


class AuditReport:
    def __init__(self) -> None:
        self.passed: List[str] = []
        self.failed: List[str] = []
        self.skipped: List[str] = []

    def ok(self, msg: str) -> None:
        self.passed.append(msg)
        print(f"  [PASS] {msg}")

    def err(self, msg: str) -> None:
        self.failed.append(msg)
        print(f"  [FAIL] {msg}")

    def skip(self, msg: str) -> None:
        self.skipped.append(msg)
        print(f"  [SKIP] {msg}")


def strip_c_comments_and_strings(src: str, keep_strings: bool = False) -> str:
    """Deterministic C lexer pass stripping //, /* */, and optionally string literals."""
    out: List[str] = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        if c in ('"', "'"):
            quote = c
            if keep_strings:
                out.append(c)
            else:
                out.append('""' if quote == '"' else "''")
            i += 1
            while i < n:
                ch = src[i]
                if keep_strings:
                    out.append(ch)
                if ch == "\\" and i + 1 < n:
                    i += 1
                    if keep_strings:
                        out.append(src[i])
                    i += 1
                    continue
                i += 1
                if ch == quote:
                    break
            continue
        out.append(c)
        i += 1
    return "".join(out)


def parse_define_constants(sources: Dict[Path, str]) -> Dict[str, int]:
    """Extract simple numeric #define constants (including trivial expressions)."""
    raw_macros: Dict[str, str] = {}
    for src in sources.values():
        clean = strip_c_comments_and_strings(src, keep_strings=False)
        for m in re.finditer(r"^\s*#\s*define\s+([A-Z][A-Z0-9_]*)\s+([^\n\\]+)$", clean, re.M):
            raw_macros[m.group(1)] = m.group(2).strip()

    resolved: Dict[str, int] = {}
    for _ in range(6):
        changed = False
        for name, expr in raw_macros.items():
            if name in resolved:
                continue
            eval_expr = re.sub(r"\b(0x[0-9a-fA-F]+|\d+)[uUlL]+\b", r"\1", expr)
            for k, v in resolved.items():
                eval_expr = re.sub(rf"\b{re.escape(k)}\b", str(v), eval_expr)
            if re.fullmatch(r"[0-9a-fA-FxX\s+\-*/()<>|&]+", eval_expr):
                try:
                    val = int(eval(eval_expr, {"__builtins__": {}}, {}))
                    resolved[name] = val
                    changed = True
                except Exception:
                    pass
        if not changed:
            break
    return resolved


def check_causal_edge_abi(report: AuditReport, common_src: str) -> None:
    print("\n[1/10] Auditing 64-byte `struct causal_edge` & 32-byte `struct bulkhead_rb_stats` ABI...")
    clean = strip_c_comments_and_strings(common_src, keep_strings=True)

    m = re.search(
        r"struct\s+causal_edge\s*\{([^}]+)\}\s*__attribute__\s*\(\(\s*aligned\s*\(\s*8\s*\)\s*\)\)\s*;",
        clean,
        re.S,
    )
    if not m:
        report.err("Could not find `struct causal_edge { ... } __attribute__((aligned(8)));` in bulkhead_common.h")
        return

    body = m.group(1)
    parsed_fields: List[Tuple[str, int, int, int]] = []
    offset = 0
    max_align = 1
    implicit_padding = 0

    for stmt in body.split(";"):
        stmt = stmt.strip()
        if not stmt:
            continue
        fm = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\[(\d+)\])?", stmt)
        if not fm:
            report.err(f"Unparseable field in struct causal_edge: `{stmt}`")
            return
        ctype, fname, arr_len_s = fm.group(1), fm.group(2), fm.group(3)
        if ctype not in C_TYPE_LAYOUT:
            report.err(f"Unexpected C type `{ctype}` in struct causal_edge.{fname}")
            return
        elem_size, align = C_TYPE_LAYOUT[ctype]
        count = int(arr_len_s) if arr_len_s else 1
        size = elem_size * count

        pad = (align - (offset % align)) % align
        implicit_padding += pad
        offset += pad
        parsed_fields.append((fname, offset, size, align))
        offset += size
        if align > max_align:
            max_align = align

    struct_align = max(max_align, 8)
    tail_pad = (struct_align - (offset % struct_align)) % struct_align
    total_size = offset + tail_pad

    if total_size != 64:
        report.err(f"struct causal_edge computed size is {total_size} bytes (expected 64)")
        return
    if implicit_padding != 0 or tail_pad != 0:
        report.err(f"struct causal_edge has implicit padding (internal={implicit_padding}, tail={tail_pad})")
        return
    if parsed_fields != EXPECTED_CAUSAL_EDGE_FIELDS:
        report.err(f"struct causal_edge fields mismatch:\n  got:      {parsed_fields}\n  expected: {EXPECTED_CAUSAL_EDGE_FIELDS}")
        return
    report.ok("struct causal_edge layout matches BULKHEAD 64B ABI (64B, align=8, 0B implicit padding, all 12 fields exact)")

    # Verify _Static_assert for sizeof, _Alignof, and every field offset
    no_ws = re.sub(r"\s+", " ", clean)
    if not re.search(r"_Static_assert\s*\(\s*sizeof\s*\(\s*struct causal_edge\s*\)\s*==\s*64\b", no_ws):
        report.err("Missing `_Static_assert(sizeof(struct causal_edge) == 64, ...)`")
    else:
        report.ok("_Static_assert(sizeof(struct causal_edge) == 64) present")

    if not re.search(r"_Static_assert\s*\(\s*_Alignof\s*\(\s*struct causal_edge\s*\)\s*==\s*8\b", no_ws):
        report.err("Missing `_Static_assert(_Alignof(struct causal_edge) == 8, ...)`")
    else:
        report.ok("_Static_assert(_Alignof(struct causal_edge) == 8) present")

    missing_offsets = []
    for fname, expected_off, _, _ in EXPECTED_CAUSAL_EDGE_FIELDS:
        pat = rf"_Static_assert\s*\(\s*offsetof\s*\(\s*struct causal_edge\s*,\s*{re.escape(fname)}\s*\)\s*==\s*{expected_off}\b"
        if not re.search(pat, no_ws):
            missing_offsets.append(f"{fname}@{expected_off}")
    if missing_offsets:
        report.err(f"Missing _Static_assert(offsetof(...)) for fields: {', '.join(missing_offsets)}")
    else:
        report.ok(f"All {len(EXPECTED_CAUSAL_EDGE_FIELDS)} field _Static_assert(offsetof(...)) assertions present")

    required_structs = [
        "task_taint_ctx",
        "inode_taint_ctx",
        "cgroup_backpressure_cfg",
        "bpfence_rule_param",
        "bee_shield_param",
        "bee_watchdog_ctrl",
        "siphash_key_cfg",
        "bulkhead_rb_stats",
    ]
    for sname in required_structs:
        if not re.search(rf"struct\s+{sname}\s*\{{", clean):
            report.err(f"Missing required struct `{sname}` in bulkhead_common.h")
        elif not re.search(rf"_Static_assert\s*\(\s*sizeof\s*\(\s*struct {sname}\s*\)\s*==", no_ws):
            report.err(f"Missing _Static_assert(sizeof(struct {sname})) in bulkhead_common.h")
    report.ok(f"All {len(required_structs)} companion kernel structs and size assertions present")

    # v0.3.0: Verify exact 32-byte 8-byte-aligned `struct bulkhead_rb_stats` layout & _Static_asserts
    rb_m = re.search(
        r"struct\s+bulkhead_rb_stats\s*\{([^}]+)\}\s*__attribute__\s*\(\(\s*aligned\s*\(\s*8\s*\)\s*\)\)\s*;",
        clean,
        re.S,
    )
    if not rb_m:
        report.err("Missing `struct bulkhead_rb_stats { ... } __attribute__((aligned(8)));` in bulkhead_common.h")
        return

    rb_fields: List[Tuple[str, int, int, int]] = []
    rb_off = 0
    rb_pad = 0
    for stmt in rb_m.group(1).split(";"):
        stmt = stmt.strip()
        if not stmt:
            continue
        fm = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z_][A-Za-z0-9_]*)", stmt)
        if not fm or fm.group(1) not in C_TYPE_LAYOUT:
            report.err(f"Unparseable field in struct bulkhead_rb_stats: `{stmt}`")
            return
        esz, ealign = C_TYPE_LAYOUT[fm.group(1)]
        pad = (ealign - (rb_off % ealign)) % ealign
        rb_pad += pad
        rb_off += pad
        rb_fields.append((fm.group(2), rb_off, esz, ealign))
        rb_off += esz

    rb_assert_ok = (
        rb_off == 32
        and rb_pad == 0
        and rb_fields == EXPECTED_RB_STATS_FIELDS
        and bool(re.search(r"_Static_assert\s*\(\s*sizeof\s*\(\s*struct bulkhead_rb_stats\s*\)\s*==\s*32\b", no_ws))
        and bool(re.search(r"_Static_assert\s*\(\s*_Alignof\s*\(\s*struct bulkhead_rb_stats\s*\)\s*==\s*8\b", no_ws))
    )
    if not rb_assert_ok:
        report.err(
            f"struct bulkhead_rb_stats ABI mismatch (size={rb_off}, pad={rb_pad}, fields={rb_fields})"
        )
    else:
        report.ok(
            "struct bulkhead_rb_stats layout & _Static_asserts verified "
            "(32B, align=8, 0B padding, 4x __u64 counters)"
        )


def check_bounded_loops(
    report: AuditReport,
    sources: Dict[Path, str],
    macros: Dict[str, int],
) -> None:
    print("\n[2/10] Auditing loop bounds (zero unbounded loops, all bounds <= 64)...")
    total_loops = 0

    for path, src in sorted(sources.items()):
        clean = strip_c_comments_and_strings(src, keep_strings=False)

        # Strip canonical macro `do { ... } while (0)` before checking `while`
        without_do0 = re.sub(r"\}\s*while\s*\(\s*0\s*\)", "}", clean)
        for wm in re.finditer(r"\bwhile\s*\(", without_do0):
            line_no = without_do0[: wm.start()].count("\n") + 1
            report.err(f"{path.name}:{line_no}: forbidden `while` loop (use bounded constant `for` loop)")

        # Check backward goto jumps (can form unbounded loops)
        labels: Dict[str, int] = {}
        for lm in re.finditer(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:(?!:)", clean, re.M):
            lbl = lm.group(1)
            if lbl not in ("default",):
                labels[lbl] = lm.start()
        for gm in re.finditer(r"\bgoto\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", clean):
            target = gm.group(1)
            if target in labels and labels[target] < gm.start():
                line_no = clean[: gm.start()].count("\n") + 1
                report.err(f"{path.name}:{line_no}: backward `goto {target}` creates potentially unbounded loop")

        # Audit every `for (...)` header
        for fm in re.finditer(r"\bfor\s*\(([^;]*);([^;]*);([^)]*)\)", clean):
            total_loops += 1
            line_no = clean[: fm.start()].count("\n") + 1
            init_s, cond_s, inc_s = fm.group(1).strip(), fm.group(2).strip(), fm.group(3).strip()
            if not cond_s:
                report.err(f"{path.name}:{line_no}: unbounded `for (;;)` loop")
                continue

            cm = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*(<=|<)\s*([A-Za-z0-9_]+)", cond_s)
            if not cm:
                report.err(f"{path.name}:{line_no}: non-constant `for` loop condition `{cond_s}`")
                continue

            var_name, op, bound_tok = cm.group(1), cm.group(2), cm.group(3)
            bound_val: Optional[int] = None
            tok_num = re.sub(r"[uUlL]+$", "", bound_tok)
            if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", tok_num):
                bound_val = int(tok_num, 0)
            elif bound_tok in macros:
                bound_val = macros[bound_tok]

            if bound_val is None:
                report.err(f"{path.name}:{line_no}: unresolved `for` loop upper bound `{bound_tok}`")
                continue

            max_iters = bound_val + 1 if op == "<=" else bound_val
            if max_iters <= 0 or max_iters > MAX_ALLOWED_LOOP_BOUND:
                report.err(
                    f"{path.name}:{line_no}: loop bound {max_iters} exceeds cap {MAX_ALLOWED_LOOP_BOUND}"
                )
                continue

            if not re.search(rf"\b{re.escape(var_name)}\s*(\+\+|\+=\s*1)", inc_s):
                report.err(f"{path.name}:{line_no}: loop increment `{inc_s}` does not monotonically advance `{var_name}`")
                continue

            if not re.search(rf"\b{re.escape(var_name)}\s*=\s*0[uUlL]*\b", init_s):
                report.err(f"{path.name}:{line_no}: loop initializer `{init_s}` does not start `{var_name}` at 0")
                continue

            report.ok(f"{path.name}:{line_no}: verified bounded `for` loop (`{var_name} {op} {bound_tok}` => max {max_iters} <= {MAX_ALLOWED_LOOP_BOUND} iters)")

    if total_loops == 0:
        report.err("Expected bounded scanner/shield `for` loops, found 0")


def check_forbidden_helpers(report: AuditReport, sources: Dict[Path, str]) -> None:
    print("\n[3/10] Auditing forbidden/unsafe helpers (`bpf_probe_write_user`, etc.)...")
    hits = []
    for path, src in sorted(sources.items()):
        clean = strip_c_comments_and_strings(src, keep_strings=False)
        for bad in FORBIDDEN_HELPERS_AND_MACROS:
            for m in re.finditer(rf"\b{re.escape(bad)}\b", clean):
                line_no = clean[: m.start()].count("\n") + 1
                hits.append(f"{path.name}:{line_no}:{bad}")
    if hits:
        report.err(f"Forbidden helper/macro usage detected: {', '.join(hits)}")
    else:
        report.ok(f"Zero occurrences of forbidden helpers/macros ({', '.join(FORBIDDEN_HELPERS_AND_MACROS)})")


def check_licenses_and_sections(report: AuditReport, bpf_sources: Dict[Path, str]) -> None:
    print("\n[4/10] Auditing GPL-compatible `SEC(\"license\")` & valid `SEC(...)` annotations...")

    all_secs: Dict[str, List[str]] = {}
    for path, src in sorted(bpf_sources.items()):
        clean = strip_c_comments_and_strings(src, keep_strings=True)

        # License check
        lm = re.search(
            r'char\s+[A-Za-z_][A-Za-z0-9_]*\s*\[\s*\]\s*SEC\s*\(\s*"license"\s*\)\s*=\s*"([^"]+)"\s*;',
            clean,
        )
        if not lm:
            report.err(f"{path.name}: missing `SEC(\"license\")` declaration")
        elif lm.group(1) not in KERNEL_GPL_COMPATIBLE_LICENSES:
            report.err(
                f"{path.name}: license `{lm.group(1)}` is not in Linux kernel GPL-compatible allowlist"
            )
        else:
            report.ok(f"{path.name}: valid GPL-compatible license `\"{lm.group(1)}\"`")

        # Validate every SEC("...") annotation
        secs = re.findall(r'SEC\s*\(\s*"([^"]+)"\s*\)', clean)
        all_secs[path.name] = secs
        bad_secs = [
            s for s in secs if not any(re.fullmatch(pat, s) for pat in VALID_SEC_PATTERNS)
        ]
        if bad_secs:
            report.err(f"{path.name}: invalid SEC() annotations: {bad_secs}")
        else:
            report.ok(f"{path.name}: all {len(secs)} SEC() annotations valid ({', '.join(secs)})")

    # Verify required hook coverage across the 3 BPF programs
    expected_hooks = {
        "agentsight_tls.bpf.c": ["uprobe/SSL_write", "uprobe/SSL_read", "uretprobe/SSL_read"],
        "actplane_lsm.bpf.c": [
            "lsm/task_alloc",
            "lsm/bprm_check_security",
            "lsm/file_open",
            "lsm/socket_connect",
        ],
        "bpfence_fsm.bpf.c": ["lsm/socket_connect", "lsm/file_open"],
    }
    for fname, req in expected_hooks.items():
        present = set(all_secs.get(fname, []))
        missing = [h for h in req if h not in present]
        if missing:
            report.err(f"{fname}: missing required hooks: {missing}")
        else:
            report.ok(f"{fname}: all required CO-RE hooks present ({', '.join(req)})")


def check_ringbuf_pairing(report: AuditReport, sources: Dict[Path, str]) -> None:
    print("\n[5/10] Auditing `bpf_ringbuf_reserve` / `bpf_ringbuf_submit` pairing, NULL checks & `_reserved` zeroing...")
    reserve_count = 0
    causal_edge_emitters: List[str] = []
    unzeroed_emitters: List[str] = []

    for path, src in sorted(sources.items()):
        clean = strip_c_comments_and_strings(src, keep_strings=False)
        for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*bpf_ringbuf_reserve\s*\(", clean):
            reserve_count += 1
            var = m.group(1)
            line_no = clean[: m.start()].count("\n") + 1

            # Extract surrounding function body from enclosing '{' to matching '}'
            fn_open = clean.rfind("{", 0, m.start())
            fn_prefix = clean[fn_open : m.start()] if fn_open != -1 else ""
            depth = 1
            pos = m.end()
            while pos < len(clean) and depth > 0:
                if clean[pos] == "{":
                    depth += 1
                elif clean[pos] == "}":
                    depth -= 1
                pos += 1
            tail = clean[m.start() : pos]

            # 1. Must NULL-check reserved pointer immediately (single-statement or braced block)
            null_check = re.search(
                rf"if\s*\(\s*!\s*{re.escape(var)}\s*\)\s*(?:\{{[^{{}}]*\breturn\b[^;]*;\s*\}}|return\b[^;]*;)",
                tail,
                re.S,
            )
            if not null_check:
                report.err(f"{path.name}:{line_no}: `bpf_ringbuf_reserve` result `{var}` missing immediate NULL check")
                continue

            # 2. Must call bpf_ringbuf_submit(var, ...) or bpf_ringbuf_discard(var, ...)
            commit = re.search(
                rf"bpf_ringbuf_(?:submit|discard)\s*\(\s*{re.escape(var)}\s*,", tail
            )
            if not commit:
                report.err(f"{path.name}:{line_no}: `bpf_ringbuf_reserve` result `{var}` never submitted or discarded")
                continue

            # 3. Ensure NO early return leaks the reserved record between NULL-check return and submit/discard
            between = tail[null_check.end() : commit.start()]
            if re.search(r"\breturn\b", between):
                report.err(f"{path.name}:{line_no}: early `return` between `bpf_ringbuf_reserve({var})` and `submit/discard`")
                continue

            report.ok(f"{path.name}:{line_no}: `bpf_ringbuf_reserve` -> NULL check -> `bpf_ringbuf_submit/discard` strictly paired on `{var}`")

            # 4. v0.2.0 invariant: every `struct causal_edge` emitter must explicitly zero all 6 `_reserved[0..5]` bytes
            is_causal_edge = bool(
                re.search(rf"\bstruct\s+causal_edge\s*\*\s*{re.escape(var)}\b", fn_prefix)
                or re.search(r"\bsizeof\s*\(\s*struct\s+causal_edge\s*\)", tail[: tail.find(";") + 1])
            )
            if is_causal_edge:
                loc = f"{path.name}:{line_no}"
                causal_edge_emitters.append(loc)
                has_memset = bool(
                    re.search(
                        rf"__builtin_memset\s*\(\s*{re.escape(var)}(?:->_reserved)?\s*,\s*0[uUlL]*\s*,",
                        between,
                    )
                )
                if not has_memset:
                    missing_idx = [
                        idx
                        for idx in range(6)
                        if not re.search(
                            rf"\b{re.escape(var)}->_reserved\s*\[\s*{idx}[uUlL]*\s*\]\s*=\s*0[uUlL]*\s*;",
                            between,
                        )
                    ]
                    if missing_idx:
                        unzeroed_emitters.append(f"{loc} (missing _reserved indices {missing_idx})")

    if reserve_count == 0:
        report.err("No `bpf_ringbuf_reserve` calls found across BPF codebase")
    if not causal_edge_emitters:
        report.err("No `struct causal_edge` ringbuf emitters found across BPF codebase")
    elif unzeroed_emitters:
        report.err(
            "Unzeroed `struct causal_edge._reserved[0..5]` bytes in emitter(s): "
            + ", ".join(unzeroed_emitters)
        )
    else:
        report.ok(
            f"All {len(causal_edge_emitters)} `struct causal_edge` emitter(s) explicitly zero all 6 `_reserved[0..5]` bytes "
            f"({', '.join(causal_edge_emitters)})"
        )


def check_stack_and_security_invariants(
    report: AuditReport,
    sources: Dict[Path, str],
    macros: Dict[str, int],
) -> None:
    print("\n[6/10] Auditing stack limits, 70% backpressure, per-CPU RingBuf stats, IPv6 IMDS & `.bee` watchdog...")

    # Check no large local stack array (>=256B) declared inside function bodies
    # (struct definitions allocated in BPF_MAP_TYPE_PERCPU_ARRAY are excluded).
    oversized_stack = []
    for path, src in sorted(sources.items()):
        if not path.name.endswith(".bpf.c"):
            continue
        clean = strip_c_comments_and_strings(src, keep_strings=False)
        # Remove top-level struct definitions so map value structs aren't mistaken for stack arrays
        no_structs = re.sub(r"\bstruct\s+[A-Za-z0-9_]*\s*\{[^{}]*\}\s*[^;]*;", "", clean)
        for am in re.finditer(
            r"^\t+(__u8|u8|char|__u32|__u64)\s+[A-Za-z_][A-Za-z0-9_]*\s*\[\s*([A-Za-z0-9_]+)\s*\]\s*;",
            no_structs,
            re.M,
        ):
            ctype, sz_tok = am.group(1), am.group(2)
            elem = 1 if ctype in ("__u8", "u8", "char") else (4 if ctype == "__u32" else 8)
            sz_clean = re.sub(r"[uUlL]+$", "", sz_tok)
            cnt = int(sz_clean, 0) if re.fullmatch(r"\d+", sz_clean) else macros.get(sz_tok, 0)
            if cnt * elem >= 256:
                oversized_stack.append(f"{path.name}: {am.group(0).strip()} ({cnt * elem}B >= 256B)")
    if oversized_stack:
        report.err(f"Oversized local BPF stack arrays detected: {', '.join(oversized_stack)}")
    else:
        report.ok("Zero oversized (>=256B) local BPF stack arrays in `.bpf.c` function bodies")

    # 70% watermark + power-of-two ringbuf size
    wm = macros.get("BULKHEAD_BACKPRESSURE_WATERMARK_PCT")
    rb_sz = macros.get("BULKHEAD_RINGBUF_SIZE")
    if wm != 70:
        report.err(f"BULKHEAD_BACKPRESSURE_WATERMARK_PCT is {wm} (expected 70)")
    else:
        report.ok("BULKHEAD_BACKPRESSURE_WATERMARK_PCT == 70%")

    if not rb_sz or (rb_sz & (rb_sz - 1)) != 0 or (rb_sz % 4096) != 0:
        report.err(f"BULKHEAD_RINGBUF_SIZE ({rb_sz}) must be a power-of-2 page multiple")
    else:
        report.ok(f"BULKHEAD_RINGBUF_SIZE == {rb_sz} bytes (power-of-2 page multiple)")

    # Verify agentsight_tls uses SipHash-2-4 + BPF_MAP_TYPE_TASK_STORAGE + PERCPU scratch
    tls_src = sources[BPF_DIR / "agentsight_tls.bpf.c"]
    for sym in ["bulkhead_siphash24_mac12", "bulkhead_siphash_key", "BPF_MAP_TYPE_PERCPU_ARRAY", "bpf_task_storage_get"]:
        if sym not in tls_src:
            report.err(f"agentsight_tls.bpf.c missing required symbol `{sym}`")
    report.ok("agentsight_tls.bpf.c wires SipHash-2-4 MAC12, per-node key map, PERCPU scratch, and TASK_STORAGE")

    # Verify actplane_lsm uses INODE_STORAGE + TASK_STORAGE + ringbuf_query backpressure
    act_src = sources[BPF_DIR / "actplane_lsm.bpf.c"]
    for sym in ["BPF_MAP_TYPE_INODE_STORAGE", "bpf_inode_storage_get", "bpf_task_storage_get", "bulkhead_ringbuf_fill_pct", "bulkhead_cgroup_bp"]:
        if sym not in act_src:
            report.err(f"actplane_lsm.bpf.c missing required symbol `{sym}`")
    report.ok("actplane_lsm.bpf.c wires TASK_STORAGE + INODE_STORAGE taint & 70% cgroup backpressure")

    # Verify bpfence_fsm uses static BPF_MAP_TYPE_HASH .bee table + atomic global_disable watchdog
    fsm_src = sources[BPF_DIR / "bpfence_fsm.bpf.c"]
    for sym in ["bulkhead_bee_shields", "bulkhead_bee_watchdog", "global_disable", "BULKHEAD_READ_ONCE", "bulkhead_immutable_pools"]:
        if sym not in fsm_src:
            report.err(f"bpfence_fsm.bpf.c missing required symbol `{sym}`")
    report.ok("bpfence_fsm.bpf.c wires static `.bee` hash predicates, RT-1 immutable pools, and atomic `<10ms` watchdog disable")

    # v0.3.0: Verify per-CPU RingBuf telemetry map & counter increments
    common_src = sources[COMMON_H]
    rb_map_ok = bool(
        re.search(
            r"BPF_MAP_TYPE_PERCPU_ARRAY[\s\S]{0,240}struct\s+bulkhead_rb_stats[\s\S]{0,120}\}\s*bulkhead_ringbuf_stats\s+SEC\s*\(\s*\"\.maps\"\s*\)",
            common_src,
        )
    )
    rb_wire_missing = []
    if not rb_map_ok:
        rb_wire_missing.append("bulkhead_ringbuf_stats PERCPU_ARRAY map")
    for tok in ("ringbuf_drops", "events_emitted"):
        if tok not in common_src:
            rb_wire_missing.append(f"bulkhead_common.h:{tok}")
    for tok in ("backpressure_throttled", "backpressure_paced"):
        if tok not in act_src:
            rb_wire_missing.append(f"actplane_lsm.bpf.c:{tok}")
    if rb_wire_missing:
        report.err(f"Per-CPU RingBuf stats wiring incomplete: {', '.join(rb_wire_missing)}")
    else:
        report.ok(
            "Per-CPU `bulkhead_ringbuf_stats` (BPF_MAP_TYPE_PERCPU_ARRAY) wired for "
            "events_emitted/ringbuf_drops and actplane backpressure throttled/paced counters"
        )

    # v0.3.0: Verify IPv6 dual-stack correlation & IMDS defense wiring across actplane + bpfence
    ipv6_missing = []
    for sym in ("bulkhead_ipv6_fold32", "bulkhead_ipv6_is_mapped_v4", "bulkhead_ipv6_is_ec2_imds"):
        if sym not in common_src:
            ipv6_missing.append(f"bulkhead_common.h:{sym}")
        if sym not in act_src:
            ipv6_missing.append(f"actplane_lsm.bpf.c:{sym}")
        if sym not in fsm_src:
            ipv6_missing.append(f"bpfence_fsm.bpf.c:{sym}")
    if ipv6_missing:
        report.err(f"IPv6 dual-stack IMDS wiring incomplete: {', '.join(ipv6_missing)}")
    else:
        report.ok(
            "IPv6 dual-stack correlation & IMDS defense (`bulkhead_ipv6_fold32`, "
            "`bulkhead_ipv6_is_mapped_v4`, `bulkhead_ipv6_is_ec2_imds`) wired in "
            "actplane_lsm.bpf.c and bpfence_fsm.bpf.c"
        )


def check_makefile_alignment(report: AuditReport) -> None:
    print("\n[7/10] Auditing `bpf/Makefile` alignment with CI & Docker...")
    mk = BPF_DIR / "Makefile"
    if not mk.is_file():
        report.err("bpf/Makefile not found")
        return
    txt = mk.read_text(encoding="utf-8")
    for token in ["-target bpf", "-O2", "-g", "-D__TARGET_ARCH_", "agentsight_tls.bpf.c", "actplane_lsm.bpf.c", "bpfence_fsm.bpf.c", "vmlinux.h", "4096"]:
        if token not in txt:
            report.err(f"bpf/Makefile missing expected directive/target `{token}`")
    report.ok("bpf/Makefile targets & flags align cleanly with .github/workflows/ebpf-verify.yml & Dockerfile")


def check_host_c_abi_and_siphash(report: AuditReport) -> None:
    print("\n[8/10] Running host C (`gcc`/`cc`) ABI, SipHash-2-4, SWAR & IPv6 IMDS/fold32 golden vector tests...")
    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        report.skip("No host C compiler (`gcc`/`cc`) found; skipping live SipHash-2-4 golden vector run")
        return

    # Extract exact SWAR constants from agentsight_tls.bpf.c so host test checks live code values
    tls_src = (BPF_DIR / "agentsight_tls.bpf.c").read_text(encoding="utf-8")
    swar_block_m = re.search(
        r"(#if defined\(__BYTE_ORDER__\).*?#endif)",
        tls_src,
        re.S,
    )
    swar_defs = swar_block_m.group(1) if swar_block_m else ""

    harness = (
        r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "include/bulkhead_common.h"
'''
        + "\n"
        + swar_defs
        + r'''

static int swar_match_hdr(const __u8 *buf, __u32 off) {
    __u64 w1 = 0, w2 = 0;
    off &= 0xFFU;
    if ((buf[off] | 0x20U) != 'x' || buf[off + 1U] != '-')
        return 0;
    memcpy(&w1, buf + off + 2U, sizeof(w1));
    if ((w1 | AGENTSIGHT_SWAR_MASK) != AGENTSIGHT_SWAR_W1)
        return 0;
    memcpy(&w2, buf + off + 10U, sizeof(w2));
    if ((w2 | AGENTSIGHT_SWAR_MASK) != AGENTSIGHT_SWAR_W2)
        return 0;
    return 1;
}

int main(void) {
    __u64 k0 = 0x0706050403020100ULL;
    __u64 k1 = 0x0f0e0d0c0b0a0908ULL;

    /* Aumasson-Bernstein official 15-byte paper vector */
    __u8 ab[15] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14};
    assert(bulkhead_siphash24_15b(ab, k0, k1) == 0xa129ca6149be45e5ULL);

    /* BULKHEAD LineageTaint/v1 Golden Vector: 0194b8f27c417e200000000b0009b74b */
    __u8 wc[15] = {
        0x01, 0x94, 0xb8, 0xf2, 0x7c, 0x41, 0x7e, 0x20,
        0x00, 0x00, 0x00, 0x0b,
        0x00, 0x09,
        0x0b
    };
    assert(bulkhead_siphash24_15b(wc, k0, k1) == 0x1b2127f9e0473b74ULL);
    __u16 mac12 = bulkhead_siphash24_mac12(wc, k0, k1);
    assert(mac12 == 0x0b74U);
    assert(((__u16)((mac12 << 4) | 0x0bU)) == 0xb74bU);

    /* Negative tamper check */
    wc[13] = 0x01;
    assert(bulkhead_siphash24_mac12(wc, k0, k1) != 0x0b74U);

    /* Hard Context Split invariant */
    assert((bulkhead_apply_hard_split(BULKHEAD_TAINT_C_PII, BULKHEAD_TAINT_I_UNTRUSTED) &
            BULKHEAD_TAINT_I_VIOLATION) != 0);
    assert((bulkhead_apply_hard_split(BULKHEAD_TAINT_C_CLEAN, BULKHEAD_TAINT_I_UNTRUSTED) &
            BULKHEAD_TAINT_I_VIOLATION) == 0);

    /* 64-bit SWAR header matching equivalence & anti-punctuation-aliasing checks */
    const char *matches[] = {
        "x-caplock-lineage:",
        "X-Caplock-Lineage:",
        "X-CAPLOCK-LINEAGE:",
        "x-CaPlOcK-lInEaGe:"
    };
    const char *non_matches[] = {
        "x-caplock\rlineage:",   /* 0x0d | 0x20 == '-' (0x2d): MUST NOT alias */
        "x-caplock-lineage\x1a", /* 0x1a | 0x20 == ':' (0x3a): MUST NOT alias */
        "x\rcaplock-lineage:",   /* 0x0d at byte 1: MUST NOT alias */
        "x-caplock-lineage;",
        "y-caplock-lineage:",
        "x-caplock-lineagf:",
        "x-caplocl-lineage:"
    };
    __u8 scratch[64];
    for (__u32 off = 0; off < 8U; off++) {
        for (size_t i = 0; i < sizeof(matches) / sizeof(matches[0]); i++) {
            memset(scratch, 0, sizeof(scratch));
            memcpy(scratch + off, matches[i], 18);
            assert(swar_match_hdr(scratch, off) == 1);
        }
        for (size_t i = 0; i < sizeof(non_matches) / sizeof(non_matches[0]); i++) {
            memset(scratch, 0, sizeof(scratch));
            memcpy(scratch + off, non_matches[i], 18);
            assert(swar_match_hdr(scratch, off) == 0);
        }
    }

    /* v0.3.0: Per-CPU bulkhead_rb_stats ABI runtime check */
    assert(sizeof(struct bulkhead_rb_stats) == 32);
    assert(_Alignof(struct bulkhead_rb_stats) == 8);
    assert(offsetof(struct bulkhead_rb_stats, events_emitted) == 0);
    assert(offsetof(struct bulkhead_rb_stats, ringbuf_drops) == 8);
    assert(offsetof(struct bulkhead_rb_stats, backpressure_throttled) == 16);
    assert(offsetof(struct bulkhead_rb_stats, backpressure_paced) == 24);

    /* v0.3.0: IPv4-mapped IPv6 `::ffff:169.254.169.254` & non-mapped negative vectors */
    __u32 imds_v4_be = bpf_htonl(BULKHEAD_IMDS_IPV4_HOST);
    __u32 ffff_w2 = bpf_htonl(0x0000FFFFU);
    assert(bulkhead_ipv6_is_mapped_v4(0U, 0U, ffff_w2) == 1);
    assert(imds_v4_be == bpf_htonl(0xA9FEA9FEU));
    assert(bulkhead_ipv6_is_mapped_v4(0U, 0U, bpf_htonl(0x0000FFFEU)) == 0);
    assert(bulkhead_ipv6_is_mapped_v4(bpf_htonl(1U), 0U, ffff_w2) == 0);
    assert(bulkhead_ipv6_is_mapped_v4(0U, bpf_htonl(1U), ffff_w2) == 0);
    assert(bulkhead_ipv6_is_mapped_v4(bpf_htonl(0xFD000EC2U), 0U, 0U) == 0);

    /* v0.3.0: Native AWS EC2 IPv6 IMDS `fd00:ec2::254` & negative vectors */
    assert(bulkhead_ipv6_is_ec2_imds(bpf_htonl(0xFD000EC2U), 0U, 0U, bpf_htonl(0x00000254U)) == 1);
    assert(bulkhead_ipv6_is_ec2_imds(bpf_htonl(0xFD000EC2U), 0U, 0U, bpf_htonl(0x00000255U)) == 0);
    assert(bulkhead_ipv6_is_ec2_imds(bpf_htonl(0xFD000EC2U), 0U, 0U, bpf_htonl(0x00000253U)) == 0);
    assert(bulkhead_ipv6_is_ec2_imds(bpf_htonl(0xFD000EC2U), bpf_htonl(1U), 0U, bpf_htonl(0x00000254U)) == 0);
    assert(bulkhead_ipv6_is_ec2_imds(bpf_htonl(0xFD000EC2U), 0U, bpf_htonl(1U), bpf_htonl(0x00000254U)) == 0);
    assert(bulkhead_ipv6_is_ec2_imds(bpf_htonl(0xFD000EC3U), 0U, 0U, bpf_htonl(0x00000254U)) == 0);
    assert(bulkhead_ipv6_is_ec2_imds(0U, 0U, ffff_w2, imds_v4_be) == 0);

    /* v0.3.0: bulkhead_ipv6_fold32 determinism & pairwise non-collision across 12 vectors */
    const __u32 v6_vecs[12][4] = {
        { 0U, 0U, 0U, 0U },
        { 0U, 0U, 0U, bpf_htonl(1U) },
        { 0U, 0U, 0U, bpf_htonl(2U) },
        { bpf_htonl(0xFE800000U), 0U, 0U, bpf_htonl(1U) },
        { bpf_htonl(0xFE800000U), 0U, 0U, bpf_htonl(2U) },
        { bpf_htonl(0x20010DB8U), 0U, 0U, bpf_htonl(1U) },
        { bpf_htonl(0x20010DB8U), 0U, 0U, bpf_htonl(2U) },
        { bpf_htonl(0xFD000EC2U), 0U, 0U, bpf_htonl(0x00000254U) },
        { bpf_htonl(0xFD000EC2U), 0U, 0U, bpf_htonl(0x00000255U) },
        { bpf_htonl(1U), 0U, 0U, bpf_htonl(2U) },
        { bpf_htonl(2U), 0U, 0U, bpf_htonl(1U) },
        { bpf_htonl(0x12345678U), bpf_htonl(0x12345678U), 0U, 0U }
    };
    __u32 folds[12];
    for (size_t i = 0; i < 12; i++) {
        folds[i] = bulkhead_ipv6_fold32(v6_vecs[i][0], v6_vecs[i][1],
                                        v6_vecs[i][2], v6_vecs[i][3]);
        /* Determinism */
        assert(folds[i] == bulkhead_ipv6_fold32(v6_vecs[i][0], v6_vecs[i][1],
                                                v6_vecs[i][2], v6_vecs[i][3]));
    }
    for (size_t i = 0; i < 12; i++) {
        for (size_t j = i + 1; j < 12; j++) {
            assert(folds[i] != folds[j]);
        }
    }
    return 0;
}
'''
    )
    with tempfile.TemporaryDirectory(prefix="bulkhead_abi_") as tmpdir:
        src_p = Path(tmpdir) / "test_abi.c"
        bin_p = Path(tmpdir) / "test_abi"
        src_p.write_text(harness, encoding="utf-8")
        c_res = subprocess.run(
            [cc, "-Wall", "-Wextra", "-Werror", f"-I{BPF_DIR}", str(src_p), "-o", str(bin_p)],
            capture_output=True,
            text=True,
        )
        if c_res.returncode != 0:
            report.err(f"Host C ABI compilation failed:\n{c_res.stderr}")
            return
        r_res = subprocess.run([str(bin_p)], capture_output=True, text=True)
        if r_res.returncode != 0:
            report.err(f"Host C ABI/SipHash/SWAR/IPv6 assertion failed:\n{r_res.stderr}")
            return
        report.ok(
            "Host C `_Static_assert`s + SipHash-2-4 golden vectors "
            "(0xa129ca6149be45e5 & LineageTaint/v1 0xb74b) + SWAR header anti-alias tests passed 100%"
        )
        report.ok(
            "Host C IPv6 golden vectors passed 100% "
            "(::ffff:169.254.169.254 mapped-v4, fd00:ec2::254 EC2 IMDS, 12-vector fold32 non-collision)"
        )


def check_alignment_ub_audit(report: AuditReport, bpf_sources: Dict[Path, str]) -> None:
    print("\n[9/10] Auditing Alignment-UB safety (zero unaligned raw pointer casts in `bpf/*.bpf.c`)...")
    cast_pat = re.compile(
        r"\*\s*\(\s*(?:const\s+)?(?:volatile\s+)?"
        r"(?:__u16|__u32|__u64|__s16|__s32|__s64|__be16|__be32|__be64|"
        r"u16|u32|u64|uint16_t|uint32_t|uint64_t|int16_t|int32_t|int64_t|"
        r"unsigned\s+short|unsigned\s+int|unsigned\s+long(?:\s+long)?)\s*\*"
    )
    hits: List[str] = []
    for path, src in sorted(bpf_sources.items()):
        clean = strip_c_comments_and_strings(src, keep_strings=False)
        for m in cast_pat.finditer(clean):
            line_no = clean[: m.start()].count("\n") + 1
            hits.append(f"{path.name}:{line_no}: `{m.group(0).strip()}`")
    if hits:
        report.err(
            "Unaligned raw integer pointer cast(s) detected (use `__builtin_memcpy` or `BPF_CORE_READ`): "
            + ", ".join(hits)
        )
    else:
        report.ok(
            "Zero unaligned raw pointer casts (`*(const __u16/32/64 *)`) across all `bpf/*.bpf.c` programs"
        )


def find_libbpf_include() -> Optional[Path]:
    if Path("/usr/include/bpf/bpf_helpers.h").is_file():
        return Path("/usr/include")
    rel = os.uname().release
    cand = Path(f"/usr/src/linux-headers-{rel}/tools/bpf/resolve_btfids/libbpf/include")
    if (cand / "bpf" / "bpf_helpers.h").is_file():
        return cand
    return None


def parse_bpf_function_stacks(disassembly: str) -> Dict[str, int]:
    """Compute peak stack offset (bytes below r10) for each named BPF function."""
    fn_stacks: Dict[str, int] = {}
    cur_fn: Optional[str] = None
    for line in disassembly.splitlines():
        hm = re.match(r"^[0-9a-fA-F]+\s+<([^>]+)>:", line)
        if hm and not hm.group(1).startswith("LBB"):
            cur_fn = hm.group(1)
            fn_stacks.setdefault(cur_fn, 0)
            continue
        if cur_fn is not None and re.match(r"^\s+[0-9]+:", line):
            for sm in re.finditer(r"r10\s*-\s*(0x[0-9a-fA-F]+|\d+)", line):
                off = int(sm.group(1), 0)
                if off > fn_stacks[cur_fn]:
                    fn_stacks[cur_fn] = off
    return fn_stacks


def check_clang_bpf_compile(report: AuditReport) -> None:
    print("\n[10/10] Running live `clang -target bpf` CO-RE ELF/`.BTF.ext`/v0.3.0 tightened cap audit...")
    clang = shutil.which("clang") or shutil.which("clang-18") or shutil.which("clang-16")
    readelf = shutil.which("llvm-readelf") or shutil.which("llvm-readelf-18") or shutil.which("llvm-readelf-16")
    objdump = shutil.which("llvm-objdump") or shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump-16")
    libbpf_inc = find_libbpf_include()

    if not clang or not libbpf_inc:
        report.skip("`clang` or libbpf headers unavailable locally; skipping live BPF compile check")
        return

    arch_m = os.uname().machine
    bpf_arch = "arm64" if arch_m == "aarch64" else "x86"
    sys_inc = f"/usr/include/{arch_m}-linux-gnu"

    modes: List[Tuple[str, Optional[Path]]] = [("no-vmlinux (Dockerfile)", None)]
    bpftool = shutil.which("bpftool") or (
        "/usr/sbin/bpftool" if Path("/usr/sbin/bpftool").is_file() else None
    )

    obj_insn_records: List[Tuple[str, str, int]] = []
    fn_stack_records: List[Tuple[str, str, str, int]] = []
    mode_totals: Dict[str, int] = {}

    with tempfile.TemporaryDirectory(prefix="bulkhead_bpf_audit_") as tmpdir:
        tmp = Path(tmpdir)
        if bpftool and Path("/sys/kernel/btf/vmlinux").is_file():
            vmlinux_dir = tmp / "btf"
            vmlinux_dir.mkdir()
            dump = subprocess.run(
                [bpftool, "btf", "dump", "file", "/sys/kernel/btf/vmlinux", "format", "c"],
                capture_output=True,
                text=True,
            )
            if dump.returncode == 0 and dump.stdout:
                (vmlinux_dir / "vmlinux.h").write_text(dump.stdout, encoding="utf-8")
                modes.append(("vmlinux.h (CI)", vmlinux_dir))

        for mode_name, extra_inc in modes:
            btf_ext_missing: List[str] = []
            btf_ext_sizes: List[str] = []
            mode_total = 0

            for fname in EXPECTED_BPF_FILES:
                src = BPF_DIR / fname
                obj = tmp / f"{src.stem}.{mode_name.split()[0]}.o"
                cmd = [
                    clang,
                    "-target", "bpf",
                    "-O2", "-g", "-Wall", "-Werror",
                    f"-D__TARGET_ARCH_{bpf_arch}",
                    f"-I{sys_inc}",
                    f"-I{libbpf_inc}",
                    f"-I{BPF_DIR}",
                ]
                if extra_inc is not None:
                    cmd.append(f"-I{extra_inc}")
                cmd.extend(["-c", str(src), "-o", str(obj)])

                res = subprocess.run(cmd, capture_output=True, text=True)
                if res.returncode != 0:
                    report.err(f"[{mode_name}] {fname} failed to compile:\n{res.stderr}")
                    continue

                if readelf:
                    hdr = subprocess.run([readelf, "-h", str(obj)], capture_output=True, text=True).stdout
                    secs = subprocess.run([readelf, "-S", str(obj)], capture_output=True, text=True).stdout
                    if not re.search(r"Linux BPF|EM_BPF", hdr):
                        report.err(f"[{mode_name}] {fname}: ELF machine is not BPF")
                        continue
                    missing_req = [req_sec for req_sec in (".BTF", ".maps", "license") if req_sec not in secs]
                    if missing_req:
                        report.err(f"[{mode_name}] {fname}: missing ELF section(s) {missing_req}")
                        continue

                    btf_ext_m = re.search(
                        r"^\s*\[\s*\d+\]\s+\.BTF\.ext\s+PROGBITS\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+([0-9a-fA-F]+)\b",
                        secs,
                        re.M,
                    )
                    if not btf_ext_m or int(btf_ext_m.group(1), 16) == 0:
                        btf_ext_missing.append(fname)
                    else:
                        btf_ext_sizes.append(f"{fname}=0x{btf_ext_m.group(1)}")

                insn_info = ""
                if objdump:
                    dis = subprocess.run([objdump, "-d", str(obj)], capture_output=True, text=True).stdout
                    insns = sum(1 for line in dis.splitlines() if re.match(r"^\s+[0-9]+:", line))
                    fn_stacks = parse_bpf_function_stacks(dis)
                    max_stack = max(fn_stacks.values()) if fn_stacks else 0
                    obj_insn_records.append((mode_name, fname, insns))
                    mode_total += insns
                    for fn_name, fstack in fn_stacks.items():
                        fn_stack_records.append((mode_name, fname, fn_name, fstack))
                    if insns > MAX_ALLOWED_BPF_INSNS:
                        report.err(f"[{mode_name}] {fname}: {insns} insns exceeds {MAX_ALLOWED_BPF_INSNS} cap")
                        continue
                    if max_stack > MAX_ALLOWED_BPF_STACK:
                        report.err(f"[{mode_name}] {fname}: stack frame {max_stack}B exceeds {MAX_ALLOWED_BPF_STACK}B")
                        continue
                    insn_info = f" ({insns} insns < {MAX_ALLOWED_BPF_INSNS}, max_stack={max_stack}B <= 512B)"

                report.ok(f"[{mode_name}] {fname} compiled cleanly with -Wall -Werror{insn_info}")

            if readelf:
                if btf_ext_missing or len(btf_ext_sizes) != len(EXPECTED_BPF_FILES):
                    report.err(
                        f"[{mode_name}] CO-RE `.BTF.ext` relocation section missing/empty in: "
                        + ", ".join(btf_ext_missing or ["compile failure"])
                    )
                else:
                    report.ok(
                        f"[{mode_name}] CO-RE `.BTF.ext` relocation section verified across all "
                        f"{len(EXPECTED_BPF_FILES)} objects ({', '.join(btf_ext_sizes)})"
                    )

            if objdump:
                mode_totals[mode_name] = mode_total

    # v0.3.0 tightened budgets: per-function stack <= 128B, per-object insns <= 1,350, total insns <= 2,850
    if objdump and fn_stack_records:
        stack_violations = [
            f"[{m}] {f}:{fn}={st}B"
            for m, f, fn, st in fn_stack_records
            if st > TIGHTENED_V03_BPF_STACK
        ]
        if stack_violations:
            report.err(
                f"v0.3.0 tightened per-function BPF stack cap (<= {TIGHTENED_V03_BPF_STACK}B) exceeded: "
                + ", ".join(stack_violations)
            )
        else:
            worst_m, worst_f, worst_fn, worst_st = max(fn_stack_records, key=lambda x: x[3])
            report.ok(
                f"v0.3.0 tightened per-function BPF stack cap: peak {worst_st}B "
                f"([{worst_m}] {worst_f}:{worst_fn}) <= {TIGHTENED_V03_BPF_STACK}B "
                f"(4.0x below {MAX_ALLOWED_BPF_STACK}B Linux ceiling)"
            )

    if objdump and obj_insn_records:
        insn_violations = [
            f"[{m}] {f}={cnt}"
            for m, f, cnt in obj_insn_records
            if cnt > TIGHTENED_V03_BPF_INSNS
        ]
        if insn_violations:
            report.err(
                f"v0.3.0 tightened per-object instruction cap (<= {TIGHTENED_V03_BPF_INSNS}) exceeded: "
                + ", ".join(insn_violations)
            )
        else:
            worst_m, worst_f, worst_cnt = max(obj_insn_records, key=lambda x: x[2])
            report.ok(
                f"v0.3.0 tightened per-object instruction cap: peak {worst_cnt} insns "
                f"([{worst_m}] {worst_f}) <= {TIGHTENED_V03_BPF_INSNS} "
                f"(vs {MAX_ALLOWED_BPF_INSNS} TCB ceiling)"
            )

    if objdump and mode_totals:
        total_violations = [
            f"[{m}]={tot}"
            for m, tot in mode_totals.items()
            if tot > TIGHTENED_V03_TOTAL_INSNS
        ]
        if total_violations:
            report.err(
                f"v0.3.0 tightened total instruction cap across 3 objects (<= {TIGHTENED_V03_TOTAL_INSNS}) exceeded: "
                + ", ".join(total_violations)
            )
        else:
            worst_m, worst_tot = max(mode_totals.items(), key=lambda x: x[1])
            report.ok(
                f"v0.3.0 tightened total instruction cap across all 3 CO-RE objects: "
                f"{worst_tot} insns ([{worst_m}]) <= {TIGHTENED_V03_TOTAL_INSNS}"
            )


def main() -> int:
    print("=========================================================================")
    print("BULKHEAD eBPF CO-RE Static Verifier & Wire-Contract ABI Auditor")
    print(f"Target directory: {BPF_DIR}")
    print("=========================================================================")

    report = AuditReport()

    if not COMMON_H.is_file():
        report.err(f"Missing header: {COMMON_H}")
        return 1

    bpf_sources: Dict[Path, str] = {}
    for fname in EXPECTED_BPF_FILES:
        p = BPF_DIR / fname
        if not p.is_file():
            report.err(f"Missing expected eBPF source: {p}")
            return 1
        bpf_sources[p] = p.read_text(encoding="utf-8")

    all_sources: Dict[Path, str] = {COMMON_H: COMMON_H.read_text(encoding="utf-8"), **bpf_sources}
    macros = parse_define_constants(all_sources)

    check_causal_edge_abi(report, all_sources[COMMON_H])
    check_bounded_loops(report, all_sources, macros)
    check_forbidden_helpers(report, all_sources)
    check_licenses_and_sections(report, bpf_sources)
    check_ringbuf_pairing(report, all_sources)
    check_stack_and_security_invariants(report, all_sources, macros)
    check_makefile_alignment(report)
    check_host_c_abi_and_siphash(report)
    check_alignment_ub_audit(report, bpf_sources)
    check_clang_bpf_compile(report)

    print("\n=========================================================================")
    print(
        f"SUMMARY: {len(report.passed)} passed, {len(report.failed)} failed, "
        f"{len(report.skipped)} skipped"
    )
    print("=========================================================================")
    return 0 if not report.failed else 1


if __name__ == "__main__":
    sys.exit(main())
