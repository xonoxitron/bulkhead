# Airlock Min-Cut, Causal Wire ABI & Post-Disclosure `.bee` Shield Specification

This specification is the normative protocol reference for **BULKHEAD** (`bulkhead-protocol`, `bulkhead-mincut`, `bulkhead-kev`) and its wire interoperability with **IRONFORGE** and **CAPLOCK**.

---

## 1. Fixed 64-Byte `CausalEdge` Kernel ABI

Every kernel event pushed over the lock-free `BPF_MAP_TYPE_RINGBUF` uses an exact 64-byte, 8-byte-aligned C/Rust struct that maps 1:1 to bytes `0..16` of `X-Caplock-Lineage` (`bulkhead_protocol::CausalEdge` and `struct causal_edge` in `bpf/include/bulkhead_common.h`):

```rust
#[repr(C, align(8))]
pub struct CausalEdge {
    pub ts_ns: u64,            // Offset  0.. 8: Monotonic kernel ktime_ns
    pub cgroup_id: u64,        // Offset  8..16: Container/pod isolation anchor
    pub pid_tgid: u64,         // Offset 16..24: Subject task identifier
    pub parent_pid_tgid: u64,  // Offset 24..32: Causal parent (fork/clone/exec)
    pub obj_id: u64,           // Offset 32..40: sock_cookie | (dev<<32 | ino) | memfd_id
    pub lineage_epoch: u64,    // Offset 40..48: Bytes 0..8 of 16B X-Caplock-Lineage
    pub taint_c: u32,          // Offset 48..52: Bytes 8..12 Confidentiality bitmask (32 compartments)
    pub taint_i: u16,          // Offset 52..54: Bytes 12..14 Integrity lattice
    pub op_code: u8,           // Offset 54..55: FORK|EXEC|OPEN|MMAP_X|MEMFD|CONNECT|TLS|BPF|CANARY
    pub flags: u8,             // Offset 55..56: SHARED_DAEMON|ANON_EXEC|SOFT_FENCED|BACKPRESSURE
    pub lineage_flags: u16,    // Offset 56..58: Bytes 14..16 of 16B X-Caplock-Lineage (mac12<<4 | cap_bits)
    pub _reserved: [u8; 6],    // Offset 58..64: Explicit zero padding -> total size = 64 bytes
}
```

### Integrity Lattice (`taint_i`)

| Value | Label | Semantics |
|---|---|---|
| `0x0001` | `ROOT` | Out-of-band `IntentSeal/v1` / trusted root origin |
| `0x0002` | `SIGNED` | Verified `BuildTrustBundle/v1` internal workload |
| `0x0004` | `INT_DB` | Internal data store read |
| `0x0008` | `UNTRUSTED` | External ingress, web/email/issue/MCP untrusted content |
| `0x8000` | `TAINT_I_VIOLATION` | Confirmed policy/taint escalation flag (`TAINT_VIOLATION`) |

---

## 2. 16-Byte `X-Caplock-Lineage` (`LineageTaint/v1`)

Carried as fixed **32-character lowercase hex** (16 raw bytes, zero padding ambiguity for verifier-bounded eBPF parsing) in HTTP/gRPC/MCP header `X-Caplock-Lineage`, W3C `baggage: caplock-lineage=<32-hex>`, environment `CAPLOCK_LINEAGE=<32-hex>`, or local `/run/bulkhead/lineage.sock`:

```text
Byte Offset:  0       1       2       3       4       5       6       7
            ┌───────────────────────────────────────────────────────────────┐
            │              epoch_prefix (64-bit Big-Endian)                 │
            │   [TenantEpoch_Low16 | RootMandateHash_32 | BranchPrefix_16]  │
            └───────────────────────────────────────────────────────────────┘
Byte Offset:  8       9      10      11      12      13      14      15
            ┌───────────────────────────────┬───────────────┬───────────────┐
            │   taint_C (32-bit Bitmask)    │ taint_I (16b) │  flags (16b)  │
            │  32 Confidential Compartments │ 0x0001..0x8000│ b0: OOB_SEAL  │
            │  (PII, IAM, KMS, PROD_DB...)  │               │ b1: EBDP_OK   │
            │                               │               │ b2: SANDBOXED │
            │                               │               │ b3: CANARY_ON │
            │                               │               │ b4..15: MAC12 │
            └───────────────────────────────┴───────────────┴───────────────┘
```

- **Header Authentication:** `flags[b4..15]` contains a 12-bit truncated SipHash-2-4 tag keyed on the node-local SPIFFE session secret. Untrusted workloads cannot forge `taint_I = ROOT` or clear `taint_C` bits before `BULKHEAD` updates `BPF_MAP_TYPE_TASK_STORAGE`.

---

## 3. Bidirectional Control Plane Bridge (`KillSignal/v1` & `ContainmentTrigger/v1`)

### `BULKHEAD` → `CAPLOCK` (`KillSignal/v1`)
Delivered over `/run/caplock/control.sock` (+ mTLS gRPC) to trigger `<50 ms` global Sparse Epoch-Tree subtree revocation:

```json
{
  "schema": "killsignal/v1",
  "source_spiffe_id": "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07",
  "epoch_prefix": "0194b8f27c417e20",
  "spiffe_id": "spiffe://acme.prod/ns/agents/sa/issue-triage",
  "causal_cut_id": "0194b8f9-22a1-7c00-9102-8b3d1e4a5c6d",
  "trigger_reason": "AIRLOCK_MINCUT",
  "ocsf_sha256": "sha256:7f91e2...",
  "timestamp_ms": 1798234810412,
  "sig": "ed25519:base64url:..."
}
```

Allowed `trigger_reason` values: `AIRLOCK_MINCUT`, `JIT_LLM_EXEC`, `CHEAT_CANARY`, `ACTPLANE_TAINT_EXFIL`, `BACKPRESSURE_FLOOD`.

### `CAPLOCK` → `BULKHEAD` (`ContainmentTrigger/v1`)
Delivered over `/run/bulkhead/trigger.sock` (+ mTLS gRPC) to engage `<5 ms` Phase A soft-fencing and Phase B Dinic min-cut:

```json
{
  "schema": "containment_trigger/v1",
  "source_spiffe_id": "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07",
  "epoch_prefix": "0194b8f27c417e20",
  "spiffe_id": "spiffe://acme.prod/ns/agents/sa/issue-triage",
  "pid_or_sock_cookie": 482910442,
  "trigger_reason": "CHEAT_CANARY_HIT",
  "ocsf_sha256": "sha256:9b12c4...",
  "timestamp_ms": 1798234810105,
  "sig": "ed25519:base64url:..."
}
```

Allowed `trigger_reason` values: `CHEAT_CANARY_HIT`, `EBDP_SUBSTITUTION`, `MANIFEST_DRIFT`, `TAINT_VIOLATION`.

---

## 4. Collateral-Capped Airlock Dinic Min-Cut Formulation

Given the node-local bounded causal DAG $G = (V, E, w)$:
- $S \subseteq V$: triggered source vertices (compromised PIDs, tainted sockets, or triggered lineage roots).
- $T \subseteq V$: protected sink vertices (IMDS `169.254.169.254`, K8s service tokens, KMS, secret files, lateral admin subnets, external egress).
- $w(e) \in \mathbb{R}_{>0} \cup \{\infty\}$: availability cost of severing edge $e$, pre-seeded from `IRONFORGE`'s `BuildTrustBundle/v1` `bulkhead_handoff`.
- $E_{\text{shared-immutable}} \subseteq E$: edges belonging to multi-tenant shared daemons (`shared_daemon_profile.immutable_pools`), assigned $w(e) = \infty$.

`bulkhead-mincut` solves:

$$\min_{C \subseteq E} \sum_{e \in C} w(e) \quad \text{subject to}\quad S \not\leadsto_{G \setminus C} T,\quad \text{BlastRadius}(C) \le B_{\max},\quad C \cap E_{\text{shared-immutable}} = \emptyset$$

### Split-Isolation Fallback Invariant
Whenever any path $S \leadsto T$ requires cutting an edge in $E_{\text{shared-immutable}}$ OR $\text{BlastRadius}(C) > B_{\max}$ (default `1.0%` of healthy node streams):
1. `BULKHEAD` **refuses** to sever the shared daemon pool.
2. `BULKHEAD` executes **Shared-Daemon Split-Isolation**: resets *only* the offending per-stream `BPF_SOCK_OPS` socket cookie / L7 stream and immediately dispatches `KillSignal/v1` to `CAPLOCK` (`<50 ms` global tenant-epoch revocation).

---

## 5. Post-Disclosure `.bee` Shield OCI Contract (`application/vnd.bulkhead.bee.v1+tar`)

`.bee` shields are **strictly post-disclosure** (public CVE / CISA KEV only; zero-day broadcast is forbidden) and wire-compatible with `Shirudo` / TPM 2.0 sealed keyring conventions.

### Mandatory Admission Gates (All 4 Required)
1. **Public Advisory & TTL Lock:** Manifest must carry a valid public `cve_id` (plus `kev_catalog_entry` flag for CISA KEV advisories) and `ttl_days <= 14` (hard automatic expiration once `IRONFORGE` lands a permanent mutant-verified rebuild).
2. **Cryptographic Provenance:** Verified Sigstore DSSE / Ed25519 signature anchored in the host's sealed keyring.
3. **Authenticated-Cohort Shadow Replay:** Replayed locally against `10,000–50,000` recorded baseline requests strictly from **authenticated internal SPIFFE cohorts** (never raw unauthenticated internet ingress). Admission requires:
   - `benign_divergence_rate == 0.00%`
   - `delta_cpu_pct < 5.0%` (combined node CPU stays `<5%` SLA)
4. **Authenticated-Cohort `<10 ms` Local Watchdog:** Once active, monitors 5xx rate, p99 latency, and OOM pressure **exclusively across authenticated internal/canary cohorts** while excluding expected `.bee` security-denial codes from SLA counters—detaching locally in `<10 ms` on legitimate regression while neutralizing remote unauthenticated shield-off attacks.
