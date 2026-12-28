# BULKHEAD Architecture

**BULKHEAD** (*Watertight Compartments for Machine-Speed Execution*) is a single, verifier-safe Linux eBPF CO-RE + Rust user-space containment daemon designed to arrest sub-30-second autonomous intrusions, fileless JIT-LLM malware, and silent host persistence—with **zero Ring-0 kernel modules**, **zero runtime LLMs in any blocking fast path**, **`<5%` steady-state CPU**, and **`<150 MB` cgroup-capped RAM**.

---

## 1. Design Principles & Trusted Computing Base (TCB)

| Principle | Hard Engineering Invariant |
|---|---|
| **Tiny Deterministic TCB** | ~25K LoC audited Rust + static, loop-free eBPF CO-RE templates (`<4,096` verified instructions). Zero dynamically compiled or JIT-synthesized BPF bytecode in production. |
| **Zero Ring-0 SPOF** | Runs strictly through the Linux kernel eBPF verifier (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE`) with read-only rootfs. Zero out-of-tree `.ko` kernel drivers. |
| **Zero Runtime LLMs** | Every detection, causal graph update, Dinic min-cut solve, shadow-replay verification, and watchdog decision runs in deterministic Rust/eBPF (`<5 ms` fence, `~180 ms` cut, `0%` token cost). |
| **Zero Attacker-Controllable Outage Levers** | Hard collateral blast cap ($B_{\max}$), immutable shared-daemon pools ($w = \infty$), 70%-watermark per-cgroup ringbuf backpressure, and authenticated-cohort-only `.bee` watchdogs. |
| **Open Cross-Plane Composition** | Interoperates natively across the Unified 9-Pillar `xonoxitron` Cybersecurity Suite: **ASMIE**, **METAMORPH**, and **BOUNTY-REPORT-STUDIO** (strictly outside the zero-LLM defense TCB; local inference, authorized purple-team chains/Stage H detections, and disclosure dossiers), **BORESIGHT** (offline KEV catalogs & OCSF enrichment), **IRONFORGE** (`BuildTrustBundle/v1`, `ObservedEdgeV1`), **CAISSON** (signed `EnvoyWasm` `.bee` shields & `EuCraIncidentBundleV1` reproducers), **CAPLOCK** (16B `X-Caplock-Lineage`, `KillSignal/v1`, `ContainmentTrigger/v1`), and **SHEARWALL** (`bulkhead-hardening.toml` & `CAP_BPF`-preserving Conflict DAG). |

---

## 2. Node-Internal Data & Control Flow

```mermaid
flowchart TB
    subgraph Kernel["Linux 5.7+ Kernel Space (BTF + BPF LSM)"]
        U["AgentSight TLS/Runtime Uprobes\nOpenSSL · BoringSSL · GoTLS · Rustls\nParses 32-Hex X-Caplock-Lineage"]
        L["BPFence Stateful LSM + ActPlane Taint\nbprm · fork · file_open · mmap(PROT_EXEC)\nmemfd_create · socket_connect · bpf"]
        M["BPF Maps\nTASK_STORAGE · INODE_STORAGE\nSOCK_OPS · XDP · Soft-Fence Map"]
        R["Lock-Free BPF_MAP_TYPE_RINGBUF\n64B CausalEdge + 70% Cgroup Backpressure"]
        U --> M
        U --> R
        L --> R
        M -.->|"O(1) Lookup / EACCES"| L
    end

    subgraph Daemon["bulkheadd (Rust, seccomp-jailed, cgroup v2 <150MB RSS)"]
        G["bulkhead-graph\nBounded <=80MB Arena DAG\nAncestor-Pinned Roots\n60-80% OCSF Compressor"]
        S["bulkhead-sniffer\n3-Signal Host JIT-LLM Sniffer\nPassive 200-LoC CHeaT Canaries"]
        C["bulkhead-mincut\nPhase A: <5ms Soft-Fence\nPhase B: ~180ms Dinic Min-Cut\nShared-Daemon Split-Isolation"]
        F["bulkhead-forensics\nPhase C: Atomic Pre-Prune\nCoW + memfd + Persistence Diff\n<24h EU CRA Evidence Bundle"]
        K["bulkhead-kev\nRead-Only Live RAM-KEV Profiler\nOpt-In Post-Disclosure .bee Loader\nAuth-Cohort Shadow + <10ms Watchdog"]

        R -->|"mmap zero-copy"| G
        G --> S
        S -->|"Trigger"| C
        G --> C
        G --> K
        C -->|"BPF Map Updates"| M
        C -->|"Pre-Prune Hook"| F
        K -->|"Sigstore + TPM 2.0 Verified"| M
    end

    subgraph Mesh["Peer Planes & Telemetry"]
        BS["BORESIGHT\nOffline KEV Catalog & OCSF Enrich"]
        IF["IRONFORGE\nBuildTrustBundle/v1"]
        CS["CAISSON\nSigned EnvoyWasm .bee Capsules"]
        CL["CAPLOCK\nKillSignal/v1 · ContainmentTrigger/v1"]
        SIEM["SIEM / OTel / DFIR Vault"]
    end

    BS -->|"KevCatalog JSON"| K
    IF -->|"expected_service_edges + shared_daemon_profile"| G
    IF -->|"kev_symbol_map + elf_build_ids"| K
    CS -->|"EnvoyWasm .bee (ttl<=14d)"| K
    CL -->|"ContainmentTrigger/v1 (/run/bulkhead/trigger.sock)"| C
    C -->|"KillSignal/v1 (/run/caplock/control.sock)"| CL
    G -->|"Signed OCSF CausalSubgraph"| SIEM
    F -->|"OCSF ObservedEdge + Reproducer"| IF
    F -->|"Signed EuCraIncidentBundleV1"| CS
```

### 2.1 Unified 9-Pillar `xonoxitron` Cybersecurity Suite

See the [9-Pillar Dream Team Synergy Playbooks](https://github.com/xonoxitron/shearwall/blob/main/docs/DREAM_TEAM_PLAYBOOKS.md) for 6 ready-to-run cross-repo architectures combining all 9 pillars or focused subsets:

```mermaid
flowchart TB
    subgraph AI_OFF["Local AI Substrate, Offline Intel, Authorized Offense & Disclosure (Outside Zero-LLM Defense TCB)"]
        AS["⚡ ASMIE (v0.5.0, MIT) - Bare-Metal Assembly/C99 LLM Inference Engine (2.9 KB MCU to 671B MoE)"]
        BS["🎯 BORESIGHT (v0.6.0, MIT) - Offline Threat Intel, Int8 Vector Search & SARIF/SBOM/OCSF Enricher"]
        MM["💀 METAMORPH (v3.2.0, Apache-2.0) - Autonomous Zero-Day Research & PoV Factory"]
        BRS["🛡️ BOUNTY-REPORT-STUDIO (v1.3.0, MIT) - Zero-Dep Offline Bug Bounty & Disclosure Workbench"]
    end

    subgraph BUILD["Pre-Deploy & Out-of-Band Defense Synthesis (0% Runtime Tax, 0 Runtime LLMs)"]
        IF["🔥 IRONFORGE (v0.4.0, Apache-2.0) - TR39/MCP context.lock, Datalog SBM/v1 & ProofLock Foundry"]
        CS["🏗️ CAISSON (v0.1.1, Apache-2.0) - Watertight LangSec Parser & Wasm Sandbox Foundry (.bee & C7 WASI)"]
    end

    subgraph RUNTIME["Deterministic Runtime Defense & Hardening Planes (0 Runtime LLMs, 0 Ring-0 Kmods)"]
        CL["🔐 CAPLOCK (v0.4.0, Apache-2.0) - Cross-OS L7 Biscuit Proxy, FIDES Taint & Keyless LLM/MCP Broker"]
        BH["⚓ BULKHEAD (v0.4.0, Apache-2.0) - Linux eBPF CO-RE Flight Recorder, Dinic Min-Cut & RAM-KEV"]
        SW["🧱 SHEARWALL (v0.1.0, Apache-2.0) - Silicon-to-Supercluster Dynamic Hardening, Probe & 55-Reg Oracle"]
    end

    OP["Out-of-Band Human Quorum (FIDO2 / RFC 9591 FROST 2-of-3 IntentSeal/v1)"]

    AS -->|"Native Submodule & Air-Gapped Sidecar (:11434)"| BS
    AS -->|"Air-Gapped Local Sidecar (:11434)"| MM
    BS <-->|"xonoxitron.metamorph.prior-art.v1"| MM
    BS -->|"KEV-Enriched SARIF 2.1.0"| BRS
    MM -->|"OASIS SARIF 2.1.0 Findings"| IF
    MM -->|"Untrusted PoV Seed (xonoxitron.caisson.pov-seed.v1)"| CS
    BS -->|"Curated CTI Packs & SARIF/SBOM Enrich"| IF
    BS -->|"CVE/KEV & Bypass PoV Seeds"| CS
    BS -->|"Offline KEV Catalog & OCSF Enrich"| BH
    SW -->|"SARIF 2.1.0 Posture Findings"| BS

    OP -->|"IntentSeal/v1 (NO_AI_AUTHORED_SPECS)"| IF
    OP -->|"IntentSeal/v1 (FROST 2-of-3 Quorum)"| CS
    OP -->|"IntentSeal/v1 (Hop-0 Mandate & Policy)"| CL
    OP -->|"IntentSeal/v1 (Silicon eFuse / SL5 Locks)"| SW

    SW -->|"ironforge.toml / caplock.toml / bulkhead-hardening.toml"| IF
    SW -->|"Starter LangSec .csn Guards"| CS
    SW -->|"caplock.toml & T4 Landlock Profiles"| CL
    SW -->|"eBPF-Safe KSPP & CAP_BPF Scoping"| BH
    CS -->|"SBM/v1 + FormalCertificateV1 + CycloneDX 1.6"| IF
    IF -->|"BuildTrustBundle/v1 (Pinned MCP & C7 WASI Roots)"| CL
    IF -->|"BuildTrustBundle/v1 (ELF Build-IDs, Edges, KEV Map)"| BH
    CS -->|"Signed C7 Zero-Import WASI Declassifiers"| CL
    CS -->|"Signed EnvoyWasm .bee Capsules (ttl<=14d)"| BH
    CL <-->|"16B X-Caplock-Lineage / KillSignal/v1 / ContainmentTrigger/v1"| BH
    BH -->|"OCSF ObservedEdgeV1 & EuCraIncidentBundleV1"| IF
    BH -->|"Signed EuCraIncidentBundleV1 + Reproducer"| CS
```

---

## 3. Subsystem Breakdown (8 Rust Crates + Static BPF Plane)

### 3.1 Static eBPF CO-RE Kernel Plane (`bpf/`)
- **`AgentSight` TLS/Runtime Uprobes (`894` insns, `48B` stack):** Non-invasively observes OpenSSL, BoringSSL, GoTLS, and Rustls buffers at `<3%` CPU to correlate L7 agent telemetry and parse the 32-char lowercase hex `X-Caplock-Lineage` header (`LineageTaint/v1`), stamping `BPF_MAP_TYPE_TASK_STORAGE` after verifying the 12-bit SipHash-2-4 tag.
- **`BPFence` Stateful LSM & `ActPlane` Taint (`962` / `885` insns, `48B` peak stack):** Attaches static loop-free LSM hooks (`bprm_check_security`, `task_alloc`, `file_open`, `mmap_file`, `socket_connect`, `bpf`) to propagate `(C, I)` taint across forks, pipes, and per-task CoW overlays, enforce `<5 ms` soft-fencing (`EACCES`/`EPERM`), defend IPv4 (`169.254.169.254`), IPv4-mapped IPv6 (`::ffff:169.254.169.254`), and native IPv6 AWS IMDS (`fd00:ec2::254`), track ringbuf/backpressure drops via per-CPU `bulkhead_ringbuf_stats`, and apply deterministic per-cgroup pacing when `BPF_MAP_TYPE_RINGBUF` fill exceeds **70%** (zero silent event drops).
- **Kernel Compatibility & Fallback:** Primary enforcement targets Linux `5.7+` with `CONFIG_BPF_LSM=y` and BTF CO-RE (verified via `46/46` `bpf/verifier_audit.py` checks across `no-vmlinux` & `vmlinux.h` builds, including `.BTF.ext` relocation audits). Controlled via `--ebpf-mode auto|strict|userspace` (`strict` fails closed on missing kernel prerequisites; `auto` degrades cleanly to userspace `/proc` + UDS).

### 3.2 `bulkhead-protocol` — Canonical Open Wire Contracts
Defines zero-copy and canonical JSON types shared across the Unified 9-Pillar suite:
- Fixed **64-byte `#[repr(C, align(8))] CausalEdge`** mapping 1:1 to kernel ringbuf output and `X-Caplock-Lineage` bytes `0..13`.
- **16-byte `X-Caplock-Lineage` (`LineageTaint/v1`)** parser/serializer with SipHash-2-4 `MAC12` tag validation (`flags[b4..15]`).
- **`KillSignal/v1`** (`BULKHEAD` → `CAPLOCK` over `/run/caplock/control.sock` + mTLS gRPC, `<50 ms` global subtree revocation).
- **`ContainmentTrigger/v1`** (`CAPLOCK` → `BULKHEAD` over `/run/bulkhead/trigger.sock`, `<5 ms` soft-fence trigger).
- **`BuildTrustBundle/v1`** `bulkhead_handoff` parser (`elf_build_ids`, `shared_daemon_profile`, `expected_service_edges`, `kev_symbol_map`).
- **OCSF `CausalSubgraph` / `ObservedEdge`** and **`.bee` OCI shield manifest** (`application/vnd.bulkhead.bee.v1+tar`, `ttl_days <= 14`).

### 3.3 `bulkhead-graph` — Dense Slot-Arena Causal Provenance DAG & Flat-Hash SIEM Compressor
- Maintains a dense 1-based slot-arena causal graph (`Vec<Option<_>>` + free-list reuse, `3.55M edges/s` ingest) strictly bounded to **`<= 80 MB`** RAM.
- Implements **Ancestor-Pinning**: untrusted ingress roots and tainted lineage epochs remain pinned for the full lifetime of every descendant PID, file descriptor, socket, or `memfd`, preventing sliding-window eviction blinding.
- Compresses 10,000+ raw syscall/socket edges via a collision-safe flat `u64`-hash `SiemCompressor` (`10.12M events/s`) into compact, Sigstore/Ed25519-signed **OCSF `CausalSubgraph`** records (delivering **60%–80%+** SIEM ingestion cost savings) and computes live SIEM savings telemetry.

### 3.4 `bulkhead-sniffer` — 3-Signal Host JIT-LLM Sniffer & Passive `CHeaT` Canaries
- Detects wild fileless JIT-LLM malware (`HONESTCUE`, `PROMPTSTEAL`, `PROMPTFLUX`) and linked local model implants via a **3-signal behavioral invariant** that survives CDN proxies, process injection, and statically linked `llama.cpp`:
  1. Non-allowlisted LLM TLS/loopback egress **OR** multi-hundred-MB weight-blob `mmap` / `ptrace` / `process_vm_writev`;
  2. Anonymous executable creation (`memfd_create` + `PROT_EXEC`) **OR** dynamic compiler/interpreter spawn (`python -c`, `CSharpCodeProvider`, JIT shellcode);
  3. Sensitive boundary touch (credential stores, IMDS, mass file traversal, or novel egress).
- Embeds a **~200-LoC passive `CHeaT` host canary sensor** (zero fake state, zero benign workflow mutation) that fires instant containment on unauthorized canary reads.

### 3.5 `bulkhead-mincut` — Collateral-Capped Sub-200ms Airlock Containment
- **Phase A (`<5 ms`):** Immediate `TASK_STORAGE` / `SOCK_OPS` soft-fence blocking sensitive egress and exec on triggered lineages.
- **Phase B (`~180 ms` p50 / `550 ms` p90):** Deterministic Dinic max-flow / min-cut over $G = (V, E, w)$ separating triggered sources $S$ from protected sinks $T$ (IMDS `169.254.169.254`, K8s service tokens, KMS, secrets, lateral subnets):
  $$\min_{C \subseteq E} \sum_{e \in C} w(e) \quad \text{s.t.}\quad S \not\leadsto_{G \setminus C} T,\quad \text{BlastRadius}(C) \le B_{\max},\quad C \cap E_{\text{shared-immutable}} = \emptyset$$
- **Shared-Daemon Split-Isolation:** Multi-tenant servers (NGINX, Envoy, JVM, Node.js, Redis, Postgres) declared in `shared_daemon_profile` carry $w(e) = \infty$ on shared ingress/DB pools. If a cut touches a shared daemon or exceeds $B_{\max}$ (default `1%` of healthy node streams), `bulkhead-mincut` resets *only* the offending `BPF_SOCK_OPS`/L7 stream and dispatches `<50 ms` `KillSignal/v1` to `CAPLOCK`.

### 3.6 `bulkhead-forensics` — Atomic Pre-Prune Persistence Forensics, Timeline & Bundle Diff
- Runs **synchronously prior to container reaping / process termination** to close ephemeral `<60s` container blind spots and `SecRespond`'s `0/23` silent-persistence gap:
  - Captures overlayfs CoW upperdir diffs, anonymous `memfd` & `PROT_EXEC` memory regions, and `/proc/<pid>/maps`.
  - Diffs host persistence surfaces (`cron`, `systemd` unit/drop-in dirs, `/etc/ld.so.preload`, SSH authorized keys, loaded BPF progs/links).
  - Packages signed OCSF + `<24h` **EU CRA (Reg. 2024/2847)** evidence bundles, reconstructs chronological timelines + injection-safe Mermaid blast-radius diagrams (`bulkhead forensics timeline`), computes deterministic bundle diffs (`bulkhead forensics diff`), and emits sanitized `ObservedEdge` / reproducer artifacts back to `IRONFORGE`.

### 3.7 `bulkhead-kev` — Selective-Read Live RAM-KEV Profiler, Host Drift & Opt-In `.bee` Loader
- **Selective-Read RAM-KEV Reachability, `BORESIGHT` KEV Catalog Interop & Drift:** Uses a pure safe Rust (`#![forbid(unsafe_code)]`) bounded `Seek+Read` ELF64/32 parser (`98.4%` disk I/O reduction, supporting binaries up to `2 GiB`), parallel zero-alloc byte `/proc/<pid>/maps` scanning, atomic BLAKE3-verified `--cache-file` persistence, optional `BORESIGHT` `KevCatalog` provenance (`schema` / `source_engine`), and `--save-baseline` / `--diff` host library drift detection (`NT_GNU_BUILD_ID`, `DT_NEEDED`, `(deleted)` & `/memfd:` execs) to prove live RAM reachability and eliminate **80%–100%** of static CVE noise.
- **Opt-In Post-Disclosure `.bee` Shield Loader (Static eBPF Templates + `CAISSON` `EnvoyWasm`):** Loads signed OCI shields (`application/vnd.bulkhead.bee.v1+tar`, strictly public CVE/KEV, `ttl_days <= 14`) while keeping RT-10 static-template-only eBPF admission 100% fail-closed by default (unconditionally rejecting raw `\x7fELF` / `\x00asm` on kernel backends). When explicitly opted in (`allow_verified_envoy_wasm = true` / `bulkhead shield verify --capsule <PATH> --allow-envoy-wasm`), verifies exact 2-entry regular-file `CAISSON` `EnvoyWasm` `.bee` tarballs (`manifest.json` + `shield.wasm`) through a pure-Rust zero-dependency Wasm MVP pre-admission validator (`\x00asm\x01\x00\x00\x00`, `<= 64 KiB`, zero `wasi_snapshot_preview1`/arbitrary host imports, allowlisted `env.proxy_*`/`env.memory` only, `<= 16` pages linear memory, no `start` section, no exception-handling `tag` section `id=13`). Admitted shields always begin in `Shadow` mode and still require:
  1. Cryptographic signature (`verify_strict` over `b"bulkhead.bee.manifest/v1\0" || JCS(manifest)`) & BLAKE3 artifact commitment;
  2. **Authenticated-Cohort Shadow Replay** (`10k–50k` baseline requests from authenticated internal SPIFFE cohorts requiring `0.00%` benign divergence and `<5%` CPU);
  3. Continuous supervision by an **Authenticated-Cohort-Aware `<10 ms` Local Watchdog** that excludes expected `.bee` security-denial codes from SLA counters so unauthenticated attackers cannot remotely trip shields off.

### 3.8 `bulkhead-daemon` (`bulkheadd`) & `bulkhead-cli` (`bulkhead`)
- `bulkheadd` coordinates ringbuf polling, shared Linux eBPF pre-flight enforcement (`--ebpf-mode auto|strict|userspace`), Unix domain sockets (`/run/bulkhead/trigger.sock`, `/run/caplock/control.sock`), bounded containment event streaming, cgroup v2 resource self-monitoring, and a hardened zero-dependency HTTP/1.1 observability server (`--metrics-addr 127.0.0.1:9464`) exposing 12 Prometheus `/metrics` families, `/healthz`, `/readyz` (plus per-subsystem `/readyz?detail=1`), and bounded `/events` (`?limit=64&since_seq=0&format=ndjson`).
- `bulkhead` provides the `<5-minute` operator CLI (`watch`, `ram-kev`, `mincut-sim`, `forensics-snap`, `forensics-verify`, `forensics timeline|diff`, `shield`, `serve`, `demo`, `bench`, `doctor`) with global `--json` mode for zero-disruption observation, shadow simulation, 10k-node hot-path benchmarking, non-root eBPF pre-flight diagnostics, and live UDS serving.

---

## 4. Combined Resource & Latency Budget

| Subsystem | Mechanism | Latency Budget | Steady-State CPU | Memory Budget |
|---|---|---|---|---|
| Kernel Sensing (`AgentSight` + `BPFence` + `ActPlane`) | Static TLS uprobes + LSM + 64B RingBuf | `0.4–1.8 µs` / call | `2.2%–2.9%` + `1.2%–1.8%` | Kernel maps: `<= 16 MB` |
| DAG Ingestion, JIT Sniffer & OCSF Compression | Lock-free RingBuf + arena DAG | `< 1 ms` lag | `0.4%–0.6%` | `<= 80 MB` arena |
| Phase A Soft-Fence / Phase B Dinic Min-Cut | `TASK_STORAGE`/`SOCK_OPS` + Dinic max-flow | `< 5 ms` / `~180 ms` p50 (`550 ms` p90) | Burst `< 1` core / `100 ms` | `<= 16 MB` scratch |
| Bidirectional `KillSignal/v1` Bridge | `/run/caplock/control.sock` + mTLS gRPC | `< 50 ms` global revoke | Negligible | `<= 4 MB` |
| Phase C Atomic Pre-Prune Forensics | CoW overlayfs + `memfd` + persistence diff | `200–800 ms` pre-reap | `ionice` capped | `<= 20 MB` staging |
| Opt-In `.bee` Shield + Auth-Cohort Watchdog | Signed eBPF LSM/XDP or Envoy-Wasm | `< 2 µs` check / `< 10 ms` detach | `+0.3%–0.8%` (`< 5%` gate) | `<= 14 MB` shadow ring |
| **TOTAL NODE FOOTPRINT** | **Single Verifier-Safe Daemon (`bulkheadd`)** | **`< 5 ms` fence / `~180 ms` cut** | **`3.9%–4.8%` (`< 5%` SLA)** | **`< 150 MB` RSS** |
