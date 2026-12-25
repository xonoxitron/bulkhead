<p align="center">
  <img src="docs/assets/logo.svg" alt="BULKHEAD — eBPF Causal Flight Recorder &amp; Sub-200ms Min-Cut Containment" width="100%"/>
</p>

<p align="center">
  <a href="https://github.com/xonoxitron/bulkhead/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/bulkhead/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI&labelColor=0E1116" alt="CI Status"/></a>
  <a href="https://github.com/xonoxitron/bulkhead/actions/workflows/ebpf-verify.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/bulkhead/ebpf-verify.yml?branch=main&style=flat-square&logo=linux&logoColor=white&label=eBPF%20CO-RE&labelColor=0E1116" alt="eBPF CO-RE Verify"/></a>
  <a href="https://github.com/xonoxitron/bulkhead/releases/tag/v0.1.0"><img src="https://img.shields.io/badge/Version-v0.1.0-FFB300?style=flat-square&labelColor=0E1116" alt="Version v0.1.0"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-FFB300?style=flat-square&labelColor=0E1116" alt="Apache-2.0 License"/></a>
  <a href="ARCHITECTURE.md"><img src="https://img.shields.io/badge/Ring--0%20SPOF-Zero%20Kernel%20Modules-FFB300?style=flat-square&labelColor=0E1116" alt="Zero Ring-0 SPOF"/></a>
  <a href="docs/protocols/AIRLOCK_MINCUT_AND_BEE.md"><img src="https://img.shields.io/badge/Containment-Sub--200ms%20Dinic%20Min--Cut-FF3D00?style=flat-square&labelColor=0E1116" alt="Sub-200ms Min-Cut"/></a>
  <a href="THREAT_MODEL.md"><img src="https://img.shields.io/badge/Runtime%20LLMs-0%25%20In%20Fast%20Path-FFB300?style=flat-square&labelColor=0E1116" alt="Zero Runtime LLMs"/></a>
</p>

<p align="center">
  <strong>Watertight Compartments for Machine-Speed Execution.</strong><br/>
  Single verifier-safe Linux eBPF CO-RE + Rust host containment daemon (<code>&lt;5%</code> CPU · <code>&lt;150 MB</code> RAM · zero proprietary kernel modules · zero runtime LLMs).
</p>

---

## Why BULKHEAD?

Autonomous intrusion velocity has outrun legacy EDR agents, per-GB SIEM pipelines, and human response SLAs:

- **27-second** fastest breakouts (**29m** average) with **82%** malware-free living-off-the-land intrusions.
- **Fileless JIT-LLM malware** (`HONESTCUE`, `PROMPTSTEAL`, `PROMPTFLUX`) evading static AV and ML classifiers.
- **0 of 23** frontier LLMs achieving complete end-to-end post-compromise remediation due to silent disk/memory persistence (`SecRespond`).
- **12.0% FPR** probabilistic alert pipelines that cause production self-DoS when wired directly to host quarantine.
- **Ring-0 kernel driver stigma** following the July 2024 8.5M-host outage, alongside **$2–$6/GB/day** SIEM overages.

**BULKHEAD** replaces noisy per-syscall log shipping and brittle full-host quarantines with deterministic watertight compartments:

1. **Causal Flight Recorder & Cross-Layer Taint:** Fixed **64-byte `CausalEdge`** lock-free `BPF_MAP_TYPE_RINGBUF` telemetry combining TLS↔eBPF uprobes, static `BPFence` LSM hooks, 16-byte `X-Caplock-Lineage` kernel taint propagation, 70%-watermark per-cgroup backpressure, and a **3-signal behavioral Host JIT-LLM Sniffer**.
2. **Collateral-Capped Sub-200ms Surgical Min-Cut (`Airlock`):** `<5 ms` soft-fence followed by sub-millisecond deterministic Dinic max-flow / min-cut bounded by hard blast-radius cap $B_{\max}$ and **Shared-Daemon Split-Isolation** (preserving immutable multi-tenant pools like NGINX/Envoy/Postgres while firing `<50 ms` `KillSignal/v1` epoch revocations).
3. **Atomic Pre-Prune Persistence Forensics:** Captures overlayfs CoW diffs, `memfd`/`PROT_EXEC` anonymous code regions, and `cron`/`systemd`/`ld.so.preload`/BPF persistence artifacts *before* terminating or reaping ephemeral `<60s` containers.
4. **Live RAM-KEV Reachability & Post-Disclosure `.bee` Shielding:** Proves live ELF/symbol reachability of running workloads (cutting static CVE triage noise **80%–100%**) and supports opt-in, **strictly post-disclosure (public CVE/KEV, `ttl_days <= 14`)** `.bee` OCI shields gated by authenticated-cohort shadow replay (`0.00%` benign divergence) and an authenticated-cohort `<10 ms` local watchdog.
5. **Day-1 Self-Funding SIEM Compression:** Distills raw host telemetry into signed OCSF `CausalSubgraph` records, cutting per-GB SIEM ingestion volume **60%–80%+** and exporting `<24h` **EU CRA (`EU-2024-2847`)** signed evidence bundles.

---

## Verified Measured Benchmarks & Live Showcase

Measured natively on Linux `6.8.0` (`rustc 1.96`, `--release` profile, **212/212** workspace tests passing with 0 clippy & 0 rustdoc warnings + **35/35** eBPF CO-RE verifier audit checks):

| Capability / Benchmark | Target SLA | Measured Result (`--release`) |
|---|---|---|
| **Workspace Test Suite (8 crates)** | 100% pass, 0 warnings | **212 / 212 passed**, `0` clippy & `0` rustdoc warnings (`#![forbid(unsafe_code)]`) |
| **eBPF CO-RE Verifier Audit (`bpf/`)** | `<4,096` insns, `<=512B` stack | **35 / 35 passed** (`948` / `1,271` / `1,012` insns; `<=216B` stack) |
| **Stage 1 Soft-Fence (27s Breakout, 99 nodes / 81 edges)** | `<5,000 µs` (`<5 ms`) | **`7–8 µs`** (Envoy shared daemon PID 500 spared) |
| **Stage 2 Airlock Dinic Min-Cut (27s Breakout)** | `<180,000 µs` (`<180 ms`) | **`68–84 µs`** (**`0` leaks**, **`100.0%`** healthy preserved vs **`8.2%`** quarantine = **`+91.8pp`**) |
| **SIEM Causal Compression (`watch --replay` / `demo`)** | `60%–80%` reduction | **`75.4%`** on 329-edge fixture (`329 -> 81`) · **`98.7%`** on 1,008-edge demo stream (`1,008 -> 13`) |
| **Live `/proc/self` RAM-KEV ELF Audit (`goblin`)** | `80%–90%` noise cut | **5 live ELFs parsed** (`NT_GNU_BUILD_ID`, `DT_NEEDED`, `.dynsym`) · **`100.0%`** noise cut (`0` reachable / `1` unused / `9` unmapped) |
| **`.bee` Dual-Oracle Shadow Gate + RT-5 Watchdog** | `0.00%` div · `<10 ms` detach | **10,000 auth samples @ `0.00%` div** · **10,000 unauth flood 500s -> ARMED** · **`<1 ms` (`0 µs`)** auth-regression detach |
| **Full 7-Layer `bulkhead demo` End-to-End** | Sub-second live proof | **`74 ms`** total wall-clock across all 7 cryptographic + containment layers |

### Live Output Excerpt (`bulkhead demo`)

```text
╔══════════════════════════════════════════════════════════════════════════════╗
║  ⚓ BULKHEAD  v0.1.0  · WATERTIGHT COMPARTMENTS FOR MACHINE-SPEED EXECUTION
║  27-SECOND CYBERPANDEMIC BREAKOUT REPLAY · FULL 6-CRATE LIVE EXECUTION
╚══════════════════════════════════════════════════════════════════════════════╝

[PHASE 1 / 7] IRONFORGE BuildTrustBundle/v1 · DSSE v1.0 Cryptographic Handoff
  Workload Subject           oci://registry.acme/payments-api:v4.12.0
  DSSE v1.0 PAE Signature    [VERIFIED] Ed25519 verify_strict
  Expected Service Edges     41 allowlisted baseline profiles
  Immutable Shared Pools     tcp://postgres-ledger:5432, tcp://redis:6379 (w = ∞ protected)

[PHASE 2 / 7] 16B X-Caplock-Lineage SipHash-2-4 · 70% RingBuf Backpressure
  X-Caplock-Lineage (32h)    0194b8f27c417e200000000b0009b74b
  SipHash-2-4 MAC12          [AUTH] 0xb74 · Forged taint clear REJECTED (InvalidMac)
  70% Backpressure Gate      Ringbuf @ 78% -> 20 noisy OPENs paced · MEMFD ancestor PINNED

[PHASE 3 / 7] HONESTCUE 3-Signal JIT-LLM Sniffer · CHeaT Canary · SecRespond Persistence
  JIT-LLM Exec Chain         [CRITICAL] Critical (99.00% confidence) · raw-IP SNI bypass + 40ms SSE -> memfd:jit_exfil
  Passive CHeaT Canary       [TRIPPED] 100% conf / 0% FPR trip (cheat-aws-decoy-01)
  SecRespond Persistence     5/5 silent vectors caught pre-reap: /etc/cron.d/syshealth, /etc/ld.so.preload, ...

[PHASE 4 / 7] Airlock Sub-ms Dinic Min-Cut · Shared-Daemon Split-Isolation · KillSignal/v1
  Enterprise Causal DAG      99 nodes · 81 edges (28 services + Envoy/Postgres w=∞ pool + 27s breakout)
  Stage 1 Soft-Fence         8 µs (SLA < 5,000 µs) · Envoy PID 500 SPARED
  Stage 2 Dinic Min-Cut      84 µs (SLA < 180,000 µs) · 0 leaks remaining · 1 split-isolated

  STRATEGY                    HEALTHY %        AVAILABILITY BAR    LEAKS   SHARED KILLED
  ⚓ Airlock Split-Isolation      100.0%  ████████████████████        0               0
  Naive Process-Kill (EDR)        98.6%  ████████████████████        0               1
  Naive Host Quarantine            8.2%  ██░░░░░░░░░░░░░░░░░░        0              39

[PHASE 7 / 7] Atomic Pre-Prune EU CRA <24h Signed Forensic Bundle (Reg. 2024/2847)
  Cryptographic Audit        [VERIFIED] 11 entries · 17417 bytes .tar.gz · EU-2024-2847 <24h SLA MET

⚓ ALL 7 BULKHEAD CONTAINMENT LAYERS VERIFIED LIVE IN 74 ms · 0 LEAKS · 100.0% HEALTHY TENANTS PRESERVED
```

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph KP["Linux 5.7+ Kernel Plane (Static Audited eBPF CO-RE Templates · Zero Ring-0 Modules)"]
        UP["AgentSight TLS/Runtime Uprobes\n(OpenSSL · GoTLS · Rustls · 16B X-Caplock-Lineage)"]
        LSM["BPFence Stateful LSM + ActPlane Taint\n(fork · bprm · file_open · mmap PROT_EXEC · memfd · connect · bpf)"]
        RB["BPF_MAP_TYPE_RINGBUF\n(64B CausalEdge · 70% Watermark Per-Cgroup Backpressure)"]
        MAPS["Enforcement & Taint Maps\n(TASK_STORAGE · INODE_STORAGE · SOCK_OPS · XDP · Soft-Fence)"]
        UP --> RB
        LSM --> RB
        MAPS -.-> LSM
    end

    subgraph US["Node-Local Rust Daemon: bulkheadd (Cgroup-Capped <150MB RAM · <5% CPU · 0% LLM)"]
        DAG["bulkhead-graph\nBounded Arena DAG · Ancestor-Pinned Roots · OCSF Compressor"]
        SNIFF["bulkhead-sniffer\n3-Signal Host JIT-LLM Sniffer · Passive 200-LoC CHeaT Canaries"]
        MC["bulkhead-mincut\nCollateral-Capped Dinic Min-Cut (<5ms Fence · ~180ms Cut · Split-Isolation)"]
        FOR["bulkhead-forensics\nAtomic Pre-Prune CoW · memfd · Persistence Diff · EU CRA Bundle"]
        KEV["bulkhead-kev\nLive ELF/Proc RAM-KEV Profiler · Post-Disclosure .bee Shadow Gate"]

        RB --> DAG
        DAG --> SNIFF
        SNIFF --> MC
        DAG --> MC
        DAG --> KEV
        MC -->|"Soft-Fence & Cut Rules"| MAPS
        MC -->|"Pre-Prune Capture"| FOR
        KEV -->|"Sigstore + Auth-Cohort Verified .bee"| MAPS
    end

    subgraph EXT["Peer Control Planes (Apache-2.0 Open Wire Protocols)"]
        IF["IRONFORGE\nBuildTrustBundle/v1 (Expected Edges · Shared-Daemon Profile · Symbol Map)"]
        CL["CAPLOCK\n16B X-Caplock-Lineage · KillSignal/v1 (<50ms) · ContainmentTrigger/v1"]
        SIEM["SIEM / OTel / DFIR Vault\n(60-80% Compressed OCSF CausalSubgraphs)"]
    end

    IF -->|"BuildTrustBundle/v1"| DAG
    IF -->|"kev_symbol_map"| KEV
    CL -->|"16B X-Caplock-Lineage"| UP
    CL -->|"ContainmentTrigger/v1"| MC
    MC -->|"KillSignal/v1 (<50ms)"| CL
    FOR -->|"OCSF ObservedEdge + Reproducer"| IF
    DAG -->|"Compressed OCSF"| SIEM
```

---

## Quickstart

### Build, Lint & Test Locally (100% Native Rust Workspace)

All 8 Rust crates, live Linux `/proc` & ELF RAM-KEV inspection, Dinic min-cut, atomic forensics, 3-signal JIT-LLM sniffer, `.bee` shadow-replay verifier, async UDS daemon, and enterprise CLI run and test natively without requiring local `clang`:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p bulkhead-cli -p bulkhead-daemon
```

### Run the Enterprise CLI Immediately (All Commands Support `--json`)

```bash
# 1. Self-contained 7-layer 27-Second Cyberpandemic Breakout live replay
bulkhead demo

# 2. Live causal Wireshark view + SIEM compression + 0%-disruption shadow min-cut + RAM-KEV
bulkhead watch --replay examples/27s_breakout_edges.ndjson --shadow-sim --ram-kev
bulkhead watch --live-proc --ram-kev

# 3. Live Linux ELF & /proc/<pid>/maps RAM-KEV reachability audit
bulkhead ram-kev --self --catalog examples/sample_kev_catalog.json

# 4. Collateral-capped Airlock Dinic min-cut vs Naive Process-Kill vs Naive Quarantine
bulkhead mincut-sim --builtin-27s-breakout --max-collateral 0.05
bulkhead mincut-sim --graph examples/27s_breakout_edges.ndjson --max-collateral 0.05

# 5. Atomic pre-prune /proc + memfd + persistence EU CRA <24h forensic bundle & verify
bulkhead forensics-snap --out /tmp/incident.tar.gz --root /tmp/rootfs
bulkhead forensics-verify /tmp/incident.tar.gz --pubkey <64-hex-verifying-key>

# 6. Post-disclosure .bee shield verifier & RT-5 10,000-unauth-flood vs <1ms watchdog proof
bulkhead shield shadow-test
bulkhead shield verify <manifest.json> --payload <shield.template.json> --pubkey <hex>

# 7. Live bidirectional UDS daemon server (CAPLOCK <-> BULKHEAD <-> IRONFORGE interop)
bulkhead serve \
  --trigger-sock /run/bulkhead/trigger.sock \
  --caplock-sock /run/caplock/control.sock \
  --bundle /path/to/build_trust_bundle.dsse.json \
  --node-key <64-hex-seed-or-file> \
  --caplock-pubkey <64-hex-pubkey-or-file>

# 8. Linux kernel CO-RE BTF, BPF LSM & cgroup v2 readiness check
bulkhead doctor
```

### Kubernetes Deployment (Helm — Zero Privileged Ring-0 Modules)

```bash
helm install bulkhead ./deploy/helm/bulkhead \
  --namespace bulkhead-system \
  --create-namespace \
  --set daemon.mode=observe \
  --set daemon.shadowSim=true \
  --set daemon.ramKev=true
```

The DaemonSet runs with a **read-only root filesystem**, `privileged: false`, and strict least-privilege Linux capabilities (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE`). See [deploy/helm/bulkhead/values.yaml](deploy/helm/bulkhead/values.yaml).

---

## Workspace & Crate Layout

| Crate / Path | Tests | Key Responsibilities |
|---|---:|---|
| [`crates/bulkhead-protocol`](crates/bulkhead-protocol) | 32 | 64-byte `#[repr(C)] CausalEdge`, 16-byte `X-Caplock-Lineage` SipHash-2-4 codec, `KillSignal/v1`, `ContainmentTrigger/v1`, `BuildTrustBundle/v1` DSSE PAE, OCSF `CausalSubgraph`/`ObservedEdgeV1`, EU CRA `<24h`, `.bee` manifests |
| [`crates/bulkhead-graph`](crates/bulkhead-graph) | 14 | Bounded arena DAG (`<=80 MB`), ancestor-pinned untrusted roots, 70%-watermark per-cgroup ringbuf backpressure, 60–80% OCSF `SiemCompressor`, `ExpectedEdgeMatcher` |
| [`crates/bulkhead-mincut`](crates/bulkhead-mincut) | 36 | Exact iterative Dinic max-flow / min-cut, hard collateral cap $B_{\max}$, shared-daemon immutable pool ($w=\infty$) Split-Isolation, `<5 ms` soft-fence planner, shadow simulator |
| [`crates/bulkhead-sniffer`](crates/bulkhead-sniffer) | 39 | 3-signal Host JIT-LLM Sniffer (`HONESTCUE`/`PROMPTSTEAL`/`PROMPTFLUX`), `memfd`+`PROT_EXEC` & RT-9 weight-`mmap` invariants, passive `CHeaT` host canaries, `ActPlane` taint violations |
| [`crates/bulkhead-forensics`](crates/bulkhead-forensics) | 36 | Live `/proc` & `memfd` inspector with secret redaction, `SecRespond` 9-vector persistence baseline differ & CoW `upperdir` scanner, atomic signed `<24h` EU CRA `.tar.gz` bundles + BLAKE3 Merkle verifier |
| [`crates/bulkhead-kev`](crates/bulkhead-kev) | 33 | Live `/proc` + `goblin` ELF RAM-KEV reachability profiler, post-disclosure `.bee` OCI static-template verifier (`ttl_days <= 14`), dual-oracle shadow gate (`0.00%` div), RT-5-resistant `<10 ms` auth-cohort watchdog |
| [`crates/bulkhead-daemon`](crates/bulkhead-daemon) | 15 | Async Tokio `BulkheadDaemon` (`bulkheadd`) orchestrating all 6 core crates + bounded 64 KiB UDS servers/clients (`trigger.sock` / `caplock.sock`), Helm ConfigMap TOML & bounded ring buffers |
| [`crates/bulkhead-cli`](crates/bulkhead-cli) | 7 | Enterprise amber-crimson Naval Containment CLI (`bulkhead`) with `watch`, `ram-kev`, `mincut-sim`, `forensics-snap`, `forensics-verify`, `shield`, `serve`, `demo`, `doctor` (`--json` on every subcommand) |
| [`examples/`](examples) | — | Ready-to-run fixtures: [`27s_breakout_edges.ndjson`](examples/27s_breakout_edges.ndjson) & [`sample_kev_catalog.json`](examples/sample_kev_catalog.json) |
| [`bpf/`](bpf) | 35* | Static audited eBPF CO-RE programs (`<4,096` loop-free insns), verified via `bpf/verifier_audit.py`, `Dockerfile`, and [`.github/workflows/ebpf-verify.yml`](.github/workflows/ebpf-verify.yml) |
| [`deploy/helm/bulkhead`](deploy/helm/bulkhead) | — | Least-privilege Kubernetes DaemonSet, RBAC, ConfigMap, and ServiceAccount templates |

---

## `xonoxitron` Deterministic AI-Security Stack

**IRONFORGE**, **CAPLOCK**, and **BULKHEAD** each run **100% standalone** on Day 1 and compose seamlessly across the full autonomous-software lifecycle over four open Apache-2.0 wire contracts (`IntentSeal/v1`, `BuildTrustBundle/v1`, 16B `X-Caplock-Lineage`, and `KillSignal/v1` / `OCSF ObservedEdge`):

| Repository | Plane | License | Core Role |
| :--- | :--- | :---: | :--- |
| 🔥 [**`xonoxitron/ironforge`**](https://github.com/xonoxitron/ironforge) | Build & Merge Control Plane | Apache-2.0 | Hermetic TR39/MCP `context.lock`, cumulative $N$-PR Datalog boundary ledger, Mutant-PoC ProofLock, RFC 9591 FROST `IntentSeal/v1`, and signed EU CRA 2027 `BuildTrustBundle/v1` |
| 🔐 [**`xonoxitron/caplock`**](https://github.com/xonoxitron/caplock) | Cross-OS L7 Authority & IFC Mesh | Apache-2.0 | `3 µs` offline Biscuit capability tokens, `FIDES` `(C,I)` dynamic taint gate, `<50 ms` recursive epoch revocation, `CHeaT` tripwires, and keyless LLM inference broker |
| ⚓ [**`xonoxitron/bulkhead`**](https://github.com/xonoxitron/bulkhead) | Linux eBPF Host Containment Plane | Apache-2.0 | Verifier-safe eBPF CO-RE 64B causal flight recorder, sub-200ms Airlock Dinic min-cut, live RAM-KEV ELF reachability, JIT-LLM malware sniffer, and `<24h` atomic EU CRA forensics |

Related security & bare-metal projects by [`@xonoxitron`](https://github.com/xonoxitron): [`ebpf-sentinel`](https://github.com/xonoxitron/ebpf-sentinel) · [`boresight`](https://github.com/xonoxitron/boresight) · [`metamorph`](https://github.com/xonoxitron/metamorph) · [`asmie`](https://github.com/xonoxitron/asmie) · [`bounty-report-studio`](https://github.com/xonoxitron/bounty-report-studio)

---

## Documentation & Governance

- [ARCHITECTURE.md](ARCHITECTURE.md) — TCB boundaries, memory/CPU budgets, kernel fallback paths, and 4-protocol interop
- [THREAT_MODEL.md](THREAT_MODEL.md) — Adaptive red-team matrix (RT-1 through RT-12), excised anti-patterns, and residual risks
- [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) — Local development, Docker multi-stage CO-RE builds, and K8s rollout
- [docs/protocols/AIRLOCK_MINCUT_AND_BEE.md](docs/protocols/AIRLOCK_MINCUT_AND_BEE.md) — Formal wire & mathematical specification for Dinic min-cut, 64B `CausalEdge`, 16B `X-Caplock-Lineage`, and `.bee` shields
- [llms.txt](llms.txt) — Machine-readable coding-agent & LLM repository index (`llmstxt.org` specification)
- [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [CHANGELOG.md](CHANGELOG.md)

## Keywords

Linux eBPF CO-RE · BPF LSM · runtime security · EDR alternative · causal flight recorder · Dinic min-cut containment · shared-daemon split isolation · live RAM-KEV · CISA KEV reachability · JIT-LLM malware detection · SIEM compression · OCSF · atomic container forensics · EU CRA 24h reporting · Kubernetes DaemonSet · zero kernel modules · Rust security

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Static eBPF CO-RE kernel programs under `bpf/` are dual-licensed Apache-2.0 / GPL-2.0 for Linux kernel helper compatibility.

Created by **Matteo Pisani ([@xonoxitron](https://github.com/xonoxitron))**.
