<p align="center">
  <img src="docs/assets/logo.svg" alt="BULKHEAD — eBPF Causal Flight Recorder &amp; Sub-200ms Min-Cut Containment" width="100%"/>
</p>

<p align="center">
  <a href="https://github.com/xonoxitron/bulkhead/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/bulkhead/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI&labelColor=0E1116" alt="CI Status"/></a>
  <a href="https://github.com/xonoxitron/bulkhead/actions/workflows/ebpf-verify.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/bulkhead/ebpf-verify.yml?branch=main&style=flat-square&logo=linux&logoColor=white&label=eBPF%20CO-RE&labelColor=0E1116" alt="eBPF CO-RE Verify"/></a>
  <a href="https://github.com/xonoxitron/bulkhead/releases/tag/v0.2.0"><img src="https://img.shields.io/badge/Version-v0.2.0-FFB300?style=flat-square&labelColor=0E1116" alt="Version v0.2.0"/></a>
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

## Verified Measured Benchmarks & Live Showcase (`v0.2.0`)

Measured natively on Linux `6.8.0` (`rustc 1.96`, `--release` profile, **289/289** workspace tests passing with 0 clippy & 0 rustdoc warnings + **38/38** eBPF CO-RE verifier audit checks via `bulkhead bench --json` and `bulkhead bench --suite ram-kev --ram-kev-all --json`):

| Capability / Benchmark | `v0.1.0` Baseline | `v0.2.0` Measured (`--release`) | Gain / SLA Headroom |
|---|---:|---:|---|
| **Workspace Test Suite (8 crates)** | `212` tests | **289 / 289 passed** (`0` warnings, `#![forbid(unsafe_code)]`) | **`+77` tests (`+36.3%`)** incl. `proptest` max-flow==min-cut & 50k stress |
| **eBPF CO-RE Verifier Audit (`bpf/`)** | `35/35` · `3,231` insns · `216B` peak | **38 / 38 passed** · **`2,779` insns** · **`88B` peak** (`48B` TLS) | **`-14.0%` insns · `-59.3%` stack** (`5.8x` below 512B cap) |
| **Live Host `ram-kev --all` Cold (350 PIDs / 587 ELFs)** | `28,261.0 ms` | **`763.7 ms`** (inode/mtime cache + dynamic-only `goblin` + parallel) | **`37.0x` faster cold** |
| **Live Host `ram-kev --all` Warm Cache (350 PIDs)** | `28,261.0 ms` | **`114.8 ms`** (`11,615` hits · `21.45 GiB` I/O avoided) | **`246.2x` faster warm** (`51.8x` on `/proc/self`: `0.19 ms`) |
| **Airlock Dinic Min-Cut (99-node 27s Breakout)** | `59–85 µs` | **`12 µs` p50 / `18 µs` p99** (`75,686 solves/s`, `0` leaks, `100.0%` retained) | **`~5x–7x` faster** (`10,000x` below `<180 ms` SLA) |
| **Airlock Dinic Min-Cut (500-node / 1,500-edge)** | `~600–1,200 µs` | **`114 µs` p50 / `187 µs` p99** (`8,174 solves/s`) | **`962.6x` SLA headroom** below `<180 ms` |
| **`CausalGraph` Hot Ingestion (10k edges, 90% dedup)** | 3–4 allocs + SipHash | **`1,522,655 edges/sec`** (`644 ns` p50 / `893 ns` p99) | Zero-alloc dedup + `FxHashMap` + batched eviction |
| **`SiemCompressor` (10k raw -> OCSF Subgraph)** | 7 allocs + `BTreeMap` | **`2,970,437 events/sec`** (`327 ns/ev` p50 · `99.85%` event cut) | Zero-alloc collapse + `O(1)` live ratio |
| **`CHeaT` Canary Payload Scan (256 KiB, 5 decoys)** | 40× `windows()` + 256 KiB alloc | **`2,816.8 MB/s`** (`84 µs` p50 / `124 µs` p99) | **`>50x` faster** (AVX2 Teddy SIMD + 0% FN proof) |
| **`.bee` Dual-Oracle Shadow Gate + RT-5 Watchdog** | `0.00%` div · `<1 ms` detach | **10,000 auth @ `0.00%` div** · **10,000 unauth flood -> ARMED** · **`0 µs` detach** | 100% deterministic RT-5/RT-6 immunity |

### Live Output Excerpt (`bulkhead demo`)

```text
╔══════════════════════════════════════════════════════════════════════════════╗
║  ⚓ BULKHEAD  v0.2.0  · WATERTIGHT COMPARTMENTS FOR MACHINE-SPEED EXECUTION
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

# 7. Live bidirectional UDS daemon server + Prometheus /metrics & K8s /healthz /readyz
bulkhead serve \
  --trigger-sock /run/bulkhead/trigger.sock \
  --caplock-sock /run/caplock/control.sock \
  --metrics-addr 127.0.0.1:9464 \
  --bundle /path/to/build_trust_bundle.dsse.json \
  --node-key <64-hex-seed-or-file> \
  --caplock-pubkey <64-hex-pubkey-or-file>

# 8. Built-in hot-path performance benchmark suite (CausalGraph, Dinic, SIEM, SIMD Canary, RAM-KEV cache)
bulkhead bench --json
bulkhead bench --suite ram-kev --ram-kev-all --json

# 9. Non-root Linux kernel (>=5.7/5.8/5.11), BTF CO-RE, BPF LSM, bpffs & CapEff readiness check
bulkhead doctor --json
```

### Kubernetes Deployment (Helm — Zero Privileged Ring-0 Modules + Prometheus `ServiceMonitor`)

```bash
helm install bulkhead ./deploy/helm/bulkhead \
  --namespace bulkhead-system \
  --create-namespace \
  --set daemon.mode=observe \
  --set daemon.shadowSim=true \
  --set daemon.ramKev=true \
  --set metrics.bindAddress=0.0.0.0 \
  --set metrics.serviceMonitor.enabled=true
```

The DaemonSet runs with a **read-only root filesystem**, `privileged: false`, strict least-privilege Linux capabilities (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE`), built-in Kubernetes `livenessProbe` (`/healthz`) and `readinessProbe` (`/readyz`), and a zero-dependency Prometheus `/metrics` endpoint defaulting to loopback `127.0.0.1:9464` (set `metrics.bindAddress=0.0.0.0` or `::` when scraping remotely via `ServiceMonitor`; see [deploy/helm/bulkhead/values.yaml](deploy/helm/bulkhead/values.yaml)).

---

## Workspace & Crate Layout

| Crate / Path | Tests | Key Responsibilities |
|---|---:|---|
| [`crates/bulkhead-protocol`](crates/bulkhead-protocol) | 44 | 64-byte `#[repr(C)] CausalEdge`, 16-byte `X-Caplock-Lineage` SipHash-2-4 codec, `KillSignal/v1`, `ContainmentTrigger/v1`, `BuildTrustBundle/v1` DSSE PAE, OCSF `CausalSubgraph`/`ObservedEdgeV1`, EU CRA `<24h`, `.bee` manifests (+4 `proptest` suites) |
| [`crates/bulkhead-graph`](crates/bulkhead-graph) | 29 | Bounded arena DAG (`<=80 MB`), zero-alloc `FxHashMap` hot ingest, batched eviction, `O(1)` stats, bounded 70%-watermark per-cgroup backpressure, zero-alloc OCSF `SiemCompressor`, `ExpectedEdgeMatcher` (+3 `proptest` suites + 50k stress test) |
| [`crates/bulkhead-mincut`](crates/bulkhead-mincut) | 51 | Flat SoA CSR Dinic max-flow / min-cut + zero-alloc `DinicWorkspace`, hard collateral cap $B_{\max}$, shared-daemon immutable pool ($w=\infty$) Split-Isolation, `<5 ms` soft-fence planner, shadow simulator (+256-graph algebraic Max-Flow==Min-Cut `proptest`) |
| [`crates/bulkhead-sniffer`](crates/bulkhead-sniffer) | 45 | 3-signal Host JIT-LLM Sniffer (`HONESTCUE`/`PROMPTSTEAL`/`PROMPTFLUX`), `memfd`+`PROT_EXEC` & RT-9 weight-`mmap`, two-tier AVX2 Teddy SIMD `CHeaT` canaries (`2.8 GB/s`), `ActPlane` taint violations (+`proptest` suite) |
| [`crates/bulkhead-forensics`](crates/bulkhead-forensics) | 40 | Live `/proc` & `memfd` inspector with secret redaction, `SecRespond` 9-vector persistence baseline differ & CoW `upperdir` scanner, atomic signed `<24h` EU CRA `.tar.gz` bundles + BLAKE3 Merkle verifier (+`proptest` suite) |
| [`crates/bulkhead-kev`](crates/bulkhead-kev) | 43 | Live `/proc` + dynamic-only `goblin` ELF RAM-KEV profiler with `(dev, ino, size, mtime)` cache & parallel scan (`37x` cold / `246x` warm), `.bee` static-template verifier (`ttl_days <= 14`), dual-oracle shadow gate, RT-5-resistant `<10 ms` auth-cohort watchdog |
| [`crates/bulkhead-daemon`](crates/bulkhead-daemon) | 24 | Async Tokio `BulkheadDaemon` (`bulkheadd`) orchestrating all 6 core crates + bounded 64 KiB UDS bridges (`trigger.sock`/`caplock.sock`), zero-dep Prometheus `/metrics` (12 families) + K8s `/healthz` & `/readyz`, Helm ConfigMap TOML |
| [`crates/bulkhead-cli`](crates/bulkhead-cli) | 13 | Enterprise amber-crimson Naval Containment CLI (`bulkhead`) with `watch`, `ram-kev`, `mincut-sim`, `forensics-snap`, `forensics-verify`, `shield`, `serve`, `demo`, `bench`, `doctor` (`--json` on every subcommand) |
| [`examples/`](examples) | — | Ready-to-run fixtures: [`27s_breakout_edges.ndjson`](examples/27s_breakout_edges.ndjson) & [`sample_kev_catalog.json`](examples/sample_kev_catalog.json) |
| [`bpf/`](bpf) | 38* | Static audited eBPF CO-RE programs (`2,779` total insns, `<=88B` stack), verified via `bpf/verifier_audit.py`, `Dockerfile`, and [`.github/workflows/ebpf-verify.yml`](.github/workflows/ebpf-verify.yml) |
| [`deploy/helm/bulkhead`](deploy/helm/bulkhead) | — | Least-privilege Kubernetes DaemonSet with `livenessProbe`/`readinessProbe`, RBAC, ConfigMap, headless `Service`, and optional Prometheus `ServiceMonitor` |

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
