<p align="center">
  <img src="docs/assets/logo.svg" alt="BULKHEAD — eBPF Causal Flight Recorder &amp; Sub-200ms Min-Cut Containment" width="100%"/>
</p>

<p align="center">
  <a href="https://github.com/xonoxitron/bulkhead/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/bulkhead/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI&labelColor=0E1116" alt="CI Status"/></a>
  <a href="https://github.com/xonoxitron/bulkhead/actions/workflows/ebpf-verify.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/bulkhead/ebpf-verify.yml?branch=main&style=flat-square&logo=linux&logoColor=white&label=eBPF%20CO-RE&labelColor=0E1116" alt="eBPF CO-RE Verify"/></a>
  <a href="https://github.com/xonoxitron/bulkhead/releases/tag/v0.4.0"><img src="https://img.shields.io/badge/Version-v0.4.0-FFB300?style=flat-square&labelColor=0E1116" alt="Version v0.4.0"/></a>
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

## Verified Measured Benchmarks & Live Showcase (`v0.4.0`)

Measured natively on Linux `6.8.0` (`rustc 1.96`, `--release` profile, **417/417** workspace tests passing with 0 clippy & 0 rustdoc warnings + **46/46** eBPF CO-RE verifier audit checks via `bulkhead bench --json` and `bulkhead bench --suite ram-kev --ram-kev-all --json`):

| Capability / Benchmark | `v0.1.0` Baseline | `v0.2.0` Measured | `v0.3.0` / `v0.4.0` Measured (`--release`) | Gain / SLA Headroom |
|---|---:|---:|---:|---|
| **Workspace Test Suite (8 crates)** | `212` tests | `291` tests | **417 / 417 passed** (`0` warnings, `#![forbid(unsafe_code)]`) | **`+126` vs v0.2 (`+43.3%`)** · `EnvoyWasm` `.bee`, `BORESIGHT` KEV, EK & ELF oracles |
| **eBPF CO-RE Verifier Audit (`bpf/`)** | `35/35` · `3,231` insns · `216B` | `38/38` · `2,779` insns · `88B` | **46 / 46 passed** · **`2,741` insns** · **`48B` peak stack** (`894`/`962`/`885`) | **`-77.8%` stack vs v0.1 (`10.7x` below 512B)** + IPv6 IMDS + PERCPU drop stats |
| **Live Host `ram-kev --all` Cold** (368 PIDs / 586 ELFs) | `28,261.0 ms` | `763.7 ms` | **`182.7 ms`** (`28.9 MiB` read vs `1,816.4 MiB` total — **`98.4%` I/O skipped!**) | **`154.7x` vs v0.1 / `4.2x` vs v0.2** (selective ELF64/32 + parallel byte maps) |
| **Live Host `ram-kev --all` Warm Cache** (368 PIDs) | `28,261.0 ms` | `114.8 ms` | **`22.04 ms` in-proc / `22.81 ms` fresh-proc `--cache-file`** (`35.85 GiB` avoided) | **`1,282x` vs v0.1 / `5.2x` vs v0.2** (`0.12 ms` `/proc/self`) |
| **Airlock Dinic Min-Cut (99-node 27s Breakout)** | `59–85 µs` | `12 µs` p50 / `18 µs` p99 | **`5 µs` p50 / `6 µs` p99** (`187,558 solves/s`, `0` leaks, `100.0%` retained) | **`2.4x–3x` vs v0.2** (`30,000x` below `<180 ms` SLA) |
| **Airlock Dinic Min-Cut (500-node / 1,500-edge)** | `~600–1,200 µs` | `114 µs` p50 / `187 µs` p99 | **`7 µs` p50 / `8 µs` p99** (`137,866 solves/s`) | **`16.3x` vs v0.2** (`22,500x` below `<180 ms` SLA) |
| **Airlock Dinic Min-Cut (10,071-node / 30,045-edge)** | — | — | **`283 µs` p50 / `311 µs` p99** (`3,489 solves/s`, `0` leaks, `100.0%` retained) | **`578.8x` SLA headroom** on 10k-node enterprise mesh |
| **`CausalGraph` Hot Ingestion** (10k edges, 90% dedup) | 3–4 allocs + SipHash | `1,522,655 edges/s` (`644 ns`) | **`3,545,843 edges/sec`** (`262 ns` p50 / `493 ns` p99) | **`2.33x` vs v0.2** (dense 1-based slot arena + coalesced hot path) |
| **`SiemCompressor`** (10k raw -> OCSF Subgraph) | 7 allocs + `BTreeMap` | `2,970,437 events/s` (`327 ns`) | **`10,120,864 events/sec`** (`93 ns/ev` p50 / `144 ns` p99 · `99.85%` cut) | **`3.41x` vs v0.2** (collision-safe flat `u64` hash + miss-only sink scan) |
| **`CHeaT` Canary Payload Scan** (256 KiB, 5 decoys) | 40× `windows()` | `2,816.8 MB/s` (`84 µs`) | **`2,800.0 MB/s`** (`84 µs` p50 / `121 µs` p99) | **`>50x` vs v0.1** (AVX2 Teddy SIMD + 0% FN proof) |
| **`.bee` Dual-Oracle Shadow Gate + RT-5 Watchdog** | `0.00%` div · `<1 ms` | `0.00%` div · `0 µs` detach | **10,000 auth @ `0.00%` div** · **10,000 unauth flood -> ARMED** · **`0 µs` detach** | 100% deterministic RT-5/RT-6 immunity |

### Live Output Excerpt (`bulkhead demo`)

```text
╔══════════════════════════════════════════════════════════════════════════════╗
║  ⚓ BULKHEAD  v0.4.0  · WATERTIGHT COMPARTMENTS FOR MACHINE-SPEED EXECUTION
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
  Stage 1 Soft-Fence         2 µs (SLA < 5,000 µs) · Envoy PID 500 SPARED
  Stage 2 Dinic Min-Cut      27 µs (SLA < 180,000 µs) · 0 leaks remaining · 1 split-isolated

  STRATEGY                    HEALTHY %        AVAILABILITY BAR    LEAKS   SHARED KILLED
  ⚓ Airlock Split-Isolation      100.0%  ████████████████████        0               0
  Naive Process-Kill (EDR)        98.6%  ████████████████████        0               1
  Naive Host Quarantine            8.2%  ██░░░░░░░░░░░░░░░░░░        0              39

[PHASE 7 / 7] Atomic Pre-Prune EU CRA <24h Signed Forensic Bundle (Reg. 2024/2847)
  Cryptographic Audit        [VERIFIED] 11 entries · 17387 bytes .tar.gz · EU-2024-2847 <24h SLA MET

⚓ ALL 7 BULKHEAD CONTAINMENT LAYERS VERIFIED LIVE IN 66 ms · 0 LEAKS · 100.0% HEALTHY TENANTS PRESERVED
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

# 3. Live Linux ELF & /proc/<pid>/maps RAM-KEV audit + persistent cache, host drift & BORESIGHT KEV catalog
bulkhead ram-kev --self --catalog examples/sample_kev_catalog.json
boresight export --target bulkhead-kev-catalog > /tmp/boresight-kev.json && bulkhead ram-kev --all --catalog /tmp/boresight-kev.json
bulkhead ram-kev --all --cache-file /var/cache/bulkhead-kev.json --save-baseline /tmp/host-base.json
bulkhead ram-kev --all --cache-file /var/cache/bulkhead-kev.json --diff /tmp/host-base.json --json

# 4. Collateral-capped Airlock Dinic min-cut vs Naive Process-Kill vs Naive Quarantine
bulkhead mincut-sim --builtin-27s-breakout --max-collateral 0.05
bulkhead mincut-sim --graph examples/27s_breakout_edges.ndjson --max-collateral 0.05

# 5. Atomic pre-prune EU CRA <24h forensic capture, verify, Mermaid timeline & bundle diff
bulkhead forensics-snap --out /tmp/incident.tar.gz --root /tmp/rootfs
bulkhead forensics-verify /tmp/incident.tar.gz --pubkey <64-hex-verifying-key>
bulkhead forensics timeline /tmp/incident.tar.gz --format mermaid
bulkhead forensics diff /tmp/incident_a.tar.gz /tmp/incident_b.tar.gz --json

# 6. Post-disclosure .bee shield verifier (static eBPF template & opt-in CAISSON EnvoyWasm) & RT-5 watchdog proof
bulkhead shield shadow-test
bulkhead shield verify <manifest.json> --payload <shield.template.json> --pubkey <hex>
bulkhead shield verify --capsule dist/bee-cve-2026-41022.tar --pubkey <hex> --allow-envoy-wasm --json

# 7. Live bidirectional UDS daemon + /metrics, /healthz, /readyz?detail=1 & /events feed
bulkhead serve \
  --ebpf-mode auto \
  --trigger-sock /run/bulkhead/trigger.sock \
  --caplock-sock /run/caplock/control.sock \
  --metrics-addr 127.0.0.1:9464 \
  --bundle /path/to/build_trust_bundle.dsse.json \
  --node-key <64-hex-seed-or-file> \
  --caplock-pubkey <64-hex-pubkey-or-file>

# 8. Built-in hot-path performance suite (CausalGraph, 99n/500n/10k Dinic, SIEM, SIMD Canary, RAM-KEV)
bulkhead bench --json
bulkhead bench --suite ram-kev --ram-kev-all --json

# 9. Non-root Linux kernel (>=5.7/5.8/5.11), BTF CO-RE, BPF LSM, bpffs & CapEff readiness check
bulkhead doctor --json
```

### Kubernetes Deployment (Helm `v0.4.0` — Least-Privilege DaemonSet, `NetworkPolicy`, `PDB` & `ServiceMonitor`)

```bash
helm install bulkhead ./deploy/helm/bulkhead \
  --namespace bulkhead-system \
  --create-namespace \
  --set daemon.mode=observe \
  --set daemon.ebpfMode=auto \
  --set daemon.shadowSim=true \
  --set daemon.ramKev=true \
  --set metrics.bindAddress=0.0.0.0 \
  --set metrics.serviceMonitor.enabled=true \
  --set networkPolicy.enabled=true \
  --set podDisruptionBudget.enabled=true
```

The DaemonSet runs with a **read-only root filesystem**, `privileged: false`, strict least-privilege Linux capabilities (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE`), built-in Kubernetes `livenessProbe` (`/healthz`) and `readinessProbe` (`/readyz` / `/readyz?detail=1`), bounded `/events` containment feed, opt-in `NetworkPolicy` & `PodDisruptionBudget`, and a zero-dependency Prometheus `/metrics` endpoint defaulting to loopback `127.0.0.1:9464` (IPv4 & IPv6 safe; see [deploy/helm/bulkhead/values.yaml](deploy/helm/bulkhead/values.yaml)).

---

## Workspace & Crate Layout

| Crate / Path | Tests | Key Responsibilities |
|---|---:|---|
| [`crates/bulkhead-protocol`](crates/bulkhead-protocol) | 44 | 64-byte `#[repr(C)] CausalEdge`, 16-byte `X-Caplock-Lineage` SipHash-2-4 codec, `KillSignal/v1`, `ContainmentTrigger/v1`, `BuildTrustBundle/v1` DSSE PAE, OCSF `CausalSubgraph`/`ObservedEdgeV1`, EU CRA `<24h`, `.bee` manifests (+4 `proptest` suites) |
| [`crates/bulkhead-graph`](crates/bulkhead-graph) | 44 | Dense 1-based slot-arena DAG (`<=80 MB`, `3.55M edges/s`), free-list eviction, `O(1)` stats, bounded 70% backpressure, collision-safe flat-hash `SiemCompressor` (`10.12M events/s`), `ExpectedEdgeMatcher` (+100k-edge stress & collision proptests) |
| [`crates/bulkhead-mincut`](crates/bulkhead-mincut) | 70 | Generation-stamped & touch-logged CSR Dinic max-flow / min-cut + induced-subgraph pruning (`5 µs` 99n, `7 µs` 500n, `283 µs` 10k), hard collateral cap $B_{\max}$, shared-daemon ($w=\infty$) Split-Isolation (+256-graph Edmonds-Karp differential oracles) |
| [`crates/bulkhead-sniffer`](crates/bulkhead-sniffer) | 45 | 3-signal Host JIT-LLM Sniffer (`HONESTCUE`/`PROMPTSTEAL`/`PROMPTFLUX`), `memfd`+`PROT_EXEC` & RT-9 weight-`mmap`, two-tier AVX2 Teddy SIMD `CHeaT` canaries (`2.8 GB/s`), `ActPlane` taint violations (+`proptest` suite) |
| [`crates/bulkhead-forensics`](crates/bulkhead-forensics) | 58 | Live `/proc` & `memfd` inspector with secret redaction, `SecRespond` 9-vector persistence differ & CoW `upperdir` scanner, atomic `<24h` EU CRA `.tar.gz` bundles, chronological timeline, sanitized Mermaid blast-radius visualizer & bundle diff |
| [`crates/bulkhead-kev`](crates/bulkhead-kev) | 71 | Selective-read ELF64/32 parser (`98.4%` I/O cut, `<=2 GiB` ELFs), parallel byte `/proc/*/maps` scan (`183 ms` cold / `22 ms` warm), atomic BLAKE3 `--cache-file`, host library drift (`--diff`), `BORESIGHT` KEV catalog provenance, RT-10 static-template `.bee` + opt-in `CAISSON` `EnvoyWasm` Wasm MVP pre-admission validator (`<=64 KiB`, 0 WASI, `ttl <= 14d`), shadow gate & RT-5 watchdog |
| [`crates/bulkhead-daemon`](crates/bulkhead-daemon) | 62 | Async Tokio `BulkheadDaemon` (`bulkheadd`), shared eBPF pre-flight engine (`--ebpf-mode auto\|strict\|userspace`), bounded 64 KiB UDS bridges, Prometheus `/metrics`, `/healthz`, `/readyz?detail=1`, bounded `/events` stream, Helm ConfigMap TOML |
| [`crates/bulkhead-cli`](crates/bulkhead-cli) | 23 | Enterprise amber-crimson Naval Containment CLI (`bulkhead`) with `watch`, `ram-kev` (`--cache-file`/`--diff`/`BORESIGHT` KEV), `mincut-sim`, `forensics-snap`, `forensics-verify`, `forensics timeline\|diff`, `shield verify` (`--capsule`/`--allow-envoy-wasm`), `serve`, `demo`, `bench` (incl. 10k min-cut), `doctor` |
| [`examples/`](examples) | — | Ready-to-run fixtures: [`27s_breakout_edges.ndjson`](examples/27s_breakout_edges.ndjson) & [`sample_kev_catalog.json`](examples/sample_kev_catalog.json) |
| [`bpf/`](bpf) | 46* | Static audited eBPF CO-RE programs (`2,741` total insns, **`48B` peak stack**, IPv6 dual-stack IMDS defense, per-CPU `bulkhead_ringbuf_stats`), verified via `bpf/verifier_audit.py` (`46/46`), `Dockerfile`, and [`.github/workflows/ebpf-verify.yml`](.github/workflows/ebpf-verify.yml) |
| [`deploy/helm/bulkhead`](deploy/helm/bulkhead) | — | Least-privilege `v0.4.0` Kubernetes DaemonSet (`--ebpf-mode`, IPv6-safe probes/ConfigMap, RBAC, optional `Service`, `ServiceMonitor`, `NetworkPolicy`, and `PodDisruptionBudget`) |

---

## Unified 7-Tool `xonoxitron` Cybersecurity Suite

All seven repositories run **100% standalone** on Day 1 (offline-capable, zero mandatory SaaS) and compose seamlessly across the full AI inference, threat-intelligence, authorized offense, build, LangSec foundry, L7 capability, and Linux eBPF containment lifecycle over open wire contracts (`xonoxitron.metamorph.prior-art.v1`, `xonoxitron.caisson.pov-seed.v1`, `IntentSeal/v1`, `BuildTrustBundle/v1`, 16B `X-Caplock-Lineage`, `KillSignal/v1`, `ContainmentTrigger/v1`, `BeeShieldManifest`/`.bee`, `CaissonDeclassifierManifest/v1`, OCSF `ObservedEdgeV1`, OASIS SARIF 2.1.0, and CycloneDX 1.6). `ASMIE`, `BORESIGHT`, and `METAMORPH` operate strictly **outside** the deterministic zero-LLM Rust security TCB (`IRONFORGE`, `CAISSON`, `CAPLOCK`, `BULKHEAD`), and `METAMORPH` never signs production `IntentSeal/v1` specs (`NO_AI_AUTHORED_SPECS`):

```mermaid
flowchart TB
    subgraph AI_OFF["Local AI Substrate, Offline Intel & Authorized Offense (Outside Zero-LLM Defense TCB)"]
        AS["ASMIE (v0.4.1, MIT) - Bare-Metal Assembly/C99 LLM Substrate (2.9KB MCU to 671B MoE, :11434 Sidecar)"]
        BS["BORESIGHT (v0.6.0, MIT) - Offline Threat Intel, Recon, Int8 Vectors & SARIF/SBOM/OCSF Enricher"]
        MM["METAMORPH (v3.2.0, Apache-2.0) - Autonomous Zero-Day Research, Variant Hunting & PoV Factory"]
    end

    subgraph BUILD["Pre-Deploy & Out-of-Band Defense Synthesis (0% Runtime Tax, 0 Runtime LLMs)"]
        IF["IRONFORGE (v0.4.0, Apache-2.0) - TR39/MCP context.lock, N-PR Datalog SBM/v1, ProofLock, BuildTrustBundle/v1"]
        CS["CAISSON (v0.1.0, Apache-2.0) - Dual-Lineage LangSec Foundry (Jailed FTLC + Clang-WASI, .bee & C7 WASI)"]
    end

    subgraph RUNTIME["Deterministic Runtime Defense Planes (0 Runtime LLMs, 0 Ring-0 Kmods)"]
        CL["CAPLOCK (v0.4.0, Apache-2.0) - Cross-OS L7 Biscuit, FIDES (C,I) Taint, C7 Declassifiers, <50ms Epoch Kill"]
        BH["BULKHEAD (v0.4.0, Apache-2.0) - Linux eBPF CO-RE Flight Recorder, Airlock Min-Cut, RAM-KEV, .bee Watchdog"]
    end

    OP["Human Quorum (Out-of-Band FIDO2 / RFC 9591 FROST IntentSeal/v1)"]

    AS -->|"Embedded libasmie Submodule (ASPX Prefix, LoRA)"| BS
    AS -->|"Air-Gapped Local Sidecar (:11434)"| MM
    BS <-->|"xonoxitron.metamorph.prior-art.v1"| MM
    BS -->|"Curated CTI Packs & SARIF/SBOM Enrich"| IF
    BS -->|"CVE/KEV & Bypass PoV Seeds"| CS
    BS -->|"Offline KEV Catalog & OCSF Enrich"| BH
    BS -.->|"Offline MCP 2025-06-18 (Pinned behind Proxy)"| CL
    MM -->|"OASIS SARIF 2.1.0 Findings"| IF
    MM -->|"Untrusted PoV Seed (xonoxitron.caisson.pov-seed.v1)"| CS
    CL -.->|"Zero-Trust L7 Broker & FIDES Sandboxing"| AS
    CL -.->|"L7 Broker & FIDES Sandboxing"| MM
    MM -.->|"Authorized Purple-Team Chains & Stage H Detections"| BH

    OP -->|"IntentSeal/v1 (NO_AI_AUTHORED_SPECS)"| IF
    OP -->|"IntentSeal/v1 (FROST 2-of-3 Quorum)"| CS
    OP -->|"IntentSeal/v1 (Hop-0 Mandate & Policy)"| CL

    CS -->|"SBM/v1 + FormalCertificateV1 + CycloneDX 1.6 + SARIF"| IF
    IF -->|"BuildTrustBundle/v1 (Pinned MCP & C7 WASI Roots)"| CL
    IF -->|"BuildTrustBundle/v1 (ELF Build-IDs, Edges, KEV Map)"| BH
    CS -->|"Signed C7 Zero-Import WASI Declassifiers"| CL
    CS -->|"Signed EnvoyWasm .bee Capsules (ttl<=14d)"| BH

    CL -->|"16B X-Caplock-Lineage + ContainmentTrigger/v1"| BH
    BH -->|"KillSignal/v1 (<50ms EpochTree Subtree Revoke)"| CL
    BH -->|"OCSF ObservedEdgeV1 & Sanitized Reproducers"| IF
    BH -->|"Signed EuCraIncidentBundleV1 + Reproducer"| CS
```

| Pillar | Repository | Version & License | Plane | Core Role |
| :-: | :--- | :---: | :--- | :--- |
| **0A** | ⚡ [**`xonoxitron/asmie`**](https://github.com/xonoxitron/asmie) | `v0.4.1` · MIT | Bare-Metal Local AI Inference Substrate | Pure multi-ISA assembly + freestanding ISO C99 LLM engine (`2.9 KB` Nano-MCU to `671B+` MoE, `2.39x` OpenBLAS, TurboQuant KV, MXFP4, DeltaNet, `.asml` LoRA, `ASPX` prefix, OpenAI/Ollama `:11434` sidecar, MCP `2025-06-18`, Linux sandbox, 6 zero-dep SDKs). Strictly outside the zero-LLM defense TCB; powers `BORESIGHT` submodule & air-gapped `METAMORPH`. |
| **0B** | 🎯 [**`xonoxitron/boresight`**](https://github.com/xonoxitron/boresight) | `v0.6.0` · MIT | Offline Threat-Intel, Recon & Enrich Plane | 100% local offline threat-intel, recon, Int8 vector retrieval & SARIF/SBOM/OCSF enricher powered natively by `ASMIE` (`15,316` H1 reports, `11` feeds, `6,354` CVEs, `1,863` KEV, `74,840` Int8 `ARAG v1` vectors, MCP `2025-06-18`, KEV/CTI/PoV seed & `xonoxitron.metamorph.prior-art.v1` exporter). |
| **0C** | 💀 [**`xonoxitron/metamorph`**](https://github.com/xonoxitron/metamorph) | `v3.2.0` · Apache-2.0 | Autonomous Zero-Day Research & PoV Factory | 9-stage differential vulnerability-research, variant-hunting & authorized red/purple-team PoV factory (`M->H`, 16 fail-closed gates, 33 playbooks + `index.json`, PoC quarantine/lint, CVE 5.1 / CVSS 4.0 dossiers, 47-kind agent-trap bypass, multi-agent swarm) consuming air-gapped `ASMIE` (`:11434`) & `BORESIGHT` prior-art. Strictly outside the zero-LLM defense TCB (`NO_AI_AUTHORED_SPECS`). |
| **1** | 🔥 [**`xonoxitron/ironforge`**](https://github.com/xonoxitron/ironforge) | `v0.4.0` · Apache-2.0 | Pre-Deploy Build, Supply-Chain & Merge Control Plane | Pure Rust (`0` runtime LLMs): hermetic TR39/MCP `context.lock`, cumulative $N$-PR Flat-CSR Datalog `SBM/v1` ledger, Gate 3 `NO_AI_AUTHORED_SPECS` `ProofLock`, RFC 9591 FROST `IntentSeal/v1`, deterministic CycloneDX 1.6 SBOM, and signed EU CRA 2027 `BuildTrustBundle/v1`. |
| **2** | 🧱 [**`xonoxitron/caisson`**](https://github.com/xonoxitron/caisson) | `v0.1.0` · Apache-2.0 | Out-of-Band LangSec `.bee` & C7 Declassifier Foundry | Out-of-band split-plane dual-lineage foundry (jailed `ftlc-caisson` + `--facts` certifier + 200-mutant PoV + outer Clang ASan/WASI MVP + `wasmparser` + FROST `IntentSeal/v1`) compiling signed `BULKHEAD` `EnvoyWasm` `.bee` shields and `CAPLOCK` C7 zero-import WASI declassifiers. |
| **3** | 🔐 [**`xonoxitron/caplock`**](https://github.com/xonoxitron/caplock) | `v0.4.0` · Apache-2.0 | Cross-OS L7 Capability, `FIDES` `(C,I)` Taint & Broker | Pure Rust (`0` runtime LLMs, `0` kernel drivers): `0.28 us` offline Biscuit tokens, single/batch `EBDP/v1`, `54 ns` `FIDES` `(C,I)` dynamic taint gate + pinned C7 declassifiers, `32 ns` wait-free epoch revocation + gossip sync, `5.67 GB/s` `CHeaT` tripwires, `140 ns` GCRA velocity breaker, hash-chained OCSF audit ledger, and keyless LLM/MCP broker. |
| **4** | ⚓ [**`xonoxitron/bulkhead`**](https://github.com/xonoxitron/bulkhead) *(this repository)* | `v0.4.0` · Apache-2.0 | Linux eBPF CO-RE Sensing, Min-Cut, RAM-KEV & Forensics | Pure Rust + static eBPF CO-RE (`0` runtime LLMs, `0` Ring-0 kmods): 64B `CausalEdge` flight recorder (`48B` peak stack), `5-283 us` Airlock Dinic min-cut + Split-Isolation, `22 ms` cached ELF RAM-KEV, JIT-LLM malware sniffer, `.bee` admission/shadow-gate/`<10 ms` watchdog, `10.1M/s` SIEM compression, and `<24h` atomic EU CRA forensics. |

Related companion projects by [`@xonoxitron`](https://github.com/xonoxitron): [`bounty-report-studio`](https://github.com/xonoxitron/bounty-report-studio) · [`ebpf-sentinel`](https://github.com/xonoxitron/ebpf-sentinel)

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
