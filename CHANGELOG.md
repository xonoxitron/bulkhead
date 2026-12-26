# Changelog

All notable changes to **BULKHEAD** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-26

### Performance
- **Live `RamKevProfiler` Inode/Dev/Mtime Cache + Dynamic-Only `goblin` + Parallel Scan (`bulkhead-kev`):** Added bounded FIFO (`4,096`-entry) `(dev, ino, size, mtime_sec, mtime_nsec)` `Arc<ElfObjectInfo>` cache (`ElfCacheKey`/`ElfCacheStats`), surgical dynamic-only `goblin` ELF parsing (skipping static `.symtab`/relocations/`.debug_*`), `std::thread::scope` parallel unique-ELF workers, and zero-clone `SharedProcessRamSnapshot` — slashing live host `ram-kev --all` (350 PIDs / 587 ELFs) from **`28,261 ms` -> `763.7 ms` cold (`37.0x`)** and **`114.8 ms` warm (`246.2x`, `21.45 GiB` I/O saved)**, and `/proc/self` from `9.70 ms` -> `0.19 ms` (`51.8x`).
- **Flat SoA CSR + Zero-Alloc `DinicWorkspace` (`bulkhead-mincut`):** Rewrote `DinicNetwork<T>` to flat Structure-of-Arrays CSR (`OnceLock<CompiledCsr<T>>`) with reusable `DinicWorkspace` and edge-masking Split-Isolation (`solve_with_disabled_mask`) — slashing 99-node 27-Second Breakout Dinic min-cut from `59–85 µs` down to **`12 µs` p50 / `18 µs` p99 (`75,686 solves/sec`, `~5x–7x` faster)** and solving 500-node / 1,500-edge enterprise graphs in **`114 µs` p50 / `187 µs` p99 (`962.6x` faster than the `<180 ms` SLA)**.
- **Zero-Alloc `CausalGraph`, Bounded `BackpressureController` & `SiemCompressor` (`bulkhead-graph`):** Switched internal maps to `rustc-hash` (`FxHashMap`/`FxHashSet`), eliminated hot-path string allocations on deduplicated nodes/edges, fixed batched `O(N)` quickselect arena eviction (`evict_batch_size`), added `O(1)` incremental `GraphStats` & `BackpressureMetrics`, added bounded RSS caps (`max_tracked_cgroups = 16,384`, `max_seen_epochs = 65,536`), and zero-alloc collapsed dedup hits in `SiemCompressor` (`1.52M edges/sec` `CausalGraph`, `2.97M events/sec` `SiemCompressor`).
- **Two-Tier AVX2/SSSE3 Teddy SIMD `CHeaT` Scanner & Zero-Alloc `JitLlmSniffer` (`bulkhead-sniffer`):** Replaced 40× naive `windows()` scans and 256 KiB lowercase allocations with a two-tier `aho-corasick` SIMD Teddy prefilter + DFA verifier and stack-buffered `[u8; 256]` Base64 verification — accelerating 256 KiB payload scans to **`2,816.8 MB/s` (`84 µs` p50, `>50x` faster)** with mathematically proven 0% false negatives; added zero-alloc header/body pre-scans and `VecDeque` streaming windows in `JitLlmSniffer`.
- **Tighter Static eBPF CO-RE Templates (`bpf/`):** Added 5-arg `__noinline bulkhead_emit_edge_tctx`, eliminated `mac_input[15]` copy loop via in-place SipHash-2-4 MAC, upgraded `agentsight_match_hdr` to UB-free 64-bit SWAR (`__builtin_memcpy`), and added zero-lookup idle backpressure & fast idle exits — reducing total instructions **`3,231 -> 2,779` (`-14.0%`)** and peak per-function stack **`216B -> 88B` (`-59.3%`; `agentsight_tls`: `216B -> 48B`, `-77.8%`)**.

### Added
- **Zero-Dependency Prometheus `/metrics` + Kubernetes `/healthz` & `/readyz` on `bulkheadd` (`--metrics-addr`, `[telemetry].metrics_addr`):** Hardened HTTP/1.1 observability server (`127.0.0.1:9464` loopback default when enabled; 32-conn cap, 4 KiB header cap `431`, `GET`/`HEAD` only `405`, `5s` timeout) exporting 12 Prometheus metric families including lock-free `bulkhead_mincut_solve_microseconds` histogram, `bulkhead_siem_compression_ratio`, `bulkhead_ringbuf_fill_pct`, `bulkhead_alerts_total{kind}`, `bulkhead_active_shields`, and `bulkhead_watchdog_disabled`.
- **Kubernetes Helm Probes & Optional `ServiceMonitor` (`deploy/helm/bulkhead`):** Bumped chart to `0.2.0`, wired `livenessProbe` (`/healthz`), `readinessProbe` (`/readyz`), headless `Service` (`templates/service.yaml`), and conditional `monitoring.coreos.com/v1` `ServiceMonitor` (`templates/servicemonitor.yaml`).
- **Expanded Live eBPF Pre-Flight Diagnostics (`bulkhead doctor`):** Non-root read-only semver kernel checks (`>=5.7` BPF LSM, `>=5.8` ringbuf, `>=5.11` task storage), `/sys/fs/bpf` mount + `rw` inspection, `/proc/self/status` `CapEff` decoding (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE`, `CAP_SYS_ADMIN`), `unprivileged_bpf_disabled`, readiness tiering, and least-privilege remediation hints.
- **Built-in Hot-Path Benchmark Suite (`bulkhead bench [--suite ...] [--ram-kev-all] [--json]`):** End-to-end release benchmark harness covering `CausalGraph`, 99-node & 500-node Airlock Dinic min-cut, `SiemCompressor`, `CHeaT` SIMD canary throughput, and live `RamKevProfiler` cold vs warm cache speedup.
- **Property-Based Fuzzing & Scale Verification (`212 -> 291` Tests, `+79` Tests / `+37.3%`):** Added dev-only `proptest` suites across `bulkhead-protocol`, `bulkhead-graph`, `bulkhead-mincut` (including **256-graph algebraic Max-Flow == Min-Cut theorem verification**), `bulkhead-sniffer`, `bulkhead-forensics`, and `bulkhead-kev`, plus a 50,000-edge arena memory-bound stress test, 9 live HTTP `/metrics`/`/healthz`/`/readyz`/socket-cleanup tests, multi-epoch `KillSignalV1` & cold-host L7 trigger isolation regression tests, and 3 tightened `bpf/verifier_audit.py` checks (`35 -> 38/38`).

### Fixed
- **Multi-Epoch `KillSignal/v1` `causal_cut_id` Uniqueness (`bulkhead-mincut`):** `AirlockPlanner` now stamps a distinct RFC 9562 UUIDv7 `causal_cut_id` onto each signed `KillSignalV1` in multi-epoch plans (`plan.causal_cut_id` for index 0 and fresh pairwise-distinct UUIDv7s for `additional_kill_signals`), preventing `CAPLOCK` `DuplicateCausalCutId` (`403 REPLAY_DETECTED`) rejections on secondary epochs.
- **Cold-Host L7 `ContainmentTrigger/v1` Anchor Isolation (`bulkhead-daemon`):** `handle_containment_trigger` now derives a deterministic, high-bit-tagged synthetic `pid_tgid` and socket anchor ID from `lineage_epoch` whenever `pid_or_sock_cookie == 0`, preventing independent cold-host L7 epochs from colliding on `pid = 1` / `sock_cookie = 0`.
- **Forensic Archive Filename Dot-Collapse (`bulkhead-forensics`):** `sanitize_filename` now collapses adjacent `.` runs so hostile artifact labels can never retain `..` substrings in sanitized archive paths.

### Changed
- **Leaner TCB Dependencies:** Pruned 4 unused dependencies (`regex` from `bulkhead-protocol` + root `Cargo.toml`, `object`, `libc`, `rand_chacha`); added zero-dep `rustc-hash` and `aho-corasick` (`perf-literal`, `std`), maintaining 100% `cargo-deny` and `cargo-audit` compliance with zero `chrono` and `#![forbid(unsafe_code)]`.

## [0.1.0] - 2026-12-25

### Added
- **Static Linux eBPF CO-RE Kernel Plane (`bpf/`):** 3 pre-audited, loop-free CO-RE programs (`agentsight_tls.bpf.c`, `actplane_lsm.bpf.c`, `bpfence_fsm.bpf.c`) plus `bpf/include/bulkhead_common.h` and `bpf/verifier_audit.py` (**35/35** verifier & 64-byte ABI checks passing; `948` / `1,271` / `1,012` instructions, `<=216 B` stack, zero dynamic/JIT BPF bytecode).
- **8 `#![forbid(unsafe_code)]` Rust Crates (`212/212` passing workspace tests, `0` clippy & `0` rustdoc warnings):**
  - `bulkhead-protocol`: 64-byte `#[repr(C, align(8))] CausalEdge`, 16-byte `X-Caplock-Lineage` SipHash-2-4 MAC12 codec, DSSE v1.0 PAE `BuildTrustBundle/v1` verifier, Ed25519-signed `KillSignal/v1` & `ContainmentTrigger/v1`, 92-byte `EpochRevocationFrame/v1`, bounded 64 KiB `NdjsonCodec`, OCSF v1.3.0 `CausalSubgraph`/`ObservedEdgeV1`, EU CRA (`EU-2024-2847`) `<24h` bundles, and `.bee` manifests (`ttl_days <= 14`).
  - `bulkhead-graph`: Bounded `<=80 MB` arena causal provenance DAG with ancestor-pinned untrusted roots, 70%-watermark per-cgroup ringbuf backpressure, 60%–80%+ OCSF `SiemCompressor`, and `ExpectedEdgeMatcher`.
  - `bulkhead-mincut`: Exact iterative Dinic max-flow / min-cut solver, `<5 ms` Phase A soft-fence planner, sub-200ms collateral-capped ($B_{\max}$) Airlock containment with Shared-Daemon Split-Isolation ($w = \infty$ immutable pools) + `<50 ms` `KillSignal/v1` dispatch, and shadow-mode blast-radius simulator.
  - `bulkhead-sniffer`: 3-signal behavioral Host JIT-LLM Sniffer (`HONESTCUE`/`PROMPTSTEAL`/`PROMPTFLUX`), `memfd`+`PROT_EXEC` and RT-9 weight-`mmap` invariants, passive zero-fake-state `CHeaT` host canaries, and unified `ActPlane` taint analyzer.
  - `bulkhead-forensics`: Live Linux `/proc` & `memfd` inspector with environment secret redaction, `SecRespond` 9-vector persistence baseline differ & OverlayFS CoW scanner, and atomic Ed25519 + DSSE + RFC 6962 BLAKE3 Merkle `<24h` EU CRA `.tar.gz` forensic bundle builder & verifier.
  - `bulkhead-kev`: Live `/proc` + `goblin` ELF RAM-KEV symbol reachability profiler (`80%–100%` CVE triage noise reduction), post-disclosure `.bee` OCI static-template verifier (`ttl_days <= 14`), dual-oracle authenticated-cohort shadow gate (`0.00%` benign divergence), and RT-5-resistant `<10 ms` authenticated-cohort watchdog.
  - `bulkhead-daemon` (`bulkheadd`): Async Tokio daemon orchestrating all 6 core crates with bounded 64 KiB UDS bridges (`/run/bulkhead/trigger.sock`, `/run/caplock/control.sock`), Helm ConfigMap TOML loading, `Observe`-mode trigger shadowing, and `SIGTERM` graceful socket cleanup.
  - `bulkhead-cli` (`bulkhead`): Operator CLI with `watch`, `ram-kev`, `mincut-sim`, `forensics-snap`, `forensics-verify`, `shield`, `serve`, `demo`, and `doctor` (global `--json` output across all subcommands).
- **Cloud-Native Deployment, CI/CD & Agent Index:** Multi-stage CO-RE `Dockerfile`, `docker-compose.yml`, least-privilege Kubernetes Helm chart (`deploy/helm/bulkhead`, `privileged: false`, read-only rootfs, `150 MiB` memory limit), `examples/` fixtures, GitHub Actions CI (`ci.yml`, `ebpf-verify.yml`, `security-audit.yml`, `release.yml`), and `llmstxt.org`-compliant [`llms.txt`](llms.txt).

### Hardened
- Pass 2 deep corner-case hardening across all 8 crates and eBPF CO-RE templates: strict JCS non-finite float rejection, multi-`baggage`/duplicate-header smuggling defense, wildcard `..` path-traversal rejection, `u128` overflow-safe ringbuf backpressure, Dinic residual backflow & vertex-splitting `source ∩ sink` handling, Base64/UTF-8-safe JIT-LLM & `CHeaT` canary detection, canonical rootfs symlink confinement & `.bee` capsule tar deduplication, IEEE-754 exact watchdog/shadow-gate boundary checks, and POSIX-safe Docker BPF builds.

[Unreleased]: https://github.com/xonoxitron/bulkhead/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/xonoxitron/bulkhead/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/xonoxitron/bulkhead/releases/tag/v0.1.0
