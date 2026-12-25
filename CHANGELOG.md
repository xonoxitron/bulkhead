# Changelog

All notable changes to **BULKHEAD** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/xonoxitron/bulkhead/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/xonoxitron/bulkhead/releases/tag/v0.1.0
