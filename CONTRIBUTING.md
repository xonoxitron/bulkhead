# Contributing to BULKHEAD

Thank you for your interest in contributing to **BULKHEAD** - the verifier-safe Linux eBPF CO-RE Causal Flight Recorder and Sub-200ms Min-Cut Containment plane.

## Architectural Non-Negotiables

Before opening a PR, ensure your changes preserve BULKHEAD's core invariants:

1. **Zero Ring-0 Kernel Modules:** Never introduce proprietary kernel modules (`.ko`) or dynamically compiled untrusted BPF bytecode. All eBPF programs under `bpf/` must be static, loop-free CO-RE templates (`<4,096` verified instructions) validated across LTS kernels via [`.github/workflows/ebpf-verify.yml`](.github/workflows/ebpf-verify.yml).
2. **Zero Runtime LLMs in the Fast Path:** All host detection, causal DAG updates, Dinic min-cut solving, shadow-replay gating, and `.bee` enforcement must remain 100% deterministic Rust/eBPF.
3. **Hard Resource Guardrails:** Keep steady-state overhead `<5%` CPU and `<150 MB` RSS (`<=80 MB` arena DAG). Avoid unbounded heap allocations in ringbuf consumers or graph ingest paths.
4. **Strictly Post-Disclosure `.bee` Shields:** `.bee` OCI shield definitions must reference public CVEs or CISA KEV identifiers with a mandatory `ttl_days <= 14`. Unattended 0-day hotpatching is explicitly out of scope.
5. **Wire Protocol Compatibility:** Any changes to `CausalEdge` (64B `#[repr(C, align(8))]`), `X-Caplock-Lineage` (16B / 32-char lowercase hex), `KillSignal/v1`, `ContainmentTrigger/v1`, `BuildTrustBundle/v1`, or OCSF schemas must update [docs/protocols/AIRLOCK_MINCUT_AND_BEE.md](docs/protocols/AIRLOCK_MINCUT_AND_BEE.md) and pass cross-protocol unit tests.

## Development Workflow

### Prerequisites

- **Rust workspace (native Linux):** Rust `1.82+` (`rustc`, `cargo`, `rustfmt`, `clippy`)
- **eBPF CO-RE objects (optional locally; required in CI/Docker):** `clang >= 17`, `llvm`, `libbpf-dev`, `bpftool`

All 8 Rust crates (`bulkhead-protocol`, `bulkhead-graph`, `bulkhead-mincut`, `bulkhead-sniffer`, `bulkhead-forensics`, `bulkhead-kev`, `bulkhead-daemon`, `bulkhead-cli`) build and test 100% natively without `clang`:

```bash
# Format, lint with -D warnings, and run full test suite
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

To build both eBPF CO-RE objects and the Rust workspace in a clean container environment:

```bash
docker build --target runtime -t bulkhead:dev .
```

### Pull Request Checklist

- [ ] Code formatted with `cargo fmt --all` using [`rustfmt.toml`](rustfmt.toml).
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with zero warnings.
- [ ] `cargo test --workspace` passes with unit/regression tests covering new behavior.
- [ ] Any `bpf/*.bpf.c` edits include ELF section and BTF verification (tested via Docker or `ebpf-verify.yml`).
- [ ] Threat-model or wire-schema impacts are documented in [`THREAT_MODEL.md`](THREAT_MODEL.md) or [`docs/protocols/AIRLOCK_MINCUT_AND_BEE.md`](docs/protocols/AIRLOCK_MINCUT_AND_BEE.md).
- [ ] Commits follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat(mincut): ...`, `fix(graph): ...`, `bpf(lsm): ...`).

## Licensing

By submitting a pull request, you agree that your contribution is licensed under the [Apache License, Version 2.0](LICENSE) (and dual Apache-2.0 / GPL-2.0 for kernel eBPF programs under `bpf/`).
