# Getting Started with BULKHEAD

This guide covers building and testing **BULKHEAD** natively in Rust, compiling static eBPF CO-RE objects via Docker, running observe-only discovery, and deploying to Kubernetes with Helm.

---

## 1. Local Native Development (Zero `clang` Required)

All 8 Rust crates—including live Linux `/proc` & ELF RAM-KEV inspection, Dinic min-cut, 3-signal JIT-LLM sniffer, atomic persistence forensics, `.bee` shadow-replay verifier, daemon IPC, and CLI—compile and run natively on Linux:

```bash
# Clone the repository
git clone https://github.com/xonoxitron/bulkhead.git && cd bulkhead

# Check workspace compilation
cargo check --workspace

# Run formatting, strict clippy lints, and all tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

---

## 2. Building Static eBPF CO-RE Objects + Container Image

If `clang`, `llvm`, and `libbpf-dev` are not installed on your workstation, build the complete multi-stage container image with Docker:

```bash
docker build -t bulkhead:local .
```

The `bpf-builder` stage automatically compiles any `bpf/*.bpf.c` CO-RE templates targeting the host architecture (`x86_64` or `arm64`), verifies ELF `Linux BPF` headers and `.BTF` metadata, and bundles the resulting `.bpf.o` files with stripped `bulkheadd` and `bulkhead` binaries.

Run locally with Docker Compose in observe-only mode (`privileged: false`, read-only rootfs, `150 MB` cgroup memory limit):

```bash
docker compose up --build
```

---

## 3. `<5-Minute` Observe-Only Onboarding

Start with zero-disruption observation and shadow min-cut simulation:

```bash
# Run the self-contained 7-layer 27-Second Cyberpandemic Breakout live replay
bulkhead demo

# Observe causal telemetry, simulate min-cut blast radii, and profile live RAM-KEV exposure
bulkhead watch --replay examples/27s_breakout_edges.ndjson --shadow-sim --ram-kev
bulkhead watch --live-proc --ram-kev

# Audit live running ELF processes and loaded shared objects for RAM-reachable KEVs & host drift
bulkhead ram-kev --self --catalog examples/sample_kev_catalog.json
boresight export --target bulkhead-kev-catalog > /tmp/boresight-kev.json && bulkhead ram-kev --all --catalog /tmp/boresight-kev.json
bulkhead ram-kev --all --cache-file /tmp/bulkhead-kev.cache.json --save-baseline /tmp/host-base.json
bulkhead ram-kev --all --cache-file /tmp/bulkhead-kev.cache.json --diff /tmp/host-base.json --json

# Verify post-disclosure .bee shields (static eBPF template or opt-in CAISSON EnvoyWasm capsule)
bulkhead shield shadow-test
bulkhead shield verify --capsule dist/bee-cve-2026-41022.tar --pubkey <64-hex> --allow-envoy-wasm --json

# Reconstruct chronological timeline / Mermaid blast-radius diagram or diff two forensic bundles
bulkhead forensics timeline /tmp/incident.tar.gz --format mermaid
bulkhead forensics diff /tmp/incident_a.tar.gz /tmp/incident_b.tar.gz --json

# Simulate collateral-capped Airlock Dinic min-cut vs Naive Process-Kill vs Host Quarantine
bulkhead mincut-sim --builtin-27s-breakout --max-collateral 0.05

# Run built-in hot-path performance (incl. 10k-node Min-Cut) & RAM-KEV selective/disk-cache benchmarks
bulkhead bench --json
bulkhead bench --suite ram-kev --ram-kev-all --json

# Run host readiness & capability diagnostics (Linux >=5.7/5.8/5.11, BTF, BPF LSM, bpffs, CapEff, cgroup v2)
bulkhead doctor --json
```

---

## 4. Kubernetes Helm Deployment (`v0.4.0`, Probes, `NetworkPolicy`, `PDB` & `ServiceMonitor`)

Install the least-privilege DaemonSet across EKS, AKS, GKE, or bare-metal Linux 5.7+ clusters (with built-in `/healthz` liveness, `/readyz` + `/readyz?detail=1` readiness, bounded `/events`, loopback `/metrics` on port `9464`, `--ebpf-mode`, and optional `NetworkPolicy`, `PodDisruptionBudget`, and Prometheus Operator `ServiceMonitor`):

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

### Validating the Helm Chart Locally

```bash
helm lint deploy/helm/bulkhead
helm template bulkhead deploy/helm/bulkhead
```

### Graduating to Active Containment (`enforce` mode) & 5-Tool Suite Composition

1. Run `--mode observe --shadow-sim` for 24–72 hours to verify `shared_daemon_profile` immutable pools and SIEM compression ratio (`60%–80%`).
2. Load **BORESIGHT**'s offline KEV catalog (`boresight export --target bulkhead-kev-catalog`) into `bulkhead ram-kev --all --catalog` to cut static CVE noise `80%–100%`.
3. Load **IRONFORGE**'s signed `BuildTrustBundle/v1` to pre-seed expected service edges, ELF Build-IDs, and immutable shared pools.
4. Connect **CAPLOCK**'s Unix sockets (`/run/bulkhead/trigger.sock`, `/run/caplock/control.sock`) so Shared-Daemon Split-Isolation dispatches `<50 ms` `KillSignal/v1` revocations.
5. Verify **CAISSON**-compiled post-disclosure `EnvoyWasm` `.bee` shields (`ttl_days <= 14`) via `bulkhead shield verify --capsule <path.bee.tar> --pubkey <hex> --allow-envoy-wasm`.
6. Upgrade Helm values to `daemon.mode=enforce` with `daemon.maxBlastPct=1.0`.
