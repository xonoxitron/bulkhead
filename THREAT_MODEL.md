# BULKHEAD Threat Model & Red-Team Hardening Matrix

This document defines the adversary model, concrete red-team attack vectors (**RT-1 through RT-12**), permanently excised architectural anti-patterns, and honest coverage boundaries for **BULKHEAD**.

---

## 1. Adversary Model

We assume an adaptive, autonomous 2027 offensive swarm operating at machine speed (`<30 s` lateral breakout, `$0–$13` marginal inference cost, abliterated open-weight models):

- **Capabilities:** Full user-space code execution inside one or more compromised pods/processes; ability to invoke living-off-the-land binaries, fileless `memfd`/`PROT_EXEC` payloads, custom TLS libraries (`wolfSSL`/`mbedTLS`), statically linked local LLMs (`llama.cpp`), CDN proxy tunnels, high-rate syscall floods, and unauthenticated internet probes targeting `.bee` watchdogs or shadow corpora.
- **Explicitly Outside BULKHEAD's Kernel TCB:** Compromised Linux kernel (`ring 0` LPE already achieved prior to boot) or physical hardware/firmware compromise. BULKHEAD minimizes Ring-0 exposure by shipping **zero kernel modules** and restricting BPF programs to static, loop-free CO-RE templates checked across LTS kernels.

---

## 2. Red-Team Hardening Matrix (RT-1 through RT-12)

| ID | Adaptive Red-Team Attack | BULKHEAD Countermeasure | Enforcing Crate / Layer |
|---:|---|---|---|
| **RT-1** | **Weaponized Min-Cut Self-DoS ("Shared-Daemon Taint Contagion")** - Attacker triggers containment inside NGINX/Envoy/JVM/Redis to force `BULKHEAD` to sever shared DB or ingress sockets. | **Hard Collateral Blast Cap ($B_{\max}$) + Shared-Daemon Split-Isolation:** Immutable multi-tenant pools flagged in `BuildTrustBundle/v1` carry $w(e) = \infty$ and are never severed. Cuts exceeding $B_{\max}$ (`1%` healthy streams) degrade to per-stream `BPF_SOCK_OPS` reset + `<50 ms` `KillSignal/v1` tenant epoch revocation. | `bulkhead-mincut` + `bulkhead-protocol` |
| **RT-2** | **RingBuf Overflow & Sliding-Window Eviction Blinding** - Flooding trivial syscalls to drop malicious events or evict the untrusted root ancestor from the DAG. | **70% Watermark Per-Cgroup Backpressure + Ancestor-Pinning:** Above 70% ringbuf fill, static LSM hooks pace the flooding cgroup (zero silent drops) and emit `BACKPRESSURE_FLOOD`. Untrusted roots remain pinned in the `<=80 MB` arena for the lifetime of every child PID/FD/socket/`memfd`. | `bpf/` + `bulkhead-graph` |
| **RT-3** | **Async-Storage Causal Laundering** - Passing tainted payloads through pooled Redis/Postgres/Kafka/S3 hops to break direct process causality. | Propagates 16B `X-Caplock-Lineage` across HTTP/gRPC/SQL-comment/Kafka headers where instrumented, feeds `ObservedEdge` back to `IRONFORGE`, and pairs with `CAPLOCK`'s taint-gated EBDP PDP blocking tainted writes to privileged sinks. | `bulkhead-protocol` + `bulkhead-graph` |
| **RT-4** | **Custom-TLS (`wolfSSL`/`mbedTLS`) / Stripped Static Binary / HTTP2 Tunneling** - Evading OpenSSL/GoTLS/Rustls `AgentSight` uprobes. | TLS uprobes enrich L7 context but are never a SPOF. Stripped static binaries still trigger invariant `BPFence` LSM hooks (`bprm_check_security` Build-ID drift against `BuildTrustBundle/v1`, `memfd`+`PROT_EXEC`, non-baseline egress, credential reads). | `bpf/` + `bulkhead-sniffer` |
| **RT-5** | **Adversarial `<10 ms` Watchdog Auto-Detach ("Remote Shield-Off Switch")** - Unauthenticated attacker blasts malformed requests to spike 5xx errors and force `.bee` shield detachment. | **Authenticated-Cohort-Aware Watchdog:** Computes 5xx/p99/OOM health strictly over authenticated internal/canary SPIFFE cohorts and excludes expected `.bee` security-denial status codes from SLA failure counters. | `bulkhead-kev` |
| **RT-6** | **Rolling Shadow-Buffer Poisoning** - Flooding unauthenticated traffic to poison the 10k–50k shadow corpus so benign divergence fails `.bee` activation. | **Authenticated-Cohort Shadow Corpus:** The shadow replay ring ingests traffic strictly from authenticated baseline SPIFFE cohorts-never raw unauthenticated internet ingress. | `bulkhead-kev` |
| **RT-7** | **Orthogonal-Path Bypass Past Narrow `SutureIR` & On-Host Patch-DoS** - Crashing target workloads repeatedly to trigger costly on-host patch synthesis or exploiting adjacent parser paths. | Zero on-host crash synthesis (eliminates Patch-DoS). Public CVE/KEV `.bee` shields are compiled out-of-band with 50–200 PoV mutations; complex concurrency races are rejected by static validation and fenced via `<180 ms` Dinic min-cut until `IRONFORGE` lands a permanent patch. | `bulkhead-kev` + `bulkhead-mincut` |
| **RT-8** | **`bpf_inode_storage` Shared-File Label Creep & Whitelist Dead-Drops** - Tainting shared `.git`, `__pycache__`, or SQLite WAL files to contaminate benign tenants. | **Per-Task Ephemeral CoW Taint Scoping:** Propagates inode taint strictly across per-task CoW overlays and pipes-never poisoning global shared read-only or multi-tenant workspace inodes. | `bpf/` + `bulkhead-graph` |
| **RT-9** | **JIT-LLM Sniffer Evasion (CDN Worker Proxy, Process Injection, Linked `llama.cpp`)** - Hiding LLM API calls behind Cloudflare Workers or in-process GGUF inference. | **3-Signal Behavioral Invariant:** Correlates TLS/loopback beacons, `ptrace`/`process_vm_writev`, multi-hundred-MB weight-blob `mmap`, `memfd`+`PROT_EXEC`, and dynamic compiler spawns (`CSharpCodeProvider`, `python -c`) leading to sensitive boundary access. | `bulkhead-sniffer` |
| **RT-10** | **Global 0-Day Vaccine Inversion Oracle, Sleeper Poisoning & TEE CVEs** (`CVE-2023-20592`, `CVE-2024-21925`, `CVE-2024-27457`). | **Permanently Excised:** Global 0-day TEE vaccination quorums (`ANTIGEN`) are banned by architecture. `.bee` shields are strictly post-disclosure (public CVEs/CISA KEVs), out-of-band compiled, and locally verified via Sigstore + TPM 2.0 + auth-cohort shadow replay. | Architecture / `bulkhead-kev` |
| **RT-11** | **2-Request Shadow-Twin Reality Oracles, Benign Partner Corruption & ZD-MTD Bypass** - Detecting fake-state honeypots via cross-session or OOB oracles. | **Permanently Excised:** Fake-state CoW shadow twins (`PARALLAX`) and live production ZD-MTD (`CRUCIBLE`) are cut. Only a 200-LoC passive, zero-state `CHeaT` host canary sensor remains. | Architecture / `bulkhead-sniffer` |
| **RT-12** | **Linux eBPF Verifier Logic Bugs** (USENIX OSDI '24: 15 verifier bugs / 2 LPEs in 1 month). | **Static Pre-Audited Templates + LTS Verifier CI Gate:** Zero dynamic/untrusted BPF bytecode; tiny loop-free CO-RE templates (`<4,096` insns) validated in CI across LTS kernels and sealed into the host TPM 2.0 kernel keyring. | `bpf/` + `.github/workflows/ebpf-verify.yml` |

---

## 3. Permanently Excised Anti-Patterns

The following capabilities are **intentionally excluded** from BULKHEAD to prevent systemic failure modes:

- **No proprietary Ring-0 kernel modules (`.ko`) or Windows kernel drivers** (eliminates CrowdStrike-style kernel-panic blast radius).
- **No global 0-day TEE vaccination broadcast** (prevents creating a 0.01-day exploit-inversion oracle for unsubscribed hosts).
- **No unattended on-host 0-day binary hotpatching** (prevents Patch-DoS and unverified production crashes).
- **No fake-state CoW shadow twins** (prevents silent corruption of legitimate customer workflows and 2-request oracle unmasking).
- **No opaque online/offline PPO RL controllers or inline runtime LLMs** (prevents 150× latency walls, 12% FPR self-DoS, and thinking-mode energy DoS).

---

## 4. Honest Coverage Boundaries

1. **OS Scope:** Native BPF LSM enforcement covers Linux `5.7+` cloud, Kubernetes, VM, GPU, and CI hosts (>85% of production server estates). Windows/macOS endpoints, hostless FaaS, and closed-firmware VPN appliances are defended by cross-OS `CAPLOCK` and adjacent Linux Envoy-Wasm `.bee` gateways.
2. **Uninstrumented Async Hops:** Legacy SaaS or database queues that strip headers break host-kernel causality and rely on `CAPLOCK` L7 taint enforcement plus `IRONFORGE` build-time boundary ledgers.
3. **Deep Kernel/App Concurrency Races:** Complex TOCTOU or lock-ordering bugs cannot be patched via `.bee` entry preconditions and fall back cleanly to `<180 ms` causal fencing until a permanent mutant-verified source fix ships.
4. **Hot-Path Uprobe Ceiling:** Native user-space uprobes (`~1–2 µs`/call) are constrained to cold protocol/TLS boundaries and auto-rejected by the shadow gate if overhead breaches the `5%` CPU SLA.
