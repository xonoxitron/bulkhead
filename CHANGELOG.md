# Changelog

All notable changes to **BULKHEAD** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Full **BULKHEAD** v0.1.0 implementation: 3 static eBPF CO-RE programs (`agentsight_tls.bpf.c`, `actplane_lsm.bpf.c`, `bpfence_fsm.bpf.c`) + `verifier_audit.py` (35/35 checks), 8 `#![forbid(unsafe_code)]` Rust crates (`bulkhead-protocol`, `bulkhead-graph`, `bulkhead-mincut`, `bulkhead-sniffer`, `bulkhead-forensics`, `bulkhead-kev`, `bulkhead-daemon`, `bulkhead-cli`), `examples/` fixtures, enterprise CI/CD workflows, multi-stage CO-RE `Dockerfile`, `docker-compose.yml`, and least-privilege Kubernetes Helm chart (`deploy/helm/bulkhead`).
- Pass 2 deep corner-case hardening & test suite expansion across all 8 crates (**212/212** passing tests, **35/35** eBPF CO-RE checks): strict JCS non-finite float rejection, multi-`baggage`/duplicate-header smuggling defense, wildcard `..` path-traversal rejection, `u128` overflow-safe ringbuf backpressure, Dinic residual backflow & vertex-splitting `source ∩ sink` handling, Base64/UTF-8-safe JIT-LLM & CHeaT canary detection, canonical rootfs symlink confinement & `.bee` capsule tar deduplication/strict validation, IEEE-754 exact watchdog/shadow-gate boundary checks, `Observe`-mode trigger shadowing, `SIGTERM` graceful socket unlink, and POSIX-safe Docker BPF stage.
