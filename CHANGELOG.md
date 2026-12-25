# Changelog

All notable changes to **BULKHEAD** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial enterprise repository scaffold for **BULKHEAD** (Project #3: Linux eBPF CO-RE Causal Flight Recorder & Sub-200ms Min-Cut Containment).
- Custom Naval Containment visual identity (`docs/assets/logo.svg`) and documentation suite (`README.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `docs/GETTING_STARTED.md`, `docs/protocols/AIRLOCK_MINCUT_AND_BEE.md`).
- 8-crate Rust Cargo workspace (`bulkhead-protocol`, `bulkhead-graph`, `bulkhead-mincut`, `bulkhead-sniffer`, `bulkhead-forensics`, `bulkhead-kev`, `bulkhead-daemon`, `bulkhead-cli`).
- Enterprise CI/CD workflows (`ci.yml`, `ebpf-verify.yml`, `security-audit.yml`, `release.yml`), `deny.toml`, issue/PR templates, and `CODEOWNERS`.
- Multi-stage CO-RE `Dockerfile`, `docker-compose.yml`, `Makefile`, and least-privilege Kubernetes Helm chart (`deploy/helm/bulkhead`).
