## Summary

<!-- Briefly describe what this PR changes and why. -->

## Affected Crates / Subsystems

- [ ] `bulkhead-protocol`
- [ ] `bulkhead-graph`
- [ ] `bulkhead-mincut`
- [ ] `bulkhead-sniffer`
- [ ] `bulkhead-forensics`
- [ ] `bulkhead-kev`
- [ ] `bulkhead-daemon`
- [ ] `bulkhead-cli`
- [ ] `bpf/` (eBPF CO-RE templates)
- [ ] `deploy/helm/bulkhead` / `Dockerfile` / Docs

## Verification & Safety Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with zero warnings
- [ ] `cargo test --workspace` passes (including unit/regression tests for new code)
- [ ] Zero Ring-0 kernel modules or dynamic untrusted BPF bytecode introduced
- [ ] Zero runtime LLMs introduced in any blocking fast path
- [ ] Resource budgets respected (`<5%` CPU, `<150 MB` RSS, `<=80 MB` arena DAG)
- [ ] Wire protocol or threat model updates reflected in `docs/protocols/AIRLOCK_MINCUT_AND_BEE.md` / `THREAT_MODEL.md`
