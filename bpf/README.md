# Static eBPF CO-RE Kernel Plane (`bpf/`)

This directory holds BULKHEAD's pre-audited, loop-free Linux eBPF CO-RE templates (`*.bpf.c`), dual-licensed under `Apache-2.0 OR GPL-2.0`.

## Engineering Constraints

- **Zero dynamic/JIT-synthesized BPF bytecode:** Only static templates checked into `bpf/` and verified in CI may be loaded by `bulkheadd`.
- **Instruction ceiling:** Every compiled object (`bpf/*.bpf.o`) must stay strictly under **4,096 verified instructions** and contain valid `.BTF` CO-RE metadata.
- **64-byte `CausalEdge` ABI:** Struct layout must match `crates/bulkhead-protocol` byte-for-byte (`#[repr(C, align(8))]`, 64 bytes).
- **70% RingBuf backpressure:** Above 70% `BPF_MAP_TYPE_RINGBUF` utilization, LSM hooks pace the offending cgroup rather than silently dropping causal edges.
- **No `clang` needed for Rust tests:** Local machines without `clang` run `cargo test --workspace` natively; `bpf/*.bpf.c` compiles and validates ELF/BTF automatically in [`Dockerfile`](../Dockerfile) and [`.github/workflows/ebpf-verify.yml`](../.github/workflows/ebpf-verify.yml).
