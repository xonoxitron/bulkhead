# syntax=docker/dockerfile:1.7

# -----------------------------------------------------------------------------
# Stage 1: Static eBPF CO-RE Builder (clang + llvm + libbpf-dev)
# Compiles audited loop-free bpf/*.bpf.c templates into BTF-enabled bpf/*.bpf.o
# -----------------------------------------------------------------------------
FROM debian:bookworm-slim AS bpf-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
        clang \
        llvm \
        lld \
        libbpf-dev \
        libelf-dev \
        zlib1g-dev \
        make \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY bpf/ ./bpf/

RUN set -eux; \
    mkdir -p /out/bpf; \
    ARCH="$(uname -m)"; \
    case "${ARCH}" in \
        x86_64)  BPF_ARCH="x86";   INC_DIR="/usr/include/x86_64-linux-gnu" ;; \
        aarch64) BPF_ARCH="arm64"; INC_DIR="/usr/include/aarch64-linux-gnu" ;; \
        *)       echo "Unsupported arch: ${ARCH}" && exit 1 ;; \
    esac; \
    built=0; \
    for src in bpf/*.bpf.c; do \
        [ -f "${src}" ] || continue; \
        base="$(basename "${src}" .c)"; \
        clang -target bpf -O2 -g -Wall -Werror \
            -D__TARGET_ARCH_"${BPF_ARCH}" \
            -I"${INC_DIR}" -Ibpf \
            -c "${src}" -o "/out/bpf/${base}.o"; \
        llvm-readelf -h "/out/bpf/${base}.o" | grep -qE "Linux BPF|EM_BPF"; \
        llvm-readelf -S "/out/bpf/${base}.o" | grep -q "\.BTF"; \
        built=$((built + 1)); \
    done; \
    [ "${built}" -gt 0 ] || { echo "No bpf/*.bpf.c objects compiled"; exit 1; }

# -----------------------------------------------------------------------------
# Stage 2: Rust Workspace Builder (bulkheadd + bulkhead CLI)
# -----------------------------------------------------------------------------
FROM rust:1.96-bookworm AS rust-builder

WORKDIR /src
COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY crates/ ./crates/

RUN cargo build --release --locked -p bulkhead-daemon -p bulkhead-cli \
    && strip target/release/bulkheadd target/release/bulkhead

# -----------------------------------------------------------------------------
# Stage 3: Minimal Hardened Runtime Image (Zero Ring-0 kmod, Read-Only Rootfs)
# -----------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libelf1 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /opt/bulkhead/bpf /etc/bulkhead /var/lib/bulkhead/forensics /run/bulkhead

COPY --from=bpf-builder /out/bpf/ /opt/bulkhead/bpf/
COPY --from=rust-builder /src/target/release/bulkheadd /usr/local/bin/bulkheadd
COPY --from=rust-builder /src/target/release/bulkhead /usr/local/bin/bulkhead

LABEL org.opencontainers.image.title="BULKHEAD" \
      org.opencontainers.image.description="eBPF CO-RE Causal Flight Recorder & Sub-200ms Min-Cut Containment Daemon" \
      org.opencontainers.image.source="https://github.com/xonoxitron/bulkhead" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV BULKHEAD_BPF_DIR=/opt/bulkhead/bpf \
    BULKHEAD_MODE=observe \
    RUST_LOG=info

ENTRYPOINT ["/usr/local/bin/bulkheadd"]
CMD ["--mode", "observe", "--shadow-sim"]
