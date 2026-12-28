# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# BULKHEAD - Static Linux eBPF CO-RE Kernel Plane Build & Verification Makefile
#
# Aligns cleanly with:
#   - .github/workflows/ebpf-verify.yml (CI Ubuntu 24.04 + vmlinux.h + <4096 insn cap)
#   - Dockerfile Stage 1 (Debian bookworm-slim + no-vmlinux CO-RE fallback)
#   - Root Makefile (`make bpf`, `make bpf-verify`)

SHELL := /bin/bash

CLANG        ?= $(shell command -v clang || command -v clang-18 || command -v clang-16 || echo clang)
LLVM_READELF ?= $(shell command -v llvm-readelf || command -v llvm-readelf-18 || command -v llvm-readelf-16 || echo llvm-readelf)
LLVM_OBJDUMP ?= $(shell command -v llvm-objdump || command -v llvm-objdump-18 || command -v llvm-objdump-16 || echo llvm-objdump)
BPFTOOL      ?= $(shell command -v bpftool || echo bpftool)
PYTHON3      ?= python3

UNAME_M := $(shell uname -m)
ifeq ($(UNAME_M),aarch64)
  ARCH ?= arm64
  SYS_INC_DIR ?= /usr/include/aarch64-linux-gnu
else
  ARCH ?= x86
  SYS_INC_DIR ?= /usr/include/x86_64-linux-gnu
endif

# Automatically locate libbpf headers if /usr/include/bpf is not installed locally
LIBBPF_INC := $(shell \
  if [ -f /usr/include/bpf/bpf_helpers.h ]; then \
    echo ""; \
  else \
    cand="/usr/src/linux-headers-$$(uname -r)/tools/bpf/resolve_btfids/libbpf/include"; \
    if [ -f "$$cand/bpf/bpf_helpers.h" ]; then echo "-I$$cand"; fi; \
  fi)

BPF_CFLAGS := -target bpf -O2 -g -Wall -Werror \
              -D__TARGET_ARCH_$(ARCH) \
              -I$(SYS_INC_DIR) \
              $(LIBBPF_INC) \
              -I. -Iinclude

BPF_MAX_INSNS := 4096

BPF_SRCS := agentsight_tls.bpf.c \
            actplane_lsm.bpf.c \
            bpfence_fsm.bpf.c

BPF_OBJS := $(BPF_SRCS:.c=.o)
BPF_HDRS := include/bulkhead_common.h

.PHONY: all vmlinux verify audit clean

all: $(BPF_OBJS)

## Generate kernel BTF header (vmlinux.h) if /sys/kernel/btf/vmlinux is present
vmlinux: vmlinux.h

vmlinux.h:
	@if [ -f /sys/kernel/btf/vmlinux ] && command -v $(BPFTOOL) >/dev/null 2>&1; then \
		echo "==> Dumping /sys/kernel/btf/vmlinux -> vmlinux.h"; \
		$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@; \
	else \
		echo "==> /sys/kernel/btf/vmlinux or bpftool unavailable; building with CO-RE fallback structs"; \
	fi

%.bpf.o: %.bpf.c $(BPF_HDRS)
	@command -v $(CLANG) >/dev/null 2>&1 || { \
		echo "ERROR: clang not found. Install clang + libbpf-dev or build via Docker."; \
		exit 1; \
	}
	@echo "==> Compiling $< -> $@"
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

## Validate compiled BPF ELF machine, .BTF, .maps, license, and <4096 instruction cap
verify: $(BPF_OBJS)
	@for obj in $(BPF_OBJS); do \
		echo "==> Validating $$obj"; \
		$(LLVM_READELF) -h "$$obj" | grep -qE "Linux BPF|EM_BPF"; \
		$(LLVM_READELF) -S "$$obj" | grep -q "\.BTF"; \
		$(LLVM_READELF) -S "$$obj" | grep -q "\.maps"; \
		$(LLVM_READELF) -S "$$obj" | grep -q "license"; \
		INSN_COUNT=$$($(LLVM_OBJDUMP) -d "$$obj" | grep -cE '^[[:space:]]+[0-9]+:' || true); \
		echo "    Instructions in $$obj: $$INSN_COUNT (cap: $(BPF_MAX_INSNS))"; \
		if [ "$$INSN_COUNT" -gt "$(BPF_MAX_INSNS)" ]; then \
			echo "ERROR: $$obj exceeds $(BPF_MAX_INSNS)-instruction static TCB cap ($$INSN_COUNT)"; \
			exit 1; \
		fi; \
	done
	@echo "==> All eBPF CO-RE objects passed ELF/BTF/TCB verification."

## Run static verifier & 64-byte wire-contract ABI auditor (works with or without clang)
audit:
	$(PYTHON3) verifier_audit.py

clean:
	rm -f $(BPF_OBJS) *.skel.h vmlinux.h
