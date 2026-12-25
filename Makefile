.PHONY: all check fmt clippy test build bpf bpf-verify docker helm-lint clean

CARGO ?= cargo
CLANG ?= clang
BPFTOOL ?= bpftool
ARCH ?= x86
BPF_CFLAGS := -target bpf -O2 -g -Wall -Werror -D__TARGET_ARCH_$(ARCH) -I/usr/include/$(shell uname -m)-linux-gnu -Ibpf
BPF_SRCS := $(wildcard bpf/*.bpf.c)
BPF_OBJS := $(BPF_SRCS:.c=.o)

all: check test

## Run cargo check across all 8 workspace crates
check:
	$(CARGO) check --workspace --all-targets

## Verify rustfmt compliance
fmt:
	$(CARGO) fmt --all -- --check

## Run clippy with warnings denied
clippy:
	$(CARGO) clippy --workspace --all-targets -- -D warnings

## Run native Rust workspace unit & integration tests (zero clang required)
test:
	$(CARGO) test --workspace

## Build release binaries (bulkhead CLI + bulkheadd daemon)
build:
	$(CARGO) build --release -p bulkhead-cli -p bulkhead-daemon

## Compile static eBPF CO-RE objects (requires clang + llvm + libbpf-dev or Docker)
bpf: $(BPF_OBJS)
	@if [ -z "$(BPF_SRCS)" ]; then \
		echo "No bpf/*.bpf.c sources found yet."; \
	fi

bpf/%.bpf.o: bpf/%.bpf.c
	@command -v $(CLANG) >/dev/null 2>&1 || { echo "clang not installed locally; use 'make docker' to build CO-RE BPF objects"; exit 1; }
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

## Validate compiled BPF ELF sections, BTF presence, and <4096 instruction cap
bpf-verify: bpf
	@for obj in $(BPF_OBJS); do \
		echo "Verifying $$obj..."; \
		llvm-readelf -h "$$obj" | grep -qE "Linux BPF|EM_BPF"; \
		llvm-readelf -S "$$obj" | grep -q "\.BTF"; \
	done
	python3 bpf/verifier_audit.py

## Build multi-stage container image (compiles bpf/*.bpf.o + Rust daemon)
docker:
	docker build -t bulkhead:local .

## Lint Kubernetes Helm chart
helm-lint:
	helm lint deploy/helm/bulkhead
	helm template bulkhead deploy/helm/bulkhead >/dev/null

clean:
	$(CARGO) clean
	rm -f bpf/*.bpf.o bpf/*.skel.h bpf/vmlinux.h
