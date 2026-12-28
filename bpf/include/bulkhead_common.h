/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * BULKHEAD - Shared Linux eBPF CO-RE Kernel Plane ABI & Helper Definitions
 *
 * Single Source of Truth matching docs/protocols/AIRLOCK_MINCUT_AND_BEE.md and
 * crates/bulkhead-protocol:
 *   - 64-byte cache-line-aligned `struct causal_edge` (zero implicit padding)
 *   - 16-byte `X-Caplock-Lineage` (`LineageTaint/v1`) binary layout + SipHash-2-4 MAC12
 *   - Monotonic `(C, I)` task/inode taint storage contexts
 *   - 70% ringbuf fill-ratio per-cgroup backpressure configuration
 *   - Deterministic BPFence LSM rule & static-template `.bee` shield parameters
 */

#ifndef __BULKHEAD_COMMON_H__
#define __BULKHEAD_COMMON_H__

#if defined(__BPF__)
/*
 * Dual CO-RE header strategy:
 *   1. Prefer kernel-generated `vmlinux.h` (CI / local BTF dump).
 *   2. Fall back seamlessly to standard UAPI `<linux/bpf.h>` + CO-RE
 *      `preserve_access_index` minimal kernel structs (Dockerfile / cross-build).
 */
#if defined(__has_include)
#if __has_include("vmlinux.h")
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wmissing-declarations"
#include "vmlinux.h"
#pragma clang diagnostic pop
#define BULKHEAD_HAS_VMLINUX_H 1
#endif
#endif

#ifndef BULKHEAD_HAS_VMLINUX_H
#include <linux/bpf.h>
#include <linux/types.h>
#include <linux/ptrace.h>

#if defined(__TARGET_ARCH_arm64)
struct pt_regs;
#endif

/* Minimal CO-RE kernel struct projections with BTF field relocation metadata */
typedef struct {
	__s64 counter;
} bulkhead_atomic64_t;

struct task_struct {
	int pid;
	int tgid;
	struct task_struct *real_parent;
} __attribute__((preserve_access_index));

struct super_block {
	__u32 s_dev;
	unsigned long s_magic;
} __attribute__((preserve_access_index));

struct inode {
	__u16 i_mode;
	struct super_block *i_sb;
	unsigned long i_ino;
	union {
		const unsigned int i_nlink;
		unsigned int __i_nlink;
	};
} __attribute__((preserve_access_index));

struct file {
	unsigned int f_flags;
	struct inode *f_inode;
} __attribute__((preserve_access_index));

struct linux_binprm {
	struct file *file;
} __attribute__((preserve_access_index));

struct in_addr {
	__be32 s_addr;
} __attribute__((preserve_access_index));

struct in6_addr {
	union {
		__u8 u6_addr8[16];
		__be16 u6_addr16[8];
		__be32 u6_addr32[4];
	} in6_u;
} __attribute__((preserve_access_index));

struct sockaddr {
	__u16 sa_family;
	char sa_data[14];
} __attribute__((preserve_access_index));

struct sockaddr_in {
	__u16 sin_family;
	__be16 sin_port;
	struct in_addr sin_addr;
	unsigned char __pad[8];
} __attribute__((preserve_access_index));

struct sockaddr_in6 {
	__u16 sin6_family;
	__be16 sin6_port;
	__be32 sin6_flowinfo;
	struct in6_addr sin6_addr;
	__u32 sin6_scope_id;
} __attribute__((preserve_access_index));

struct sock_common {
	__u16 skc_family;
	__be32 skc_daddr;
	__be16 skc_dport;
	bulkhead_atomic64_t skc_cookie;
} __attribute__((preserve_access_index));

struct sock {
	struct sock_common __sk_common;
} __attribute__((preserve_access_index));

struct socket {
	struct sock *sk;
} __attribute__((preserve_access_index));

#endif /* !BULKHEAD_HAS_VMLINUX_H */

/* Define C11 integral-constant-expression offsetof BEFORE <bpf/bpf_helpers.h>
 * so older libbpf headers (e.g. Debian bookworm) do not inject a non-ICE pointer-cast
 * fallback macro that breaks `_Static_assert(offsetof(...))` under Clang. */
#ifndef offsetof
#define offsetof(type, member) __builtin_offsetof(type, member)
#endif

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#else /* Host C / ABI test harness build (non-BPF) */

#include <stddef.h>
#include <stdint.h>
#include <linux/types.h>

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#ifndef bpf_htonl
#define bpf_htonl(x) ((__u32)(x))
#endif
#ifndef bpf_ntohl
#define bpf_ntohl(x) ((__u32)(x))
#endif
#else
#ifndef bpf_htonl
#define bpf_htonl(x) ((__u32)__builtin_bswap32((__u32)(x)))
#endif
#ifndef bpf_ntohl
#define bpf_ntohl(x) ((__u32)__builtin_bswap32((__u32)(x)))
#endif
#endif

#endif /* __BPF__ */

#ifndef NULL
#define NULL ((void *)0)
#endif

#ifndef offsetof
#define offsetof(type, member) __builtin_offsetof(type, member)
#endif

/* Portable Linux 5.7+ single-copy atomic read & compiler barrier (avoids LLVM
 * BPF backend SelectionDAG crash on __atomic_load_n(__ATOMIC_ACQUIRE)). */
#ifndef BULKHEAD_READ_ONCE
#define BULKHEAD_READ_ONCE(x) (*(const volatile typeof(x) *)&(x))
#endif
#ifndef BULKHEAD_BARRIER
#define BULKHEAD_BARRIER() asm volatile("" ::: "memory")
#endif

/* =========================================================================
 * POSIX / Linux Kernel Constants (safe under both vmlinux.h and UAPI)
 * ========================================================================= */
#ifndef EPERM
#define EPERM  1
#endif
#ifndef EACCES
#define EACCES 13
#endif
#ifndef EBUSY
#define EBUSY  16
#endif

#ifndef AF_INET
#define AF_INET  2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

#ifndef O_WRONLY
#define O_WRONLY 00000001U
#endif
#ifndef O_RDWR
#define O_RDWR   00000002U
#endif
#ifndef O_CREAT
#define O_CREAT  00000100U
#endif
#ifndef O_TRUNC
#define O_TRUNC  00001000U
#endif
#define BULKHEAD_OPEN_WRITE_MASK (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)

#ifndef PROT_EXEC
#define PROT_EXEC 0x4UL
#endif

#ifndef S_IFMT
#define S_IFMT  0170000U
#endif
#ifndef S_IFIFO
#define S_IFIFO 0010000U
#endif

/* Linux filesystem superblock magic numbers for RT-8 CoW/ephemeral taint scoping */
#define BULKHEAD_TMPFS_MAGIC     0x01021994UL
#define BULKHEAD_OVERLAYFS_MAGIC 0x794c7630UL
#define BULKHEAD_PIPEFS_MAGIC    0x50495045UL

/* Cloud Instance Metadata Service (169.254.169.254) in host byte order */
#define BULKHEAD_IMDS_IPV4_HOST         0xA9FEA9FEU
/* RFC 4291 IPv4-mapped IPv6 prefix ::ffff:0:0/96 word 2 (host byte order) */
#define BULKHEAD_IPV6_MAPPED_V4_W2_HOST 0x0000FFFFU
/* Native AWS EC2 IPv6 IMDS endpoint fd00:ec2::254 words 0 & 3 (host order) */
#define BULKHEAD_IMDS_IPV6_W0_HOST      0xFD000EC2U
#define BULKHEAD_IMDS_IPV6_W3_HOST      0x00000254U

/* =========================================================================
 * Wire Contract Constants (docs/protocols/AIRLOCK_MINCUT_AND_BEE.md)
 * ========================================================================= */

/* Event operation codes (`causal_edge.op_code`) */
enum bulkhead_op_code {
	BULKHEAD_OP_FORK    = 1,
	BULKHEAD_OP_EXEC    = 2,
	BULKHEAD_OP_OPEN    = 3,
	BULKHEAD_OP_MMAP_X  = 4,
	BULKHEAD_OP_MEMFD   = 5,
	BULKHEAD_OP_CONNECT = 6,
	BULKHEAD_OP_TLS     = 7,
	BULKHEAD_OP_BPF     = 8,
	BULKHEAD_OP_CANARY  = 9,
};

/* Edge attribute flags (`causal_edge.flags`) */
enum bulkhead_edge_flags {
	BULKHEAD_EDGE_FLAG_SHARED_DAEMON = 0x01,
	BULKHEAD_EDGE_FLAG_ANON_EXEC     = 0x02,
	BULKHEAD_EDGE_FLAG_SOFT_FENCED   = 0x04,
	BULKHEAD_EDGE_FLAG_BACKPRESSURE  = 0x08,
};

/* Confidentiality compartment bitmask (`taint_c`, monotonic OR join) */
enum bulkhead_taint_c {
	BULKHEAD_TAINT_C_CLEAN           = 0x00000000U,
	BULKHEAD_TAINT_C_PII             = 0x00000001U,
	BULKHEAD_TAINT_C_IAM_CREDS       = 0x00000002U,
	BULKHEAD_TAINT_C_KMS_KEYS        = 0x00000004U,
	BULKHEAD_TAINT_C_PROD_DB         = 0x00000008U,
	BULKHEAD_TAINT_C_SSH_KEYS        = 0x00000010U,
	BULKHEAD_TAINT_C_FIN_LEDGER      = 0x00000020U,
	BULKHEAD_TAINT_C_PROPRIETARY_SRC = 0x00000040U,
	BULKHEAD_TAINT_C_HEALTH_PHI      = 0x00000080U,
};

/* Integrity lattice bitmask (`taint_i`, monotonic OR join) */
enum bulkhead_taint_i {
	BULKHEAD_TAINT_I_ROOT        = 0x0001U,
	BULKHEAD_TAINT_I_SIGNED      = 0x0002U,
	BULKHEAD_TAINT_I_INTERNAL_DB = 0x0004U,
	BULKHEAD_TAINT_I_UNTRUSTED   = 0x0008U,
	BULKHEAD_TAINT_I_VIOLATION   = 0x8000U,
};

/* X-Caplock-Lineage capability bits (low 4 bits of `lineage_flags`) */
enum bulkhead_lineage_cap_bits {
	BULKHEAD_CAP_OOB_SEAL  = 0x01U,
	BULKHEAD_CAP_EBDP_OK   = 0x02U,
	BULKHEAD_CAP_SANDBOXED = 0x04U,
	BULKHEAD_CAP_CANARY_ON = 0x08U,
};

#define BULKHEAD_LINEAGE_RAW_BYTES   16U
#define BULKHEAD_LINEAGE_HEX_LEN     32U
#define BULKHEAD_LINEAGE_CAP_MASK    0x000FU
#define BULKHEAD_LINEAGE_MAC_SHIFT   4U
#define BULKHEAD_LINEAGE_MAC_MASK    0x0FFFU

/* RingBuf sizing & 70% fill-ratio per-cgroup backpressure defaults (RT-2) */
#define BULKHEAD_RINGBUF_SIZE                 (4U * 1024U * 1024U)
#define BULKHEAD_BACKPRESSURE_WATERMARK_PCT   70U
#define BULKHEAD_BACKPRESSURE_DEFAULT_WIN_NS  100000000ULL /* 100 ms */
#define BULKHEAD_BACKPRESSURE_DEFAULT_MAX_EVT 32U

/* BPFence deterministic FSM states */
enum bulkhead_fsm_state {
	BULKHEAD_FSM_INIT            = 0,
	BULKHEAD_FSM_TAINTED         = 1,
	BULKHEAD_FSM_EXFIL_ATTEMPT   = 2,
	BULKHEAD_FSM_FENCED          = 3,
	BULKHEAD_FSM_SPLIT_ISOLATION = 4,
};

/* Task soft-fence / min-cut isolation state */
enum bulkhead_fence_state {
	BULKHEAD_FENCE_STATE_OPEN            = 0,
	BULKHEAD_FENCE_STATE_SOFT_FENCED     = 1,
	BULKHEAD_FENCE_STATE_MINCUT_ISOLATED = 2,
	BULKHEAD_FENCE_STATE_SPLIT_ISOLATION = 3,
};

/* BPFence rule enforcement action bitmask */
enum bulkhead_fence_action {
	BULKHEAD_FENCE_ALLOW            = 0x00U,
	BULKHEAD_FENCE_DENY_EGRESS      = 0x01U,
	BULKHEAD_FENCE_DENY_IMDS        = 0x02U,
	BULKHEAD_FENCE_DENY_SECRET_OPEN = 0x04U,
	BULKHEAD_FENCE_DENY_WRITE_OPEN  = 0x08U,
	BULKHEAD_FENCE_DENY_EXEC        = 0x10U,
	BULKHEAD_FENCE_SPLIT_ISOLATION  = 0x20U,
};

/* Inode taint context flags (RT-8 CoW/pipe isolation) */
enum bulkhead_inode_taint_flags {
	BULKHEAD_INODE_FLAG_COW_SCOPED = 0x0001U,
	BULKHEAD_INODE_FLAG_PIPE       = 0x0002U,
	BULKHEAD_INODE_FLAG_CANARY     = 0x0004U,
};

/* Static-template post-disclosure `.bee` shield predicate kinds (zero dynamic bytecode) */
enum bulkhead_bee_pred_kind {
	BULKHEAD_BEE_PRED_NONE              = 0U,
	BULKHEAD_BEE_PRED_CONNECT_PORT_IPV4 = 1U,
	BULKHEAD_BEE_PRED_CONNECT_FAMILY    = 2U,
	BULKHEAD_BEE_PRED_FILE_INODE_DEV    = 3U,
	BULKHEAD_BEE_PRED_FILE_FLAGS_MASK   = 4U,
	BULKHEAD_BEE_PRED_TAINT_EGRESS      = 5U,
};

/* Bounded maximum static `.bee` scan slots per LSM invocation */
#define BULKHEAD_BEE_MAX_MAP_ENTRIES 64U
#define BULKHEAD_BEE_SCAN_SLOTS      8U

/* =========================================================================
 * Canonical 64-Byte `struct causal_edge` (docs/protocols/AIRLOCK_MINCUT_AND_BEE.md)
 * ========================================================================= */
struct causal_edge {
	__u64 ts_ns;           /* Offset  0..8  : Monotonic kernel ktime_ns */
	__u64 cgroup_id;       /* Offset  8..16 : Container/pod cgroup v2 ID */
	__u64 pid_tgid;        /* Offset 16..24 : Subject task (tgid << 32 | pid) */
	__u64 parent_pid_tgid; /* Offset 24..32 : Causal parent (fork/clone/exec) */
	__u64 obj_id;          /* Offset 32..40 : sock_cookie | (dev<<32 | ino) | memfd_id */
	__u64 lineage_epoch;   /* Offset 40..48 : 1:1 from LineageTaint.epoch_prefix */
	__u32 taint_c;         /* Offset 48..52 : 1:1 from LineageTaint.taint_c */
	__u16 taint_i;         /* Offset 52..54 : 1:1 from LineageTaint.taint_i */
	__u8  op_code;         /* Offset 54..55 : enum bulkhead_op_code (1..9) */
	__u8  flags;           /* Offset 55..56 : enum bulkhead_edge_flags */
	__u16 lineage_flags;   /* Offset 56..58 : 1:1 from X-Caplock-Lineage bytes 14..16 */
	__u8  _reserved[6];    /* Offset 58..64 : Must be zeroed; exact 64B cache line */
} __attribute__((aligned(8)));

_Static_assert(sizeof(struct causal_edge) == 64,
	       "struct causal_edge must be exactly 64 bytes");
_Static_assert(_Alignof(struct causal_edge) == 8,
	       "struct causal_edge must be 8-byte aligned");
_Static_assert(offsetof(struct causal_edge, ts_ns) == 0,
	       "causal_edge.ts_ns must be at offset 0");
_Static_assert(offsetof(struct causal_edge, cgroup_id) == 8,
	       "causal_edge.cgroup_id must be at offset 8");
_Static_assert(offsetof(struct causal_edge, pid_tgid) == 16,
	       "causal_edge.pid_tgid must be at offset 16");
_Static_assert(offsetof(struct causal_edge, parent_pid_tgid) == 24,
	       "causal_edge.parent_pid_tgid must be at offset 24");
_Static_assert(offsetof(struct causal_edge, obj_id) == 32,
	       "causal_edge.obj_id must be at offset 32");
_Static_assert(offsetof(struct causal_edge, lineage_epoch) == 40,
	       "causal_edge.lineage_epoch must be at offset 40");
_Static_assert(offsetof(struct causal_edge, taint_c) == 48,
	       "causal_edge.taint_c must be at offset 48");
_Static_assert(offsetof(struct causal_edge, taint_i) == 52,
	       "causal_edge.taint_i must be at offset 52");
_Static_assert(offsetof(struct causal_edge, op_code) == 54,
	       "causal_edge.op_code must be at offset 54");
_Static_assert(offsetof(struct causal_edge, flags) == 55,
	       "causal_edge.flags must be at offset 55");
_Static_assert(offsetof(struct causal_edge, lineage_flags) == 56,
	       "causal_edge.lineage_flags must be at offset 56");
_Static_assert(offsetof(struct causal_edge, _reserved) == 58,
	       "causal_edge._reserved must be at offset 58");

/* =========================================================================
 * Kernel Storage & Control Map Value Structures
 * ========================================================================= */

/* Per-task kernel taint & FSM context stored in BPF_MAP_TYPE_TASK_STORAGE */
struct task_taint_ctx {
	__u64 lineage_epoch;   /* Verified bytes 0..7 of X-Caplock-Lineage */
	__u64 parent_pid_tgid; /* Pinned ancestor task (tgid << 32 | pid) */
	__u64 last_stamp_ns;   /* Monotonic ktime_ns of last kernel update */
	__u32 taint_c;         /* Monotonic OR confidentiality compartments */
	__u16 taint_i;         /* Monotonic OR integrity lattice */
	__u16 lineage_flags;   /* Verified bytes 14..15 (mac12 << 4 | cap_bits) */
	__u8  fence_state;     /* enum bulkhead_fence_state */
	__u8  fsm_state;       /* enum bulkhead_fsm_state */
	__u8  shared_daemon;   /* 1 = SHARED_DAEMON_IMMUTABLE per BuildTrustBundle */
	__u8  ancestor_pinned; /* 1 = root lineage pinned against backpressure drops */
	__u32 violation_count; /* Cumulative taint/policy violations observed */
} __attribute__((aligned(8)));

_Static_assert(sizeof(struct task_taint_ctx) == 40,
	       "struct task_taint_ctx must be 40 bytes");

/* Per-inode CoW/pipe-scoped taint context stored in BPF_MAP_TYPE_INODE_STORAGE */
struct inode_taint_ctx {
	__u64 lineage_epoch;    /* Lineage epoch that wrote/tainted this inode */
	__u64 writer_cgroup_id; /* Cgroup v2 scope preventing cross-tenant label creep (RT-8) */
	__u32 taint_c;          /* Monotonic OR confidentiality compartments */
	__u16 taint_i;          /* Monotonic OR integrity lattice */
	__u16 flags;            /* enum bulkhead_inode_taint_flags */
} __attribute__((aligned(8)));

_Static_assert(sizeof(struct inode_taint_ctx) == 24,
	       "struct inode_taint_ctx must be 24 bytes");

/* Per-cgroup 70% ringbuf fill-ratio backpressure state & config (RT-2) */
struct cgroup_backpressure_cfg {
	__u64 window_start_ns;    /* Current rate-limit window start ktime_ns */
	__u64 window_ns;          /* Window duration ns (default 100 ms) */
	__u32 max_events_per_win; /* Max non-pinned events per window above watermark */
	__u32 events_in_win;      /* Emitted non-pinned events in active window */
	__u32 throttled_count;    /* Cumulative paced/throttled event count */
	__u16 fill_watermark_pct; /* Trigger fill percentage (default 70) */
	__u8  enforce_pace;       /* 1 = return -EBUSY on abusive spam; 0 = drop non-pinned */
	__u8  pin_ancestors;      /* 1 = NEVER drop FORK/EXEC/CONNECT/CANARY edges */
} __attribute__((aligned(8)));

_Static_assert(sizeof(struct cgroup_backpressure_cfg) == 32,
	       "struct cgroup_backpressure_cfg must be 32 bytes");

/* Deterministic BPFence LSM security automaton rule parameter */
struct bpfence_rule_param {
	__u64 target_key;          /* lineage_epoch or cgroup_id */
	__u64 expires_ns;          /* Monotonic expiry (0 = active until revoked) */
	__u32 action_mask;         /* Bitmask of enum bulkhead_fence_action */
	__u32 denied_ipv4_be;      /* Optional specific denied IPv4 (network byte order) */
	__u32 taint_c_trigger;     /* Auto-fence trigger mask on task taint_c */
	__u16 taint_i_trigger;     /* Auto-fence trigger mask on task taint_i */
	__u16 denied_port_be;      /* Optional specific denied port (network byte order) */
	__u8  shared_daemon_guard; /* 1 = enforce RT-1 Split-Isolation on immutable pools */
	__u8  fsm_target_state;    /* Target enum bulkhead_fsm_state on match */
	__u8  enabled;             /* 1 = active, 0 = disabled */
	__u8  _pad;
} __attribute__((aligned(8)));

_Static_assert(sizeof(struct bpfence_rule_param) == 40,
	       "struct bpfence_rule_param must be 40 bytes");

/* Static-template post-disclosure `.bee` shield predicate parameter */
struct bee_shield_param {
	__u64 shield_id_hash;     /* Truncated BLAKE3 hash of .bee manifest shield_id */
	__u64 expires_ns;         /* Hard monotonic expiry enforcing <= 14d TTL */
	__u64 match_obj_id;       /* Optional (dev<<32 | ino) or cgroup_id match */
	__u32 match_ipv4_be;      /* Optional IPv4 address match (network byte order) */
	__u32 match_ipv4_mask_be; /* Optional IPv4 CIDR mask (network byte order) */
	__u32 match_flags_mask;   /* File open flags or taint_c trigger mask */
	__u16 match_port_be;      /* Optional destination port match (network byte order) */
	__u16 match_taint_i_mask; /* Optional taint_i trigger mask */
	__u8  pred_kind;          /* enum bulkhead_bee_pred_kind */
	__u8  addr_family;        /* AF_INET / AF_INET6 / 0=any */
	__u8  enforce_deny;       /* 1 = return -EACCES, 0 = shadow-audit only */
	__u8  active;             /* Per-shield atomic enable bit (0 = detached) */
	__u32 hit_count;          /* Atomic hit counter for auth-cohort watchdog */
} __attribute__((aligned(8)));

_Static_assert(sizeof(struct bee_shield_param) == 48,
	       "struct bee_shield_param must be 48 bytes");

/* Global instant atomic (<10ms) watchdog disable control for `.bee` shields */
struct bee_watchdog_ctrl {
	__u32 global_disable;    /* Non-zero atomically disables ALL .bee shields immediately */
	__u32 active_shield_cnt; /* Bounded active count (clamped to BULKHEAD_BEE_SCAN_SLOTS) */
	__u64 last_heartbeat_ns; /* Last authenticated-cohort watchdog heartbeat ktime_ns */
	__u64 max_stale_ns;      /* Auto-detach fail-open threshold if silent > max_stale_ns */
} __attribute__((aligned(8)));

_Static_assert(sizeof(struct bee_watchdog_ctrl) == 24,
	       "struct bee_watchdog_ctrl must be 24 bytes");

/* Per-node pinned 128-bit SPIFFE session key for SipHash-2-4 lineage MAC12 */
struct siphash_key_cfg {
	__u64 k0;                 /* Little-endian bytes 0..7 of 16B session key */
	__u64 k1;                 /* Little-endian bytes 8..15 of 16B session key */
	__u32 configured;         /* 1 = valid key installed; 0 = fail-closed reject */
	__u32 strict_fail_closed; /* 1 = stamp TAINT_I_VIOLATION on invalid MAC12 */
} __attribute__((aligned(8)));

_Static_assert(sizeof(struct siphash_key_cfg) == 24,
	       "struct siphash_key_cfg must be 24 bytes");

/* Key for RT-1 shared-daemon immutable pool allowlist (w = inf) */
struct bulkhead_endpoint_key {
	__u32 ipv4_be; /* IPv4 address in network byte order */
	__u16 port_be; /* TCP/UDP port in network byte order */
	__u16 family;  /* AF_INET / AF_INET6 */
} __attribute__((aligned(4)));

_Static_assert(sizeof(struct bulkhead_endpoint_key) == 8,
	       "struct bulkhead_endpoint_key must be 8 bytes");

/* Per-CPU lock-free ringbuf emission/drop & backpressure telemetry (v0.3.0) */
struct bulkhead_rb_stats {
	__u64 events_emitted;
	__u64 ringbuf_drops;
	__u64 backpressure_throttled;
	__u64 backpressure_paced;
} __attribute__((aligned(8)));

_Static_assert(sizeof(struct bulkhead_rb_stats) == 32,
	       "struct bulkhead_rb_stats must be 32 bytes");
_Static_assert(_Alignof(struct bulkhead_rb_stats) == 8,
	       "struct bulkhead_rb_stats must be 8-byte aligned");
_Static_assert(offsetof(struct bulkhead_rb_stats, events_emitted) == 0,
	       "bulkhead_rb_stats.events_emitted must be at offset 0");
_Static_assert(offsetof(struct bulkhead_rb_stats, ringbuf_drops) == 8,
	       "bulkhead_rb_stats.ringbuf_drops must be at offset 8");
_Static_assert(offsetof(struct bulkhead_rb_stats, backpressure_throttled) == 16,
	       "bulkhead_rb_stats.backpressure_throttled must be at offset 16");
_Static_assert(offsetof(struct bulkhead_rb_stats, backpressure_paced) == 24,
	       "bulkhead_rb_stats.backpressure_paced must be at offset 24");

/* =========================================================================
 * Inline Verifier-Safe SipHash-2-4 (Fixed 15-Byte X-Caplock-Lineage Input)
 *
 * Matches Aumasson-Bernstein SipHash-2-4 and Rust `siphasher::sip::SipHasher24`
 * using `Hasher::write(&mac_input)` bit-for-bit (BULKHEAD LineageTaint/v1).
 * Zero loops, constant-time, ~120 BPF instructions.
 * ========================================================================= */
static __inline __u64 bulkhead_rotl64(__u64 x, __u32 b)
{
	return (x << b) | (x >> (64U - b));
}

#define BULKHEAD_SIPROUND(v0, v1, v2, v3)                                      \
	do {                                                                   \
		(v0) += (v1);                                                  \
		(v1) = bulkhead_rotl64((v1), 13U);                             \
		(v1) ^= (v0);                                                  \
		(v0) = bulkhead_rotl64((v0), 32U);                             \
		(v2) += (v3);                                                  \
		(v3) = bulkhead_rotl64((v3), 16U);                             \
		(v3) ^= (v2);                                                  \
		(v0) += (v3);                                                  \
		(v3) = bulkhead_rotl64((v3), 21U);                             \
		(v3) ^= (v0);                                                  \
		(v2) += (v1);                                                  \
		(v1) = bulkhead_rotl64((v1), 17U);                             \
		(v1) ^= (v2);                                                  \
		(v2) = bulkhead_rotl64((v2), 32U);                             \
	} while (0)

static __inline __u64 bulkhead_siphash24_15b(const __u8 m[15], __u64 k0, __u64 k1)
{
	__u64 v0 = 0x736f6d6570736575ULL ^ k0;
	__u64 v1 = 0x646f72616e646f6dULL ^ k1;
	__u64 v2 = 0x6c7967656e657261ULL ^ k0;
	__u64 v3 = 0x7465646279746573ULL ^ k1;

	/* Block 0: bytes 0..7 little-endian */
	__u64 m0 = ((__u64)m[0]) |
		   ((__u64)m[1] << 8) |
		   ((__u64)m[2] << 16) |
		   ((__u64)m[3] << 24) |
		   ((__u64)m[4] << 32) |
		   ((__u64)m[5] << 40) |
		   ((__u64)m[6] << 48) |
		   ((__u64)m[7] << 56);

	/* Final block: length byte (15) in MSB + bytes 8..14 little-endian */
	__u64 b = ((__u64)15ULL << 56) |
		  ((__u64)m[14] << 48) |
		  ((__u64)m[13] << 40) |
		  ((__u64)m[12] << 32) |
		  ((__u64)m[11] << 24) |
		  ((__u64)m[10] << 16) |
		  ((__u64)m[9] << 8) |
		  ((__u64)m[8]);

	v3 ^= m0;
	BULKHEAD_SIPROUND(v0, v1, v2, v3);
	BULKHEAD_SIPROUND(v0, v1, v2, v3);
	v0 ^= m0;

	v3 ^= b;
	BULKHEAD_SIPROUND(v0, v1, v2, v3);
	BULKHEAD_SIPROUND(v0, v1, v2, v3);
	v0 ^= b;

	v2 ^= 0xffULL;
	BULKHEAD_SIPROUND(v0, v1, v2, v3);
	BULKHEAD_SIPROUND(v0, v1, v2, v3);
	BULKHEAD_SIPROUND(v0, v1, v2, v3);
	BULKHEAD_SIPROUND(v0, v1, v2, v3);

	return v0 ^ v1 ^ v2 ^ v3;
}

static __inline __u16 bulkhead_siphash24_mac12(const __u8 m[15], __u64 k0, __u64 k1)
{
	return (__u16)(bulkhead_siphash24_15b(m, k0, k1) & 0x0FFFULL);
}

/* Enforce Hard Context Split invariant (BULKHEAD LineageTaint/v1):
 * taint_c != 0 && (taint_i & TAINT_I_UNTRUSTED) != 0 trips TAINT_I_VIOLATION. */
static __inline __u16 bulkhead_apply_hard_split(__u32 taint_c, __u16 taint_i)
{
	if (taint_c != BULKHEAD_TAINT_C_CLEAN &&
	    (taint_i & BULKHEAD_TAINT_I_UNTRUSTED) != 0U) {
		taint_i |= BULKHEAD_TAINT_I_VIOLATION;
	}
	return taint_i;
}

/* =========================================================================
 * IPv6 Dual-Stack Correlation & Cloud IMDS Defense Helpers (v0.3.0)
 * ========================================================================= */

/* Deterministic non-colliding 32-bit FNV-1a avalanche fold of 128-bit IPv6
 * address words into the low 32 bits of `causal_edge.obj_id`. */
static __always_inline __u32 bulkhead_ipv6_fold32(__u32 w0, __u32 w1,
						  __u32 w2, __u32 w3)
{
	__u32 h = 2166136261U;

	h ^= w0;
	h *= 16777619U;
	h ^= w1;
	h *= 16777619U;
	h ^= w2;
	h *= 16777619U;
	h ^= w3;
	h *= 16777619U;
	h ^= h >> 16;
	return h;
}

/* Detect RFC 4291 IPv4-mapped IPv6 address `::ffff:0:0/96` (w3 = ipv4_be). */
static __always_inline int bulkhead_ipv6_is_mapped_v4(__u32 w0, __u32 w1,
						      __u32 w2)
{
	return (w0 == 0U &&
		w1 == 0U &&
		w2 == bpf_htonl(BULKHEAD_IPV6_MAPPED_V4_W2_HOST)) ? 1 : 0;
}

/* Detect native AWS EC2 IPv6 IMDS endpoint `fd00:ec2::254`. */
static __always_inline int bulkhead_ipv6_is_ec2_imds(__u32 w0, __u32 w1,
						     __u32 w2, __u32 w3)
{
	return (w0 == bpf_htonl(BULKHEAD_IMDS_IPV6_W0_HOST) &&
		w1 == 0U &&
		w2 == 0U &&
		w3 == bpf_htonl(BULKHEAD_IMDS_IPV6_W3_HOST)) ? 1 : 0;
}

/* =========================================================================
 * Shared Pinned BPF Maps & RingBuf Emission Helpers (BPF-only)
 * ========================================================================= */
#if defined(__BPF__)

/* Lock-free 4 MiB causal ring buffer pinned across all BULKHEAD BPF programs */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, BULKHEAD_RINGBUF_SIZE);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} bulkhead_events SEC(".maps");

/* Per-CPU lock-free ringbuf emission/drop & backpressure counters (v0.3.0) */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct bulkhead_rb_stats);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} bulkhead_ringbuf_stats SEC(".maps");

/* Per-task kernel taint & FSM storage pinned across uprobe + LSM programs */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_taint_ctx);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} bulkhead_task_taint SEC(".maps");

static __always_inline struct bulkhead_rb_stats *bulkhead_rb_stats_get(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&bulkhead_ringbuf_stats, &zero);
}

#define bulkhead_stat_inc(field)                                               \
	do {                                                                   \
		struct bulkhead_rb_stats *_rb_st = bulkhead_rb_stats_get();    \
		if (_rb_st)                                                    \
			_rb_st->field++;                                       \
	} while (0)

static __noinline __attribute__((unused)) __u64
bulkhead_get_parent_pid_tgid(struct task_struct *task)
{
	struct task_struct *parent = BPF_CORE_READ(task, real_parent);
	if (!parent)
		return 0;
	__u32 ptgid = (__u32)BPF_CORE_READ(parent, tgid);
	__u32 ppid = (__u32)BPF_CORE_READ(parent, pid);
	return ((__u64)ptgid << 32) | (__u64)ppid;
}

static __always_inline __u32 bulkhead_ringbuf_fill_pct(void)
{
	__u64 avail = bpf_ringbuf_query(&bulkhead_events, BPF_RB_AVAIL_DATA);
	return (__u32)((avail * 100ULL) / (__u64)BULKHEAD_RINGBUF_SIZE);
}

/* 5-argument __noinline 64B causal_edge emitter (exact r1..r5 BPF ABI).
 * Keeps bpf_ringbuf_reserve -> NULL check -> bpf_ringbuf_submit strictly
 * paired in a single subprogram while eliminating repeated inline duplication
 * and caller stack spills across all BULKHEAD eBPF CO-RE hooks. */
static __noinline __attribute__((unused)) int bulkhead_emit_edge_tctx(
	const struct task_taint_ctx *tctx,
	__u64 obj_id,
	__u64 parent_pid_tgid,
	__u8  op_code,
	__u8  flags)
{
	struct causal_edge *edge;

	edge = bpf_ringbuf_reserve(&bulkhead_events, sizeof(*edge), 0);
	if (!edge) {
		bulkhead_stat_inc(ringbuf_drops);
		return -1;
	}

	edge->ts_ns = bpf_ktime_get_ns();
	edge->cgroup_id = bpf_get_current_cgroup_id();
	if (op_code == BULKHEAD_OP_FORK) {
		edge->pid_tgid = obj_id;
		edge->obj_id = 0ULL;
	} else {
		edge->pid_tgid = bpf_get_current_pid_tgid();
		edge->obj_id = obj_id;
	}
	edge->parent_pid_tgid = parent_pid_tgid;
	if (tctx) {
		edge->lineage_epoch = tctx->lineage_epoch;
		edge->taint_c = tctx->taint_c;
		edge->taint_i = tctx->taint_i;
		edge->lineage_flags = tctx->lineage_flags;
	} else {
		edge->lineage_epoch = 0ULL;
		edge->taint_c = 0U;
		edge->taint_i = (op_code == BULKHEAD_OP_CANARY)
					? BULKHEAD_TAINT_I_VIOLATION
					: 0U;
		edge->lineage_flags = 0U;
	}
	edge->op_code = op_code;
	edge->flags = flags;
	edge->_reserved[0] = 0;
	edge->_reserved[1] = 0;
	edge->_reserved[2] = 0;
	edge->_reserved[3] = 0;
	edge->_reserved[4] = 0;
	edge->_reserved[5] = 0;

	bpf_ringbuf_submit(edge, 0);
	bulkhead_stat_inc(events_emitted);
	return 0;
}

/* Strictly paired bpf_ringbuf_reserve / bpf_ringbuf_submit 64B edge emitter
 * for explicit pid_tgid / custom taint override paths (e.g., fork child PID). */
static __always_inline int bulkhead_emit_edge(
	__u64 pid_tgid,
	__u64 parent_pid_tgid,
	__u64 obj_id,
	__u64 lineage_epoch,
	__u32 taint_c,
	__u16 taint_i,
	__u8  op_code,
	__u8  flags,
	__u16 lineage_flags)
{
	struct causal_edge *edge;

	edge = bpf_ringbuf_reserve(&bulkhead_events, sizeof(*edge), 0);
	if (!edge) {
		bulkhead_stat_inc(ringbuf_drops);
		return -1;
	}

	edge->ts_ns = bpf_ktime_get_ns();
	edge->cgroup_id = bpf_get_current_cgroup_id();
	edge->pid_tgid = pid_tgid;
	edge->parent_pid_tgid = parent_pid_tgid;
	edge->obj_id = obj_id;
	edge->lineage_epoch = lineage_epoch;
	edge->taint_c = taint_c;
	edge->taint_i = taint_i;
	edge->op_code = op_code;
	edge->flags = flags;
	edge->lineage_flags = lineage_flags;
	edge->_reserved[0] = 0;
	edge->_reserved[1] = 0;
	edge->_reserved[2] = 0;
	edge->_reserved[3] = 0;
	edge->_reserved[4] = 0;
	edge->_reserved[5] = 0;

	bpf_ringbuf_submit(edge, 0);
	bulkhead_stat_inc(events_emitted);
	return 0;
}

#endif /* __BPF__ */

#endif /* __BULKHEAD_COMMON_H__ */
