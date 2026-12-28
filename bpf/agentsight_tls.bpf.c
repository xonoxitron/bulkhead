/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * BULKHEAD - AgentSight TLS Boundary Uprobes (`agentsight_tls.bpf.c`)
 *
 * Authentic CO-RE uprobe/uretprobe hooks on OpenSSL/BoringSSL SSL_write & SSL_read
 * plaintext boundaries:
 *   1. Verifier-bounded scan (<= 64 outer iterations, 4 lanes/step = 256B window)
 *      stored in a BPF_MAP_TYPE_PERCPU_ARRAY scratch buffer (zero stack bloat)
 *      locating `X-Caplock-Lineage: <32-lowercase-hex>` (case-insensitive header).
 *   2. Decodes 32 lowercase ASCII hex chars into exact 16 raw bytes:
 *        epoch_prefix (u64 BE), taint_c (u32 BE), taint_i (u16 BE), flags (u16 BE).
 *   3. Verifies 12-bit truncated SipHash-2-4 MAC (`flags >> 4`) over 15-byte
 *      `mac_input` (`bytes[0..13] || (flags & 0x0F)`) against per-node pinned
 *      SPIFFE session key (`bulkhead_siphash_key`).
 *   4. Monotonically joins verified `(C, I)` taint into `BPF_MAP_TYPE_TASK_STORAGE`
 *      (`bulkhead_task_taint`) and emits a 64-byte `BULKHEAD_OP_TLS` `causal_edge`.
 */

#include "include/bulkhead_common.h"

#define AGENTSIGHT_SCAN_WINDOW      256U
#define AGENTSIGHT_SCRATCH_CAP      320U
#define AGENTSIGHT_SCAN_MAX_STEPS   64U  /* 64 * 4 = 256 byte header window */
#define AGENTSIGHT_HDR_PREFIX_LEN   18U  /* strlen("x-caplock-lineage:") */
#define AGENTSIGHT_MIN_FRAME_LEN    (AGENTSIGHT_HDR_PREFIX_LEN + BULKHEAD_LINEAGE_HEX_LEN)
#define AGENTSIGHT_MAX_VAL_OFF      (AGENTSIGHT_SCAN_WINDOW - BULKHEAD_LINEAGE_HEX_LEN)

#define AGENTSIGHT_TLS_DIR_WRITE    1U
#define AGENTSIGHT_TLS_DIR_READ     2U

/* Pending SSL_read arguments bridged from uprobe entry to uretprobe exit */
struct tls_read_args {
	__u64 buf_ptr;
	__u32 req_len;
	__u32 _pad;
};

/* Per-CPU scan scratch buffer preventing 512-byte BPF stack overflow */
struct tls_scan_scratch {
	__u8 buf[AGENTSIGHT_SCRATCH_CAP];
};

/* Per-node pinned 128-bit SPIFFE session key for SipHash-2-4 MAC12 check */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct siphash_key_cfg);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} bulkhead_siphash_key SEC(".maps");

/* In-flight SSL_read(ssl, buf, num) argument correlation map */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, struct tls_read_args);
} agentsight_active_reads SEC(".maps");

/* Per-CPU scratch space for bounded TLS plaintext header scanning */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct tls_scan_scratch);
} agentsight_scan_scratch SEC(".maps");

/* 64-bit SWAR ASCII case-fold constants for "caplock-" (bytes 2..9) and
 * "lineage:" (bytes 10..17). Punctuation bytes '-' (0x2d) and ':' (0x3a) stay
 * UNMASKED (0x00 in mask) so 0x20 bit folding can NEVER alias '\r' or 0x1a. */
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#define AGENTSIGHT_SWAR_MASK 0x2020202020202000ULL
#define AGENTSIGHT_SWAR_W1   0x6361706c6f636b2dULL /* "caplock-" BE */
#define AGENTSIGHT_SWAR_W2   0x6c696e656167653aULL /* "lineage:" BE */
#else
#define AGENTSIGHT_SWAR_MASK 0x0020202020202020ULL
#define AGENTSIGHT_SWAR_W1   0x2d6b636f6c706163ULL /* "caplock-" LE */
#define AGENTSIGHT_SWAR_W2   0x3a656761656e696cULL /* "lineage:" LE */
#endif

/* Case-insensitive ASCII match for 18-byte "x-caplock-lineage:" at buf[off].
 * Caller guarantees buf has AGENTSIGHT_SCRATCH_CAP (320) bytes; mask keeps
 * off <= 255 so off + 17 <= 272 < 320 is statically verifier-proven in bounds.
 * Uses __builtin_memcpy for strict C alignment safety (zero unaligned UB). */
static __noinline int agentsight_match_hdr(const __u8 *buf, __u32 off)
{
	__u64 w1;
	__u64 w2;

	off &= 0xFFU;

	/* Fast 2-byte prefilter rejects >99.9% of non-header offsets immediately */
	if ((buf[off] | 0x20U) != 'x' || buf[off + 1U] != '-')
		return 0;

	/* 64-bit SWAR compare on bytes 2..9 ("caplock-") and 10..17 ("lineage:") */
	__builtin_memcpy(&w1, buf + off + 2U, sizeof(w1));
	if ((w1 | AGENTSIGHT_SWAR_MASK) != AGENTSIGHT_SWAR_W1)
		return 0;

	__builtin_memcpy(&w2, buf + off + 10U, sizeof(w2));
	if ((w2 | AGENTSIGHT_SWAR_MASK) != AGENTSIGHT_SWAR_W2)
		return 0;

	return 1;
}

/* Strict lowercase ASCII hex nibble decoder per BULKHEAD LineageTaint/v1
 * (rejects uppercase A-F, whitespace, 0x prefix). Returns -1 on invalid byte. */
static __always_inline int agentsight_hex_nibble(__u8 c)
{
	if (c >= '0' && c <= '9')
		return (int)(c - '0');
	if (c >= 'a' && c <= 'f')
		return (int)(c - 'a' + 10);
	return -1;
}

/* Decode 32 strict lowercase hex chars at buf[val_off..val_off+31] into raw[16] */
static __noinline int agentsight_decode_hex16(const __u8 *buf, __u32 val_off, __u8 raw[16])
{
	if (val_off > AGENTSIGHT_MAX_VAL_OFF)
		return -1;

	/* Fixed 16-iteration bounded loop (verifier-trivial) */
	for (__u32 i = 0; i < BULKHEAD_LINEAGE_RAW_BYTES; i++) {
		__u32 idx = (val_off + (i << 1)) & 0xFFU;
		if (idx + 1U >= AGENTSIGHT_SCAN_WINDOW)
			return -1;

		int hi = agentsight_hex_nibble(buf[idx]);
		int lo = agentsight_hex_nibble(buf[idx + 1U]);
		if (hi < 0 || lo < 0)
			return -1;

		raw[i] = (__u8)(((unsigned int)hi << 4) | (unsigned int)lo);
	}
	return 0;
}

/* Shared verifier-bounded TLS plaintext scanner, SipHash-2-4 verifier, and
 * BPF_MAP_TYPE_TASK_STORAGE stamper. Kept __noinline to prevent 2x code bloat
 * across SSL_write and SSL_read hooks (well under 4096-instruction TCB cap). */
static __noinline int agentsight_scan_tls_buf(const void *user_buf, __u32 buf_len, __u8 dir)
{
	__u32 zero = 0;
	struct tls_scan_scratch *scratch;
	struct siphash_key_cfg *key_cfg;
	struct task_struct *cur_task;
	struct task_taint_ctx *tctx;
	__u32 copy_len;
	__u32 found_off = 0xFFFFFFFFU;
	__u32 val_off;
	__u8 raw[BULKHEAD_LINEAGE_RAW_BYTES];
	__u16 lineage_flags;
	__u8 cap_bits;
	__u16 received_mac12;
	__u16 expected_mac12;
	__u64 emit_parent;
	__u8 edge_flags = 0;

	if (!user_buf || buf_len < AGENTSIGHT_MIN_FRAME_LEN)
		return 0;

	scratch = bpf_map_lookup_elem(&agentsight_scan_scratch, &zero);
	if (!scratch)
		return 0;

	copy_len = buf_len;
	if (copy_len > AGENTSIGHT_SCAN_WINDOW)
		copy_len = AGENTSIGHT_SCAN_WINDOW;
	/* Explicit verifier range barrier for Linux 5.7–5.15 ARG_CONST_SIZE_OR_ZERO */
	asm volatile("" : "+r"(copy_len));
	if (copy_len == 0U || copy_len > AGENTSIGHT_SCAN_WINDOW)
		return 0;

	if (bpf_probe_read_user(scratch->buf, copy_len, user_buf) < 0)
		return 0;

	/* Bounded outer scan: strictly <= 64 iterations, 4 byte offsets per step */
	for (__u32 step = 0; step < AGENTSIGHT_SCAN_MAX_STEPS; step++) {
		__u32 base = step << 2;
		if (base + AGENTSIGHT_MIN_FRAME_LEN > copy_len)
			break;

		if (agentsight_match_hdr(scratch->buf, base)) {
			found_off = base;
			break;
		}
		if (agentsight_match_hdr(scratch->buf, base + 1U)) {
			found_off = base + 1U;
			break;
		}
		if (agentsight_match_hdr(scratch->buf, base + 2U)) {
			found_off = base + 2U;
			break;
		}
		if (agentsight_match_hdr(scratch->buf, base + 3U)) {
			found_off = base + 3U;
			break;
		}
	}

	if (found_off == 0xFFFFFFFFU || found_off > AGENTSIGHT_SCAN_WINDOW)
		return 0;

	/* Skip optional HTTP OWS (up to 2 space/tab bytes after ':') without loops */
	val_off = found_off + AGENTSIGHT_HDR_PREFIX_LEN;
	if (val_off < copy_len && val_off < AGENTSIGHT_SCAN_WINDOW) {
		__u32 ows_idx = val_off & 0xFFU;
		__u8 ch = scratch->buf[ows_idx];
		if (ch == ' ' || ch == '\t')
			val_off++;
	}
	if (val_off < copy_len && val_off < AGENTSIGHT_SCAN_WINDOW) {
		__u32 ows_idx = val_off & 0xFFU;
		__u8 ch = scratch->buf[ows_idx];
		if (ch == ' ' || ch == '\t')
			val_off++;
	}

	if (val_off > AGENTSIGHT_MAX_VAL_OFF ||
	    val_off + BULKHEAD_LINEAGE_HEX_LEN > copy_len)
		return 0;

	if (agentsight_decode_hex16(scratch->buf, val_off, raw) < 0)
		return 0;

	/* Extract trailing 2-byte lineage_flags first, then overwrite raw[14] in-place
	 * so raw[0..14] holds the exact 15-byte SipHash-2-4 input without a stack copy. */
	lineage_flags = (__u16)(((__u16)raw[14] << 8) | (__u16)raw[15]);
	cap_bits = (__u8)(lineage_flags & BULKHEAD_LINEAGE_CAP_MASK);
	received_mac12 = (__u16)((lineage_flags >> BULKHEAD_LINEAGE_MAC_SHIFT) &
				 BULKHEAD_LINEAGE_MAC_MASK);
	raw[14] = cap_bits;

	key_cfg = bpf_map_lookup_elem(&bulkhead_siphash_key, &zero);
	if (!key_cfg || !key_cfg->configured)
		return 0;

	expected_mac12 = bulkhead_siphash24_mac12(raw, key_cfg->k0, key_cfg->k1);

	cur_task = bpf_get_current_task_btf();
	tctx = bpf_task_storage_get(&bulkhead_task_taint, cur_task, NULL,
				    BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!tctx)
		return 0;

	/* Constant-time MAC12 verification: fail-closed against forged taint headers */
	if ((received_mac12 ^ expected_mac12) != 0U) {
		if (!key_cfg->strict_fail_closed)
			return 0;

		tctx->taint_i |= BULKHEAD_TAINT_I_VIOLATION;
		tctx->violation_count++;
		tctx->last_stamp_ns = bpf_ktime_get_ns();
		tctx->ancestor_pinned = 1U;
		edge_flags = BULKHEAD_EDGE_FLAG_SOFT_FENCED;
		emit_parent = bulkhead_get_parent_pid_tgid(cur_task);
	} else {
		/* Decode big-endian fields from untouched raw[0..13] only on valid MAC */
		__u64 epoch_prefix = ((__u64)raw[0] << 56) |
				     ((__u64)raw[1] << 48) |
				     ((__u64)raw[2] << 40) |
				     ((__u64)raw[3] << 32) |
				     ((__u64)raw[4] << 24) |
				     ((__u64)raw[5] << 16) |
				     ((__u64)raw[6] << 8) |
				     ((__u64)raw[7]);

		__u32 taint_c = ((__u32)raw[8] << 24) |
				((__u32)raw[9] << 16) |
				((__u32)raw[10] << 8) |
				((__u32)raw[11]);

		__u16 taint_i = (__u16)(((__u16)raw[12] << 8) | (__u16)raw[13]);

		/* Monotonic (C, I) lattice join into kernel BPF_MAP_TYPE_TASK_STORAGE:
		 * compromised user space can NEVER clear existing confidentiality/integrity taint. */
		tctx->lineage_epoch = epoch_prefix;
		tctx->taint_c |= taint_c;
		tctx->taint_i = bulkhead_apply_hard_split(tctx->taint_c,
							  (__u16)(tctx->taint_i | taint_i));
		tctx->lineage_flags = lineage_flags;
		tctx->last_stamp_ns = bpf_ktime_get_ns();
		if (tctx->parent_pid_tgid == 0ULL)
			tctx->parent_pid_tgid = bulkhead_get_parent_pid_tgid(cur_task);

		if ((tctx->taint_i & BULKHEAD_TAINT_I_VIOLATION) != 0U) {
			tctx->violation_count++;
			if (tctx->fsm_state < BULKHEAD_FSM_EXFIL_ATTEMPT)
				tctx->fsm_state = BULKHEAD_FSM_EXFIL_ATTEMPT;
		} else if ((tctx->taint_c != BULKHEAD_TAINT_C_CLEAN ||
			    (tctx->taint_i & BULKHEAD_TAINT_I_UNTRUSTED) != 0U) &&
			   tctx->fsm_state < BULKHEAD_FSM_TAINTED) {
			tctx->fsm_state = BULKHEAD_FSM_TAINTED;
		}

		if (tctx->taint_c != BULKHEAD_TAINT_C_CLEAN ||
		    (tctx->taint_i & BULKHEAD_TAINT_I_UNTRUSTED) != 0U)
			tctx->ancestor_pinned = 1U;

		if (tctx->shared_daemon)
			edge_flags |= BULKHEAD_EDGE_FLAG_SHARED_DAEMON;
		if (tctx->fence_state != BULKHEAD_FENCE_STATE_OPEN)
			edge_flags |= BULKHEAD_EDGE_FLAG_SOFT_FENCED;
		emit_parent = tctx->parent_pid_tgid;
	}

	/* Single coalesced edge emission exit block */
	bulkhead_emit_edge_tctx(tctx,
				((__u64)dir << 32) | (__u64)buf_len,
				emit_parent,
				BULKHEAD_OP_TLS,
				edge_flags);
	return 0;
}

SEC("uprobe/SSL_write")
int BPF_KPROBE(agentsight_ssl_write, void *ssl, const void *buf, int num)
{
	(void)ssl;
	if (num <= 0)
		return 0;
	return agentsight_scan_tls_buf(buf, (__u32)num, AGENTSIGHT_TLS_DIR_WRITE);
}

SEC("uprobe/SSL_read")
int BPF_KPROBE(agentsight_ssl_read_enter, void *ssl, void *buf, int num)
{
	__u64 pid_tgid;
	struct tls_read_args args = {};

	(void)ssl;
	if (!buf || num <= 0)
		return 0;

	pid_tgid = bpf_get_current_pid_tgid();
	args.buf_ptr = (__u64)(unsigned long)buf;
	args.req_len = (__u32)num;
	bpf_map_update_elem(&agentsight_active_reads, &pid_tgid, &args, BPF_ANY);
	return 0;
}

SEC("uretprobe/SSL_read")
int BPF_KRETPROBE(agentsight_ssl_read_exit, int ret)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct tls_read_args *args;
	const void *buf_ptr;

	args = bpf_map_lookup_elem(&agentsight_active_reads, &pid_tgid);
	if (!args)
		return 0;

	buf_ptr = (const void *)(unsigned long)args->buf_ptr;
	bpf_map_delete_elem(&agentsight_active_reads, &pid_tgid);

	if (ret <= 0)
		return 0;

	return agentsight_scan_tls_buf(buf_ptr, (__u32)ret, AGENTSIGHT_TLS_DIR_READ);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
