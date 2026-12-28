/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * BULKHEAD - ActPlane Kernel Taint Propagation & 70% RingBuf Backpressure LSM
 * (`actplane_lsm.bpf.c`)
 *
 * Authentic CO-RE Linux 5.7+ BPF LSM hooks closing 74% user-space guardrail
 * bypasses (arXiv:2606.25189) by maintaining kernel-enforced monotonic `(C, I)`
 * taint across fork, exec, CoW/pipe inode IPC, and outbound socket connections:
 *   - `SEC("lsm/task_alloc")`          : Inherit task taint/lineage & pin ancestor
 *   - `SEC("lsm/bprm_check_security")` : Preserve taint across exec + merge inode
 *                                        taint + flag anonymous/memfd execution
 *   - `SEC("lsm/file_open")`           : RT-8 CoW/pipe-scoped inode taint + passive
 *                                        CHeaT host canary tripwire + 70% ringbuf
 *                                        fill-ratio per-cgroup backpressure
 *   - `SEC("lsm/socket_connect")`      : Pin egress edges & propagate lineage/taint
 *   - `SEC("lsm/mmap_file")`           : Track anonymous/memfd PROT_EXEC mappings
 */

#include "include/bulkhead_common.h"

/* RT-8 CoW/pipe-scoped inode taint storage (never poisons global shared inodes) */
struct {
	__uint(type, BPF_MAP_TYPE_INODE_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct inode_taint_ctx);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} bulkhead_inode_taint SEC(".maps");

/* Per-cgroup 70% ringbuf fill-ratio backpressure state/policy (RT-2) */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct cgroup_backpressure_cfg);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} bulkhead_cgroup_bp SEC(".maps");

/* Passive 200-LoC CHeaT host canary inode table (key = (dev << 32) | ino) */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} bulkhead_canary_inodes SEC(".maps");

static __noinline __u64 actplane_inode_obj_id(struct inode *inode)
{
	struct super_block *sb;
	__u32 dev = 0;
	__u32 ino = 0;

	if (!inode)
		return 0;

	sb = BPF_CORE_READ(inode, i_sb);
	if (sb)
		dev = (__u32)BPF_CORE_READ(sb, s_dev);
	ino = (__u32)BPF_CORE_READ(inode, i_ino);
	return ((__u64)dev << 32) | (__u64)ino;
}

static __always_inline int actplane_is_cow_or_pipe_inode(struct inode *inode,
							 __u16 *out_flags)
{
	struct super_block *sb;
	unsigned long magic = 0;
	__u16 i_mode;

	if (!inode)
		return 0;

	i_mode = BPF_CORE_READ(inode, i_mode);
	if ((i_mode & S_IFMT) == S_IFIFO) {
		*out_flags = BULKHEAD_INODE_FLAG_PIPE;
		return 1;
	}

	sb = BPF_CORE_READ(inode, i_sb);
	if (sb)
		magic = BPF_CORE_READ(sb, s_magic);

	if (magic == BULKHEAD_PIPEFS_MAGIC) {
		*out_flags = BULKHEAD_INODE_FLAG_PIPE;
		return 1;
	}
	if (magic == BULKHEAD_OVERLAYFS_MAGIC || magic == BULKHEAD_TMPFS_MAGIC) {
		*out_flags = BULKHEAD_INODE_FLAG_COW_SCOPED;
		return 1;
	}

	return 0;
}

/*
 * 70% RingBuf Fill-Ratio Per-Cgroup Backpressure Controller (RT-2):
 *   - Returns  0 : emit event normally
 *   - Returns  1 : throttled non-pinned telemetry (do NOT emit noisy edge)
 *   - Returns -EBUSY : abusive flooding cgroup with enforce_pace=1 paced by LSM
 *
 * Ancestor / fork / exec / connect / canary edges pass is_pinned=1 so they are
 * ALWAYS preserved even when ringbuf utilization exceeds 70%.
 */
static __noinline int actplane_check_backpressure(__u64 cgroup_id,
						  int is_pinned,
						  __u8 *out_bp_flag)
{
	struct cgroup_backpressure_cfg *cfg;
	struct cgroup_backpressure_cfg init_cfg = {};
	__u32 fill_pct;
	__u16 watermark;
	__u64 now_ns;
	__u64 win_ns;
	__u32 max_evt;

	*out_bp_flag = 0;
	fill_pct = bulkhead_ringbuf_fill_pct();
	/* Zero-lookup idle backpressure fast path: valid watermark is always 1..=100 */
	if (fill_pct == 0U)
		return 0;

	cfg = bpf_map_lookup_elem(&bulkhead_cgroup_bp, &cgroup_id);
	watermark = (cfg && cfg->fill_watermark_pct > 0U && cfg->fill_watermark_pct <= 100U)
			? cfg->fill_watermark_pct
			: BULKHEAD_BACKPRESSURE_WATERMARK_PCT;

	if (fill_pct < (__u32)watermark)
		return 0;

	/* RingBuf >= 70% full: flag backpressure pressure on emitted edges */
	*out_bp_flag = BULKHEAD_EDGE_FLAG_BACKPRESSURE;

	/* Pinned causal anchors (FORK, EXEC, CONNECT, CANARY) are never dropped */
	if (is_pinned) {
		if (!cfg || cfg->pin_ancestors)
			return 0;
	}

	now_ns = bpf_ktime_get_ns();

	if (!cfg) {
		init_cfg.window_start_ns = now_ns;
		init_cfg.window_ns = BULKHEAD_BACKPRESSURE_DEFAULT_WIN_NS;
		init_cfg.max_events_per_win = BULKHEAD_BACKPRESSURE_DEFAULT_MAX_EVT;
		init_cfg.events_in_win = 1U;
		init_cfg.throttled_count = 0U;
		init_cfg.fill_watermark_pct = BULKHEAD_BACKPRESSURE_WATERMARK_PCT;
		init_cfg.enforce_pace = 0U;
		init_cfg.pin_ancestors = 1U;
		bpf_map_update_elem(&bulkhead_cgroup_bp, &cgroup_id, &init_cfg, BPF_NOEXIST);
		return 0;
	}

	win_ns = cfg->window_ns ? cfg->window_ns : BULKHEAD_BACKPRESSURE_DEFAULT_WIN_NS;
	max_evt = cfg->max_events_per_win ? cfg->max_events_per_win
					  : BULKHEAD_BACKPRESSURE_DEFAULT_MAX_EVT;

	if (now_ns < cfg->window_start_ns || (now_ns - cfg->window_start_ns) >= win_ns) {
		cfg->window_start_ns = now_ns;
		cfg->events_in_win = 1U;
		return 0;
	}

	if (cfg->events_in_win < max_evt) {
		__sync_fetch_and_add(&cfg->events_in_win, 1U);
		return 0;
	}

	/* Cgroup exceeded window quota while ringbuf >= 70% full */
	__sync_fetch_and_add(&cfg->throttled_count, 1U);
	{
		struct bulkhead_rb_stats *st = bulkhead_rb_stats_get();

		if (cfg->enforce_pace) {
			if (st)
				st->backpressure_paced++;
			return -EBUSY;
		}
		if (st)
			st->backpressure_throttled++;
	}

	return 1;
}

/* 4-argument __noinline FORK emitter (r1..r4) eliminating caller register
 * spills in `actplane_task_alloc` while preserving explicit child pid_tgid. */
static __noinline int bulkhead_emit_edge_fork(
	const struct task_taint_ctx *child_ctx,
	__u64 child_pid_tgid,
	__u64 parent_pid_tgid,
	__u8  flags)
{
	if (child_ctx) {
		if (child_ctx->shared_daemon)
			flags |= BULKHEAD_EDGE_FLAG_SHARED_DAEMON;
		if (child_ctx->fence_state != BULKHEAD_FENCE_STATE_OPEN)
			flags |= BULKHEAD_EDGE_FLAG_SOFT_FENCED;
	}
	return bulkhead_emit_edge_tctx(child_ctx, child_pid_tgid,
				       parent_pid_tgid, BULKHEAD_OP_FORK, flags);
}

/* Shared 4-argument __noinline telemetry emitter deduplicating taint flags
 * and parent resolution across bprm/file_open/socket_connect/mmap hooks. */
static __noinline void actplane_emit_tainted_edge(
	const struct task_taint_ctx *tctx,
	__u64 obj_id,
	__u8  op_code,
	__u8  edge_flags)
{
	__u64 parent_pid_tgid;

	if (tctx) {
		if (tctx->shared_daemon)
			edge_flags |= BULKHEAD_EDGE_FLAG_SHARED_DAEMON;
		if (tctx->fence_state != BULKHEAD_FENCE_STATE_OPEN)
			edge_flags |= BULKHEAD_EDGE_FLAG_SOFT_FENCED;
	}
	if (tctx && tctx->parent_pid_tgid) {
		parent_pid_tgid = tctx->parent_pid_tgid;
	} else {
		struct task_struct *cur = bpf_get_current_task_btf();
		parent_pid_tgid = bulkhead_get_parent_pid_tgid(cur);
	}
	bulkhead_emit_edge_tctx(tctx, obj_id, parent_pid_tgid,
				op_code, edge_flags);
}

/* Shared 4-argument __noinline IPv4/IPv6 dual-stack sockaddr parser & IMDS tagger */
static __noinline __u64 actplane_parse_sockaddr(struct sockaddr *address,
						int addrlen,
						struct sock *sk,
						__u8 *out_flags)
{
	__u16 family;

	if (addrlen < (int)sizeof(struct sockaddr))
		return 0ULL;

	family = BPF_CORE_READ(address, sa_family);
	if (family == AF_INET && addrlen >= (int)sizeof(struct sockaddr_in)) {
		struct sockaddr_in *sin = (struct sockaddr_in *)address;
		__u16 dport = BPF_CORE_READ(sin, sin_port);
		__u32 daddr = BPF_CORE_READ(sin, sin_addr.s_addr);

		if (daddr == bpf_htonl(BULKHEAD_IMDS_IPV4_HOST))
			*out_flags |= BULKHEAD_EDGE_FLAG_SOFT_FENCED;
		return ((__u64)AF_INET << 48) | ((__u64)dport << 32) | (__u64)daddr;
	}
	if (family == AF_INET6 && addrlen >= (int)sizeof(struct sockaddr_in6)) {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)address;
		struct in6_addr addr6 = {};
		__u16 dport = BPF_CORE_READ(sin6, sin6_port);
		__u32 w0, w1, w2, w3;

		BPF_CORE_READ_INTO(&addr6, sin6, sin6_addr);
		w0 = addr6.in6_u.u6_addr32[0];
		w1 = addr6.in6_u.u6_addr32[1];
		w2 = addr6.in6_u.u6_addr32[2];
		w3 = addr6.in6_u.u6_addr32[3];
		if (bulkhead_ipv6_is_mapped_v4(w0, w1, w2)) {
			if (w3 == bpf_htonl(BULKHEAD_IMDS_IPV4_HOST))
				*out_flags |= BULKHEAD_EDGE_FLAG_SOFT_FENCED;
			return ((__u64)AF_INET << 48) |
			       ((__u64)dport << 32) | (__u64)w3;
		}
		if (bulkhead_ipv6_is_ec2_imds(w0, w1, w2, w3))
			*out_flags |= BULKHEAD_EDGE_FLAG_SOFT_FENCED;
		return ((__u64)AF_INET6 << 48) |
		       ((__u64)dport << 32) |
		       (__u64)bulkhead_ipv6_fold32(w0, w1, w2, w3);
	}
	return ((__u64)family << 48) | (__u64)(unsigned long)sk;
}

/* Shared 4-argument __noinline inode->task CoW/pipe taint merge helper
 * deduplicating identical merge logic across bprm_check_security & file_open. */
static __noinline struct task_taint_ctx *
actplane_merge_inode_taint(struct task_struct *cur,
			   struct task_taint_ctx *tctx,
			   const struct inode_taint_ctx *ictx,
			   __u64 cgroup_id)
{
	if (!ictx)
		return tctx;
	if (ictx->writer_cgroup_id != 0ULL && ictx->writer_cgroup_id != cgroup_id)
		return tctx;
	if (!tctx)
		tctx = bpf_task_storage_get(&bulkhead_task_taint, cur, NULL,
					    BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!tctx)
		return NULL;

	if (tctx->lineage_epoch == 0ULL)
		tctx->lineage_epoch = ictx->lineage_epoch;
	tctx->taint_c |= ictx->taint_c;
	tctx->taint_i = bulkhead_apply_hard_split(
		tctx->taint_c, (__u16)(tctx->taint_i | ictx->taint_i));
	tctx->ancestor_pinned = 1U;
	tctx->last_stamp_ns = bpf_ktime_get_ns();
	return tctx;
}

SEC("lsm/task_alloc")
int BPF_PROG(actplane_task_alloc, struct task_struct *task,
	     unsigned long clone_flags, int ret)
{
	struct task_struct *cur;
	struct task_taint_ctx *parent_ctx;
	struct task_taint_ctx *child_ctx;
	__u64 parent_pid_tgid;
	__u64 child_pid_tgid;
	__u8 edge_flags = 0;
	__u8 bp_flag = 0;

	(void)clone_flags;
	if (ret != 0 || !task)
		return ret;

	cur = bpf_get_current_task_btf();
	parent_ctx = bpf_task_storage_get(&bulkhead_task_taint, cur, NULL, 0);
	if (!parent_ctx)
		return 0;

	/* Only propagate & emit when parent carries lineage, taint, or fence state */
	if (parent_ctx->lineage_epoch == 0ULL &&
	    parent_ctx->taint_c == BULKHEAD_TAINT_C_CLEAN &&
	    parent_ctx->taint_i == 0U &&
	    parent_ctx->fence_state == BULKHEAD_FENCE_STATE_OPEN)
		return 0;

	child_ctx = bpf_task_storage_get(&bulkhead_task_taint, task, NULL,
					 BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!child_ctx)
		return 0;

	parent_pid_tgid = bpf_get_current_pid_tgid();
	child_pid_tgid = ((__u64)(__u32)BPF_CORE_READ(task, tgid) << 32) |
			 (__u64)(__u32)BPF_CORE_READ(task, pid);

	/* Monotonic fork inheritance: child cannot shed parent's (C, I) taint */
	child_ctx->lineage_epoch = parent_ctx->lineage_epoch;
	child_ctx->parent_pid_tgid = parent_pid_tgid;
	child_ctx->last_stamp_ns = bpf_ktime_get_ns();
	child_ctx->taint_c |= parent_ctx->taint_c;
	child_ctx->taint_i = bulkhead_apply_hard_split(
		child_ctx->taint_c, (__u16)(child_ctx->taint_i | parent_ctx->taint_i));
	child_ctx->lineage_flags = parent_ctx->lineage_flags;
	child_ctx->fence_state = parent_ctx->fence_state;
	child_ctx->fsm_state = parent_ctx->fsm_state;
	child_ctx->shared_daemon = parent_ctx->shared_daemon;
	child_ctx->ancestor_pinned = 1U;

	actplane_check_backpressure(bpf_get_current_cgroup_id(), 1, &bp_flag);
	edge_flags |= bp_flag;

	/* Ancestor-pinned FORK edge is never dropped under backpressure */
	bulkhead_emit_edge_fork(child_ctx, child_pid_tgid, parent_pid_tgid,
				edge_flags);
	return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(actplane_bprm_check_security, struct linux_binprm *bprm, int ret)
{
	struct task_struct *cur;
	struct file *bprm_file;
	struct inode *inode;
	struct super_block *sb;
	struct task_taint_ctx *tctx;
	struct inode_taint_ctx *ictx;
	__u64 cgroup_id;
	__u64 obj_id = 0ULL;
	__u8 edge_flags = 0;
	__u8 bp_flag = 0;
	unsigned long magic = 0;
	unsigned int nlink = 1;

	if (ret != 0 || !bprm)
		return ret;

	cur = bpf_get_current_task_btf();
	cgroup_id = bpf_get_current_cgroup_id();
	bprm_file = BPF_CORE_READ(bprm, file);
	inode = bprm_file ? BPF_CORE_READ(bprm_file, f_inode) : NULL;

	if (inode) {
		obj_id = actplane_inode_obj_id(inode);
		sb = BPF_CORE_READ(inode, i_sb);
		if (sb)
			magic = BPF_CORE_READ(sb, s_magic);
		nlink = BPF_CORE_READ(inode, i_nlink);
		/* Detect fileless memfd/unlinked tmpfs execution (JIT-LLM / LotL) */
		if (magic == BULKHEAD_TMPFS_MAGIC && nlink == 0U)
			edge_flags |= BULKHEAD_EDGE_FLAG_ANON_EXEC;
	}

	ictx = inode ? bpf_inode_storage_get(&bulkhead_inode_taint, inode, NULL, 0) : NULL;
	tctx = bpf_task_storage_get(&bulkhead_task_taint, cur, NULL, 0);

	/* If executed binary/script inode is tainted (CoW drop/memfd), stamp task */
	if (ictx)
		tctx = actplane_merge_inode_taint(cur, tctx, ictx, cgroup_id);

	/* Emit ancestor-pinned EXEC edge for tainted lineages or anonymous execs */
	if (!tctx && (edge_flags & BULKHEAD_EDGE_FLAG_ANON_EXEC) == 0U)
		return 0;

	actplane_check_backpressure(cgroup_id, 1, &bp_flag);
	edge_flags |= bp_flag;

	actplane_emit_tainted_edge(tctx, obj_id,
				   (edge_flags & BULKHEAD_EDGE_FLAG_ANON_EXEC)
					   ? BULKHEAD_OP_MEMFD
					   : BULKHEAD_OP_EXEC,
				   edge_flags);
	return 0;
}

SEC("lsm/file_open")
int BPF_PROG(actplane_file_open, struct file *file, int ret)
{
	struct task_struct *cur;
	struct inode *inode;
	struct task_taint_ctx *tctx;
	struct inode_taint_ctx *ictx;
	__u32 *canary_tag;
	__u64 cgroup_id;
	__u64 obj_id;
	__u32 f_flags;
	__u16 inode_scope_flags = 0;
	__u8 bp_flag = 0;
	int bp_rc;
	int is_write;

	if (ret != 0 || !file)
		return ret;

	inode = BPF_CORE_READ(file, f_inode);
	if (!inode)
		return 0;

	cur = bpf_get_current_task_btf();
	obj_id = actplane_inode_obj_id(inode);
	f_flags = BPF_CORE_READ(file, f_flags);
	is_write = (f_flags & BULKHEAD_OPEN_WRITE_MASK) != 0U;

	tctx = bpf_task_storage_get(&bulkhead_task_taint, cur, NULL, 0);

	/* Passive 200-LoC CHeaT host canary tripwire: ALWAYS pinned & immediate.
	 * bpf_get_current_pid_tgid() is deferred into bulkhead_emit_edge_tctx() so
	 * untainted, non-canary host file opens never pay for that helper call. */
	canary_tag = bpf_map_lookup_elem(&bulkhead_canary_inodes, &obj_id);
	if (canary_tag) {
		if (!tctx)
			tctx = bpf_task_storage_get(&bulkhead_task_taint, cur, NULL,
						    BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (tctx) {
			tctx->taint_i |= BULKHEAD_TAINT_I_VIOLATION;
			tctx->violation_count++;
			tctx->ancestor_pinned = 1U;
			if (tctx->fsm_state < BULKHEAD_FSM_EXFIL_ATTEMPT)
				tctx->fsm_state = BULKHEAD_FSM_EXFIL_ATTEMPT;
		}
		actplane_emit_tainted_edge(tctx, obj_id, BULKHEAD_OP_CANARY,
					   BULKHEAD_EDGE_FLAG_SOFT_FENCED);
		return 0;
	}

	/* RT-8 CoW/pipe-scoped bidirectional inode taint propagation */
	if (is_write) {
		if (tctx && (tctx->taint_c != BULKHEAD_TAINT_C_CLEAN ||
			     (tctx->taint_i & BULKHEAD_TAINT_I_UNTRUSTED) != 0U)) {
			if (actplane_is_cow_or_pipe_inode(inode, &inode_scope_flags)) {
				ictx = bpf_inode_storage_get(&bulkhead_inode_taint, inode, NULL,
							     BPF_LOCAL_STORAGE_GET_F_CREATE);
				if (ictx) {
					if (ictx->lineage_epoch == 0ULL)
						ictx->lineage_epoch = tctx->lineage_epoch;
					ictx->writer_cgroup_id = bpf_get_current_cgroup_id();
					ictx->taint_c |= tctx->taint_c;
					ictx->taint_i |= tctx->taint_i;
					ictx->flags |= inode_scope_flags;
				}
			}
		}
	} else {
		ictx = bpf_inode_storage_get(&bulkhead_inode_taint, inode, NULL, 0);
		if (ictx)
			tctx = actplane_merge_inode_taint(
				cur, tctx, ictx, bpf_get_current_cgroup_id());
	}

	if (!tctx)
		return 0;

	/* High-volume OPEN edges obey 70% ringbuf fill-ratio per-cgroup backpressure */
	cgroup_id = bpf_get_current_cgroup_id();
	bp_rc = actplane_check_backpressure(cgroup_id, 0, &bp_flag);
	if (bp_rc < 0)
		return bp_rc;
	if (bp_rc > 0)
		return 0;

	actplane_emit_tainted_edge(tctx, obj_id, BULKHEAD_OP_OPEN, bp_flag);
	return 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(actplane_socket_connect, struct socket *sock,
	     struct sockaddr *address, int addrlen, int ret)
{
	struct task_struct *cur;
	struct task_taint_ctx *tctx;
	struct sock *sk;
	__u64 obj_id = 0ULL;
	__u8 edge_flags = 0;
	__u8 bp_flag = 0;

	if (ret != 0 || !sock || !address)
		return ret;

	cur = bpf_get_current_task_btf();
	tctx = bpf_task_storage_get(&bulkhead_task_taint, cur, NULL, 0);
	if (!tctx)
		return 0;

	sk = BPF_CORE_READ(sock, sk);
	if (sk)
		obj_id = (__u64)BPF_CORE_READ(sk, __sk_common.skc_cookie.counter);

	if (obj_id == 0ULL)
		obj_id = actplane_parse_sockaddr(address, addrlen, sk, &edge_flags);

	/* Pin egress lineage so ancestor DAG stays intact under backpressure */
	tctx->ancestor_pinned = 1U;
	actplane_check_backpressure(bpf_get_current_cgroup_id(), 1, &bp_flag);
	edge_flags |= bp_flag;

	actplane_emit_tainted_edge(tctx, obj_id, BULKHEAD_OP_CONNECT, edge_flags);
	return 0;
}

SEC("lsm/mmap_file")
int BPF_PROG(actplane_mmap_file, struct file *file, unsigned long reqprot,
	     unsigned long prot, unsigned long flags, int ret)
{
	struct task_struct *cur;
	struct task_taint_ctx *tctx;
	struct inode *inode = NULL;
	__u64 obj_id = 0ULL;
	__u8 edge_flags = 0;
	__u8 bp_flag = 0;

	(void)reqprot;
	(void)flags;
	if (ret != 0 || (prot & PROT_EXEC) == 0UL)
		return ret;

	cur = bpf_get_current_task_btf();
	tctx = bpf_task_storage_get(&bulkhead_task_taint, cur, NULL, 0);

	if (!file) {
		edge_flags |= BULKHEAD_EDGE_FLAG_ANON_EXEC;
	} else {
		inode = BPF_CORE_READ(file, f_inode);
		if (inode)
			obj_id = actplane_inode_obj_id(inode);
	}

	/* Track PROT_EXEC for tainted lineages or anonymous executable mappings */
	if (!tctx && (edge_flags & BULKHEAD_EDGE_FLAG_ANON_EXEC) == 0U)
		return 0;

	actplane_check_backpressure(bpf_get_current_cgroup_id(), 1, &bp_flag);
	edge_flags |= bp_flag;

	actplane_emit_tainted_edge(tctx, obj_id, BULKHEAD_OP_MMAP_X, edge_flags);
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
