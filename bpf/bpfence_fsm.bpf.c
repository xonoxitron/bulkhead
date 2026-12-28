/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * BULKHEAD - Deterministic BPFence LSM Automaton & Static `.bee` Shield Engine
 * (`bpfence_fsm.bpf.c`)
 *
 * Implements two zero-LLM, verifier-safe kernel enforcement layers:
 *   1. Deterministic BPFence FSM (`SEC("lsm/socket_connect")`, `SEC("lsm/file_open")`):
 *      - Enforces Phase-A `<5ms` soft-fence and Phase-B Dinic min-cut isolation bits
 *      - Guards RT-1 multi-tenant `SHARED_DAEMON_IMMUTABLE` pools (`w = inf`) via
 *        Split-Isolation (never severs shared DB/ingress sockets; emits urgent
 *        `SHARED_DAEMON | SOFT_FENCED` edge for `<50ms` `KillSignal/v1`)
 *      - Blocks cloud IMDS (`169.254.169.254`) and protected credential opens on
 *        Hard Context Split violations (`taint_c != 0 && taint_i & UNTRUSTED`)
 *   2. Static-Template Post-Disclosure `.bee` Shield Evaluator:
 *      - Evaluates bounded typed parameter predicates from `BPF_MAP_TYPE_HASH`
 *        (`bulkhead_bee_shields`) - ZERO dynamic or JIT-synthesized BPF bytecode!
 *      - Enforces per-shield monotonic expiry (`<= 14d` TTL) and shadow-audit mode
 *      - Gated by instant atomic `<10ms` global disable & heartbeat staleness check
 *        (`bulkhead_bee_watchdog`) controlled by the authenticated-cohort watchdog
 */

#include "include/bulkhead_common.h"

/* Deterministic BPFence isolation rules keyed by lineage_epoch or cgroup_id */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, struct bpfence_rule_param);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} bulkhead_fence_rules SEC(".maps");

/* RT-1 Shared-Daemon Immutable Pools (w = inf; never severed by min-cut) */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct bulkhead_endpoint_key);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} bulkhead_immutable_pools SEC(".maps");

/* Protected secret/credential inodes (key = (dev << 32) | ino, val = taint deny mask) */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} bulkhead_protected_inodes SEC(".maps");

/* Static-template post-disclosure `.bee` shield parameter table (slots 0..63) */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, BULKHEAD_BEE_MAX_MAP_ENTRIES);
	__type(key, __u32);
	__type(value, struct bee_shield_param);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} bulkhead_bee_shields SEC(".maps");

/* Instant atomic (<10ms) authenticated-cohort watchdog disable control */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct bee_watchdog_ctrl);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} bulkhead_bee_watchdog SEC(".maps");

static __always_inline __u64 bpfence_inode_obj_id(struct inode *inode)
{
	struct super_block *sb;
	__u32 dev = 0;
	__u32 ino = 0;

	if (!inode)
		return 0ULL;

	sb = BPF_CORE_READ(inode, i_sb);
	if (sb)
		dev = (__u32)BPF_CORE_READ(sb, s_dev);
	ino = (__u32)BPF_CORE_READ(inode, i_ino);
	return ((__u64)dev << 32) | (__u64)ino;
}

/* Monotonic deterministic FSM transition helper (state never regresses inline) */
static __noinline void bpfence_fsm_advance(struct task_taint_ctx *tctx,
					   __u8 next_state,
					   __u8 next_fence_state)
{
	if (!tctx)
		return;
	if (next_state > tctx->fsm_state)
		tctx->fsm_state = next_state;
	if (next_fence_state > tctx->fence_state)
		tctx->fence_state = next_fence_state;
	tctx->last_stamp_ns = bpf_ktime_get_ns();
}

/* Shared rule taint predicate check deduplicated across socket_connect & file_open */
static __noinline int
bpfence_rule_taint_matches(const struct bpfence_rule_param *rule,
			   const struct task_taint_ctx *tctx)
{
	if (rule->taint_c_trigger != 0U) {
		if (!tctx || (tctx->taint_c & rule->taint_c_trigger) == 0U)
			return 0;
	}
	if (rule->taint_i_trigger != 0U) {
		if (!tctx || (tctx->taint_i & rule->taint_i_trigger) == 0U)
			return 0;
	}
	return 1;
}

/* Lazy ktime helper: avoids bpf_ktime_get_ns() on idle/non-expiring hooks */
static __always_inline __u64 bpfence_lazy_now(__u64 *now_ns)
{
	if (*now_ns == 0ULL)
		*now_ns = bpf_ktime_get_ns();
	return *now_ns;
}

/* Zero-ktime fast peek: returns 1 if any `.bee` shield may be active */
static __noinline int bpfence_bee_may_be_active(void)
{
	__u32 zero = 0;
	struct bee_watchdog_ctrl *wd;

	wd = bpf_map_lookup_elem(&bulkhead_bee_watchdog, &zero);
	if (!wd)
		return 0;
	if (BULKHEAD_READ_ONCE(wd->global_disable) != 0U)
		return 0;
	return wd->active_shield_cnt != 0U;
}

/* Resolve active BPFence rule by lineage_epoch first, then cgroup_id,
 * deferring bpf_ktime_get_ns() unless a candidate rule carries an expiry. */
static __noinline struct bpfence_rule_param *
bpfence_lookup_rule(struct task_taint_ctx *tctx, __u64 cgroup_id, __u64 *now_ns)
{
	struct bpfence_rule_param *rule = NULL;

	if (tctx && tctx->lineage_epoch != 0ULL) {
		__u64 epoch_key = tctx->lineage_epoch;
		rule = bpf_map_lookup_elem(&bulkhead_fence_rules, &epoch_key);
		if (rule && rule->enabled &&
		    (rule->expires_ns == 0ULL || bpfence_lazy_now(now_ns) <= rule->expires_ns))
			return rule;
	}

	rule = bpf_map_lookup_elem(&bulkhead_fence_rules, &cgroup_id);
	if (rule && rule->enabled &&
	    (rule->expires_ns == 0ULL || bpfence_lazy_now(now_ns) <= rule->expires_ns))
		return rule;

	return NULL;
}

/* Instant atomic (<10ms) watchdog gate: returns active shield count (0 = detached) */
static __noinline __u32 bpfence_bee_active_count(__u64 now_ns)
{
	__u32 zero = 0;
	struct bee_watchdog_ctrl *wd;
	__u32 disabled;
	__u32 cnt;

	wd = bpf_map_lookup_elem(&bulkhead_bee_watchdog, &zero);
	if (!wd)
		return 0U;

	/* Single-copy atomic volatile read + compiler barrier guarantees instant
	 * <10ms global disable visibility across all CPUs on Linux 5.7+ kernels. */
	disabled = BULKHEAD_READ_ONCE(wd->global_disable);
	BULKHEAD_BARRIER();
	if (disabled != 0U)
		return 0U;

	/* Fail-open auto-detach if user-space authenticated-cohort watchdog stalls */
	if (wd->max_stale_ns != 0ULL &&
	    now_ns > wd->last_heartbeat_ns &&
	    (now_ns - wd->last_heartbeat_ns) > wd->max_stale_ns)
		return 0U;

	cnt = wd->active_shield_cnt;
	if (cnt > BULKHEAD_BEE_SCAN_SLOTS)
		cnt = BULKHEAD_BEE_SCAN_SLOTS;
	return cnt;
}

/* Bounded static-template `.bee` connect predicate evaluation (<= 8 slots) */
static __noinline int bpfence_eval_bee_connect(__u64 now_ns,
					       __u16 family,
					       __u32 ipv4_be,
					       __u16 port_be,
					       struct task_taint_ctx *tctx)
{
	__u32 active_cnt = bpfence_bee_active_count(now_ns);
	if (active_cnt == 0U)
		return 0;

	for (__u32 slot = 0; slot < BULKHEAD_BEE_SCAN_SLOTS; slot++) {
		struct bee_shield_param *p;
		__u32 key = slot;
		int matched = 0;

		if (slot >= active_cnt)
			break;

		p = bpf_map_lookup_elem(&bulkhead_bee_shields, &key);
		if (!p || !p->active)
			continue;
		if (p->expires_ns != 0ULL && now_ns > p->expires_ns)
			continue;

		if (p->pred_kind == BULKHEAD_BEE_PRED_CONNECT_PORT_IPV4) {
			if (family == AF_INET) {
				int ip_ok = (p->match_ipv4_be == 0U) ||
					    ((ipv4_be & p->match_ipv4_mask_be) ==
					     (p->match_ipv4_be & p->match_ipv4_mask_be));
				int port_ok = (p->match_port_be == 0U) ||
					      (port_be == p->match_port_be);
				if (ip_ok && port_ok)
					matched = 1;
			}
		} else if (p->pred_kind == BULKHEAD_BEE_PRED_CONNECT_FAMILY) {
			if (p->addr_family != 0U && family == (__u16)p->addr_family)
				matched = 1;
		} else if (p->pred_kind == BULKHEAD_BEE_PRED_TAINT_EGRESS) {
			if (tctx) {
				int c_hit = (p->match_flags_mask == 0U) ||
					    ((tctx->taint_c & p->match_flags_mask) != 0U);
				int i_hit = (p->match_taint_i_mask == 0U) ||
					    ((tctx->taint_i & p->match_taint_i_mask) != 0U);
				if (c_hit && i_hit)
					matched = 1;
			}
		}

		if (matched) {
			__sync_fetch_and_add(&p->hit_count, 1U);
			if (p->enforce_deny)
				return -EACCES;
		}
	}

	return 0;
}

/* Bounded static-template `.bee` file_open predicate evaluation (<= 8 slots) */
static __noinline int bpfence_eval_bee_file(__u64 now_ns,
					    __u64 obj_id,
					    __u32 f_flags)
{
	__u32 active_cnt = bpfence_bee_active_count(now_ns);
	if (active_cnt == 0U)
		return 0;

	for (__u32 slot = 0; slot < BULKHEAD_BEE_SCAN_SLOTS; slot++) {
		struct bee_shield_param *p;
		__u32 key = slot;
		int matched = 0;

		if (slot >= active_cnt)
			break;

		p = bpf_map_lookup_elem(&bulkhead_bee_shields, &key);
		if (!p || !p->active)
			continue;
		if (p->expires_ns != 0ULL && now_ns > p->expires_ns)
			continue;

		if (p->pred_kind == BULKHEAD_BEE_PRED_FILE_INODE_DEV) {
			if (p->match_obj_id != 0ULL && obj_id == p->match_obj_id)
				matched = 1;
		} else if (p->pred_kind == BULKHEAD_BEE_PRED_FILE_FLAGS_MASK) {
			if ((p->match_obj_id == 0ULL || obj_id == p->match_obj_id) &&
			    (f_flags & p->match_flags_mask) != 0U)
				matched = 1;
		}

		if (matched) {
			__sync_fetch_and_add(&p->hit_count, 1U);
			if (p->enforce_deny)
				return -EACCES;
		}
	}

	return 0;
}

/* Shared 4-argument __noinline exit emitter deduplicating parent lookup and
 * ringbuf emission across all 5 enforcement exit blocks in bpfence_fsm. */
static __noinline void bpfence_emit_block(const struct task_taint_ctx *tctx,
					  __u64 obj_id,
					  __u8  op_code,
					  __u8  flags)
{
	__u64 parent_pid_tgid;

	if (tctx && tctx->parent_pid_tgid) {
		parent_pid_tgid = tctx->parent_pid_tgid;
	} else {
		struct task_struct *cur = bpf_get_current_task_btf();
		parent_pid_tgid = bulkhead_get_parent_pid_tgid(cur);
	}
	bulkhead_emit_edge_tctx(tctx, obj_id, parent_pid_tgid, op_code, flags);
}

/* 4-argument __noinline IPv4/IPv6 dual-stack sockaddr parser & IMDS detector.
 * Keeps `struct in6_addr` off `bpfence_socket_connect`'s stack frame and
 * normalizes `::ffff:0:0/96` IPv4-mapped IPv6 to `AF_INET` seamlessly. */
static __noinline int bpfence_parse_sockaddr(struct sockaddr *address,
					     int addrlen,
					     struct bulkhead_endpoint_key *ep,
					     __u64 *out_obj_id)
{
	__u16 family;

	if (addrlen < (int)sizeof(struct sockaddr))
		return 0;

	family = BPF_CORE_READ(address, sa_family);
	ep->family = family;
	if (family == AF_INET && addrlen >= (int)sizeof(struct sockaddr_in)) {
		struct sockaddr_in *sin = (struct sockaddr_in *)address;
		__u32 ipv4_be = BPF_CORE_READ(sin, sin_addr.s_addr);
		__u16 port_be = BPF_CORE_READ(sin, sin_port);

		ep->ipv4_be = ipv4_be;
		ep->port_be = port_be;
		*out_obj_id = ((__u64)AF_INET << 48) |
			      ((__u64)port_be << 32) | (__u64)ipv4_be;
		return (ipv4_be == bpf_htonl(BULKHEAD_IMDS_IPV4_HOST)) ? 1 : 0;
	}
	if (family == AF_INET6 && addrlen >= (int)sizeof(struct sockaddr_in6)) {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)address;
		struct in6_addr addr6 = {};
		__u16 port_be = BPF_CORE_READ(sin6, sin6_port);
		__u32 w0, w1, w2, w3;

		ep->port_be = port_be;
		BPF_CORE_READ_INTO(&addr6, sin6, sin6_addr);
		w0 = addr6.in6_u.u6_addr32[0];
		w1 = addr6.in6_u.u6_addr32[1];
		w2 = addr6.in6_u.u6_addr32[2];
		w3 = addr6.in6_u.u6_addr32[3];
		if (bulkhead_ipv6_is_mapped_v4(w0, w1, w2)) {
			/* Dual-stack IPv4-mapped IPv6 `::ffff:a.b.c.d`: normalize to
			 * AF_INET so IMDS, denied_ipv4_be, `.bee` IPv4 rules, and
			 * RT-1 immutable pools evaluate seamlessly without bypass. */
			ep->family = AF_INET;
			ep->ipv4_be = w3;
			*out_obj_id = ((__u64)AF_INET << 48) |
				      ((__u64)port_be << 32) | (__u64)w3;
			return (w3 == bpf_htonl(BULKHEAD_IMDS_IPV4_HOST)) ? 1 : 0;
		}
		*out_obj_id = ((__u64)AF_INET6 << 48) |
			      ((__u64)port_be << 32) |
			      (__u64)bulkhead_ipv6_fold32(w0, w1, w2, w3);
		return bulkhead_ipv6_is_ec2_imds(w0, w1, w2, w3);
	}
	return 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(bpfence_socket_connect, struct socket *sock,
	     struct sockaddr *address, int addrlen, int ret)
{
	struct task_struct *cur;
	struct task_taint_ctx *tctx;
	struct bpfence_rule_param *rule;
	struct bulkhead_endpoint_key ep_key = {};
	__u64 now_ns = 0ULL;
	__u64 cgroup_id;
	__u64 obj_id = 0ULL;
	int bee_maybe;
	int is_imds;
	int should_deny = 0;
	int bee_rc;
	__u8 *is_immutable_pool;

	(void)sock;
	if (ret != 0 || !address)
		return ret;

	/* Fast idle exit before bpf_ktime_get_ns() / sockaddr reads when no `.bee`
	 * shield is active, task is untainted, and no cgroup fence rule applies. */
	bee_maybe = bpfence_bee_may_be_active();
	cur = bpf_get_current_task_btf();
	tctx = bpf_task_storage_get(&bulkhead_task_taint, cur, NULL, 0);
	cgroup_id = bpf_get_current_cgroup_id();
	rule = bpfence_lookup_rule(tctx, cgroup_id, &now_ns);
	if (!bee_maybe && !tctx && !rule)
		return 0;

	is_imds = bpfence_parse_sockaddr(address, addrlen, &ep_key, &obj_id);

	/* 1. Evaluate static-template `.bee` post-disclosure shield parameters */
	if (bee_maybe) {
		bee_rc = bpfence_eval_bee_connect(bpfence_lazy_now(&now_ns),
						  ep_key.family, ep_key.ipv4_be,
						  ep_key.port_be, tctx);
		if (bee_rc != 0) {
			bpfence_emit_block(tctx, obj_id, BULKHEAD_OP_CONNECT,
					   BULKHEAD_EDGE_FLAG_SOFT_FENCED);
			return bee_rc;
		}
	}

	/* 2. Deterministic BPFence FSM soft-fence / min-cut enforcement */
	/* Auto-block IMDS access by tainted/untrusted workloads */
	if (is_imds && tctx &&
	    (tctx->taint_c != BULKHEAD_TAINT_C_CLEAN ||
	     (tctx->taint_i & (BULKHEAD_TAINT_I_UNTRUSTED | BULKHEAD_TAINT_I_VIOLATION)) != 0U)) {
		bpfence_fsm_advance(tctx, BULKHEAD_FSM_EXFIL_ATTEMPT,
				    BULKHEAD_FENCE_STATE_SOFT_FENCED);
		should_deny = 1;
	}

	/* Task-level soft-fence / min-cut / split-isolation bit already asserted:
	 * for SPLIT_ISOLATION, immutable shared pools are still spared by the RT-1
	 * check below while any non-immutable malicious C2 egress is blocked. */
	if (tctx && tctx->fence_state != BULKHEAD_FENCE_STATE_OPEN) {
		should_deny = 1;
	}

	/* Rule-table BPFence automaton match */
	if (rule && bpfence_rule_taint_matches(rule, tctx)) {
		if ((rule->action_mask & BULKHEAD_FENCE_DENY_IMDS) != 0U && is_imds)
			should_deny = 1;
		if ((rule->action_mask & BULKHEAD_FENCE_DENY_EGRESS) != 0U) {
			int ip_m = (rule->denied_ipv4_be == 0U) ||
				   (ep_key.ipv4_be == rule->denied_ipv4_be);
			int pt_m = (rule->denied_port_be == 0U) ||
				   (ep_key.port_be == rule->denied_port_be);
			if (ip_m && pt_m)
				should_deny = 1;
		}
	}

	if (!should_deny)
		return 0;

	/* RT-1 Shared-Daemon Split-Isolation: NEVER sever immutable DB/ingress pools */
	if ((tctx && tctx->shared_daemon) || (rule && rule->shared_daemon_guard)) {
		is_immutable_pool = bpf_map_lookup_elem(&bulkhead_immutable_pools, &ep_key);
		if (is_immutable_pool && *is_immutable_pool != 0U) {
			bpfence_fsm_advance(tctx, BULKHEAD_FSM_SPLIT_ISOLATION,
					    BULKHEAD_FENCE_STATE_SPLIT_ISOLATION);
			bpfence_emit_block(tctx, obj_id, BULKHEAD_OP_CONNECT,
					   BULKHEAD_EDGE_FLAG_SHARED_DAEMON |
						   BULKHEAD_EDGE_FLAG_SOFT_FENCED);
			return 0;
		}
	}

	bpfence_fsm_advance(tctx, BULKHEAD_FSM_FENCED, BULKHEAD_FENCE_STATE_SOFT_FENCED);
	if (tctx)
		tctx->violation_count++;

	bpfence_emit_block(tctx, obj_id, BULKHEAD_OP_CONNECT,
			   BULKHEAD_EDGE_FLAG_SOFT_FENCED);
	return -EACCES;
}

SEC("lsm/file_open")
int BPF_PROG(bpfence_file_open, struct file *file, int ret)
{
	struct task_struct *cur;
	struct inode *inode;
	struct task_taint_ctx *tctx;
	struct bpfence_rule_param *rule;
	__u32 *prot_mask = NULL;
	__u64 now_ns = 0ULL;
	__u64 cgroup_id;
	__u64 obj_id;
	__u32 f_flags;
	int bee_maybe;
	int should_deny = 0;
	int bee_rc;

	if (ret != 0 || !file)
		return ret;

	inode = BPF_CORE_READ(file, f_inode);
	if (!inode)
		return 0;

	/* Fast idle exit before bpf_ktime_get_ns() / inode & map reads when no `.bee`
	 * shield is active, task is untainted, and no cgroup fence rule applies. */
	bee_maybe = bpfence_bee_may_be_active();
	cur = bpf_get_current_task_btf();
	tctx = bpf_task_storage_get(&bulkhead_task_taint, cur, NULL, 0);
	cgroup_id = bpf_get_current_cgroup_id();
	rule = bpfence_lookup_rule(tctx, cgroup_id, &now_ns);
	if (!bee_maybe && !tctx && !rule)
		return 0;

	obj_id = bpfence_inode_obj_id(inode);
	f_flags = BPF_CORE_READ(file, f_flags);

	/* 1. Evaluate static-template `.bee` post-disclosure shield parameters */
	if (bee_maybe) {
		bee_rc = bpfence_eval_bee_file(bpfence_lazy_now(&now_ns), obj_id, f_flags);
		if (bee_rc != 0) {
			bpfence_emit_block(tctx, obj_id, BULKHEAD_OP_OPEN,
					   BULKHEAD_EDGE_FLAG_SOFT_FENCED);
			return bee_rc;
		}
	}

	/* 2. Protected secret/credential inode gate (Hard Context Split enforcement) */
	if (tctx || (rule && (rule->action_mask & BULKHEAD_FENCE_DENY_SECRET_OPEN) != 0U))
		prot_mask = bpf_map_lookup_elem(&bulkhead_protected_inodes, &obj_id);
	if (prot_mask && tctx) {
		if ((tctx->taint_i & (BULKHEAD_TAINT_I_UNTRUSTED |
				      BULKHEAD_TAINT_I_VIOLATION)) != 0U ||
		    tctx->fence_state != BULKHEAD_FENCE_STATE_OPEN) {
			tctx->taint_c |= *prot_mask;
			tctx->taint_i = bulkhead_apply_hard_split(tctx->taint_c, tctx->taint_i);
			bpfence_fsm_advance(tctx, BULKHEAD_FSM_EXFIL_ATTEMPT,
					    BULKHEAD_FENCE_STATE_SOFT_FENCED);
			should_deny = 1;
		}
	}

	/* 3. Deterministic BPFence FSM rule evaluation */
	if (rule && bpfence_rule_taint_matches(rule, tctx)) {
		if ((rule->action_mask & BULKHEAD_FENCE_DENY_SECRET_OPEN) != 0U &&
		    prot_mask != NULL)
			should_deny = 1;
		if ((rule->action_mask & BULKHEAD_FENCE_DENY_WRITE_OPEN) != 0U &&
		    (f_flags & BULKHEAD_OPEN_WRITE_MASK) != 0U)
			should_deny = 1;
	}

	if (!should_deny)
		return 0;

	bpfence_fsm_advance(tctx, BULKHEAD_FSM_FENCED, BULKHEAD_FENCE_STATE_SOFT_FENCED);
	if (tctx)
		tctx->violation_count++;

	bpfence_emit_block(tctx, obj_id, BULKHEAD_OP_OPEN,
			   BULKHEAD_EDGE_FLAG_SOFT_FENCED);
	return -EACCES;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
