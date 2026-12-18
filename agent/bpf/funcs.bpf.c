// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// Function-level reachability (watch only). User space attaches this one
// program as a uprobe on each configured vulnerable function, e.g. zlib's
// inflateGetHeader inside /app/zvuln.so, with the target's index as the
// attach cookie. The first call per cgroup and target is reported.
//
// Two entry points with the same body: on_call_multi attaches through a BPF
// link (uprobe_multi, Linux 6.6+), which does not use perf_event_open, so it
// works under Ubuntu's perf_event_paranoid=4 with only CAP_BPF+CAP_PERFMON.
// on_call is the perf-event uprobe for older kernels.

#include "common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct func_event {
	__u64 cgroup_id;
	__u64 cookie;
	__u32 pid;
	__u32 pad;
	__u8 cgroup_name[CG_NAME_LEN];
	__u8 cgroup_parent[CG_NAME_LEN];
};

const struct func_event *unused_func_event __attribute__((unused));

struct seen_key {
	__u64 cgroup_id;
	__u64 cookie;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct seen_key);
	__type(value, __u8);
} seen SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 * 1024);
} calls SEC(".maps");

static __always_inline int report_call(void *ctx)
{
	struct seen_key k = {
		.cgroup_id = bpf_get_current_cgroup_id(),
		.cookie = bpf_get_attach_cookie(ctx),
	};
	__u8 one = 1;

	if (bpf_map_lookup_elem(&seen, &k))
		return 0;
	bpf_map_update_elem(&seen, &k, &one, BPF_ANY);

	struct func_event *e = bpf_ringbuf_reserve(&calls, sizeof(*e), 0);
	if (!e)
		return 0;
	e->cgroup_id = k.cgroup_id;
	e->cookie = k.cookie;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->pad = 0;
	cgroup_names(bpf_get_current_task_btf(), e->cgroup_name, e->cgroup_parent);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("uprobe.multi")
int on_call_multi(struct pt_regs *ctx)
{
	return report_call(ctx);
}

SEC("uprobe")
int on_call(struct pt_regs *ctx)
{
	return report_call(ctx);
}
