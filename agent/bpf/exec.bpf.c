// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// Report every process execution with the cgroup it ran in. The cgroup
// names are what the agent maps back to a Kubernetes pod.
// tp_btf needs no tracefs mount, so it works from an unprivileged pod with
// CAP_BPF + CAP_PERFMON.

#include "common.h"
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define COMM_LEN 16
#define PATH_LEN 256

struct exec_event {
	__u64 cgroup_id;
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u8 comm[COMM_LEN];
	__u8 filename[PATH_LEN];
	__u8 cgroup_name[CG_NAME_LEN];
	__u8 cgroup_parent[CG_NAME_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22); /* 4 MiB */
} events SEC(".maps");

/* Keeps the struct in BTF so bpf2go can generate the Go type. */
const struct exec_event *unused_exec_event __attribute__((unused));

SEC("tp_btf/sched_process_exec")
int BPF_PROG(handle_exec, struct task_struct *p, pid_t old_pid,
	     struct linux_binprm *bprm)
{
	struct exec_event *e;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0; /* buffer full: drop, never block the exec */

	e->cgroup_id = bpf_get_current_cgroup_id();
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->ppid = BPF_CORE_READ(p, real_parent, tgid);
	e->uid = (__u32)bpf_get_current_uid_gid();
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename),
				  BPF_CORE_READ(bprm, filename));
	cgroup_names(p, e->cgroup_name, e->cgroup_parent);

	bpf_ringbuf_submit(e, 0);
	return 0;
}
