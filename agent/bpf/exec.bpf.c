// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// Report every process execution with the cgroup it ran in. The cgroup
// names are what the agent maps back to a Kubernetes pod.
// Also the file each program name led to (symlinks, relative names and
// /proc/self/fd/N followed): the first file opened for the exec.
// tp_btf needs no tracefs mount, so it works from an unprivileged pod with
// CAP_BPF + CAP_PERFMON.

#include "common.h"
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define COMM_LEN 16
#define PATH_LEN 256
#define FMODE_EXEC_OPEN 0x20 /* __FMODE_EXEC in f_flags */

struct exec_event {
	__u64 cgroup_id;
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u8 comm[COMM_LEN];
	__u8 filename[PATH_LEN];
	__u8 file[PATH_LEN]; /* the file run (a script, not its interpreter), or "" */
	__u8 cgroup_name[CG_NAME_LEN];
	__u8 cgroup_parent[CG_NAME_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22); /* 4 MiB */
} events SEC(".maps");

/* Keeps the struct in BTF so bpf2go can generate the Go type. */
const struct exec_event *unused_exec_event __attribute__((unused));

struct exec_file {
	__u64 ino;
	__u8 path[PATH_LEN];
};

#define FILE_MAP(name)                                 \
	struct {                                       \
		__uint(type, BPF_MAP_TYPE_LRU_HASH);   \
		__uint(max_entries, 4096);             \
		__type(key, __u64); /* tgid << 32 | pid */ \
		__type(value, struct exec_file);       \
	} name SEC(".maps")

FILE_MAP(opened);  /* last file a thread opened for exec */
FILE_MAP(running); /* the program file of its current exec */

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct exec_file);
} file_scratch SEC(".maps");

/* bpf_d_path is allowed here, not in the exec hooks below. */
SEC("fentry/security_file_open")
int BPF_PROG(on_exec_open, struct file *file)
{
	__u32 zero = 0;
	__u64 id = bpf_get_current_pid_tgid();
	struct exec_file *f;

	if (!(BPF_CORE_READ(file, f_flags) & FMODE_EXEC_OPEN))
		return 0;
	f = bpf_map_lookup_elem(&file_scratch, &zero);
	if (!f)
		return 0;
	f->ino = BPF_CORE_READ(file, f_inode, i_ino);
	if (bpf_d_path(&file->f_path, (char *)f->path, sizeof(f->path)) <= 1)
		f->path[0] = 0;
	bpf_map_update_elem(&opened, &id, f, BPF_ANY);
	return 0;
}

/* Runs once per exec, after the program is opened and before a script's
 * interpreter or the dynamic loader is. */
SEC("fentry/security_bprm_creds_for_exec")
int BPF_PROG(on_exec_start, struct linux_binprm *bprm)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct exec_file *f = bpf_map_lookup_elem(&opened, &id);

	if (f && f->ino == BPF_CORE_READ(bprm, file, f_inode, i_ino))
		bpf_map_update_elem(&running, &id, f, BPF_ANY);
	else
		bpf_map_delete_elem(&running, &id);
	return 0;
}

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
	/* A thread that execs takes over its leader's pid; old_pid is its own. */
	__u64 id = (bpf_get_current_pid_tgid() >> 32 << 32) | (__u32)old_pid;
	struct exec_file *f = bpf_map_lookup_elem(&running, &id);
	e->file[0] = 0;
	if (f) {
		bpf_probe_read_kernel_str(&e->file, sizeof(e->file), f->path);
		bpf_map_delete_elem(&running, &id);
	}
	cgroup_names(p, e->cgroup_name, e->cgroup_parent);

	bpf_ringbuf_submit(e, 0);
	return 0;
}
