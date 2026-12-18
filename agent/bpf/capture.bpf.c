// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// Inbound request capture for the attack recorder (opt-in per profile).
// fexit on ksys_read and __sys_recvfrom: after a read returns, if the
// calling container (or its pod) is in capture_cgroups and the fd is a
// socket, the first DATA_LEN bytes read are sent to user space, which keeps
// the last few requests per pod and redacts secrets before anything leaves
// the node. fexit attaches through a BPF link: no perf_event_open.

#include "common.h"
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define DATA_LEN 4096
#define S_IFMT 00170000
#define S_IFSOCK 0140000

struct capture_event {
	__u64 cgroup_id;
	__u64 ts_ns;
	__u32 pid;
	__u32 fd;
	__u32 len;   /* bytes in data */
	__u32 total; /* bytes the read returned */
	__u8 cgroup_name[CG_NAME_LEN];
	__u8 cgroup_parent[CG_NAME_LEN];
	__u8 data[DATA_LEN];
};

const struct capture_event *unused_capture_event __attribute__((unused));

/* cgroup ID (container or pod) -> 1 when its profile has capture on. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u8);
} capture_cgroups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} captures SEC(".maps");

static __always_inline bool wanted(void)
{
	__u64 cg = bpf_get_current_cgroup_id();

	if (bpf_map_lookup_elem(&capture_cgroups, &cg))
		return true;
	struct task_struct *t = bpf_get_current_task_btf();
	struct kernfs_node *kn = BPF_CORE_READ(t, cgroups, dfl_cgrp, kn);
	if (!kn)
		return false;
	struct kernfs_node *parent = kn_parent(kn);
	if (!parent)
		return false;
	__u64 pid = BPF_CORE_READ(parent, id);
	return bpf_map_lookup_elem(&capture_cgroups, &pid) != 0;
}

static __always_inline bool is_socket(unsigned int fd)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct fdtable *fdt = BPF_CORE_READ(t, files, fdt);
	struct file **fds;
	struct file *f = 0;

	if (!fdt || fd >= BPF_CORE_READ(fdt, max_fds))
		return false;
	fds = BPF_CORE_READ(fdt, fd);
	bpf_probe_read_kernel(&f, sizeof(f), &fds[fd]);
	if (!f)
		return false;
	return (BPF_CORE_READ(f, f_inode, i_mode) & S_IFMT) == S_IFSOCK;
}

/* len > 0, from the caller. At most DATA_LEN - 1 bytes are copied: the
 * mask gives the verifier an unsigned bound it can check. */
static __always_inline int capture(unsigned int fd, const void *buf, __u32 len)
{
	if (!wanted() || !is_socket(fd))
		return 0;

	struct capture_event *e = bpf_ringbuf_reserve(&captures, sizeof(*e), 0);
	if (!e)
		return 0;
	__u32 n = len > DATA_LEN - 1 ? DATA_LEN - 1 : len;
	/* clang drops a plain "n &= ..." here (it knows n < DATA_LEN), and the
	 * verifier then loses the bound; force the instruction. */
	asm volatile("%[n] &= 0xfff" : [n] "+r"(n));
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->ts_ns = bpf_ktime_get_boot_ns();
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->fd = fd;
	e->total = len;
	if (bpf_probe_read_user(e->data, n, buf))
		n = 0;
	e->len = n;
	cgroup_names(bpf_get_current_task_btf(), e->cgroup_name, e->cgroup_parent);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fexit/ksys_read")
int BPF_PROG(on_read, unsigned int fd, char *buf, size_t count, long ret)
{
	if (ret <= 0)
		return 0;
	return capture(fd, buf, (__u32)ret);
}

SEC("fexit/__sys_recvfrom")
int BPF_PROG(on_recvfrom, int fd, void *ubuf, size_t size, unsigned int flags,
	     void *addr, int *addr_len, int ret)
{
	if (ret <= 0)
		return 0;
	return capture(fd, ubuf, (__u32)ret);
}
