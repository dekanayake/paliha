// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// Observation (watch only). Reports, once per cgroup and item:
//   lib     a file mapped executable (shared library, program)   reachability
//   jar     a .jar opened                                        reachability
//   module  a .py/.pyc/.js/.mjs/.cjs/.node file opened (directory reported;
//           user space keeps site-packages / node_modules ones)  reachability
//   write   a directory a file was opened for writing in         learning
//   connect an IPv4/IPv6 destination address:port                learning
//
// fentry programs need CAP_BPF + CAP_PERFMON and work without the BPF LSM.

#include "common.h"
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define NAME_LEN 64
#define PATH_LEN 256
#define PROT_EXEC 0x4
#define FMODE_WRITE 0x2
#define AF_INET 2
#define AF_INET6 10

enum load_kind {
	LOAD_EXEC_MAP = 1,
	LOAD_JAR_OPEN = 2,
	LOAD_WRITE = 3,
	LOAD_CONNECT = 4,
	LOAD_MODULE = 5,
};

struct load_event {
	__u32 kind;
	__u32 pid;
	__u64 cgroup_id;
	__u64 ino;
	__u16 family;
	__u16 port;
	__u8 addr[16];
	__u8 name[NAME_LEN];
	__u8 path[PATH_LEN];
	__u8 cgroup_name[CG_NAME_LEN];
	__u8 cgroup_parent[CG_NAME_LEN];
};

struct seen_key {
	__u64 cgroup_id;
	__u64 id; /* inode, directory inode, or address hash */
	__u32 kind;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 131072);
	__type(key, struct seen_key);
	__type(value, __u8);
} seen SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} loads SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct load_event);
} scratch SEC(".maps");

const struct load_event *unused_load_event __attribute__((unused));

/* First time this cgroup reports this item? */
static __always_inline bool first(__u32 kind, __u64 id)
{
	struct seen_key k = { .cgroup_id = bpf_get_current_cgroup_id(), .id = id, .kind = kind };
	__u8 one = 1;

	if (bpf_map_lookup_elem(&seen, &k))
		return false;
	bpf_map_update_elem(&seen, &k, &one, BPF_ANY);
	return true;
}

static __always_inline struct load_event *start(__u32 kind, __u64 ino)
{
	__u32 zero = 0;
	struct load_event *e = bpf_map_lookup_elem(&scratch, &zero);

	if (!e)
		return 0;
	e->kind = kind;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->ino = ino;
	e->family = 0;
	e->port = 0;
	e->name[0] = 0;
	e->path[0] = 0;
	cgroup_names(bpf_get_current_task_btf(), e->cgroup_name, e->cgroup_parent);
	return e;
}

static __always_inline void send(struct load_event *e)
{
	bpf_ringbuf_output(&loads, e, sizeof(*e), 0);
}

SEC("fentry/security_mmap_file")
int BPF_PROG(on_mmap_file, struct file *file, unsigned long prot, unsigned long flags)
{
	if (!file || !(prot & PROT_EXEC))
		return 0;
	__u64 ino = BPF_CORE_READ(file, f_inode, i_ino);
	if (!first(LOAD_EXEC_MAP, ino))
		return 0;
	struct load_event *e = start(LOAD_EXEC_MAP, ino);
	if (!e)
		return 0;
	bpf_probe_read_kernel_str(e->name, sizeof(e->name), BPF_CORE_READ(file, f_path.dentry, d_name.name));
	send(e);
	return 0;
}

/* t holds the last 5 bytes of the file name. */
static __always_inline bool ends(const char t[5], const char *suffix, int n)
{
	for (int i = 0; i < 5; i++) {
		if (i >= n)
			break;
		if (t[5 - n + i] != suffix[i])
			return false;
	}
	return true;
}

SEC("fentry/security_file_open")
int BPF_PROG(on_file_open, struct file *file)
{
	const unsigned char *name = BPF_CORE_READ(file, f_path.dentry, d_name.name);
	__u32 len = BPF_CORE_READ(file, f_path.dentry, d_name.len);
	__u64 ino = BPF_CORE_READ(file, f_inode, i_ino);
	__u64 dir = BPF_CORE_READ(file, f_path.dentry, d_parent, d_inode, i_ino);
	struct load_event *e;
	char t[5] = {};

	if (BPF_CORE_READ(file, f_mode) & FMODE_WRITE) {
		if (!first(LOAD_WRITE, dir))
			return 0;
		e = start(LOAD_WRITE, dir);
		if (!e)
			return 0;
		bpf_d_path(&file->f_path, (char *)e->path, sizeof(e->path));
		send(e);
		return 0;
	}

	/* Names shorter than 5 bytes ("a.py") are skipped; a package always
	 * has a longer one, e.g. __init__.py or index.js. */
	if (len < 5 || len > 255)
		return 0;
	if (bpf_probe_read_kernel(t, 5, name + len - 5))
		return 0;

	if (ends(t, ".jar", 4)) {
		if (!first(LOAD_JAR_OPEN, ino))
			return 0;
		e = start(LOAD_JAR_OPEN, ino);
		if (!e)
			return 0;
		bpf_probe_read_kernel_str(e->name, sizeof(e->name), name);
		send(e);
		return 0;
	}
	if (ends(t, ".py", 3) || ends(t, ".pyc", 4) || ends(t, ".js", 3) ||
	    ends(t, ".mjs", 4) || ends(t, ".cjs", 4) || ends(t, ".node", 5)) {
		if (!first(LOAD_MODULE, dir)) /* one file per directory is enough */
			return 0;
		e = start(LOAD_MODULE, dir);
		if (!e)
			return 0;
		bpf_d_path(&file->f_path, (char *)e->path, sizeof(e->path));
		send(e);
	}
	return 0;
}

SEC("fentry/security_socket_connect")
int BPF_PROG(on_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
	__u16 family = BPF_CORE_READ(address, sa_family);
	struct load_event *e;
	__u8 a[16] = {};
	__u16 port;

	if (family == AF_INET) {
		struct sockaddr_in *in = (struct sockaddr_in *)address;
		__u32 v4 = BPF_CORE_READ(in, sin_addr.s_addr);
		__builtin_memcpy(a, &v4, 4);
		port = bpf_ntohs(BPF_CORE_READ(in, sin_port));
	} else if (family == AF_INET6) {
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)address;
		bpf_probe_read_kernel(a, 16, &in6->sin6_addr);
		port = bpf_ntohs(BPF_CORE_READ(in6, sin6_port));
	} else {
		return 0;
	}
	__u64 id = ((__u64)family << 48) ^ ((__u64)port << 32) ^ *(__u64 *)a ^ *(__u64 *)(a + 8);
	if (!first(LOAD_CONNECT, id))
		return 0;
	e = start(LOAD_CONNECT, 0);
	if (!e)
		return 0;
	e->family = family;
	e->port = port;
	__builtin_memcpy(e->addr, a, 16);
	send(e);
	return 0;
}
