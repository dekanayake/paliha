// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// Phase 2 enforcement. A container may only do what its workload's approved
// BehaviorProfile allows:
//
//   exec     programs, by path as executed            lsm/bprm_check_security
//   execfile a name that has learned files may only start one of them, so a
//            swapped symlink, a relative name or /proc/self/fd/N cannot
//            start another program under an allowed name
//   newfile  never a program file changed after the container started (not in the
//            image): catches a copied tool under an allowed name
//   connect  IPv4/IPv6 destinations, by address:port  lsm/socket_connect
//   write    files opened for writing, by directory   lsm.s/file_open
//   decoy    any open of a decoy file (fake secret)   lsm.s/file_open
//            reported in learn, watch and block, never refused: the
//            intruder gets the fake content and gives itself away
//
// Quarantine: the agent gives a quarantined pod's cgroups profile ID 0 in
// block mode. No allowlist entry has ID 0, so every exec, non-loopback
// connect and write outside /dev, /proc and /sys is refused.
//
// Maps (filled by the agent):
//   cgroup_policy  cgroup ID (container, or its pod as fallback) -> policy
//   allowed_exec / allowed_connect / allowed_write   {profile, hash} -> 1
//   decoys   {profile, hash of the full path} -> 1
//
// Watch mode reports what block mode refuses with -EPERM.
// Needs the BPF LSM and CAP_MAC_ADMIN.

#include "common.h"
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define EPERM 1
#define AF_INET 2
#define AF_INET6 10
#define FMODE_WRITE 0x2
#define PROC_SUPER_MAGIC 0x9fa0
#define PATH_LEN 256
#define COMM_LEN 16

enum mode { MODE_OFF = 0, MODE_LEARN = 1, MODE_WATCH = 2, MODE_BLOCK = 3 };
enum kind { V_EXEC = 1, V_CONNECT = 2, V_WRITE = 3, V_NEWFILE = 4, V_DECOY = 5, V_EXECFILE = 6 };

#define POLICY_DECOYS 1 /* policy.flags: the profile has decoy files */

struct policy {
	__u32 profile_id;
	__u32 mode;
	__s64 start_sec; /* container start; program files changed later are new */
	__u32 flags;     /* POLICY_* */
	__u32 pad;
};

struct allow_key {
	__u32 profile_id;
	__u32 pad;
	__u64 hash;
};

struct violation {
	__u64 cgroup_id;
	__u32 pid;
	__u32 profile_id;
	__u32 mode;
	__u32 denied;
	__u32 kind;
	__u16 family;
	__u16 port; /* host order */
	__u8 addr[16];
	__u8 comm[COMM_LEN];
	__u8 path[PATH_LEN];
	__u8 file[PATH_LEN]; /* V_EXECFILE: the file path led to */
	__u8 cgroup_name[CG_NAME_LEN];
	__u8 cgroup_parent[CG_NAME_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, struct policy);
} cgroup_policy SEC(".maps");

#define ALLOW_MAP(name)                                \
	struct {                                       \
		__uint(type, BPF_MAP_TYPE_HASH);       \
		__uint(max_entries, 65536);            \
		__type(key, struct allow_key);         \
		__type(value, __u8);                   \
	} name SEC(".maps")

ALLOW_MAP(allowed_exec);
ALLOW_MAP(allowed_exec_file); /* "name -> file", and "name -> " when name has any */
ALLOW_MAP(allowed_connect);
ALLOW_MAP(allowed_write);
ALLOW_MAP(decoys);

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} violations SEC(".maps");

/* Per-CPU scratch: the record is too big for the 512-byte BPF stack. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct violation);
} scratch SEC(".maps");

const struct violation *unused_violation __attribute__((unused));
const struct policy *unused_policy __attribute__((unused));
const struct allow_key *unused_allow_key __attribute__((unused));

/* FNV-1a 64; user space computes the same (enforce.HashBytes). */
static __always_inline __u64 fnv1a_add(__u64 h, const __u8 *s, long n)
{
	for (int i = 0; i < PATH_LEN; i++) {
		if (i >= n)
			break;
		h ^= s[i];
		h *= 0x100000001b3ULL;
	}
	return h;
}

static __always_inline __u64 fnv1a(const __u8 *s, long n)
{
	return fnv1a_add(0xcbf29ce484222325ULL, s, n);
}

/* inode change time across kernel versions. */
struct inode___v611 { __s64 i_ctime_sec; } __attribute__((preserve_access_index));
struct inode___v66 { struct timespec64 __i_ctime; } __attribute__((preserve_access_index));
struct inode___old { struct timespec64 i_ctime; } __attribute__((preserve_access_index));

static __always_inline __s64 inode_ctime(struct inode *ino)
{
	if (bpf_core_field_exists(((struct inode___v611 *)ino)->i_ctime_sec))
		return BPF_CORE_READ((struct inode___v611 *)ino, i_ctime_sec);
	if (bpf_core_field_exists(((struct inode___v66 *)ino)->__i_ctime))
		return BPF_CORE_READ((struct inode___v66 *)ino, __i_ctime.tv_sec);
	return BPF_CORE_READ((struct inode___old *)ino, i_ctime.tv_sec);
}

/* The container's policy, or its pod's: the pod cgroup exists before any
 * container starts, so a new container is covered from its first exec. */
static __always_inline struct policy *find_policy(__u64 *cg)
{
	struct policy *p;

	*cg = bpf_get_current_cgroup_id();
	p = bpf_map_lookup_elem(&cgroup_policy, cg);
	if (p)
		return p;
	struct task_struct *t = bpf_get_current_task_btf();
	struct kernfs_node *kn = BPF_CORE_READ(t, cgroups, dfl_cgrp, kn);
	if (!kn)
		return 0;
	struct kernfs_node *parent = kn_parent(kn);
	if (!parent)
		return 0;
	__u64 pid = BPF_CORE_READ(parent, id);
	return bpf_map_lookup_elem(&cgroup_policy, &pid);
}

#define RUNTIME_STATE_DIR "/run/containerd/"

static __always_inline bool has_prefix(const __u8 *s, const char *pre, int len)
{
#pragma unroll
	for (int i = 0; i < 64; i++) {
		if (i >= len)
			return true;
		if (s[i] != (__u8)pre[i])
			return false;
	}
	return true;
}

static __always_inline struct violation *scratch_rec(void)
{
	__u32 zero = 0;
	return bpf_map_lookup_elem(&scratch, &zero);
}

static __always_inline int report_as(struct violation *v, struct policy *p, __u64 cg, __u32 kind, bool deny)
{
	v->cgroup_id = cg;
	v->pid = bpf_get_current_pid_tgid() >> 32;
	v->profile_id = p->profile_id;
	v->mode = p->mode;
	v->denied = deny;
	v->kind = kind;
	bpf_get_current_comm(&v->comm, sizeof(v->comm));
	cgroup_names(bpf_get_current_task_btf(), v->cgroup_name, v->cgroup_parent);
	bpf_ringbuf_output(&violations, v, sizeof(*v), 0);
	return v->denied ? -EPERM : 0;
}

static __always_inline int report(struct violation *v, struct policy *p, __u64 cg, __u32 kind)
{
	return report_as(v, p, cg, kind, p->mode == MODE_BLOCK);
}

static __always_inline bool allowed(void *map, __u32 profile, __u64 hash)
{
	struct allow_key k = { .profile_id = profile, .hash = hash };
	return bpf_map_lookup_elem(map, &k) != 0;
}

/* For a script the kernel calls this for the script and again for its
 * interpreter; bprm->filename stays the script path in both calls. */
SEC("lsm/bprm_check_security")
int BPF_PROG(enforce_exec, struct linux_binprm *bprm, int ret)
{
	struct violation *v;
	struct policy *p;
	__u64 cg;
	long n;

	if (ret)
		return ret;
	p = find_policy(&cg);
	if (!p || p->mode < MODE_WATCH)
		return 0;
	v = scratch_rec();
	if (!v)
		return 0;
	__builtin_memset(v->addr, 0, sizeof(v->addr));
	v->family = 0;
	v->port = 0;
	n = bpf_probe_read_kernel_str(v->path, sizeof(v->path), BPF_CORE_READ(bprm, filename));
	if (n <= 1)
		return 0;

	if (inode_ctime(BPF_CORE_READ(bprm, file, f_inode)) > p->start_sec)
		return report(v, p, cg, V_NEWFILE);
	__u64 h = fnv1a(v->path, n - 1);
	if (!allowed(&allowed_exec, p->profile_id, h))
		return report(v, p, cg, V_EXEC);

	/* The second call for a script has its interpreter as the file. */
	if (BPF_CORE_READ(bprm, interp) != BPF_CORE_READ(bprm, filename))
		return 0;
	for (int i = 0; i < 4; i++) {
		h ^= (__u8)" -> "[i];
		h *= 0x100000001b3ULL;
	}
	if (!allowed(&allowed_exec_file, p->profile_id, h))
		return 0; /* no file learned for this name: the name is enough */
	n = bpf_d_path(&bprm->file->f_path, (char *)v->file, sizeof(v->file));
	if (n <= 1) {
		v->file[0] = 0; /* unreadable or too long: cannot be a learned file */
		return report(v, p, cg, V_EXECFILE);
	}
	if (!allowed(&allowed_exec_file, p->profile_id, fnv1a_add(h, v->file, n - 1)))
		return report(v, p, cg, V_EXECFILE);
	return 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(enforce_connect, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
	struct violation *v;
	struct policy *p;
	__u16 family;
	__u64 cg;

	if (ret)
		return ret;
	family = BPF_CORE_READ(address, sa_family);
	if (family != AF_INET && family != AF_INET6)
		return 0;
	p = find_policy(&cg);
	if (!p || p->mode < MODE_WATCH)
		return 0;
	v = scratch_rec();
	if (!v)
		return 0;
	__builtin_memset(v->addr, 0, sizeof(v->addr));
	v->path[0] = 0;
	v->family = family;
	if (family == AF_INET) {
		struct sockaddr_in *in = (struct sockaddr_in *)address;
		__u32 a = BPF_CORE_READ(in, sin_addr.s_addr);
		if ((a & 0xff) == 127) /* loopback, network order */
			return 0;
		__builtin_memcpy(v->addr, &a, 4);
		v->port = bpf_ntohs(BPF_CORE_READ(in, sin_port));
	} else {
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)address;
		bpf_probe_read_kernel(v->addr, 16, &in6->sin6_addr);
		v->port = bpf_ntohs(BPF_CORE_READ(in6, sin6_port));
		/* ::1, or IPv4 loopback on an IPv6 socket (::ffff:127.0.0.0/104),
		 * which Java uses by default */
		__u64 *w = (__u64 *)v->addr;
		if (w[0] == 0 && (w[1] == 0x0100000000000000ULL ||
				  (w[1] & 0xffffffffffULL) == 0x7fffff0000ULL))
			return 0;
	}
	/* Hash the 20-byte key {family, port, addr} as user space does. */
	__u8 key[20];
	__builtin_memcpy(key, &v->family, 2);
	__builtin_memcpy(key + 2, &v->port, 2);
	__builtin_memcpy(key + 4, v->addr, 16);
	if (!allowed(&allowed_connect, p->profile_id, fnv1a(key, 20)))
		return report(v, p, cg, V_CONNECT);
	return 0;
}

SEC("lsm.s/file_open")
int BPF_PROG(enforce_write, struct file *file, int ret)
{
	struct violation *v;
	struct policy *p;
	bool write, decoy;
	__u64 cg;
	long n;

	if (ret)
		return ret;
	write = BPF_CORE_READ(file, f_mode) & FMODE_WRITE;
	p = find_policy(&cg);
	if (!p)
		return 0;
	decoy = p->flags & POLICY_DECOYS;
	if (!decoy && !(write && p->mode >= MODE_WATCH))
		return 0;
	v = scratch_rec();
	if (!v)
		return 0;
	n = bpf_d_path(&file->f_path, (char *)v->path, sizeof(v->path));
	if (n <= 1)
		return 0;
	__builtin_memset(v->addr, 0, sizeof(v->addr));
	v->family = 0;
	v->port = 0;
	/* One pass: FNV-1a over the path, keeping the hash as of the last '/'
	 * (= hash of the directory, slash included) and of the whole path. A
	 * separate "find the last slash" loop makes the verifier track every
	 * position and blow up. */
	__u64 h = 0xcbf29ce484222325ULL, hdir = 0;
	for (int i = 0; i < PATH_LEN; i++) {
		if (i >= n - 1)
			break;
		__u8 c = v->path[i];
		h ^= c;
		h *= 0x100000001b3ULL;
		if (c == '/')
			hdir = h;
	}
	if (decoy && allowed(&decoys, p->profile_id, h))
		return report_as(v, p, cg, V_DECOY, false);
	if (!write || p->mode < MODE_WATCH)
		return 0;
	/* Pseudo files are always allowed: /proc/self/..., /dev/null, /sys/...
	 * procfs by filesystem type, not path: runc (1.6) writes the AppArmor
	 * label of every exec through a detached procfs mount, whose paths have
	 * no /proc in front (/255/task/255/attr/apparmor/exec). */
	if (BPF_CORE_READ(file, f_inode, i_sb, s_magic) == PROC_SUPER_MAGIC)
		return 0;
	if (v->path[0] == '/' && ((v->path[1] == 'd' && v->path[2] == 'e' && v->path[3] == 'v' && v->path[4] == '/') ||
				  (v->path[1] == 's' && v->path[2] == 'y' && v->path[3] == 's' && v->path[4] == '/')))
		return 0;
	/* Container runtime state, written while a container starts (runc's
	 * exec.fifo, hooks writing into .../<container id>/rootfs/). The paths
	 * hold the container ID, so they never match a learned directory, and
	 * a running container cannot see them. */
	if (has_prefix(v->path, RUNTIME_STATE_DIR, sizeof(RUNTIME_STATE_DIR) - 1))
		return 0;
	if (!hdir)
		return 0;
	if (!allowed(&allowed_write, p->profile_id, hdir))
		return report(v, p, cg, V_WRITE);
	return 0;
}
