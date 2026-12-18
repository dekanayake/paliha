// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Helpers shared by the agent's eBPF programs.
#pragma once

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#define CG_NAME_LEN 128

/* Linux 6.15 renamed kernfs_node.parent to __parent. */
struct kernfs_node___new {
	struct kernfs_node *__parent;
} __attribute__((preserve_access_index));

static __always_inline struct kernfs_node *kn_parent(struct kernfs_node *kn)
{
	if (bpf_core_field_exists(kn->parent))
		return BPF_CORE_READ(kn, parent);
	return BPF_CORE_READ((struct kernfs_node___new *)kn, __parent);
}

/* Copy the names of the task's cgroup v2 directory and its parent, e.g.
 * "cri-containerd-<id>.scope" and "...-pod<uid>.slice". They carry the
 * container ID and pod UID, so user space needs no cgroup tree scan. */
static __always_inline void cgroup_names(struct task_struct *task,
					 __u8 leaf[CG_NAME_LEN],
					 __u8 parent[CG_NAME_LEN])
{
	struct kernfs_node *kn = BPF_CORE_READ(task, cgroups, dfl_cgrp, kn);

	leaf[0] = 0;
	parent[0] = 0;
	if (!kn)
		return;
	bpf_probe_read_kernel_str(leaf, CG_NAME_LEN, BPF_CORE_READ(kn, name));
	struct kernfs_node *p = kn_parent(kn);
	if (p)
		bpf_probe_read_kernel_str(parent, CG_NAME_LEN, BPF_CORE_READ(p, name));
}
