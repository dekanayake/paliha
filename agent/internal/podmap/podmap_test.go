package podmap

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	uid = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"
	cid = "1111111111111111111111111111111111111111111111111111111111111111"
)

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Ino
}

func TestLookupCgroupLayouts(t *testing.T) {
	layouts := map[string]string{
		"systemd":  "kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-pod0b1c2d3e_4f50_6172_8394_a5b6c7d8e9f0.slice/cri-containerd-" + cid + ".scope",
		"cgroupfs": "kubepods/besteffort/pod" + uid + "/" + cid,
	}
	for name, rel := range layouts {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, rel)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			r := New(root)
			if err := r.Scan(); err != nil {
				t.Fatal(err)
			}
			r.pods[uid] = &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: "web-7d9f", Namespace: "shop", UID: uid,
					OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "web-7d9"}},
				},
				Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{
					{Name: "app", ContainerID: "containerd://" + cid},
				}},
			}

			want := Info{Namespace: "shop", Pod: "web-7d9f", Container: "app",
				Owner: "ReplicaSet/web-7d9", PodUID: uid, ContainerID: cid}

			// Kernel-reported names: resolves with no scan at all.
			fresh := New(t.TempDir())
			fresh.pods = r.pods
			leaf, parent := filepath.Base(dir), filepath.Base(filepath.Dir(dir))
			if got := fresh.Lookup(12345, leaf, parent); got != want {
				t.Fatalf("Lookup by names = %+v, want %+v", got, want)
			}

			// No names (fallback): resolves through the inode table.
			if got := r.Lookup(inode(t, dir), "", ""); got != want {
				t.Fatalf("Lookup by inode = %+v, want %+v", got, want)
			}
		})
	}
}

func TestLookupHostProcess(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "system.slice", "sshd.service")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	r := New(root)
	if err := r.Scan(); err != nil {
		t.Fatal(err)
	}
	if got := r.Lookup(inode(t, dir), "sshd.service", "system.slice"); got != (Info{}) {
		t.Fatalf("host cgroup resolved to %+v, want empty", got)
	}
}

func TestContainerAlive(t *testing.T) {
	root := t.TempDir()
	id := strings.Repeat("ab", 32)
	dir := filepath.Join(root, "kubepods", "pod11111111-2222-3333-4444-555555555555", id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ev := filepath.Join(dir, "cgroup.events")
	os.WriteFile(ev, []byte("populated 1\nfrozen 0\n"), 0o644)
	r := New(root)
	if err := r.Scan(); err != nil {
		t.Fatal(err)
	}
	if !r.ContainerAlive(id) {
		t.Fatal("populated container reported dead")
	}
	os.WriteFile(ev, []byte("populated 0\nfrozen 0\n"), 0o644)
	if r.ContainerAlive(id) {
		t.Fatal("empty container reported alive")
	}
	if r.ContainerAlive(strings.Repeat("cd", 32)) {
		t.Fatal("container without a cgroup after a scan reported alive")
	}
	os.RemoveAll(dir)
	if r.ContainerAlive(id) {
		t.Fatal("removed cgroup reported alive")
	}
}

func TestContainersByCgroup(t *testing.T) {
	root := t.TempDir()
	podDir := filepath.Join(root, "kubepods", "pod"+uid)
	ctrDir := filepath.Join(podDir, cid)
	sub := filepath.Join(ctrDir, "init.scope", "worker")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	r := New(root)
	if err := r.Scan(); err != nil {
		t.Fatal(err)
	}
	got := r.ContainersByCgroup(uid)
	for dir, want := range map[string]string{podDir: "", ctrDir: cid, filepath.Dir(sub): cid, sub: cid} {
		if id, ok := got[inode(t, dir)]; !ok || id != want {
			t.Errorf("%s: container %q (found %v), want %q", dir, id, ok, want)
		}
	}
}
