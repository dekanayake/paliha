package loadprobe

import "strings"

// Kind says what was observed.
type Kind string

const (
	KindLib     Kind = "lib"     // mapped executable: shared library or program
	KindJar     Kind = "jar"     // .jar opened
	KindWrite   Kind = "write"   // a directory written in, ends in "/"
	KindConnect Kind = "connect" // "ip:port"
	KindModule  Kind = "module"  // "pypi:<module>" or "npm:<package>"
)

// Describe turns a raw kernel event into a Kind and a name. Names that carry
// no signal (a Python stdlib file) come back empty.
func Describe(kind uint32, name, path string) (Kind, string) {
	switch kind {
	case 1:
		return KindLib, name
	case 2:
		return KindJar, name
	case 3:
		if i := strings.LastIndexByte(path, '/'); i >= 0 {
			return KindWrite, ContainerPath(path[:i+1])
		}
		return KindWrite, ""
	case 5:
		return KindModule, Module(path)
	}
	return "", ""
}

// Module names the third-party package a source file belongs to:
//
//	/usr/local/lib/python3.12/site-packages/yaml/__init__.py -> pypi:yaml
//	/app/node_modules/@scope/pkg/lib/index.js                -> npm:@scope/pkg
func Module(path string) string {
	for _, marker := range []string{"/site-packages/", "/dist-packages/"} {
		if i := strings.LastIndex(path, marker); i >= 0 {
			rest := path[i+len(marker):]
			first, _, _ := strings.Cut(rest, "/")
			first = strings.TrimSuffix(strings.TrimSuffix(first, ".pyc"), ".py")
			if first == "" || first == "__pycache__" || strings.HasSuffix(first, ".dist-info") {
				return ""
			}
			return "pypi:" + first
		}
	}
	if i := strings.LastIndex(path, "/node_modules/"); i >= 0 {
		parts := strings.Split(path[i+len("/node_modules/"):], "/")
		if len(parts) == 0 || parts[0] == "" {
			return ""
		}
		if strings.HasPrefix(parts[0], "@") && len(parts) > 1 {
			return "npm:" + parts[0] + "/" + parts[1]
		}
		return "npm:" + parts[0]
	}
	return ""
}

const (
	runtimeStateDir = "/run/containerd/"
	runtimeTaskDir  = runtimeStateDir + "io.containerd.runtime.v2.task/"
)

// ContainerPath turns a host path into a container's root filesystem
// (<task dir>/<namespace>/<id>/rootfs/x) into the path the container sees
// (/x). Runtime hooks write there before the container's root is switched;
// after a restart the same write shows up as /x, with a new container ID in
// the host path, so only the container form can be learned. Other runtime
// state (runc's exec.fifo) is not the workload's behaviour and is dropped
// (""); the kernel write rule skips /run/containerd/ too.
func ContainerPath(p string) string {
	if rest, ok := strings.CutPrefix(p, runtimeTaskDir); ok {
		if _, after, found := strings.Cut(rest, "/rootfs/"); found {
			return "/" + after
		}
	}
	if strings.HasPrefix(p, runtimeStateDir) {
		return ""
	}
	return p
}
