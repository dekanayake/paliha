package loadprobe

import "testing"

func TestModule(t *testing.T) {
	cases := map[string]string{
		"/usr/local/lib/python3.12/site-packages/yaml/__init__.py":       "pypi:yaml",
		"/usr/lib/python3/dist-packages/six.py":                          "pypi:six",
		"/usr/local/lib/python3.12/site-packages/yaml/__pycache__/x.pyc": "pypi:yaml",
		"/usr/local/lib/python3.12/json/__init__.py":                     "",
		"/app/node_modules/lodash/lodash.js":                             "npm:lodash",
		"/app/node_modules/@scope/pkg/lib/index.js":                      "npm:@scope/pkg",
		"/app/node_modules/a/node_modules/minimist/index.js":             "npm:minimist",
	}
	for in, want := range cases {
		if got := Module(in); got != want {
			t.Errorf("Module(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDescribeWrite(t *testing.T) {
	if k, n := Describe(3, "", "/usr/local/tomcat/logs/catalina.log"); k != KindWrite || n != "/usr/local/tomcat/logs/" {
		t.Fatalf("Describe write = %s %s", k, n)
	}
}

func TestContainerPath(t *testing.T) {
	cases := map[string]string{
		"/run/containerd/io.containerd.runtime.v2.task/k8s.io/abc123/rootfs/":     "/",
		"/run/containerd/io.containerd.runtime.v2.task/k8s.io/abc123/rootfs/etc/": "/etc/",
		"/tmp/": "/tmp/",
		"/run/containerd/io.containerd.runtime.v2.task/k8s.io/abc123/": "",
		"/run/containerd/runc/k8s.io/abc123/":                          "",
	}
	for in, want := range cases {
		if got := ContainerPath(in); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}
