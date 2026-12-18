package report

import (
	"testing"
	"time"

	"shield/agent/internal/podmap"
)

func TestUnnamedContainerGetsItsName(t *testing.T) {
	a := NewAggregator()
	known := ""
	a.ContainerName = func(pod, id string) string {
		if id == "c1" {
			return known
		}
		return ""
	}
	start := podmap.Info{Namespace: "shop", Pod: "web-1", PodUID: "u1", ContainerID: "c1"} // name not known yet
	a.Add(start, "lib", "bash", time.Now())
	a.Add(podmap.Info{Namespace: "shop", Pod: "web-1", PodUID: "u1", ContainerID: "c1", Container: "app"}, "lib", "bash", time.Now())

	if got := a.take(false); len(got) != 1 || got[0].Container != "app" {
		t.Fatalf("first flush = %+v, want only the named observation (the unnamed one waits)", got)
	}
	known = "app"
	got := a.take(false)
	if len(got) != 1 || got[0].Container != "app" || got[0].Count != 2 {
		t.Fatalf("after the name is known = %+v, want one merged observation for app", got)
	}

	// Never named: sent without a name after the wait.
	a.Add(podmap.Info{Namespace: "shop", Pod: "web-1", PodUID: "u1", ContainerID: "c9"}, "exec", "/pause", time.Now().Add(-time.Minute))
	if got := a.take(false); len(got) != 1 || got[0].Container != "" {
		t.Fatalf("old unnamed observation = %+v", got)
	}
}
