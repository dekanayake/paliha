package store

import (
	"context"
	"os"
	"testing"
	"time"
)

// Needs a scratch database: SHIELD_TEST_PG=postgres://... go test ./internal/store
func TestPGRoundTrip(t *testing.T) {
	url := os.Getenv("SHIELD_TEST_PG")
	if url == "" {
		t.Skip("SHIELD_TEST_PG not set")
	}
	ctx := context.Background()
	db, err := OpenPG(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, _ = db.pool.Exec(ctx, `TRUNCATE agents, observations, violations`)

	now := time.Now().UTC().Truncate(time.Microsecond)
	a := New()
	a.Attach(db)
	a.Ingest(Batch{Node: "n1", Kernel: "6.8", AgentStart: now, Features: map[string]bool{"exec": true},
		Observations: []Observation{{Namespace: "ns", Pod: "p", PodUID: "u1", Container: "c", Kind: "exec", Name: "/bin/sh", FirstSeen: now, LastSeen: now, Count: 1}},
		Violations:   []Violation{{Time: now, Namespace: "ns", Pod: "p", Kind: "exec", Path: "/usr/bin/id", Action: "denied"}},
	}, now)
	// Running totals: the second copy of the key wins.
	a.Ingest(Batch{Node: "n1", Observations: []Observation{{Namespace: "ns", Pod: "p", PodUID: "u1", Container: "c", Kind: "exec", Name: "/bin/sh", FirstSeen: now, LastSeen: now, Count: 5}}}, now)

	b := New()
	ag, ob, vi, err := b.Restore(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if ag != 1 || ob != 1 || vi != 1 {
		t.Fatalf("restored %d agents, %d observations, %d violations", ag, ob, vi)
	}
	if o := b.Observations()[0]; o.Count != 5 || o.Name != "/bin/sh" {
		t.Fatalf("observation %+v", o)
	}
	if v := b.Violations()[0]; v.Path != "/usr/bin/id" {
		t.Fatalf("violation %+v", v)
	}

	b.Attach(db)
	b.Prune(map[string]bool{}, now.Add(time.Hour)) // pod u1 gone
	c := New()
	if _, ob, _, _ := c.Restore(ctx, db); ob != 0 {
		t.Fatalf("prune left %d observations", ob)
	}
}
