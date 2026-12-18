// Package metrics serves counters and gauges in the Prometheus text format
// (no client library: a handful of series do not need one). Copied in
// agent/ and hub/ to keep the modules independent.
package metrics

import (
	"fmt"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
)

type series struct {
	help, typ string
	values    map[string]float64 // rendered label set -> value
}

// Registry holds named series. Safe for concurrent use.
type Registry struct {
	mu     sync.Mutex
	series map[string]*series
	funcs  []func(set func(name, help, typ string, v float64, labels ...string))
}

func New() *Registry { return &Registry{series: map[string]*series{}} }

// Default is the process-wide registry.
var Default = New()

func labelString(kv []string) string {
	if len(kv) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i+1 < len(kv); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%s=%s", kv[i], strconv.Quote(kv[i+1]))
	}
	b.WriteByte('}')
	return b.String()
}

func (r *Registry) get(name, help, typ string) *series {
	s := r.series[name]
	if s == nil {
		s = &series{help: help, typ: typ, values: map[string]float64{}}
		r.series[name] = s
	}
	return s
}

// Add adds v to a counter. labels are name/value pairs.
func (r *Registry) Add(name, help string, v float64, labels ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.get(name, help, "counter").values[labelString(labels)] += v
}

// Inc adds 1 to a counter.
func (r *Registry) Inc(name, help string, labels ...string) { r.Add(name, help, 1, labels...) }

// Set sets a gauge.
func (r *Registry) Set(name, help string, v float64, labels ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.get(name, help, "gauge").values[labelString(labels)] = v
}

// OnScrape registers f to set gauges right before each scrape.
func (r *Registry) OnScrape(f func(set func(name, help, typ string, v float64, labels ...string))) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.funcs = append(r.funcs, f)
}

// Handler serves /metrics.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		scrape := map[string]*series{}
		set := func(name, help, typ string, v float64, labels ...string) {
			s := scrape[name]
			if s == nil {
				s = &series{help: help, typ: typ, values: map[string]float64{}}
				scrape[name] = s
			}
			s.values[labelString(labels)] = v
		}
		processMetrics(set)
		r.mu.Lock()
		for _, f := range r.funcs {
			f(set)
		}
		all := map[string]*series{}
		for k, s := range r.series {
			c := &series{help: s.help, typ: s.typ, values: map[string]float64{}}
			for l, v := range s.values {
				c.values[l] = v
			}
			all[k] = c
		}
		r.mu.Unlock()
		for k, s := range scrape {
			all[k] = s
		}
		names := make([]string, 0, len(all))
		for k := range all {
			names = append(names, k)
		}
		sort.Strings(names)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		for _, n := range names {
			s := all[n]
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", n, s.help, n, s.typ)
			ls := make([]string, 0, len(s.values))
			for l := range s.values {
				ls = append(ls, l)
			}
			sort.Strings(ls)
			for _, l := range ls {
				fmt.Fprintf(w, "%s%s %s\n", n, l, strconv.FormatFloat(s.values[l], 'g', -1, 64))
			}
		}
	})
}

// processMetrics reports this process's CPU time and memory from /proc.
func processMetrics(set func(name, help, typ string, v float64, labels ...string)) {
	set("go_goroutines", "Number of goroutines.", "gauge", float64(runtime.NumGoroutine()))
	b, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return
	}
	// Fields after the ")" that ends the command name: utime is field 14,
	// stime 15, rss 24 (1-based, in the full line).
	s := string(b)
	f := strings.Fields(s[strings.LastIndexByte(s, ')')+2:])
	if len(f) < 22 {
		return
	}
	const ticks = 100 // USER_HZ on Linux
	ut, _ := strconv.ParseFloat(f[11], 64)
	st, _ := strconv.ParseFloat(f[12], 64)
	rss, _ := strconv.ParseFloat(f[21], 64)
	set("process_cpu_seconds_total", "User and system CPU time used by this process.", "counter", (ut+st)/ticks)
	set("process_resident_memory_bytes", "Resident memory of this process.", "gauge", rss*float64(os.Getpagesize()))
}
