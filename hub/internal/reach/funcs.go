package reach

import (
	"fmt"
	"sort"
	"strings"
)

// FuncCall is a vulnerable function the agent saw called, from a "func"
// observation named "<cve> <package> <severity> <path>:<symbol>".
type FuncCall struct {
	CVE, Package, Severity, Site string
	Count                        uint64
}

// ParseFunc decodes a "func" observation name.
func ParseFunc(name string) (FuncCall, bool) {
	f := strings.SplitN(name, " ", 4)
	if len(f) != 4 || f[0] == "" || !strings.Contains(f[3], ":") {
		return FuncCall{}, false
	}
	return FuncCall{CVE: f[0], Package: f[1], Severity: f[2], Site: f[3]}, true
}

// FuncCalls groups "func" observations by CVE, one entry per site (calls
// from several pods of a workload are added up), sites sorted.
func FuncCalls(seen []Seen) map[string][]FuncCall {
	bySite := map[[2]string]*FuncCall{}
	for _, s := range seen {
		if s.Kind != "func" {
			continue
		}
		c, ok := ParseFunc(s.Name)
		if !ok {
			continue
		}
		k := [2]string{c.CVE, c.Site}
		if prev := bySite[k]; prev != nil {
			prev.Count += s.Count
			continue
		}
		c.Count = s.Count
		bySite[k] = &c
	}
	out := map[string][]FuncCall{}
	for _, c := range bySite {
		out[c.CVE] = append(out[c.CVE], *c)
	}
	for _, cs := range out {
		sort.Slice(cs, func(i, j int) bool { return cs[i].Site < cs[j].Site })
	}
	return out
}

// FuncEvidence describes the calls as evidence lines.
func FuncEvidence(cs []FuncCall) []string {
	var ev []string
	for _, c := range cs {
		ev = append(ev, fmt.Sprintf("vulnerable function %s called (%d times)", c.Site, c.Count))
	}
	return ev
}
