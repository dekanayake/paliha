package attacks

import (
	"io/fs"
	"sort"
)

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func fileMode(m int) fs.FileMode { return fs.FileMode(m) }
