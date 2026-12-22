package profiles

import "testing"

func TestBoundName(t *testing.T) {
	list := []string{"/bin/date -> /usr/bin/date"}
	for pair, want := range map[string]bool{
		"/bin/date -> /usr/bin/id":   true,  // bound: another file is drift
		"/bin/dat -> /usr/bin/id":    false, // not the same name
		"/bin/true -> /usr/bin/true": false, // learned by name only
	} {
		if got := boundName(list, pair); got != want {
			t.Errorf("boundName(%q) = %v, want %v", pair, got, want)
		}
	}
}
