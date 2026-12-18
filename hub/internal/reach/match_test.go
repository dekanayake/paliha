package reach

import "testing"

func TestClassify(t *testing.T) {
	shellshock := NewObserved([]Seen{
		{Kind: "exec", Name: "/usr/sbin/apache2", Count: 3},
		{Kind: "exec", Name: "/bin/bash", Count: 2},
		{Kind: "lib", Name: "libc-2.13.so", Count: 9},
		{Kind: "lib", Name: "libssl.so.1.0.0", Count: 1},
		{Kind: "lib", Name: "libbz2.so.1.0.4", Count: 1},
	})
	struts := NewObserved([]Seen{
		{Kind: "exec", Name: "/usr/lib/jvm/bin/java", Count: 1},
		{Kind: "lib", Name: "libjvm.so", Count: 1},
		{Kind: "jar", Name: "struts2-core-2.3.12.jar", Count: 1},
		{Kind: "jar", Name: "commons-io-2.0.1.jar", Count: 1},
	})

	py := NewObserved([]Seen{{Kind: "exec", Name: "/usr/local/bin/python"}, {Kind: "module", Name: "pypi:yaml"}})
	node := NewObserved([]Seen{{Kind: "module", Name: "npm:lodash"}})

	cases := []struct {
		name string
		v    Vuln
		o    Observed
		want Status
	}{
		{"bash executed", Vuln{Package: "bash", PURL: "pkg:deb/debian/bash@4.2"}, shellshock, Executed},
		{"apache executed", Vuln{Package: "apache2", PURL: "pkg:deb/debian/apache2@2.2"}, shellshock, Executed},
		{"libc6 loaded", Vuln{Package: "libc6", PURL: "pkg:deb/debian/libc6@2.13"}, shellshock, Loaded},
		{"libssl loaded", Vuln{Package: "libssl1.0.0", PURL: "pkg:deb/debian/libssl1.0.0@1.0.1"}, shellshock, Loaded},
		{"libbz2 loaded", Vuln{Package: "libbz2-1.0", PURL: "pkg:deb/debian/libbz2-1.0@1.0.6"}, shellshock, Loaded},
		{"libsqlite not loaded", Vuln{Package: "libsqlite3-0", PURL: "pkg:deb/debian/libsqlite3-0@3.7"}, shellshock, NotLoaded},
		{"gnupg not run", Vuln{Package: "gnupg", PURL: "pkg:deb/debian/gnupg@1.4"}, shellshock, NotLoaded},
		{"struts jar loaded", Vuln{Package: "org.apache.struts:struts2-core", PURL: "pkg:maven/org.apache.struts/struts2-core@2.3.12"}, struts, Loaded},
		{"unused jar", Vuln{Package: "org.yaml:snakeyaml", PURL: "pkg:maven/org.yaml/snakeyaml@1.0"}, struts, NotLoaded},
		{"python no data", Vuln{Package: "PyYAML", PURL: "pkg:pypi/pyyaml@3.13"}, struts, Unknown},
		{"pyyaml loaded", Vuln{Package: "PyYAML", PURL: "pkg:pypi/pyyaml@3.13"}, py, Loaded},
		{"requests not loaded", Vuln{Package: "requests", PURL: "pkg:pypi/requests@2.0"}, py, NotLoaded},
		{"npm loaded", Vuln{Package: "lodash", PURL: "pkg:npm/lodash@4.17.0"}, node, Loaded},
		{"no data", Vuln{Package: "bash", PURL: "pkg:deb/debian/bash@4.2"}, NewObserved(nil), Unknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ev := Classify(c.v, c.o)
			if got != c.want {
				t.Fatalf("Classify = %s %v, want %s", got, ev, c.want)
			}
			if len(ev) == 0 {
				t.Fatal("no evidence")
			}
		})
	}
}
