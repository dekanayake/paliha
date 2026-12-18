// Package reach decides, for each CVE a scanner found in a container, how
// close the vulnerable code is to running, from what the node agents saw:
//
//	executed   the vulnerable program itself was run
//	loaded     the vulnerable library / jar / binary was mapped or opened
//	not-loaded the agent watched this container and never saw it load
//	unknown    the agent cannot see this kind of package (e.g. Python),
//	           or has no observations for the container yet
package reach

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Status of one CVE in one container.
type Status string

const (
	Executed  Status = "executed"
	Loaded    Status = "loaded"
	NotLoaded Status = "not-loaded"
	Unknown   Status = "unknown"
)

// Rank orders statuses from most to least urgent.
func (s Status) Rank() int {
	switch s {
	case Executed:
		return 0
	case Loaded:
		return 1
	case Unknown:
		return 2
	default:
		return 3
	}
}

// Vuln is the part of a scanner finding that matching needs.
type Vuln struct {
	Package string // e.g. "bash", "libssl1.0.0", "struts2-core"
	PURL    string // e.g. "pkg:deb/debian/bash@4.2", "pkg:maven/org.apache.struts/struts2-core@2.3.12"
	PkgPath string // file the scanner found it in, when it reports one
}

// Seen is one observation for a container, merged across its pods.
type Seen struct {
	Kind  string // exec | lib | jar
	Name  string // full path for exec, file name otherwise
	Count uint64
}

// Observed is everything the agents saw one container do.
type Observed struct {
	Execs map[string]Seen // by base name of the executed path
	Libs  map[string]Seen // by file name of executable mappings
	Jars  map[string]Seen // by file name
	Mods  map[string]Seen // "pypi:<module>" / "npm:<package>"
}

// Empty reports whether the agents saw nothing at all for the container.
func (o Observed) Empty() bool { return len(o.Execs)+len(o.Libs)+len(o.Jars)+len(o.Mods) == 0 }

// NewObserved builds the lookup tables from raw observations.
func NewObserved(seen []Seen) Observed {
	o := Observed{Execs: map[string]Seen{}, Libs: map[string]Seen{}, Jars: map[string]Seen{}, Mods: map[string]Seen{}}
	for _, s := range seen {
		switch s.Kind {
		case "exec":
			add(o.Execs, path.Base(s.Name), s)
		case "lib":
			add(o.Libs, s.Name, s)
		case "jar":
			add(o.Jars, s.Name, s)
		case "module":
			add(o.Mods, strings.ToLower(s.Name), s)
		}
	}
	return o
}

func add(m map[string]Seen, k string, s Seen) {
	if prev, ok := m[k]; ok {
		s.Count += prev.Count
	}
	m[k] = s
}

// Classify returns the status of one finding and the evidence for it.
func Classify(v Vuln, o Observed) (Status, []string) {
	if o.Empty() {
		return Unknown, []string{"no observations from the node agent for this container yet"}
	}
	switch purlType(v.PURL) {
	case "deb", "rpm", "apk":
		return classifyOS(v.Package, o)
	case "maven":
		return classifyJar(v, o)
	case "golang":
		return classifyBinary(v, o)
	case "pypi":
		return classifyModule("pypi", pythonModules(v.Package), o)
	case "npm":
		return classifyModule("npm", []string{strings.ToLower(v.Package)}, o)
	case "":
		return classifyOS(v.Package, o) // OS findings without a PURL
	default:
		return Unknown, []string{fmt.Sprintf("%s packages are not tracked yet", purlType(v.PURL))}
	}
}

func purlType(purl string) string {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return ""
	}
	t, _, _ := strings.Cut(rest, "/")
	return t
}

func classifyOS(pkg string, o Observed) (Status, []string) {
	libs, execs := osPatterns(pkg)

	var ev []string
	for _, name := range sortedKeys(o.Execs) {
		if anyMatch(execs, name) {
			s := o.Execs[name]
			ev = append(ev, fmt.Sprintf("executed %s (%d times)", s.Name, s.Count))
		}
	}
	// A program's own file is also mapped executable when it runs.
	for _, name := range sortedKeys(o.Libs) {
		if anyMatch(execs, name) {
			ev = append(ev, fmt.Sprintf("program file %s mapped", name))
		}
	}
	if len(ev) > 0 {
		return Executed, ev
	}
	for _, name := range sortedKeys(o.Libs) {
		if anyMatch(libs, name) {
			ev = append(ev, fmt.Sprintf("library %s mapped executable", name))
		}
	}
	if len(ev) > 0 {
		return Loaded, ev
	}
	return NotLoaded, []string{fmt.Sprintf("no file of package %s executed or mapped", pkg)}
}

func classifyJar(v Vuln, o Observed) (Status, []string) {
	var want []string
	if v.PkgPath != "" && strings.HasSuffix(v.PkgPath, ".jar") {
		want = append(want, path.Base(v.PkgPath))
	}
	// pkg:maven/<group>/<artifact>@<version>
	artifact := v.Package
	if i := strings.LastIndex(artifact, ":"); i >= 0 {
		artifact = artifact[i+1:]
	}
	var ev []string
	for _, name := range sortedKeys(o.Jars) {
		hit := strings.HasPrefix(name, artifact+"-") || name == artifact+".jar"
		for _, w := range want {
			hit = hit || name == w
		}
		if hit {
			ev = append(ev, fmt.Sprintf("jar %s opened", name))
		}
	}
	if len(ev) > 0 {
		return Loaded, ev
	}
	if len(o.Jars) == 0 {
		return Unknown, []string{"no jar opened in this container; it may be a fat jar or not Java"}
	}
	return NotLoaded, []string{fmt.Sprintf("jar for %s never opened", artifact)}
}

func classifyBinary(v Vuln, o Observed) (Status, []string) {
	if v.PkgPath == "" {
		return Unknown, []string{"scanner did not say which binary contains the module"}
	}
	bin := path.Base(v.PkgPath)
	if s, ok := o.Execs[bin]; ok {
		return Loaded, []string{fmt.Sprintf("binary %s running (%d execs); vulnerable function calls not yet traced", s.Name, s.Count)}
	}
	if _, ok := o.Libs[bin]; ok {
		return Loaded, []string{fmt.Sprintf("binary %s mapped; vulnerable function calls not yet traced", bin)}
	}
	return NotLoaded, []string{fmt.Sprintf("binary %s never executed", bin)}
}

// pythonImports maps distribution names to the module they import as, where
// they differ. Others: lower case, '-' -> '_'.
var pythonImports = map[string][]string{
	"pyyaml": {"yaml", "_yaml"}, "beautifulsoup4": {"bs4"}, "pillow": {"pil"}, "python-dateutil": {"dateutil"},
	"scikit-learn": {"sklearn"}, "opencv-python": {"cv2"}, "pyjwt": {"jwt"}, "protobuf": {"google"},
	"pycryptodome": {"crypto"}, "pymysql": {"pymysql"}, "msgpack-python": {"msgpack"}, "setuptools": {"setuptools", "pkg_resources"},
}

func pythonModules(dist string) []string {
	d := strings.ToLower(dist)
	if m, ok := pythonImports[d]; ok {
		return m
	}
	return []string{strings.ReplaceAll(d, "-", "_"), d}
}

func classifyModule(eco string, names []string, o Observed) (Status, []string) {
	for _, n := range names {
		if _, ok := o.Mods[eco+":"+n]; ok {
			return Loaded, []string{fmt.Sprintf("%s module %s imported", eco, n)}
		}
	}
	any := false
	for k := range o.Mods {
		if strings.HasPrefix(k, eco+":") {
			any = true
			break
		}
	}
	if !any {
		return Unknown, []string{fmt.Sprintf("no %s module imports seen in this container", eco)}
	}
	return NotLoaded, []string{fmt.Sprintf("%s never imported", names[0])}
}

// knownFiles maps OS package names to the file names they put on disk, where
// the package name alone does not say. Patterns match a file name, no path.
var knownFiles = map[string]struct{ libs, execs []string }{
	"libc6":               {libs: []string{`^libc[.-]`, `^ld-linux`, `^ld-[0-9.]+\.so`}},
	"glibc":               {libs: []string{`^libc[.-]`, `^ld-linux`}},
	"musl":                {libs: []string{`^ld-musl`, `^libc\.musl`}},
	"libc-bin":            {execs: []string{`^(ldconfig|getent|iconv|locale)$`}},
	"zlib1g":              {libs: []string{`^libz\.so`}},
	"zlib":                {libs: []string{`^libz\.so`}},
	"openssl":             {libs: []string{`^lib(ssl|crypto)\.so`}, execs: []string{`^openssl$`}},
	"libcrypto3":          {libs: []string{`^libcrypto\.so`}},
	"libssl3":             {libs: []string{`^lib(ssl|crypto)\.so`}},
	"apache2-bin":         {libs: []string{`^mod_.*\.so$`}, execs: []string{`^(apache2|httpd)$`}},
	"apache2.2-bin":       {libs: []string{`^mod_.*\.so$`}, execs: []string{`^(apache2|httpd)$`}},
	"apache2":             {execs: []string{`^(apache2|apache2ctl|httpd)$`}},
	"apache2-mpm-worker":  {execs: []string{`^apache2$`}},
	"apache2-mpm-prefork": {execs: []string{`^apache2$`}},
	"coreutils":           {execs: []string{`^(coreutils|ls|cat|cp|mv|rm|id|uname|env|date|echo|chmod|chown|mkdir|sleep|head|tail|sort|tr|cut|wc|stat|tee|touch|ln|dirname|basename|true|false)$`}},
	"curl":                {execs: []string{`^curl$`}},
	"perl-base":           {execs: []string{`^perl`}},
}

var libRoot = regexp.MustCompile(`^(lib[a-zA-Z_+]+?)(?:[-_]?[0-9][0-9a-z.+-]*)?$`)

var patternCache = map[string][2][]*regexp.Regexp{}

// osPatterns returns file-name patterns for a package's libraries and programs.
func osPatterns(pkg string) (libs, execs []*regexp.Regexp) {
	if p, ok := patternCache[pkg]; ok {
		return p[0], p[1]
	}
	var ls, es []string
	if k, ok := knownFiles[pkg]; ok {
		ls, es = k.libs, k.execs
	} else if m := libRoot.FindStringSubmatch(pkg); m != nil {
		// libssl1.0.0 -> libssl.so*, libbz2-1.0 -> libbz2.so*
		ls = []string{`^` + regexp.QuoteMeta(m[1]) + `[0-9.\-]*\.so`}
	} else {
		es = []string{`^` + regexp.QuoteMeta(pkg) + `$`}
	}
	libs, execs = compile(ls), compile(es)
	patternCache[pkg] = [2][]*regexp.Regexp{libs, execs}
	return libs, execs
}

func compile(ps []string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(ps))
	for _, p := range ps {
		out = append(out, regexp.MustCompile(p))
	}
	return out
}

func anyMatch(rs []*regexp.Regexp, s string) bool {
	for _, r := range rs {
		if r.MatchString(s) {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]Seen) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
