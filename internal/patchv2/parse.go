package patchv2

import (
	"regexp"
	"strings"
)

// Inst is one `Inst` line of `apt-get -s`: a package that would be installed or upgraded.
// Old is empty for a new install. Origins is the list of `Label:Version/Archive` tokens.
type Inst struct {
	Name    string
	Arch    string
	Old     string
	New     string
	Origins []string
}

// Remv is one `Remv` or `Purg` line: a package the simulation would remove.
type Remv struct {
	Name string
	Arch string
	Old  string
}

// Simulation is what ParseSimulation read from the output of `apt-get -s`.
type Simulation struct {
	Inst []Inst
	Remv []Remv
	// RemoveListed are the names of the "The following packages will be REMOVED:" block; apt
	// prints it also when it then refuses the removal and prints no Remv line.
	RemoveListed []string
	// HeldChanged are the names of the "The following held packages will be changed:" block.
	HeldChanged []string
	// EssentialRemoval is set by the "essential packages will be removed" warning.
	EssentialRemoval bool
	// Errors are the `E:` lines, prefix removed.
	Errors []string
	// Unparsed counts Inst/Remv/Purg lines that did not fit the grammar. The names and
	// versions of parsed lines end up in the argv of the real install, so a line that does
	// not fit is never passed on; the caller must treat Unparsed > 0 as a failed simulation.
	Unparsed int
}

var (
	// Debian package names (Policy 5.6.7) plus the apt arch qualifier.
	reInstName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}(:[a-z0-9][a-z0-9-]{0,15})?$`)
	// Debian versions (Policy 5.6.12) as far as apt prints them.
	reInstVer = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+~:-]{0,127}$`)
	reArch    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,15}$`)
)

// ParseSimulation reads the output of `apt-get -s ...` (LC_ALL=C).
func ParseSimulation(out string) Simulation {
	var s Simulation
	lines := strings.Split(out, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimRight(lines[i], "\r")
		switch {
		case strings.HasPrefix(line, "Inst "):
			if in, ok := parseInst(line[5:]); ok {
				s.Inst = append(s.Inst, in)
			} else {
				s.Unparsed++
			}
		case strings.HasPrefix(line, "Remv "), strings.HasPrefix(line, "Purg "):
			if r, ok := parseRemv(line[5:]); ok {
				s.Remv = append(s.Remv, r)
			} else {
				s.Unparsed++
			}
		case strings.HasPrefix(line, "E: "):
			s.Errors = append(s.Errors, strings.TrimSpace(line[3:]))
		case strings.HasPrefix(line, "WARNING: The following essential packages will be removed"):
			s.EssentialRemoval = true
		case line == "The following held packages will be changed:":
			names, next := indentedBlock(lines, i+1)
			s.HeldChanged = append(s.HeldChanged, names...)
			i = next - 1
		case line == "The following packages will be REMOVED:":
			names, next := indentedBlock(lines, i+1)
			s.RemoveListed = append(s.RemoveListed, names...)
			i = next - 1
		}
	}
	return s
}

// indentedBlock reads the two-space-indented continuation lines of an apt list block and
// returns the names and the index of the first line after the block.
func indentedBlock(lines []string, from int) ([]string, int) {
	var names []string
	i := from
	for ; i < len(lines) && strings.HasPrefix(lines[i], "  "); i++ {
		for _, f := range strings.Fields(lines[i]) {
			names = append(names, strings.TrimSuffix(f, "*"))
		}
	}
	return names, i
}

// splitName splits `name` or `name:arch`.
func splitName(tok string) (name, arch string, ok bool) {
	if !reInstName.MatchString(tok) {
		return "", "", false
	}
	if i := strings.IndexByte(tok, ':'); i >= 0 {
		return tok[:i], tok[i+1:], true
	}
	return tok, "", true
}

// parseInst parses `name [old] (new origin[, origin...] [arch])` (the part after "Inst ").
func parseInst(rest string) (Inst, bool) {
	var in Inst
	sp := strings.IndexByte(rest, ' ')
	if sp <= 0 {
		return in, false
	}
	name, arch, ok := splitName(rest[:sp])
	if !ok {
		return in, false
	}
	in.Name, in.Arch = name, arch
	rest = rest[sp+1:]
	if strings.HasPrefix(rest, "[") {
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return in, false
		}
		in.Old = rest[1:end]
		if !reInstVer.MatchString(in.Old) {
			return in, false
		}
		rest = strings.TrimPrefix(rest[end+1:], " ")
	}
	if !strings.HasPrefix(rest, "(") {
		return in, false
	}
	// Everything up to the matching ')' that closes the line; a trailing " []" (broken
	// dependency marker) after it is tolerated.
	rest = strings.TrimSuffix(rest, " []")
	if !strings.HasSuffix(rest, ")") {
		return in, false
	}
	body := rest[1 : len(rest)-1]
	sp = strings.IndexByte(body, ' ')
	if sp <= 0 {
		return in, false
	}
	in.New = body[:sp]
	if !reInstVer.MatchString(in.New) {
		return in, false
	}
	body = body[sp+1:]
	lb := strings.LastIndex(body, " [")
	if lb < 0 || !strings.HasSuffix(body, "]") {
		return in, false
	}
	archTok := body[lb+2 : len(body)-1]
	if !reArch.MatchString(archTok) {
		return in, false
	}
	if in.Arch == "" {
		in.Arch = archTok
	}
	for _, o := range strings.Split(body[:lb], ", ") {
		if o = strings.TrimSpace(o); o != "" {
			in.Origins = append(in.Origins, o)
		}
	}
	return in, true
}

// parseRemv parses `name [old]` (optionally followed by more markers).
func parseRemv(rest string) (Remv, bool) {
	var r Remv
	f := strings.Fields(rest)
	if len(f) == 0 {
		return r, false
	}
	name, arch, ok := splitName(f[0])
	if !ok {
		return r, false
	}
	r.Name, r.Arch = name, arch
	if len(f) > 1 && strings.HasPrefix(f[1], "[") && strings.HasSuffix(f[1], "]") {
		r.Old = f[1][1 : len(f[1])-1]
		if !reInstVer.MatchString(r.Old) {
			return r, false
		}
	}
	return r, true
}

// Installed is one installed package as dpkg-query reports it.
type Installed struct {
	Name    string
	Arch    string
	Version string
}

// ParseInstalled reads `dpkg-query -W -f='${Package}\t${Architecture}\t${Status}\t${Version}\n'`
// and keeps the packages whose state is "installed" (a package on hold, "hold ok installed",
// is installed too). Rows that do not fit are dropped.
func ParseInstalled(out string) []Installed {
	var rows []Installed
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(f) != 4 {
			continue
		}
		st := strings.Fields(f[2])
		if len(st) != 3 || st[2] != "installed" {
			continue
		}
		if !reInstName.MatchString(f[0]) || !reArch.MatchString(f[1]) || !reInstVer.MatchString(f[3]) {
			continue
		}
		rows = append(rows, Installed{Name: f[0], Arch: f[1], Version: f[3]})
	}
	return rows
}
