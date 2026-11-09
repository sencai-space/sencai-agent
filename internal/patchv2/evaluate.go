package patchv2

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

// Input is what the transaction is simulated for. It is built from the VERIFIED args of a
// patch_preview or patch_apply command and from nothing else.
type Input struct {
	Items     []fleetsig.PatchItem
	Origin    string
	Exclude   []string
	AllowDeps []string // apply only: the dependency names the approval allows
	Applying  bool
	// Exact replaces the version request of an item with this exact version, keyed
	// "name|arch" (the second, closing simulation of an apply uses it).
	Exact map[string]string
}

// Driver simulates transactions through a Runner.
type Driver struct {
	Run Runner

	archOnce sync.Once
	arch     string
}

func itemKey(it fleetsig.PatchItem) string { return it.Name + "|" + it.Arch }

// spec is one apt argument for an item: name[:arch][=version]. The item name and arch are
// validated by the signed-args decoder (no trailing '-' or '+', so apt reads no modifier);
// the version is either the validated pin_version, or a version taken from apt's own output
// and re-validated by the parser.
func spec(it fleetsig.PatchItem, version string) string {
	s := it.Name
	if it.Arch != "" {
		s += ":" + it.Arch
	}
	if version != "" {
		s += "=" + version
	}
	return s
}

func (d *Driver) nativeArch(ctx context.Context) string {
	d.archOnce.Do(func() {
		if out, err := d.Run.Run(ctx, Cmd{Name: "dpkg", Args: []string{"--print-architecture"}}); err == nil && out.ExitCode == 0 {
			d.arch = strings.TrimSpace(out.Stdout)
		}
	})
	return d.arch
}

func (d *Driver) installed(ctx context.Context, names []string) ([]Installed, error) {
	args := []string{"-W", "-f", "${Package}\t${Architecture}\t${Status}\t${Version}\n", "--"}
	out, err := d.Run.Run(ctx, Cmd{Name: "dpkg-query", Args: append(args, names...)})
	if err != nil {
		return nil, fmt.Errorf("dpkg-query: %w", err)
	}
	// Exit code 1 means "some names matched nothing"; the rows of the others are still valid.
	if out.ExitCode > 1 {
		return nil, fmt.Errorf("dpkg-query exited %d", out.ExitCode)
	}
	return ParseInstalled(out.Stdout), nil
}

// snapshot reads every package dpkg has on the disk, by name and architecture, with its
// version. Every state in which the files are (partly) there counts as present: a package that
// is "triggers-pending" before an install and "installed" after it (apt runs the pending
// triggers) is the same package at the same version, not a change. Only "not-installed" and
// "config-files" (removed, configuration left) are absent.
func (d *Driver) snapshot(ctx context.Context) (map[string]string, error) {
	out, err := d.Run.Run(ctx, Cmd{Name: "dpkg-query", Args: []string{"-W", "-f", "${Package}\t${Architecture}\t${Status}\t${Version}\n"}})
	if err != nil {
		return nil, fmt.Errorf("dpkg-query: %w", err)
	}
	if out.ExitCode != 0 {
		return nil, fmt.Errorf("dpkg-query exited %d", out.ExitCode)
	}
	m := map[string]string{}
	for _, line := range strings.Split(out.Stdout, "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(f) != 4 {
			continue
		}
		st := strings.Fields(f[2])
		if len(st) != 3 || st[2] == "not-installed" || st[2] == "config-files" {
			continue
		}
		if !reInstName.MatchString(f[0]) || !reArch.MatchString(f[1]) {
			continue
		}
		m[f[0]+"|"+f[1]] = f[3]
	}
	return m, nil
}

func (d *Driver) holdSet(ctx context.Context) (map[string]bool, error) {
	out, err := d.Run.Run(ctx, Cmd{Name: "apt-mark", Args: []string{"showhold"}})
	if err != nil {
		return nil, fmt.Errorf("apt-mark showhold: %w", err)
	}
	if out.ExitCode != 0 {
		return nil, fmt.Errorf("apt-mark showhold exited %d", out.ExitCode)
	}
	hold := map[string]bool{}
	for _, l := range strings.Split(out.Stdout, "\n") {
		if n := strings.TrimSpace(l); n != "" {
			if i := strings.IndexByte(n, ':'); i >= 0 {
				n = n[:i]
			}
			hold[n] = true
		}
	}
	return hold, nil
}

var (
	reNoPackage = regexp.MustCompile(`^Unable to locate package (\S+)`)
	reNoVersion = regexp.MustCompile(`^Version '[^']*' for '(\S+)' was not found`)
	reNoMatch   = regexp.MustCompile(`^Couldn't find any package by (?:regex|glob) '(\S+)'`)
)

// Evaluate simulates the transaction for in.Items and judges it. A non-nil error means a
// tool could not be run at all; a transaction that must not run is a Verdict with a Refusal.
func (d *Driver) Evaluate(ctx context.Context, in Input) (*Verdict, error) {
	items := in.Items
	names := make([]string, 0, len(items))
	seenName := map[string]bool{}
	for _, it := range items {
		if !seenName[it.Name] {
			seenName[it.Name] = true
			names = append(names, it.Name)
		}
	}
	rows, err := d.installed(ctx, names)
	if err != nil {
		return nil, err
	}
	hold, err := d.holdSet(ctx)
	if err != nil {
		return nil, err
	}
	native := d.nativeArch(ctx)

	v := &Verdict{Items: make([]ItemOutcome, len(items)), Held: []string{}, ExcludedHits: []string{}, Grew: []string{}, Deps: []Dep{}}
	active := []int{}
	for i, it := range items {
		o := ItemOutcome{Name: it.Name, Arch: it.Arch, Status: ItemOK}
		row, ok := pickRow(rows, it, native)
		if !ok {
			o.Status = ItemNotInstalled
		} else {
			o.Before = row.Version
			if o.Arch == "" {
				o.Arch = row.Arch
			}
			active = append(active, i)
		}
		v.Items[i] = o
	}

	var sim Simulation
	simFailed := false
	for attempt := 0; len(active) > 0 && attempt < 4; attempt++ {
		args := []string{"-s", "-y", "--only-upgrade", "--no-install-recommends", "--allow-change-held-packages", "install", "--"}
		for _, i := range active {
			ver := items[i].PinVersion
			if ex, ok := in.Exact[itemKey(items[i])]; ok {
				ver = ex
			}
			args = append(args, spec(items[i], ver))
		}
		out, err := d.Run.Run(ctx, Cmd{Name: "apt-get", Args: args})
		if err != nil {
			return nil, fmt.Errorf("apt-get -s: %w", err)
		}
		sim = ParseSimulation(out.Stdout + "\n" + out.Stderr)
		if out.ExitCode == 0 && sim.Unparsed == 0 {
			simFailed = false
			break
		}
		// Items apt cannot find are reported on their own; the simulation is repeated for the rest.
		dropped := map[int]bool{}
		for _, e := range sim.Errors {
			for _, re := range []*regexp.Regexp{reNoPackage, reNoVersion, reNoMatch} {
				if m := re.FindStringSubmatch(e); m != nil {
					nm, ar, _ := splitName(strings.TrimSuffix(m[1], "."))
					for _, i := range active {
						if items[i].Name == nm && (ar == "" || items[i].Arch == "" || items[i].Arch == ar) {
							dropped[i] = true
						}
					}
				}
			}
		}
		if len(dropped) == 0 {
			simFailed = true
			v.Detail = firstError(sim, out)
			break
		}
		var rest []int
		for _, i := range active {
			if dropped[i] {
				v.Items[i].Status = ItemVersionUnavailable
			} else {
				rest = append(rest, i)
			}
		}
		active = rest
		simFailed = true // until a later attempt succeeds
		sim = Simulation{}
		if attempt == 3 {
			v.Detail = "too many unavailable packages to simulate"
		}
	}
	if len(active) == 0 {
		simFailed = false
		sim = Simulation{}
	}
	if simFailed && v.Detail == "" {
		v.Detail = "apt could not simulate the transaction"
	}
	if simFailed {
		for _, i := range active {
			// Nothing is known about these: unavailable, never "ok".
			v.Items[i].Status = ItemVersionUnavailable
		}
		v.Refusal = ReasonSimulationFailed
		return v, nil
	}

	// Match Inst lines to items.
	used := make([]bool, len(sim.Inst))
	for i, it := range items {
		o := &v.Items[i]
		if o.Status == ItemNotInstalled || o.Status == ItemVersionUnavailable {
			continue
		}
		match := -1
		for j, cand := range sim.Inst {
			if used[j] || cand.Name != it.Name || (it.Arch != "" && cand.Arch != it.Arch) {
				continue
			}
			if match < 0 || cand.Arch == native {
				match = j
			}
		}
		if match >= 0 {
			used[match] = true
			l := sim.Inst[match]
			o.Pending = true
			o.Candidate = l.New
			if l.Old != "" {
				o.Before = l.Old
			}
			o.Origin = originLabel(l.Origins)
			o.Security = IsSecurity(l.Origins)
		} else {
			o.Candidate = o.Before // nothing to do: the installed version is the candidate
		}
	}

	// Dependencies, removals, exclusions.
	removed := map[string]bool{}
	for _, r := range sim.Remv {
		removed[r.Name] = true
	}
	for _, n := range sim.RemoveListed {
		removed[n] = true
	}
	for j, l := range sim.Inst {
		if used[j] {
			continue
		}
		change := "install"
		if l.Old != "" {
			change = "upgrade"
		}
		v.Deps = append(v.Deps, Dep{Name: l.Name, Before: l.Old, Candidate: l.New, Change: change})
	}
	for _, r := range sim.Remv {
		v.Deps = append(v.Deps, Dep{Name: r.Name, Before: r.Old, Change: "remove"})
	}
	v.Removals = len(removed)
	if v.Removals == 0 && sim.EssentialRemoval {
		v.Removals = 1
	}
	for _, l := range sim.Inst {
		if l.Old == "" {
			v.Installs++
		} else {
			v.Upgrades++
		}
	}
	v.Lines = sim.Inst

	hits := map[string]bool{}
	checkExcluded := func(name string) {
		if _, hit := Excluded(name, in.Exclude); hit {
			hits[name] = true
		}
		if IsKernelPackage(name) {
			v.KernelInTransaction = true
		}
	}
	for _, it := range items {
		checkExcluded(it.Name)
	}
	for _, l := range sim.Inst {
		checkExcluded(l.Name)
	}
	for n := range removed {
		checkExcluded(n)
	}
	for n := range hits {
		v.ExcludedHits = append(v.ExcludedHits, n)
	}
	sort.Strings(v.ExcludedHits)

	heldSet := map[string]bool{}
	for _, l := range sim.Inst {
		if hold[l.Name] {
			heldSet[l.Name] = true
		}
	}
	for _, n := range sim.HeldChanged {
		heldSet[n] = true
	}
	for n := range heldSet {
		v.Held = append(v.Held, n)
	}
	sort.Strings(v.Held)

	// Per-item verdicts. Precedence: not installed, excluded, removal, held, version, origin.
	itemNames := map[string]bool{}
	for _, it := range items {
		itemNames[it.Name] = true
	}
	for i, it := range items {
		o := &v.Items[i]
		if o.Status != ItemOK {
			o.Reason = reasonOfStatus(o.Status)
			continue
		}
		switch {
		case hits[it.Name]:
			o.Status = ItemExcluded
		case removed[it.Name]:
			o.Status = ItemRemoval
		case heldSet[it.Name]:
			o.Status = ItemHeld
		case o.Pending && it.PinVersion != "" && o.Candidate != it.PinVersion:
			o.Status = ItemVersionUnavailable
		case !o.Pending && !VersionGE(o.Before, it.MinVersion):
			o.Status = ItemVersionUnavailable
		case o.Pending && !VersionGE(o.Candidate, it.MinVersion):
			o.Status = ItemBelowMinimum
		case o.Pending && in.Origin == fleetsig.OriginSecurityOnly && !o.Security:
			o.Status = ItemOriginNotSecurity
		}
		o.Reason = reasonOfStatus(o.Status)
	}

	allow := map[string]bool{}
	for _, n := range in.AllowDeps {
		allow[n] = true
	}
	if in.Applying {
		grew := map[string]bool{}
		for j, l := range sim.Inst {
			if !used[j] && !allow[l.Name] && !itemNames[l.Name] {
				grew[l.Name] = true
			}
		}
		for n := range grew {
			v.Grew = append(v.Grew, n)
		}
		sort.Strings(v.Grew)
	}

	d.sizes(ctx, v, sim.Inst, native)
	v.EstimatedSeconds = 60 + 3*len(sim.Inst) + int(v.DownloadBytes/(4<<20))
	v.TxnHash = computeHash(sim.Inst)
	v.decide(in.Applying)
	return v, nil
}

func originLabel(origins []string) string {
	for _, o := range origins {
		if IsSecurity([]string{o}) {
			return SanitizeOrigin(o)
		}
	}
	if len(origins) > 0 {
		return SanitizeOrigin(origins[0])
	}
	return ""
}

// SanitizeOrigin makes an origin label fit what the backend stores: at most 255 bytes of
// [A-Za-z0-9 :/._+,=-]. Anything else (a non-ASCII letter in a repository label, a quote) is
// replaced by '_' one byte at a time; the backend would otherwise drop the whole item and a
// legitimate preview would lose it.
func SanitizeOrigin(o string) string {
	o = truncate(o, 255)
	b := []byte(o)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte(" :/._+,=-", c) >= 0:
		default:
			b[i] = '_'
		}
	}
	return string(b)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func firstError(sim Simulation, out Out) string {
	if len(sim.Errors) > 0 {
		return truncate(sim.Errors[0], 255)
	}
	if sim.Unparsed > 0 {
		return fmt.Sprintf("%d simulation lines did not parse", sim.Unparsed)
	}
	return "apt-get -s exited " + strconv.Itoa(out.ExitCode)
}

// pickRow chooses the installed row an item refers to: the exact arch when given, else the
// native architecture, else an arch-independent package, else the first row.
func pickRow(rows []Installed, it fleetsig.PatchItem, native string) (Installed, bool) {
	var best *Installed
	for i := range rows {
		r := &rows[i]
		if r.Name != it.Name {
			continue
		}
		if it.Arch != "" {
			if r.Arch == it.Arch {
				return *r, true
			}
			continue
		}
		if r.Arch == native {
			return *r, true
		}
		if best == nil || r.Arch == "all" {
			best = r
		}
	}
	if best != nil {
		return *best, true
	}
	return Installed{}, false
}

var errNoSizes = errors.New("sizes unknown")

// sizes fills DownloadBytes and InstallDeltaBytes from package metadata: the .deb Size and
// the Installed-Size of the new versions against the Installed-Size of the old ones. `apt-get
// -s` prints no sizes, so this is an estimate (it ignores the apt cache); when the metadata
// cannot be read both stay 0, which the verdict does not treat as "free".
func (d *Driver) sizes(ctx context.Context, v *Verdict, lines []Inst, native string) {
	if len(lines) == 0 {
		return
	}
	if err := d.sizesErr(ctx, v, lines, native); err != nil {
		v.DownloadBytes, v.InstallDeltaBytes = 0, 0
	}
}

func (d *Driver) sizesErr(ctx context.Context, v *Verdict, lines []Inst, native string) error {
	args := []string{"show", "--"}
	for _, l := range lines {
		s := l.Name
		if l.Arch != "" && l.Arch != native && l.Arch != "all" {
			s += ":" + l.Arch
		}
		args = append(args, s+"="+l.New)
	}
	out, err := d.Run.Run(ctx, Cmd{Name: "apt-cache", Args: args})
	if err != nil || out.ExitCode != 0 {
		return errNoSizes
	}
	type meta struct{ size, inst int64 }
	newMeta := map[string]meta{}
	var pkg, ver string
	var cur meta
	flush := func() {
		if pkg != "" && ver != "" {
			newMeta[pkg+"="+ver] = cur
		}
		pkg, ver, cur = "", "", meta{}
	}
	for _, line := range strings.Split(out.Stdout, "\n") {
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "Package: "):
			pkg = strings.TrimSpace(line[9:])
		case strings.HasPrefix(line, "Version: "):
			ver = strings.TrimSpace(line[9:])
		case strings.HasPrefix(line, "Size: "):
			cur.size, _ = strconv.ParseInt(strings.TrimSpace(line[6:]), 10, 64)
		case strings.HasPrefix(line, "Installed-Size: "):
			cur.inst, _ = strconv.ParseInt(strings.TrimSpace(line[16:]), 10, 64)
		}
	}
	flush()

	var oldNames []string
	for _, l := range lines {
		if l.Old != "" {
			oldNames = append(oldNames, l.Name)
		}
	}
	oldInst := map[string]int64{}
	if len(oldNames) > 0 {
		q, err := d.Run.Run(ctx, Cmd{Name: "dpkg-query", Args: append([]string{"-W", "-f", "${Package}\t${Architecture}\t${Installed-Size}\n", "--"}, oldNames...)})
		if err != nil || q.ExitCode > 1 {
			return errNoSizes
		}
		for _, row := range strings.Split(q.Stdout, "\n") {
			f := strings.Split(row, "\t")
			if len(f) == 3 {
				n, _ := strconv.ParseInt(strings.TrimSpace(f[2]), 10, 64)
				oldInst[f[0]+"|"+f[1]] = n
			}
		}
	}
	var download, delta int64
	for _, l := range lines {
		m, ok := newMeta[l.Name+"="+l.New]
		if !ok {
			return errNoSizes
		}
		download += m.size
		delta += m.inst * 1024
		if l.Old != "" {
			delta -= oldInst[l.Name+"|"+l.Arch] * 1024
		}
	}
	v.DownloadBytes, v.InstallDeltaBytes = download, delta
	return nil
}
