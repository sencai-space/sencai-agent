// Package restartneeded finds out what an apt run left undone on a host: a kernel that
// is installed but not running, the reboot-required marker of Debian/Ubuntu, and the
// systemd units whose processes still map a shared library that was replaced on disk
// (fix-design 8.6, decision D10).
//
// The agent never reboots and never restarts a service. This package only reads. A fact
// it could not read is named in Result.Unreadable instead of being reported as "no":
// a false kernel_reboot_pending=false would let the platform end a fix as "done".
package restartneeded

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Limits (fix-design 7.5 and 8.6).
const (
	maxRebootPackages = 50
	maxLineBytes      = 255
	maxUnits          = 50
	maxLibsPerUnit    = 5
	defaultMaxProcs   = 5000
	scanBudget        = 10 * time.Second
)

// Unit is one systemd unit (or process name) that still maps a replaced library.
type Unit struct {
	Unit      string   `json:"unit"`
	Processes int      `json:"processes"`
	Libs      []string `json:"libs"`
}

// Result is the wire shape of the `restart` object of patch_apply_result (fix-design 7.5).
// Unreadable is an addition of this implementation: it lists the facts ("kernel", "units",
// "reboot_marker") that could not be read, so the backend can show them as unknown.
type Result struct {
	KernelRebootPending    bool     `json:"kernel_reboot_pending"`
	InstalledKernelRelease string   `json:"installed_kernel_release"`
	RebootRequiredFile     bool     `json:"reboot_required_file"`
	RebootRequiredPackages []string `json:"reboot_required_packages"`
	Units                  []Unit   `json:"units"`
	Unreadable             []string `json:"unreadable,omitempty"`
}

// Detector reads the host. The zero value is not usable; use NewHost or fill every field
// (tests do).
type Detector struct {
	ProcRoot     string                                    // /proc
	RunDir       string                                    // /var/run
	Uname        func() (string, error)                    // the running kernel release
	Query        func(ctx context.Context) (string, error) // dpkg-query output for linux-image packages
	Compare      func(a, b string) int                     // dpkg version comparison
	MaxProcesses int                                       // 0 = 5000
}

// NewHost returns the Detector for the real host. compare is the dpkg version comparison
// (patchv2.CompareVersions); it is injected so this leaf package does not import patchv2.
func NewHost(compare func(a, b string) int) Detector {
	return Detector{
		ProcRoot: "/proc", RunDir: "/var/run", Compare: compare,
		Uname: func() (string, error) {
			var u unix.Utsname
			if err := unix.Uname(&u); err != nil {
				return "", err
			}
			return strings.TrimRight(string(u.Release[:]), "\x00"), nil
		},
		Query: queryKernelPackages,
	}
}

func queryKernelPackages(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/dpkg-query", "-W", "-f", "${Package}\t${db:Status-Abbrev}\n", "--", "linux-image-[0-9]*")
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 1 && strings.Contains(stderr.String(), "no packages found") {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return out.String(), nil
}

// Detect reads everything. It never fails: what could not be read is in Unreadable.
func (d Detector) Detect(ctx context.Context) Result {
	r := Result{RebootRequiredPackages: []string{}, Units: []Unit{}}
	d.kernel(ctx, &r)
	d.rebootMarker(&r)
	d.units(ctx, &r)
	return r
}

func (d Detector) kernel(ctx context.Context, r *Result) {
	running, err := d.Uname()
	if err != nil || running == "" {
		r.Unreadable = append(r.Unreadable, "kernel")
		return
	}
	r.InstalledKernelRelease = running
	out, err := d.Query(ctx)
	if err != nil {
		r.Unreadable = append(r.Unreadable, "kernel")
		return
	}
	runVer, runFlavour := splitRelease(running)
	best, bestVer := running, runVer
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(f) != 2 || !strings.HasPrefix(f[0], "linux-image-") {
			continue
		}
		if st := strings.Fields(f[1]); len(st) == 0 || st[0] != "ii" {
			continue
		}
		rel := strings.TrimPrefix(f[0], "linux-image-")
		v, fl := splitRelease(rel)
		if fl != runFlavour || v == "" {
			continue
		}
		if d.Compare(v, bestVer) > 0 {
			best, bestVer = rel, v
		}
	}
	r.InstalledKernelRelease = best
	r.KernelRebootPending = best != running
}

// splitRelease splits a kernel release into its version part and its flavour: the flavour is
// the run of trailing '-' separated segments that start with a letter
// (`6.12.57+deb13-cloud-amd64` gives `6.12.57+deb13` and `cloud-amd64`;
// `6.8.0-45-generic` gives `6.8.0-45` and `generic`).
func splitRelease(rel string) (version, flavour string) {
	parts := strings.Split(rel, "-")
	i := len(parts)
	for i > 1 && parts[i-1] != "" && !(parts[i-1][0] >= '0' && parts[i-1][0] <= '9') {
		i--
	}
	return strings.Join(parts[:i], "-"), strings.Join(parts[i:], "-")
}

func (d Detector) rebootMarker(r *Result) {
	if _, err := os.Stat(filepath.Join(d.RunDir, "reboot-required")); err == nil {
		r.RebootRequiredFile = true
	} else if !errors.Is(err, os.ErrNotExist) {
		r.Unreadable = append(r.Unreadable, "reboot_marker")
		return
	}
	if !r.RebootRequiredFile {
		return
	}
	f, err := os.Open(filepath.Join(d.RunDir, "reboot-required.pkgs"))
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	for sc.Scan() && len(r.RebootRequiredPackages) < maxRebootPackages {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if len(line) > maxLineBytes {
			line = line[:maxLineBytes]
		}
		r.RebootRequiredPackages = append(r.RebootRequiredPackages, line)
	}
}

var reDeletedMap = regexp.MustCompile(`^\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(/\S.*) \(deleted\)$`)

func isLibraryPath(p string) bool {
	if !(strings.HasPrefix(p, "/usr/lib/") || strings.HasPrefix(p, "/lib/") || strings.HasPrefix(p, "/usr/lib64/") || strings.HasPrefix(p, "/lib64/")) {
		return false
	}
	base := filepath.Base(p)
	return strings.Contains(base, ".so")
}

func (d Detector) units(ctx context.Context, r *Result) {
	max := d.MaxProcesses
	if max <= 0 {
		max = defaultMaxProcs
	}
	ctx, cancel := context.WithTimeout(ctx, scanBudget)
	defer cancel()
	entries, err := os.ReadDir(d.ProcRoot)
	if err != nil {
		r.Unreadable = append(r.Unreadable, "units")
		return
	}
	type agg struct {
		procs int
		libs  map[string]bool
	}
	byUnit := map[string]*agg{}
	self := strconv.Itoa(os.Getpid())
	seen, incomplete := 0, false
	for _, e := range entries {
		name := e.Name()
		if _, err := strconv.Atoi(name); err != nil || name == self {
			continue
		}
		if seen >= max || ctx.Err() != nil {
			incomplete = true
			break
		}
		seen++
		libs := deletedLibs(filepath.Join(d.ProcRoot, name, "maps"))
		if exe := deletedExe(filepath.Join(d.ProcRoot, name, "exe")); exe != "" {
			// The main executable itself was replaced (an upgrade of the service's own
			// package): the running process still executes the old binary.
			libs = append(libs, exe)
		}
		if len(libs) == 0 {
			continue
		}
		unit := unitOf(filepath.Join(d.ProcRoot, name))
		a := byUnit[unit]
		if a == nil {
			a = &agg{libs: map[string]bool{}}
			byUnit[unit] = a
		}
		a.procs++
		for _, l := range libs {
			a.libs[l] = true
		}
	}
	if incomplete {
		r.Unreadable = append(r.Unreadable, "units")
	}
	names := make([]string, 0, len(byUnit))
	for n := range byUnit {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) > maxUnits {
		names = names[:maxUnits]
	}
	for _, n := range names {
		a := byUnit[n]
		libs := make([]string, 0, len(a.libs))
		for l := range a.libs {
			libs = append(libs, l)
		}
		sort.Strings(libs)
		if len(libs) > maxLibsPerUnit {
			libs = libs[:maxLibsPerUnit]
		}
		r.Units = append(r.Units, Unit{Unit: n, Processes: a.procs, Libs: libs})
	}
}

// deletedLibs returns the base names of the shared objects under the system library
// directories that the process maps although they are deleted from disk.
func deletedLibs(mapsPath string) []string {
	f, err := os.Open(mapsPath)
	if err != nil {
		return nil // the process ended meanwhile
	}
	defer f.Close()
	seen := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		m := reDeletedMap.FindStringSubmatch(sc.Text())
		if m == nil || !isLibraryPath(m[1]) {
			continue
		}
		base := SanitizeLib(filepath.Base(m[1]))
		if base != "" && !seen[base] {
			seen[base] = true
			out = append(out, base)
		}
	}
	return out
}

// isExecutablePath reports whether p is a binary under the system directories a package
// installs to (the executable counterpart of isLibraryPath). Scratch files, memfd and home
// directories are not package files and are ignored.
func isExecutablePath(p string) bool {
	for _, pre := range []string{"/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/usr/lib64/", "/usr/local/bin/", "/usr/local/sbin/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/"} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// deletedExe returns the sanitized base name of the process executable when
// /proc/<pid>/exe points at a system binary that was deleted or replaced on disk
// (readlink ends in " (deleted)"), else "".
func deletedExe(exePath string) string {
	t, err := os.Readlink(exePath)
	if err != nil || !strings.HasSuffix(t, " (deleted)") {
		return "" // not readable (kernel thread, other user) or not deleted
	}
	t = strings.TrimSuffix(t, " (deleted)")
	if !isExecutablePath(t) {
		return ""
	}
	return SanitizeLib(filepath.Base(t))
}

// SanitizeUnit makes a unit or command name fit what the backend stores, [A-Za-z0-9@_.:\\-]
// up to 128 bytes: anything else (a space in "Web Content", a parenthesis in "(sd-pam)") becomes
// '_'. The backend drops a unit outside that pattern, which would hide a service that still
// runs a replaced library.
func SanitizeUnit(s string) string {
	return sanitizeWith(s, 128, "@_.:\\-")
}

// SanitizeLib makes a library name fit [A-Za-z0-9+._-], up to 128 bytes.
func SanitizeLib(s string) string {
	return sanitizeWith(s, 128, "+._-")
}

func sanitizeWith(s string, max int, extra string) string {
	if len(s) > max {
		s = s[:max]
	}
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte(extra, c) >= 0:
		default:
			b[i] = '_'
		}
	}
	return string(b)
}

// unitOf maps a process to its systemd service through /proc/<pid>/cgroup, or to its command
// name when it does not run in a service (a login session, a container manager).
func unitOf(procDir string) string {
	if b, err := os.ReadFile(filepath.Join(procDir, "cgroup")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if i := strings.LastIndexByte(line, '/'); i >= 0 {
				if seg := line[i+1:]; strings.HasSuffix(seg, ".service") && len(seg) > len(".service") {
					return SanitizeUnit(seg)
				}
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(procDir, "comm")); err == nil {
		if c := strings.TrimSpace(string(b)); c != "" {
			return SanitizeUnit(c)
		}
	}
	return "unknown"
}
