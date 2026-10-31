package inventory

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// HostFacts are the host-level facts a vulnerability match needs besides the
// package list. Every string is "" when the fact could not be read; a fact is
// never invented. RebootRequired is nil (key omitted) when the check itself
// failed for a reason other than "the file does not exist", because
// reboot_required:false means "the file is absent", not "unknown".
type HostFacts struct {
	OS                     OSInfo   `json:"os"`
	Arch                   string   `json:"arch"`
	KernelRelease          string   `json:"kernel_release"` // the RUNNING kernel (uname -r), not the newest installed
	RebootRequired         *bool    `json:"reboot_required,omitempty"`
	RebootRequiredPackages []string `json:"reboot_required_packages"`
	K3sVersion             string   `json:"k3s_version"`
	ContainerdVersion      string   `json:"containerd_version"`
}

// OSInfo is the subset of os-release(5) the matcher needs.
type OSInfo struct {
	ID              string `json:"id"`
	VersionID       string `json:"version_id"`
	VersionCodename string `json:"version_codename"`
	PrettyName      string `json:"pretty_name"`
}

const (
	maxRebootPackages = 50

	// shortCommandTimeout bounds the version probes (dpkg --print-architecture,
	// rpm --eval, k3s --version, containerd --version, uname -r). The package
	// listings run under the caller's context only.
	shortCommandTimeout = 5 * time.Second

	// maxHostFileBytes caps every file read for host facts; none of them is
	// legitimately larger than a few KiB.
	maxHostFileBytes = 64 << 10

	rebootRequiredPath     = "/var/run/reboot-required"
	rebootRequiredPkgsPath = "/var/run/reboot-required.pkgs"
	kernelReleasePath      = "/proc/sys/kernel/osrelease"

	// k3sBundledContainerd is where k3s unpacks its own containerd. The path is
	// fixed on purpose: no globbing over the hashed sibling directories.
	k3sBundledContainerd = "/var/lib/rancher/k3s/data/current/bin/containerd"
)

// osReleasePaths are read in order; the first readable one wins (os-release(5)).
var osReleasePaths = []string{"/etc/os-release", "/usr/lib/os-release"}

// k3sCandidatePaths and containerdCandidatePaths are the only places a binary
// is looked for and executed from. There is no PATH lookup and no shell: the
// agent runs as root, so which file gets executed must not depend on the
// environment it was started with.
var (
	k3sCandidatePaths        = []string{"/usr/local/bin/k3s", "/usr/bin/k3s"}
	containerdCandidatePaths = []string{"/usr/bin/containerd", "/usr/local/bin/containerd", "/usr/sbin/containerd", k3sBundledContainerd}
)

// sys is the small set of things the host collection reads from the machine,
// so that tests can inject command output and files.
type sys struct {
	run      func(ctx context.Context, name string, args ...string) ([]byte, error)
	readFile func(path string) ([]byte, error)
	stat     func(path string) error
}

var hostSys = sys{
	run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, name, args...).Output()
	},
	readFile: readFileBounded,
	stat: func(path string) error {
		_, err := os.Stat(path)
		return err
	},
}

// readFileBounded reads at most maxHostFileBytes of a file.
func readFileBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxHostFileBytes))
}

// runShort runs a command under shortCommandTimeout.
func (s sys) runShort(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, shortCommandTimeout)
	defer cancel()
	return s.run(ctx, name, args...)
}

// firstExisting returns the first candidate path that exists.
func (s sys) firstExisting(candidates []string) string {
	for _, p := range candidates {
		if s.stat(p) == nil {
			return p
		}
	}
	return ""
}

// collectHost gathers the host facts. manager is "dpkg", "rpm" or "" and
// selects how the architecture is asked. It never fails: whatever cannot be
// read stays empty / omitted.
func collectHost(ctx context.Context, s sys, manager string) *HostFacts {
	h := &HostFacts{RebootRequiredPackages: []string{}}

	for _, p := range osReleasePaths {
		if data, err := s.readFile(p); err == nil {
			h.OS = parseOSRelease(data)
			break
		}
	}

	switch manager {
	case "dpkg":
		if out, err := s.runShort(ctx, "dpkg", "--print-architecture"); err == nil {
			h.Arch = firstLine(out)
		}
	case "rpm":
		if out, err := s.runShort(ctx, "rpm", "--eval", "%{_arch}"); err == nil {
			h.Arch = firstLine(out)
		}
	}

	if data, err := s.readFile(kernelReleasePath); err == nil {
		h.KernelRelease = firstLine(data)
	}
	if h.KernelRelease == "" {
		if out, err := s.runShort(ctx, "uname", "-r"); err == nil {
			h.KernelRelease = firstLine(out)
		}
	}

	switch err := s.stat(rebootRequiredPath); {
	case err == nil:
		yes := true
		h.RebootRequired = &yes
	case errors.Is(err, fs.ErrNotExist):
		no := false
		h.RebootRequired = &no
	default:
		// The check itself failed (permission, I/O): unknown, key omitted.
	}
	if data, err := s.readFile(rebootRequiredPkgsPath); err == nil {
		h.RebootRequiredPackages = parseRebootPackages(data)
	}

	if k3s := s.firstExisting(k3sCandidatePaths); k3s != "" {
		if out, err := s.runShort(ctx, k3s, "--version"); err == nil {
			h.K3sVersion = parseVersionToken(firstLine(out))
		}
	}
	if cd := s.firstExisting(containerdCandidatePaths); cd != "" {
		if out, err := s.runShort(ctx, cd, "--version"); err == nil {
			h.ContainerdVersion = parseVersionToken(firstLine(out))
		}
	}

	return h
}

// firstLine returns the first line of command output or file content, trimmed.
func firstLine(b []byte) string {
	s := string(b)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// parseOSRelease reads ID, VERSION_ID, VERSION_CODENAME and PRETTY_NAME from
// os-release(5) content: shell-style KEY=value lines, values optionally in
// single quotes (literal) or double quotes (backslash escapes for \" \\ \$
// and the backtick). Comments, blank lines and unrelated keys are ignored.
func parseOSRelease(data []byte) OSInfo {
	var info OSInfo
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, raw, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "ID":
			info.ID = unquoteOSRelease(raw)
		case "VERSION_ID":
			info.VersionID = unquoteOSRelease(raw)
		case "VERSION_CODENAME":
			info.VersionCodename = unquoteOSRelease(raw)
		case "PRETTY_NAME":
			info.PrettyName = unquoteOSRelease(raw)
		}
	}
	return info
}

func unquoteOSRelease(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) >= 2 {
		switch {
		case raw[0] == '\'' && raw[len(raw)-1] == '\'':
			return raw[1 : len(raw)-1]
		case raw[0] == '"' && raw[len(raw)-1] == '"':
			return unescapeDoubleQuoted(raw[1 : len(raw)-1])
		}
	}
	return raw
}

func unescapeDoubleQuoted(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '"', '\\', '$', '`':
				b.WriteByte(s[i+1])
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// parseRebootPackages returns the non-empty lines of reboot-required.pkgs,
// at most maxRebootPackages (each is truncated to the string limit later by
// Limit). The result is never nil.
func parseRebootPackages(data []byte) []string {
	out := []string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		out = append(out, line)
		if len(out) == maxRebootPackages {
			break
		}
	}
	return out
}

// versionTokenRE matches a version-looking token such as v1.36.5+k3s1,
// 2.0.0 or v1.7.21-k3s2. It deliberately needs "<digits>.<digits>" so that
// a commit hash starting with digits is not taken for a version.
var versionTokenRE = regexp.MustCompile(`^v?[0-9]+\.[0-9]+[0-9A-Za-z.+_~-]*$`)

// parseVersionToken returns the first version-looking field of a --version
// line, as printed, or "". Examples:
//
//	k3s version v1.36.5+k3s1 (a1b2c3d4)        -> v1.36.5+k3s1
//	containerd github.com/k3s-io/containerd v1.7.21-k3s2 7c3aca7a -> v1.7.21-k3s2
func parseVersionToken(line string) string {
	for _, f := range strings.Fields(line) {
		if versionTokenRE.MatchString(f) {
			return f
		}
	}
	return ""
}
