package patchjournal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// fixedPath is the PATH the helper and every tool it starts run with, and the directories
// the agent looks for systemd-run in: never the agent's own PATH (it runs as root).
const fixedPath = "/usr/sbin:/usr/bin:/sbin:/bin"

// UnitName is the transient systemd unit of the helper of cid (fix-design 8.5.2).
func UnitName(cid string) string {
	if len(cid) < 8 {
		return "sencai-patch-" + cid
	}
	return "sencai-patch-" + cid[:8]
}

var reUnitName = regexp.MustCompile(`^sencai-patch-[a-z0-9]{8}$`)

// Request is one helper start.
type Request struct {
	CID      string
	SpecPath string // absolute path of <cid>.spec.json
}

// Starter starts the helper `sencai-agent patch-run --spec <path>` so that it is NOT a child
// of the websocket session, nor of the agent's service cgroup, nor of the agent's sandbox
// (decision D08):
//
//   - with systemd: `systemd-run` asks PID 1 for a transient unit. That unit lives in PID 1's
//     namespace, not in the agent's: it has neither ProtectSystem=full nor NoNewPrivileges
//     (which make /usr and /etc read-only for anything the shipped agent unit starts), and it
//     survives an agent restart or self-update (KillMode=process, TimeoutStopSec=infinity).
//   - without systemd (containers, minimal hosts): a child in its own session
//     (Setsid), released from the agent, which keeps running when the agent exits.
//
// There is no fallback from the first to the second: under the shipped unit a setsid child
// would inherit the read-only sandbox and fail halfway into an install, which is worse than
// a refusal that changed nothing.
type Starter struct {
	Exe string // the agent binary; "" = this process' executable
	// ConfigPath is the agent's config file when it is not the default one; the helper takes
	// its patch directory from it (and refuses a spec anywhere else).
	ConfigPath string
	SystemdDir string // "" = /run/systemd/system
	LookPath   func(name string) (string, error)
	// RunSystemd runs systemd-run (name is the resolved path) and returns when the unit has
	// been started. Tests replace it.
	RunSystemd func(ctx context.Context, name string, argv []string) error
	// Detach starts a detached child in its own session and returns its pid. Tests replace it.
	Detach func(exe string, args []string) (int, error)
}

func (s Starter) systemdDir() string {
	if s.SystemdDir != "" {
		return s.SystemdDir
	}
	return "/run/systemd/system"
}

func (s Starter) lookPath(name string) (string, error) {
	if s.LookPath != nil {
		return s.LookPath(name)
	}
	return lookPathFixed(name)
}

// lookPathFixed finds name in the fixed system directories.
func lookPathFixed(name string) (string, error) {
	for _, d := range strings.Split(fixedPath, ":") {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s not found in %s", name, fixedPath)
}

// LookPath is lookPathFixed for the callers that need the same fixed resolution.
func LookPath(name string) (string, error) { return lookPathFixed(name) }

// ModeUnavailable is returned by Mode on a host that runs systemd but has no systemd-run: a
// setsid child would inherit the agent unit's sandbox (read-only /usr), so it would fail halfway
// into an install; refusing before anything is written is the safe answer.
const ModeUnavailable = ""

// Mode is the mode Start would use: systemd where systemd runs, setsid where it does not, and
// ModeUnavailable where systemd runs but systemd-run cannot be found.
func (s Starter) Mode() string {
	if st, err := os.Stat(s.systemdDir()); err == nil && st.IsDir() {
		if _, err := s.lookPath("systemd-run"); err == nil {
			return ModeSystemd
		}
		return ModeUnavailable
	}
	return ModeSetsid
}

// Start starts the helper. For mode systemd the returned Helper carries the unit; for
// setsid the pid (the helper records its own pid and start time at its start).
func (s Starter) Start(req Request) (Helper, error) {
	if !ValidCID(req.CID) {
		return Helper{}, ErrBadCID
	}
	if req.SpecPath == "" || !filepath.IsAbs(req.SpecPath) || filepath.Clean(req.SpecPath) != req.SpecPath {
		return Helper{}, fmt.Errorf("patchjournal: spec path %q is not a clean absolute path", req.SpecPath)
	}
	exe := s.Exe
	if exe == "" {
		var err error
		if exe, err = resolveExe(os.Executable); err != nil {
			return Helper{}, err
		}
	}
	mode := s.Mode()
	if mode == ModeUnavailable {
		return Helper{}, errors.New("patchjournal: systemd is running but systemd-run was not found; a child of the agent would run inside the agent unit's read-only sandbox")
	}
	args := []string{"patch-run", "--spec", req.SpecPath}
	if s.ConfigPath != "" {
		if !filepath.IsAbs(s.ConfigPath) {
			return Helper{}, fmt.Errorf("patchjournal: config path %q is not absolute", s.ConfigPath)
		}
		args = append(args, "--config", s.ConfigPath)
	}
	started := time.Now().UTC().Format(time.RFC3339)
	switch mode {
	case ModeSystemd:
		sr, err := s.lookPath("systemd-run")
		if err != nil {
			return Helper{}, err
		}
		unit := UnitName(req.CID)
		argv := []string{
			"--unit=" + unit,
			"--description=Sencai patch apply " + unit[len("sencai-patch-"):],
			"--collect", "--quiet",
			"--property=Type=exec", "--property=KillMode=process", "--property=TimeoutStopSec=infinity",
			"--", exe,
		}
		argv = append(argv, args...)
		run := s.RunSystemd
		if run == nil {
			run = runSystemd
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := run(ctx, sr, argv); err != nil {
			return Helper{}, fmt.Errorf("patchjournal: systemd-run: %w", err)
		}
		return Helper{Mode: ModeSystemd, Unit: unit, StartedAt: started}, nil
	default:
		detach := s.Detach
		if detach == nil {
			detach = detachChild
		}
		pid, err := detach(exe, args)
		if err != nil {
			return Helper{}, fmt.Errorf("patchjournal: start helper: %w", err)
		}
		return Helper{Mode: ModeSetsid, PID: pid, StartedAt: started}, nil
	}
}

func runSystemd(ctx context.Context, name string, argv []string) error {
	cmd := exec.CommandContext(ctx, name, argv...)
	cmd.Env = []string{"PATH=" + fixedPath, "LC_ALL=C"}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(out.String())
		if len(msg) > 512 {
			msg = msg[:512]
		}
		return fmt.Errorf("%w: %s", err, msg)
	}
	return nil
}

// resolveExe returns the absolute path of the agent binary. After a self-update the kernel
// reports the replaced inode as "<path> (deleted)"; the file now at <path> is the new
// binary, which is what a helper started now should run.
func resolveExe(get func() (string, error)) (string, error) {
	p, err := get()
	if err != nil {
		return "", err
	}
	p = strings.TrimSuffix(p, " (deleted)")
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("patchjournal: the agent executable path %q is not absolute", p)
	}
	st, err := os.Stat(p)
	if err != nil {
		return "", fmt.Errorf("patchjournal: the agent executable: %w", err)
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("patchjournal: %s is not an executable file", p)
	}
	return p, nil
}

// ---- liveness ----------------------------------------------------------------------

// Liveness is what Probe.Alive learned.
type Liveness int

const (
	// Unknown: the probe could not tell (systemctl cannot be run, the helper has not
	// recorded its pid yet). Never treated as dead.
	Unknown Liveness = iota
	Alive
	Dead
)

func (l Liveness) String() string {
	switch l {
	case Alive:
		return "alive"
	case Dead:
		return "dead"
	}
	return "unknown"
}

// Probe asks whether a helper still runs. The zero value probes the real host.
type Probe struct {
	ProcRoot  string // "" = /proc
	Systemctl func(ctx context.Context, unit string) (state string, err error)
}

func (p Probe) procRoot() string {
	if p.ProcRoot != "" {
		return p.ProcRoot
	}
	return "/proc"
}

// Alive reports whether the helper described by h is running.
func (p Probe) Alive(h Helper) Liveness {
	switch h.Mode {
	case ModeSystemd:
		if !reUnitName.MatchString(h.Unit) {
			return Unknown
		}
		fn := p.Systemctl
		if fn == nil {
			fn = systemctlIsActive
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		state, err := fn(ctx, h.Unit)
		if err != nil {
			return Unknown
		}
		switch strings.TrimSpace(state) {
		case "active", "activating", "deactivating", "reloading":
			return Alive
		}
		return Dead
	case ModeSetsid:
		if h.PID <= 0 {
			return Unknown
		}
		start, err := ProcessStart(p.procRoot(), h.PID)
		if err != nil {
			return Dead
		}
		if h.PIDStart != 0 && start != h.PIDStart {
			return Dead // the pid was reused by another process
		}
		cmdline, err := os.ReadFile(filepath.Join(p.procRoot(), strconv.Itoa(h.PID), "cmdline"))
		if err != nil || !bytes.Contains(cmdline, []byte("patch-run")) {
			return Dead
		}
		return Alive
	}
	return Unknown
}

func systemctlIsActive(ctx context.Context, unit string) (string, error) {
	path, err := lookPathFixed("systemctl")
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, path, "is-active", "--", unit)
	cmd.Env = []string{"PATH=" + fixedPath, "LC_ALL=C"}
	var out bytes.Buffer
	cmd.Stdout = &out
	err = cmd.Run()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		return "", err
	}
	if out.Len() == 0 && err != nil {
		return "", err
	}
	return out.String(), nil
}

// ProcessStart returns the start time (clock ticks since boot, field 22 of /proc/<pid>/stat)
// of a process, which together with the pid identifies it for as long as the machine runs.
func ProcessStart(procRoot string, pid int) (uint64, error) {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, err
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, errors.New("patchjournal: unreadable /proc stat")
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 20 {
		return 0, errors.New("patchjournal: short /proc stat")
	}
	return strconv.ParseUint(f[19], 10, 64)
}

// ---- policy-rc.d ---------------------------------------------------------------------

// PolicyRCPath is where Debian's invoke-rc.d looks for a policy.
const PolicyRCPath = "/usr/sbin/policy-rc.d"

const policyMarker = "# sencai-patch-defer "

// ErrForeignPolicyRC is returned when a policy-rc.d exists that this package did not write.
var ErrForeignPolicyRC = errors.New("patchjournal: a policy-rc.d that is not ours exists")

// PolicyRCOwner reports whether path is a policy-rc.d written by WritePolicyRC and for which
// command.
func PolicyRCOwner(path string) (cid string, ours bool) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 1024 {
		return "", false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	lines := strings.Split(string(b), "\n")
	if len(lines) < 2 || lines[0] != "#!/bin/sh" || !strings.HasPrefix(lines[1], policyMarker) {
		return "", false
	}
	cid = strings.TrimPrefix(lines[1], policyMarker)
	if !ValidCID(cid) {
		return "", false
	}
	return cid, true
}

// WritePolicyRC writes the deferring policy (invoke-rc.d exit code 101 = "action forbidden
// by policy": service restarts in package scripts are skipped) with our marker. It refuses
// to replace a policy-rc.d that is not ours.
func WritePolicyRC(path, cid string) error {
	if !ValidCID(cid) {
		return ErrBadCID
	}
	if _, err := os.Lstat(path); err == nil {
		if _, ours := PolicyRCOwner(path); !ours {
			return ErrForeignPolicyRC
		}
	}
	tmp := path + ".sencai-tmp"
	if err := os.WriteFile(tmp, []byte("#!/bin/sh\n"+policyMarker+cid+"\nexit 101\n"), 0o755); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// RemovePolicyRC removes the policy written for cid; anything else is left alone.
func RemovePolicyRC(path, cid string) (bool, error) {
	owner, ours := PolicyRCOwner(path)
	if !ours || owner != cid {
		return false, nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return true, nil
}

// CleanStalePolicyRC removes a policy of ours whose command no longer has a live helper
// (live reports it). It runs at agent start: a power loss or a SIGKILL must not leave the
// host with service restarts silently disabled for good.
func CleanStalePolicyRC(path string, live func(cid string) bool) (bool, error) {
	owner, ours := PolicyRCOwner(path)
	if !ours || live(owner) {
		return false, nil
	}
	return RemovePolicyRC(path, owner)
}
