package patchjournal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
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
	// StopTimeoutS is the TimeoutStopSec of the transient unit: how long systemd waits after a
	// stop request before it kills the helper (the helper process only; KillMode=process leaves
	// apt and dpkg alone). It must outlast max_run_s plus the verification, so a stop never cuts
	// off a helper that is within its budget; 0 means DefaultStopTimeoutS.
	StopTimeoutS int64
}

// DefaultStopTimeoutS is the longest max_run_s the contract allows (4 h) plus half an hour for
// the verification and the restart detection.
const DefaultStopTimeoutS = 14400 + 1800

// StopTimeoutFor is the TimeoutStopSec for an apply with the given max_run_s: that budget plus
// half an hour, never infinity.
func StopTimeoutFor(maxRunS int64) int64 {
	if maxRunS <= 0 {
		return DefaultStopTimeoutS
	}
	return maxRunS + 1800
}

// Starter starts the helper `sencai-agent patch-run --spec <path>` so that it is NOT a child
// of the websocket session, nor of the agent's service cgroup, nor of the agent's sandbox
// (decision D08):
//
//   - with systemd: `systemd-run` asks PID 1 for a transient unit. That unit lives in PID 1's
//     namespace, not in the agent's: it has neither ProtectSystem=full nor NoNewPrivileges
//     (which make /usr and /etc read-only for anything the shipped agent unit starts), and it
//     survives an agent restart or self-update (KillMode=process, a finite TimeoutStopSec).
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
		stop := req.StopTimeoutS
		if stop <= 0 {
			stop = DefaultStopTimeoutS
		}
		argv := []string{
			"--unit=" + unit,
			"--description=Sencai patch apply " + unit[len("sencai-patch-"):],
			"--collect", "--quiet",
			"--property=Type=exec", "--property=KillMode=process", "--property=TimeoutStopSec=" + strconv.FormatInt(stop, 10),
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
	cid, ours, _ = policyRCOwnerStat(path)
	return cid, ours
}

// policyRCOwnerStat is PolicyRCOwner that also returns the identity (device, inode) of the file
// it read; the file is opened without following a link and read through that descriptor.
func policyRCOwnerStat(path string) (cid string, ours bool, id fileID) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", false, fileID{}
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 1024 {
		return "", false, fileID{}
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		id = fileID{dev: uint64(sys.Dev), ino: sys.Ino}
	}
	b, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil {
		return "", false, fileID{}
	}
	lines := strings.Split(string(b), "\n")
	if len(lines) < 2 || lines[0] != "#!/bin/sh" || !strings.HasPrefix(lines[1], policyMarker) {
		return "", false, fileID{}
	}
	cid = strings.TrimPrefix(lines[1], policyMarker)
	if !ValidCID(cid) {
		return "", false, fileID{}
	}
	return cid, true, id
}

type fileID struct {
	dev uint64
	ino uint64
}

// policyBeforeLink is a test seam: it runs between the finished temporary file and the link.
var policyBeforeLink func()

// WritePolicyRC writes the deferring policy (invoke-rc.d exit code 101 = "action forbidden
// by policy": service restarts in package scripts are skipped) with our marker.
//
// The file is created WITHOUT replacing anything: the finished temporary file is hard-linked to
// path, and link(2) fails when path exists. A policy-rc.d the host puts there at any moment
// before that (not only before we looked) is therefore never overwritten, and ErrForeignPolicyRC
// is returned. A leftover of ours from an earlier run is removed and replaced.
func WritePolicyRC(path, cid string) error {
	if !ValidCID(cid) {
		return ErrBadCID
	}
	tmp := path + ".sencai-tmp"
	_ = os.Remove(tmp) // our own leftover; a plain unlink never follows a link
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o755)
	if err != nil {
		return err
	}
	_, werr := f.WriteString("#!/bin/sh\n" + policyMarker + cid + "\nexit 101\n")
	cerr := f.Chmod(0o755)
	if e := f.Close(); werr == nil {
		werr = e
	}
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp)
		if werr == nil {
			werr = cerr
		}
		return werr
	}
	defer os.Remove(tmp)
	if policyBeforeLink != nil {
		policyBeforeLink()
	}
	for attempt := 0; ; attempt++ {
		err := os.Link(tmp, path)
		if err == nil {
			return nil
		}
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		owner, ours := PolicyRCOwner(path)
		if !ours || attempt > 0 {
			return ErrForeignPolicyRC
		}
		if owner == cid {
			return nil // already ours for this command
		}
		if _, err := RemovePolicyRC(path, owner); err != nil {
			return err
		}
	}
}

// RemovePolicyRC removes the policy written for cid; anything else is left alone. The file is
// removed only if it is still the file that was read as ours.
func RemovePolicyRC(path, cid string) (bool, error) {
	owner, ours, id := policyRCOwnerStat(path)
	if !ours || owner != cid {
		return false, nil
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return false, nil
		}
		return false, err
	}
	if (fileID{dev: uint64(st.Dev), ino: st.Ino}) != id {
		return false, nil // replaced since we read it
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
