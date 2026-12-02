//go:build linux

package shell

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	osuser "os/user"
)

// Spawner starts the shell of a session on the pty.
type Spawner interface {
	Start(ctx context.Context, req SpawnRequest) (Proc, error)
}

// SpawnRequest is one shell start. The account was resolved and checked by the caller.
type SpawnRequest struct {
	SID        string
	User       UserInfo
	PTY        *PTY
	MaxSeconds int64 // RuntimeMaxSec is MaxSeconds + RuntimeMaxSlack
}

// RuntimeMaxSlack is added to the session limit for the transient unit's RuntimeMaxSec: the agent
// enforces the limit itself, the unit is only the safety net on the host.
const RuntimeMaxSlack = 60

// Proc is a running shell and everything it started.
type Proc interface {
	// Done is closed when the shell and its control group (or session) have ended.
	Done() <-chan struct{}
	// Exit says how the main process ended ("exit=<n>", "signal=<n>"), or "" when it is not known.
	Exit() string
	// Stop ends everything the shell started. It is idempotent and returns when that is done.
	Stop()
}

// HostSpawner starts the shell for real.
//
//   - With systemd (the directory /run/systemd/system exists): `systemd-run` asks PID 1 for a transient
//     unit. The unit is a child of PID 1, not of the agent: it has neither NoNewPrivileges nor
//     ProtectSystem=full (so sudo and writing to /etc work as on any login). The unit runs as ROOT and its
//     one process is the host's own `login -p -f <account>`: login(1) opens the PAM session as root, drops to
//     the person's account for the shell and, when the shell ends, closes the session as root. That is what
//     records the login AND the logout (utmp/wtmp, or wtmpdb on Debian 13) the way a console login does. A unit
//     with User=<account> and PAMName=login could not: systemd runs its PAM helper (sd-pam) as the account, which
//     cannot write the root-owned wtmpdb, so every session stayed "still logged in". KillMode=control-group
//     makes the end of the session kill everything the person started, nohup and setsid included.
//     There is NO fallback to a direct child of the agent when systemd runs: such a child would inherit the
//     agent unit's sandbox and behave differently from a real login, which is worse than a refusal.
//   - Without systemd (a container, a minimal host): a child in its own session with the pty as its
//     controlling terminal, started with the account's uid, gid and groups. Only that session is killed
//     at the end; a process that left it with setsid is not.
type HostSpawner struct {
	SystemdDir string // "" = /run/systemd/system
	LookPath   func(name string) (string, error)
	// RunSystemd runs systemd-run (name is the resolved path) and returns when the unit has started. Tests replace it.
	RunSystemd func(ctx context.Context, name string, argv []string) error
	// Systemctl runs systemctl with args and returns its stdout. Tests replace it.
	Systemctl func(ctx context.Context, args ...string) (string, error)
	// Poll is how often the end of a unit is looked for (default 1 s).
	Poll time.Duration
	// Groups returns the supplementary groups of an account for the setsid mode; nil = the host's group file.
	Groups func(u UserInfo) ([]uint32, error)
	// NoSetGroups skips setgroups in the setsid mode; only for tests that run as an unprivileged user.
	NoSetGroups bool
}

func (s *HostSpawner) systemdDir() string {
	if s.SystemdDir != "" {
		return s.SystemdDir
	}
	return "/run/systemd/system"
}

func (s *HostSpawner) lookPath(name string) (string, error) {
	if s.LookPath != nil {
		return s.LookPath(name)
	}
	return LookPath(name)
}

// Mode is the mode Start would use.
func (s *HostSpawner) Mode() string {
	if st, err := os.Stat(s.systemdDir()); err == nil && st.IsDir() {
		if _, err := s.lookPath("systemd-run"); err == nil {
			return ModeSystemd
		}
		return ModeUnavailable
	}
	return ModeSetsid
}

// termValue is the terminal type of the session (the relay is xterm.js).
const termValue = "xterm-256color"

// SystemdRunArgv builds the arguments of systemd-run for a session. It is pure so a test can pin it. loginPath is the
// resolved path of login(1).
func SystemdRunArgv(req SpawnRequest, loginPath string) []string {
	unit := UnitName(req.SID)
	return []string{
		"--unit=" + unit,
		"--description=Sencai terminal session " + req.SID + " for " + req.User.Name,
		"--collect", "--quiet",
		"--property=Type=exec",
		"--property=TTYPath=" + req.PTY.Path,
		"--property=StandardInput=tty", "--property=StandardOutput=tty", "--property=StandardError=tty",
		"--property=TTYReset=yes", "--property=TTYVHangup=yes",
		"--property=KillMode=control-group", "--property=SendSIGHUP=yes", "--property=TimeoutStopSec=10",
		"--property=RuntimeMaxSec=" + strconv.FormatInt(req.MaxSeconds+RuntimeMaxSlack, 10),
		"--setenv=TERM=" + termValue,
		// pam_systemd (in every Debian PAM stack) would register a logind session and MOVE the process into
		// session-N.scope, outside the unit's control group: `systemctl stop` would then end the shell but not
		// what the person left behind with nohup or setsid. Class "none" keeps the PAM session (limits, pam_env,
		// wtmp) and the process in the unit, so KillMode=control-group ends everything. login(1) hands the variable
		// to PAM (-p); the shell sees it too, which is harmless. Measured on Debian 13 / systemd 257
		// (scripts/integration-shell-debian13.sh). The one price that could not be avoided: systemd before 258 does
		// not know the class "none", and pam_systemd logs "Failed to create session: Invalid session class none"
		// (priority err) once per session and carries on; from 258 the class is valid and the line is gone.
		"--setenv=XDG_SESSION_CLASS=none",
		// login(1) as ROOT, not a unit with User= and PAMName=: see HostSpawner. -f: the platform and shell.yaml already
		// decided who the person is, there is nothing to authenticate; -p keeps TERM and the PAM variable above. login
		// changes to the account's home, starts its login shell, records the login and, at the end, the logout.
		"--", loginPath, "-p", "-f", req.User.Name,
	}
}

// Start starts the shell.
func (s *HostSpawner) Start(ctx context.Context, req SpawnRequest) (Proc, error) {
	if !reDocID.MatchString(req.SID) || !ValidLocalUser(req.User.Name) || req.PTY == nil || req.User.Shell == "" || !filepath.IsAbs(req.User.Shell) {
		return nil, errors.New("shell: bad spawn request")
	}
	switch s.Mode() {
	case ModeSystemd:
		return s.startUnit(ctx, req)
	case ModeSetsid:
		return s.startChild(req)
	}
	return nil, errors.New("shell: systemd is running but systemd-run was not found; a child of the agent would run inside the agent unit's sandbox")
}

func (s *HostSpawner) runSystemd(ctx context.Context, name string, argv []string) error {
	if s.RunSystemd != nil {
		return s.RunSystemd(ctx, name, argv)
	}
	return runTool(ctx, name, argv)
}

func (s *HostSpawner) systemctl(ctx context.Context, args ...string) (string, error) {
	if s.Systemctl != nil {
		return s.Systemctl(ctx, args...)
	}
	p, err := s.lookPath("systemctl")
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, p, args...)
	cmd.Env = []string{"PATH=" + fixedPath, "LC_ALL=C"}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%w: %s", err, trimOut(errb.String()))
	}
	return out.String(), nil
}

func runTool(ctx context.Context, name string, argv []string) error {
	cmd := exec.CommandContext(ctx, name, argv...)
	cmd.Env = []string{"PATH=" + fixedPath, "LC_ALL=C"}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %s", err, trimOut(out.String()))
	}
	return nil
}

func trimOut(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// ---- systemd mode ----------------------------------------------------------------------------

type unitProc struct {
	s    *HostSpawner
	unit string
	done chan struct{}
	once sync.Once
	exit string
	mu   sync.Mutex
}

func (s *HostSpawner) startUnit(ctx context.Context, req SpawnRequest) (Proc, error) {
	sr, err := s.lookPath("systemd-run")
	if err != nil {
		return nil, err
	}
	// The host's own login(1): its PAM stack records the login and the logout. Without it there is no honest login to
	// give, and a shell started some other way would not be recorded, so a missing login is a refusal, like a missing systemd-run.
	login, err := s.lookPath("login")
	if err != nil {
		return nil, fmt.Errorf("shell: login(1) not found: %w", err)
	}
	// The slave belongs to the person before systemd opens it as the unit's terminal.
	if err := req.PTY.Own(req.User.UID, req.User.GID); err != nil {
		return nil, fmt.Errorf("shell: give the terminal to %s: %w", req.User.Name, err)
	}
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := s.runSystemd(rctx, sr, SystemdRunArgv(req, login)); err != nil {
		return nil, fmt.Errorf("shell: systemd-run: %w", err)
	}
	p := &unitProc{s: s, unit: UnitName(req.SID) + ".service", done: make(chan struct{})}
	go p.watch()
	return p, nil
}

func (p *unitProc) Done() <-chan struct{} { return p.done }
func (p *unitProc) Exit() string          { p.mu.Lock(); defer p.mu.Unlock(); return p.exit }

// watch polls the unit until it is no longer active. A transient unit started with --collect is
// unloaded the moment it ends, so ActiveState=inactive (an unknown unit reads as inactive) is the end.
// An error from systemctl itself is not an end: the pty hang-up is the other way the session notices.
func (p *unitProc) watch() {
	defer p.once.Do(func() { close(p.done) })
	every := p.s.Poll
	if every <= 0 {
		every = time.Second
	}
	for {
		time.Sleep(every)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, err := p.s.systemctl(ctx, "show", "--property=ActiveState", "--", p.unit)
		cancel()
		if err != nil {
			continue
		}
		st := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), "ActiveState="))
		if st == "inactive" || st == "failed" {
			return
		}
	}
}

// Stop stops the unit: systemd sends SIGHUP, waits TimeoutStopSec and kills the whole control group.
func (p *unitProc) Stop() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _ = p.s.systemctl(ctx, "stop", "--", p.unit)
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
	}
}

// ---- setsid mode -----------------------------------------------------------------------------

type childProc struct {
	cmd  *exec.Cmd
	pid  int
	done chan struct{}
	mu   sync.Mutex
	exit string
}

func (s *HostSpawner) startChild(req SpawnRequest) (Proc, error) {
	u := req.User
	var groups []uint32
	if !s.NoSetGroups {
		g := s.Groups
		if g == nil {
			g = hostGroups
		}
		var err error
		if groups, err = g(u); err != nil {
			return nil, fmt.Errorf("shell: groups of %s: %w", u.Name, err)
		}
	}
	if err := req.PTY.Own(u.UID, u.GID); err != nil && !s.NoSetGroups {
		return nil, fmt.Errorf("shell: give the terminal to %s: %w", u.Name, err)
	}
	dir := u.Home
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		dir = "/"
	}
	cmd := exec.Command(u.Shell)
	cmd.Args = []string{"-" + filepath.Base(u.Shell)} // a leading dash makes it a login shell
	cmd.Dir = dir
	cmd.Env = []string{
		"HOME=" + u.Home, "USER=" + u.Name, "LOGNAME=" + u.Name, "SHELL=" + u.Shell, "TERM=" + termValue,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = req.PTY.Slave, req.PTY.Slave, req.PTY.Slave
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true, Setctty: true, Ctty: 0,
		Credential: &syscall.Credential{Uid: u.UID, Gid: u.GID, Groups: groups, NoSetGroups: s.NoSetGroups},
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("shell: start %s: %w", filepath.Base(u.Shell), err)
	}
	p := &childProc{cmd: cmd, pid: cmd.Process.Pid, done: make(chan struct{})}
	go func() {
		err := cmd.Wait()
		p.mu.Lock()
		switch ws := cmd.ProcessState.Sys().(type) {
		case syscall.WaitStatus:
			if ws.Signaled() {
				p.exit = "signal=" + strconv.Itoa(int(ws.Signal()))
			} else {
				p.exit = "exit=" + strconv.Itoa(ws.ExitStatus())
			}
		default:
			_ = err
		}
		p.mu.Unlock()
		close(p.done)
	}()
	return p, nil
}

func (p *childProc) Done() <-chan struct{} { return p.done }
func (p *childProc) Exit() string          { p.mu.Lock(); defer p.mu.Unlock(); return p.exit }

// Stop hangs up the session, waits a moment and kills every process that is still in it.
func (p *childProc) Stop() {
	_ = syscall.Kill(-p.pid, syscall.SIGHUP)
	select {
	case <-p.done:
	case <-time.After(2 * time.Second):
	}
	for _, pid := range sessionMembers(p.pid) {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
	}
}

// sessionMembers lists the processes whose session id is sid (the setsid child is the leader).
func sessionMembers(sid int) []int {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return []int{sid}
	}
	var out []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// pid (comm) state ppid pgrp session ...: comm may contain spaces and parentheses.
		i := bytes.LastIndexByte(b, ')')
		if i < 0 {
			continue
		}
		f := strings.Fields(string(b[i+1:]))
		// f[0] is the state; a zombie is dead, it only waits for its parent to collect it.
		if len(f) > 3 && f[0] != "Z" {
			if s, err := strconv.Atoi(f[3]); err == nil && s == sid {
				out = append(out, pid)
			}
		}
	}
	return out
}

func hostGroups(u UserInfo) ([]uint32, error) {
	usr, err := osuser.LookupId(strconv.FormatUint(uint64(u.UID), 10))
	if err != nil {
		return []uint32{u.GID}, nil
	}
	ids, err := usr.GroupIds()
	if err != nil {
		return nil, err
	}
	out := []uint32{u.GID}
	for _, g := range ids {
		n, err := strconv.ParseUint(g, 10, 32)
		if err == nil && uint32(n) != u.GID {
			out = append(out, uint32(n))
		}
	}
	return out, nil
}
