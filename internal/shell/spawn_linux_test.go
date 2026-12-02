//go:build linux

package shell

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const testSID = "ckshelltestsession000001"

func curUser(t *testing.T) UserInfo {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	gid, _ := strconv.ParseUint(u.Gid, 10, 32)
	name := u.Username
	if !ValidLocalUser(name) {
		name = "tester"
	}
	return UserInfo{Name: name, UID: uint32(uid), GID: uint32(gid), Home: t.TempDir(), Shell: "/bin/sh"}
}

// The command line of systemd-run is the security-relevant part of the spawn: it pins who the shell runs as,
// that systemd (not the agent's sandbox) starts it, that the whole control group ends with it, and that nothing
// the platform sent is in it.
func TestSystemdRunArgv(t *testing.T) {
	req := SpawnRequest{SID: testSID, User: UserInfo{Name: "jpajic", UID: 1001, GID: 1001, Shell: "/bin/bash"}, PTY: &PTY{Path: "/dev/pts/7"}, MaxSeconds: 14400}
	want := []string{
		"--unit=sencai-shell-ckshelltestsession000001",
		"--description=Sencai terminal session ckshelltestsession000001 for jpajic",
		"--collect", "--quiet",
		"--property=Type=exec",
		"--property=TTYPath=/dev/pts/7",
		"--property=StandardInput=tty", "--property=StandardOutput=tty", "--property=StandardError=tty",
		"--property=TTYReset=yes", "--property=TTYVHangup=yes",
		"--property=KillMode=control-group", "--property=SendSIGHUP=yes", "--property=TimeoutStopSec=10",
		"--property=RuntimeMaxSec=14460",
		"--setenv=TERM=xterm-256color",
		"--setenv=XDG_SESSION_CLASS=none",
		"--", "/usr/bin/login", "-p", "-f", "jpajic",
	}
	if got := SystemdRunArgv(req, "/usr/bin/login"); !reflect.DeepEqual(got, want) {
		t.Fatalf("argv:\n got %q\nwant %q", got, want)
	}
}

func fakeSystemdDir(t *testing.T) string {
	d := filepath.Join(t.TempDir(), "system")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	return d
}

type fakeSystemctl struct {
	mu     sync.Mutex
	calls  [][]string
	active bool
}

func (f *fakeSystemctl) run(_ context.Context, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, args)
	switch args[0] {
	case "show":
		if f.active {
			return "ActiveState=active\n", nil
		}
		return "ActiveState=inactive\n", nil
	case "stop":
		f.active = false
	}
	return "", nil
}

func TestSystemdModeRunsSystemdRunAndStopsTheUnit(t *testing.T) {
	p, err := OpenPTY()
	if err != nil {
		t.Skip(err)
	}
	defer p.Close()
	var gotName string
	var gotArgv []string
	sc := &fakeSystemctl{active: true}
	s := &HostSpawner{
		SystemdDir: fakeSystemdDir(t),
		LookPath:   func(n string) (string, error) { return "/usr/bin/" + n, nil },
		RunSystemd: func(_ context.Context, name string, argv []string) error { gotName, gotArgv = name, argv; return nil },
		Systemctl:  sc.run,
		Poll:       10 * time.Millisecond,
	}
	if s.Mode() != ModeSystemd {
		t.Fatalf("mode %q", s.Mode())
	}
	u := curUser(t)
	proc, err := s.Start(context.Background(), SpawnRequest{SID: testSID, User: u, PTY: p, MaxSeconds: 100})
	if err != nil {
		t.Fatal(err)
	}
	if gotName != "/usr/bin/systemd-run" || !reflect.DeepEqual(gotArgv, SystemdRunArgv(SpawnRequest{SID: testSID, User: u, PTY: p, MaxSeconds: 100}, "/usr/bin/login")) {
		t.Fatalf("systemd-run %q %q", gotName, gotArgv)
	}
	select {
	case <-proc.Done():
		t.Fatal("the unit is active but Done is closed")
	case <-time.After(60 * time.Millisecond):
	}
	proc.Stop()
	select {
	case <-proc.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("Done not closed after the unit stopped")
	}
	var stopped bool
	for _, c := range sc.calls {
		if c[0] == "stop" && c[len(c)-1] == "sencai-shell-"+testSID+".service" {
			stopped = true
		}
	}
	if !stopped {
		t.Fatalf("systemctl stop was not called: %v", sc.calls)
	}
}

// With systemd running there is no fallback to a direct child of the agent: a failing systemd-run is a failure,
// and a missing systemd-run is a refusal. The setsid mode is for hosts without systemd only.
func TestNoFallbackToADirectChildWhenSystemdRuns(t *testing.T) {
	p, err := OpenPTY()
	if err != nil {
		t.Skip(err)
	}
	defer p.Close()
	u := curUser(t)

	s := &HostSpawner{
		SystemdDir: fakeSystemdDir(t),
		LookPath:   func(n string) (string, error) { return "/usr/bin/" + n, nil },
		RunSystemd: func(context.Context, string, []string) error { return errors.New("unit failed to start") },
	}
	if _, err := s.Start(context.Background(), SpawnRequest{SID: testSID, User: u, PTY: p, MaxSeconds: 60}); err == nil || !strings.Contains(err.Error(), "systemd-run") {
		t.Fatalf("a failing systemd-run must fail the start, got %v", err)
	}

	missing := &HostSpawner{SystemdDir: fakeSystemdDir(t), LookPath: func(string) (string, error) { return "", errors.New("not found") }}
	if missing.Mode() != ModeUnavailable {
		t.Fatalf("mode %q", missing.Mode())
	}
	if _, err := missing.Start(context.Background(), SpawnRequest{SID: testSID, User: u, PTY: p, MaxSeconds: 60}); err == nil {
		t.Fatal("systemd without systemd-run must refuse, not start a child")
	}

	none := &HostSpawner{SystemdDir: filepath.Join(t.TempDir(), "absent")}
	if none.Mode() != ModeSetsid {
		t.Fatalf("mode %q", none.Mode())
	}
}

func TestSpawnRefusesABadRequest(t *testing.T) {
	s := &HostSpawner{SystemdDir: filepath.Join(t.TempDir(), "absent"), NoSetGroups: true}
	p, err := OpenPTY()
	if err != nil {
		t.Skip(err)
	}
	defer p.Close()
	good := curUser(t)
	for name, req := range map[string]SpawnRequest{
		"bad sid":        {SID: "x", User: good, PTY: p},
		"bad user":       {SID: testSID, User: UserInfo{Name: "Bad Name", Shell: "/bin/sh"}, PTY: p},
		"no pty":         {SID: testSID, User: good},
		"relative shell": {SID: testSID, User: UserInfo{Name: "jp", Shell: "sh"}, PTY: p},
		"no shell":       {SID: testSID, User: UserInfo{Name: "jp"}, PTY: p},
	} {
		if _, err := s.Start(context.Background(), req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func readUntil(t *testing.T, p *PTY, want string, wait time.Duration) string {
	t.Helper()
	var got bytes.Buffer
	buf := make([]byte, 4096)
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) && !bytes.Contains(got.Bytes(), []byte(want)) {
		_ = p.Master.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, err := p.Master.Read(buf)
		got.Write(buf[:n])
		if err != nil && !os.IsTimeout(err) {
			break
		}
	}
	if !bytes.Contains(got.Bytes(), []byte(want)) {
		t.Fatalf("never saw %q, got %q", want, got.String())
	}
	return got.String()
}

// The setsid mode (hosts without systemd): a login shell on the pty as the controlling terminal, in its own session.
func TestSetsidModeRunsAShellOnThePTY(t *testing.T) {
	p, err := OpenPTY()
	if err != nil {
		t.Skip(err)
	}
	defer p.Close()
	s := &HostSpawner{SystemdDir: filepath.Join(t.TempDir(), "absent"), NoSetGroups: true}
	u := curUser(t)
	proc, err := s.Start(context.Background(), SpawnRequest{SID: testSID, User: u, PTY: p, MaxSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Slave.Close()
	defer proc.Stop()
	if _, err := p.Master.WriteString("echo home=$HOME term=$TERM user=$USER; tty; exit 3\n"); err != nil {
		t.Fatal(err)
	}
	out := readUntil(t, p, "/dev/pts/", 5*time.Second)
	if !strings.Contains(out, "home="+u.Home) || !strings.Contains(out, "term=xterm-256color") || !strings.Contains(out, "user="+u.Name) {
		t.Fatalf("environment of the login shell: %q", out)
	}
	select {
	case <-proc.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the shell did not end")
	}
	if proc.Exit() != "exit=3" {
		t.Fatalf("exit %q", proc.Exit())
	}
}

// Stop ends the whole session, a background process included (the part of KillMode=control-group that the
// setsid mode can offer).
func TestSetsidStopKillsTheSession(t *testing.T) {
	p, err := OpenPTY()
	if err != nil {
		t.Skip(err)
	}
	defer p.Close()
	s := &HostSpawner{SystemdDir: filepath.Join(t.TempDir(), "absent"), NoSetGroups: true}
	proc, err := s.Start(context.Background(), SpawnRequest{SID: testSID, User: curUser(t), PTY: p, MaxSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Slave.Close()
	cp := proc.(*childProc)
	if _, err := p.Master.WriteString("nohup sleep 300 >/dev/null 2>&1 &\necho started\n"); err != nil {
		t.Fatal(err)
	}
	readUntil(t, p, "started", 5*time.Second)
	time.Sleep(200 * time.Millisecond)
	if n := len(sessionMembers(cp.pid)); n < 2 {
		t.Fatalf("expected the shell and the sleep in the session, found %d", n)
	}
	proc.Stop()
	deadline := time.Now().Add(3 * time.Second)
	for len(sessionMembers(cp.pid)) != 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := len(sessionMembers(cp.pid)); n != 0 {
		t.Fatalf("%d processes survived Stop", n)
	}
	select {
	case <-proc.Done():
	default:
		t.Fatal("Done is not closed after Stop")
	}
}

// The unit runs login(1) as root. A unit with --uid and PAMName would run systemd's PAM helper as the person, who cannot
// write the root-owned login database, so the logout is never recorded; and --setenv=XDG_SESSION_CLASS must reach login
// as a plain variable, not be unset before PAM sees it.
func TestSystemdRunArgvRunsLoginAsRootAndNeverNamesTheAccountAsUnitUser(t *testing.T) {
	req := SpawnRequest{SID: testSID, User: UserInfo{Name: "jpajic", UID: 1001, GID: 1001, Shell: "/bin/bash"}, PTY: &PTY{Path: "/dev/pts/7"}, MaxSeconds: 60}
	for _, a := range SystemdRunArgv(req, "/usr/bin/login") {
		for _, bad := range []string{"--uid", "--gid", "--property=User=", "--property=PAMName", "--property=Utmp", "UnsetEnvironment", "WorkingDirectory"} {
			if strings.Contains(a, bad) {
				t.Errorf("argument %q: the unit must run login(1) as root and let it do the rest", a)
			}
		}
	}
}

// Without login(1) there is no honest login to give: a refusal, not a shell started some other way.
func TestSystemdModeRefusesWithoutLogin(t *testing.T) {
	p, err := OpenPTY()
	if err != nil {
		t.Skip(err)
	}
	defer p.Close()
	called := false
	s := &HostSpawner{
		SystemdDir: fakeSystemdDir(t),
		LookPath: func(n string) (string, error) {
			if n == "login" {
				return "", errors.New("not found")
			}
			return "/usr/bin/" + n, nil
		},
		RunSystemd: func(context.Context, string, []string) error { called = true; return nil },
	}
	if _, err := s.Start(context.Background(), SpawnRequest{SID: testSID, User: curUser(t), PTY: p, MaxSeconds: 60}); err == nil || !strings.Contains(err.Error(), "login") {
		t.Fatalf("a host without login(1) must refuse, got %v", err)
	}
	if called {
		t.Fatal("systemd-run was called although login(1) is missing")
	}
}
