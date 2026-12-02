//go:build integration && linux

package shell_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/shell"
	"github.com/sencai/sencai-agent/internal/shell/shelltest"
)

// Real systemd, real PAM, real accounts: run by scripts/integration-shell-debian13.sh in a Debian 13 container
// with systemd as PID 1. The test binary itself runs as a service with the agent unit's sandbox
// (NoNewPrivileges=true, ProtectSystem=full), so what it proves is what the shipped agent can do: start a
// session that is NOT confined by that sandbox, as the person's own account, and end it with everything it started.
//
// It is skipped unless SENCAI_IT=1. It needs the accounts alice (sudo without a password) and nobody else.

func itEnv(t *testing.T) *env {
	t.Helper()
	if os.Getenv("SENCAI_IT") != "1" {
		t.Skip("integration test: run scripts/integration-shell-debian13.sh")
	}
	e := newEnv(t, func(c *shell.Config) {
		c.Spawner = &shell.HostSpawner{} // the real one: systemd-run
		c.Users = shell.HostUserLookup
		c.ShellOK = shell.HostLoginShellOK
	})
	e.pol.set(t, "enabled: true\nusers:\n  "+testMail+": alice\n  "+testSub+": alice\n")
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("agent log of this test:\n%s", e.logs.String())
		}
	})
	return e
}

func sh(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Logf("%s %v: %v: %s", name, args, err, out)
	}
	return string(out)
}

func TestITTheTestRunsInTheAgentSandbox(t *testing.T) {
	if os.Getenv("SENCAI_IT") != "1" {
		t.Skip("integration test")
	}
	st, _ := os.ReadFile("/proc/self/status")
	if !strings.Contains(string(st), "NoNewPrivs:\t1") {
		t.Fatalf("the precondition of this suite is NoNewPrivileges=true, as in the agent unit:\n%s", st)
	}
	if err := os.WriteFile("/etc/sencai-it-direct", []byte("x"), 0o600); err == nil {
		_ = os.Remove("/etc/sencai-it-direct")
		t.Fatal("the precondition is ProtectSystem=full: /etc must be read-only for this process")
	}
}

func TestITSessionRunsAsThePersonOutsideTheSandboxAndEndsWithEverything(t *testing.T) {
	e := itEnv(t)
	r := e.open()
	r.Ack()
	if user := r.ExpectReady(20 * time.Second); user != "alice" {
		t.Fatalf("READY %q", user)
	}
	shellUp(t, r)
	unit := "sencai-shell-" + r.SID + ".service"
	// The typed text is echoed by the terminal, so the markers that are waited for are computed (DONE$((40+2))), never typed.
	r.SendData("echo ID=$(id -un):$(id -u); echo PRIV=$(grep NoNewPrivs /proc/self/status | tr -d '\\t '); echo TERM=$TERM HOME=$HOME PWD=$(pwd); " +
		"echo TTY=$(tty); echo PARENT=$(ps -o comm= -p $(ps -o ppid= -p $$ | tr -d ' ')); echo CLASS=${XDG_SESSION_CLASS:-unset}; echo DONE$((40+2))\n")
	r.ReadUntil("DONE42", 20*time.Second)
	out := r.Output.String()
	for _, want := range []string{"ID=alice:", "PRIV=NoNewPrivs:0", "TERM=xterm-256color HOME=/home/alice PWD=/home/alice", "TTY=/dev/pts/", "PARENT=login", "CLASS=none"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	// sudo works as on any login, and it can write where the agent cannot
	r.SendData("sudo -n sh -c 'echo from-sudo > /etc/sencai-it-sudo' && echo SUDO_OK=$(cat /etc/sencai-it-sudo); echo SUDOUID=$(sudo -n id -u); echo DONE$((40+6))\n")
	r.ReadUntil("DONE46", 20*time.Second) // sudo flushes the typed-ahead input of the terminal, so nothing is sent while it runs
	if o := r.Output.String(); !strings.Contains(o, "SUDO_OK=from-sudo") || !strings.Contains(o, "SUDOUID=0") {
		t.Errorf("sudo did not work as on any login:\n%s", o)
	}
	// the session is visible to the host: PAM session, wtmp/utmp
	r.SendData("echo WHO=$(who | grep -c alice) DONE$((40+3))\n")
	r.ReadUntil("DONE43", 10*time.Second)
	t.Logf("who count line: %q", lastLine(r.Output.String(), "WHO=1")+lastLine(r.Output.String(), "WHO=0"))
	expectLoggedIn(t, 1) // the login is recorded while the session runs
	// things a person might leave behind
	r.SendData("nohup sleep 7771 >/dev/null 2>&1 &\nsetsid sleep 7772 >/dev/null 2>&1 &\n(sleep 7773 &)\necho DONE$((40+4))\n")
	r.ReadUntil("DONE44", 10*time.Second)
	time.Sleep(300 * time.Millisecond)
	if n := strings.TrimSpace(sh(t, "pgrep", "-c", "-f", "sleep 777[123]")); n != "3" {
		t.Fatalf("the three background processes should run, pgrep says %q", n)
	}
	props := sh(t, "systemctl", "show", "-p", "KillMode,RuntimeMaxUSec,User,PAMName,TTYPath,NoNewPrivileges,ProtectSystem", unit)
	t.Logf("unit properties:\n%s", props)
	for _, want := range []string{"KillMode=control-group", "NoNewPrivileges=no", "ProtectSystem=no", "RuntimeMaxUSec=1h 1min"} {
		if !strings.Contains(props, want) {
			t.Errorf("unit property %q missing", want)
		}
	}

	// the relay ends the session: the unit stops and so does everything in its control group
	c, _ := shell.EncodeClose(shell.CodeNormal, "bye")
	r.Send(c)
	e.waitIdle()
	deadline := time.Now().Add(20 * time.Second)
	for {
		n := strings.TrimSpace(sh(t, "pgrep", "-c", "-f", "sleep 777[123]"))
		if n == "0" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s background processes survived the end of the session (KillMode=control-group):\n%s", n, sh(t, "sh", "-c", "ps -eo pid,ppid,stat,cgroup:60,cmd | grep '[s]leep 777'"))
		}
		time.Sleep(200 * time.Millisecond)
	}
	if st := strings.TrimSpace(sh(t, "systemctl", "is-active", unit)); st == "active" {
		t.Fatalf("the unit is still %s", st)
	}
	expectLoggedIn(t, 0) // and the logout: nothing stays "still logged in"
	if !pamSessionClosed(t, r.SID) {
		t.Errorf("the PAM session was never closed:\n%s", sh(t, "journalctl", "--no-pager", "-q", "_SYSTEMD_UNIT="+unit))
	}
	_ = os.Remove("/etc/sencai-it-sudo")
}

func TestITShellExitIsNoticedThroughThePty(t *testing.T) {
	e := itEnv(t)
	r := e.open()
	r.Ack()
	r.ExpectReady(20 * time.Second)
	shellUp(t, r)
	r.SendData("exit 7\n")
	code, _ := r.ExpectClose(20 * time.Second)
	if code != shell.CodeNormal {
		t.Fatalf("code %d", code)
	}
	e.waitIdle()
	expectLoggedIn(t, 0) // the shell exits by itself: login(1) still writes the logout
}

func TestITStoppingFromOutsideEndsTheSession(t *testing.T) {
	e := itEnv(t)
	r := e.open()
	r.Ack()
	r.ExpectReady(20 * time.Second)
	sh(t, "systemctl", "stop", "sencai-shell-"+r.SID+".service") // what `sencai-agent shell kill` does
	code, _ := r.ExpectClose(20 * time.Second)
	if code != shell.CodeNormal {
		t.Fatalf("code %d", code)
	}
	e.waitIdle()
	expectLoggedIn(t, 0) // a stop from outside: SIGHUP reaches login(1), which closes the session as root
}

func TestITManagerCloseKillsTheUnit(t *testing.T) {
	e := itEnv(t)
	r := e.open()
	r.Ack()
	r.ExpectReady(20 * time.Second)
	shellUp(t, r)
	r.SendData("nohup sleep 7781 >/dev/null 2>&1 &\necho DONE$((40+5))\n")
	r.ReadUntil("DONE45", 10*time.Second)
	e.m.Close(r.SID, shell.CodeCapabilityRevoked)
	if code, _ := r.ExpectClose(20 * time.Second); code != shell.CodeCapabilityRevoked {
		t.Fatalf("code %d", code)
	}
	e.waitIdle()
	time.Sleep(500 * time.Millisecond)
	if n := strings.TrimSpace(sh(t, "pgrep", "-c", "-f", "sleep 7781")); n != "0" {
		t.Fatalf("%s processes survived:\n%s", n, sh(t, "sh", "-c", "ps -eo pid,ppid,stat,cgroup:60,cmd | grep '[s]leep 7781'"))
	}
	expectLoggedIn(t, 0)
}

func TestITRefusalsWithTheRealAccountDatabase(t *testing.T) {
	cases := map[string]struct {
		yaml string
		code uint16
	}{
		"missing account":       {"enabled: true\nusers:\n  " + testMail + ": ghostuser\n", shell.CodeUserMissing},
		"account with nologin":  {"enabled: true\nusers:\n  " + testMail + ": daemon\n", shell.CodeUserMissing},
		"root without the flag": {"enabled: true\nusers:\n  " + testMail + ": root\n", shell.CodeRootNotAllowed},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e := itEnv(t)
			e.pol.set(t, c.yaml)
			r := e.open()
			r.Ack()
			if code, _ := r.ExpectClose(20 * time.Second); code != c.code {
				t.Fatalf("code %d, want %d", code, c.code)
			}
			if out := sh(t, "systemctl", "list-units", "--all", "--plain", "--no-legend", "sencai-shell-*"); strings.TrimSpace(out) != "" {
				t.Fatalf("a refusal started a unit: %s", out)
			}
		})
	}
}

// An agent that dies (a crash, a kill -9, a power loss of its process) closes the pty master. The shell must not be left
// running on a terminal nobody holds: the hang-up ends it, the unit ends with it and so does everything it started.
func TestITClosingTheMasterEndsTheUnitAndWhatItStarted(t *testing.T) {
	if os.Getenv("SENCAI_IT") != "1" {
		t.Skip("integration test")
	}
	u, err := shell.HostUserLookup("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, err := shell.OpenPTY()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	sid := "ckmasterclose00000000001"
	proc, err := (&shell.HostSpawner{}).Start(context.Background(), shell.SpawnRequest{SID: sid, User: u, PTY: p, MaxSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Slave.Close()
	// login(1) flushes what was typed before it starts the shell, so the command is typed again until the process is there
	for i := 0; ; i++ {
		if _, err := p.Master.WriteString("nohup sleep 7791 >/dev/null 2>&1 &\n"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(700 * time.Millisecond)
		if n := strings.TrimSpace(sh(t, "pgrep", "-c", "-f", "sleep 7791")); n != "0" {
			break
		}
		if i > 20 {
			t.Fatal("the background process never started")
		}
	}
	_ = p.Master.Close() // what the death of the agent does
	select {
	case <-proc.Done():
	case <-time.After(20 * time.Second):
		t.Fatalf("the unit outlived the terminal:\n%s", sh(t, "systemctl", "status", "--no-pager", "sencai-shell-"+sid+".service"))
	}
	time.Sleep(500 * time.Millisecond)
	if n := strings.TrimSpace(sh(t, "pgrep", "-c", "-f", "sleep 7791")); n != "0" {
		t.Fatalf("%s processes survived", n)
	}
	expectLoggedIn(t, 0) // the agent died: the hang-up ends the shell and login(1) closes the record
}

func lastLine(s, marker string) string {
	i := strings.LastIndex(s, marker)
	if i < 0 {
		return ""
	}
	rest := s[i:]
	if j := strings.IndexAny(rest, "\r\n"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// loggedIn is the number of sessions of alice that the host's login records (wtmpdb on Debian 13, read by last(1)) still show as
// "still logged in". A session whose logout was never written stays in that count for ever, which is what `last` showed for every
// terminal session before login(1) was made the unit's process: systemd's PAM helper runs as the person and cannot write the
// root-owned database.
func loggedIn(t *testing.T) int {
	t.Helper()
	n := 0
	for _, l := range strings.Split(sh(t, "last", "-w", "alice"), "\n") {
		if strings.Contains(l, "still logged in") {
			n++
		}
	}
	return n
}

// expectLoggedIn waits for the login record of a session that is running (login(1) writes it when the PAM session opens).
func expectLoggedIn(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		n := loggedIn(t)
		if n == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("`last` shows %d sessions of alice still logged in, want %d:\n%s", n, want, sh(t, "last", "-w", "alice"))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// pamSessionClosed is true when the journal of the session's unit has the PAM close of the session (pam_unix logs it).
func pamSessionClosed(t *testing.T, sid string) bool {
	t.Helper()
	return strings.Contains(sh(t, "journalctl", "--no-pager", "-q", "-t", "login", "_SYSTEMD_UNIT=sencai-shell-"+sid+".service"), "session closed for user alice")
}

// shellUp waits until the shell answers. login(1) discards what was typed before it started the shell (it flushes the terminal)
// and hangs the terminal up and opens it again, so READY is not "the prompt is there": the command is typed again until it is echoed back as its result.
func shellUp(t *testing.T, r *shelltest.Relay) {
	t.Helper()
	for i := 0; i < 40; i++ {
		r.SendData("echo UP$((40+1))\n")
		end := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(end) {
			if bytes.Contains(r.Output.Bytes(), []byte("UP41")) {
				return
			}
			in, err := r.Next(time.Until(end))
			if err != nil {
				break
			}
			if in.Type == shell.MsgClose {
				t.Fatalf("closed (%d %s) before the shell answered; output %q", in.Code, in.Reason, r.Output.String())
			}
		}
	}
	t.Fatalf("the shell never answered; output %q", r.Output.String())
}
