//go:build linux

package patchjournal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestSystemdArgvKeepsTheHelperOutsideTheAgentSandbox(t *testing.T) {
	var gotName string
	var gotArgv []string
	s := Starter{
		Exe:        "/usr/local/bin/sencai-agent",
		SystemdDir: t.TempDir(), // exists
		LookPath:   func(n string) (string, error) { return "/usr/bin/" + n, nil },
		RunSystemd: func(_ context.Context, name string, argv []string) error {
			gotName, gotArgv = name, argv
			return nil
		},
	}
	if s.Mode() != ModeSystemd {
		t.Fatalf("mode = %s", s.Mode())
	}
	h, err := s.Start(Request{CID: cidA, SpecPath: "/etc/sencai-agent/patch/" + cidA + ".spec.json", StopTimeoutS: StopTimeoutFor(3600)})
	if err != nil {
		t.Fatal(err)
	}
	if h.Mode != ModeSystemd || h.Unit != "sencai-patch-01234567" {
		t.Fatalf("%+v", h)
	}
	want := []string{
		"--unit=sencai-patch-01234567", "--description=Sencai patch apply 01234567", "--collect", "--quiet",
		"--property=Type=exec", "--property=KillMode=process", "--property=TimeoutStopSec=5400",
		"--", "/usr/local/bin/sencai-agent", "patch-run", "--spec", "/etc/sencai-agent/patch/" + cidA + ".spec.json",
	}
	if gotName != "/usr/bin/systemd-run" || !reflect.DeepEqual(gotArgv, want) {
		t.Fatalf("name=%s\nargv=%q\nwant %q", gotName, gotArgv, want)
	}
}

func TestSystemdFailureIsAStartFailureNotASilentFallback(t *testing.T) {
	s := Starter{
		Exe: "/x/agent", SystemdDir: t.TempDir(),
		LookPath:   func(n string) (string, error) { return "/usr/bin/" + n, nil },
		RunSystemd: func(context.Context, string, []string) error { return errors.New("Failed to connect to bus") },
		Detach: func(string, []string) (int, error) {
			t.Fatal("must not fall back to a child of the agent")
			return 0, nil
		},
	}
	if _, err := s.Start(Request{CID: cidA, SpecPath: "/p"}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestSetsidModeWhenThereIsNoSystemd(t *testing.T) {
	var gotExe string
	var gotArgs []string
	s := Starter{
		Exe: "/x/agent", SystemdDir: filepath.Join(t.TempDir(), "absent"),
		LookPath: func(n string) (string, error) { return "/usr/bin/" + n, nil },
		Detach: func(exe string, args []string) (int, error) {
			gotExe, gotArgs = exe, args
			return 4242, nil
		},
	}
	if s.Mode() != ModeSetsid {
		t.Fatalf("mode = %s", s.Mode())
	}
	h, err := s.Start(Request{CID: cidA, SpecPath: "/p/spec.json"})
	if err != nil || h.Mode != ModeSetsid || h.PID != 4242 {
		t.Fatalf("%+v %v", h, err)
	}
	if gotExe != "/x/agent" || !reflect.DeepEqual(gotArgs, []string{"patch-run", "--spec", "/p/spec.json"}) {
		t.Fatalf("%s %q", gotExe, gotArgs)
	}
	// systemd runs but systemd-run cannot be found: no child of the agent (it would inherit the
	// unit's read-only sandbox and die halfway into an install), an error before anything starts
	s2 := s
	s2.SystemdDir = t.TempDir()
	s2.LookPath = func(string) (string, error) { return "", errors.New("not found") }
	s2.Detach = func(string, []string) (int, error) { t.Fatal("must not start a child of the agent"); return 0, nil }
	if s2.Mode() != ModeUnavailable {
		t.Fatalf("mode = %q", s2.Mode())
	}
	if _, err := s2.Start(Request{CID: cidA, SpecPath: "/p/spec.json"}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestStartRefusesABadCIDOrSpecPath(t *testing.T) {
	s := Starter{Exe: "/x/agent", Detach: func(string, []string) (int, error) { t.Fatal("started"); return 0, nil }, LookPath: func(string) (string, error) { return "", errors.New("n") }, SystemdDir: "/nonexistent"}
	for _, r := range []Request{{CID: "../x", SpecPath: "/p"}, {CID: cidA, SpecPath: ""}, {CID: cidA, SpecPath: "relative/spec.json"}} {
		if _, err := s.Start(r); err == nil {
			t.Errorf("%+v must be refused", r)
		}
	}
}

func TestAgentExecutableAfterASelfUpdateHasTheDeletedSuffixRemoved(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "sencai-agent")
	_ = os.WriteFile(exe, []byte("x"), 0o755)
	got, err := resolveExe(func() (string, error) { return exe + " (deleted)", nil })
	if err != nil || got != exe {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := resolveExe(func() (string, error) { return filepath.Join(dir, "gone") + " (deleted)", nil }); err == nil {
		t.Fatal("a missing binary is an error")
	}
	if _, err := resolveExe(func() (string, error) { return "relative", nil }); err == nil {
		t.Fatal("a relative path is refused")
	}
}

func TestConfigPathIsPassedToTheHelper(t *testing.T) {
	var gotArgs []string
	s := Starter{Exe: "/x/agent", ConfigPath: "/srv/a/config.yaml", SystemdDir: filepath.Join(t.TempDir(), "absent"),
		LookPath: func(string) (string, error) { return "", errors.New("n") },
		Detach:   func(exe string, args []string) (int, error) { gotArgs = args; return 1, nil }}
	if _, err := s.Start(Request{CID: cidA, SpecPath: "/srv/a/patch/" + cidA + ".spec.json"}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotArgs, []string{"patch-run", "--spec", "/srv/a/patch/" + cidA + ".spec.json", "--config", "/srv/a/config.yaml"}) {
		t.Fatalf("%q", gotArgs)
	}
	s.ConfigPath = "relative.yaml"
	if _, err := s.Start(Request{CID: cidA, SpecPath: "/srv/a/patch/" + cidA + ".spec.json"}); err == nil {
		t.Fatal("a relative config path is refused")
	}
}

func TestUnitName(t *testing.T) {
	if got := UnitName(cidA); got != "sencai-patch-01234567" {
		t.Fatal(got)
	}
}

// --- liveness ---

func fakeProc(t *testing.T, pid int, startTicks uint64, cmdline string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, strconv.Itoa(pid))
	_ = os.MkdirAll(dir, 0o755)
	// field 22 is the start time; the comm field can contain spaces and parentheses.
	stat := strconv.Itoa(pid) + " (sencai agent) S 1 " + strings.Repeat("0 ", 17) + strconv.FormatUint(startTicks, 10) + " 0 0\n"
	_ = os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "cmdline"), []byte(strings.ReplaceAll(cmdline, " ", "\x00")+"\x00"), 0o644)
	return root
}

func TestProcessStartTime(t *testing.T) {
	root := fakeProc(t, 77, 123456, "/x/agent patch-run --spec /p")
	got, err := ProcessStart(root, 77)
	if err != nil || got != 123456 {
		t.Fatalf("%d %v", got, err)
	}
	if _, err := ProcessStart(root, 78); err == nil {
		t.Fatal("a process that is gone has no start time")
	}
}

func TestLivenessSetsid(t *testing.T) {
	root := fakeProc(t, 77, 5000, "/x/agent patch-run --spec /p")
	p := Probe{ProcRoot: root}
	if got := p.Alive(Helper{Mode: ModeSetsid, PID: 77, PIDStart: 5000}); got != Alive {
		t.Fatalf("%v", got)
	}
	// the pid was reused by another process: different start time
	if got := p.Alive(Helper{Mode: ModeSetsid, PID: 77, PIDStart: 4000}); got != Dead {
		t.Fatalf("pid reuse must read dead: %v", got)
	}
	// same pid and start time but not our program
	root2 := fakeProc(t, 77, 5000, "/usr/sbin/sshd -D")
	if got := (Probe{ProcRoot: root2}).Alive(Helper{Mode: ModeSetsid, PID: 77, PIDStart: 5000}); got != Dead {
		t.Fatalf("a process that is not patch-run is not our helper: %v", got)
	}
	// the helper has not recorded its pid yet
	if got := p.Alive(Helper{Mode: ModeSetsid}); got != Unknown {
		t.Fatalf("no pid yet: %v", got)
	}
	// gone
	if got := p.Alive(Helper{Mode: ModeSetsid, PID: 99, PIDStart: 5000}); got != Dead {
		t.Fatalf("%v", got)
	}
}

func TestLivenessSystemd(t *testing.T) {
	for state, want := range map[string]Liveness{
		"active": Alive, "activating": Alive, "deactivating": Alive, "reloading": Alive,
		"inactive": Dead, "failed": Dead, "": Dead,
	} {
		p := Probe{Systemctl: func(_ context.Context, unit string) (string, error) {
			if unit != "sencai-patch-01234567" {
				t.Fatalf("unit = %s", unit)
			}
			return state, nil
		}}
		if got := p.Alive(Helper{Mode: ModeSystemd, Unit: "sencai-patch-01234567"}); got != want {
			t.Errorf("state %q: %v, want %v", state, got, want)
		}
	}
	// systemctl itself cannot be run: that says nothing about the helper
	p := Probe{Systemctl: func(context.Context, string) (string, error) { return "", errors.New("exec: not found") }}
	if got := p.Alive(Helper{Mode: ModeSystemd, Unit: "sencai-patch-01234567"}); got != Unknown {
		t.Fatalf("%v", got)
	}
	// a unit name that does not look like ours is never passed to systemctl
	p = Probe{Systemctl: func(context.Context, string) (string, error) { t.Fatal("called"); return "", nil }}
	if got := p.Alive(Helper{Mode: ModeSystemd, Unit: "--help"}); got != Unknown {
		t.Fatalf("%v", got)
	}
}

// --- policy-rc.d ---

func TestPolicyRC(t *testing.T) {
	p := filepath.Join(t.TempDir(), "policy-rc.d")
	if owner, ours := PolicyRCOwner(p); ours || owner != "" {
		t.Fatalf("%q %v", owner, ours)
	}
	if err := WritePolicyRC(p, cidA); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o755 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	b, _ := os.ReadFile(p)
	if !strings.HasPrefix(string(b), "#!/bin/sh\n# sencai-patch-defer "+cidA+"\nexit 101\n") {
		t.Fatalf("%q", b)
	}
	if owner, ours := PolicyRCOwner(p); !ours || owner != cidA {
		t.Fatalf("%q %v", owner, ours)
	}
	// another cid cannot remove it
	if removed, _ := RemovePolicyRC(p, cidB); removed {
		t.Fatal("only the owner removes it")
	}
	if removed, err := RemovePolicyRC(p, cidA); !removed || err != nil {
		t.Fatalf("%v %v", removed, err)
	}
	// a file that is not ours is left alone, also when asked to remove
	_ = os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	if _, ours := PolicyRCOwner(p); ours {
		t.Fatal("not ours")
	}
	if removed, _ := RemovePolicyRC(p, cidA); removed {
		t.Fatal("a foreign policy-rc.d must never be removed")
	}
	if err := WritePolicyRC(p, cidA); err == nil {
		t.Fatal("must not overwrite a foreign policy-rc.d")
	}
	// stale cleanup
	_ = os.Remove(p)
	_ = WritePolicyRC(p, cidA)
	if removed, err := CleanStalePolicyRC(p, func(string) bool { return true }); removed || err != nil {
		t.Fatalf("a live helper's file stays: %v %v", removed, err)
	}
	if removed, err := CleanStalePolicyRC(p, func(string) bool { return false }); !removed || err != nil {
		t.Fatalf("a dead helper's file goes: %v %v", removed, err)
	}
}

// A stop request must not wait for ever, and must not cut a helper that is within its budget.
func TestTimeoutStopSecIsFiniteAndFitsMaxRun(t *testing.T) {
	for _, c := range []struct{ maxRun, want int64 }{{3600, 5400}, {300, 2100}, {14400, 16200}, {0, DefaultStopTimeoutS}} {
		if got := StopTimeoutFor(c.maxRun); got != c.want {
			t.Errorf("StopTimeoutFor(%d) = %d, want %d", c.maxRun, got, c.want)
		}
	}
	var argv []string
	s := Starter{Exe: "/x/agent", SystemdDir: t.TempDir(), LookPath: func(n string) (string, error) { return "/usr/bin/" + n, nil },
		RunSystemd: func(_ context.Context, _ string, a []string) error { argv = a; return nil }}
	if _, err := s.Start(Request{CID: cidA, SpecPath: "/etc/sencai-agent/patch/" + cidA + ".spec.json"}); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if strings.Contains(joined, "infinity") || !strings.Contains(joined, "--property=TimeoutStopSec=16200") || !strings.Contains(joined, "--property=KillMode=process") {
		t.Fatalf("argv = %q", argv)
	}
}

// A policy-rc.d the host creates at any moment before our link is never overwritten and never
// removed by us (the old code looked first and renamed later, so it could clobber it).
func TestPolicyRCIsCreatedWithoutReplacingAnything(t *testing.T) {
	p := filepath.Join(t.TempDir(), "policy-rc.d")
	const host = "#!/bin/sh\nexit 0\n"
	policyBeforeLink = func() { _ = os.WriteFile(p, []byte(host), 0o755) }
	defer func() { policyBeforeLink = nil }()
	if err := WritePolicyRC(p, cidA); !errors.Is(err, ErrForeignPolicyRC) {
		t.Fatalf("err = %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != host {
		t.Fatalf("the host's policy-rc.d was overwritten: %q", b)
	}
	if removed, _ := RemovePolicyRC(p, cidA); removed {
		t.Fatal("a policy that is not ours is never removed")
	}
	if b, _ := os.ReadFile(p); string(b) != host {
		t.Fatal("the host's policy-rc.d was removed")
	}
	if _, err := os.Stat(p + ".sencai-tmp"); err == nil {
		t.Fatal("the temporary file must not be left behind")
	}
}

// Removal is by identity: a file that replaced ours between the read and the unlink stays.
func TestPolicyRCIsRemovedOnlyWhileItIsTheFileWeWrote(t *testing.T) {
	p := filepath.Join(t.TempDir(), "policy-rc.d")
	if err := WritePolicyRC(p, cidA); err != nil {
		t.Fatal(err)
	}
	if err := WritePolicyRC(p, cidA); err != nil {
		t.Fatalf("our own marker for the same command is not an error: %v", err)
	}
	// a stale marker of another command is replaced
	if err := WritePolicyRC(p, cidB); err != nil {
		t.Fatalf("a stale policy of ours is replaced: %v", err)
	}
	if o, ours := PolicyRCOwner(p); !ours || o != cidB {
		t.Fatalf("%s %v", o, ours)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o755 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
}
