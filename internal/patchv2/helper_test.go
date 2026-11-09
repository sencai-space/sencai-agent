//go:build linux

package patchv2

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/patchjournal"
	"github.com/sencai/sencai-agent/internal/restartneeded"
	"github.com/sencai/sencai-agent/internal/wirecontract"
)

const testCID = "0123456789abcdef0123456789abcdef"

// miniApt is a tiny stand-in for apt and dpkg: a table of installed versions, a table of
// repository candidates and dependency edges. It answers the same commands the helper runs
// and changes its state when the install runs.
type miniApt struct {
	mu        sync.Mutex
	installed map[string]string
	repo      map[string]repoPkg
	deps      map[string][]string
	hold      []string
	auto      map[string]bool
	calls     []Cmd
	audit     string
	updateOK  bool
	aptSimOut func(args []string) (Out, bool) // optional override
	onAudit   func()
	status    map[string]string // dpkg status per package, default "install ok installed"
	arch      map[string]string // architecture per package, default amd64
}

type repoPkg struct{ ver, origin string }

func newMiniApt() *miniApt {
	return &miniApt{
		installed: map[string]string{"openssl": "3.5.1-1", "libssl3t64": "3.5.1-1", "curl": "8.0-1"},
		repo: map[string]repoPkg{
			"openssl":    {"3.5.2-1", "Debian-Security:13/stable-security"},
			"libssl3t64": {"3.5.2-1", "Debian-Security:13/stable-security"},
			"curl":       {"8.0-2", "Debian-Security:13/stable-security"},
		},
		deps: map[string][]string{"openssl": {"libssl3t64"}},
		auto: map[string]bool{"libssl3t64": true}, updateOK: true,
	}
}

func (m *miniApt) Run(_ context.Context, c Cmd) (Out, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, c)
	switch c.Name {
	case "dpkg":
		if len(c.Args) > 0 && c.Args[0] == "--audit" {
			if m.onAudit != nil {
				m.onAudit()
			}
			return Out{Stdout: m.audit}, nil
		}
		return Out{Stdout: "amd64\n"}, nil
	case "dpkg-query":
		if strings.Contains(strings.Join(c.Args, " "), "Installed-Size") {
			return Out{ExitCode: 1}, nil
		}
		var b strings.Builder
		names := c.Args
		for i, a := range c.Args {
			if a == "--" {
				names = c.Args[i+1:]
				break
			}
		}
		if len(names) == len(c.Args) || len(names) == 0 { // no names: every installed package
			names = names[:0:0]
			for n := range m.installed {
				names = append(names, n)
			}
			sort.Strings(names)
		}
		for _, n := range names {
			if v, ok := m.installed[n]; ok {
				st, ar := "install ok installed", "amd64"
				if x, ok := m.status[n]; ok {
					st = x
				}
				if x, ok := m.arch[n]; ok {
					ar = x
				}
				b.WriteString(n + "\t" + ar + "\t" + st + "\t" + v + "\n")
			}
		}
		return Out{Stdout: b.String()}, nil
	case "apt-mark":
		switch c.Args[0] {
		case "showhold":
			return Out{Stdout: strings.Join(m.hold, "\n")}, nil
		case "showauto":
			var names []string
			for n := range m.auto {
				if m.auto[n] {
					names = append(names, n)
				}
			}
			sort.Strings(names)
			return Out{Stdout: strings.Join(names, "\n")}, nil
		case "auto":
			for _, n := range c.Args[2:] {
				m.auto[n] = true
			}
			return Out{}, nil
		}
	case "apt-cache":
		return Out{ExitCode: 1}, nil
	case "apt-get":
		if c.Args[0] == "update" {
			if !m.updateOK {
				return Out{ExitCode: 100, Stderr: "E: Failed to fetch http://mirror"}, nil
			}
			return Out{}, nil
		}
		if m.aptSimOut != nil {
			if out, ok := m.aptSimOut(c.Args); ok {
				return out, nil
			}
		}
		return m.simulate(c.Args), nil
	}
	return Out{}, fmt.Errorf("miniApt: unexpected %s %v", c.Name, c.Args)
}

func (m *miniApt) simulate(args []string) Out {
	var b strings.Builder
	seen := map[string]bool{}
	emit := func(n string) {
		r, ok := m.repo[n]
		if !ok || seen[n] || m.installed[n] == r.ver {
			return
		}
		seen[n] = true
		if old, in := m.installed[n]; in {
			fmt.Fprintf(&b, "Inst %s [%s] (%s %s [amd64])\n", n, old, r.ver, r.origin)
		} else {
			fmt.Fprintf(&b, "Inst %s (%s %s [amd64])\n", n, r.ver, r.origin)
		}
	}
	after := false
	for _, a := range args {
		if a == "--" {
			after = true
			continue
		}
		if !after {
			continue
		}
		name, ver, _ := strings.Cut(a, "=")
		name, _, _ = strings.Cut(name, ":")
		if _, ok := m.installed[name]; !ok {
			continue
		}
		if r, ok := m.repo[name]; ok && ver != "" && ver != r.ver {
			return Out{Stderr: fmt.Sprintf("E: Version '%s' for '%s' was not found\n", ver, name), ExitCode: 100}
		}
		emit(name)
		for _, d := range m.deps[name] {
			emit(d)
		}
	}
	return Out{Stdout: b.String()}
}

// install applies the transaction the way apt would: the named packages at their versions
// and their dependencies at the repository candidate.
func (m *miniApt) install(argv []string, out io.Writer) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, Cmd{Name: "apt-get(install)", Args: argv})
	after := false
	for _, a := range argv {
		if a == "--" {
			after = true
			continue
		}
		if !after {
			continue
		}
		name, ver, _ := strings.Cut(a, "=")
		name, _, _ = strings.Cut(name, ":")
		fmt.Fprintf(out, "Setting up %s (%s) ...\n", name, ver)
		m.installed[name] = ver
		delete(m.auto, name) // apt marks an explicitly named package manual
		for _, d := range m.deps[name] {
			if r, ok := m.repo[d]; ok {
				m.installed[d] = r.ver
			}
		}
	}
	return 0, nil
}

func (m *miniApt) called(name string) []Cmd {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Cmd
	for _, c := range m.calls {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

type hFixture struct {
	t      *testing.T
	apt    *miniApt
	h      *Helper
	dir    *patchjournal.Dir
	now    time.Time
	nowMu  sync.Mutex
	args   fleetsig.PatchApplyArgs
	policy string
	logs   string
}

func (f *hFixture) clock() time.Time {
	f.nowMu.Lock()
	defer f.nowMu.Unlock()
	return f.now
}

func (f *hFixture) advance(d time.Duration) {
	f.nowMu.Lock()
	f.now = f.now.Add(d)
	f.nowMu.Unlock()
}

func newHFixture(t *testing.T) *hFixture {
	t.Helper()
	parent := t.TempDir()
	dir := patchjournal.NewDir(filepath.Join(parent, "patch"), uint32(os.Geteuid()), t.Logf)
	if err := dir.Ensure(); err != nil {
		t.Fatal(err)
	}
	f := &hFixture{t: t, apt: newMiniApt(), dir: dir, now: time.Date(2026, 11, 9, 10, 0, 0, 0, time.UTC)}
	f.policy = filepath.Join(t.TempDir(), "policy-rc.d")
	f.logs = t.TempDir()
	proc, run := t.TempDir(), t.TempDir()
	f.h = &Helper{
		Dir: dir, Run: f.apt, PolicyRCPath: f.policy, LogDir: f.logs, Now: f.clock,
		FreeBytes: func(string) (uint64, error) { return 100 << 30, nil },
		Detector: restartneeded.Detector{
			ProcRoot: proc, RunDir: run, Compare: CompareVersions,
			Uname: func() (string, error) { return "6.12.57+deb13-amd64", nil },
			Query: func(context.Context) (string, error) { return "linux-image-6.12.57+deb13-amd64\tii \n", nil },
		},
		Install:      func(argv []string, env []string, out io.Writer) (int, error) { return f.apt.install(argv, out) },
		RequireRoot:  false,
		ProgressTick: 5 * time.Millisecond,
		Logf:         t.Logf,
	}
	start := f.now.Unix() - 60
	f.args = fleetsig.PatchApplyArgs{
		PkgMgr: "apt", Items: []fleetsig.PatchItem{{Name: "openssl", MinVersion: "3.5.2-1"}},
		AllowDeps: []string{"libssl3t64"}, Origin: fleetsig.OriginSecurityOnly, Exclude: []string{},
		ServiceRestarts: fleetsig.ServiceRestartsDefer, WindowStart: start, WindowEnd: start + 7200,
		MinRemainingS: 600, MaxRunS: 3600, RestorePoint: "", PostScan: true,
	}
	return f
}

// start writes the journal the agent would have created and the spec, then runs the helper.
func (f *hFixture) runHelper() (int, *patchjournal.Journal) {
	f.t.Helper()
	argsJSON, err := json.Marshal(f.args)
	if err != nil {
		f.t.Fatal(err)
	}
	now := f.clock().UTC().Format(time.RFC3339)
	j := &patchjournal.Journal{V: 1, CID: testCID, Kind: "apply", CreatedAt: now, UpdatedAt: now,
		Helper: patchjournal.Helper{Mode: patchjournal.ModeSetsid}, ResultSeq: 1, Progress: patchjournal.Progress{Phase: patchjournal.PhaseAccepted}}
	if err := f.dir.WriteJournal(j); err != nil {
		f.t.Fatal(err)
	}
	spec := &patchjournal.Spec{V: 1, CID: testCID, Args: argsJSON, CreatedAt: now,
		Window: patchjournal.WindowBounds{Start: f.args.WindowStart, End: f.args.WindowEnd}, Helper: patchjournal.SpecHelper{Mode: patchjournal.ModeSetsid}}
	if err := f.dir.WriteSpec(spec); err != nil {
		f.t.Fatal(err)
	}
	code := f.h.Main(filepath.Join(f.dir.Path(), testCID+".spec.json"))
	got, err := f.dir.ReadJournal(testCID)
	if err != nil {
		f.t.Fatalf("journal after the run: %v", err)
	}
	return code, got
}

func TestHelperInstallsExactlyTheSimulatedTransaction(t *testing.T) {
	f := newHFixture(t)
	sawPolicy := false
	var phases []string
	f.h.Install = func(argv []string, env []string, out io.Writer) (int, error) {
		if _, ours := patchjournal.PolicyRCOwner(f.policy); ours {
			sawPolicy = true
		}
		if j, err := f.dir.ReadJournal(testCID); err == nil {
			phases = append(phases, j.Progress.Phase)
			if j.Helper.PID != os.Getpid() || j.Helper.PIDStart == 0 {
				t.Errorf("the helper must record its pid and start time: %+v", j.Helper)
			}
		}
		time.Sleep(30 * time.Millisecond) // let the progress ticker run
		return f.apt.install(argv, out)
	}
	code, j := f.runHelper()
	if code != 0 || !j.Final || j.Result == nil {
		t.Fatalf("code=%d %+v", code, j)
	}
	r := j.Result
	if r.Status != patchjournal.StatusSucceeded || r.Reason != "" || r.AppliedCount != 1 || r.ExitCode != 0 {
		t.Fatalf("%+v", r)
	}
	if len(r.Items) != 1 || r.Items[0].Status != patchjournal.ItemInstalled || r.Items[0].Before != "3.5.1-1" || r.Items[0].After != "3.5.2-1" {
		t.Fatalf("%+v", r.Items)
	}
	if len(r.DepsChanged) != 1 || r.DepsChanged[0].Name != "libssl3t64" || r.DepsChanged[0].After != "3.5.2-1" || r.DepsChanged[0].Change != "upgrade" {
		t.Fatalf("%+v", r.DepsChanged)
	}
	if !sawPolicy {
		t.Fatal("service restarts must be deferred while apt runs")
	}
	if _, err := os.Stat(f.policy); err == nil {
		t.Fatal("the policy-rc.d must be removed afterwards")
	}
	if _, err := os.Stat(filepath.Join(f.dir.Path(), testCID+".spec.json")); err == nil {
		t.Fatal("the spec is deleted when the journal is final")
	}
	if len(phases) == 0 || phases[0] != patchjournal.PhaseInstalling {
		t.Fatalf("phases seen while installing: %v", phases)
	}
	if r.Helper != "setsid" || r.PkgMgr != "apt" || r.ServiceRestarts != "defer" || r.ServiceRestartsEffective != "defer" {
		t.Fatalf("%+v", r)
	}
	if r.Window.Start != f.args.WindowStart || r.FinishedAfterWindow || r.OverranMaxRun {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(r.OutputExcerpt, "Setting up openssl (3.5.2-1)") {
		t.Fatalf("excerpt = %q", r.OutputExcerpt)
	}
	if r.Restart.RebootRequiredPackages == nil || r.Restart.Units == nil {
		t.Fatalf("arrays must not be null: %+v", r.Restart)
	}
	// the install argv: exact name=version, no removals, the standard options
	inst := f.apt.called("apt-get(install)")
	if len(inst) != 1 {
		t.Fatalf("%d installs", len(inst))
	}
	// every line of the simulated transaction is named, and apt may remove nothing
	want := "-y -q --only-upgrade --no-install-recommends -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef -o DPkg::Lock::Timeout=300 -o Acquire::Retries=2 -o APT::Get::Remove=false install -- openssl=3.5.2-1 libssl3t64=3.5.2-1"
	if got := strings.Join(inst[0].Args, " "); got != want {
		t.Fatalf("install argv = %q\nwant %q", got, want)
	}
	// the package marked automatic stays automatic after being named explicitly: openssl was manual
	if !f.apt.auto["libssl3t64"] {
		t.Fatal("dependencies stay automatic")
	}
	// the log file exists with mode 0600
	logs, _ := filepath.Glob(filepath.Join(f.logs, "sencai-patch-01234567.log"))
	if len(logs) != 1 {
		t.Fatalf("log files: %v", logs)
	}
	if st, _ := os.Stat(logs[0]); st.Mode().Perm() != 0o600 {
		t.Fatalf("log mode %o", st.Mode().Perm())
	}
}

func TestHelperPutsBackTheAutomaticMark(t *testing.T) {
	f := newHFixture(t)
	f.apt.auto["openssl"] = true // openssl was pulled in by something else
	code, j := f.runHelper()
	if code != 0 || j.Result.Status != patchjournal.StatusSucceeded {
		t.Fatalf("%d %+v", code, j.Result)
	}
	if !f.apt.auto["openssl"] {
		t.Fatal("openssl was automatic before and must be again")
	}
	marks := f.apt.called("apt-mark")
	var restored bool
	for _, c := range marks {
		if c.Args[0] == "auto" && strings.Join(c.Args, " ") == "auto -- libssl3t64 openssl" {
			restored = true
		}
	}
	if !restored {
		t.Fatalf("apt-mark calls: %+v", marks)
	}
}

// Every refusal leaves the host untouched: the install command is never run, no policy file
// remains, and the final says refused with the stable reason.
func TestHelperRefusals(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(f *hFixture)
		reason string
	}{
		{"window already closed", func(f *hFixture) {
			f.args.WindowStart, f.args.WindowEnd = f.clock().Unix()-7300, f.clock().Unix()-100
		}, "outside_window"},
		{"window not yet open", func(f *hFixture) {
			f.args.WindowStart, f.args.WindowEnd = f.clock().Unix()+3600, f.clock().Unix()+3600+7200
		}, "outside_window"},
		{"window too short", func(f *hFixture) {
			f.args.WindowStart, f.args.WindowEnd = f.clock().Unix()-3000, f.clock().Unix()+500
			f.args.MinRemainingS = 600
		}, "window_too_short"},
		{"apt update fails", func(f *hFixture) { f.apt.updateOK = false }, "apt_update_failed"},
		{"origin not security", func(f *hFixture) { f.apt.repo["openssl"] = repoPkg{"3.5.2-1", "Debian:13-updates/stable-updates"} }, "origin_not_security"},
		{"version below minimum", func(f *hFixture) { f.args.Items[0].MinVersion = "9.9" }, "version_below_minimum"},
		{"item not installed", func(f *hFixture) { delete(f.apt.installed, "openssl") }, "package_not_installed"},
		{"held", func(f *hFixture) { f.apt.hold = []string{"openssl"} }, "held_package"},
		{"transaction grew", func(f *hFixture) { f.args.AllowDeps = []string{} }, "transaction_grew"},
		{"excluded dependency", func(f *hFixture) {
			f.apt.deps["openssl"] = []string{"libssl3t64", "docker-test-shim"}
			f.apt.repo["docker-test-shim"] = repoPkg{"1.1", "Debian-Security:13/stable-security"}
			f.apt.installed["docker-test-shim"] = "1.0"
			f.args.AllowDeps = []string{"libssl3t64", "docker-test-shim"}
		}, "excluded_package"},
		{"excluded by the signed list", func(f *hFixture) { f.args.Exclude = []string{"libssl*"} }, "excluded_package"},
		{"would remove", func(f *hFixture) {
			f.apt.aptSimOut = func(args []string) (Out, bool) {
				return Out{Stdout: "Inst openssl [3.5.1-1] (3.5.2-1 Debian-Security:13/stable-security [amd64])\nRemv curl [8.0-1]\n"}, true
			}
		}, "would_remove"},
		{"no disk", func(f *hFixture) { f.h.FreeBytes = func(string) (uint64, error) { return 1 << 20, nil } }, "insufficient_disk"},
		{"disk unreadable", func(f *hFixture) {
			f.h.FreeBytes = func(string) (uint64, error) { return 0, fmt.Errorf("statfs failed") }
		}, "insufficient_disk"},
		{"simulation fails", func(f *hFixture) {
			f.apt.aptSimOut = func(args []string) (Out, bool) { return Out{Stderr: "E: Unmet dependencies.\n", ExitCode: 100}, true }
		}, "apt_simulation_failed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newHFixture(t)
			c.setup(f)
			// The window cases build their own args; the fixed fixture window must stay valid.
			code, j := f.runHelper()
			if code != 0 || !j.Final || j.Result == nil {
				t.Fatalf("code=%d %+v", code, j)
			}
			if j.Result.Status != patchjournal.StatusRefused {
				t.Fatalf("status = %s (%s)", j.Result.Status, j.Result.Reason)
			}
			if j.Result.Reason != c.reason {
				t.Fatalf("reason = %q, want %q: %+v", j.Result.Reason, c.reason, j.Result)
			}
			if n := len(f.apt.called("apt-get(install)")); n != 0 {
				t.Fatalf("a refusal must not install: %d install calls", n)
			}
			if f.apt.installed["openssl"] != "3.5.1-1" && c.name != "item not installed" {
				t.Fatalf("host changed: %v", f.apt.installed)
			}
			if _, err := os.Stat(f.policy); err == nil {
				t.Fatal("no policy-rc.d after a refusal")
			}
			for _, it := range j.Result.Items {
				if it.Status != patchjournal.ItemNotAttempted {
					t.Fatalf("items of a refusal are not_attempted: %+v", j.Result.Items)
				}
			}
			if j.Result.AppliedCount != 0 {
				t.Fatalf("applied_count = %d", j.Result.AppliedCount)
			}
		})
	}
}

func TestHelperRefusesWhenAnotherApplyHoldsTheLock(t *testing.T) {
	f := newHFixture(t)
	release, err := f.dir.TryLock()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	code, j := f.runHelper()
	if code != 0 || j.Result.Status != patchjournal.StatusRefused || j.Result.Reason != ReasonAnotherApply {
		t.Fatalf("%d %+v", code, j.Result)
	}
	if len(f.apt.called("apt-get")) != 0 {
		t.Fatal("not even apt-get update may run while another apply holds the lock")
	}
}

func TestHelperInstallFailures(t *testing.T) {
	// apt gives up waiting for the dpkg lock: nothing changed, refused lock_timeout
	f := newHFixture(t)
	f.h.Install = func(argv []string, env []string, out io.Writer) (int, error) {
		fmt.Fprintln(out, "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 123 (unattended-upgr)")
		return 100, nil
	}
	code, j := f.runHelper()
	if code != 0 || j.Result.Status != patchjournal.StatusRefused || j.Result.Reason != ReasonLockTimeout || j.Result.ExitCode != 100 {
		t.Fatalf("%d %+v", code, j.Result)
	}
	if j.Result.Items[0].Status != patchjournal.ItemNotAttempted {
		t.Fatalf("%+v", j.Result.Items)
	}

	// any other apt failure with nothing installed: failed
	f = newHFixture(t)
	f.h.Install = func(argv []string, env []string, out io.Writer) (int, error) {
		fmt.Fprintln(out, "E: Sub-process /usr/bin/dpkg returned an error code (1)")
		return 100, nil
	}
	_, j = f.runHelper()
	if j.Result.Status != patchjournal.StatusFailed || j.Result.Reason != ReasonInstallFailed || j.Result.Items[0].Status != patchjournal.ItemFailed || j.Result.AppliedCount != 0 {
		t.Fatalf("%+v", j.Result)
	}
	if _, err := os.Stat(f.policy); err == nil {
		t.Fatal("the policy-rc.d is removed after a failed install too")
	}

	// a failure that left packages half configured
	f = newHFixture(t)
	f.apt.audit = "The following packages are only half configured:\n openssl  OpenSSL\n"
	_, j = f.runHelper()
	if j.Result.Status != patchjournal.StatusFailed || j.Result.Reason != ReasonDpkgInconsistent || !strings.Contains(j.Result.DpkgAudit, "half configured") {
		t.Fatalf("%+v", j.Result)
	}

	// apt installed the package but a different version than the one simulated
	f = newHFixture(t)
	f.h.Install = func(argv []string, env []string, out io.Writer) (int, error) {
		f.apt.installed["openssl"] = "3.5.1-2"
		return 0, nil
	}
	_, j = f.runHelper()
	if j.Result.Status != patchjournal.StatusFailed || j.Result.Items[0].Status != patchjournal.ItemFailed || j.Result.Items[0].After != "3.5.1-2" {
		t.Fatalf("%+v", j.Result)
	}

	// the install command could not run at all
	f = newHFixture(t)
	f.h.Install = func(argv []string, env []string, out io.Writer) (int, error) {
		return -1, fmt.Errorf("exec: not found")
	}
	_, j = f.runHelper()
	if j.Result.Status != patchjournal.StatusFailed || !strings.Contains(j.Result.OutputExcerpt, "could not be run") {
		t.Fatalf("%+v", j.Result)
	}
}

func TestHelperNothingToInstallIsASuccessWithoutRunningApt(t *testing.T) {
	f := newHFixture(t)
	f.apt.installed["openssl"] = "3.5.2-1"
	f.apt.installed["libssl3t64"] = "3.5.2-1"
	code, j := f.runHelper()
	if code != 0 || j.Result.Status != patchjournal.StatusSucceeded || j.Result.AppliedCount != 0 {
		t.Fatalf("%d %+v", code, j.Result)
	}
	if j.Result.Items[0].Status != patchjournal.ItemAlreadyCurrent {
		t.Fatalf("%+v", j.Result.Items)
	}
	if len(f.apt.called("apt-get(install)")) != 0 {
		t.Fatal("nothing to install, nothing installed")
	}
}

func TestHelperServiceRestartsAllowedAndForeignPolicy(t *testing.T) {
	f := newHFixture(t)
	f.args.ServiceRestarts = fleetsig.ServiceRestartsAllow
	f.h.Install = func(argv []string, env []string, out io.Writer) (int, error) {
		if _, err := os.Stat(f.policy); err == nil {
			t.Error("service_restarts=allow must not write a policy-rc.d")
		}
		return f.apt.install(argv, out)
	}
	_, j := f.runHelper()
	if j.Result.Status != patchjournal.StatusSucceeded || j.Result.ServiceRestartsEffective != "allow" {
		t.Fatalf("%+v", j.Result)
	}

	// the host already has a policy of its own: left alone, said so
	f = newHFixture(t)
	if err := os.WriteFile(f.policy, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, j = f.runHelper()
	if j.Result.Status != patchjournal.StatusSucceeded || j.Result.ServiceRestartsEffective != "as_configured" || j.Result.ServiceRestarts != "defer" {
		t.Fatalf("%+v", j.Result)
	}
	b, _ := os.ReadFile(f.policy)
	if string(b) != "#!/bin/sh\nexit 0\n" {
		t.Fatalf("a foreign policy-rc.d must not be touched: %q", b)
	}
}

func TestHelperOverrunIsDetectedAndNothingIsSignalled(t *testing.T) {
	f := newHFixture(t)
	f.args.MaxRunS = 300
	release := make(chan struct{})
	f.h.Install = func(argv []string, env []string, out io.Writer) (int, error) {
		f.advance(3 * time.Hour) // the install runs past max_run_s and past the window
		<-release
		return f.apt.install(argv, out)
	}
	done := make(chan struct{})
	var code int
	var j *patchjournal.Journal
	go func() { code, j = f.runHelper(); close(done) }()
	// while the install is still running, the journal says overrun
	deadline := time.Now().Add(5 * time.Second)
	sawOverrun := false
	for time.Now().Before(deadline) && !sawOverrun {
		if cur, err := f.dir.ReadJournal(testCID); err == nil && cur.Progress.Overrun {
			sawOverrun = true
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !sawOverrun {
		t.Fatal("the progress must carry overrun while the install runs past max_run_s")
	}
	close(release)
	<-done
	if code != 0 || j.Result.Status != patchjournal.StatusSucceeded || !j.Result.OverranMaxRun || !j.Result.FinishedAfterWindow {
		t.Fatalf("%d %+v", code, j.Result)
	}
}

func TestHelperValidatesItsInput(t *testing.T) {
	// spec older than 300 s
	f := newHFixture(t)
	f.args.WindowStart = f.clock().Unix() - 60
	argsJSON, _ := json.Marshal(f.args)
	old := f.clock().Add(-10 * time.Minute).UTC().Format(time.RFC3339)
	now := f.clock().UTC().Format(time.RFC3339)
	_ = f.dir.WriteJournal(&patchjournal.Journal{V: 1, CID: testCID, Kind: "apply", CreatedAt: now, UpdatedAt: now, ResultSeq: 1})
	_ = f.dir.WriteSpec(&patchjournal.Spec{V: 1, CID: testCID, Args: argsJSON, CreatedAt: old, Window: patchjournal.WindowBounds{Start: f.args.WindowStart, End: f.args.WindowEnd}})
	if code := f.h.Main(filepath.Join(f.dir.Path(), testCID+".spec.json")); code == 0 {
		t.Fatal("an old spec must be refused")
	}
	if len(f.apt.calls) != 0 {
		t.Fatalf("nothing may run: %v", f.apt.calls)
	}

	// not root, when root is required
	f = newHFixture(t)
	f.h.RequireRoot = true
	if os.Geteuid() != 0 {
		if code := f.h.Main(filepath.Join(f.dir.Path(), testCID+".spec.json")); code == 0 {
			t.Fatal("must refuse to run unprivileged")
		}
	}

	// paths that are not the spec of the patch directory
	f = newHFixture(t)
	for _, p := range []string{"relative.spec.json", filepath.Join(f.dir.Path(), "..", "patch", testCID+".spec.json"), filepath.Join(t.TempDir(), testCID+".spec.json"), filepath.Join(f.dir.Path(), "evil.json"), ""} {
		if code := f.h.Main(p); code == 0 {
			t.Errorf("%q must be refused", p)
		}
	}

	// args that fail the strict decoder: a final refused spec_invalid, no apt
	f = newHFixture(t)
	bad := `{"pkg_mgr":"apt","items":[{"name":"openssl;rm","arch":"","min_version":"1","pin_version":""}]}`
	_ = f.dir.WriteJournal(&patchjournal.Journal{V: 1, CID: testCID, Kind: "apply", CreatedAt: now, UpdatedAt: now, ResultSeq: 1})
	_ = f.dir.WriteSpec(&patchjournal.Spec{V: 1, CID: testCID, Args: json.RawMessage(bad), CreatedAt: now})
	if code := f.h.Main(filepath.Join(f.dir.Path(), testCID+".spec.json")); code != 0 {
		t.Fatalf("code %d", code)
	}
	j, _ := f.dir.ReadJournal(testCID)
	if !j.Final || j.Result.Reason != ReasonSpecInvalid || j.Result.Status != patchjournal.StatusRefused {
		t.Fatalf("%+v", j)
	}
	if len(f.apt.calls) != 0 {
		t.Fatal("nothing may run for invalid args")
	}
}

func TestHelperNeverOverwritesAFinalTheAgentWrote(t *testing.T) {
	f := newHFixture(t)
	f.h.Install = func(argv []string, env []string, out io.Writer) (int, error) {
		// The agent (wrongly) proved us dead and wrote interrupted while we are still working.
		j, _ := f.dir.ReadJournal(testCID)
		j.Final, j.ResultSeq = true, j.ResultSeq+1
		j.Result = &patchjournal.ApplyResult{Status: patchjournal.StatusInterrupted, Reason: "helper_exited"}
		if err := f.dir.WriteJournal(j); err != nil {
			t.Errorf("test setup: %v", err)
		}
		if cur, err := f.dir.ReadJournal(testCID); err != nil || !cur.Final {
			t.Errorf("test setup: final not readable: %v %+v", err, cur)
		}
		return f.apt.install(argv, out)
	}
	// No periodic progress write runs during this test: the check-then-write of a progress
	// record is not atomic, which is acceptable because the agent only writes a final after
	// it has proved the helper dead (the single-writer rule of the journal).
	f.h.ProgressTick = time.Hour
	_, j := f.runHelper()
	if j.Result.Status != patchjournal.StatusInterrupted {
		t.Fatalf("a final is terminal: %+v", j.Result)
	}
}

func TestTailBufferKeepsTheEndAndSanitises(t *testing.T) {
	tb := newTail(100)
	for i := 0; i < 50; i++ {
		fmt.Fprintf(tb, "line %02d of the apt output\n", i)
	}
	ex, truncated := tb.Excerpt()
	if !truncated || len(ex) > 100 || !strings.HasSuffix(ex, "line 49 of the apt output\n") {
		t.Fatalf("%q %v", ex, truncated)
	}
	tb = newTail(1000)
	_, _ = tb.Write([]byte("Setting up a ...\nSetting up b ...\nSetting u"))
	_, _ = tb.Write([]byte("p c ...\nnoise\x1b[0m\rprogress\x00\xff end"))
	if tb.Setups() != 3 {
		t.Fatalf("setups = %d", tb.Setups())
	}
	ex, truncated = tb.Excerpt()
	if truncated || strings.ContainsAny(ex, "\x1b\x00\r") || !strings.Contains(ex, "progress") {
		t.Fatalf("%q", ex)
	}
}

// ---- review round: install bound to the transaction, window, signals, policy, overrun ------

func thirdSim(args []string) bool {
	return strings.Contains(strings.Join(args, " "), "APT::Get::Remove=false")
}

// A foreign-architecture line is named name:arch=version and its automatic mark is put back
// under the name apt-mark uses for it; a dependency that was automatic goes back too.
func TestHelperNamesForeignArchitectureLinesAndRestoresTheirMarks(t *testing.T) {
	f := newHFixture(t)
	f.apt.auto["libssl3t64:i386"] = true
	f.apt.aptSimOut = func(args []string) (Out, bool) {
		return Out{Stdout: "Inst openssl [3.5.1-1] (3.5.2-1 Debian-Security:13/stable-security [amd64])\n" +
			"Inst libssl3t64:i386 [3.5.1-1] (3.5.2-1 Debian-Security:13/stable-security [i386])\n"}, true
	}
	f.args.AllowDeps = []string{"libssl3t64"}
	f.h.Install = func(argv []string, env []string, out io.Writer) (int, error) {
		f.apt.installed["openssl"] = "3.5.2-1"
		delete(f.apt.auto, "libssl3t64:i386") // apt marks every named package manual
		f.apt.calls = append(f.apt.calls, Cmd{Name: "apt-get(install)", Args: argv})
		return 0, nil
	}
	code, j := f.runHelper()
	if code != 0 || j.Result.Status != patchjournal.StatusSucceeded {
		t.Fatalf("%d %+v", code, j.Result)
	}
	inst := f.apt.called("apt-get(install)")
	if len(inst) != 1 || !strings.HasSuffix(strings.Join(inst[0].Args, " "), "install -- openssl=3.5.2-1 libssl3t64:i386=3.5.2-1") {
		t.Fatalf("%+v", inst)
	}
	if !f.apt.auto["libssl3t64:i386"] {
		t.Fatal("the automatic mark of the foreign-architecture dependency was not restored")
	}
}

// The real install is bound to the simulated transaction: no removal is allowed to apt.
func TestHelperInstallForbidsRemovalsAndNamesEveryLine(t *testing.T) {
	f := newHFixture(t)
	code, j := f.runHelper()
	if code != 0 || j.Result.Status != patchjournal.StatusSucceeded {
		t.Fatal(j.Result)
	}
	argv := strings.Join(f.apt.called("apt-get(install)")[0].Args, " ")
	for _, want := range []string{"-o APT::Get::Remove=false", "openssl=3.5.2-1", "libssl3t64=3.5.2-1"} {
		if !strings.Contains(argv, want) {
			t.Errorf("install argv lacks %q: %s", want, argv)
		}
	}
	for _, bad := range []string{"-f ", "--allow-downgrades", "--allow-remove-essential", "--force-yes", "dist-upgrade", "autoremove", "--allow-change-held"} {
		if strings.Contains(argv, bad) {
			t.Errorf("install argv has %q: %s", bad, argv)
		}
	}
}

// A repository (or the installed set) that moved after the approval is caught right before
// the install, with nothing changed.
func TestHelperRefusesWhenTheTransactionChangedBeforeTheInstall(t *testing.T) {
	f := newHFixture(t)
	f.apt.aptSimOut = func(args []string) (Out, bool) {
		if thirdSim(args) {
			return Out{Stdout: "Inst openssl [3.5.1-1] (3.5.2-1 Debian-Security:13/stable-security [amd64])\n" +
				"Inst libssl3t64 [3.5.1-1] (3.5.3-1 Debian-Security:13/stable-security [amd64])\n"}, true
		}
		return Out{}, false
	}
	code, j := f.runHelper()
	if code != 0 || j.Result.Status != patchjournal.StatusRefused || j.Result.Reason != ReasonTransactionChanged {
		t.Fatalf("%d %+v", code, j.Result)
	}
	if len(f.apt.called("apt-get(install)")) != 0 || f.apt.installed["openssl"] != "3.5.1-1" {
		t.Fatal("nothing may be installed")
	}
	if _, err := os.Stat(f.policy); err == nil {
		t.Fatal("no policy-rc.d after a refusal")
	}
}

// Anything that changed outside the simulated transaction fails the apply, with the names.
func TestHelperFailsWhenTheInstallChangedSomethingOutsideTheTransaction(t *testing.T) {
	f := newHFixture(t)
	f.h.Install = func(argv []string, env []string, out io.Writer) (int, error) {
		code, err := f.apt.install(argv, out)
		f.apt.mu.Lock()
		f.apt.installed["curl"] = "8.0-2" // not part of the transaction
		f.apt.installed["brandnew"] = "1.0"
		f.apt.mu.Unlock()
		return code, err
	}
	_, j := f.runHelper()
	if j.Result.Status != patchjournal.StatusFailed || j.Result.Reason != ReasonTransactionExceeded {
		t.Fatalf("%+v", j.Result)
	}
	if !strings.Contains(j.Result.OutputExcerpt, "curl|amd64") || !strings.Contains(j.Result.OutputExcerpt, "brandnew|amd64") {
		t.Fatalf("the excerpt names the packages: %q", j.Result.OutputExcerpt)
	}
	// the transaction itself is reported as it happened
	if j.Result.Items[0].Status != patchjournal.ItemInstalled {
		t.Fatalf("%+v", j.Result.Items)
	}
}

// The window is checked again right before the install.
func TestHelperChecksTheWindowAgainRightBeforeTheInstall(t *testing.T) {
	f := newHFixture(t)
	f.apt.aptSimOut = func(args []string) (Out, bool) {
		if thirdSim(args) {
			f.advance(3 * time.Hour) // the update and the simulations took until after the window
		}
		return Out{}, false
	}
	code, j := f.runHelper()
	if code != 0 || j.Result.Status != patchjournal.StatusRefused || j.Result.Reason != "outside_window" {
		t.Fatalf("%d %+v", code, j.Result)
	}
	if len(f.apt.called("apt-get(install)")) != 0 || f.apt.installed["openssl"] != "3.5.1-1" {
		t.Fatal("nothing may be installed")
	}

	// and remaining < min_remaining is window_too_short
	f = newHFixture(t)
	f.args.WindowStart, f.args.WindowEnd, f.args.MinRemainingS = f.clock().Unix()-3000, f.clock().Unix()+900, 600
	f.apt.aptSimOut = func(args []string) (Out, bool) {
		if thirdSim(args) {
			f.advance(10 * time.Minute)
		}
		return Out{}, false
	}
	_, j = f.runHelper()
	if j.Result.Status != patchjournal.StatusRefused || j.Result.Reason != "window_too_short" {
		t.Fatalf("%+v", j.Result)
	}
}

// A stop signal before the install began ends the run without installing; one during the
// install is noted, the transaction finished, the result written.
func TestHelperHonoursAStopSignalOnlyBeforeTheInstall(t *testing.T) {
	f := newHFixture(t)
	f.apt.aptSimOut = func(args []string) (Out, bool) {
		if thirdSim(args) {
			_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
			time.Sleep(300 * time.Millisecond)
		}
		return Out{}, false
	}
	code, j := f.runHelper()
	if code != 0 || j.Result.Status != patchjournal.StatusRefused || j.Result.Reason != ReasonStopped {
		t.Fatalf("%d %+v", code, j.Result)
	}
	if len(f.apt.called("apt-get(install)")) != 0 {
		t.Fatal("nothing may be installed after a stop request")
	}

	f = newHFixture(t)
	f.h.Install = func(argv []string, env []string, out io.Writer) (int, error) {
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		time.Sleep(300 * time.Millisecond)
		return f.apt.install(argv, out)
	}
	code, j = f.runHelper()
	if code != 0 || j.Result.Status != patchjournal.StatusSucceeded {
		t.Fatalf("%d %+v", code, j.Result)
	}
	if !strings.Contains(j.Result.OutputExcerpt, "SIGTERM was received during the install") {
		t.Fatalf("the signal is recorded: %q", j.Result.OutputExcerpt)
	}
}

// The deferral of service restarts ends when apt is done, before dpkg --audit and the restart
// detection.
func TestHelperRemovesThePolicyBeforeTheVerification(t *testing.T) {
	f := newHFixture(t)
	auditSaw, detectSaw := false, false
	f.apt.onAudit = func() {
		if _, err := os.Stat(f.policy); err == nil {
			auditSaw = true
		}
	}
	f.h.Detector.Query = func(context.Context) (string, error) {
		if _, err := os.Stat(f.policy); err == nil {
			detectSaw = true
		}
		return "linux-image-6.12.57+deb13-amd64\tii \n", nil
	}
	_, j := f.runHelper()
	if j.Result.Status != patchjournal.StatusSucceeded {
		t.Fatalf("%+v", j.Result)
	}
	if auditSaw || detectSaw {
		t.Fatalf("policy-rc.d still existed during the verification (audit %v, restart detection %v)", auditSaw, detectSaw)
	}
}

// Past max_run_s the overrun progress is written at once, then at most every 60 s.
func TestHelperWritesTheOverrunProgressOnceThenEverySixtySeconds(t *testing.T) {
	f := newHFixture(t)
	f.args.MaxRunS = 300
	release := make(chan struct{})
	f.h.Install = func(argv []string, env []string, out io.Writer) (int, error) {
		f.advance(10 * time.Minute)
		<-release
		return f.apt.install(argv, out)
	}
	done := make(chan struct{})
	go func() { f.runHelper(); close(done) }()
	seq := func() int {
		if cur, err := f.dir.ReadJournal(testCID); err == nil {
			return cur.ResultSeq
		}
		return 0
	}
	waitOverrun := func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if cur, err := f.dir.ReadJournal(testCID); err == nil && cur.Progress.Overrun {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("no overrun progress")
	}
	waitOverrun()
	first := seq()
	time.Sleep(400 * time.Millisecond) // ~80 ticks of 5 ms with the clock standing still
	if got := seq(); got != first {
		t.Fatalf("the overrun progress was written again within 60 s: seq %d -> %d", first, got)
	}
	f.advance(61 * time.Second)
	deadline := time.Now().Add(5 * time.Second)
	for seq() == first && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if seq() == first {
		t.Fatal("after 60 s the overrun progress must be written again")
	}
	close(release)
	<-done
}

// What the helper writes is what the backend accepts: every refusal and the success, run
// through the contract of the ingest.
func TestHelperResultsKeepTheWireContract(t *testing.T) {
	check := func(t *testing.T, j *patchjournal.Journal) {
		t.Helper()
		var body map[string]any
		b, _ := json.Marshal(j.Result)
		_ = json.Unmarshal(b, &body)
		body["type"], body["agent_id"], body["cid"], body["result_seq"], body["final"], body["post_scan"] = "patch_apply_result", "a", testCID, j.ResultSeq, true, "skipped"
		msg, _ := json.Marshal(body)
		if probs := wirecontract.Validate(msg, wirecontract.Options{ItemNames: []string{"openssl"}, AllowDeps: []string{"libssl3t64"}}); len(probs) > 0 {
			t.Fatalf("%s\n%s", wirecontract.Describe(probs), msg)
		}
	}
	t.Run("succeeded", func(t *testing.T) {
		f := newHFixture(t)
		_, j := f.runHelper()
		check(t, j)
	})
	cases := map[string]func(f *hFixture){
		"outside_window":    func(f *hFixture) { f.args.WindowStart, f.args.WindowEnd = f.clock().Unix()-7300, f.clock().Unix()-100 },
		"apt_update_failed": func(f *hFixture) { f.apt.updateOK = false },
		"another_apply":     func(f *hFixture) { _, _ = f.dir.TryLock() },
		"transaction_grew":  func(f *hFixture) { f.args.AllowDeps = []string{} },
		"transaction_changed": func(f *hFixture) {
			f.apt.aptSimOut = func(a []string) (Out, bool) {
				return Out{Stdout: "Inst openssl [3.5.1-1] (3.5.9-1 X:1/x-security [amd64])\n"}, thirdSim(a)
			}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			f := newHFixture(t)
			setup(f)
			_, j := f.runHelper()
			if j.Result.Status != patchjournal.StatusRefused {
				t.Fatalf("%+v", j.Result)
			}
			check(t, j)
		})
	}
}

func TestSanitizeOriginFitsWhatTheBackendStores(t *testing.T) {
	for in, want := range map[string]string{
		"Debian-Security:13/stable-security": "Debian-Security:13/stable-security",
		"Dëbian:13/x":                        "D__bian:13/x",
		"a'b\"c;d":                           "a_b_c_d",
	} {
		if got := SanitizeOrigin(in); got != want {
			t.Errorf("SanitizeOrigin(%q) = %q, want %q", in, got, want)
		}
	}
	if got := SanitizeOrigin(strings.Repeat("a", 400)); len(got) != 255 {
		t.Fatalf("len %d", len(got))
	}
}

// A package that was triggers-pending before the install and is installed after it (apt runs
// `dpkg --configure --pending`) is the same package at the same version, not a change.
func TestHelperIsNotFooledByAPackageWhoseTriggersWerePending(t *testing.T) {
	f := newHFixture(t)
	f.apt.status = map[string]string{"curl": "install ok triggers-pending"}
	f.h.Install = func(argv []string, env []string, out io.Writer) (int, error) {
		code, err := f.apt.install(argv, out)
		f.apt.mu.Lock()
		delete(f.apt.status, "curl") // apt ran the pending triggers
		f.apt.mu.Unlock()
		return code, err
	}
	_, j := f.runHelper()
	if j.Result.Status != patchjournal.StatusSucceeded || j.Result.Reason != "" {
		t.Fatalf("a clean apply was reported as %s/%s: %q", j.Result.Status, j.Result.Reason, j.Result.OutputExcerpt)
	}
}

// An upgrade that changes the architecture of a package of the transaction (amd64 to all) is
// part of the transaction.
func TestHelperAllowsAnArchitectureChangeOfATransactionPackage(t *testing.T) {
	f := newHFixture(t)
	f.h.Install = func(argv []string, env []string, out io.Writer) (int, error) {
		code, err := f.apt.install(argv, out)
		f.apt.mu.Lock()
		f.apt.arch = map[string]string{"libssl3t64": "all"}
		f.apt.mu.Unlock()
		return code, err
	}
	_, j := f.runHelper()
	if j.Result.Status != patchjournal.StatusSucceeded {
		t.Fatalf("%+v", j.Result)
	}
}

// The patch lock is shared with the scan and the preview: an apply that merely coincides with
// one waits for it (bounded), and refuses with the accurate reason only after the wait.
func TestHelperWaitsForThePatchLockBeforeItRefuses(t *testing.T) {
	// released after 3 polls: the apply goes through
	f := newHFixture(t)
	release, err := f.dir.TryLock()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	polls := 0
	f.h.LockWait = 150 * time.Second
	f.h.Sleep = func(d time.Duration) {
		polls++
		f.advance(d)
		if polls == 3 {
			release()
		}
	}
	code, j := f.runHelper()
	if code != 0 || j.Result.Status != patchjournal.StatusSucceeded || polls != 3 {
		t.Fatalf("polls %d: %d %+v", polls, code, j.Result)
	}

	// never released: refused another_apply_running, but only after the whole wait
	f = newHFixture(t)
	release2, _ := f.dir.TryLock()
	defer release2()
	start := f.clock()
	f.h.LockWait = 150 * time.Second
	f.h.Sleep = func(d time.Duration) { f.advance(d) }
	_, j = f.runHelper()
	if j.Result.Status != patchjournal.StatusRefused || j.Result.Reason != ReasonAnotherApply {
		t.Fatalf("%+v", j.Result)
	}
	if waited := f.clock().Sub(start); waited < 150*time.Second {
		t.Fatalf("refused after %s, before the wait was over", waited)
	}
	if len(f.apt.called("apt-get")) != 0 {
		t.Fatal("nothing may run without the lock")
	}

	// the signed window closes while waiting: the window reason, not another_apply_running
	f = newHFixture(t)
	release3, _ := f.dir.TryLock()
	defer release3()
	f.args.WindowStart, f.args.WindowEnd, f.args.MinRemainingS = f.clock().Unix()-3000, f.clock().Unix()+700, 600
	f.h.LockWait = 150 * time.Second
	f.h.Sleep = func(d time.Duration) { f.advance(d * 20) }
	_, j = f.runHelper()
	if j.Result.Status != patchjournal.StatusRefused || j.Result.Reason != "window_too_short" {
		t.Fatalf("%+v", j.Result)
	}

	// a stop request while waiting
	f = newHFixture(t)
	release4, _ := f.dir.TryLock()
	defer release4()
	f.h.LockWait = 150 * time.Second
	f.h.Sleep = func(d time.Duration) {
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		time.Sleep(300 * time.Millisecond)
		f.advance(d)
	}
	_, j = f.runHelper()
	if j.Result.Status != patchjournal.StatusRefused || j.Result.Reason != ReasonStopped {
		t.Fatalf("%+v", j.Result)
	}
}

// The result never carries more than the backend keeps.
func TestHelperAndPreviewCutListsToTheBackendCaps(t *testing.T) {
	names := make([]string, 450)
	for i := range names {
		names[i] = "pkg" + strconv.Itoa(i)
	}
	if got := capNames(names); len(got) != 400 {
		t.Fatalf("len %d", len(got))
	}
}
