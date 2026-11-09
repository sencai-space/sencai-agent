package patchv2

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/wirecontract"
)

// fakeRunner answers commands from a table keyed by the tool name; the handler may inspect
// the arguments. Every command is recorded.
type fakeRunner struct {
	mu     sync.Mutex
	calls  []Cmd
	handle func(c Cmd) (Out, error)
}

func (f *fakeRunner) Run(_ context.Context, c Cmd) (Out, error) {
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.mu.Unlock()
	return f.handle(c)
}

func (f *fakeRunner) callsOf(name string) []Cmd {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Cmd
	for _, c := range f.calls {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

// debianHost answers like the Debian 13 container the fixtures came from: apt, libapt-pkg7.0
// and tzdata are installed at their old versions, bash too, and simOutput is what `apt-get -s`
// prints.
func debianHost(t *testing.T, simOutput string, simExit int, hold ...string) *fakeRunner {
	t.Helper()
	installed := map[string]string{"apt": "3.0.3", "libapt-pkg7.0": "3.0.3", "tzdata": "2026e-0+deb13u1", "bash": "5.2.37-2+b10", "openssl": "3.5.1-1"}
	return &fakeRunner{handle: func(c Cmd) (Out, error) {
		switch c.Name {
		case "dpkg":
			return Out{Stdout: "amd64\n"}, nil
		case "dpkg-query":
			if len(c.Args) > 0 && strings.Contains(strings.Join(c.Args, " "), "Installed-Size") {
				return Out{Stdout: "apt\tamd64\t4000\nlibapt-pkg7.0\tamd64\t2900\ntzdata\tall\t3200\n"}, nil
			}
			var b strings.Builder
			for _, n := range c.Args {
				if v, ok := installed[n]; ok {
					arch := "amd64"
					if n == "tzdata" {
						arch = "all"
					}
					b.WriteString(n + "\t" + arch + "\tinstall ok installed\t" + v + "\n")
				}
			}
			code := 0
			if len(strings.Fields(b.String())) < len(c.Args)-4 {
				code = 1
			}
			return Out{Stdout: b.String(), ExitCode: code}, nil
		case "apt-mark":
			return Out{Stdout: strings.Join(hold, "\n") + "\n"}, nil
		case "apt-get":
			return Out{Stdout: simOutput, ExitCode: simExit}, nil
		case "apt-cache":
			return Out{Stdout: fixtureString(t, "aptcache_show.txt")}, nil
		}
		return Out{}, errors.New("unexpected command " + c.Name)
	}}
}

func fixtureString(t *testing.T, name string) string { t.Helper(); return fixture(t, name) }

func itm(name, min string) fleetsig.PatchItem { return fleetsig.PatchItem{Name: name, MinVersion: min} }

func eval(t *testing.T, f *fakeRunner, in Input) *Verdict {
	t.Helper()
	d := &Driver{Run: f}
	v, err := d.Evaluate(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

var upgradeItems = []fleetsig.PatchItem{itm("apt", "3.0.4"), itm("libapt-pkg7.0", "3.0.4"), itm("tzdata", "2026f-0+deb13u1")}

func TestEvaluateAcceptsTheCapturedDebianUpgrade(t *testing.T) {
	f := debianHost(t, fixture(t, "debian13_upgrade.txt"), 0)
	v := eval(t, f, Input{Items: upgradeItems, Origin: fleetsig.OriginAny})
	if !v.OK() || v.Refusal != "" {
		t.Fatalf("%+v", v)
	}
	if v.Upgrades != 3 || v.Installs != 0 || v.Removals != 0 || len(v.Deps) != 0 {
		t.Fatalf("counts: %+v", v)
	}
	apt := v.Items[0]
	if apt.Before != "3.0.3" || apt.Candidate != "3.0.4" || !apt.Security || apt.Origin != "Debian-Security:13/stable-security" || apt.Status != ItemOK {
		t.Fatalf("%+v", apt)
	}
	if tz := v.Items[2]; tz.Security || tz.Arch != "all" {
		t.Fatalf("%+v", tz)
	}
	if v.TxnHash == "" || len(v.TxnHash) != 64 {
		t.Fatalf("hash %q", v.TxnHash)
	}
	if v.DownloadBytes != 2_750_000 || v.InstallDeltaBytes != (3000+4500+3300-2900-4000-3200)*1024 {
		t.Fatalf("sizes: download=%d delta=%d", v.DownloadBytes, v.InstallDeltaBytes)
	}
	if v.EstimatedSeconds != 60+3*3+0 {
		t.Fatalf("estimated = %d", v.EstimatedSeconds)
	}
}

func TestEvaluateBuildsASafeAptArgv(t *testing.T) {
	f := debianHost(t, fixture(t, "debian13_upgrade.txt"), 0)
	items := []fleetsig.PatchItem{{Name: "apt", Arch: "amd64", MinVersion: "3.0.4", PinVersion: "3.0.4"}, itm("tzdata", "1")}
	eval(t, f, Input{Items: items, Origin: fleetsig.OriginAny})
	got := f.callsOf("apt-get")
	if len(got) != 1 {
		t.Fatalf("%d apt-get calls", len(got))
	}
	args := got[0].Args
	joined := strings.Join(args, " ")
	if !strings.HasPrefix(joined, "-s -y --only-upgrade --no-install-recommends --allow-change-held-packages install -- apt:amd64=3.0.4 tzdata") {
		t.Fatalf("argv = %q", joined)
	}
	for _, bad := range []string{"-f", "--allow-downgrades", "--allow-remove-essential", "--force-yes", "dist-upgrade", "full-upgrade", "autoremove", "remove", "sh", "-c"} {
		for _, a := range args {
			if a == bad {
				t.Fatalf("forbidden argument %q in %q", bad, joined)
			}
		}
	}
	// the simulation is the only apt-get run here, and none of the commands used a shell
	for _, c := range f.calls {
		if c.Name == "sh" || c.Name == "bash" {
			t.Fatal("a shell was used")
		}
	}
}

func TestEvaluateOriginSecurityOnly(t *testing.T) {
	f := debianHost(t, fixture(t, "debian13_upgrade.txt"), 0)
	v := eval(t, f, Input{Items: upgradeItems, Origin: fleetsig.OriginSecurityOnly})
	if v.OK() || v.Refusal != ReasonOrigin {
		t.Fatalf("tzdata comes from stable-updates: %+v", v)
	}
	if v.Items[0].Status != ItemOK || v.Items[2].Status != ItemOriginNotSecurity || v.Items[2].Reason != ReasonOrigin {
		t.Fatalf("%+v", v.Items)
	}
}

func TestEvaluateVersionBelowMinimum(t *testing.T) {
	f := debianHost(t, fixture(t, "debian13_upgrade.txt"), 0)
	v := eval(t, f, Input{Items: []fleetsig.PatchItem{itm("apt", "3.0.5")}, Origin: fleetsig.OriginAny})
	if v.Refusal != ReasonBelowMinimum || v.Items[0].Status != ItemBelowMinimum {
		t.Fatalf("%+v", v)
	}
}

func TestEvaluateAlreadyCurrent(t *testing.T) {
	f := debianHost(t, fixture(t, "debian13_current.txt"), 0)
	v := eval(t, f, Input{Items: []fleetsig.PatchItem{itm("bash", "5.2.37-2")}, Origin: fleetsig.OriginSecurityOnly})
	if !v.OK() || v.Items[0].Pending || v.Items[0].Candidate != "5.2.37-2+b10" || v.Upgrades != 0 {
		t.Fatalf("an installed version at or above the minimum needs nothing: %+v", v)
	}
	v = eval(t, f, Input{Items: []fleetsig.PatchItem{itm("bash", "5.3")}, Origin: fleetsig.OriginAny})
	if v.Refusal != ReasonVersionMissing || v.Items[0].Status != ItemVersionUnavailable {
		t.Fatalf("no candidate reaches the minimum: %+v", v)
	}
}

func TestEvaluateNotInstalled(t *testing.T) {
	f := debianHost(t, fixture(t, "debian13_upgrade.txt"), 0)
	v := eval(t, f, Input{Items: []fleetsig.PatchItem{itm("apt", "3.0.4"), itm("nosuchpkg", "1")}, Origin: fleetsig.OriginAny})
	if v.Refusal != ReasonNotInstalled || v.Items[1].Status != ItemNotInstalled || v.Items[0].Status != ItemOK {
		t.Fatalf("%+v", v)
	}
	// apt is never asked about a package that is not installed
	for _, a := range f.callsOf("apt-get")[0].Args {
		if strings.HasPrefix(a, "nosuchpkg") {
			t.Fatalf("apt was asked about an uninstalled package: %v", f.callsOf("apt-get")[0].Args)
		}
	}
}

func TestEvaluateHeldPackages(t *testing.T) {
	f := debianHost(t, fixture(t, "debian13_held_allowed.txt"), 0, "apt")
	v := eval(t, f, Input{Items: upgradeItems, Origin: fleetsig.OriginAny})
	if v.Refusal != ReasonHeld || v.Items[0].Status != ItemHeld || len(v.Held) != 1 || v.Held[0] != "apt" {
		t.Fatalf("%+v", v)
	}
	// a held DEPENDENCY refuses too
	f = debianHost(t, fixture(t, "debian13_held_allowed.txt"), 0, "libapt-pkg7.0")
	v = eval(t, f, Input{Items: []fleetsig.PatchItem{itm("apt", "3.0.4")}, Origin: fleetsig.OriginAny, AllowDeps: []string{"libapt-pkg7.0", "tzdata"}, Applying: true})
	if v.Refusal != ReasonHeld {
		t.Fatalf("%+v", v)
	}
}

func TestEvaluateRemovalsRefuse(t *testing.T) {
	f := debianHost(t, fixture(t, "debian13_remove_ok.txt"), 0)
	v := eval(t, f, Input{Items: []fleetsig.PatchItem{itm("apt", "1")}, Origin: fleetsig.OriginAny})
	if v.Refusal != ReasonWouldRemove || v.Removals != 2 {
		t.Fatalf("%+v", v)
	}
	var found bool
	for _, d := range v.Deps {
		if d.Change == "remove" && d.Name == "nginx" {
			found = true
		}
	}
	if !found {
		t.Fatalf("removals are listed as deps with change remove: %+v", v.Deps)
	}
	// An essential-package removal that apt refused still counts.
	f = debianHost(t, fixture(t, "debian13_modifier.txt"), 100)
	v = eval(t, f, Input{Items: []fleetsig.PatchItem{itm("apt", "1")}, Origin: fleetsig.OriginAny})
	if v.Refusal != ReasonSimulationFailed && v.Refusal != ReasonWouldRemove {
		t.Fatalf("%+v", v)
	}
}

func TestEvaluateExcludedDependencyRefusesTheWholeRun(t *testing.T) {
	sim := "Inst libssl3t64 [3.5.1-1] (3.5.2-1 Debian-Security:13/stable-security [amd64])\n" +
		"Inst docker-test-shim [1.0] (1.1 Debian-Security:13/stable-security [amd64])\n" +
		"Inst linux-image-6.12.63+deb13-amd64 (6.12.63-1 Debian-Security:13/stable-security [amd64])\n"
	f := debianHost(t, sim, 0)
	f.handle = wrapInstalled(f.handle, map[string]string{"libssl3t64": "3.5.1-1"})
	v := eval(t, f, Input{Items: []fleetsig.PatchItem{itm("libssl3t64", "3.5.2-1")}, Origin: fleetsig.OriginAny})
	if v.Refusal != ReasonExcluded || len(v.ExcludedHits) != 2 || !v.KernelInTransaction {
		t.Fatalf("%+v", v)
	}
	if v.ExcludedHits[0] != "docker-test-shim" || v.ExcludedHits[1] != "linux-image-6.12.63+deb13-amd64" {
		t.Fatalf("%v", v.ExcludedHits)
	}
	// the signed exclude list only adds
	f2 := debianHost(t, fixture(t, "debian13_upgrade.txt"), 0)
	v = eval(t, f2, Input{Items: upgradeItems, Origin: fleetsig.OriginAny, Exclude: []string{"tz*"}})
	if v.Refusal != ReasonExcluded || v.Items[2].Status != ItemExcluded {
		t.Fatalf("%+v", v)
	}
}

// wrapInstalled makes extra packages known to dpkg-query.
func wrapInstalled(h func(Cmd) (Out, error), extra map[string]string) func(Cmd) (Out, error) {
	return func(c Cmd) (Out, error) {
		if c.Name == "dpkg-query" && !strings.Contains(strings.Join(c.Args, " "), "Installed-Size") {
			out, err := h(c)
			for _, n := range c.Args {
				if v, ok := extra[n]; ok {
					out.Stdout += n + "\tamd64\tinstall ok installed\t" + v + "\n"
				}
			}
			out.ExitCode = 0
			return out, err
		}
		return h(c)
	}
}

func TestEvaluateTransactionGrew(t *testing.T) {
	f := debianHost(t, fixture(t, "debian13_upgrade.txt"), 0)
	in := Input{Items: []fleetsig.PatchItem{itm("apt", "3.0.4")}, Origin: fleetsig.OriginAny, Applying: true}
	v := eval(t, f, in)
	if v.Refusal != ReasonTransactionGrew || len(v.Grew) != 2 || v.Grew[0] != "libapt-pkg7.0" || v.Grew[1] != "tzdata" {
		t.Fatalf("%+v", v)
	}
	in.AllowDeps = []string{"libapt-pkg7.0", "tzdata"}
	v = eval(t, f, in)
	if !v.OK() {
		t.Fatalf("allowed dependencies pass: %+v", v)
	}
	// the preview (not applying) lists the dependencies and does not refuse for them
	in = Input{Items: []fleetsig.PatchItem{itm("apt", "3.0.4")}, Origin: fleetsig.OriginAny}
	v = eval(t, f, in)
	if !v.OK() || len(v.Deps) != 2 || v.Deps[0].Change != "upgrade" {
		t.Fatalf("%+v", v)
	}
}

func TestEvaluateUnavailablePackagesAreReportedAndTheRestIsSimulated(t *testing.T) {
	calls := 0
	f := debianHost(t, "", 0)
	base := f.handle
	f.handle = func(c Cmd) (Out, error) {
		if c.Name == "apt-get" {
			calls++
			joined := strings.Join(c.Args, " ")
			if strings.Contains(joined, "apt=9.9") {
				return Out{Stderr: "E: Version '9.9' for 'apt' was not found\n", ExitCode: 100}, nil
			}
			return Out{Stdout: fixture(t, "debian13_upgrade.txt")}, nil
		}
		return base(c)
	}
	items := []fleetsig.PatchItem{{Name: "apt", MinVersion: "3.0.4", PinVersion: "9.9"}, itm("tzdata", "2026f-0+deb13u1")}
	v := eval(t, f, Input{Items: items, Origin: fleetsig.OriginAny})
	if calls != 2 {
		t.Fatalf("one failed simulation and one for the rest, got %d", calls)
	}
	if v.Items[0].Status != ItemVersionUnavailable || v.Items[1].Status != ItemOK || v.Refusal != ReasonVersionMissing {
		t.Fatalf("%+v", v)
	}
}

func TestEvaluateASimulationThatFailsForAnotherReasonRefuses(t *testing.T) {
	f := debianHost(t, "E: Unmet dependencies. Try 'apt --fix-broken install' with no packages (or specify a solution).\n", 100)
	v := eval(t, f, Input{Items: []fleetsig.PatchItem{itm("apt", "3.0.4")}, Origin: fleetsig.OriginAny})
	if v.Refusal != ReasonSimulationFailed || !strings.Contains(v.Detail, "Unmet dependencies") {
		t.Fatalf("%+v", v)
	}
	if v.Items[0].Status == ItemOK {
		t.Fatal("an item whose simulation failed is never ok")
	}
	// a line outside the grammar fails the simulation even when apt exits 0
	f = debianHost(t, "Inst evil;touch [1.0] (2.0 Debian:13/stable [amd64])\n", 0)
	v = eval(t, f, Input{Items: []fleetsig.PatchItem{itm("apt", "1")}, Origin: fleetsig.OriginAny})
	if v.Refusal != ReasonSimulationFailed {
		t.Fatalf("%+v", v)
	}
}

func TestEvaluateReportsToolsThatCannotRun(t *testing.T) {
	f := &fakeRunner{handle: func(Cmd) (Out, error) { return Out{}, errors.New("dpkg-query not found") }}
	d := &Driver{Run: f}
	if _, err := d.Evaluate(context.Background(), Input{Items: upgradeItems}); err == nil {
		t.Fatal("a missing tool is an error, not an empty transaction")
	}
}

func TestEvaluateMultiarchPicksTheRequestedArch(t *testing.T) {
	f := &fakeRunner{handle: func(c Cmd) (Out, error) {
		switch c.Name {
		case "dpkg":
			return Out{Stdout: "amd64\n"}, nil
		case "dpkg-query":
			return Out{Stdout: "libc6\tamd64\tinstall ok installed\t2.41-1\nlibc6\ti386\tinstall ok installed\t2.40-1\n"}, nil
		case "apt-mark":
			return Out{}, nil
		case "apt-get":
			return Out{Stdout: "Inst libc6:i386 [2.40-1] (2.41-2 Debian:13/stable [i386])\n"}, nil
		}
		return Out{ExitCode: 1}, nil // apt-cache: sizes unknown
	}}
	v := eval(t, f, Input{Items: []fleetsig.PatchItem{{Name: "libc6", Arch: "i386", MinVersion: "2.41-2"}}, Origin: fleetsig.OriginAny})
	if !v.OK() || v.Items[0].Before != "2.40-1" || v.Items[0].Candidate != "2.41-2" || v.Items[0].Arch != "i386" {
		t.Fatalf("%+v", v)
	}
	if v.DownloadBytes != 0 || v.InstallDeltaBytes != 0 {
		t.Fatalf("unknown sizes are 0, not invented: %+v", v)
	}
}

func TestPreviewShape(t *testing.T) {
	f := debianHost(t, fixture(t, "debian13_upgrade.txt"), 0)
	d := &Driver{Run: f}
	now := func() time.Time { return time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC) }
	res := d.Preview(context.Background(), fleetsig.PatchPreviewArgs{PkgMgr: "apt", Items: upgradeItems, Origin: fleetsig.OriginAny, Refresh: true}, now)
	if res.Status != StatusCompleted || res.Reason != "" || !res.Refreshed || res.GeneratedAt != "2026-11-09T12:00:00Z" || res.PkgMgr != "apt" {
		t.Fatalf("%+v", res)
	}
	// the refresh ran before the simulation, as `apt-get update -qq` and nothing else
	var sawUpdate bool
	for _, c := range f.callsOf("apt-get") {
		if len(c.Args) == 2 && c.Args[0] == "update" && c.Args[1] == "-qq" {
			sawUpdate = true
		}
	}
	if !sawUpdate {
		t.Fatalf("calls: %+v", f.calls)
	}
	b, _ := json.Marshal(res)
	for _, key := range []string{`"status"`, `"reason"`, `"pkg_mgr"`, `"generated_at"`, `"refreshed"`, `"items"`, `"deps"`, `"installs"`, `"upgrades"`, `"removals"`, `"held"`, `"download_bytes"`, `"install_delta_bytes"`, `"estimated_seconds"`, `"kernel_in_transaction"`, `"excluded_hits"`, `"txn_hash"`} {
		if !strings.Contains(string(b), key) {
			t.Errorf("missing %s in %s", key, b)
		}
	}
	if strings.Contains(string(b), "null") {
		t.Fatalf("no null in the wire message: %s", b)
	}

	// refresh failure
	f2 := debianHost(t, "", 0)
	base := f2.handle
	f2.handle = func(c Cmd) (Out, error) {
		if c.Name == "apt-get" && len(c.Args) > 0 && c.Args[0] == "update" {
			return Out{ExitCode: 100, Stderr: "E: Failed to fetch"}, nil
		}
		return base(c)
	}
	res = (&Driver{Run: f2}).Preview(context.Background(), fleetsig.PatchPreviewArgs{PkgMgr: "apt", Items: upgradeItems, Origin: fleetsig.OriginAny, Refresh: true}, now)
	if res.Status != StatusFailed || res.Reason != ReasonUpdateFailed || res.Refreshed {
		t.Fatalf("%+v", res)
	}
	// refused preview carries the verdict reason and still lists items
	res = d.Preview(context.Background(), fleetsig.PatchPreviewArgs{PkgMgr: "apt", Items: upgradeItems, Origin: fleetsig.OriginSecurityOnly}, now)
	if res.Status != StatusRefused || res.Reason != ReasonOrigin || len(res.Items) != 3 || res.Refreshed {
		t.Fatalf("%+v", res)
	}
}

func TestPreviewRefusesATransactionTooBigToApprove(t *testing.T) {
	var sim strings.Builder
	sim.WriteString("Inst apt [3.0.3] (3.0.4 Debian-Security:13/stable-security [amd64])\n")
	for i := 0; i < 401; i++ {
		sim.WriteString("Inst dep" + strconv.Itoa(i) + " [1.0] (1.1 Debian-Security:13/stable-security [amd64])\n")
	}
	f := debianHost(t, sim.String(), 0)
	res := (&Driver{Run: f}).Preview(context.Background(), fleetsig.PatchPreviewArgs{PkgMgr: "apt", Items: []fleetsig.PatchItem{itm("apt", "3.0.4")}, Origin: fleetsig.OriginAny}, time.Now)
	if res.Status != StatusRefused || res.Reason != ReasonTransactionGrew || len(res.Deps) != 400 {
		t.Fatalf("%s %s deps=%d", res.Status, res.Reason, len(res.Deps))
	}
}

// A held DEPENDENCY, with no "held packages will be changed" block in apt's output and the
// item itself free, refuses on its own: only the closing check of decide() catches it.
func TestEvaluateRefusesAHeldDependencyThatAptPrintsNoBlockFor(t *testing.T) {
	sim := "Inst apt [3.0.3] (3.0.4 Debian-Security:13/stable-security [amd64])\n" +
		"Inst libapt-pkg7.0 [3.0.3] (3.0.4 Debian-Security:13/stable-security [amd64])\n"
	f := debianHost(t, sim, 0, "libapt-pkg7.0")
	v := eval(t, f, Input{Items: []fleetsig.PatchItem{itm("apt", "3.0.4")}, Origin: fleetsig.OriginAny, AllowDeps: []string{"libapt-pkg7.0"}, Applying: true})
	if v.Items[0].Status != ItemOK {
		t.Fatalf("the item itself is free: %+v", v.Items[0])
	}
	if v.Refusal != ReasonHeld || len(v.Held) != 1 || v.Held[0] != "libapt-pkg7.0" {
		t.Fatalf("a held dependency must refuse: %+v", v)
	}
}

// The "will be REMOVED" block alone, with no Remv line (apt prints it when it then refuses the
// removal), still counts as a removal.
func TestEvaluateCountsARemovedBlockWithoutRemvLines(t *testing.T) {
	sim := "The following packages will be REMOVED:\n  nginx\n" +
		"Inst apt [3.0.3] (3.0.4 Debian-Security:13/stable-security [amd64])\n"
	f := debianHost(t, sim, 0)
	v := eval(t, f, Input{Items: []fleetsig.PatchItem{itm("apt", "3.0.4")}, Origin: fleetsig.OriginAny})
	if v.Removals != 1 || v.Refusal != ReasonWouldRemove {
		t.Fatalf("%+v", v)
	}
}

// An origin label with a character the backend does not store would make it drop the whole
// preview item: the label is sanitised on the agent side.
func TestPreviewOriginFitsTheBackendPattern(t *testing.T) {
	sim := "Inst apt [3.0.3] (3.0.4 Dëbian-Security:13/stable-security [amd64])\n"
	f := debianHost(t, sim, 0)
	res := (&Driver{Run: f}).Preview(context.Background(), fleetsig.PatchPreviewArgs{PkgMgr: "apt", Items: []fleetsig.PatchItem{itm("apt", "3.0.4")}, Origin: fleetsig.OriginAny, Exclude: []string{}},
		func() time.Time { return time.Date(2026, 11, 9, 10, 0, 0, 0, time.UTC) })
	body, _ := json.Marshal(res)
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	m["type"], m["agent_id"], m["cid"], m["result_seq"], m["final"] = "patch_preview_result", "a", "pv-1", 1, true
	msg, _ := json.Marshal(m)
	if probs := wirecontract.Validate(msg, wirecontract.Options{ItemNames: []string{"apt"}}); len(probs) > 0 {
		t.Fatalf("%s\n%s", wirecontract.Describe(probs), msg)
	}
	if res.Items[0].Origin == "" {
		t.Fatalf("%+v", res.Items[0])
	}
}

// A preview of a huge transaction never carries more than the backend keeps (it would drop the
// rest silently), and still says it is refused.
func TestPreviewCutsListsToTheBackendCaps(t *testing.T) {
	var sim strings.Builder
	sim.WriteString("Inst apt [3.0.3] (3.0.4 Debian-Security:13/stable-security [amd64])\n")
	var held []string
	for i := 0; i < 450; i++ {
		n := "libdep" + strconv.Itoa(i)
		sim.WriteString("Inst " + n + " [1.0] (1.1 Debian-Security:13/stable-security [amd64])\n")
		held = append(held, n)
	}
	f := debianHost(t, sim.String(), 0, held...)
	res := (&Driver{Run: f}).Preview(context.Background(), fleetsig.PatchPreviewArgs{PkgMgr: "apt", Items: []fleetsig.PatchItem{itm("apt", "3.0.4")}, Origin: fleetsig.OriginAny, Exclude: []string{}},
		func() time.Time { return time.Date(2026, 11, 9, 10, 0, 0, 0, time.UTC) })
	if res.Status != StatusRefused || len(res.Held) != 400 || len(res.Deps) != 400 {
		t.Fatalf("%s %s held=%d deps=%d", res.Status, res.Reason, len(res.Held), len(res.Deps))
	}
	body, _ := json.Marshal(res)
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	m["type"], m["agent_id"], m["cid"], m["result_seq"], m["final"] = "patch_preview_result", "a", "pv-1", 1, true
	msg, _ := json.Marshal(m)
	if probs := wirecontract.Validate(msg, wirecontract.Options{}); len(probs) > 0 {
		t.Fatalf("%s", wirecontract.Describe(probs))
	}
}
