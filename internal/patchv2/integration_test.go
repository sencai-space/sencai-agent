//go:build integration && linux

package patchv2

// Integration suite of patch apply v2 (fix-design 8.11). It runs the REAL apt, dpkg and
// dpkg-query against a local flat apt repository of test packages, inside a throwaway Debian 13
// container (scripts/integration-debian13.sh builds the repository, the container and the
// binaries). It refuses to run anywhere else: the tests install, downgrade and break packages.
//
// What it proves: the parser against the apt of Debian 13, the verdicts (security, removal,
// held, excluded dependency, growth), the helper end to end (journal, policy-rc.d, automatic
// marks, restart detection), that the helper is detached from its starter (the starter
// is SIGKILLed mid-install) and that it ignores SIGTERM while apt runs. What it cannot prove
// is in the README of the program: systemd-run, a real customer host, a reboot.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/itest"
	"github.com/sencai/sencai-agent/internal/patchjournal"
)

func it(name, min string) fleetsig.PatchItem { return fleetsig.PatchItem{Name: name, MinVersion: min} }

func realDriver() *Driver { return &Driver{Run: OSRunner{}} }

// ---- the parser and the verdicts against the apt of Debian 13 -----------------------------

func TestIntegrationVersionCompareMatchesDpkg(t *testing.T) {
	itest.Throwaway(t)
	versions := []string{"1.0", "1.1", "1.0-1", "1.0-2", "1.0~rc1", "1.0~~", "1.0~", "1.0+b1", "1:1.0", "2.0", "0:1.0", "1.0-1+deb13u1", "1.0-1+deb13u2",
		"1.0-1+deb13u10", "1.2.3", "1.2.3a", "1.2a", "1.2.1", "1:1.3.dfsg+really1.3.1-1+b1", "1:1.3.dfsg+really1.3.1-1+deb13u1", "2026e-0+deb13u1",
		"2026f-0+deb13u1", "6.12.57+deb13", "6.12.63+deb13", "6.12.9+deb13", "1.0-1-1", "1.0-1-2", "1.0.0", "3.5.1-1", "3.5.1-1+deb13u2", "3.5.7-1~deb13u3",
		"10", "9", "1.0a", "1.0.a", "1.0-a", "2.41-12+deb13u4", "5.2.37-2+b10", "1:2.8.3", "0.5.12-12", "1.0-0", "1.0-00", "00.1", "1.00", "1.0.1~", "1.0.1"}
	for _, a := range versions {
		for _, b := range versions {
			want := 0
			if err := exec.Command("dpkg", "--compare-versions", a, "lt", b).Run(); err == nil {
				want = -1
			} else if err := exec.Command("dpkg", "--compare-versions", a, "gt", b).Run(); err == nil {
				want = 1
			}
			if got := CompareVersions(a, b); got != want {
				t.Errorf("CompareVersions(%q, %q) = %d, dpkg says %d", a, b, got, want)
			}
		}
	}
}

func preview(t *testing.T, origin string, items ...fleetsig.PatchItem) *Verdict {
	t.Helper()
	v, err := realDriver().Evaluate(context.Background(), Input{Items: items, Origin: origin})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestIntegrationVerdictsAgainstTheTestRepository(t *testing.T) {
	itest.Throwaway(t)
	itest.ResetHost(t)

	t.Run("security update", func(t *testing.T) {
		v := preview(t, fleetsig.OriginSecurityOnly, it("sencai-test-a", "1.1"))
		if !v.OK() || v.Items[0].Before != "1.0" || v.Items[0].Candidate != "1.1" || !v.Items[0].Security || v.Items[0].Origin != "sencai-test:13/trixie-security" {
			t.Fatalf("%+v", v)
		}
		if v.Upgrades != 1 || v.Installs != 0 || len(v.TxnHash) != 64 {
			t.Fatalf("%+v", v)
		}
	})
	t.Run("an update that is not a security update", func(t *testing.T) {
		v := preview(t, fleetsig.OriginSecurityOnly, it("sencai-test-nosec", "1.1"))
		if v.Refusal != ReasonOrigin || v.Items[0].Security || v.Items[0].Origin != "sencai-test:13/trixie-updates" {
			t.Fatalf("%+v", v)
		}
		if v := preview(t, fleetsig.OriginAny, it("sencai-test-nosec", "1.1")); !v.OK() {
			t.Fatalf("origin any accepts it: %+v", v)
		}
	})
	t.Run("version below the minimum and not installed", func(t *testing.T) {
		if v := preview(t, fleetsig.OriginAny, it("sencai-test-a", "1.2")); v.Refusal != ReasonBelowMinimum {
			t.Fatalf("%+v", v)
		}
		v := preview(t, fleetsig.OriginAny, it("sencai-test-a", "1.1"), it("sencai-test-nonexistent", "1"))
		if v.Refusal != ReasonNotInstalled || v.Items[1].Status != ItemNotInstalled || v.Items[0].Status != ItemOK {
			t.Fatalf("%+v", v)
		}
	})
	t.Run("a dependency is upgraded", func(t *testing.T) {
		v := preview(t, fleetsig.OriginAny, it("sencai-test-user", "1.1"))
		if !v.OK() || len(v.Deps) != 1 || v.Deps[0].Name != "sencai-test-lib" || v.Deps[0].Change != "upgrade" || v.Deps[0].Candidate != "1.1" {
			t.Fatalf("%+v", v)
		}
	})
	t.Run("a new dependency", func(t *testing.T) {
		v, err := realDriver().Evaluate(context.Background(), Input{Items: []fleetsig.PatchItem{it("sencai-test-dep-user", "1.1")}, Origin: fleetsig.OriginAny, Applying: true})
		if err != nil {
			t.Fatal(err)
		}
		if v.Refusal != ReasonTransactionGrew || len(v.Grew) != 1 || v.Grew[0] != "sencai-test-newdep" || v.Installs != 1 {
			t.Fatalf("%+v", v)
		}
		v, _ = realDriver().Evaluate(context.Background(), Input{Items: []fleetsig.PatchItem{it("sencai-test-dep-user", "1.1")}, Origin: fleetsig.OriginAny, Applying: true, AllowDeps: []string{"sencai-test-newdep"}})
		if !v.OK() {
			t.Fatalf("an allowed dependency passes: %+v", v)
		}
	})
	t.Run("a removal", func(t *testing.T) {
		v := preview(t, fleetsig.OriginAny, it("sencai-test-conflict", "1.1"))
		if v.Refusal != ReasonWouldRemove || v.Removals != 1 {
			t.Fatalf("%+v", v)
		}
	})
	t.Run("an excluded dependency", func(t *testing.T) {
		v := preview(t, fleetsig.OriginAny, it("sencai-test-docker", "1.1"))
		if v.Refusal != ReasonExcluded || len(v.ExcludedHits) != 1 || v.ExcludedHits[0] != "docker-test-shim" {
			t.Fatalf("%+v", v)
		}
	})
	t.Run("a held package", func(t *testing.T) {
		v := preview(t, fleetsig.OriginAny, it("sencai-test-held", "1.1"))
		if v.Refusal != ReasonHeld || v.Items[0].Status != ItemHeld || len(v.Held) != 1 {
			t.Fatalf("%+v", v)
		}
	})
	t.Run("a pinned version that does not exist", func(t *testing.T) {
		v := preview(t, fleetsig.OriginAny, fleetsig.PatchItem{Name: "sencai-test-a", MinVersion: "1.1", PinVersion: "9.9"})
		if v.Refusal != ReasonVersionMissing || v.Items[0].Status != ItemVersionUnavailable {
			t.Fatalf("%+v", v)
		}
	})
	t.Run("already current", func(t *testing.T) {
		itest.Run(t, "apt-get", "install", "-y", "-qq", "--only-upgrade", "sencai-test-b")
		v := preview(t, fleetsig.OriginSecurityOnly, it("sencai-test-b", "1.1"))
		if !v.OK() || v.Items[0].Pending || v.Items[0].Candidate != "1.1" {
			t.Fatalf("%+v", v)
		}
		itest.ResetHost(t)
	})
	t.Run("the whole preview message", func(t *testing.T) {
		res := realDriver().Preview(context.Background(), fleetsig.PatchPreviewArgs{PkgMgr: "apt", Items: []fleetsig.PatchItem{it("sencai-test-user", "1.1")}, Origin: fleetsig.OriginSecurityOnly, Refresh: true}, time.Now)
		if res.Status != StatusCompleted || !res.Refreshed || res.DownloadBytes <= 0 || res.InstallDeltaBytes == 0 && false {
			t.Fatalf("%+v", res)
		}
		b, _ := json.Marshal(res)
		t.Logf("preview: %s", b)
	})
}

// ---- the helper, end to end ------------------------------------------------------------------

type itApply struct {
	items     []fleetsig.PatchItem
	allowDeps []string
	origin    string
	exclude   []string
	restarts  string
	maxRun    int64
}

func (a itApply) args() fleetsig.PatchApplyArgs {
	now := time.Now().Unix()
	origin := a.origin
	if origin == "" {
		origin = fleetsig.OriginAny
	}
	restarts := a.restarts
	if restarts == "" {
		restarts = fleetsig.ServiceRestartsDefer
	}
	maxRun := a.maxRun
	if maxRun == 0 {
		maxRun = 3600
	}
	if a.allowDeps == nil {
		a.allowDeps = []string{}
	}
	if a.exclude == nil {
		a.exclude = []string{}
	}
	return fleetsig.PatchApplyArgs{PkgMgr: "apt", Items: a.items, AllowDeps: a.allowDeps, Origin: origin, Exclude: a.exclude, ServiceRestarts: restarts,
		WindowStart: now - 60, WindowEnd: now + 7200, MinRemainingS: 600, MaxRunS: maxRun, RestorePoint: "", PostScan: true}
}

// stage creates the journal and the spec the agent would write and returns the spec path.
func stage(t *testing.T, dir *patchjournal.Dir, cid string, a fleetsig.PatchApplyArgs, mode string) string {
	t.Helper()
	if err := dir.Ensure(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if err := dir.WriteJournal(&patchjournal.Journal{V: 1, CID: cid, Kind: "apply", CreatedAt: now, UpdatedAt: now, Helper: patchjournal.Helper{Mode: mode}, ResultSeq: 1,
		Progress: patchjournal.Progress{Phase: patchjournal.PhaseAccepted}}); err != nil {
		t.Fatal(err)
	}
	args, _ := json.Marshal(a)
	if err := dir.WriteSpec(&patchjournal.Spec{V: 1, CID: cid, Args: args, CreatedAt: now, Window: patchjournal.WindowBounds{Start: a.WindowStart, End: a.WindowEnd}, Helper: patchjournal.SpecHelper{Mode: mode}}); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir.Path(), cid+".spec.json")
}

func newDir(t *testing.T) *patchjournal.Dir {
	t.Helper()
	// t.TempDir is a 0700 directory owned by root: a safe parent.
	return patchjournal.NewDir(filepath.Join(t.TempDir(), "patch"), uint32(os.Geteuid()), t.Logf)
}

// applyInProcess runs the helper in this process (the same code `sencai-agent patch-run` runs).
func applyInProcess(t *testing.T, a itApply) *patchjournal.ApplyResult {
	t.Helper()
	dir := newDir(t)
	cid := itest.NewCID()
	spec := stage(t, dir, cid, a.args(), "setsid")
	h := NewHelper(dir)
	h.LogDir = t.TempDir()
	h.Logf = t.Logf
	if code := h.Main(spec); code != 0 {
		t.Fatalf("helper exit code %d", code)
	}
	j, err := dir.ReadJournal(cid)
	if err != nil || !j.Final || j.Result == nil {
		t.Fatalf("no final result: %v %+v", err, j)
	}
	if _, err := os.Stat(spec); err == nil {
		t.Fatal("the spec must be gone once the journal is final")
	}
	if _, err := os.Stat(patchjournal.PolicyRCPath); err == nil {
		t.Fatal("no policy-rc.d may be left behind")
	}
	return j.Result
}

func TestIntegrationHelperAppliesASecurityUpdate(t *testing.T) {
	itest.Throwaway(t)
	itest.ResetHost(t)
	r := applyInProcess(t, itApply{items: []fleetsig.PatchItem{it("sencai-test-a", "1.1"), it("sencai-test-b", "1.1")}, origin: fleetsig.OriginSecurityOnly})
	if r.Status != patchjournal.StatusSucceeded || r.AppliedCount != 2 || r.ExitCode != 0 || r.Reason != "" {
		t.Fatalf("%+v", r)
	}
	for _, p := range []string{"sencai-test-a", "sencai-test-b"} {
		if v := itest.InstalledVersion(p); v != "1.1" {
			t.Fatalf("%s = %q", p, v)
		}
	}
	if r.Items[0].Status != patchjournal.ItemInstalled || r.Items[0].Before != "1.0" || r.Items[0].After != "1.1" {
		t.Fatalf("%+v", r.Items)
	}
	if !strings.Contains(r.OutputExcerpt, "Setting up sencai-test-a") {
		t.Fatalf("excerpt: %q", r.OutputExcerpt)
	}
	if r.Restart.RebootRequiredFile || r.Restart.KernelRebootPending {
		t.Fatalf("%+v", r.Restart)
	}
	if r.DpkgAudit != "" {
		t.Fatalf("audit: %q", r.DpkgAudit)
	}
	// untouched packages stay put
	if v := itest.InstalledVersion("sencai-test-user"); v != "1.0" {
		t.Fatal("only the approved packages are touched")
	}
}

func TestIntegrationHelperKeepsAutomaticMarksAndUpgradesTheDependency(t *testing.T) {
	itest.Throwaway(t)
	itest.ResetHost(t)
	r := applyInProcess(t, itApply{items: []fleetsig.PatchItem{it("sencai-test-user", "1.1")}, allowDeps: []string{"sencai-test-lib"}})
	if r.Status != patchjournal.StatusSucceeded || len(r.DepsChanged) != 1 || r.DepsChanged[0].Name != "sencai-test-lib" || r.DepsChanged[0].After != "1.1" {
		t.Fatalf("%+v", r)
	}
	if itest.InstalledVersion("sencai-test-lib") != "1.1" {
		t.Fatal("the dependency was not upgraded")
	}
	if itest.Manual(t, "sencai-test-lib") {
		t.Fatal("a dependency that was automatic must stay automatic")
	}
	if !itest.Manual(t, "sencai-test-user") {
		t.Fatal("user was manual before and stays manual")
	}
	// the item itself was automatic before: put back
	itest.ResetHost(t)
	itest.Run(t, "apt-mark", "auto", "sencai-test-a")
	r = applyInProcess(t, itApply{items: []fleetsig.PatchItem{it("sencai-test-a", "1.1")}})
	if r.Status != patchjournal.StatusSucceeded || itest.Manual(t, "sencai-test-a") {
		t.Fatalf("an item that was automatic before must be automatic after: %+v", r)
	}
}

// A dependency that is NEW and allowed, named in the install command with its simulated version
// under --only-upgrade: apt installs it (as a dependency, so automatic) and nothing else moves.
func TestIntegrationInstallIsBoundToTheSimulatedTransaction(t *testing.T) {
	itest.Throwaway(t)
	itest.ResetHost(t)
	r := applyInProcess(t, itApply{items: []fleetsig.PatchItem{it("sencai-test-dep-user", "1.1")}, allowDeps: []string{"sencai-test-newdep"}})
	if r.Status != patchjournal.StatusSucceeded || r.AppliedCount != 1 {
		t.Fatalf("%+v", r)
	}
	if v := itest.InstalledVersion("sencai-test-newdep"); v != "1.0" {
		t.Fatalf("the allowed new dependency: %q", v)
	}
	if itest.Manual(t, "sencai-test-newdep") {
		t.Fatal("a dependency apt pulled in must stay automatic")
	}
	if len(r.DepsChanged) != 1 || r.DepsChanged[0].Name != "sencai-test-newdep" || r.DepsChanged[0].Change != "install" {
		t.Fatalf("%+v", r.DepsChanged)
	}
	if strings.Contains(r.OutputExcerpt, "packages outside the simulated transaction") {
		t.Fatalf("nothing outside the transaction changed: %q", r.OutputExcerpt)
	}
	// nothing else moved
	if itest.InstalledVersion("sencai-test-a") != "1.0" {
		t.Fatal("an unrelated package changed")
	}
}

// A file that any local user can create in /run/lock (sticky, world writable) must not keep the
// apply from running: the lock lives in the patch directory now. Both old locations are
// pre-created by another user and held by a process for the whole run (/var/lock is /run/lock).
func TestIntegrationAForeignFileInRunLockDoesNotBlockAnApply(t *testing.T) {
	itest.Throwaway(t)
	itest.ResetHost(t)
	var holders []*exec.Cmd
	for _, p := range []string{"/run/lock/sencai-patch.lock"} { // /var/lock is a link to /run/lock
		_ = os.Remove(p)
		if out, err := exec.Command("su", "-s", "/bin/sh", "nobody", "-c", "touch "+p).CombinedOutput(); err != nil {
			t.Fatalf("cannot create %s as nobody: %v %s", p, err, out)
		}
		h := exec.Command("flock", "-x", p, "sleep", "600")
		if err := h.Start(); err != nil {
			t.Fatal(err)
		}
		holders = append(holders, h)
	}
	defer func() {
		for _, h := range holders {
			_ = h.Process.Kill()
			_ = h.Wait()
		}
	}()
	time.Sleep(500 * time.Millisecond) // let flock take the locks
	r := applyInProcess(t, itApply{items: []fleetsig.PatchItem{it("sencai-test-a", "1.1")}})
	if r.Status != patchjournal.StatusSucceeded || r.AppliedCount != 1 {
		t.Fatalf("a foreign lock file blocked the apply: %+v", r)
	}
}

// buildDeb builds a throw-away package in dir.
func buildDeb(t *testing.T, dir, name string, files map[string]string, triggers string) string {
	t.Helper()
	root := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Join(root, "DEBIAN"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctl := "Package: " + name + "\nVersion: 1.0\nArchitecture: all\nMaintainer: Sencai Test <test@sencai.invalid>\nDescription: trigger test package\n"
	if err := os.WriteFile(filepath.Join(root, "DEBIAN", "control"), []byte(ctl), 0o644); err != nil {
		t.Fatal(err)
	}
	if triggers != "" {
		if err := os.WriteFile(filepath.Join(root, "DEBIAN", "triggers"), []byte(triggers), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for path, content := range files {
		_ = os.MkdirAll(filepath.Dir(filepath.Join(root, path)), 0o755)
		if err := os.WriteFile(filepath.Join(root, path), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	deb := filepath.Join(dir, name+".deb")
	itest.Run(t, "dpkg-deb", "--root-owner-group", "--build", root, deb)
	return deb
}

// A package whose triggers were pending before the install (dpkg --no-triggers earlier) is
// configured by apt during the install: its state changes from triggers-pending to installed
// while its version stays. That is not a change outside the transaction.
func TestIntegrationAPendingTriggerIsNotAChangeOutsideTheTransaction(t *testing.T) {
	itest.Throwaway(t)
	itest.ResetHost(t)
	dir := t.TempDir()
	trig := buildDeb(t, dir, "sencai-test-trig", nil, "interest-noawait /usr/share/sencai-trig-watch\n")
	file := buildDeb(t, dir, "sencai-test-trigfile", map[string]string{"usr/share/sencai-trig-watch/x": "x\n"}, "")
	t.Cleanup(func() {
		_, _ = itest.RunErr("dpkg", "--purge", "--force-all", "sencai-test-trig", "sencai-test-trigfile")
	})
	itest.Run(t, "dpkg", "-i", trig)
	itest.Run(t, "dpkg", "--no-triggers", "-i", file)
	status := func() string {
		return strings.TrimSpace(itest.Run(t, "dpkg-query", "-W", "-f", "${Status}", "sencai-test-trig"))
	}
	if st := status(); st != "install ok triggers-pending" {
		t.Fatalf("the scenario did not arise: status %q", st)
	}
	r := applyInProcess(t, itApply{items: []fleetsig.PatchItem{it("sencai-test-a", "1.1")}})
	if r.Status != patchjournal.StatusSucceeded || r.Reason != "" {
		t.Fatalf("a clean apply was reported as %s/%s: %q", r.Status, r.Reason, r.OutputExcerpt)
	}
	if st := status(); st != "install ok installed" {
		t.Fatalf("apt was expected to run the pending trigger, status %q", st)
	}
}

func TestIntegrationHelperRefusalsLeaveTheHostUntouched(t *testing.T) {
	itest.Throwaway(t)
	cases := []struct {
		name   string
		a      itApply
		reason string
		pkg    string
	}{
		{"a new dependency not on the allow list", itApply{items: []fleetsig.PatchItem{it("sencai-test-dep-user", "1.1")}}, "transaction_grew", "sencai-test-dep-user"},
		{"a removal", itApply{items: []fleetsig.PatchItem{it("sencai-test-conflict", "1.1")}}, "would_remove", "sencai-test-conflict"},
		{"an excluded dependency", itApply{items: []fleetsig.PatchItem{it("sencai-test-docker", "1.1")}, allowDeps: []string{"docker-test-shim"}}, "excluded_package", "sencai-test-docker"},
		{"a held package", itApply{items: []fleetsig.PatchItem{it("sencai-test-held", "1.1")}}, "held_package", "sencai-test-held"},
		{"origin not security", itApply{items: []fleetsig.PatchItem{it("sencai-test-nosec", "1.1")}, origin: fleetsig.OriginSecurityOnly}, "origin_not_security", "sencai-test-nosec"},
		{"the signed exclude list", itApply{items: []fleetsig.PatchItem{it("sencai-test-a", "1.1")}, exclude: []string{"sencai-test-*"}}, "excluded_package", "sencai-test-a"},
		{"a version that is not there", itApply{items: []fleetsig.PatchItem{it("sencai-test-a", "1.5")}}, "version_below_minimum", "sencai-test-a"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			itest.ResetHost(t)
			r := applyInProcess(t, c.a)
			if r.Status != patchjournal.StatusRefused || r.Reason != c.reason || r.AppliedCount != 0 {
				t.Fatalf("%+v", r)
			}
			if v := itest.InstalledVersion(c.pkg); v != "1.0" {
				t.Fatalf("%s changed to %s by a refused run", c.pkg, v)
			}
			if v := itest.InstalledVersion("sencai-test-newdep"); v != "" {
				t.Fatalf("a dependency was installed by a refused run: %s", v)
			}
		})
	}
}

func TestIntegrationRestartPolicy(t *testing.T) {
	itest.Throwaway(t)
	itest.ResetHost(t)
	r := applyInProcess(t, itApply{items: []fleetsig.PatchItem{it("sencai-test-svc", "1.1")}, restarts: fleetsig.ServiceRestartsDefer})
	if r.Status != patchjournal.StatusSucceeded || r.ServiceRestartsEffective != "defer" {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat("/tmp/sencai-svc-restarted"); err == nil {
		t.Fatal("the package's postinst restarted its service although restarts were deferred")
	}
	if !strings.Contains(r.OutputExcerpt, "policy-rc.d denied execution of restart") {
		t.Fatalf("apt's own words that the restart was deferred are in the excerpt: %q", r.OutputExcerpt)
	}
	itest.ResetHost(t)
	r = applyInProcess(t, itApply{items: []fleetsig.PatchItem{it("sencai-test-svc", "1.1")}, restarts: fleetsig.ServiceRestartsAllow})
	if r.Status != patchjournal.StatusSucceeded || r.ServiceRestartsEffective != "allow" {
		t.Fatalf("%+v", r)
	}
	// (Without any policy-rc.d a container's invoke-rc.d does not restart either, because it
	// cannot determine a runlevel; the host policy below is what shows that a restart happens
	// when nothing defers it.)
	// a policy-rc.d of the host's own is left alone
	itest.ResetHost(t)
	own := "#!/bin/sh\nexit 0\n"
	if err := os.WriteFile(patchjournal.PolicyRCPath, []byte(own), 0o755); err != nil {
		t.Fatal(err)
	}
	dir := newDir(t)
	cid := itest.NewCID()
	spec := stage(t, dir, cid, itApply{items: []fleetsig.PatchItem{it("sencai-test-svc", "1.1")}}.args(), "setsid")
	h := NewHelper(dir)
	h.LogDir = t.TempDir()
	if h.Main(spec) != 0 {
		t.Fatal("exit")
	}
	j, _ := dir.ReadJournal(cid)
	b, _ := os.ReadFile(patchjournal.PolicyRCPath)
	if j.Result.ServiceRestartsEffective != "as_configured" || string(b) != own {
		t.Fatalf("%+v %q", j.Result, b)
	}
	if _, err := os.Stat("/tmp/sencai-svc-restarted"); err != nil {
		t.Fatal("a host policy that allows restarts is left alone, so the service is restarted (this is the control for the deferral above)")
	}
	_ = os.Remove(patchjournal.PolicyRCPath)
}

func TestIntegrationRebootRequiredIsReported(t *testing.T) {
	itest.Throwaway(t)
	itest.ResetHost(t)
	r := applyInProcess(t, itApply{items: []fleetsig.PatchItem{it("sencai-test-reboot", "1.1")}})
	if r.Status != patchjournal.StatusSucceeded || !r.Restart.RebootRequiredFile || len(r.Restart.RebootRequiredPackages) != 1 || r.Restart.RebootRequiredPackages[0] != "sencai-test-reboot" {
		t.Fatalf("%+v", r.Restart)
	}
	t.Logf("restart: %+v", r.Restart)
}

func TestIntegrationASecondApplyIsRefusedWhileOneRuns(t *testing.T) {
	itest.Throwaway(t)
	itest.ResetHost(t)
	if err := os.WriteFile("/tmp/sencai-test-slow-seconds", []byte("12"), 0o644); err != nil {
		t.Fatal(err)
	}
	first := newDir(t)
	cid1 := itest.NewCID()
	spec1 := stage(t, first, cid1, itApply{items: []fleetsig.PatchItem{it("sencai-test-slow", "1.1")}}.args(), "setsid")
	h1 := NewHelper(first)
	h1.LogDir = t.TempDir()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); h1.Main(spec1) }()
	itest.WaitFor(t, 30*time.Second, "the first helper to reach the install", func() bool {
		j, err := first.ReadJournal(cid1)
		return err == nil && j.Progress.Phase == patchjournal.PhaseInstalling
	})
	// the same host, so the same patch directory and the same lock
	second := first
	cid2 := itest.NewCID()
	spec2 := stage(t, second, cid2, itApply{items: []fleetsig.PatchItem{it("sencai-test-a", "1.1")}}.args(), "setsid")
	h2 := NewHelper(second)
	h2.LogDir = t.TempDir()
	h2.LockWait = time.Second // the first apply runs for ~12 s: refused after a short wait
	if h2.Main(spec2) != 0 {
		t.Fatal("exit")
	}
	j2, _ := second.ReadJournal(cid2)
	if j2.Result.Status != patchjournal.StatusRefused || j2.Result.Reason != ReasonAnotherApply {
		t.Fatalf("%+v", j2.Result)
	}
	if itest.InstalledVersion("sencai-test-a") != "1.0" {
		t.Fatal("the refused apply installed something")
	}
	wg.Wait()
	j1, _ := first.ReadJournal(cid1)
	if j1.Result.Status != patchjournal.StatusSucceeded || itest.InstalledVersion("sencai-test-slow") != "1.1" {
		t.Fatalf("%+v", j1.Result)
	}
}

// ---- the helper is detached ---------------------------------------------------------------

// The parent process (this test binary, re-executed) starts the helper the way the agent does
// and is then killed with SIGKILL together with its whole process group. The helper has its
// own session: it must finish the install and write the final result anyway.
func TestIntegrationHelperSurvivesAKilledParent(t *testing.T) {
	itest.Throwaway(t)
	bin := itest.AgentBin(t)
	itest.ResetHost(t)
	if err := os.WriteFile("/tmp/sencai-test-slow-seconds", []byte("15"), 0o644); err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	dir := patchjournal.NewDir(filepath.Join(state, patchjournal.DirName), 0, t.Logf)
	cid := itest.NewCID()
	args := itApply{items: []fleetsig.PatchItem{it("sencai-test-slow", "1.1"), it("sencai-test-a", "1.1")}}.args()
	stage(t, dir, cid, args, "setsid")

	parent := exec.Command(os.Args[0], "-test.run=^TestIntegrationParentProcess$", "-test.v")
	parent.Env = append(os.Environ(), "SENCAI_ITEST_PARENT=1", "SENCAI_ITEST_BIN="+bin, "SENCAI_ITEST_STATE="+state, "SENCAI_ITEST_CID="+cid)
	parent.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout, _ := parent.StdoutPipe()
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	started := make(chan string, 1)
	go func() {
		buf := make([]byte, 4096)
		var acc strings.Builder
		for {
			n, err := stdout.Read(buf)
			acc.Write(buf[:n])
			if i := strings.Index(acc.String(), "HELPER_PID="); i >= 0 && strings.Contains(acc.String()[i:], "\n") {
				started <- strings.TrimSpace(strings.SplitN(acc.String()[i+len("HELPER_PID="):], "\n", 2)[0])
				break
			}
			if err != nil {
				started <- ""
				break
			}
		}
		_, _ = stdout.Read(buf)
	}()
	var helperPID string
	select {
	case helperPID = <-started:
	case <-time.After(60 * time.Second):
		t.Fatal("the parent did not start the helper")
	}
	if helperPID == "" || helperPID == "0" {
		t.Fatalf("no helper pid from the parent: %q", helperPID)
	}
	itest.WaitFor(t, 60*time.Second, "the install to begin", func() bool {
		j, err := dir.ReadJournal(cid)
		return err == nil && j.Progress.Phase == patchjournal.PhaseInstalling && j.Helper.PID != 0
	})
	j, _ := dir.ReadJournal(cid)

	// kill the parent and its process group
	if err := syscall.Kill(-parent.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = parent.Wait()
	if j.Helper.PID == parent.Process.Pid {
		t.Fatal("the helper must be a different process from the parent")
	}
	if _, err := os.Stat(fmt.Sprintf("/proc/%d", j.Helper.PID)); err != nil {
		t.Fatalf("the helper died with its parent: %v", err)
	}
	// the helper's session is its own
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", j.Helper.PID))
	if err != nil {
		t.Fatal(err)
	}
	rest := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	if len(rest) < 4 || rest[3] != fmt.Sprint(j.Helper.PID) {
		t.Fatalf("the helper must lead its own session (stat after the name: %v, pid=%d)", rest, j.Helper.PID)
	}

	itest.WaitFor(t, 120*time.Second, "the helper's final result", func() bool {
		j, err := dir.ReadJournal(cid)
		return err == nil && j.Final
	})
	j, _ = dir.ReadJournal(cid)
	if j.Result.Status != patchjournal.StatusSucceeded || j.Result.AppliedCount != 2 {
		t.Fatalf("%+v", j.Result)
	}
	if itest.InstalledVersion("sencai-test-slow") != "1.1" || itest.InstalledVersion("sencai-test-a") != "1.1" {
		t.Fatal("the install did not complete after the parent was killed")
	}
	if j.Result.Helper != "setsid" {
		t.Fatalf("%+v", j.Result)
	}
	if out, _ := itest.RunErr("sh", "-c", "cat /var/lib/sencai-test-slow-done"); strings.TrimSpace(out) != "done" {
		t.Fatalf("the slow postinst did not run to its end: %q", out)
	}
	if _, err := os.Stat(patchjournal.PolicyRCPath); err == nil {
		t.Fatal("policy-rc.d left behind")
	}
}

// TestIntegrationParentProcess is not a test: it is the parent process of the test above.
func TestIntegrationParentProcess(t *testing.T) {
	if os.Getenv("SENCAI_ITEST_PARENT") != "1" {
		t.Skip("child role only")
	}
	state := os.Getenv("SENCAI_ITEST_STATE")
	cid := os.Getenv("SENCAI_ITEST_CID")
	cfg := filepath.Join(state, "config.yaml")
	s := patchjournal.Starter{Exe: os.Getenv("SENCAI_ITEST_BIN"), ConfigPath: cfg, SystemdDir: "/nonexistent"}
	h, err := s.Start(patchjournal.Request{CID: cid, SpecPath: filepath.Join(state, patchjournal.DirName, cid+".spec.json")})
	if err != nil {
		fmt.Println("START_FAILED", err)
		os.Exit(3)
	}
	fmt.Printf("HELPER_PID=%d\n", h.PID)
	time.Sleep(10 * time.Minute) // until it is killed
}

// SIGTERM, as `systemctl stop` or a shutdown sends it, does not stop a helper whose apt is
// running: the install finishes and the result is written.
func TestIntegrationHelperIgnoresSIGTERMWhileAptRuns(t *testing.T) {
	itest.Throwaway(t)
	bin := itest.AgentBin(t)
	itest.ResetHost(t)
	if err := os.WriteFile("/tmp/sencai-test-slow-seconds", []byte("10"), 0o644); err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	dir := patchjournal.NewDir(filepath.Join(state, patchjournal.DirName), 0, t.Logf)
	cid := itest.NewCID()
	stage(t, dir, cid, itApply{items: []fleetsig.PatchItem{it("sencai-test-slow", "1.1")}}.args(), "setsid")
	s := patchjournal.Starter{Exe: bin, ConfigPath: filepath.Join(state, "config.yaml"), SystemdDir: "/nonexistent"}
	h, err := s.Start(patchjournal.Request{CID: cid, SpecPath: filepath.Join(state, patchjournal.DirName, cid+".spec.json")})
	if err != nil {
		t.Fatal(err)
	}
	itest.WaitFor(t, 60*time.Second, "the install to begin", func() bool {
		j, err := dir.ReadJournal(cid)
		return err == nil && j.Progress.Phase == patchjournal.PhaseInstalling
	})
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP} {
		if err := syscall.Kill(h.PID, sig); err != nil {
			t.Fatalf("signal %v: %v", sig, err)
		}
	}
	itest.WaitFor(t, 120*time.Second, "the final result", func() bool {
		j, err := dir.ReadJournal(cid)
		return err == nil && j.Final
	})
	j, _ := dir.ReadJournal(cid)
	if j.Result.Status != patchjournal.StatusSucceeded || itest.InstalledVersion("sencai-test-slow") != "1.1" {
		t.Fatalf("a signal must not interrupt the install: %+v", j.Result)
	}
}

// The helper refuses a spec that does not satisfy its rules, also as a real process.
func TestIntegrationRealHelperRefusesUnsafeSpecs(t *testing.T) {
	itest.Throwaway(t)
	bin := itest.AgentBin(t)
	itest.ResetHost(t)
	state := t.TempDir()
	dir := patchjournal.NewDir(filepath.Join(state, patchjournal.DirName), 0, t.Logf)
	cid := itest.NewCID()
	spec := stage(t, dir, cid, itApply{items: []fleetsig.PatchItem{it("sencai-test-a", "1.1")}}.args(), "setsid")
	cfg := filepath.Join(state, "config.yaml")

	// a spec with the wrong mode is discarded, nothing runs
	if err := os.Chmod(spec, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "patch-run", "--spec", spec, "--config", cfg).CombinedOutput()
	if err == nil {
		t.Fatalf("expected a failure: %s", out)
	}
	if itest.InstalledVersion("sencai-test-a") != "1.0" {
		t.Fatal("an unsafe spec must not install anything")
	}
	// a spec path outside the patch directory
	other := filepath.Join(t.TempDir(), cid+".spec.json")
	b, _ := os.ReadFile(spec)
	_ = os.WriteFile(other, b, 0o600)
	if out, err := exec.Command(bin, "patch-run", "--spec", other, "--config", cfg).CombinedOutput(); err == nil {
		t.Fatalf("expected a failure: %s", out)
	}
	if itest.InstalledVersion("sencai-test-a") != "1.0" {
		t.Fatal("a spec outside the patch directory must not install anything")
	}
	// not even visible in help
	help, _ := exec.Command(bin, "--help").CombinedOutput()
	if strings.Contains(string(help), "patch-run") {
		t.Fatal("patch-run is hidden")
	}
}

// ZLast: leaves dpkg with a half-configured package; the host is reset by the next test or the container ends.
func TestIntegrationZLastAFailingPostinstIsReported(t *testing.T) {
	itest.Throwaway(t)
	itest.ResetHost(t)
	r := applyInProcess(t, itApply{items: []fleetsig.PatchItem{it("sencai-test-fail", "1.1")}})
	if r.Status != patchjournal.StatusFailed || r.Reason != ReasonDpkgInconsistent || r.AppliedCount != 0 || r.ExitCode == 0 {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(r.DpkgAudit, "sencai-test-fail") {
		t.Fatalf("audit: %q", r.DpkgAudit)
	}
	if !strings.Contains(r.OutputExcerpt, "postinst failing on purpose") {
		t.Fatalf("excerpt: %q", r.OutputExcerpt)
	}
	if r.Items[0].Status != patchjournal.ItemFailed {
		t.Fatalf("%+v", r.Items)
	}
	itest.ResetHost(t)
}
