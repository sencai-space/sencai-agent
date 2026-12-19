package ws

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/patchjournal"
	"github.com/sencai/sencai-agent/internal/patchv2"
	"github.com/sencai/sencai-agent/internal/restartneeded"
	"github.com/sencai/sencai-agent/internal/scanrun"
)

// Patch v2 over the real read loop: a hostile gateway has no key, so every frame here is signed
// by the test authority. Handlers run for real; the package manager and the helper are
// replaced by seams (c.patch), because the unit-test container has no apt. The real apt, the
// real helper and the real detach are exercised by the integration suite
// (integration_test.go, a Debian 13 container).

const (
	previewArgs = `{"pkg_mgr":"apt","items":[{"name":"openssl","arch":"","min_version":"3.5.2-1","pin_version":""}],"origin":"security_only","exclude":[],"refresh":true}`
	gateArgs    = `{"phase":"post","total_timeout_s":60,"checks":[{"id":"c1","type":"service_active","timeout_s":5,"target":"nginx.service","args":[],"expect":"","contains":""}]}`
	cidApply    = "0123456789abcdef0123456789abcdef"
	cidApply2   = "fedcba9876543210fedcba9876543210"
)

func applyArgsFor(start, end int64) string {
	return `{"pkg_mgr":"apt","items":[{"name":"openssl","arch":"","min_version":"3.5.2-1","pin_version":""}],"allow_deps":["libssl3t64"],"origin":"security_only","exclude":[],"service_restarts":"defer","window_start":` +
		itoa(start) + `,"window_end":` + itoa(end) + `,"min_remaining_s":600,"max_run_s":3600,"restore_point":"","post_scan":true}`
}

func applyArgs() string {
	now := time.Now().Unix()
	return applyArgsFor(now-60, now+3600)
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func newPatchPair(t *testing.T, a *authority, caps ...string) *wsPair {
	t.Helper()
	p := newSignedPair(t, a, fleetsig.ModeRequired)
	if len(caps) > 0 {
		all := append(append([]string(nil), caps...), "monitor")
		sort.Strings(all)
		p.pushFrame(t, a.frame(t, "caps", "caps-patch", capsArgs(all...), nil))
		waitCap(t, p, caps[0])
	}
	return p
}

// ---- fakes -----------------------------------------------------------------------------

// fakeApt answers the commands of a preview: openssl 3.5.1-1 is installed, 3.5.2-1 is the
// security candidate.
type fakeApt struct {
	mu    sync.Mutex
	calls []patchv2.Cmd
}

func (f *fakeApt) Run(_ context.Context, c patchv2.Cmd) (patchv2.Out, error) {
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.mu.Unlock()
	switch c.Name {
	case "dpkg":
		return patchv2.Out{Stdout: "amd64\n"}, nil
	case "dpkg-query":
		return patchv2.Out{Stdout: "openssl\tamd64\tinstall ok installed\t3.5.1-1\n"}, nil
	case "apt-mark":
		return patchv2.Out{}, nil
	case "apt-cache":
		return patchv2.Out{ExitCode: 1}, nil
	case "apt-get":
		if len(c.Args) > 0 && c.Args[0] == "update" {
			return patchv2.Out{}, nil
		}
		return patchv2.Out{Stdout: "Inst openssl [3.5.1-1] (3.5.2-1 Debian-Security:13/stable-security [amd64])\n"}, nil
	}
	return patchv2.Out{}, fmt.Errorf("unexpected %s", c.Name)
}

// fakeHelper plays the detached helper: it is started the way the real one is (through the
// Starter) but writes the journal itself, under the control of the test.
type fakeHelper struct {
	wg      sync.WaitGroup
	once    sync.Once
	t       *testing.T
	dir     *patchjournal.Dir
	mu      sync.Mutex
	alive   map[string]bool
	proceed chan struct{} // closed to let a helper write its final
	started chan string
	status  string
}

func newFakeHelper(t *testing.T) *fakeHelper {
	return &fakeHelper{t: t, alive: map[string]bool{}, proceed: make(chan struct{}), started: make(chan string, 8), status: patchjournal.StatusSucceeded}
}

// release lets every running fake helper write its final (safe to call more than once).
func (h *fakeHelper) release() { h.once.Do(func() { close(h.proceed) }) }

func (h *fakeHelper) run(_ context.Context, _ string, argv []string) error {
	var spec string
	for i, a := range argv {
		if a == "--spec" {
			spec = argv[i+1]
		}
	}
	cid := strings.TrimSuffix(filepath.Base(spec), ".spec.json")
	h.mu.Lock()
	h.alive[cid] = true
	h.mu.Unlock()
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		defer func() { h.mu.Lock(); h.alive[cid] = false; h.mu.Unlock() }()
		j, err := h.dir.ReadJournal(cid)
		if err != nil {
			h.t.Errorf("fake helper: %v", err)
			return
		}
		j.ResultSeq++
		j.Progress = patchjournal.Progress{Phase: patchjournal.PhaseInstalling, Done: 0, Total: 2}
		_ = h.dir.WriteJournal(j)
		h.started <- cid
		<-h.proceed
		j, _ = h.dir.ReadJournal(cid)
		j.ResultSeq++
		j.Final = true
		j.Result = &patchjournal.ApplyResult{
			Status: h.status, StartedAt: "2026-11-09T10:00:00Z", FinishedAt: "2026-11-09T10:01:00Z", PkgMgr: "apt", AppliedCount: 1,
			ServiceRestarts: "defer", Helper: "systemd",
			Items:       []patchjournal.ApplyItem{{Name: "openssl", Before: "3.5.1-1", After: "3.5.2-1", Status: patchjournal.ItemInstalled}},
			DepsChanged: []patchjournal.DepChange{}, Restart: restartneeded.Result{RebootRequiredPackages: []string{}, Units: []restartneeded.Unit{}},
		}
		_ = h.dir.WriteJournal(j)
		_ = h.dir.RemoveSpec(cid)
	}()
	return nil
}

func (h *fakeHelper) systemctl(_ context.Context, unit string) (string, error) {
	cid := ""
	h.mu.Lock()
	defer h.mu.Unlock()
	for k := range h.alive {
		if strings.HasPrefix(k, strings.TrimPrefix(unit, "sencai-patch-")) {
			cid = k
		}
	}
	if cid != "" && h.alive[cid] {
		return "active\n", nil
	}
	return "inactive\n", nil
}

type patchEnv struct {
	p       *wsPair
	a       *authority
	helper  *fakeHelper
	apt     *fakeApt
	rootCtx context.Context
	cancel  context.CancelFunc
	scanLog *scanLog
}

type scanLog struct {
	mu   sync.Mutex
	runs []string
	at   []time.Time
}

func (s *scanLog) record(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runs = append(s.runs, name)
	s.at = append(s.at, time.Now())
}

func (s *scanLog) count(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.runs {
		if r == name {
			n++
		}
	}
	return n
}

// newPatchEnv builds a client that holds the three patch capabilities (and the scan ones when
// scans is true), with seams for apt, the helper and the clock, and the reporter running.
func newPatchEnv(t *testing.T, scans bool) *patchEnv {
	t.Helper()
	return newPatchEnvCaps(t, scans, "patch_management:scan", "patch_management:apply", "patch_management:gate")
}

func newPatchEnvCaps(t *testing.T, scans bool, caps ...string) *patchEnv {
	t.Helper()
	a := newAuthority(t)
	if scans {
		caps = append(caps, "inventory:scan")
	}
	p := newPatchPair(t, a, caps...)
	e := &patchEnv{p: p, a: a, helper: newFakeHelper(t), apt: &fakeApt{}, scanLog: &scanLog{}}
	e.rootCtx, e.cancel = context.WithCancel(context.Background())
	t.Cleanup(e.cancel)
	c := p.client
	e.helper.dir = c.patchDir()
	sysdir := t.TempDir()
	c.patch.haveApt = func() bool { return true }
	c.patch.driverOverride = func() *patchv2.Driver { return &patchv2.Driver{Run: e.apt} }
	c.patch.starter = &patchjournal.Starter{Exe: "/x/sencai-agent", SystemdDir: sysdir,
		LookPath: func(n string) (string, error) { return "/usr/bin/" + n, nil }, RunSystemd: e.helper.run}
	c.patch.probe = patchjournal.Probe{Systemctl: e.helper.systemctl}
	c.patch.policyPath = filepath.Join(t.TempDir(), "policy-rc.d")
	c.patch.logDir = t.TempDir()
	c.patch.interval = 20 * time.Millisecond
	c.patch.deadAfter = 100 * time.Millisecond
	c.patch.resendEvery = 300 * time.Millisecond
	c.patch.rescanBackoff = 20 * time.Millisecond
	c.patch.detector = &restartneeded.Detector{ProcRoot: t.TempDir(), RunDir: t.TempDir(), Compare: patchv2.CompareVersions,
		Uname: func() (string, error) { return "6.12.57-amd64", nil }, Query: func(context.Context) (string, error) { return "", nil }}
	c.setRootContext(e.rootCtx)
	if scans {
		for _, name := range []string{fleetsig.ScanInventory, fleetsig.ScanPatches} {
			name := name
			c.SetScanRunner(name, scanrun.New(e.rootCtx, name, func(context.Context) { e.scanLog.record(name) }))
		}
	}
	c.patchOnConnect()
	var reporter sync.WaitGroup
	reporter.Add(1)
	go func() { defer reporter.Done(); c.runPatchReporter(e.rootCtx) }()
	// Nothing may still write into the temporary directories when they are removed.
	t.Cleanup(func() {
		e.helper.release()
		e.helper.wg.Wait()
		e.cancel()
		reporter.Wait()
		c.patchDir().Path()
		time.Sleep(30 * time.Millisecond)
	})
	return e
}

// waitFrame consumes frames until one of type typ satisfies ok, or fails after the timeout.
// patchWaitLimit only bounds how long a test waits for something that has to happen; every wait returns
// the moment its condition holds. It is generous because the shared CI runner stalls goroutines for seconds.
const patchWaitLimit = 30 * time.Second

func waitFrame(t *testing.T, frames <-chan []byte, typ string, ok func(map[string]any) bool) map[string]any {
	t.Helper()
	deadline := time.After(patchWaitLimit)
	for {
		select {
		case data := <-frames:
			var m map[string]any
			if json.Unmarshal(data, &m) != nil || m["type"] != typ {
				continue
			}
			if ok == nil || ok(m) {
				return m
			}
		case <-deadline:
			t.Fatalf("no matching %s frame", typ)
			return nil
		}
	}
}

func isFinal(m map[string]any) bool { return m["final"] == true }

// ---- legacy -----------------------------------------------------------------------------

func TestLegacyApplyPatchesOnlyRefuses(t *testing.T) {
	c, readNext := newTestClient(t, []string{"patch_management:apply"})
	c.handleApplyPatches(context.Background(), serverMsg{Type: "apply_patches", ResultID: "r1", MaintenanceWindows: []string{"* * * * *"}})
	got := readNext(t)
	if got["type"] != "patch_apply_result" || got["status"] != "refused" || got["reason"] != "blanket_upgrade_retired" ||
		got["cid"] != "r1" || got["final"] != true || got["result_seq"] != float64(1) {
		t.Fatalf("%v", got)
	}
	// without the capability, and with no window at all: the same refusal, nothing else
	c2, readNext2 := newTestClient(t, nil)
	c2.handleApplyPatches(context.Background(), serverMsg{Type: "apply_patches", ResultID: "r2"})
	if got := readNext2(t); got["reason"] != "blanket_upgrade_retired" || got["cid"] != "r2" {
		t.Fatalf("%v", got)
	}
	// a request without a result id is ignored
	c.handleApplyPatches(context.Background(), serverMsg{Type: "apply_patches"})
	c.handleApplyPatches(context.Background(), serverMsg{Type: "apply_patches", ResultID: "r3"})
	if got := readNext(t); got["cid"] != "r3" {
		t.Fatalf("a frame for the request without a result_id would break ordering: %v", got)
	}
}

func TestLegacyPatchesKindAndUnsignedFrameBothOnlyRefuse(t *testing.T) {
	a := newAuthority(t)
	p := newPatchPair(t, a, "patch_management:apply")
	p.pushFrame(t, a.frame(t, "patches", "legacy-1", `{"maintenance_windows":["* * * * *"]}`, nil))
	m := p.next(t, "patch_apply_result")
	if m["cid"] != "legacy-1" || m["status"] != "refused" || m["reason"] != "blanket_upgrade_retired" {
		t.Fatalf("%v", m)
	}
	// an unsigned apply_patches never reaches the handler when signing is enforced
	p.pushFrame(t, mustJSON(map[string]any{"type": "apply_patches", "result_id": "legacy-2", "maintenance_windows": []string{"* * * * *"}}))
	p.expectNo(t, "patch_apply_result")
}

// ---- preview ---------------------------------------------------------------------------

func TestPatchPreviewReportsTheSimulation(t *testing.T) {
	e := newPatchEnv(t, false)
	e.p.pushFrame(t, e.a.frame(t, "patch_preview", "pv-1", previewArgs, nil))
	m := e.p.next(t, "patch_preview_result")
	if m["cid"] != "pv-1" || m["final"] != true || m["result_seq"] != float64(1) || m["status"] != "completed" || m["reason"] != "" ||
		m["refreshed"] != true || m["pkg_mgr"] != "apt" {
		t.Fatalf("%v", m)
	}
	items := m["items"].([]any)
	it := items[0].(map[string]any)
	if it["name"] != "openssl" || it["before"] != "3.5.1-1" || it["candidate"] != "3.5.2-1" || it["security"] != true || it["status"] != "ok" {
		t.Fatalf("%v", it)
	}
	for _, k := range []string{"deps", "held", "excluded_hits"} {
		if arr, ok := m[k].([]any); !ok || len(arr) != 0 {
			t.Fatalf("%s must be an empty array: %v", k, m[k])
		}
	}
	// a preview installs nothing: no install command, no helper
	for _, c := range e.apt.calls {
		if c.Name == "apt-get" && len(c.Args) > 0 && c.Args[0] == "install" {
			t.Fatal("a preview must never install")
		}
	}
	select {
	case cid := <-e.helper.started:
		t.Fatalf("a preview must not start a helper: %s", cid)
	default:
	}
	// one per ten minutes
	e.p.pushFrame(t, e.a.frame(t, "patch_preview", "pv-2", previewArgs, nil))
	if m := e.p.next(t, "patch_preview_result"); m["status"] != "refused" || m["reason"] != "rate_limited" || m["cid"] != "pv-2" {
		t.Fatalf("%v", m)
	}
}

func TestPatchPreviewRefusals(t *testing.T) {
	a := newAuthority(t)
	p := newPatchPair(t, a) // monitor only
	p.pushFrame(t, a.frame(t, "patch_preview", "pv-x", previewArgs, nil))
	if m := p.next(t, "patch_preview_result"); m["status"] != "refused" || m["reason"] != "capability_missing" {
		t.Fatalf("%v", m)
	}

	e := newPatchEnv(t, false)
	e.p.client.patch.haveApt = func() bool { return false }
	e.p.pushFrame(t, e.a.frame(t, "patch_preview", "pv-y", previewArgs, nil))
	if m := e.p.next(t, "patch_preview_result"); m["reason"] != "unsupported_package_manager" {
		t.Fatalf("%v", m)
	}

	// a running apply holds the lock: the preview must not refresh lists under it
	e = newPatchEnv(t, false)
	release := holdLock(t, e.p.client.patchDir())
	e.p.pushFrame(t, e.a.frame(t, "patch_preview", "pv-z", previewArgs, nil))
	if m := e.p.next(t, "patch_preview_result"); m["reason"] != "another_apply_running" {
		t.Fatalf("%v", m)
	}
	// A refusal because of an apply does not use up the one-per-ten-minutes allowance.
	release()
	e.p.pushFrame(t, e.a.frame(t, "patch_preview", "pv-z2", previewArgs, nil))
	if m := e.p.next(t, "patch_preview_result"); m["status"] != "completed" {
		t.Fatalf("the allowance was used up by a lock refusal: %v", m)
	}
}

// ---- apply: refusals -------------------------------------------------------------------

func TestPatchApplyRefusalsAreJournalledAndSent(t *testing.T) {
	now := time.Now().Unix()
	cases := []struct {
		name, cid, args, reason string
		setup                   func(e *patchEnv)
	}{
		{"window not yet open", cidApply, applyArgsFor(now+3600, now+3600+7200), "outside_window", nil},
		{"window too short", cidApply, applyArgsFor(now-3000, now+500), "window_too_short", nil},
		{"systemd without systemd-run", cidApply, applyArgs(), "helper_start_failed", func(e *patchEnv) {
			e.p.client.patch.starter = &patchjournal.Starter{Exe: "/x/agent", SystemdDir: t.TempDir(), LookPath: func(string) (string, error) { return "", fmt.Errorf("not found") },
				Detach: func(string, []string) (int, error) {
					t.Error("a child of the agent must never be the helper under systemd")
					return 0, nil
				}}
		}},
		{"no apt", cidApply, applyArgs(), "unsupported_package_manager", func(e *patchEnv) { e.p.client.patch.haveApt = func() bool { return false } }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newPatchEnv(t, false)
			if c.setup != nil {
				c.setup(e)
			}
			e.p.pushFrame(t, e.a.frame(t, "patch_apply", c.cid, c.args, nil))
			m := waitFrame(t, e.p.frames, "patch_apply_result", isFinal)
			if m["status"] != "refused" || m["reason"] != c.reason || m["cid"] != c.cid {
				t.Fatalf("%v", m)
			}
			// journalled as a final: resent until acknowledged
			j, err := e.p.client.patchDir().ReadJournal(c.cid)
			if err != nil || !j.Final || j.Result.Reason != c.reason {
				t.Fatalf("%v %+v", err, j)
			}
			if len(e.helper.alive) != 0 {
				t.Fatal("no helper for a refusal")
			}
		})
	}
	t.Run("capability missing", func(t *testing.T) {
		e := newPatchEnvCaps(t, false, "patch_management:scan")
		e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgs(), nil))
		m := waitFrame(t, e.p.frames, "patch_apply_result", isFinal)
		if m["status"] != "refused" || m["reason"] != "capability_missing" || m["cid"] != cidApply {
			t.Fatalf("%v", m)
		}
	})
	t.Run("a cid that cannot be a file name", func(t *testing.T) {
		e := newPatchEnv(t, false)
		e.p.pushFrame(t, e.a.frame(t, "patch_apply", "pa-1", applyArgs(), nil))
		m := waitFrame(t, e.p.frames, "patch_apply_result", isFinal)
		if m["status"] != "refused" || m["reason"] != "spec_invalid" || m["cid"] != "pa-1" {
			t.Fatalf("%v", m)
		}
		if cids, _ := e.p.client.patchDir().List(); len(cids) != 0 {
			t.Fatalf("nothing is written for an unusable cid: %v", cids)
		}
	})
}

// A clock set back cannot reopen a closed window: the agent uses max(wall, highest iat).
func TestPatchApplyWindowUsesTheAuthenticatedClock(t *testing.T) {
	e := newPatchEnv(t, false)
	now := time.Now().Unix()
	// A command whose iat is ahead of the wall clock (allowed up to 300 s) raises the verifier's
	// highest authenticated iat, which is what AuthenticatedNow follows.
	e.p.pushFrame(t, e.a.frame(t, "patch_preview", "pv-iat", previewArgs, func(b map[string]any) {
		b["iat"] = now + 200
		b["exp"] = now + 500
	}))
	e.p.next(t, "patch_preview_result")
	if got := e.p.client.fleet.AuthenticatedNow(); got < now+190 {
		t.Fatalf("AuthenticatedNow = %d, now = %d", got, now)
	}
	// the window closes 100 s from now: by the wall clock it is open, by the authenticated clock (now+200) it is not
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgsFor(now-3000, now+100+600), nil))
	m := waitFrame(t, e.p.frames, "patch_apply_result", isFinal)
	if m["status"] != "refused" || (m["reason"] != "window_too_short" && m["reason"] != "outside_window") {
		t.Fatalf("a clock behind the highest authenticated iat must not extend the window: %v", m)
	}
}

// ---- apply: the happy path and its reporting -------------------------------------------

func TestPatchApplyStartsADetachedHelperAndReportsIt(t *testing.T) {
	e := newPatchEnv(t, true)
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgs(), nil))

	// the receipt: seq 1, accepted
	m := waitFrame(t, e.p.frames, "patch_apply_progress", nil)
	if m["cid"] != cidApply || m["result_seq"] != float64(1) || m["phase"] != "accepted" {
		t.Fatalf("%v", m)
	}
	// the journal and the spec exist before the helper runs, and the helper was started in systemd mode
	select {
	case <-e.helper.started:
	case <-time.After(patchWaitLimit):
		t.Fatal("the helper did not start")
	}
	j, _ := e.p.client.patchDir().ReadJournal(cidApply)
	if j.Helper.Mode != "systemd" || j.Helper.Unit != "sencai-patch-01234567" {
		t.Fatalf("%+v", j.Helper)
	}
	if !e.p.client.busy() {
		t.Fatal("a running apply keeps a self-update waiting (workStart)")
	}
	// progress from the helper reaches the gateway
	waitFrame(t, e.p.frames, "patch_apply_progress", func(m map[string]any) bool {
		return m["phase"] == "installing" && m["total"] == float64(2) && m["result_seq"].(float64) >= 2
	})

	e.helper.release()
	fin := waitFrame(t, e.p.frames, "patch_apply_result", isFinal)
	if fin["cid"] != cidApply || fin["status"] != "succeeded" || fin["applied_count"] != float64(1) || fin["post_scan"] != "scheduled" ||
		fin["result_seq"].(float64) < 3 {
		t.Fatalf("%v", fin)
	}
	for _, k := range []string{"items", "deps_changed", "restart", "window", "started_at", "finished_at", "output_excerpt", "dpkg_audit", "exit_code", "pkg_mgr", "service_restarts", "helper", "finished_after_window", "overran_max_run", "output_truncated", "reason"} {
		if _, ok := fin[k]; !ok {
			t.Errorf("final result lacks %q: %v", k, fin)
		}
	}
	if r := fin["restart"].(map[string]any); r["units"] == nil || r["reboot_required_packages"] == nil {
		t.Fatalf("restart arrays must not be null: %v", r)
	}
	// the work counter is released once the journal is final
	waitUntil(t, func() bool { return !e.p.client.busy() }, "busy() after the final")

	// the rescan is NOT started before the gateway acknowledged the final ...
	time.Sleep(150 * time.Millisecond)
	if e.scanLog.count("inventory")+e.scanLog.count("patches") != 0 {
		t.Fatal("the rescan ran before the final was acknowledged")
	}
	// ... and runs through the registered runners once it did
	e.p.push(t, map[string]any{"type": "result_ack", "kind": "patch_apply_result", "cid": cidApply, "seq": int(fin["result_seq"].(float64))})
	waitUntil(t, func() bool { return e.scanLog.count("inventory") == 1 && e.scanLog.count("patches") == 1 }, "post-apply rescans")
}

func waitUntil(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(patchWaitLimit)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestPostScanIsSkippedWhenTheCapabilitiesOrRunnersAreMissing(t *testing.T) {
	e := newPatchEnv(t, false) // no inventory:scan capability and no runners
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgs(), nil))
	<-e.helper.started
	e.helper.release()
	fin := waitFrame(t, e.p.frames, "patch_apply_result", isFinal)
	if fin["post_scan"] != "skipped" {
		t.Fatalf("%v", fin)
	}
	if e.scanLog.count("inventory")+e.scanLog.count("patches") != 0 {
		t.Fatal("nothing may be scanned")
	}
	// and a resend carries the same value
	fin2 := waitFrame(t, e.p.frames, "patch_apply_result", isFinal)
	if fin2["post_scan"] != "skipped" {
		t.Fatalf("%v", fin2)
	}
}

// ---- the proofs the task asks for ---------------------------------------------------------

// reconnect plays a gateway restart: the old connection is dropped (the client sees no
// connection), then a new server accepts a new connection.
type gw struct {
	conn   *websocket.Conn // the gateway side
	frames chan []byte
}

func reconnect(t *testing.T, c *Client) *gw {
	t.Helper()
	conns := make(chan *websocket.Conn, 1)
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cn, err := up.Upgrade(w, r, nil)
		if err == nil {
			conns <- cn
		}
	}))
	t.Cleanup(srv.Close)
	cl, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	g := &gw{conn: <-conns, frames: make(chan []byte, 64)}
	t.Cleanup(func() { _ = cl.Close(); _ = g.conn.Close() })
	go func() {
		for {
			_, d, err := g.conn.ReadMessage()
			if err != nil {
				return
			}
			g.frames <- d
		}
	}()
	c.mu.Lock()
	c.conn = cl
	c.mu.Unlock()
	// The client reads the new connection like runOnce would: gateway frames (result_ack) reach it.
	rctx, rcancel := context.WithCancel(context.Background())
	t.Cleanup(rcancel)
	go func() { _ = c.readLoop(rctx, cl) }()
	c.patchOnConnect()
	return g
}

func dropConnection(c *Client) {
	c.mu.Lock()
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
	c.mu.Unlock()
	c.patchConnChanged()
}

// The websocket is killed while the helper runs; the helper is not affected (it is not a child
// of the session), and after the reconnect the progress and then the final result arrive.
func TestPatchApplyResultSurvivesAKilledWebsocket(t *testing.T) {
	e := newPatchEnv(t, false)
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgs(), nil))
	waitFrame(t, e.p.frames, "patch_apply_progress", nil)
	<-e.helper.started

	// kill the websocket (server side first, as a gateway restart would, then the client side)
	_ = e.p.srv.Close()
	dropConnection(e.p.client)

	// the helper finishes while there is no connection
	e.helper.release()
	waitUntil(t, func() bool {
		j, err := e.p.client.patchDir().ReadJournal(cidApply)
		return err == nil && j.Final
	}, "the helper's final in the journal")
	time.Sleep(100 * time.Millisecond) // the reporter ticks without a connection and must not lose anything

	g := reconnect(t, e.p.client)
	fin := waitFrame(t, g.frames, "patch_apply_result", isFinal)
	if fin["cid"] != cidApply || fin["status"] != "succeeded" || fin["applied_count"] != float64(1) {
		t.Fatalf("%v", fin)
	}
}

// The agent process restarts mid-install: a NEW Client over the same state directory finds
// the journal, and reports the helper's final result without ever having seen the command.
func TestPatchApplyResultSurvivesAnAgentRestart(t *testing.T) {
	e := newPatchEnv(t, false)
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgs(), nil))
	waitFrame(t, e.p.frames, "patch_apply_progress", nil)
	<-e.helper.started

	// the old agent goes away completely
	e.cancel()
	dropConnection(e.p.client)
	_ = e.p.srv.Close()
	time.Sleep(60 * time.Millisecond)
	if cids, _ := e.p.client.patchDir().List(); len(cids) != 1 {
		t.Fatalf("the journal outlives the agent: %v", cids)
	}

	// the helper finishes while no agent runs
	e.helper.release()
	waitUntil(t, func() bool {
		j, err := e.helper.dir.ReadJournal(cidApply)
		return err == nil && j.Final
	}, "the final in the journal")

	// a new agent process over the same state directory
	c2 := &Client{cfg: e.p.client.cfg, agentVersion: "0.9.0-ws-test", configPath: e.p.client.configPath}
	c2.patch.interval = 20 * time.Millisecond
	c2.patch.probe = patchjournal.Probe{Systemctl: e.helper.systemctl}
	c2.patch.policyPath = filepath.Join(t.TempDir(), "policy-rc.d")
	ctx2, cancel2 := context.WithCancel(context.Background())
	t.Cleanup(cancel2)
	c2.setRootContext(ctx2)
	g := reconnect(t, c2)
	go c2.runPatchReporter(ctx2)
	fin := waitFrame(t, g.frames, "patch_apply_result", isFinal)
	if fin["cid"] != cidApply || fin["status"] != "succeeded" {
		t.Fatalf("%v", fin)
	}
}

func TestFinalIsResentUntilTheGatewayAcknowledgesIt(t *testing.T) {
	e := newPatchEnv(t, false)
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgs(), nil))
	<-e.helper.started
	e.helper.release()
	fin := waitFrame(t, e.p.frames, "patch_apply_result", isFinal)
	seq := int(fin["result_seq"].(float64))
	// not acknowledged: it comes again
	waitFrame(t, e.p.frames, "patch_apply_result", isFinal)

	// an ack for another command, for an unknown kind and for a sequence this agent never produced change nothing
	for _, bad := range []map[string]any{
		{"type": "result_ack", "kind": "patch_apply_result", "cid": cidApply2, "seq": seq},
		{"type": "result_ack", "kind": "gate_check_result", "cid": cidApply, "seq": seq},
		{"type": "result_ack", "kind": "patch_apply_result", "cid": cidApply, "seq": seq + 5},
		{"type": "result_ack", "kind": "patch_apply_result", "cid": "../x", "seq": seq},
		{"type": "result_ack", "kind": "patch_apply_result", "cid": cidApply, "seq": 0},
	} {
		e.p.push(t, bad)
	}
	time.Sleep(100 * time.Millisecond)
	if a, _ := e.p.client.patchDir().ReadAck(cidApply); a.AckedSeq != 0 {
		t.Fatalf("a bogus ack was recorded: %+v", a)
	}
	waitFrame(t, e.p.frames, "patch_apply_result", isFinal) // still being resent

	e.p.push(t, map[string]any{"type": "result_ack", "kind": "patch_apply_result", "cid": cidApply, "seq": seq})
	waitUntil(t, func() bool {
		a, _ := e.p.client.patchDir().ReadAck(cidApply)
		return a.AckedSeq == seq && a.AckedAt != ""
	}, "the ack to be recorded")
	// drain what was in flight, then expect silence
	time.Sleep(400 * time.Millisecond)
	for len(e.p.frames) > 0 {
		<-e.p.frames
	}
	e.p.expectNo(t, "patch_apply_result")
}

func TestAckedResultIsForgottenAfterTwentyFourHours(t *testing.T) {
	e := newPatchEnv(t, false)
	dir := e.p.client.patchDir()
	_ = dir.Ensure()
	old := time.Now().Add(-25 * time.Hour).UTC().Format(time.RFC3339)
	// The ack is written BEFORE the journal: the reporter lists journals, and a journal it sees
	// without its ack would be sent, which rewrites the ack file under the test.
	_ = dir.WriteAck(cidApply, patchjournal.Ack{AckedSeq: 3, LastSentSeq: 3, AckedAt: old})
	_ = dir.WriteJournal(&patchjournal.Journal{V: 1, CID: cidApply, Kind: "apply", CreatedAt: old, UpdatedAt: old, Helper: patchjournal.Helper{Mode: "none"}, ResultSeq: 3, Final: true,
		Result: &patchjournal.ApplyResult{Status: "succeeded"}})
	fresh := time.Now().UTC().Format(time.RFC3339)
	_ = dir.WriteAck(cidApply2, patchjournal.Ack{AckedSeq: 3, LastSentSeq: 3, AckedAt: fresh})
	_ = dir.WriteJournal(&patchjournal.Journal{V: 1, CID: cidApply2, Kind: "apply", CreatedAt: fresh, UpdatedAt: fresh, Helper: patchjournal.Helper{Mode: "none"}, ResultSeq: 3, Final: true,
		Result: &patchjournal.ApplyResult{Status: "succeeded"}})
	e.p.client.kickPatchReporter()
	waitUntil(t, func() bool { _, err := dir.ReadJournal(cidApply); return err != nil }, "the old acknowledged journal to go")
	if _, err := dir.ReadJournal(cidApply2); err != nil {
		t.Fatalf("a journal acknowledged a moment ago is kept: %v", err)
	}
}

// ---- liveness ------------------------------------------------------------------------------

func TestADeadHelperIsReportedAsInterrupted(t *testing.T) {
	e := newPatchEnv(t, false)
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgs(), nil))
	<-e.helper.started
	// the helper dies without a result: the unit is gone
	e.helper.mu.Lock()
	e.helper.alive[cidApply] = false
	e.helper.mu.Unlock()
	fin := waitFrame(t, e.p.frames, "patch_apply_result", isFinal)
	if fin["status"] != "interrupted" || fin["reason"] != "helper_exited" || fin["cid"] != cidApply {
		t.Fatalf("%v", fin)
	}
	if _, ok := fin["dpkg_audit"]; !ok {
		t.Fatalf("%v", fin)
	}
	items := fin["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["status"] != "not_attempted" {
		t.Fatalf("%v", items)
	}
	// ...and the work counter is released
	waitUntil(t, func() bool { return !e.p.client.busy() }, "busy() after an interrupted apply")
	e.helper.release()
}

func TestALiveHelperIsNeverReportedInterrupted(t *testing.T) {
	e := newPatchEnv(t, false)
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgs(), nil))
	<-e.helper.started
	time.Sleep(600 * time.Millisecond) // six times the dead-after limit
	j, _ := e.p.client.patchDir().ReadJournal(cidApply)
	if j.Final {
		t.Fatalf("a helper that is alive must not be declared interrupted: %+v", j)
	}
	e.helper.release()
}

// A probe that says "not active" once must not be enough to declare a helper gone: it has to
// stay dead for the whole dead-after period.
func TestAHelperThatLooksDeadOnlyBrieflyIsNotInterrupted(t *testing.T) {
	e := newPatchEnv(t, false)
	e.p.client.patch.deadAfter = time.Second
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgs(), nil))
	<-e.helper.started
	e.helper.mu.Lock()
	e.helper.alive[cidApply] = false // the unit is reported inactive ...
	e.helper.mu.Unlock()
	time.Sleep(300 * time.Millisecond)
	e.helper.mu.Lock()
	e.helper.alive[cidApply] = true // ... and then active again
	e.helper.mu.Unlock()
	time.Sleep(1500 * time.Millisecond)
	j, _ := e.p.client.patchDir().ReadJournal(cidApply)
	if j.Final {
		t.Fatalf("a helper that was dead for 300 ms of a one second limit must not be declared interrupted: %+v", j.Result)
	}
	e.helper.release()
}

// After a reconnect the current state of a running apply is sent again, even though nothing
// changed in the journal since it was last sent.
func TestProgressIsSentAgainAfterAReconnect(t *testing.T) {
	e := newPatchEnv(t, false)
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgs(), nil))
	<-e.helper.started
	first := waitFrame(t, e.p.frames, "patch_apply_progress", func(m map[string]any) bool { return m["phase"] == "installing" })
	seq := first["result_seq"]
	time.Sleep(200 * time.Millisecond) // sent once; the reporter has nothing new to say
	dropConnection(e.p.client)
	_ = e.p.srv.Close()
	g := reconnect(t, e.p.client)
	again := waitFrame(t, g.frames, "patch_apply_progress", func(m map[string]any) bool { return m["phase"] == "installing" })
	if again["result_seq"] != seq || again["cid"] != cidApply {
		t.Fatalf("the current state must be sent again on the new connection: %v (was %v)", again, first)
	}
	e.helper.release()
}

func TestStalePolicyRCIsRemovedAtStartButNotUnderALiveHelper(t *testing.T) {
	e := newPatchEnv(t, false)
	c := e.p.client
	// a policy file of ours for a command with no journal at all: stale
	if err := patchjournal.WritePolicyRC(c.patch.policyPath, cidApply2); err != nil {
		t.Fatal(err)
	}
	c.patchRecoverOnStart()
	if _, err := os.Stat(c.patch.policyPath); err == nil {
		t.Fatal("a stale policy-rc.d must be removed")
	}
	// one that belongs to a live helper stays
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgs(), nil))
	<-e.helper.started
	if err := patchjournal.WritePolicyRC(c.patch.policyPath, cidApply); err != nil {
		t.Fatal(err)
	}
	c.patchRecoverOnStart()
	if _, err := os.Stat(c.patch.policyPath); err != nil {
		t.Fatal("the policy-rc.d of a live helper must stay")
	}
	e.helper.release()
}

// ---- capabilities and shape -------------------------------------------------------------------

// (the VM-A02 stub test of gate_check is gone: gatecheck_handler_test.go tests the real handler)

func TestPatchV2KindsNeedTheLocalCapabilityToo(t *testing.T) {
	a := newAuthority(t)
	p := newPatchPair(t, a) // monitor only
	for _, c := range []struct{ kind, args, result string }{
		{"patch_preview", previewArgs, "patch_preview_result"},
		{"patch_apply", applyArgs(), "patch_apply_result"},
		{"gate_check", gateArgs, "gate_check_result"},
	} {
		p.pushFrame(t, a.frame(t, c.kind, "x-"+c.kind, c.args, nil))
		m := p.next(t, c.result)
		if m["status"] != "refused" || m["reason"] != "capability_missing" {
			t.Fatalf("%s: %v", c.kind, m)
		}
	}
}

// Every capability must be its own: scan does not unlock apply, apply does not unlock gate.
func TestPatchV2CapabilitiesDoNotUnlockEachOther(t *testing.T) {
	e := newPatchEnvCaps(t, false, "patch_management:scan")
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgs(), nil))
	if m := waitFrame(t, e.p.frames, "patch_apply_result", isFinal); m["reason"] != "capability_missing" {
		t.Fatalf("scan alone must not unlock apply: %v", m)
	}
	e.p.pushFrame(t, e.a.frame(t, "gate_check", "gc-x", gateArgs, nil))
	if m := e.p.next(t, "gate_check_result"); m["reason"] != "capability_missing" {
		t.Fatalf("scan alone must not unlock gate: %v", m)
	}
}

// Nothing unsigned reaches a handler: a legacy-shaped frame of any of the new names is ignored
// and produces no result.
func TestPatchV2KindsHaveNoUnsignedForm(t *testing.T) {
	a := newAuthority(t)
	p := newPatchPair(t, a, "patch_management:scan", "patch_management:apply", "patch_management:gate")
	for _, typ := range []string{"patch_preview", "patch_apply", "gate_check"} {
		p.pushFrame(t, mustJSON(map[string]any{"type": typ, "result_id": "u1", "items": []string{"openssl"}}))
	}
	p.expectNo(t, "patch_preview_result")
	p.expectNo(t, "patch_apply_result")
	p.expectNo(t, "gate_check_result")
}

func TestRootContextIsTheProcessContextNotAConnectionOne(t *testing.T) {
	c := &Client{}
	if c.rootContext() == nil || c.rootContext().Err() != nil {
		t.Fatal("before Run the accessor returns a usable background context")
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.setRootContext(ctx)
	if c.rootContext() != ctx {
		t.Fatal("rootContext must return the context Run was started with")
	}
	cancel()
	if c.rootContext().Err() == nil {
		t.Fatal("cancelling the process context cancels the root context")
	}
}

// holdLock takes the apply lock of the patch directory the way a running helper does and
// returns its release.
func holdLock(t *testing.T, dir *patchjournal.Dir) func() {
	t.Helper()
	release, err := dir.TryLock()
	if err != nil {
		t.Fatal(err)
	}
	return release
}

func flockNB(f *os.File) error { return unixFlock(int(f.Fd())) }

// A directory listing is sorted by command id, which is random: the reporter used to look at
// the first 20 journals of it only, so 25 delivered journals could keep a new apply from ever
// being reported, and its work counter (a self-update waits for it) was never released.
func TestANewApplyIsReportedBehindManyDeliveredJournals(t *testing.T) {
	e := newPatchEnv(t, false)
	dir := e.p.client.patchDir()
	if err := dir.Ensure(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for i := 0; i < 25; i++ {
		cid := fmt.Sprintf("%030d", i+1) // sorts before cidApply
		_ = dir.WriteAck(cid, patchjournal.Ack{AckedSeq: 3, LastSentSeq: 3, AckedAt: now})
		_ = dir.WriteJournal(&patchjournal.Journal{V: 1, CID: cid, Kind: "apply", CreatedAt: now, UpdatedAt: now, Helper: patchjournal.Helper{Mode: "none"}, ResultSeq: 3, Final: true,
			Result: &patchjournal.ApplyResult{Status: "succeeded"}})
	}
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgs(), nil))
	waitFrame(t, e.p.frames, "patch_apply_progress", func(m map[string]any) bool { return m["cid"] == cidApply })
	<-e.helper.started
	if !e.p.client.busy() {
		t.Fatal("a running apply keeps the work counter")
	}
	e.helper.release()
	fin := waitFrame(t, e.p.frames, "patch_apply_result", func(m map[string]any) bool { return isFinal(m) && m["cid"] == cidApply })
	if fin["status"] != "succeeded" {
		t.Fatalf("%v", fin)
	}
	waitUntil(t, func() bool { return !e.p.client.busy() }, "busy() after the final behind 25 delivered journals")
}

// Delivered and expired journals are pruned however many there are.
func TestExpiredJournalsAreRetiredBeyondTheReportLimit(t *testing.T) {
	e := newPatchEnv(t, false)
	dir := e.p.client.patchDir()
	_ = dir.Ensure()
	old := time.Now().Add(-25 * time.Hour).UTC().Format(time.RFC3339)
	for i := 0; i < 30; i++ {
		cid := fmt.Sprintf("%030d", i+1)
		_ = dir.WriteAck(cid, patchjournal.Ack{AckedSeq: 3, LastSentSeq: 3, AckedAt: old})
		_ = dir.WriteJournal(&patchjournal.Journal{V: 1, CID: cid, Kind: "apply", CreatedAt: old, UpdatedAt: old, Helper: patchjournal.Helper{Mode: "none"}, ResultSeq: 3, Final: true,
			Result: &patchjournal.ApplyResult{Status: "succeeded"}})
	}
	e.p.client.kickPatchReporter()
	waitUntil(t, func() bool { cids, _ := dir.List(); return len(cids) == 0 }, "all 30 expired journals to be pruned")
}

// ---- the post-apply rescan survives a connection that dies under it ---------------------------

// A rescan whose reports were written on a connection that is replaced before it is confirmed
// is repeated (a live test lost both scan reports in a socket that had silently died, and the
// host waited in post_scan for the 15 minutes of the backend's patience).
func TestPostApplyRescanIsRepeatedWhenTheConnectionChangesUnderIt(t *testing.T) {
	e := newPatchEnv(t, true)
	c := e.p.client
	c.patch.rescanConfirm = 400 * time.Millisecond
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgs(), nil))
	<-e.helper.started
	e.helper.release()
	fin := waitFrame(t, e.p.frames, "patch_apply_result", isFinal)
	seq := int(fin["result_seq"].(float64))
	e.p.push(t, map[string]any{"type": "result_ack", "kind": "patch_apply_result", "cid": cidApply, "seq": seq})
	waitUntil(t, func() bool { return e.scanLog.count("inventory") == 1 && e.scanLog.count("patches") == 1 }, "the first rescan")

	// the connection is replaced while the first rescan is not confirmed yet
	dropConnection(c)
	g := reconnect(t, c)
	waitUntil(t, func() bool { return e.scanLog.count("inventory") == 2 && e.scanLog.count("patches") == 2 }, "the repeated rescan")
	if a, _ := c.patchDir().ReadAck(cidApply); a.Scanned {
		// the repeat itself still has to be confirmed on the new connection
		if a.ScanTries < 2 {
			t.Fatalf("%+v", a)
		}
	}
	_ = g
	waitUntil(t, func() bool { a, _ := c.patchDir().ReadAck(cidApply); return a.Scanned }, "the rescan to be confirmed")
	time.Sleep(600 * time.Millisecond)
	if e.scanLog.count("inventory") != 2 || e.scanLog.count("patches") != 2 {
		t.Fatalf("a confirmed rescan was repeated: inventory %d patches %d", e.scanLog.count("inventory"), e.scanLog.count("patches"))
	}
	// the interrupted try is counted when the new connection was already up at the moment the wait ended
	if a, _ := c.patchDir().ReadAck(cidApply); a.ScanTries < 1 || a.ScanTries > 2 {
		t.Fatalf("%+v", a)
	}
}

// The final is written into a dead socket and never acknowledged: no rescan happens until the
// final has been resent over the new connection and acknowledged there.
func TestPostApplyRescanWaitsForTheFinalToBeAcknowledgedAfterAReconnect(t *testing.T) {
	e := newPatchEnv(t, true)
	c := e.p.client
	c.patch.rescanConfirm = 50 * time.Millisecond
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgs(), nil))
	<-e.helper.started
	// the connection is dead but the client does not know: the final is "sent" and never acked
	e.helper.release()
	waitFrame(t, e.p.frames, "patch_apply_result", isFinal)
	time.Sleep(200 * time.Millisecond)
	if e.scanLog.count("inventory")+e.scanLog.count("patches") != 0 {
		t.Fatal("rescan ran for an unacknowledged final")
	}
	dropConnection(c)
	g := reconnect(t, c)
	fin := waitFrame(t, g.frames, "patch_apply_result", isFinal)
	if e.scanLog.count("inventory")+e.scanLog.count("patches") != 0 {
		t.Fatal("rescan ran before the resent final was acknowledged")
	}
	g.conn.WriteJSON(map[string]any{"type": "result_ack", "kind": "patch_apply_result", "cid": cidApply, "seq": int(fin["result_seq"].(float64))})
	waitUntil(t, func() bool { return e.scanLog.count("inventory") == 1 && e.scanLog.count("patches") == 1 }, "the rescan after the ack")
	waitUntil(t, func() bool { a, _ := c.patchDir().ReadAck(cidApply); return a.Scanned }, "the rescan to be confirmed")
}

// A link that flaps for ever cannot make the agent rescan for ever.
func TestPostApplyRescanTriesAreBounded(t *testing.T) {
	e := newPatchEnv(t, true)
	c := e.p.client
	dir := c.patchDir()
	_ = dir.Ensure()
	// an acknowledged final whose rescan has already used up its tries
	now := time.Now().UTC().Format(time.RFC3339)
	j := &patchjournal.Journal{V: 1, CID: cidApply, Kind: "apply", CreatedAt: now, UpdatedAt: now, Helper: patchjournal.Helper{Mode: "none"}, ResultSeq: 3, Final: true,
		Result: &patchjournal.ApplyResult{Status: "succeeded"}}
	_ = dir.WriteAck(cidApply, patchjournal.Ack{AckedSeq: 3, LastSentSeq: 3, PostScan: "scheduled", ScanTries: rescanMaxTries, AckedAt: time.Now().UTC().Format(time.RFC3339)})
	if err := dir.WriteJournal(j); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { a, _ := dir.ReadAck(cidApply); return a.Scanned }, "the exhausted rescan to be closed")
	time.Sleep(100 * time.Millisecond)
	if e.scanLog.count("inventory")+e.scanLog.count("patches") != 0 {
		t.Fatal("a rescan ran beyond the bound")
	}
}

// writeAckedFinal plants an acknowledged final whose rescan is still owed (what an agent finds after a restart).
func writeAckedFinal(t *testing.T, c *Client, ack patchjournal.Ack) *patchjournal.Dir {
	t.Helper()
	dir := c.patchDir()
	_ = dir.Ensure()
	now := time.Now().UTC().Format(time.RFC3339)
	ack.AckedSeq, ack.LastSentSeq, ack.PostScan, ack.AckedAt = 3, 3, "scheduled", now
	_ = dir.WriteAck(cidApply, ack) // the ack first: the reporter lists journals
	if err := dir.WriteJournal(&patchjournal.Journal{V: 1, CID: cidApply, Kind: "apply", CreatedAt: now, UpdatedAt: now, Helper: patchjournal.Helper{Mode: "none"}, ResultSeq: 3, Final: true,
		Result: &patchjournal.ApplyResult{Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Right after a restart the leased capabilities may not have arrived yet: the owed rescan waits for them and burns no
// try (five tries used to be spent in milliseconds and the rescan was then closed without a scan having run).
func TestOwedRescanWaitsForTheScanCapabilitiesAndUsesNoTry(t *testing.T) {
	e := newPatchEnv(t, false) // no inventory:scan
	c := e.p.client
	c.patch.rescanConfirm = 30 * time.Millisecond
	for _, name := range []string{fleetsig.ScanInventory, fleetsig.ScanPatches} {
		name := name
		c.SetScanRunner(name, scanrun.New(e.rootCtx, name, func(context.Context) { e.scanLog.record(name) }))
	}
	dir := writeAckedFinal(t, c, patchjournal.Ack{})
	time.Sleep(600 * time.Millisecond) // many ticks of 20 ms
	a, _ := dir.ReadAck(cidApply)
	if a.ScanTries != 0 || a.Scanned {
		t.Fatalf("a try or the close was used up without the capability: %+v", a)
	}
	if e.scanLog.count("inventory")+e.scanLog.count("patches") != 0 {
		t.Fatal("a scan ran without the capability")
	}

	// the lease arrives
	e.p.pushFrame(t, e.a.frame(t, "caps", "caps-late", capsArgs("inventory:scan", "monitor", "patch_management:apply", "patch_management:gate", "patch_management:scan"),
		func(b map[string]any) { b["ver"] = time.Now().Unix()*1000 + 60000 })) // a lease must be newer than the one it replaces
	waitCap(t, e.p, "inventory:scan")
	waitUntil(t, func() bool { a, _ := dir.ReadAck(cidApply); return a.Scanned }, "the rescan after the capability arrived")
	if e.scanLog.count("inventory") != 1 || e.scanLog.count("patches") != 1 {
		t.Fatalf("inventory %d patches %d, want one rescan of each", e.scanLog.count("inventory"), e.scanLog.count("patches"))
	}
	if a, _ := dir.ReadAck(cidApply); a.ScanTries != 1 {
		t.Fatalf("%+v", a)
	}
}

// A drop of the connection ends the confirmation wait at once; the delay is only the upper bound.
func TestADropInterruptsTheRescanConfirmationWait(t *testing.T) {
	e := newPatchEnv(t, true)
	c := e.p.client
	c.patch.rescanConfirm = time.Hour
	dir := writeAckedFinal(t, c, patchjournal.Ack{})
	waitUntil(t, func() bool { return e.scanLog.count("inventory") == 1 && e.scanLog.count("patches") == 1 }, "the first rescan")
	time.Sleep(100 * time.Millisecond) // the goroutine is in its wait now
	dropConnection(c)
	_ = reconnect(t, c)
	waitUntil(t, func() bool { return e.scanLog.count("inventory") == 2 && e.scanLog.count("patches") == 2 }, "the repeat after the drop, long before the confirmation delay")
	if a, _ := dir.ReadAck(cidApply); a.ScanTries > 1 {
		t.Fatalf("the interrupted try counts at most once: %+v", a)
	}
}

// A drop with no new connection is not a try: the next connection starts a fresh one.
func TestADropWithoutAConnectionUsesNoTry(t *testing.T) {
	e := newPatchEnv(t, true)
	c := e.p.client
	c.patch.rescanConfirm = time.Hour
	dir := writeAckedFinal(t, c, patchjournal.Ack{})
	waitUntil(t, func() bool { return e.scanLog.count("inventory") == 1 }, "the first rescan")
	time.Sleep(100 * time.Millisecond)
	dropConnection(c)
	time.Sleep(300 * time.Millisecond)
	if a, _ := dir.ReadAck(cidApply); a.ScanTries != 0 || a.Scanned {
		t.Fatalf("%+v", a)
	}
}
