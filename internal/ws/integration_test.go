//go:build integration && linux

package ws

// The proofs the task asks for, with the REAL apt and the REAL detached helper, inside a throwaway
// Debian 13 container (scripts/integration-debian13.sh):
//
//   - the websocket is killed while the helper installs; the install finishes without it and
//     the final result is delivered after the reconnect;
//   - the agent (here: the Client, its reporter and its context) is dropped while the helper
//     installs; a NEW Client over the same state directory delivers the result;
//   - a helper that is killed is reported as interrupted;
//   - the whole signed path: patch_preview, then patch_apply, with a real rescan request.
//
// Only the gateway and the backend are played by the test (a signed frame comes from the test
// authority). What these tests do NOT prove is listed in the program report: the systemd-run
// path, a real customer host, a reboot, the real backend and gateway end to end.

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/itest"
	"github.com/sencai/sencai-agent/internal/patchjournal"
	"github.com/sencai/sencai-agent/internal/scanrun"
)

const slowAndA = `"items":[{"name":"sencai-test-slow","arch":"","min_version":"1.1","pin_version":""},{"name":"sencai-test-a","arch":"","min_version":"1.1","pin_version":""}]`

func realApplyArgs() string {
	now := time.Now().Unix()
	return `{"pkg_mgr":"apt",` + slowAndA + `,"allow_deps":[],"origin":"security_only","exclude":[],"service_restarts":"defer","window_start":` +
		itoa(now-60) + `,"window_end":` + itoa(now+7200) + `,"min_remaining_s":600,"max_run_s":3600,"restore_point":"","post_scan":true}`
}

type realEnv struct {
	*patchEnv
	scans *scanLog
}

// newRealEnv is a signed pair with the REAL package manager and helper: no seam except the
// speed of the reporter, the path of the agent binary and the time before a helper is declared dead.
func newRealEnv(t *testing.T, bin string) *realEnv {
	t.Helper()
	a := newAuthority(t)
	p := newPatchPair(t, a, "patch_management:scan", "patch_management:apply", "inventory:scan")
	c := p.client
	c.patch.starter = &patchjournal.Starter{Exe: bin, ConfigPath: c.persistPath(), SystemdDir: "/nonexistent"}
	c.patch.interval = 100 * time.Millisecond
	c.patch.deadAfter = 3 * time.Second
	c.patch.resendEvery = 2 * time.Second
	e := &realEnv{patchEnv: &patchEnv{p: p, a: a, scanLog: &scanLog{}}}
	e.rootCtx, e.cancel = context.WithCancel(context.Background())
	c.setRootContext(e.rootCtx)
	for _, name := range []string{fleetsig.ScanInventory, fleetsig.ScanPatches} {
		name := name
		c.SetScanRunner(name, scanrun.New(e.rootCtx, name, func(context.Context) { e.scanLog.record(name) }))
	}
	c.patchOnConnect()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); c.runPatchReporter(e.rootCtx) }()
	t.Cleanup(func() { e.cancel(); wg.Wait(); itest.WaitNoPackageManager(t) })
	return e
}

func journalFinal(c *Client, cid string) func() bool {
	return func() bool {
		j, err := c.patchDir().ReadJournal(cid)
		return err == nil && j.Final
	}
}

func TestIntegrationWebsocketKilledMidInstall(t *testing.T) {
	itest.Throwaway(t)
	bin := itest.AgentBin(t)
	itest.ResetHost(t)
	itest.SlowSeconds(t, "20")
	e := newRealEnv(t, bin)
	c := e.p.client

	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, realApplyArgs(), nil))
	waitFrame(t, e.p.frames, "patch_apply_progress", func(m map[string]any) bool { return m["phase"] == "accepted" })
	waitFrame(t, e.p.frames, "patch_apply_progress", func(m map[string]any) bool { return m["phase"] == "installing" })
	j, _ := c.patchDir().ReadJournal(cidApply)
	if j.Helper.Mode != "setsid" || j.Helper.PID == 0 {
		t.Fatalf("the helper must run detached from the agent: %+v", j.Helper)
	}
	if j.Helper.PID == os.Getpid() {
		t.Fatal("the helper is not this process")
	}

	// kill the websocket: server side first, as a gateway restart would, then the client side
	_ = e.p.srv.Close()
	dropConnection(c)
	killedAt := time.Now()

	// the install goes on without any connection and finishes (the postinst sleeps 20 s)
	itest.WaitFor(t, 120*time.Second, "the helper to finish while the agent has no connection", journalFinal(c, cidApply))
	if time.Since(killedAt) < 5*time.Second {
		t.Fatalf("the install ended %s after the websocket died; it should have needed the full postinst", time.Since(killedAt))
	}
	for _, p := range []string{"sencai-test-slow", "sencai-test-a"} {
		if v := itest.InstalledVersion(p); v != "1.1" {
			t.Fatalf("%s = %q after the websocket was killed mid-install", p, v)
		}
	}
	jf, _ := c.patchDir().ReadJournal(cidApply)
	if jf.Result.Status != patchjournal.StatusSucceeded || jf.Result.AppliedCount != 2 {
		t.Fatalf("%+v", jf.Result)
	}

	// the result is delivered after the reconnect, and nothing is installed a second time
	g := reconnect(t, c)
	fin := waitFrame(t, g.frames, "patch_apply_result", isFinal)
	if fin["cid"] != cidApply || fin["status"] != "succeeded" || fin["applied_count"] != float64(2) || fin["post_scan"] != "scheduled" {
		t.Fatalf("%v", fin)
	}
	items := fin["items"].([]any)
	if len(items) != 2 || items[0].(map[string]any)["status"] != "installed" || items[0].(map[string]any)["after"] != "1.1" {
		t.Fatalf("%v", items)
	}
	g.conn.WriteJSON(map[string]any{"type": "result_ack", "kind": "patch_apply_result", "cid": cidApply, "seq": int(fin["result_seq"].(float64))})
	itest.WaitFor(t, 10*time.Second, "the ack", func() bool { a, _ := c.patchDir().ReadAck(cidApply); return a.AckedSeq > 0 })
	itest.WaitFor(t, 10*time.Second, "the post-apply rescans", func() bool { return e.scanLog.count("inventory") == 1 && e.scanLog.count("patches") == 1 })
}

func TestIntegrationAgentRestartMidInstall(t *testing.T) {
	itest.Throwaway(t)
	bin := itest.AgentBin(t)
	itest.ResetHost(t)
	itest.SlowSeconds(t, "15")
	e := newRealEnv(t, bin)
	c := e.p.client
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, realApplyArgs(), nil))
	waitFrame(t, e.p.frames, "patch_apply_progress", func(m map[string]any) bool { return m["phase"] == "installing" })
	j, _ := c.patchDir().ReadJournal(cidApply)

	// the agent goes away: reporter, context, connection, the whole Client
	e.cancel()
	dropConnection(c)
	_ = e.p.srv.Close()
	if _, err := os.Stat("/proc/" + itoa(int64(j.Helper.PID))); err != nil {
		t.Fatalf("the helper must outlive the agent: %v", err)
	}
	itest.WaitFor(t, 120*time.Second, "the helper to finish with no agent running", journalFinal(c, cidApply))

	// a new agent process over the same state directory
	c2 := &Client{cfg: c.cfg, agentVersion: "0.9.0-ws-test", configPath: c.configPath}
	c2.patch.interval = 100 * time.Millisecond
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	c2.setRootContext(ctx2)
	g := reconnect(t, c2)
	go c2.runPatchReporter(ctx2)
	fin := waitFrame(t, g.frames, "patch_apply_result", isFinal)
	if fin["cid"] != cidApply || fin["status"] != "succeeded" || fin["applied_count"] != float64(2) {
		t.Fatalf("%v", fin)
	}
	for _, p := range []string{"sencai-test-slow", "sencai-test-a"} {
		if v := itest.InstalledVersion(p); v != "1.1" {
			t.Fatalf("%s = %q", p, v)
		}
	}
	cancel2()
	itest.WaitNoPackageManager(t)
}

func TestIntegrationAKilledHelperIsReportedInterrupted(t *testing.T) {
	itest.Throwaway(t)
	bin := itest.AgentBin(t)
	itest.ResetHost(t)
	itest.SlowSeconds(t, "10")
	e := newRealEnv(t, bin)
	c := e.p.client
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, realApplyArgs(), nil))
	waitFrame(t, e.p.frames, "patch_apply_progress", func(m map[string]any) bool { return m["phase"] == "installing" })
	j, _ := c.patchDir().ReadJournal(cidApply)
	if err := syscall.Kill(j.Helper.PID, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	fin := waitFrame(t, e.p.frames, "patch_apply_result", isFinal)
	if fin["status"] != "interrupted" || fin["reason"] != "helper_exited" || fin["cid"] != cidApply {
		t.Fatalf("%v", fin)
	}
	t.Logf("interrupted result: dpkg_audit=%q restart=%v", fin["dpkg_audit"], fin["restart"])
	if _, ok := fin["restart"].(map[string]any); !ok {
		t.Fatalf("%v", fin)
	}
	// the apt that the dead helper had started is not ours to kill; it finishes by itself
	itest.WaitNoPackageManager(t)
}

func TestIntegrationPreviewThenApplyOverTheSignedPath(t *testing.T) {
	itest.Throwaway(t)
	bin := itest.AgentBin(t)
	itest.ResetHost(t)
	e := newRealEnv(t, bin)
	c := e.p.client

	e.p.pushFrame(t, e.a.frame(t, "patch_preview", "pv-it-1",
		`{"pkg_mgr":"apt","items":[{"name":"sencai-test-user","arch":"","min_version":"1.1","pin_version":""}],"origin":"security_only","exclude":[],"refresh":true}`, nil))
	pv := waitFrame(t, e.p.frames, "patch_preview_result", nil)
	if pv["status"] != "completed" || pv["refreshed"] != true || pv["cid"] != "pv-it-1" {
		t.Fatalf("%v", pv)
	}
	deps := pv["deps"].([]any)
	if len(deps) != 1 || deps[0].(map[string]any)["name"] != "sencai-test-lib" {
		t.Fatalf("%v", pv)
	}
	if itest.InstalledVersion("sencai-test-user") != "1.0" {
		t.Fatal("a preview installs nothing")
	}

	now := time.Now().Unix()
	args := `{"pkg_mgr":"apt","items":[{"name":"sencai-test-user","arch":"","min_version":"1.1","pin_version":""}],"allow_deps":["sencai-test-lib"],"origin":"security_only","exclude":[],"service_restarts":"defer","window_start":` +
		itoa(now-60) + `,"window_end":` + itoa(now+7200) + `,"min_remaining_s":600,"max_run_s":3600,"restore_point":"","post_scan":true}`
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply2, args, nil))
	fin := waitFrame(t, e.p.frames, "patch_apply_result", isFinal)
	if fin["status"] != "succeeded" || fin["applied_count"] != float64(1) || fin["cid"] != cidApply2 {
		t.Fatalf("%v", fin)
	}
	if itest.InstalledVersion("sencai-test-user") != "1.1" || itest.InstalledVersion("sencai-test-lib") != "1.1" {
		t.Fatal("the packages were not upgraded")
	}
	if itest.Manual(t, "sencai-test-lib") {
		t.Fatal("the dependency must stay automatic")
	}
	// the work counter is back to zero and the journal is on disk with the right mode
	itest.WaitFor(t, 10*time.Second, "busy() to clear", func() bool { return !c.busy() })
	st, err := os.Stat(filepath.Join(c.patchDir().Path(), cidApply2+".json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", err, st)
	}
}
