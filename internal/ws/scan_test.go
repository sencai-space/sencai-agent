package ws

import (
	"context"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/scanrun"
)

// VM-204: a verified "scan" command runs the inventory and/or patch scan now. These
// tests drive the real read loop with a real verifier; the scans themselves are
// replaced by counters so nothing touches the host.

type scanSpy struct {
	inventory, patches atomic.Int32
	hold               chan struct{} // when non-nil, the inventory job waits for a receive
	started            chan struct{}
}

func newScanPair(t *testing.T, a *authority, caps ...string) (*wsPair, *scanSpy) {
	t.Helper()
	p := newSignedPair(t, a, fleetsig.ModeRequired)
	spy := &scanSpy{started: make(chan struct{}, 16)}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	p.client.SetScanRunner(fleetsig.ScanInventory, scanrun.New(ctx, "inventory", func(context.Context) {
		spy.inventory.Add(1)
		spy.started <- struct{}{}
		if spy.hold != nil {
			<-spy.hold
		}
	}))
	p.client.SetScanRunner(fleetsig.ScanPatches, scanrun.New(ctx, "patches", func(context.Context) {
		spy.patches.Add(1)
	}))
	if len(caps) > 0 {
		all := append(append([]string(nil), caps...), "monitor")
		sort.Strings(all) // the signed capability list must be ascending
		p.pushFrame(t, a.frame(t, "caps", "caps-scan", capsArgs(all...), nil))
		waitCap(t, p, caps[0])
	}
	return p, spy
}

func (s *scanSpy) waitInventory(t *testing.T, n int32) {
	t.Helper()
	waitFor(t, "the inventory scan to run", func() bool { return s.inventory.Load() >= n })
}

func settle() { time.Sleep(250 * time.Millisecond) }

func TestSignedScanRunsTheNamedScansNowAndOnlyThose(t *testing.T) {
	a := newAuthority(t)
	p, spy := newScanPair(t, a, "inventory:scan", "patch_management:scan")

	p.pushFrame(t, a.frame(t, "scan", "scan-1", `{"scans":["inventory"]}`, nil))
	spy.waitInventory(t, 1)
	settle()
	if spy.patches.Load() != 0 {
		t.Fatal("the patch scan ran although only the inventory was requested")
	}

	p.pushFrame(t, a.frame(t, "scan", "scan-2", `{"scans":["inventory","patches"]}`, nil))
	waitFor(t, "both scans", func() bool { return spy.patches.Load() == 1 && spy.inventory.Load() == 2 })
}

func TestScanWithoutTheLocalCapabilityRunsNothing(t *testing.T) {
	a := newAuthority(t)
	// only the inventory capability is granted
	p, spy := newScanPair(t, a, "inventory:scan")
	logs := captureLog(t)

	p.pushFrame(t, a.frame(t, "scan", "scan-1", `{"scans":["patches"]}`, nil))
	settle()
	if spy.patches.Load() != 0 {
		t.Fatal("the patch scan ran without patch_management:scan")
	}
	if !strings.Contains(logs.String(), "patch_management:scan") {
		t.Fatalf("the refusal must say which capability is missing: %s", logs.String())
	}

	// a grant-less agent runs nothing at all
	p2, spy2 := newScanPair(t, a)
	p2.pushFrame(t, a.frame(t, "scan", "scan-2", `{"scans":["inventory","patches"]}`, nil))
	settle()
	if spy2.inventory.Load() != 0 || spy2.patches.Load() != 0 {
		t.Fatal("a scan ran on an agent that holds no scan capability")
	}
}

// A hostile gateway has no signing key. It cannot make the agent scan with an unsigned
// frame of any shape, a replayed or forged envelope, or one meant for another agent.
func TestScanCannotBeRequestedWithoutAValidSignature(t *testing.T) {
	a := newAuthority(t)
	p, spy := newScanPair(t, a, "inventory:scan", "patch_management:scan")

	good := a.frame(t, "scan", "scan-ok", `{"scans":["inventory"]}`, nil)
	attacks := map[string][]byte{
		"unsigned scan":        mustJSON(map[string]any{"type": "scan", "scans": []string{"inventory"}}),
		"unsigned scan_now":    mustJSON(map[string]any{"type": "scan_now"}),
		"unsigned run_scan":    mustJSON(map[string]any{"type": "run_scan", "scans": []string{"inventory", "patches"}}),
		"another agent":        a.frame(t, "scan", "x2", `{"scans":["inventory"]}`, func(b map[string]any) { b["aid"] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }),
		"expired":              a.frame(t, "scan", "x3", `{"scans":["inventory"]}`, func(b map[string]any) { b["iat"] = time.Now().Unix() - 1000; b["exp"] = time.Now().Unix() - 700 }),
		"an unknown scan name": a.frame(t, "scan", "x4", `{"scans":["cis"]}`, nil),
		"too long a lifetime":  a.frame(t, "scan", "x5", `{"scans":["inventory"]}`, func(b map[string]any) { b["exp"] = time.Now().Unix() + 3000 }),
	}
	for _, frame := range attacks {
		p.pushFrame(t, frame)
	}
	settle()
	if spy.inventory.Load() != 0 || spy.patches.Load() != 0 {
		t.Fatalf("a refused frame started a scan (inventory %d, patches %d)", spy.inventory.Load(), spy.patches.Load())
	}

	p.pushFrame(t, good)
	spy.waitInventory(t, 1)
	// the same bytes again: replay, nothing runs
	p.pushFrame(t, good)
	settle()
	if spy.inventory.Load() != 1 {
		t.Fatalf("a replayed scan envelope ran again (%d runs)", spy.inventory.Load())
	}
	st := p.client.fleet.Status("v")
	if st.Rej[fleetsig.UnsignedRefused] != 0 {
		// an unsigned frame of an unknown type is IGNORED, not a refusal of a privileged one
		t.Logf("unsigned refusals: %d", st.Rej[fleetsig.UnsignedRefused])
	}
	if st.Rej[fleetsig.Replay] != 1 || st.Rej[fleetsig.WrongAgent] != 1 || st.Rej[fleetsig.Expired] != 1 {
		t.Fatalf("the refusals are not accounted: %v", st.Rej)
	}
}

// A request that arrives while a scan runs is coalesced: no second scan side by side;
// one follow-up starts after the running one, so its measurement post-dates the request.
func TestScanRequestedWhileAScanRunsIsCoalescedAndSaysSo(t *testing.T) {
	a := newAuthority(t)
	p, spy := newScanPair(t, a, "inventory:scan")
	spy.hold = make(chan struct{})
	logs := captureLog(t)

	p.pushFrame(t, a.frame(t, "scan", "scan-1", `{"scans":["inventory"]}`, nil))
	<-spy.started
	p.pushFrame(t, a.frame(t, "scan", "scan-2", `{"scans":["inventory"]}`, nil))
	p.pushFrame(t, a.frame(t, "scan", "scan-3", `{"scans":["inventory"]}`, nil))
	waitFor(t, "the coalesced note", func() bool { return strings.Contains(logs.String(), "coalesced") })
	settle()
	if spy.inventory.Load() != 1 {
		t.Fatalf("%d scans ran at once, want 1", spy.inventory.Load())
	}
	spy.hold <- struct{}{} // the first scan ends
	<-spy.started          // exactly one follow-up
	spy.hold <- struct{}{}
	settle()
	if spy.inventory.Load() != 2 {
		t.Fatalf("%d scans in total, want 2 (the running one and one follow-up for the two later requests)", spy.inventory.Load())
	}
	if !strings.Contains(logs.String(), "started") {
		t.Fatalf("the first request must say it started a scan: %s", logs.String())
	}
}

// An agent built without a runner for a scan (a test, a future scan name) says so and
// stays up.
func TestScanWithoutARunnerIsLoggedNotFatal(t *testing.T) {
	a := newAuthority(t)
	p := newSignedPair(t, a, fleetsig.ModeRequired)
	logs := captureLog(t)
	p.pushFrame(t, a.frame(t, "caps", "caps-1", capsArgs("inventory:scan", "monitor"), nil))
	waitCap(t, p, "inventory:scan")
	p.pushFrame(t, a.frame(t, "scan", "scan-1", `{"scans":["inventory"]}`, nil))
	waitFor(t, "the log line", func() bool { return strings.Contains(logs.String(), "no runner") })
}

// VM-204 debt: a scan is work an update has to wait for. TrackWork is what cmd/start.go
// puts around every scan job, so the work counter (and so busy(), which the update's
// drain waits on) is non-zero for exactly as long as the job runs.
func TestTrackWorkMakesTheClientBusyWhileAScanRuns(t *testing.T) {
	c := &Client{}
	if c.busy() {
		t.Fatal("a fresh client must not be busy")
	}
	done := c.TrackWork()
	if !c.busy() {
		t.Fatal("a tracked scan must make the client busy, otherwise an update does not wait for it")
	}
	done()
	if c.busy() {
		t.Fatal("the client must be idle again once the scan ended")
	}
	var nilClient *Client
	nilClient.TrackWork()() // a nil client (a test, a build without a gateway) must not panic
}
