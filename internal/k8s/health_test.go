package k8s

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeClock drives Health's staleness windows without sleeping. Health's
// `now` field exists exactly for this (see health.go) — every window in
// that file is measured in multiples of the heartbeat interval, and the
// production floors (90s readiness / 2min liveness) are far too long to
// wait out in a unit test.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

// newTestHealth builds a Health wired to a controllable clock.
func newTestHealth(t *testing.T, interval time.Duration) (*Health, *fakeClock) {
	t.Helper()
	clock := &fakeClock{t: time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)}
	h := NewHealth(interval)
	h.now = clock.now
	h.startedAt = clock.t
	h.lastProgressAt = clock.t
	return h, clock
}

func TestHealth_NotReadyBeforeRegistration(t *testing.T) {
	h, _ := newTestHealth(t, 30*time.Second)

	ready, report := h.Ready()
	if ready {
		t.Fatal("a process that has never registered must not report Ready — that is exactly the " +
			"'running and doing nothing' state this package exists to make visible")
	}
	if report.Registered {
		t.Errorf("registered = true before any registration; report = %+v", report)
	}
	if !strings.Contains(report.Detail, "not registered") {
		t.Errorf("detail %q does not say why the pod is NotReady", report.Detail)
	}
	// Liveness must still pass — a pod still inside its registration
	// backoff is not wedged, and restarting it would not help.
	if alive, _ := h.Live(); !alive {
		t.Error("liveness failed before registration completed; a restart cannot speed up registration")
	}
}

func TestHealth_ReadyAfterRegistrationBeforeFirstHeartbeat(t *testing.T) {
	h, clock := newTestHealth(t, 30*time.Second)
	h.MarkRegistered()

	// The first heartbeat tick is one full interval away; the pod must
	// not be falsely NotReady for that whole window.
	clock.advance(29 * time.Second)
	ready, report := h.Ready()
	if !ready {
		t.Fatalf("NotReady %s after registration but before the first heartbeat tick: %+v", 29*time.Second, report)
	}
	if !report.Registered {
		t.Error("registered = false after MarkRegistered")
	}
	if report.SecondsSinceLastHeartbeatOk != nil {
		t.Errorf("secondsSinceLastHeartbeatOk reported (%d) before any heartbeat was ever accepted — "+
			"never-measured must stay distinguishable from measured-zero", *report.SecondsSinceLastHeartbeatOk)
	}
}

func TestHealth_NotReadyAfterHeartbeatSilence(t *testing.T) {
	h, clock := newTestHealth(t, 30*time.Second)
	h.MarkRegistered()
	h.MarkHeartbeat(nil)

	// Inside the window (3 × 30s = 90s) a couple of missed heartbeats
	// must not flap the pod NotReady.
	clock.advance(80 * time.Second)
	h.MarkHeartbeat(errors.New("heartbeat failed: backend returned 500: boom"))
	if ready, report := h.Ready(); !ready {
		t.Fatalf("flapped NotReady after a single failed heartbeat inside the window: %+v", report)
	}

	// Past the window it must fail, and say why.
	clock.advance(20 * time.Second)
	ready, report := h.Ready()
	if ready {
		t.Fatalf("still Ready %s after the last accepted heartbeat (window %s)", 100*time.Second, h.readinessWindow())
	}
	if !strings.Contains(report.Detail, "no heartbeat accepted") {
		t.Errorf("detail %q does not explain the failure", report.Detail)
	}
	if report.LastHeartbeatError == "" {
		t.Error("lastHeartbeatError empty — the operator gets no reason from `kubectl describe pod`")
	}
	if report.HeartbeatsFailed != 1 || report.HeartbeatsOk != 1 {
		t.Errorf("counters wrong: ok=%d failed=%d, want ok=1 failed=1", report.HeartbeatsOk, report.HeartbeatsFailed)
	}
}

func TestHealth_ReadyAgainAfterRecovery(t *testing.T) {
	h, clock := newTestHealth(t, 30*time.Second)
	h.MarkRegistered()
	clock.advance(5 * time.Minute)
	if ready, _ := h.Ready(); ready {
		t.Fatal("precondition failed: expected NotReady after 5 minutes of silence")
	}

	h.MarkHeartbeat(nil)
	ready, report := h.Ready()
	if !ready {
		t.Fatalf("still NotReady after a heartbeat the backend accepted: %+v", report)
	}
	if report.LastHeartbeatError != "" {
		t.Errorf("stale error text %q survived a successful heartbeat", report.LastHeartbeatError)
	}
	if report.SecondsSinceLastHeartbeatOk == nil || *report.SecondsSinceLastHeartbeatOk != 0 {
		t.Errorf("secondsSinceLastHeartbeatOk = %v, want 0", report.SecondsSinceLastHeartbeatOk)
	}
}

func TestHealth_LivenessSurvivesTotalBackendOutage(t *testing.T) {
	h, clock := newTestHealth(t, 30*time.Second)
	h.MarkRegistered()

	// Simulate an hour of the backend being down: every heartbeat fails,
	// but the loop keeps attempting them. Liveness must hold — restarting
	// this pod cannot fix a backend outage, and a liveness probe that
	// says otherwise turns one incident into a fleet-wide crash loop.
	for i := 0; i < 120; i++ {
		clock.advance(30 * time.Second)
		h.MarkHeartbeat(errors.New("heartbeat request failed: connection refused"))
	}
	if alive, report := h.Live(); !alive {
		t.Fatalf("liveness failed purely because the backend was unreachable: %+v", report)
	}
	if ready, _ := h.Ready(); ready {
		t.Error("readiness stayed true through an hour of rejected heartbeats — the probe is not measuring anything")
	}
}

func TestHealth_LivenessFailsWhenLoopWedges(t *testing.T) {
	h, clock := newTestHealth(t, 30*time.Second)
	h.MarkRegistered()
	h.MarkHeartbeat(nil)

	// Nothing at all recorded from here on: no heartbeat attempt, no
	// registration attempt. That is a wedged process, and a restart does
	// fix it.
	clock.advance(h.livenessWindow() + time.Second)
	alive, report := h.Live()
	if alive {
		t.Fatalf("liveness still passing %s after the loop stopped advancing", h.livenessWindow()+time.Second)
	}
	if !strings.Contains(report.Detail, "wedged") {
		t.Errorf("detail %q does not identify the wedged-loop case", report.Detail)
	}
}

func TestHealth_LivenessWindowNeverShrinksBelowFloor(t *testing.T) {
	// A test/dev deployment with a 1s heartbeat interval must not get a
	// 4-second liveness window — that would restart the pod over one slow
	// API call.
	h, _ := newTestHealth(t, time.Second)
	if got := h.livenessWindow(); got != 2*time.Minute {
		t.Errorf("livenessWindow() = %s at a 1s interval, want the 2m floor", got)
	}
	if got := h.readinessWindow(); got != 90*time.Second {
		t.Errorf("readinessWindow() = %s at a 1s interval, want the 90s floor", got)
	}

	// A deliberately slow heartbeat scales the windows up instead.
	slow, _ := newTestHealth(t, 10*time.Minute)
	if got := slow.livenessWindow(); got != 40*time.Minute {
		t.Errorf("livenessWindow() = %s at a 10m interval, want 40m", got)
	}
	if got := slow.readinessWindow(); got != 30*time.Minute {
		t.Errorf("readinessWindow() = %s at a 10m interval, want 30m", got)
	}
}

func TestHealth_EndpointsReturnRealStatusCodes(t *testing.T) {
	h, clock := newTestHealth(t, 30*time.Second)
	srv := httptest.NewServer(h.Handler())
	defer srv.Close()

	get := func(path string) (int, healthReport) {
		t.Helper()
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		var report healthReport
		if err := json.NewDecoder(resp.Body).Decode(&report); err != nil {
			t.Fatalf("decode %s body: %v", path, err)
		}
		return resp.StatusCode, report
	}

	// Before registration: liveness 200, readiness 503 — the whole point
	// of splitting them.
	if code, _ := get("/healthz"); code != http.StatusOK {
		t.Errorf("GET /healthz = %d before registration, want 200", code)
	}
	if code, report := get("/readyz"); code != http.StatusServiceUnavailable {
		t.Errorf("GET /readyz = %d before registration, want 503; report = %+v", code, report)
	}

	h.MarkRegistered()
	h.MarkHeartbeat(nil)
	if code, report := get("/readyz"); code != http.StatusOK {
		t.Errorf("GET /readyz = %d after a successful heartbeat, want 200; report = %+v", code, report)
	}

	clock.advance(2 * time.Hour)
	code, report := get("/readyz")
	if code != http.StatusServiceUnavailable {
		t.Errorf("GET /readyz = %d after 2h of silence, want 503", code)
	}
	if report.Status != "unready" {
		t.Errorf("status = %q, want %q", report.Status, "unready")
	}
	if code, _ := get("/healthz"); code != http.StatusServiceUnavailable {
		t.Errorf("GET /healthz = %d after 2h with no loop progress, want 503", code)
	}
}

func TestHealth_ProbeBodyNeverCarriesCredentials(t *testing.T) {
	h, _ := newTestHealth(t, 30*time.Second)
	h.MarkRegistered()
	// The heartbeat error text is the only free-form string that reaches
	// the probe body. Even a pathological backend response must not blow
	// it up, and nothing this package stores contains a token in the
	// first place (Health takes no agentId/token argument at all).
	h.MarkHeartbeat(errors.New(strings.Repeat("x", 4096)))

	_, report := h.Ready()
	if len(report.LastHeartbeatError) > maxHealthErrorLen+len("…") {
		t.Errorf("lastHeartbeatError not truncated: %d bytes", len(report.LastHeartbeatError))
	}

	body, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	for _, forbidden := range []string{"connectionToken", "registrationToken", "agentId"} {
		if strings.Contains(string(body), forbidden) {
			t.Errorf("probe body contains %q — the body is readable by anything that can reach the pod IP: %s",
				forbidden, body)
		}
	}
}

func TestHealth_NilReceiverIsNoOp(t *testing.T) {
	var h *Health
	// Deps.Health is optional; every call site must survive it being nil.
	h.MarkProgress()
	h.MarkRegistered()
	h.MarkHeartbeat(errors.New("boom"))
	if alive, _ := h.Live(); !alive {
		t.Error("nil Health reported not alive")
	}
	if ready, _ := h.Ready(); !ready {
		t.Error("nil Health reported not ready")
	}
}
