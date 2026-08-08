package ws

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sencai/sencai-agent/internal/cis"
	"github.com/sencai/sencai-agent/internal/config"
	"github.com/sencai/sencai-agent/internal/inventory"
	"github.com/sencai/sencai-agent/internal/patch"
	"github.com/sencai/sencai-agent/internal/probe"
	"github.com/sencai/sencai-agent/internal/update"
)

// newTestClient spins up a real (loopback, no TLS) WebSocket pair and
// returns a *Client whose conn is the "agent" side, plus a function to read
// the next JSON frame the code under test writes back (the "gateway" side).
// Exercising handleExec/handleQuarantine/handleQuarantineRelease against a
// real *websocket.Conn (rather than trying to fake the concrete gorilla
// type) keeps the test honest about the exact wire frames produced.
func newTestClient(t *testing.T, caps []string) (*Client, func(t *testing.T) map[string]any) {
	t.Helper()

	upgrader := websocket.Upgrader{}
	msgCh := make(chan []byte, 8)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		go func() {
			for {
				_, data, err := conn.ReadMessage()
				if err != nil {
					return
				}
				msgCh <- data
			}
		}()
	}))
	t.Cleanup(srv.Close)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	clientConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial test server: %v", err)
	}
	t.Cleanup(func() { _ = clientConn.Close() })

	c := &Client{
		cfg: &config.Config{
			AgentID:      "test-agent-1",
			Capabilities: caps,
		},
		conn: clientConn,
	}

	readNext := func(t *testing.T) map[string]any {
		t.Helper()
		select {
		case data := <-msgCh:
			var m map[string]any
			if err := json.Unmarshal(data, &m); err != nil {
				t.Fatalf("unmarshal frame: %v (data: %s)", err, data)
			}
			return m
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for frame")
			return nil
		}
	}

	return c, readNext
}

func TestHandleExec_DeniedWithoutCapability(t *testing.T) {
	c, readNext := newTestClient(t, nil)

	c.handleExec(context.Background(), serverMsg{
		Type:     "exec",
		Command:  "true",
		ResultID: "r1",
	})

	got := readNext(t)
	if got["type"] != "exec_result" {
		t.Errorf("type = %v, want exec_result", got["type"])
	}
	if got["status"] != "blocked" {
		t.Errorf("status = %v, want blocked", got["status"])
	}
	if got["result_id"] != "r1" {
		t.Errorf("result_id = %v, want r1", got["result_id"])
	}
}

// TestHandleExec_MissingResultIDIsIgnored asserts handleExec writes nothing
// at all when result_id is missing — done indirectly (rather than racing a
// timeout against "nothing arrives") by immediately following it with a
// well-formed request and checking that the ONE frame that does arrive is
// the second request's, not a leaked frame from the first.
func TestHandleExec_MissingResultIDIsIgnored(t *testing.T) {
	c, readNext := newTestClient(t, []string{"exec"})

	c.handleExec(context.Background(), serverMsg{Type: "exec", Command: "true"})
	c.handleExec(context.Background(), serverMsg{Type: "exec", Command: "true", ResultID: "r2"})

	got := readNext(t)
	if got["result_id"] != "r2" {
		t.Fatalf("result_id = %v, want r2 (a frame for the missing-result_id request would break ordering)", got["result_id"])
	}
}

func TestHandleExec_RunsWhitelistedCapabilityCommand(t *testing.T) {
	c, readNext := newTestClient(t, []string{"exec"})

	c.handleExec(context.Background(), serverMsg{
		Type:     "exec",
		Command:  "/bin/echo hello world",
		ResultID: "r3",
	})

	got := readNext(t)
	if got["type"] != "exec_result" {
		t.Errorf("type = %v, want exec_result", got["type"])
	}
	if got["status"] != "completed" {
		t.Errorf("status = %v, want completed", got["status"])
	}
	if got["exit_code"] != float64(0) {
		t.Errorf("exit_code = %v, want 0", got["exit_code"])
	}
	if stdout, _ := got["stdout"].(string); !strings.Contains(stdout, "hello world") {
		t.Errorf("stdout = %q, want it to contain %q", stdout, "hello world")
	}
}

func TestHandleExec_CommandNotFoundReportsFailure(t *testing.T) {
	c, readNext := newTestClient(t, []string{"exec"})

	c.handleExec(context.Background(), serverMsg{
		Type:     "exec",
		Command:  "/definitely/not/a/real/binary-xyz-123",
		ResultID: "r4",
	})

	got := readNext(t)
	if got["status"] != "failed" {
		t.Errorf("status = %v, want failed", got["status"])
	}
	if got["exit_code"] != float64(-1) {
		t.Errorf("exit_code = %v, want -1", got["exit_code"])
	}
}

func TestHandleExec_EmptyCommandReportsFailure(t *testing.T) {
	c, readNext := newTestClient(t, []string{"exec"})

	c.handleExec(context.Background(), serverMsg{
		Type:     "exec",
		Command:  "   ",
		ResultID: "r5",
	})

	got := readNext(t)
	if got["status"] != "failed" {
		t.Errorf("status = %v, want failed", got["status"])
	}
}

func TestHandleQuarantine_DeniedWithoutCapability(t *testing.T) {
	c, readNext := newTestClient(t, nil)

	c.handleQuarantine("manual_trigger")

	got := readNext(t)
	if got["type"] != "quarantine" {
		t.Errorf("type = %v, want quarantine", got["type"])
	}
	if got["success"] != false {
		t.Errorf("success = %v, want false", got["success"])
	}
	if errStr, _ := got["error"].(string); !strings.Contains(errStr, "quarantine:isolate") {
		t.Errorf("error = %q, want it to mention the missing capability", errStr)
	}
}

func TestHandleQuarantineRelease_DeniedWithoutCapability(t *testing.T) {
	c, readNext := newTestClient(t, nil)

	c.handleQuarantineRelease("operator_release")

	got := readNext(t)
	if got["type"] != "quarantine_release" {
		t.Errorf("type = %v, want quarantine_release", got["type"])
	}
	if got["success"] != false {
		t.Errorf("success = %v, want false", got["success"])
	}
	if errStr, _ := got["error"].(string); !strings.Contains(errStr, "quarantine:release") {
		t.Errorf("error = %q, want it to mention the missing capability", errStr)
	}
}

// TestHandleQuarantine_GrantedButOperationFailsIsReported exercises the
// real (unmocked) internal/quarantine.SetQuarantine path with the
// capability granted. The Go test container has no iptables binary at all
// (verified: golang:1.22-alpine ships without it), so this is a genuine,
// not simulated, "iptables unavailable" failure — the point of the test is
// that this real failure is surfaced back over the ack (success=false,
// non-empty error), never swallowed into a false "success".
func TestHandleQuarantine_GrantedButOperationFailsIsReported(t *testing.T) {
	c, readNext := newTestClient(t, []string{"quarantine:isolate"})

	c.handleQuarantine("manual_trigger")

	got := readNext(t)
	if got["type"] != "quarantine" {
		t.Errorf("type = %v, want quarantine", got["type"])
	}
	if got["success"] != false {
		t.Errorf("success = %v, want false (no iptables in this environment)", got["success"])
	}
	if errStr, _ := got["error"].(string); errStr == "" {
		t.Error("expected a non-empty error explaining the real failure")
	}
}

// TestSendPatchScanResult_DeniedWithoutCapabilitySendsNothing proves the
// denied call writes no frame at all: it is followed, on the SAME client,
// by a granted call with a distinguishing field, and the one frame that
// does arrive must be the second call's — not a leaked frame from the
// first (same technique as TestHandleExec_MissingResultIDIsIgnored above).
func TestSendPatchScanResult_DeniedWithoutCapabilitySendsNothing(t *testing.T) {
	c, readNext := newTestClient(t, nil)

	c.SendPatchScanResult(patch.ScanResult{PackageMgr: "apt"})
	c.cfg.Capabilities = []string{"patch_management:scan"}
	c.SendPatchScanResult(patch.ScanResult{PackageMgr: "dnf"})

	got := readNext(t)
	if got["type"] != "patch_scan_result" {
		t.Errorf("type = %v, want patch_scan_result", got["type"])
	}
	if got["package_mgr"] != "dnf" {
		t.Errorf("package_mgr = %v, want dnf (proves the FIRST, denied call sent nothing)", got["package_mgr"])
	}
}

func TestSendPatchScanResult_SendsWhenCapabilityGranted(t *testing.T) {
	c, readNext := newTestClient(t, []string{"patch_management:scan"})

	c.SendPatchScanResult(patch.ScanResult{
		PackageMgr: "apt",
		Packages:   []patch.PackageInfo{{Name: "curl", NewVersion: "8.0", Severity: "security"}},
	})

	got := readNext(t)
	if got["type"] != "patch_scan_result" {
		t.Errorf("type = %v, want patch_scan_result", got["type"])
	}
	if got["agent_id"] != "test-agent-1" {
		t.Errorf("agent_id = %v, want test-agent-1", got["agent_id"])
	}
	if got["package_mgr"] != "apt" {
		t.Errorf("package_mgr = %v, want apt", got["package_mgr"])
	}
	packages, _ := got["packages"].([]any)
	if len(packages) != 1 {
		t.Fatalf("packages = %v, want exactly 1 entry", got["packages"])
	}
}

func TestSendInventoryResult_DeniedWithoutCapabilitySendsNothing(t *testing.T) {
	c, readNext := newTestClient(t, nil)

	c.SendInventoryResult(inventory.ScanResult{Error: "denied-attempt"})
	c.cfg.Capabilities = []string{"inventory:scan"}
	c.SendInventoryResult(inventory.ScanResult{Error: "granted-attempt"})

	got := readNext(t)
	if got["type"] != "inventory_result" {
		t.Errorf("type = %v, want inventory_result", got["type"])
	}
	if got["error"] != "granted-attempt" {
		t.Errorf("error = %v, want granted-attempt (proves the FIRST, denied call sent nothing)", got["error"])
	}
}

func TestSendInventoryResult_SendsWhenCapabilityGranted(t *testing.T) {
	c, readNext := newTestClient(t, []string{"inventory:scan"})

	c.SendInventoryResult(inventory.ScanResult{
		Packages: []inventory.Package{{Name: "openssl", Version: "3.0.2", Source: "dpkg"}},
	})

	got := readNext(t)
	if got["type"] != "inventory_result" {
		t.Errorf("type = %v, want inventory_result", got["type"])
	}
	if got["agent_id"] != "test-agent-1" {
		t.Errorf("agent_id = %v, want test-agent-1", got["agent_id"])
	}
	packages, _ := got["packages"].([]any)
	if len(packages) != 1 {
		t.Fatalf("packages = %v, want exactly 1 entry", got["packages"])
	}
}

func TestSendCISScanResult_DeniedWithoutCapabilitySendsNothing(t *testing.T) {
	c, readNext := newTestClient(t, nil)

	c.SendCISScanResult(cis.ScanResult{HardeningScore: 1})
	c.cfg.Capabilities = []string{"cis:scan"}
	c.SendCISScanResult(cis.ScanResult{HardeningScore: 77})

	got := readNext(t)
	if got["type"] != "cis_scan_result" {
		t.Errorf("type = %v, want cis_scan_result", got["type"])
	}
	if got["hardening_score"] != float64(77) {
		t.Errorf("hardening_score = %v, want 77 (proves the FIRST, denied call sent nothing)", got["hardening_score"])
	}
}

func TestSendCISScanResult_SendsWhenCapabilityGranted(t *testing.T) {
	c, readNext := newTestClient(t, []string{"cis:scan"})

	c.SendCISScanResult(cis.ScanResult{
		HardeningScore: 68,
		TotalTests:     208,
		Warnings:       []cis.Finding{{ID: "SSH-7408", Message: "Consider hardening SSH configuration"}},
	})

	got := readNext(t)
	if got["type"] != "cis_scan_result" {
		t.Errorf("type = %v, want cis_scan_result", got["type"])
	}
	if got["agent_id"] != "test-agent-1" {
		t.Errorf("agent_id = %v, want test-agent-1", got["agent_id"])
	}
	if got["hardening_score"] != float64(68) {
		t.Errorf("hardening_score = %v, want 68", got["hardening_score"])
	}
	warnings, _ := got["warnings"].([]any)
	if len(warnings) != 1 {
		t.Fatalf("warnings = %v, want exactly 1 entry", got["warnings"])
	}
}

// TestHandleProbesUpdate_FiltersDisallowedAndPersists exercises Modul B's
// FLEET.B.05 fail-closed contract: a probes_update batch mixing an
// allowlisted and a non-allowlisted binary must keep only the allowlisted
// one in cfg.Probes, and persist that filtered set to disk (config.Save) —
// using a temp-dir configPath rather than the real
// config.DefaultConfigPath, so this test never touches /etc/sencai-agent.
func TestHandleProbesUpdate_FiltersDisallowedAndPersists(t *testing.T) {
	c := &Client{
		cfg:        &config.Config{AgentID: "test-agent-1"},
		configPath: filepath.Join(t.TempDir(), "config.yaml"),
	}

	c.handleProbesUpdate([]probe.ProbeDefinition{
		{ID: "allowed-1", Name: "docker version", Binary: "docker", Args: []string{"version"}, IntervalMinutes: 60},
		{ID: "denied-1", Name: "shell escape attempt", Binary: "bash", Args: []string{"-c", "id"}, IntervalMinutes: 60},
	})

	if len(c.cfg.Probes) != 1 {
		t.Fatalf("cfg.Probes = %+v, want exactly 1 (disallowed binary must be dropped)", c.cfg.Probes)
	}
	if c.cfg.Probes[0].ID != "allowed-1" {
		t.Errorf("cfg.Probes[0].ID = %q, want allowed-1", c.cfg.Probes[0].ID)
	}

	persisted, err := config.Load(c.configPath)
	if err != nil {
		t.Fatalf("config.Load(%q) error = %v", c.configPath, err)
	}
	if persisted == nil || len(persisted.Probes) != 1 || persisted.Probes[0].ID != "allowed-1" {
		t.Fatalf("persisted config Probes = %+v, want exactly [allowed-1]", persisted)
	}
}

// TestHandleProbesUpdate_AllDisallowedLeavesEmptySet proves a batch with
// nothing allowlisted results in an empty (not partially-populated, not
// left unchanged) probe set.
func TestHandleProbesUpdate_AllDisallowedLeavesEmptySet(t *testing.T) {
	c := &Client{
		cfg:        &config.Config{AgentID: "test-agent-1", Probes: []probe.ProbeDefinition{{ID: "stale", Binary: "docker"}}},
		configPath: filepath.Join(t.TempDir(), "config.yaml"),
	}

	c.handleProbesUpdate([]probe.ProbeDefinition{
		{ID: "denied-1", Binary: "bash"},
	})

	if len(c.cfg.Probes) != 0 {
		t.Errorf("cfg.Probes = %+v, want empty", c.cfg.Probes)
	}
}

// TestSelectDueProbes covers the pure scheduling/gating decision RunDueProbes
// relies on (Modul B FLEET.B.06 AC5: no "probe" capability => nothing runs,
// regardless of how many probes are configured).
func TestSelectDueProbes(t *testing.T) {
	now := time.Now()
	def := probe.ProbeDefinition{ID: "p1", Binary: "docker", IntervalMinutes: 10}

	cases := []struct {
		name    string
		caps    []string
		lastRun map[string]time.Time
		wantLen int
	}{
		{
			name:    "no probe capability => nothing runs even though a probe is configured",
			caps:    nil,
			lastRun: map[string]time.Time{},
			wantLen: 0,
		},
		{
			name:    "capability granted, never run before => due",
			caps:    []string{"probe"},
			lastRun: map[string]time.Time{},
			wantLen: 1,
		},
		{
			name:    "capability granted, ran 1 minute ago with a 10-minute interval => not due",
			caps:    []string{"probe"},
			lastRun: map[string]time.Time{"p1": now.Add(-1 * time.Minute)},
			wantLen: 0,
		},
		{
			name:    "capability granted, ran 15 minutes ago with a 10-minute interval => due again",
			caps:    []string{"probe"},
			lastRun: map[string]time.Time{"p1": now.Add(-15 * time.Minute)},
			wantLen: 1,
		},
		{
			name:    "unrelated capability granted, not 'probe' => nothing runs",
			caps:    []string{"monitor", "exec"},
			lastRun: map[string]time.Time{},
			wantLen: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			due := selectDueProbes(tc.caps, []probe.ProbeDefinition{def}, tc.lastRun, now)
			if len(due) != tc.wantLen {
				t.Errorf("selectDueProbes() = %+v, want len %d", due, tc.wantLen)
			}
		})
	}
}

// TestSelectDueProbes_ZeroIntervalDefaultsToHour proves a probe definition
// with IntervalMinutes <= 0 falls back to a 1-hour default rather than
// running on every scheduler tick.
func TestSelectDueProbes_ZeroIntervalDefaultsToHour(t *testing.T) {
	now := time.Now()
	def := probe.ProbeDefinition{ID: "p1", Binary: "docker", IntervalMinutes: 0}
	caps := []string{"probe"}

	due := selectDueProbes(caps, []probe.ProbeDefinition{def}, map[string]time.Time{"p1": now.Add(-5 * time.Minute)}, now)
	if len(due) != 0 {
		t.Errorf("selectDueProbes() = %+v, want empty (5 min < default 1h interval)", due)
	}

	due = selectDueProbes(caps, []probe.ProbeDefinition{def}, map[string]time.Time{"p1": now.Add(-2 * time.Hour)}, now)
	if len(due) != 1 {
		t.Errorf("selectDueProbes() = %+v, want exactly 1 (2h > default 1h interval)", due)
	}
}

// TestRunDueProbes_DeniedWithoutCapabilitySendsNothing exercises RunDueProbes
// end to end over a real WS connection (same technique as
// TestSendPatchScanResult_DeniedWithoutCapabilitySendsNothing above): a
// denied probe run is proven to have sent nothing by following it with a
// granted run carrying a distinguishing ID and checking that the one frame
// received is the second call's.
func TestRunDueProbes_DeniedWithoutCapabilitySendsNothing(t *testing.T) {
	c, readNext := newTestClient(t, nil)
	c.cfg.Probes = []probe.ProbeDefinition{
		{ID: "denied-run", Binary: "cat", Args: []string{"/etc/os-release"}, IntervalMinutes: 60},
	}

	c.RunDueProbes(context.Background())

	c.cfg.Capabilities = []string{"probe"}
	c.cfg.Probes = []probe.ProbeDefinition{
		{ID: "granted-run", Binary: "cat", Args: []string{"/etc/os-release"}, IntervalMinutes: 60},
	}
	c.RunDueProbes(context.Background())

	got := readNext(t)
	if got["type"] != "probe_result" {
		t.Errorf("type = %v, want probe_result", got["type"])
	}
	if got["probe_definition_id"] != "granted-run" {
		t.Errorf("probe_definition_id = %v, want granted-run (proves the FIRST, denied call sent nothing)", got["probe_definition_id"])
	}
}

func TestRunDueProbes_ExecutesAndReportsWhenGranted(t *testing.T) {
	c, readNext := newTestClient(t, []string{"probe"})
	c.cfg.Probes = []probe.ProbeDefinition{
		{ID: "os-release-check", Name: "OS release", Binary: "cat", Args: []string{"/etc/os-release"}, TimeoutSeconds: 5, IntervalMinutes: 60},
	}

	c.RunDueProbes(context.Background())

	got := readNext(t)
	if got["type"] != "probe_result" {
		t.Errorf("type = %v, want probe_result", got["type"])
	}
	if got["agent_id"] != "test-agent-1" {
		t.Errorf("agent_id = %v, want test-agent-1", got["agent_id"])
	}
	if got["probe_definition_id"] != "os-release-check" {
		t.Errorf("probe_definition_id = %v, want os-release-check", got["probe_definition_id"])
	}
	if got["exit_code"] != float64(0) {
		t.Errorf("exit_code = %v, want 0", got["exit_code"])
	}
	if output, _ := got["output"].(string); output == "" {
		t.Error("output is empty, want the contents of /etc/os-release")
	}
}

// TestRunDueProbes_DoesNotRerunBeforeIntervalElapses proves calling
// RunDueProbes twice in a row for the same probe only produces one WS
// frame — the second call must find nothing due (same technique as
// TestHandleExec_MissingResultIDIsIgnored: prove "nothing sent" by
// following with a distinguishing second probe and checking the one frame
// that arrives is that one).
func TestRunDueProbes_DoesNotRerunBeforeIntervalElapses(t *testing.T) {
	c, readNext := newTestClient(t, []string{"probe"})
	c.cfg.Probes = []probe.ProbeDefinition{
		{ID: "repeat-check", Binary: "cat", Args: []string{"/etc/os-release"}, TimeoutSeconds: 5, IntervalMinutes: 60},
	}

	c.RunDueProbes(context.Background()) // first run: executes
	c.RunDueProbes(context.Background()) // second run, immediately after: must be a no-op

	c.cfg.Probes = append(c.cfg.Probes, probe.ProbeDefinition{
		ID: "second-probe", Binary: "cat", Args: []string{"/etc/os-release"}, TimeoutSeconds: 5, IntervalMinutes: 60,
	})
	c.RunDueProbes(context.Background()) // only the new probe should be due

	first := readNext(t)
	if first["probe_definition_id"] != "repeat-check" {
		t.Fatalf("probe_definition_id = %v, want repeat-check", first["probe_definition_id"])
	}
	second := readNext(t)
	if second["probe_definition_id"] != "second-probe" {
		t.Fatalf("probe_definition_id = %v, want second-probe (repeat-check must not have re-run within its interval)", second["probe_definition_id"])
	}
}

// --- update_available (F6.FLEET.01, self-update) ---
//
// TestCheckAndApply_SuccessReplacesBinary/_PostReplaceHealthcheckFailureRollsBack
// in internal/update's own package tests already cover the full
// download->verify->replace->healthcheck->rollback pipeline against real
// (disposable) temp files. Exercising that same success path THROUGH
// handleUpdateAvailable here would resolve os.Executable() to this test
// binary itself (internal/update.resolveExecPath has no test-only override
// reachable from a different package's tests — export_test.go hooks are
// only compiled for the update package's own `go test` run) — deliberately
// not attempted; these tests instead cover the parts specific to this
// package: capability gating, ignoring a malformed push, and a real (not
// mocked below the HTTP layer) download failure being reported back.

func TestHandleUpdateAvailable_DeniedWithoutCapability(t *testing.T) {
	c, readNext := newTestClient(t, nil)
	c.agentVersion = "0.1.0"

	c.handleUpdateAvailable(serverMsg{Type: "update_available", Version: "v0.2.0", Ring: 100})

	got := readNext(t)
	if got["type"] != "update_result" {
		t.Errorf("type = %v, want update_result", got["type"])
	}
	if got["status"] != "blocked" {
		t.Errorf("status = %v, want blocked", got["status"])
	}
	if got["to_version"] != "v0.2.0" {
		t.Errorf("to_version = %v, want v0.2.0", got["to_version"])
	}
	if errStr, _ := got["error"].(string); !strings.Contains(errStr, "agent:update") {
		t.Errorf("error = %q, want it to mention the missing capability", errStr)
	}
}

// TestHandleUpdateAvailable_MissingVersionIsIgnored proves a push with no
// version writes no frame at all (same "leaked frame" technique as
// TestHandleExec_MissingResultIDIsIgnored above).
func TestHandleUpdateAvailable_MissingVersionIsIgnored(t *testing.T) {
	c, readNext := newTestClient(t, []string{"agent:update"})
	c.agentVersion = "0.1.0"

	c.handleUpdateAvailable(serverMsg{Type: "update_available", Version: ""})
	c.sendUpdateResult("applied", "0.1.0", "v0.2.0", "")

	got := readNext(t)
	if got["to_version"] != "v0.2.0" {
		t.Fatalf("expected only the distinguishing second call's frame, got %v", got)
	}
}

// TestHandleUpdateAvailable_DownloadFailureReportsFailed points
// update.DownloadBaseURL at a server that 404s everything, so
// CheckAndApply fails fast and deterministically (a real HTTP round trip
// to a local httptest.Server, nothing mocked below that layer) and the
// failure must be reported back over update_result, never swallowed.
func TestHandleUpdateAvailable_DownloadFailureReportsFailed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)

	orig := update.DownloadBaseURL
	update.DownloadBaseURL = srv.URL
	t.Cleanup(func() { update.DownloadBaseURL = orig })

	c, readNext := newTestClient(t, []string{"agent:update"})
	c.agentVersion = "0.1.0"

	c.handleUpdateAvailable(serverMsg{Type: "update_available", Version: "v0.2.0", Ring: 100})

	got := readNext(t)
	if got["type"] != "update_result" {
		t.Errorf("type = %v, want update_result", got["type"])
	}
	if got["status"] != "failed" {
		t.Errorf("status = %v, want failed", got["status"])
	}
	if got["from_version"] != "0.1.0" {
		t.Errorf("from_version = %v, want 0.1.0", got["from_version"])
	}
	if errStr, _ := got["error"].(string); errStr == "" {
		t.Error("expected a non-empty error explaining the download failure")
	}
	// A failed download must never signal a restart.
	select {
	case <-c.restartRequested:
		t.Fatal("restart was requested despite the update failing")
	default:
	}
}

// --- apply_patches (F2.AGT.04, patch management apply) ---

func TestHandleApplyPatches_DeniedWithoutCapability(t *testing.T) {
	c, readNext := newTestClient(t, nil)

	c.handleApplyPatches(context.Background(), serverMsg{
		Type:               "apply_patches",
		ResultID:           "r1",
		MaintenanceWindows: []string{"* * * * *"},
	})

	got := readNext(t)
	if got["type"] != "patch_apply_result" {
		t.Errorf("type = %v, want patch_apply_result", got["type"])
	}
	if got["status"] != "blocked" {
		t.Errorf("status = %v, want blocked", got["status"])
	}
	if got["result_id"] != "r1" {
		t.Errorf("result_id = %v, want r1", got["result_id"])
	}
	if errStr, _ := got["error"].(string); !strings.Contains(errStr, "patch_management:apply") {
		t.Errorf("error = %q, want it to mention the missing capability", errStr)
	}
}

// TestHandleApplyPatches_MissingResultIDIsIgnored proves the missing-
// result_id request writes no frame at all (same "leaked frame" technique
// as TestHandleExec_MissingResultIDIsIgnored above) — the second,
// well-formed request is granted AND inside its maintenance window, so it
// runs for real and (this test container has no apt/dnf/zypper) reports a
// real package-manager-detection failure, not a fabricated one.
func TestHandleApplyPatches_MissingResultIDIsIgnored(t *testing.T) {
	c, readNext := newTestClient(t, []string{"patch_management:apply"})

	c.handleApplyPatches(context.Background(), serverMsg{Type: "apply_patches", MaintenanceWindows: []string{"* * * * *"}})
	c.handleApplyPatches(context.Background(), serverMsg{Type: "apply_patches", ResultID: "r2", MaintenanceWindows: []string{"* * * * *"}})

	got := readNext(t)
	if got["result_id"] != "r2" {
		t.Fatalf("result_id = %v, want r2 (a frame for the missing-result_id request would break ordering)", got["result_id"])
	}
}

func TestHandleApplyPatches_OutsideMaintenanceWindowIsSkipped(t *testing.T) {
	c, readNext := newTestClient(t, []string{"patch_management:apply"})

	c.handleApplyPatches(context.Background(), serverMsg{
		Type:     "apply_patches",
		ResultID: "r3",
		// No maintenance windows at all — InMaintenanceWindow(nil) is
		// always false, never "anytime".
	})

	got := readNext(t)
	if got["type"] != "patch_apply_result" {
		t.Errorf("type = %v, want patch_apply_result", got["type"])
	}
	if got["status"] != "skipped" {
		t.Errorf("status = %v, want skipped", got["status"])
	}
	if got["result_id"] != "r3" {
		t.Errorf("result_id = %v, want r3", got["result_id"])
	}
}

// TestHandleApplyPatches_GrantedAndInWindowReportsRealFailure exercises the
// real (unmocked) internal/patch.Scan path with the capability granted and
// an always-matching window. The Go test container has no apt/dnf/zypper
// (verified: golang:1.22-alpine ships none of the three), so this is a
// genuine, not simulated, "no supported package manager" failure — same
// point as the quarantine iptables-unavailable test: the real failure must
// be surfaced back, never swallowed into a false "completed".
func TestHandleApplyPatches_GrantedAndInWindowReportsRealFailure(t *testing.T) {
	c, readNext := newTestClient(t, []string{"patch_management:apply"})

	c.handleApplyPatches(context.Background(), serverMsg{
		Type:               "apply_patches",
		ResultID:           "r4",
		MaintenanceWindows: []string{"* * * * *"},
	})

	got := readNext(t)
	if got["type"] != "patch_apply_result" {
		t.Errorf("type = %v, want patch_apply_result", got["type"])
	}
	if got["status"] != "failed" {
		t.Errorf("status = %v, want failed (no apt/dnf/zypper in this environment)", got["status"])
	}
	if got["result_id"] != "r4" {
		t.Errorf("result_id = %v, want r4", got["result_id"])
	}
	if errStr, _ := got["error"].(string); errStr == "" {
		t.Error("expected a non-empty error explaining the real failure")
	}
}
