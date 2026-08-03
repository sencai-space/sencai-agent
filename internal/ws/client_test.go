package ws

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sencai/sencai-agent/internal/cis"
	"github.com/sencai/sencai-agent/internal/config"
	"github.com/sencai/sencai-agent/internal/inventory"
	"github.com/sencai/sencai-agent/internal/patch"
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
