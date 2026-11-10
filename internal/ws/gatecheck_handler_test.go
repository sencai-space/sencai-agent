package ws

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sencai/sencai-agent/internal/gatecheck"
)

// gate_check runs the checks of a signed command through the runner of the client and reports ONE final result.
func TestGateCheckRunsTheChecksAndReportsOneFinalResult(t *testing.T) {
	dir := t.TempDir()
	okScript := filepath.Join(dir, "ok.sh")
	failScript := filepath.Join(dir, "fail.sh")
	if err := os.WriteFile(okScript, []byte("#!/bin/sh\necho fine\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(failScript, []byte("#!/bin/sh\necho broken\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	a := newAuthority(t)
	p := newPatchPair(t, a, "patch_management:gate")
	r := gatecheck.New()
	r.ScriptDir = dir
	r.OwnerOK = func(os.FileInfo) bool { return true }
	r.HasCap = func(string) bool { return true }
	gateRunners.Store(p.client, r)
	t.Cleanup(func() { gateRunners.Delete(p.client) })
	args := `{"phase":"post","total_timeout_s":60,"checks":[` +
		`{"id":"c1","type":"script","timeout_s":10,"target":"` + okScript + `","args":[],"expect":"","contains":""},` +
		`{"id":"c2","type":"script","timeout_s":10,"target":"` + failScript + `","args":[],"expect":"","contains":""}]}`
	p.pushFrame(t, a.frame(t, "gate_check", "gc-run", args, nil))
	m := p.next(t, "gate_check_result")
	if m["cid"] != "gc-run" || m["final"] != true || m["phase"] != "post" || m["status"] != "failed" || m["result_seq"] != float64(1) {
		t.Fatalf("%v", m)
	}
	checks := m["checks"].([]any)
	if len(checks) != 2 {
		t.Fatalf("both checks are reported, a failed one does not stop the later ones: %v", m)
	}
	c1, c2 := checks[0].(map[string]any), checks[1].(map[string]any)
	if c1["id"] != "c1" || c1["status"] != "ok" || c1["detail"] != "fine" || c2["status"] != "failed" || c2["exit_code"] != float64(3) {
		t.Fatalf("%v", checks)
	}
}

func TestGateCheckWithoutTheLocalCapabilityIsRefused(t *testing.T) {
	a := newAuthority(t)
	p := newPatchPair(t, a, "patch_management:scan")
	p.pushFrame(t, a.frame(t, "gate_check", "gc-1", gateArgs, nil))
	m := p.next(t, "gate_check_result")
	if m["cid"] != "gc-1" || m["final"] != true || m["status"] != "refused" || m["reason"] != "capability_missing" || m["phase"] != "post" {
		t.Fatalf("%v", m)
	}
}
