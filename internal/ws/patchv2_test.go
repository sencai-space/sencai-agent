package ws

import (
	"context"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

// VM-A02: the three patch v2 kinds reach their handlers only as VERIFIED signed commands, and
// until VM-A01 / VM-A07 replace the stub bodies each answers a final refusal and touches nothing.

const (
	previewArgs = `{"pkg_mgr":"apt","items":[{"name":"openssl","arch":"","min_version":"3.5.1-1","pin_version":""}],"origin":"security_only","exclude":[],"refresh":true}`
	gateArgs    = `{"phase":"post","total_timeout_s":60,"checks":[{"id":"c1","type":"service_active","timeout_s":5,"target":"nginx.service","args":[],"expect":"","contains":""}]}`
)

func applyArgs() string {
	now := time.Now().Unix()
	return `{"pkg_mgr":"apt","items":[{"name":"openssl","arch":"","min_version":"3.5.1-1","pin_version":""}],"allow_deps":[],"origin":"any","exclude":[],"service_restarts":"defer","window_start":` +
		itoa(now-60) + `,"window_end":` + itoa(now+3600) + `,"min_remaining_s":600,"max_run_s":3600,"restore_point":"","post_scan":true}`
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

func TestPatchV2KindsAnswerAFinalRefusalUntilTheRealHandlersExist(t *testing.T) {
	a := newAuthority(t)
	p := newPatchPair(t, a, "patch_management:scan", "patch_management:apply", "patch_management:gate")
	cases := []struct {
		kind, cid, args, result string
	}{
		{"patch_preview", "pv-1", previewArgs, "patch_preview_result"},
		{"patch_apply", "pa-1", applyArgs(), "patch_apply_result"},
		{"gate_check", "gc-1", gateArgs, "gate_check_result"},
	}
	for _, c := range cases {
		p.pushFrame(t, a.frame(t, c.kind, c.cid, c.args, nil))
		m := p.next(t, c.result)
		if m["cid"] != c.cid || m["final"] != true || m["status"] != "refused" || m["reason"] != "not_implemented" || m["result_seq"] != float64(1) {
			t.Fatalf("%s: %v", c.kind, m)
		}
		if c.kind == "gate_check" && m["phase"] != "post" {
			t.Fatalf("gate refusal must carry the phase: %v", m)
		}
	}
}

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

// Every patch_apply capability must be its own: scan does not unlock apply, apply does not unlock gate.
func TestPatchV2CapabilitiesDoNotUnlockEachOther(t *testing.T) {
	a := newAuthority(t)
	p := newPatchPair(t, a, "patch_management:scan")
	p.pushFrame(t, a.frame(t, "patch_apply", "pa-x", applyArgs(), nil))
	if m := p.next(t, "patch_apply_result"); m["reason"] != "capability_missing" {
		t.Fatalf("scan alone must not unlock apply: %v", m)
	}
	p.pushFrame(t, a.frame(t, "patch_preview", "pv-x", previewArgs, nil))
	if m := p.next(t, "patch_preview_result"); m["reason"] != "not_implemented" {
		t.Fatalf("scan unlocks preview: %v", m)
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
