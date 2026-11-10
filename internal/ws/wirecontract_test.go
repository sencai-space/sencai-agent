package ws

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/patchjournal"
	"github.com/sencai/sencai-agent/internal/wirecontract"
)

// The wire contract: every message the agent can send for the controlled fix is run through
// the accepted sets of the backend ingest (internal/wirecontract). A value outside them is a
// 400 there (the final is never acknowledged and is resent for seven days) or a silent drop.

var contractOpts = wirecontract.Options{ItemNames: []string{"openssl"}, AllowDeps: []string{"libssl3t64"}}

// contractFrames reads frames until a final of type typ arrives and checks every patch frame
// it sees on the way (progress, results of any kind); it returns the final.
func contractFrames(t *testing.T, e *patchEnv, typ string) map[string]any {
	t.Helper()
	deadline := time.After(8 * time.Second)
	for {
		select {
		case data := <-e.p.frames:
			var m map[string]any
			if json.Unmarshal(data, &m) != nil {
				continue
			}
			mt, _ := m["type"].(string)
			switch mt {
			case "patch_apply_progress", "patch_apply_result", "patch_preview_result", "gate_check_result":
				if probs := wirecontract.Validate(data, contractOpts); len(probs) > 0 {
					t.Fatalf("%s breaks the wire contract:\n%s\nframe: %s", mt, wirecontract.Describe(probs), data)
				}
			}
			if mt == typ && m["final"] == true {
				return m
			}
		case <-deadline:
			t.Fatalf("no final %s frame", typ)
			return nil
		}
	}
}

func TestWireContractOfEveryRefusalThatTheAgentSendsOnItsOwn(t *testing.T) {
	now := time.Now().Unix()
	cases := []struct {
		name, cid, args, reason string
		caps                    []string
		setup                   func(e *patchEnv)
	}{
		{"window not yet open", cidApply, applyArgsFor(now+3600, now+3600+7200), "outside_window", nil, nil},
		{"window too short", cidApply, applyArgsFor(now-3000, now+500), "window_too_short", nil, nil},
		{"no apt", cidApply, applyArgs(), "unsupported_package_manager", nil, func(e *patchEnv) { e.p.client.patch.haveApt = func() bool { return false } }},
		{"capability missing", cidApply, applyArgs(), "capability_missing", []string{"patch_management:scan"}, nil},
		{"cid that cannot be a file name", "pa-1", applyArgs(), "spec_invalid", nil, nil},
		{"helper cannot be started", cidApply, applyArgs(), "helper_start_failed", nil, func(e *patchEnv) {
			e.p.client.patch.starter.RunSystemd = func(_ context.Context, _ string, _ []string) error { return fmt.Errorf("systemd-run failed") }
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var e *patchEnv
			if c.caps != nil {
				e = newPatchEnvCaps(t, false, c.caps...)
			} else {
				e = newPatchEnv(t, false)
			}
			if c.setup != nil {
				c.setup(e)
			}
			e.p.pushFrame(t, e.a.frame(t, "patch_apply", c.cid, c.args, nil))
			fin := contractFrames(t, e, "patch_apply_result")
			if fin["status"] != "refused" || fin["reason"] != c.reason {
				t.Fatalf("%v", fin)
			}
			if h, ok := fin["helper"]; ok && h != "" && h != "systemd" && h != "setsid" {
				t.Fatalf("helper %q is not on the wire vocabulary", h)
			}
		})
	}
}

// A journal written by the build before this fix still says helper "none"; what goes on the wire
// must not.
func TestWireContractNormalisesAnOldJournal(t *testing.T) {
	e := newPatchEnv(t, false)
	dir := e.p.client.patchDir()
	_ = dir.Ensure()
	now := time.Now().UTC().Format(time.RFC3339)
	_ = dir.WriteJournal(&patchjournal.Journal{V: 1, CID: cidApply, Kind: "apply", CreatedAt: now, UpdatedAt: now, Helper: patchjournal.Helper{Mode: "none"}, ResultSeq: 2, Final: true,
		Result: &patchjournal.ApplyResult{Status: "refused", Reason: "capability_missing", Helper: "none", StartedAt: now, FinishedAt: now, PkgMgr: "apt"}})
	e.p.client.kickPatchReporter()
	fin := contractFrames(t, e, "patch_apply_result")
	if h := fin["helper"]; h != "" {
		t.Fatalf("helper = %v", h)
	}
}

func TestWireContractOfProgressAndFinalsOfAHelper(t *testing.T) {
	e := newPatchEnv(t, true)
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgs(), nil))
	<-e.helper.started
	e.helper.release()
	fin := contractFrames(t, e, "patch_apply_result")
	if fin["status"] != "succeeded" {
		t.Fatalf("%v", fin)
	}
}

func TestWireContractOfAnInterruptedFinal(t *testing.T) {
	e := newPatchEnv(t, false)
	e.p.pushFrame(t, e.a.frame(t, "patch_apply", cidApply, applyArgs(), nil))
	<-e.helper.started
	e.helper.mu.Lock()
	e.helper.alive[cidApply] = false
	e.helper.mu.Unlock()
	fin := contractFrames(t, e, "patch_apply_result")
	if fin["status"] != "interrupted" {
		t.Fatalf("%v", fin)
	}
	e.helper.release()
}

func TestWireContractOfThePreviewAndTheStubs(t *testing.T) {
	e := newPatchEnv(t, false)
	e.p.pushFrame(t, e.a.frame(t, "patch_preview", "pv-1", previewArgs, nil))
	if m := contractFrames(t, e, "patch_preview_result"); m["status"] != "completed" {
		t.Fatalf("%v", m)
	}
	e.p.pushFrame(t, e.a.frame(t, "patch_preview", "pv-2", previewArgs, nil)) // rate limited
	if m := contractFrames(t, e, "patch_preview_result"); m["reason"] != "rate_limited" {
		t.Fatalf("%v", m)
	}
	e.p.pushFrame(t, e.a.frame(t, "gate_check", "gc-1", gateArgs, nil))
	// the gate handler is real since VM-A07: a unit check on a test host without systemd cannot pass, and says so per check
	if m := contractFrames(t, e, "gate_check_result"); m["status"] != "failed" || m["final"] != true {
		t.Fatalf("%v", m)
	}
	// the legacy frame
	e.p.client.handleApplyPatches(context.Background(), serverMsg{Type: "apply_patches", ResultID: "r1"})
	if m := contractFrames(t, e, "patch_apply_result"); m["reason"] != "blanket_upgrade_retired" {
		t.Fatalf("%v", m)
	}
	_ = strings.TrimSpace
}
