package ws

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const (
	testJTI  = "0123456789abcdef0123456789abcdef"
	testJTI2 = "fedcba9876543210fedcba9876543210"
)

func decodeFrame(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("not valid JSON: %v: %s", err, b)
	}
	return m
}

func TestAnnotateAddsTheEnvelopeIDOfTheAnsweredCommand(t *testing.T) {
	var l jtiLedger
	l.record("res-1", testJTI)
	l.record("run-1", testJTI2)
	l.record("cmd-1", testJTI)
	l.record(jtiKeyUpdate, testJTI2)

	cases := []struct{ name, frame, want string }{
		{"exec", `{"type":"exec_result","result_id":"res-1","status":"completed"}`, testJTI},
		{"runbook", `{"type":"runbook_result","execution_id":"run-1","success":true}`, testJTI2},
		{"secret delivery", `{"type":"secret_delivery_result","command_id":"cmd-1","status":"completed"}`, testJTI},
		{"patch apply", `{"type":"patch_apply_result","cid":"cmd-1","final":true}`, testJTI},
		{"update has no command id", `{"type":"update_result","agent_id":"a","status":"applied"}`, testJTI2},
	}
	for _, c := range cases {
		got := decodeFrame(t, l.annotate([]byte(c.frame)))
		if got["jti"] != c.want {
			t.Errorf("%s: jti = %v, want %s", c.name, got["jti"], c.want)
		}
		orig := decodeFrame(t, []byte(c.frame))
		for k, v := range orig {
			if got[k] != v {
				t.Errorf("%s: member %q changed: %v -> %v", c.name, k, v, got[k])
			}
		}
	}
}

func TestAnnotateLeavesEverythingElseAlone(t *testing.T) {
	var l jtiLedger
	l.record("res-1", testJTI)
	for name, frame := range map[string]string{
		"unknown command id":  `{"type":"exec_result","result_id":"other","status":"completed"}`,
		"not a result frame":  `{"type":"heartbeat","result_id":"res-1"}`,
		"scan has no command": `{"type":"inventory_result","agent_id":"a"}`,
		"already has a jti":   `{"type":"exec_result","result_id":"res-1","jti":"` + testJTI2 + `"}`,
		"not an object":       `[1,2]`,
		"empty":               ``,
	} {
		if got := string(l.annotate([]byte(frame))); got != frame {
			t.Errorf("%s: frame changed: %s", name, got)
		}
	}
	// an empty object is still a valid result frame to annotate
	l.record("res-2", testJTI)
	if got := decodeFrame(t, l.annotate([]byte(`{"type":"exec_result","result_id":"res-2"}`))); got["jti"] != testJTI {
		t.Errorf("jti = %v", got["jti"])
	}
}

func TestLedgerRejectsAnInvalidEnvelopeID(t *testing.T) {
	var l jtiLedger
	for _, bad := range []string{"", "abc", strings.Repeat("g", 32), strings.ToUpper(testJTI), testJTI + "0"} {
		l.record("k", bad)
		if _, ok := l.lookup("k"); ok {
			t.Errorf("jti %q was recorded", bad)
		}
	}
	l.record("", testJTI)
	if _, ok := l.lookup(""); ok {
		t.Error("an empty key was recorded")
	}
}

func TestLedgerExpiresAndIsBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := jtiLedger{now: func() time.Time { return now }}
	l.record("old", testJTI)
	now = now.Add(jtiLedgerTTL + time.Second)
	if _, ok := l.lookup("old"); ok {
		t.Error("an entry older than the TTL was returned")
	}
	for i := 0; i < jtiLedgerCap+50; i++ {
		l.record("k"+strings.Repeat("x", i%7)+string(rune('A'+i%26))+time.Duration(i).String(), testJTI)
	}
	l.mu.Lock()
	n := len(l.m)
	l.mu.Unlock()
	if n > jtiLedgerCap {
		t.Errorf("ledger holds %d entries, cap %d", n, jtiLedgerCap)
	}
}

// The result of a verified signed command goes on the wire with the envelope id it answers (VULN-38).
func TestResultOfASignedCommandCarriesItsEnvelopeID(t *testing.T) {
	e := newPatchEnv(t, false)
	e.p.pushFrame(t, e.a.frame(t, "patch_preview", "pv-jti", previewArgs, nil))
	m := contractFrames(t, e, "patch_preview_result")
	jti, _ := m["jti"].(string)
	if !reJTI.MatchString(jti) {
		t.Fatalf("the result carries no valid envelope id: %v", m["jti"])
	}
	// a second command gets its own envelope id, not the previous one
	e.p.pushFrame(t, e.a.frame(t, "gate_check", "gc-jti", gateArgs, nil))
	g := contractFrames(t, e, "gate_check_result")
	if g["jti"] == jti || !reJTI.MatchString(g["jti"].(string)) {
		t.Fatalf("second result: jti %v (first %v)", g["jti"], jti)
	}
}
