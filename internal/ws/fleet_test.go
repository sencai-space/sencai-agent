package ws

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

// These tests drive the REAL read loop over a real WebSocket with the gateway played by
// the test: a hostile gateway that has no signing key. Handlers run for real, so only
// harmless commands are used and revoke has its destructive steps replaced.

type authority struct {
	cmd    *ecdsa.PrivateKey
	cmdKID string
	keys   *fleetsig.KeySet
	jti    atomic.Int64
}

func newAuthority(t *testing.T) *authority {
	t.Helper()
	mk := func(role fleetsig.Role) (*ecdsa.PrivateKey, *fleetsig.Key) {
		pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, _ := x509.MarshalPKIXPublicKey(&pk.PublicKey)
		sum := sha256.Sum256(der)
		return pk, &fleetsig.Key{KID: fmt.Sprintf("%x", sum), Role: role, Pub: &pk.PublicKey}
	}
	cpk, ck := mk(fleetsig.RoleCommand)
	_, rk := mk(fleetsig.RoleRoot)
	ks, err := fleetsig.NewKeySetFromKeys(ck, rk)
	if err != nil {
		t.Fatal(err)
	}
	return &authority{cmd: cpk, cmdKID: ck.KID, keys: ks}
}

func (a *authority) frame(t *testing.T, kind, cid, args string, mutate func(map[string]any)) []byte {
	t.Helper()
	now := time.Now().Unix()
	jti := fmt.Sprintf("%032x", a.jti.Add(1))
	b := map[string]any{
		"v": 1, "kind": kind, "kid": a.cmdKID, "aid": wsAgentID, "oid": "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
		"cid": cid, "jti": jti, "iat": now, "exp": now + 300,
		"by": map[string]any{"act": "user", "sub": "u1", "req": "r1"}, "why": "ws test", "args": json.RawMessage(args),
	}
	if kind == "caps" || kind == "probes" {
		b["exp"] = now + 86400
		b["ver"] = now * 1000
	}
	if mutate != nil {
		mutate(b)
	}
	payload, _ := json.Marshal(b)
	d := sha256.Sum256(append([]byte(fleetsig.DomCmd), payload...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.cmd, d[:])
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{"type": "signed_command", "v": 1, "kid": a.cmdKID,
		"payload": base64.RawURLEncoding.EncodeToString(payload), "sig": base64.RawURLEncoding.EncodeToString(sig)})
	return out
}

func newSignedPair(t *testing.T, a *authority, mode string) *wsPair {
	t.Helper()
	return newWSPairWith(t, nil, &wsFakeHost{}, usableWSPolicy(), func(c *Client) {
		c.fleetStore = fleetsig.NewFileStore(t.TempDir())
		c.fleet = fleetsig.New(fleetsig.Options{
			AgentID: wsAgentID, Mode: mode, Keys: a.keys, Store: c.fleetStore, KindGate: c.drainGate,
		})
	})
}

func capsArgs(caps ...string) string {
	b, _ := json.Marshal(map[string]any{"capabilities": caps})
	return string(b)
}

func (p *wsPair) pushFrame(t *testing.T, b []byte) { t.Helper(); p.pushRaw(t, string(b)) }

// quiet waits a moment and asserts the agent wrote no frame of the given type.
func (p *wsPair) expectNo(t *testing.T, typ string) {
	t.Helper()
	deadline := time.After(400 * time.Millisecond)
	for {
		select {
		case data := <-p.frames:
			var m map[string]any
			_ = json.Unmarshal(data, &m)
			if m["type"] == typ {
				t.Fatalf("unexpected %s frame: %s", typ, data)
			}
		case <-deadline:
			return
		}
	}
}

func TestSignedExecRunsOnlyWithAVerifiedGrant(t *testing.T) {
	a := newAuthority(t)
	p := newSignedPair(t, a, fleetsig.ModeRequired)

	// Without any caps the agent only has "monitor": the local gate blocks exec even
	// though the envelope itself is valid.
	p.pushFrame(t, a.frame(t, "exec", "r-denied", `{"command":"/bin/echo hi","timeout_seconds":5}`, nil))
	if r := p.next(t, "exec_result"); r["result_id"] != "r-denied" || r["status"] != "blocked" {
		t.Fatalf("exec without a verified grant must be blocked: %v", r)
	}

	// A signed caps frame grants it; the next signed exec runs.
	p.pushFrame(t, a.frame(t, "caps", "caps-1", capsArgs("exec", "monitor"), nil))
	deadline := time.Now().Add(3 * time.Second)
	for !hasCapability(p.client.effectiveCaps(), "exec") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !hasCapability(p.client.effectiveCaps(), "exec") {
		t.Fatal("the signed caps frame was not applied")
	}
	good := a.frame(t, "exec", "r-ok", `{"command":"/bin/echo hi","timeout_seconds":5}`, nil)
	p.pushFrame(t, good)
	if r := p.next(t, "exec_result"); r["result_id"] != "r-ok" || r["status"] != "completed" || strings.TrimSpace(fmt.Sprint(r["stdout"])) != "hi" {
		t.Fatalf("a verified exec must run: %v", r)
	}

	// The same bytes again: replay. Nothing runs.
	p.pushFrame(t, good)
	p.expectNo(t, "exec_result")
}

func TestHostileGatewayCannotRunOrGrantAnything(t *testing.T) {
	a := newAuthority(t)
	p := newSignedPair(t, a, fleetsig.ModeRequired)
	p.pushFrame(t, a.frame(t, "caps", "caps-1", capsArgs("exec", "monitor"), nil))
	waitCap(t, p, "exec")

	attacks := map[string][]byte{
		"unsigned exec":                mustJSON(map[string]any{"type": "exec", "command": "/bin/echo pwned", "result_id": "x1", "timeout_seconds": 5}),
		"unsigned capabilities_update": mustJSON(map[string]any{"type": "capabilities_update", "capabilities": []string{"exec", "runbook:execute"}}),
		"exec for another agent": a.frame(t, "exec", "x2", `{"command":"/bin/echo pwned","timeout_seconds":5}`,
			func(b map[string]any) { b["aid"] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }),
		"expired exec": a.frame(t, "exec", "x3", `{"command":"/bin/echo pwned","timeout_seconds":5}`,
			func(b map[string]any) { b["iat"] = time.Now().Unix() - 1000; b["exp"] = time.Now().Unix() - 700 }),
		"another organisation": a.frame(t, "exec", "x4", `{"command":"/bin/echo pwned","timeout_seconds":5}`,
			func(b map[string]any) { b["oid"] = "ffffffffffffffffffffffffffffffff" }),
	}
	good := a.frame(t, "exec", "x5", `{"command":"/bin/echo pwned","timeout_seconds":5}`, nil)
	// A valid envelope with the command text swapped by the gateway.
	var f map[string]any
	_ = json.Unmarshal(good, &f)
	payload, _ := base64.RawURLEncoding.DecodeString(f["payload"].(string))
	f["payload"] = base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(payload), "pwned", "owned", 1)))
	attacks["tampered payload"] = mustJSON(f)
	attacks["garbage"] = []byte(`{"type":"signed_command","v":1,"kid":"zz","payload":"!!","sig":"!!"}`)

	for name, frame := range attacks {
		p.pushFrame(t, frame)
		p.expectNo(t, "exec_result")
		_ = name
	}
	// The grant is untouched by the forged capabilities_update.
	if hasCapability(p.client.effectiveCaps(), "runbook:execute") {
		t.Fatal("an unsigned capabilities_update changed the effective set")
	}
	// And the agent still obeys the real thing afterwards.
	p.pushFrame(t, good)
	if r := p.next(t, "exec_result"); r["result_id"] != "x5" {
		t.Fatalf("a valid envelope after the attacks must still run: %v", r)
	}
	st := p.client.fleet.Status("v")
	if st.Rej[fleetsig.UnsignedRefused] < 2 || st.Rej[fleetsig.WrongAgent] != 1 || st.Rej[fleetsig.Expired] != 1 ||
		st.Rej[fleetsig.WrongOrg] != 1 || st.Rej[fleetsig.BadSignature] != 1 {
		t.Fatalf("the refusals are not accounted: %v", st.Rej)
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func TestAutoAgentLatchesOnTheFirstSignedFrame(t *testing.T) {
	a := newAuthority(t)
	p := newSignedPair(t, a, fleetsig.ModeAuto)
	// Before the latch an unsigned capabilities_update still flows (an agent upgraded
	// from a build without signing).
	p.pushFrame(t, mustJSON(map[string]any{"type": "capabilities_update", "capabilities": []string{"exec", "monitor"}}))
	deadline := time.Now().Add(3 * time.Second)
	for !hasCapability(p.client.effectiveCaps(), "exec") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !hasCapability(p.client.effectiveCaps(), "exec") {
		t.Fatal("auto, unlatched: the legacy path must still work")
	}
	// The first signed envelope latches; from then on only signed capabilities count.
	p.pushFrame(t, a.frame(t, "caps", "caps-1", capsArgs("monitor"), nil))
	deadline = time.Now().Add(3 * time.Second)
	for !p.client.fleet.Latched() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !p.client.fleet.Latched() {
		t.Fatal("the first signed frame must latch")
	}
	if hasCapability(p.client.effectiveCaps(), "exec") {
		t.Fatal("after the latch the legacy grant must be gone")
	}
	p.pushFrame(t, mustJSON(map[string]any{"type": "capabilities_update", "capabilities": []string{"exec"}}))
	p.pushFrame(t, mustJSON(map[string]any{"type": "exec", "command": "/bin/echo x", "result_id": "late", "timeout_seconds": 5}))
	p.expectNo(t, "exec_result")
	if hasCapability(p.client.effectiveCaps(), "exec") {
		t.Fatal("a legacy frame must not change anything once latched")
	}
}

func TestSignedRevokeEndsTheSessionAndUnsignedDoesNot(t *testing.T) {
	a := newAuthority(t)
	p := newSignedPair(t, a, fleetsig.ModeRequired)
	removed := make(chan string, 1)
	p.client.removeDataDir = func(path string) error { removed <- path; return nil }
	p.client.stopService = func() {}

	p.pushFrame(t, mustJSON(map[string]any{"type": "revoke", "reason": "gateway says so"}))
	select {
	case err := <-p.loopErr:
		t.Fatalf("an unsigned revoke ended the session: %v", err)
	case <-removed:
		t.Fatal("an unsigned revoke wiped the agent")
	case <-time.After(400 * time.Millisecond):
	}

	p.pushFrame(t, a.frame(t, "revoke", "revoke-1", `{"reason":"customer_requested"}`, nil))
	select {
	case err := <-p.loopErr:
		if err != errRevoked {
			t.Fatalf("readLoop returned %v, want errRevoked", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a signed revoke did not end the session")
	}
	select {
	case <-removed:
	default:
		t.Fatal("a signed revoke must wipe the local state")
	}
}

func TestUpdateDrainRefusesNewWorkButNotARevoke(t *testing.T) {
	a := newAuthority(t)
	p := newSignedPair(t, a, fleetsig.ModeRequired)
	p.client.removeDataDir = func(string) error { return nil }
	p.client.stopService = func() {}
	p.pushFrame(t, a.frame(t, "caps", "caps-1", capsArgs("exec", "monitor"), nil))
	waitCap(t, p, "exec")
	end := p.client.beginDrain()
	p.pushFrame(t, a.frame(t, "exec", "while-draining", `{"command":"/bin/echo hi","timeout_seconds":5}`, nil))
	p.expectNo(t, "exec_result")
	if p.client.fleet.Status("v").Rej[fleetsig.AgentUpdating] != 1 {
		t.Fatal("the refusal must be accounted as agent_updating")
	}
	// The drain must not leave a trace: the same envelope is acceptable afterwards.
	end()
	p.pushFrame(t, a.frame(t, "exec", "after-draining", `{"command":"/bin/echo hi","timeout_seconds":5}`, nil))
	if r := p.next(t, "exec_result"); r["result_id"] != "after-draining" {
		t.Fatalf("%v", r)
	}
	// A revoke goes through even while draining.
	p.client.beginDrain()
	p.pushFrame(t, a.frame(t, "revoke", "revoke-1", `{"reason":"r"}`, nil))
	select {
	case err := <-p.loopErr:
		if err != errRevoked {
			t.Fatalf("%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("revoke must never be blocked by a drain")
	}
}

func TestACommandWithoutAVerifierIsRefused(t *testing.T) {
	p := newWSPairWith(t, []string{"exec", "monitor"}, &wsFakeHost{}, usableWSPolicy(), func(c *Client) { c.fleet = nil })
	p.pushFrame(t, mustJSON(map[string]any{"type": "exec", "command": "/bin/echo x", "result_id": "n1", "timeout_seconds": 5}))
	p.expectNo(t, "exec_result")
}

func TestCommandStatusFrame(t *testing.T) {
	a := newAuthority(t)
	p := newSignedPair(t, a, fleetsig.ModeRequired)
	p.pushFrame(t, mustJSON(map[string]any{"type": "exec", "command": "/bin/echo x", "result_id": "n1", "timeout_seconds": 5}))
	deadline := time.Now().Add(3 * time.Second)
	for p.client.fleet.Status("v").Rej[fleetsig.UnsignedRefused] == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	p.client.sendStatus()
	m := p.next(t, "command_status")
	if m["proto"] != float64(1) || m["mode"] != "required" || m["agent_version"] != "0.9.0-ws-test" {
		t.Fatalf("command_status = %v", m)
	}
	if rej, _ := m["rej"].(map[string]any); rej["unsigned_refused"] != float64(1) {
		t.Fatalf("the refusal is missing from the report: %v", m["rej"])
	}
}

func TestEffectiveCapsAreFilteredByTheWhitelist(t *testing.T) {
	a := newAuthority(t)
	p := newSignedPair(t, a, fleetsig.ModeRequired)
	// A signed set may only contain names the local whitelist knows: an unknown
	// capability is dropped, never granted (defence in depth beside the signature).
	p.pushFrame(t, a.frame(t, "caps", "caps-1", capsArgs("exec", "fs:write", "monitor"), nil))
	deadline := time.Now().Add(3 * time.Second)
	for !hasCapability(p.client.effectiveCaps(), "exec") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	got := p.client.effectiveCaps()
	if hasCapability(got, "fs:write") || !hasCapability(got, "exec") {
		t.Fatalf("effective caps = %v", got)
	}
}

// waitCap waits (bounded) until the capability is in force.
func waitCap(t *testing.T, p *wsPair, name string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !hasCapability(p.client.effectiveCaps(), name) {
		if time.Now().After(deadline) {
			t.Fatalf("capability %q never became effective: %v", name, p.client.effectiveCaps())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
