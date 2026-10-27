package secretdelivery

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Tests of the frame handler (contract §5.1, §5.3, §5.4, §5.9, §5.10) against a
// fake host and a fake gateway. The fake gateway plays agent-gateway and
// sencai-backend together: it verifies every proof the way the backend does
// (with the Appendix A fixture certificate, whose key is the handler's signer)
// and answers material requests by sealing with the real §5.5 construction.

func hdCmd(n int) string { return fmt.Sprintf("cmd%029d", n) }
func hdInj(n int) string { return fmt.Sprintf("inj%029d", n) }

func hdFileApply(inj, path string, vv, gen uint32) HostApplyPayload {
	return HostApplyPayload{V: 1, SecretInjectionID: inj, Method: MethodFile, Path: path, Mode: "0600", Owner: "root", Group: "root", ValueVersion: vv, Generation: gen}
}

func hdEnvApply(inj, unit, name string, vv, gen uint32) HostApplyPayload {
	return HostApplyPayload{V: 1, SecretInjectionID: inj, Method: MethodEnvVar, Unit: unit, Name: name, Restart: RestartNone, ValueVersion: vv, Generation: gen}
}

// canaryForms is every encoding a leak test searches for.
func canaryForms(v []byte) []string {
	lower := hex.EncodeToString(v)
	return []string{
		string(v),
		base64.StdEncoding.EncodeToString(v),
		base64.RawStdEncoding.EncodeToString(v),
		base64.URLEncoding.EncodeToString(v),
		base64.RawURLEncoding.EncodeToString(v),
		lower,
		strings.ToUpper(lower),
	}
}

type staticPolicy struct {
	mu   sync.Mutex
	snap PolicySnapshot
}

func (p *staticPolicy) Current() PolicySnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.snap
}

func usablePolicy() *staticPolicy {
	return &staticPolicy{snap: PolicySnapshot{Policy: Policy{
		Enabled:          true,
		FilePathPrefixes: []string{DefaultFilePathPrefix},
		EnvUnits:         []string{"app.service"},
		CleanupOnRevoke:  true,
	}}}
}

// fakeDeliverer records calls and never touches the filesystem.
type fakeDeliverer struct {
	fakeReportSource

	mu      sync.Mutex
	calls   []string
	values  map[string][]byte
	prepare func(p HostApplyPayload) (Outcome, bool)
	apply   func(p HostApplyPayload, value []byte) Outcome
}

func (f *fakeDeliverer) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeDeliverer) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeDeliverer) countCalls(prefix string) int {
	n := 0
	for _, c := range f.callList() {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeDeliverer) PrepareApply(_ PolicySnapshot, p HostApplyPayload) (Outcome, bool) {
	f.record("prepare " + p.SecretInjectionID)
	if f.prepare != nil {
		return f.prepare(p)
	}
	return Outcome{}, false
}

func (f *fakeDeliverer) Apply(_ context.Context, _ PolicySnapshot, p HostApplyPayload, value []byte) Outcome {
	defer clear(value)
	f.record("apply " + p.SecretInjectionID)
	f.mu.Lock()
	if f.values == nil {
		f.values = map[string][]byte{}
	}
	f.values[p.SecretInjectionID] = bytes.Clone(value)
	fn := f.apply
	f.mu.Unlock()
	if fn != nil {
		return fn(p, value)
	}
	return outcome(CodeAppliedCreated, "wrote "+targetLabel(p.Target()), value)
}

func (f *fakeDeliverer) Delete(_ context.Context, _ PolicySnapshot, p HostDeletePayload) Outcome {
	f.record("delete " + p.SecretInjectionID)
	return outcome(CodeDeleted, "removed "+targetLabel(p.Target()))
}

func (f *fakeDeliverer) RevokeCleanup(_ context.Context, snap PolicySnapshot) []CleanupResult {
	f.record(fmt.Sprintf("cleanup usable=%v", snap.Usable()))
	return []CleanupResult{{SecretInjectionID: hdInj(1), Code: CodeDeleted}}
}

type gwCommand struct {
	binding MaterialBinding
	value   []byte
}

// testGateway is the fake agent-gateway + sencai-backend.
type testGateway struct {
	t  *testing.T
	fx popFixture
	h  *Handler

	mu       sync.Mutex
	frames   [][]byte
	requests []MaterialRequestFrame
	results  map[string][]ResultFrame
	reports  []ReportFrame
	reportAt []time.Time
	commands map[string]gwCommand
	attempts map[string]int
	answer   func(n int, req MaterialRequestFrame) (MaterialAnswer, bool)
	failSend func(frame any) bool
	logs     strings.Builder
}

func newTestHandler(t *testing.T, host Deliverer, policy PolicySource) (*Handler, *testGateway, *atomic.Bool) {
	t.Helper()
	granted := &atomic.Bool{}
	granted.Store(true)
	gw := &testGateway{
		t:        t,
		fx:       loadPoPFixture(t),
		results:  map[string][]ResultFrame{},
		commands: map[string]gwCommand{},
		attempts: map[string]int{},
	}
	h := NewHandler(HandlerConfig{
		AgentID:      goldenAgentID,
		AgentVersion: "0.9.0-test",
		Host:         host,
		Policy:       policy,
		Granted:      granted.Load,
		Send:         gw.send,
		Signer:       func() crypto.Signer { return gw.fx.key },
		Logf:         gw.logf,
	})
	h.timing = handlerTiming{
		budget:          3 * time.Second,
		materialWait:    150 * time.Millisecond,
		materialBackoff: []time.Duration{10 * time.Millisecond, 20 * time.Millisecond},
		resultRetryWait: 10 * time.Millisecond,
		revokeWait:      time.Second,
		reportInitial:   time.Hour,
		reportInterval:  time.Hour,
		reportMinGap:    time.Hour,
	}
	gw.h = h
	return h, gw, granted
}

func (g *testGateway) logf(format string, args ...any) {
	g.mu.Lock()
	defer g.mu.Unlock()
	fmt.Fprintf(&g.logs, format+"\n", args...)
}

func (g *testGateway) logText() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.logs.String()
}

func (g *testGateway) send(frame any) error {
	b, err := json.Marshal(frame)
	if err != nil {
		g.t.Errorf("frame %T does not marshal: %v", frame, err)
		return err
	}
	g.mu.Lock()
	g.frames = append(g.frames, b)
	fail := g.failSend
	g.mu.Unlock()
	if fail != nil && fail(frame) {
		return errors.New("write failed")
	}
	switch f := frame.(type) {
	case MaterialRequestFrame:
		g.onRequest(f)
	case ResultFrame:
		g.onResult(f)
	case ReportFrame:
		g.onReport(f)
	default:
		g.t.Errorf("unexpected frame type %T", frame)
	}
	return nil
}

// verifyProof is the backend's signature check with the fixture certificate.
func (g *testGateway) verifyProof(purpose, commandID string, ts int64, body []byte, sig string) {
	input, err := ProofSigningInput(purpose, goldenAgentID, commandID, ts, body)
	if err != nil {
		g.t.Errorf("%s proof input for %s: %v", purpose, commandID, err)
		return
	}
	pub, ok := g.fx.cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		g.t.Error("fixture certificate key is not RSA")
		return
	}
	if err := verifyProofForTest(pub, sig, input, backendPSSOptions); err != nil {
		g.t.Errorf("%s proof for %s does not verify with the certificate: %v", purpose, commandID, err)
	}
}

func (g *testGateway) onRequest(f MaterialRequestFrame) {
	if f.Type != FrameMaterialRequest {
		g.t.Errorf("material request type = %q", f.Type)
	}
	g.verifyProof(ProofPurposeMaterial, f.CommandID, f.ProofTS, []byte(f.RecipientPublicKey), f.ProofSig)
	g.mu.Lock()
	g.requests = append(g.requests, f)
	g.attempts[f.CommandID]++
	n := g.attempts[f.CommandID]
	answer := g.answer
	g.mu.Unlock()
	if answer == nil {
		answer = g.sealedAnswer
	}
	if a, ok := answer(n, f); ok {
		go g.h.DeliverMaterial(a)
	}
}

func (g *testGateway) onResult(f ResultFrame) {
	if f.Type != FrameDeliveryResult {
		g.t.Errorf("result type = %q", f.Type)
	}
	g.verifyProof(ProofPurposeResult, f.CommandID, f.ProofTS, ResultProofBody(f.Status, f.Message), f.ProofSig)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.results[f.CommandID] = append(g.results[f.CommandID], f)
}

func (g *testGateway) onReport(f ReportFrame) {
	if f.Type != FrameDeliveryReport {
		g.t.Errorf("report type = %q", f.Type)
	}
	body, err := DecodeB64URL(f.ReportB64)
	if err != nil {
		g.t.Errorf("report_b64 does not decode: %v", err)
		return
	}
	g.verifyProof(ProofPurposeReport, ProofNoCommand, f.ProofTS, body, f.ProofSig)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reports = append(g.reports, f)
	g.reportAt = append(g.reportAt, time.Now())
}

// sealedAnswer releases the command's value sealed to the request's key.
func (g *testGateway) sealedAnswer(_ int, req MaterialRequestFrame) (MaterialAnswer, bool) {
	g.mu.Lock()
	cmd, ok := g.commands[req.CommandID]
	g.mu.Unlock()
	if !ok {
		g.t.Errorf("material requested for unknown command %s", req.CommandID)
		return MaterialAnswer{}, false
	}
	return g.seal(req, goldenAgentID, req.CommandID, cmd.binding, cmd.value), true
}

// seal is the backend's SealHostMaterial with a caller-chosen binding, so a
// test can seal for the wrong agent, command or target. Never t.Fatal: it runs
// on handler goroutines.
func (g *testGateway) seal(req MaterialRequestFrame, agentID, commandID string, b MaterialBinding, value []byte) MaterialAnswer {
	fail := func(what string, err error) MaterialAnswer {
		g.t.Errorf("test seal: %s: %v", what, err)
		return MaterialAnswer{CommandID: req.CommandID, Refused: true, Status: 599}
	}
	pubBytes, err := DecodeB64URL(req.RecipientPublicKey)
	if err != nil {
		return fail("recipient key", err)
	}
	pub, err := ecdh.X25519().NewPublicKey(pubBytes)
	if err != nil {
		return fail("recipient key", err)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return fail("ephemeral key", err)
	}
	nonce := make([]byte, materialNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return fail("nonce", err)
	}
	aad, err := MaterialAAD(agentID, commandID, b)
	if err != nil {
		return fail("aad", err)
	}
	shared, err := eph.ECDH(pub)
	if err != nil {
		return fail("ecdh", err)
	}
	key, err := deriveMaterialKey(shared, eph.PublicKey().Bytes(), pub.Bytes())
	if err != nil {
		return fail("hkdf", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return fail("aes", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fail("gcm", err)
	}
	enc := base64.RawURLEncoding
	return MaterialAnswer{CommandID: req.CommandID, Material: SealedMaterial{
		Alg:          MaterialAlgorithm,
		Epk:          enc.EncodeToString(eph.PublicKey().Bytes()),
		Nonce:        enc.EncodeToString(nonce),
		Ct:           enc.EncodeToString(gcm.Seal(nil, nonce, value, aad)),
		ValueVersion: b.ValueVersion,
	}}
}

func (g *testGateway) dispatch(cmdID, cmdType string, payload any, value []byte) {
	raw, err := json.Marshal(payload)
	if err != nil {
		g.t.Fatal(err)
	}
	if p, ok := payload.(HostApplyPayload); ok {
		g.mu.Lock()
		g.commands[cmdID] = gwCommand{
			binding: MaterialBinding{InjectionID: p.SecretInjectionID, Target: p.Target(), ValueVersion: p.ValueVersion, Generation: p.Generation},
			value:   value,
		}
		g.mu.Unlock()
	}
	g.h.Handle(DeliveryFrame{CommandID: cmdID, CommandType: cmdType, Payload: raw})
}

func (g *testGateway) waitResult(t *testing.T, cmdID string) ResultFrame {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		rs := g.results[cmdID]
		g.mu.Unlock()
		if len(rs) > 0 {
			return rs[0]
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("no result for command %s; handler log:\n%s", cmdID, g.logText())
	return ResultFrame{}
}

func (g *testGateway) resultCount(cmdID string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.results[cmdID])
}

func (g *testGateway) requestsFor(cmdID string) []MaterialRequestFrame {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []MaterialRequestFrame
	for _, r := range g.requests {
		if r.CommandID == cmdID {
			out = append(out, r)
		}
	}
	return out
}

func (g *testGateway) frameTexts() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, len(g.frames))
	for i, f := range g.frames {
		out[i] = string(f)
	}
	return out
}

func wantResultCode(t *testing.T, r ResultFrame, code Code) {
	t.Helper()
	status, ok := code.Status()
	if !ok {
		t.Fatalf("%s is not a code the agent may emit", code)
	}
	if r.Status != status || !strings.HasPrefix(r.Message, string(code)+": ") {
		t.Fatalf("result = %s %q, want %s %s", r.Status, r.Message, status, code)
	}
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

const hdPath = "/run/sencai-secrets/app/db-password"

func TestHandlerRefusesWithoutTheCapability(t *testing.T) {
	host := &fakeDeliverer{}
	_, gw, granted := newTestHandler(t, host, usablePolicy())
	granted.Store(false)

	gw.dispatch(hdCmd(1), CommandTypeApply, hdFileApply(hdInj(1), hdPath, 1, 1), []byte("sencai-capability-canary"))
	gw.dispatch(hdCmd(2), CommandTypeDelete, HostDeletePayload{V: 1, SecretInjectionID: hdInj(1), Method: MethodFile, Path: hdPath, Generation: 2}, nil)
	for _, id := range []string{hdCmd(1), hdCmd(2)} {
		r := gw.waitResult(t, id)
		wantResultCode(t, r, CodeRefusedDisabled)
		if !strings.Contains(r.Message, "secret:deliver capability is not granted") {
			t.Errorf("message %q does not name the missing capability", r.Message)
		}
	}
	if calls := host.callList(); len(calls) != 0 {
		t.Errorf("host was called without the capability: %v", calls)
	}
	if n := len(gw.requestsFor(hdCmd(1))); n != 0 {
		t.Errorf("%d material requests without the capability", n)
	}
}

func TestHandlerRefusesWhenThePolicyDisablesDelivery(t *testing.T) {
	cases := []struct {
		snap PolicySnapshot
		want string
	}{
		{PolicySnapshot{}, "secret delivery is not enabled in " + PolicyPath},
		{PolicySnapshot{Policy: Policy{Enabled: false, FilePathPrefixes: []string{DefaultFilePathPrefix}}}, "secret delivery is not enabled in " + PolicyPath},
		{PolicySnapshot{ConfigError: "policy file must be owned by root"}, "secret delivery is disabled on this host: policy file must be owned by root"},
	}
	for i, tc := range cases {
		host := &fakeDeliverer{}
		_, gw, _ := newTestHandler(t, host, &staticPolicy{snap: tc.snap})
		// Invalid payload on purpose: a disabled host answers refused_disabled
		// before it looks at the payload (§5.1).
		gw.dispatch(hdCmd(i), CommandTypeApply, json.RawMessage(`{"v":1}`), nil)
		r := gw.waitResult(t, hdCmd(i))
		wantResultCode(t, r, CodeRefusedDisabled)
		if !strings.Contains(r.Message, tc.want) {
			t.Errorf("message %q does not contain %q", r.Message, tc.want)
		}
		if calls := host.callList(); len(calls) != 0 {
			t.Errorf("host was called on a disabled host: %v", calls)
		}
	}
}

func TestHandlerRefusesInvalidPayloadsAndCommandTypes(t *testing.T) {
	host := &fakeDeliverer{}
	h, gw, _ := newTestHandler(t, host, usablePolicy())

	extra := `{"v":1,"secret_injection_id":"` + hdInj(1) + `","method":"file","path":"` + hdPath + `","mode":"0600","owner":"root","group":"root","value_version":1,"generation":1,"value":"x"}`
	cases := []struct {
		cmd, typ string
		payload  json.RawMessage
	}{
		{hdCmd(1), CommandTypeApply, json.RawMessage(`{"v":1}`)},
		{hdCmd(2), CommandTypeApply, json.RawMessage(extra)},
		{hdCmd(3), CommandTypeDelete, json.RawMessage(`[]`)},
		{hdCmd(4), "secret_delivery.exec", json.RawMessage(`{}`)},
		{hdCmd(5), CommandTypeApply, nil},
	}
	for _, tc := range cases {
		h.Handle(DeliveryFrame{CommandID: tc.cmd, CommandType: tc.typ, Payload: tc.payload})
		wantResultCode(t, gw.waitResult(t, tc.cmd), CodeRefusedInvalidPayload)
	}
	if calls := host.callList(); len(calls) != 0 {
		t.Errorf("host was called for an invalid payload: %v", calls)
	}

	// A frame whose command id is not a document id gets no result at all:
	// the gateway would drop it, and the id must not reach a log line.
	h.Handle(DeliveryFrame{CommandID: "../../etc/passwd\nforged log line", CommandType: CommandTypeApply, Payload: []byte(`{}`)})
	time.Sleep(50 * time.Millisecond)
	if got := len(gw.frameTexts()); got != len(cases) {
		t.Errorf("%d frames sent, want %d (nothing for the invalid command id)", got, len(cases))
	}
	if logs := gw.logText(); strings.Contains(logs, "forged log line") || !strings.Contains(logs, "without a valid command id") {
		t.Errorf("log for an invalid command id:\n%s", logs)
	}
}

func TestHandlerLocalRefusalNeverRequestsMaterial(t *testing.T) {
	host := &fakeDeliverer{prepare: func(p HostApplyPayload) (Outcome, bool) {
		if p.SecretInjectionID == hdInj(1) {
			return outcome(CodeRefusedPathNotAllowed, "the path is not under an allowed prefix"), true
		}
		return outcome(CodeAlreadyCurrent, "already holds value version 1"), true
	}}
	_, gw, _ := newTestHandler(t, host, usablePolicy())

	gw.dispatch(hdCmd(1), CommandTypeApply, hdFileApply(hdInj(1), "/srv/elsewhere/key", 1, 1), []byte("v1"))
	gw.dispatch(hdCmd(2), CommandTypeApply, hdFileApply(hdInj(2), hdPath, 1, 2), []byte("v2"))
	wantResultCode(t, gw.waitResult(t, hdCmd(1)), CodeRefusedPathNotAllowed)
	wantResultCode(t, gw.waitResult(t, hdCmd(2)), CodeAlreadyCurrent)
	if n := len(gw.requestsFor(hdCmd(1))) + len(gw.requestsFor(hdCmd(2))); n != 0 {
		t.Errorf("%d material requests for commands the host already finished", n)
	}
	if n := host.countCalls("apply"); n != 0 {
		t.Errorf("Apply called %d times", n)
	}
}

func TestHandlerDeliversSealedMaterial(t *testing.T) {
	fileValue := []byte("sencai-handler-file-canary-5e7c")
	envValue := []byte("sencai-handler-env-canary-8a1d")
	host := &fakeDeliverer{}
	_, gw, _ := newTestHandler(t, host, usablePolicy())

	gw.dispatch(hdCmd(1), CommandTypeApply, hdFileApply(hdInj(1), hdPath, 3, 7), fileValue)
	gw.dispatch(hdCmd(2), CommandTypeApply, hdEnvApply(hdInj(2), "app.service", "DB_PASSWORD", 1, 4), envValue)
	r1 := gw.waitResult(t, hdCmd(1))
	r2 := gw.waitResult(t, hdCmd(2))
	wantResultCode(t, r1, CodeAppliedCreated)
	wantResultCode(t, r2, CodeAppliedCreated)
	if r1.Message != "applied_created: wrote "+hdPath {
		t.Errorf("result message = %q, not the host's outcome", r1.Message)
	}

	host.mu.Lock()
	gotFile, gotEnv := host.values[hdInj(1)], host.values[hdInj(2)]
	host.mu.Unlock()
	if !bytes.Equal(gotFile, fileValue) || !bytes.Equal(gotEnv, envValue) {
		t.Fatal("Apply did not receive the sealed values")
	}

	for _, cmd := range []string{hdCmd(1), hdCmd(2)} {
		reqs := gw.requestsFor(cmd)
		if len(reqs) != 1 {
			t.Fatalf("%d material requests for %s, want 1", len(reqs), cmd)
		}
		key, err := base64.RawURLEncoding.DecodeString(reqs[0].RecipientPublicKey)
		if err != nil || len(key) != 32 || strings.Contains(reqs[0].RecipientPublicKey, "=") {
			t.Errorf("recipient_public_key %q is not an unpadded base64url X25519 key", reqs[0].RecipientPublicKey)
		}
	}
	if gw.requestsFor(hdCmd(1))[0].RecipientPublicKey == gw.requestsFor(hdCmd(2))[0].RecipientPublicKey {
		t.Error("two commands used the same recipient key")
	}

	for _, text := range append(gw.frameTexts(), gw.logText()) {
		for _, v := range [][]byte{fileValue, envValue} {
			for _, form := range canaryForms(v) {
				if strings.Contains(text, form) {
					t.Errorf("value (form %q) leaked into %q", form, text)
				}
			}
		}
		if strings.Contains(text, "recipient_public_key") && !strings.Contains(text, `"type":"secret_material_request"`) {
			t.Errorf("key material outside a material request frame: %s", text)
		}
	}
}

func TestHandlerMaterialRetryMapping(t *testing.T) {
	refused := func(status int) func(int, MaterialRequestFrame) (MaterialAnswer, bool) {
		return func(_ int, req MaterialRequestFrame) (MaterialAnswer, bool) {
			return MaterialAnswer{CommandID: req.CommandID, Refused: true, Status: status}, true
		}
	}
	silent := func(int, MaterialRequestFrame) (MaterialAnswer, bool) { return MaterialAnswer{}, false }

	type tc struct {
		name     string
		answer   func(gw *testGateway) func(int, MaterialRequestFrame) (MaterialAnswer, bool)
		attempts int
		code     Code
		message  string
	}
	var cases []tc
	for _, s := range []int{0, 429, 502, 503, 504} {
		s := s
		cases = append(cases, tc{fmt.Sprintf("retried %d", s), func(*testGateway) func(int, MaterialRequestFrame) (MaterialAnswer, bool) { return refused(s) },
			3, CodeMaterialError, fmt.Sprintf("material_error: material could not be fetched (status %d)", s)})
	}
	cases = append(cases, tc{"no answer", func(*testGateway) func(int, MaterialRequestFrame) (MaterialAnswer, bool) { return silent },
		3, CodeMaterialError, "material_error: material request timed out"})
	for _, s := range []int{400, 403, 404, 409, 410, 501} {
		s := s
		cases = append(cases, tc{fmt.Sprintf("refused %d", s), func(*testGateway) func(int, MaterialRequestFrame) (MaterialAnswer, bool) { return refused(s) },
			1, CodeMaterialRefused, fmt.Sprintf("material_refused: material refused by the platform (status %d)", s)})
	}
	for _, s := range []int{500, 505, 302, 200, 600, -1} {
		s := s
		cases = append(cases, tc{fmt.Sprintf("failed %d", s), func(*testGateway) func(int, MaterialRequestFrame) (MaterialAnswer, bool) { return refused(s) },
			1, CodeMaterialError, fmt.Sprintf("material_error: material could not be fetched (status %d)", s)})
	}
	cases = append(cases,
		tc{"503, silence, then material", func(gw *testGateway) func(int, MaterialRequestFrame) (MaterialAnswer, bool) {
			return func(n int, req MaterialRequestFrame) (MaterialAnswer, bool) {
				switch n {
				case 1:
					return refused(503)(n, req)
				case 2:
					return silent(n, req)
				}
				return gw.sealedAnswer(n, req)
			}
		}, 3, CodeAppliedCreated, "applied_created: wrote " + hdPath},
		tc{"429 then material", func(gw *testGateway) func(int, MaterialRequestFrame) (MaterialAnswer, bool) {
			return func(n int, req MaterialRequestFrame) (MaterialAnswer, bool) {
				if n == 1 {
					return refused(429)(n, req)
				}
				return gw.sealedAnswer(n, req)
			}
		}, 2, CodeAppliedCreated, "applied_created: wrote " + hdPath},
	)

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			host := &fakeDeliverer{}
			h, gw, _ := newTestHandler(t, host, usablePolicy())
			var clock atomic.Int64
			clock.Store(1789000000)
			h.now = func() time.Time { return time.Unix(clock.Add(1), 0) }
			gw.answer = c.answer(gw)

			gw.dispatch(hdCmd(1), CommandTypeApply, hdFileApply(hdInj(1), hdPath, 1, 1), []byte("sencai-retry-canary"))
			r := gw.waitResult(t, hdCmd(1))
			wantResultCode(t, r, c.code)
			if r.Message != c.message {
				t.Errorf("message = %q, want %q", r.Message, c.message)
			}
			reqs := gw.requestsFor(hdCmd(1))
			if len(reqs) != c.attempts {
				t.Fatalf("%d material requests, want %d", len(reqs), c.attempts)
			}
			for i := 1; i < len(reqs); i++ {
				if reqs[i].RecipientPublicKey != reqs[0].RecipientPublicKey {
					t.Error("a retry used a new recipient key; the contract keeps the same key")
				}
				if reqs[i].ProofTS <= reqs[i-1].ProofTS || reqs[i].ProofSig == reqs[i-1].ProofSig {
					t.Error("a retry did not carry a fresh proof_ts and proof_sig")
				}
			}
			wantApplies := 0
			if c.code == CodeAppliedCreated {
				wantApplies = 1
			}
			if n := host.countCalls("apply"); n != wantApplies {
				t.Errorf("Apply called %d times, want %d", n, wantApplies)
			}
		})
	}
}

// TestHandlerKeepsASealedAnswerThatArrivesLate: the answer to an attempt
// arrives after that attempt stopped waiting. Sealed material is still
// openable — every attempt uses the same recipient key — so the handler uses
// it instead of asking again: a second request would hit the platform's
// one-release-per-dispatch fence and end as material_refused although the
// value had already arrived. A late refusal is still dropped.
func TestHandlerKeepsASealedAnswerThatArrivesLate(t *testing.T) {
	deliverLater := func(gw *testGateway, a MaterialAnswer) {
		go func() {
			time.Sleep(250 * time.Millisecond)
			gw.h.DeliverMaterial(a)
		}()
	}
	fence := func(req MaterialRequestFrame) (MaterialAnswer, bool) {
		return MaterialAnswer{CommandID: req.CommandID, Refused: true, Status: 409}, true
	}

	t.Run("late sealed material is used", func(t *testing.T) {
		host := &fakeDeliverer{}
		h, gw, _ := newTestHandler(t, host, usablePolicy())
		h.timing.materialWait = 100 * time.Millisecond
		h.timing.materialBackoff = []time.Duration{400 * time.Millisecond, 400 * time.Millisecond}
		gw.answer = func(n int, req MaterialRequestFrame) (MaterialAnswer, bool) {
			if n == 1 {
				if late, ok := gw.sealedAnswer(n, req); ok {
					deliverLater(gw, late)
				}
				return MaterialAnswer{}, false
			}
			return fence(req)
		}
		value := []byte("sencai-late-answer-canary")
		gw.dispatch(hdCmd(1), CommandTypeApply, hdFileApply(hdInj(1), hdPath, 1, 1), value)
		wantResultCode(t, gw.waitResult(t, hdCmd(1)), CodeAppliedCreated)
		if n := len(gw.requestsFor(hdCmd(1))); n != 1 {
			t.Errorf("%d material requests, want 1: the late answer was thrown away", n)
		}
		host.mu.Lock()
		got := string(host.values[hdInj(1)])
		host.mu.Unlock()
		if got != string(value) {
			t.Error("Apply did not receive the value from the late answer")
		}
	})

	t.Run("a late refusal is dropped and the request repeated", func(t *testing.T) {
		host := &fakeDeliverer{}
		h, gw, _ := newTestHandler(t, host, usablePolicy())
		h.timing.materialWait = 100 * time.Millisecond
		h.timing.materialBackoff = []time.Duration{400 * time.Millisecond, 400 * time.Millisecond}
		gw.answer = func(n int, req MaterialRequestFrame) (MaterialAnswer, bool) {
			if n == 1 {
				deliverLater(gw, MaterialAnswer{CommandID: req.CommandID, Refused: true, Status: 503})
				return MaterialAnswer{}, false
			}
			return gw.sealedAnswer(n, req)
		}
		gw.dispatch(hdCmd(1), CommandTypeApply, hdFileApply(hdInj(1), hdPath, 1, 1), []byte("v"))
		wantResultCode(t, gw.waitResult(t, hdCmd(1)), CodeAppliedCreated)
		if n := len(gw.requestsFor(hdCmd(1))); n != 2 {
			t.Errorf("%d material requests, want 2", n)
		}
	})
}

func TestHandlerRefusesMaterialThatIsNotForThisCommand(t *testing.T) {
	p := hdFileApply(hdInj(1), hdPath, 3, 7)
	right := MaterialBinding{InjectionID: p.SecretInjectionID, Target: p.Target(), ValueVersion: 3, Generation: 7}
	value := []byte("sencai-wrong-material-canary")
	cases := []struct {
		name    string
		answer  func(gw *testGateway, req MaterialRequestFrame) MaterialAnswer
		message string
	}{
		{"algorithm", func(gw *testGateway, req MaterialRequestFrame) MaterialAnswer {
			a := gw.seal(req, goldenAgentID, req.CommandID, right, value)
			a.Material.Alg = "X25519-HKDF-SHA256-AES256GCM-v1"
			return a
		}, "material_error: " + ErrMaterialAlgorithm.Error()},
		{"value version", func(gw *testGateway, req MaterialRequestFrame) MaterialAnswer {
			a := gw.seal(req, goldenAgentID, req.CommandID, right, value)
			a.Material.ValueVersion = 4
			return a
		}, "material_error: " + ErrMaterialValueVersion.Error()},
		{"another command", func(gw *testGateway, req MaterialRequestFrame) MaterialAnswer {
			return gw.seal(req, goldenAgentID, hdCmd(99), right, value)
		}, "material_error: sealed material failed authentication"},
		{"another host", func(gw *testGateway, req MaterialRequestFrame) MaterialAnswer {
			return gw.seal(req, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", req.CommandID, right, value)
		}, "material_error: sealed material failed authentication"},
		{"another target", func(gw *testGateway, req MaterialRequestFrame) MaterialAnswer {
			other := right
			other.Target = Target{Method: MethodFile, Path: "/run/sencai-secrets/app/other"}
			return gw.seal(req, goldenAgentID, req.CommandID, other, value)
		}, "material_error: sealed material failed authentication"},
		{"another generation", func(gw *testGateway, req MaterialRequestFrame) MaterialAnswer {
			other := right
			other.Generation = 8
			return gw.seal(req, goldenAgentID, req.CommandID, other, value)
		}, "material_error: sealed material failed authentication"},
		{"malformed", func(gw *testGateway, req MaterialRequestFrame) MaterialAnswer {
			a := gw.seal(req, goldenAgentID, req.CommandID, right, value)
			a.Material.Ct = "!!"
			return a
		}, "material_error: " + ErrMaterialMalformed.Error()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			host := &fakeDeliverer{}
			_, gw, _ := newTestHandler(t, host, usablePolicy())
			gw.answer = func(_ int, req MaterialRequestFrame) (MaterialAnswer, bool) { return c.answer(gw, req), true }
			gw.dispatch(hdCmd(1), CommandTypeApply, p, value)
			r := gw.waitResult(t, hdCmd(1))
			if r.Message != c.message {
				t.Errorf("message = %q, want %q", r.Message, c.message)
			}
			if n := len(gw.requestsFor(hdCmd(1))); n != 1 {
				t.Errorf("%d material requests; unusable material is not retried", n)
			}
			if n := host.countCalls("apply"); n != 0 {
				t.Error("Apply was called with material that is not this command's")
			}
		})
	}
}

// A signed secret_material names the recipient key it was issued for. Material issued
// for ANOTHER request's key is not opened, even though it is genuinely sealed.
func TestHandlerRefusesSignedMaterialForAnotherRecipientKey(t *testing.T) {
	p := hdFileApply(hdInj(1), hdPath, 3, 7)
	right := MaterialBinding{InjectionID: p.SecretInjectionID, Target: p.Target(), ValueVersion: 3, Generation: 7}
	value := []byte("sencai-rpk-material-canary")
	rpkHash := func(req MaterialRequestFrame) string {
		sum := sha256.Sum256([]byte(req.RecipientPublicKey))
		return hex.EncodeToString(sum[:])
	}
	run := func(t *testing.T, bind func(req MaterialRequestFrame) string) (ResultFrame, *fakeDeliverer) {
		host := &fakeDeliverer{}
		_, gw, _ := newTestHandler(t, host, usablePolicy())
		gw.answer = func(_ int, req MaterialRequestFrame) (MaterialAnswer, bool) {
			a := gw.seal(req, goldenAgentID, req.CommandID, right, value)
			a.RecipientKeySHA256 = bind(req)
			return a, true
		}
		gw.dispatch(hdCmd(1), CommandTypeApply, p, value)
		return gw.waitResult(t, hdCmd(1)), host
	}
	t.Run("matching hash is used", func(t *testing.T) {
		r, host := run(t, rpkHash)
		wantResultCode(t, r, CodeAppliedCreated)
		if host.countCalls("apply") != 1 {
			t.Fatalf("apply calls %d", host.countCalls("apply"))
		}
	})
	t.Run("another request's hash is refused", func(t *testing.T) {
		r, host := run(t, func(MaterialRequestFrame) string {
			return "0000000000000000000000000000000000000000000000000000000000000000"
		})
		wantResultCode(t, r, CodeMaterialError)
		if r.Message != "material_error: "+ErrRecipientKeyMismatch.Error() || host.countCalls("apply") != 0 {
			t.Fatalf("message %q, apply calls %d: foreign material must not be applied", r.Message, host.countCalls("apply"))
		}
	})
	t.Run("no hash (legacy frame) behaves as before", func(t *testing.T) {
		r, _ := run(t, func(MaterialRequestFrame) string { return "" })
		wantResultCode(t, r, CodeAppliedCreated)
	})
}

func TestHandlerInFlightCountsRunningDeliveries(t *testing.T) {
	release := make(chan struct{})
	host := &fakeDeliverer{prepare: func(HostApplyPayload) (Outcome, bool) {
		<-release
		return outcome(CodeAlreadyCurrent, "nothing to do"), true
	}}
	h, gw, _ := newTestHandler(t, host, usablePolicy())
	if h.InFlight() != 0 {
		t.Fatal("idle handler")
	}
	gw.dispatch(hdCmd(1), CommandTypeApply, hdFileApply(hdInj(1), hdPath, 1, 1), []byte("v"))
	deadline := time.Now().Add(2 * time.Second)
	for h.InFlight() != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if h.InFlight() != 1 {
		t.Fatalf("InFlight = %d while a delivery runs", h.InFlight())
	}
	close(release)
	gw.waitResult(t, hdCmd(1))
}

func TestHandlerStopsAtItsBudget(t *testing.T) {
	host := &fakeDeliverer{}
	h, gw, _ := newTestHandler(t, host, usablePolicy())
	h.timing.budget = 200 * time.Millisecond
	h.timing.materialWait = 5 * time.Second
	gw.answer = func(int, MaterialRequestFrame) (MaterialAnswer, bool) { return MaterialAnswer{}, false }

	start := time.Now()
	gw.dispatch(hdCmd(1), CommandTypeApply, hdFileApply(hdInj(1), hdPath, 1, 1), []byte("v"))
	r := gw.waitResult(t, hdCmd(1))
	wantResultCode(t, r, CodeTimeout)
	if !strings.Contains(r.Message, "ran out of time") {
		t.Errorf("message = %q", r.Message)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("the command ran %s, far past its 200ms budget", elapsed)
	}
}

func TestHandlerIgnoresADuplicateFrameButRunsARedispatch(t *testing.T) {
	release := make(chan struct{})
	host := &fakeDeliverer{prepare: func(HostApplyPayload) (Outcome, bool) {
		<-release
		return outcome(CodeAlreadyCurrent, "nothing to do"), true
	}}
	_, gw, _ := newTestHandler(t, host, usablePolicy())
	p := hdFileApply(hdInj(1), hdPath, 1, 1)

	gw.dispatch(hdCmd(1), CommandTypeApply, p, []byte("v"))
	waitUntil(t, "the first frame to reach the host", func() bool { return host.countCalls("prepare") == 1 })
	gw.dispatch(hdCmd(1), CommandTypeApply, p, []byte("v"))
	if !strings.Contains(gw.logText(), "already being processed") {
		t.Error("the duplicate frame was not reported as ignored")
	}
	close(release)
	gw.waitResult(t, hdCmd(1))
	time.Sleep(50 * time.Millisecond)
	if n := gw.resultCount(hdCmd(1)); n != 1 {
		t.Fatalf("%d results for one in-flight command", n)
	}

	// The same command id arriving again later is a redispatch and runs.
	gw.dispatch(hdCmd(1), CommandTypeApply, p, []byte("v"))
	waitUntil(t, "the redispatch to finish", func() bool { return gw.resultCount(hdCmd(1)) == 2 })
	if n := host.countCalls("prepare"); n != 2 {
		t.Errorf("PrepareApply ran %d times, want 2", n)
	}
}

func TestHandlerRunsAtMostFourDeliveriesAtOnce(t *testing.T) {
	var current, peak atomic.Int32
	release := make(chan struct{})
	host := &fakeDeliverer{prepare: func(HostApplyPayload) (Outcome, bool) {
		n := current.Add(1)
		for {
			old := peak.Load()
			if n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		<-release
		current.Add(-1)
		return outcome(CodeAlreadyCurrent, "nothing to do"), true
	}}
	_, gw, _ := newTestHandler(t, host, usablePolicy())

	for i := 1; i <= 7; i++ {
		gw.dispatch(hdCmd(i), CommandTypeApply, hdFileApply(hdInj(i), fmt.Sprintf("/run/sencai-secrets/app/key-%d", i), 1, 1), []byte("v"))
	}
	waitUntil(t, "four deliveries to start", func() bool { return current.Load() == MaxConcurrentDeliveries })
	time.Sleep(100 * time.Millisecond)
	if n := host.countCalls("prepare"); n != MaxConcurrentDeliveries {
		t.Errorf("%d deliveries started while %d were running", n, MaxConcurrentDeliveries)
	}
	close(release)
	for i := 1; i <= 7; i++ {
		wantResultCode(t, gw.waitResult(t, hdCmd(i)), CodeAlreadyCurrent)
	}
	if p := peak.Load(); p != MaxConcurrentDeliveries {
		t.Errorf("peak concurrency = %d, want %d", p, MaxConcurrentDeliveries)
	}
}

func TestHandlerSerialisesCommandsForTheSameTarget(t *testing.T) {
	gates := map[string]chan struct{}{hdInj(1): make(chan struct{}), hdInj(2): make(chan struct{}), hdInj(3): make(chan struct{})}
	entered := make(chan string, 3)
	host := &fakeDeliverer{prepare: func(p HostApplyPayload) (Outcome, bool) {
		entered <- p.SecretInjectionID
		<-gates[p.SecretInjectionID]
		return outcome(CodeAlreadyCurrent, "nothing to do"), true
	}}
	_, gw, _ := newTestHandler(t, host, usablePolicy())
	want := func(id string) {
		t.Helper()
		select {
		case got := <-entered:
			if got != id {
				t.Fatalf("%s started, want %s", got, id)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s never started", id)
		}
	}

	// Two variables of one unit share one EnvironmentFile, so one serial key.
	gw.dispatch(hdCmd(1), CommandTypeApply, hdEnvApply(hdInj(1), "app.service", "DB_PASSWORD", 1, 1), []byte("a"))
	want(hdInj(1))
	gw.dispatch(hdCmd(2), CommandTypeApply, hdEnvApply(hdInj(2), "app.service", "API_TOKEN", 1, 1), []byte("b"))
	gw.dispatch(hdCmd(3), CommandTypeApply, hdEnvApply(hdInj(3), "worker.service", "API_TOKEN", 1, 1), []byte("c"))
	want(hdInj(3)) // another unit is not held up
	select {
	case got := <-entered:
		t.Fatalf("%s started while another command for the same unit was running", got)
	case <-time.After(150 * time.Millisecond):
	}
	close(gates[hdInj(1)])
	want(hdInj(2))
	close(gates[hdInj(2)])
	close(gates[hdInj(3)])
	for i := 1; i <= 3; i++ {
		gw.waitResult(t, hdCmd(i))
	}
}

func TestHandlerRevokeStopsDeliveriesThenCleansUp(t *testing.T) {
	t.Run("granted", func(t *testing.T) {
		host := &fakeDeliverer{}
		h, gw, _ := newTestHandler(t, host, usablePolicy())
		h.timing.materialWait = 5 * time.Second
		gw.answer = func(int, MaterialRequestFrame) (MaterialAnswer, bool) { return MaterialAnswer{}, false }

		gw.dispatch(hdCmd(1), CommandTypeApply, hdFileApply(hdInj(1), hdPath, 1, 1), []byte("v"))
		waitUntil(t, "the material request", func() bool { return len(gw.requestsFor(hdCmd(1))) == 1 })

		results := h.Revoke(context.Background())
		if gw.resultCount(hdCmd(1)) != 1 {
			t.Fatal("Revoke returned before the running delivery had finished")
		}
		r := gw.waitResult(t, hdCmd(1))
		wantResultCode(t, r, CodeTimeout)
		if !strings.Contains(r.Message, "being revoked") {
			t.Errorf("message = %q", r.Message)
		}
		calls := host.callList()
		if len(calls) == 0 || calls[len(calls)-1] != "cleanup usable=true" || len(results) != 1 {
			t.Fatalf("calls = %v, results = %v; cleanup must run last, with the current policy", calls, results)
		}

		gw.dispatch(hdCmd(2), CommandTypeApply, hdFileApply(hdInj(2), hdPath, 1, 1), []byte("v"))
		time.Sleep(50 * time.Millisecond)
		if gw.resultCount(hdCmd(2)) != 0 || !strings.Contains(gw.logText(), "dropped: the agent is being revoked") {
			t.Error("a frame after revoke was not dropped")
		}
	})
	t.Run("not granted", func(t *testing.T) {
		host := &fakeDeliverer{}
		h, gw, granted := newTestHandler(t, host, usablePolicy())
		granted.Store(false)
		if res := h.Revoke(context.Background()); res != nil {
			t.Errorf("results = %v", res)
		}
		if n := host.countCalls("cleanup"); n != 0 {
			t.Error("cleanup ran without the secret:deliver capability")
		}
		if !strings.Contains(gw.logText(), "revoke cleanup skipped") {
			t.Error("skipped cleanup was not logged")
		}
	})
}

func TestHandlerRetriesAResultThatCouldNotBeSent(t *testing.T) {
	t.Run("recovers", func(t *testing.T) {
		host := &fakeDeliverer{prepare: func(HostApplyPayload) (Outcome, bool) { return outcome(CodeAlreadyCurrent, "x"), true }}
		_, gw, _ := newTestHandler(t, host, usablePolicy())
		var failures atomic.Int32
		gw.failSend = func(frame any) bool {
			if _, ok := frame.(ResultFrame); ok {
				return failures.Add(1) <= 2
			}
			return false
		}
		gw.dispatch(hdCmd(1), CommandTypeApply, hdFileApply(hdInj(1), hdPath, 1, 1), []byte("v"))
		wantResultCode(t, gw.waitResult(t, hdCmd(1)), CodeAlreadyCurrent)
		logs := gw.logText()
		if !strings.Contains(logs, "result could not be sent (attempt 1 of 3)") || !strings.Contains(logs, "(attempt 2 of 3)") {
			t.Errorf("log:\n%s", logs)
		}
	})
	t.Run("gives up", func(t *testing.T) {
		host := &fakeDeliverer{prepare: func(HostApplyPayload) (Outcome, bool) { return outcome(CodeAlreadyCurrent, "x"), true }}
		_, gw, _ := newTestHandler(t, host, usablePolicy())
		gw.failSend = func(frame any) bool { _, ok := frame.(ResultFrame); return ok }
		gw.dispatch(hdCmd(1), CommandTypeApply, hdFileApply(hdInj(1), hdPath, 1, 1), []byte("v"))
		waitUntil(t, "the handler to give up", func() bool { return strings.Contains(gw.logText(), "will offer the command again") })
		if gw.resultCount(hdCmd(1)) != 0 {
			t.Error("a result was recorded although every send failed")
		}
	})
}

func TestHandlerWithoutASignerSendsNothing(t *testing.T) {
	host := &fakeDeliverer{}
	h, gw, _ := newTestHandler(t, host, usablePolicy())
	h.signer = func() crypto.Signer { return nil }

	gw.dispatch(hdCmd(1), CommandTypeApply, hdFileApply(hdInj(1), hdPath, 1, 1), []byte("v"))
	time.Sleep(50 * time.Millisecond)
	if n := len(gw.frameTexts()); n != 0 {
		t.Errorf("%d frames sent without a signer", n)
	}
	if !strings.Contains(gw.logText(), "cannot sign") {
		t.Error("dropping the command was not logged")
	}
	if err := h.SendReport(); !errors.Is(err, errNoSigner) {
		t.Errorf("SendReport = %v", err)
	}
	if n := len(host.callList()); n != 0 {
		t.Error("host was called without a signer")
	}
}

func TestHandlerDeleteNeedsNoMaterial(t *testing.T) {
	host := &fakeDeliverer{}
	_, gw, _ := newTestHandler(t, host, usablePolicy())
	gw.dispatch(hdCmd(1), CommandTypeDelete, HostDeletePayload{V: 1, SecretInjectionID: hdInj(1), Method: MethodEnvVar, Unit: "app.service", Name: "DB_PASSWORD", Restart: RestartNone, Generation: 3}, nil)
	r := gw.waitResult(t, hdCmd(1))
	wantResultCode(t, r, CodeDeleted)
	if len(gw.requestsFor(hdCmd(1))) != 0 {
		t.Error("a delete requested material")
	}
	if calls := host.callList(); len(calls) != 1 || calls[0] != "delete "+hdInj(1) {
		t.Errorf("calls = %v", calls)
	}
}

func TestHandlerCapabilityWithdrawnWhileTheValueIsOnItsWay(t *testing.T) {
	host := &fakeDeliverer{}
	_, gw, granted := newTestHandler(t, host, usablePolicy())
	gw.answer = func(n int, req MaterialRequestFrame) (MaterialAnswer, bool) {
		a, ok := gw.sealedAnswer(n, req)
		granted.Store(false)
		return a, ok
	}
	value := []byte("sencai-withdrawn-canary")
	gw.dispatch(hdCmd(1), CommandTypeApply, hdFileApply(hdInj(1), hdPath, 1, 1), value)
	r := gw.waitResult(t, hdCmd(1))
	wantResultCode(t, r, CodeRefusedDisabled)
	if !strings.Contains(r.Message, "withdrawn") {
		t.Errorf("message = %q", r.Message)
	}
	if host.countCalls("apply") != 0 {
		t.Error("the value was written after the capability was withdrawn")
	}
}

func TestDeliverMaterialForAnUnknownCommandIsDropped(t *testing.T) {
	host := &fakeDeliverer{}
	h, gw, _ := newTestHandler(t, host, usablePolicy())
	canary := base64.RawURLEncoding.EncodeToString([]byte("sencai-unknown-material-canary"))

	h.DeliverMaterial(MaterialAnswer{CommandID: hdCmd(42), Material: SealedMaterial{Alg: MaterialAlgorithm, Epk: canary, Nonce: canary, Ct: canary, ValueVersion: 9}})
	h.DeliverMaterial(MaterialAnswer{CommandID: hdCmd(43), Refused: true, Status: 409})
	h.DeliverMaterial(MaterialAnswer{CommandID: "not-an-id\nforged", Material: SealedMaterial{Ct: canary}})
	logs := gw.logText()
	for _, want := range []string{
		"ws: secret_material for unknown command, dropped command_id=" + hdCmd(42),
		"ws: secret_material_refused for unknown command, dropped command_id=" + hdCmd(43),
		"ws: secret_material without a valid command id, dropped",
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("log does not contain %q:\n%s", want, logs)
		}
	}
	if strings.Contains(logs, canary) || strings.Contains(logs, "forged") {
		t.Errorf("log carries frame content:\n%s", logs)
	}
}

func TestHandlerSurvivesAPanicInTheHost(t *testing.T) {
	host := &fakeDeliverer{prepare: func(HostApplyPayload) (Outcome, bool) {
		panic("sencai-panic-canary")
	}}
	_, gw, _ := newTestHandler(t, host, usablePolicy())
	gw.dispatch(hdCmd(1), CommandTypeApply, hdFileApply(hdInj(1), hdPath, 1, 1), []byte("v"))
	r := gw.waitResult(t, hdCmd(1))
	wantResultCode(t, r, CodeFSError)
	for _, text := range append(gw.frameTexts(), gw.logText()) {
		if strings.Contains(text, "sencai-panic-canary") {
			t.Errorf("panic value leaked into %q", text)
		}
	}
}

func TestHandlerReportIsSignedOverTheDecodedBytes(t *testing.T) {
	host := &fakeDeliverer{fakeReportSource: fakeReportSource{
		systemd: true,
		targets: []ReportTarget{{SecretInjectionID: hdInj(1), Generation: 7, State: TargetPresent}},
	}}
	policy := usablePolicy()
	h, gw, granted := newTestHandler(t, host, policy)

	for _, capability := range []bool{true, false} {
		granted.Store(capability)
		if err := h.SendReport(); err != nil {
			t.Fatal(err)
		}
		gw.mu.Lock()
		f := gw.reports[len(gw.reports)-1]
		gw.mu.Unlock()
		body, err := DecodeB64URL(f.ReportB64)
		if err != nil {
			t.Fatal(err)
		}
		want, err := BuildReport("0.9.0-test", policy.Current(), host, capability)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(body, want) {
			t.Errorf("report body =\n%s\nwant\n%s", body, want)
		}
		if r := decodeReportStrict(t, body); r.CapabilityGrantedLocally != capability {
			t.Errorf("capability_granted_locally = %v, want %v", r.CapabilityGrantedLocally, capability)
		}
	}
}

// TestReportLoopCadence: once after the initial delay, kicks collapse into one
// report no sooner than the minimum gap, the next periodic report follows the
// latest report, and nothing is sent after the connection's context ends.
func TestReportLoopCadence(t *testing.T) {
	host := &fakeDeliverer{}
	h, gw, _ := newTestHandler(t, host, usablePolicy())
	h.timing.reportInitial = 30 * time.Millisecond
	h.timing.reportMinGap = 250 * time.Millisecond
	h.timing.reportInterval = 700 * time.Millisecond

	count := func() int {
		gw.mu.Lock()
		defer gw.mu.Unlock()
		return len(gw.reports)
	}
	at := func(i int) time.Time {
		gw.mu.Lock()
		defer gw.mu.Unlock()
		return gw.reportAt[i]
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	start := time.Now()
	go func() {
		h.RunReportLoop(ctx)
		close(done)
	}()

	waitUntil(t, "the first report", func() bool { return count() >= 1 })
	if d := at(0).Sub(start); d < 25*time.Millisecond {
		t.Errorf("first report after %s, before the initial delay", d)
	}
	h.KickReport()
	h.KickReport()
	h.KickReport()
	waitUntil(t, "the kicked report", func() bool { return count() >= 2 })
	if gap := at(1).Sub(at(0)); gap < 240*time.Millisecond {
		t.Errorf("kicked report came %s after the previous one, inside the minimum gap", gap)
	}
	time.Sleep(150 * time.Millisecond)
	if n := count(); n != 2 {
		t.Errorf("%d reports; three kicks must collapse into one", n)
	}
	waitUntil(t, "the periodic report", func() bool { return count() >= 3 })
	if gap := at(2).Sub(at(1)); gap < 690*time.Millisecond {
		t.Errorf("periodic report came %s after the previous one, before the interval", gap)
	}

	cancel()
	<-done
	n := count()
	h.KickReport()
	time.Sleep(100 * time.Millisecond)
	if count() != n {
		t.Error("a report was sent after the loop's context ended")
	}
}

// TestDefaultReportGapLeavesAMarginOverTheGateway: agent-gateway drops a
// report that its read loop reaches less than 60 s after the previous one on
// the same connection. It measures when the loop reaches each frame, and the
// loop can be held up for seconds (a synchronous send), so two reports written
// exactly 60 s apart can arrive less than 60 s apart and the second is lost —
// the platform then sees the host's state up to 5 minutes late. The agent keeps
// 5 s of margin.
func TestDefaultReportGapLeavesAMarginOverTheGateway(t *testing.T) {
	const gatewayReportRelayInterval = 60 * time.Second
	if gap := defaultHandlerTiming().reportMinGap; gap < gatewayReportRelayInterval+5*time.Second {
		t.Errorf("reportMinGap = %s, want at least %s", gap, gatewayReportRelayInterval+5*time.Second)
	}
}

func TestHandlerKicksAReportAfterACommand(t *testing.T) {
	host := &fakeDeliverer{}
	h, gw, granted := newTestHandler(t, host, usablePolicy())
	h.timing.reportMinGap = 0
	granted.Store(false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.RunReportLoop(ctx)

	gw.dispatch(hdCmd(1), CommandTypeApply, hdFileApply(hdInj(1), hdPath, 1, 1), []byte("v"))
	gw.waitResult(t, hdCmd(1))
	waitUntil(t, "a report after the command", func() bool {
		gw.mu.Lock()
		defer gw.mu.Unlock()
		return len(gw.reports) == 1
	})
}
