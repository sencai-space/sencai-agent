package ws

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sencai/sencai-agent/internal/config"
	"github.com/sencai/sencai-agent/internal/secretdelivery"
)

// WebSocket-level tests of host secret delivery (contract §5.3, §8.4): frame
// routing in the real read loop over a real WebSocket pair, revoke ordering,
// the capability push reaching the report, and a leak test over captured log
// output and every frame the agent wrote. The command logic itself is tested
// in internal/secretdelivery.

const wsAgentID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

var (
	wsKeyOnce sync.Once
	wsKey     *rsa.PrivateKey
)

// wsTestKey is a throwaway RSA key generated for this test run; it stands in
// for the agent's mTLS key.
func wsTestKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	wsKeyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		wsKey = k
	})
	return wsKey
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// captureLog sends the standard logger to a buffer for the test's duration.
func captureLog(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(buf)
	t.Cleanup(func() {
		log.SetOutput(prev)
		log.SetFlags(flags)
	})
	return buf
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

type wsFakeHost struct {
	mu      sync.Mutex
	events  func(string)
	calls   []string
	values  map[string][]byte
	block   chan struct{}
	entered chan struct{}
	done    bool // PrepareApply finishes the command (already_current)
}

func (f *wsFakeHost) record(s string) {
	f.mu.Lock()
	f.calls = append(f.calls, s)
	ev := f.events
	f.mu.Unlock()
	if ev != nil {
		ev(s)
	}
}

func (f *wsFakeHost) PrepareApply(_ secretdelivery.PolicySnapshot, p secretdelivery.HostApplyPayload) (secretdelivery.Outcome, bool) {
	f.record("prepare " + p.SecretInjectionID)
	if f.entered != nil {
		f.entered <- struct{}{}
	}
	if f.block != nil {
		<-f.block
	}
	if f.done {
		return secretdelivery.Outcome{Code: secretdelivery.CodeAlreadyCurrent, Message: secretdelivery.FormatResultMessage(secretdelivery.CodeAlreadyCurrent, "nothing to do")}, true
	}
	return secretdelivery.Outcome{}, false
}

func (f *wsFakeHost) Apply(_ context.Context, _ secretdelivery.PolicySnapshot, p secretdelivery.HostApplyPayload, value []byte) secretdelivery.Outcome {
	defer clear(value)
	f.record("apply " + p.SecretInjectionID)
	f.mu.Lock()
	if f.values == nil {
		f.values = map[string][]byte{}
	}
	f.values[p.SecretInjectionID] = bytes.Clone(value)
	f.mu.Unlock()
	return secretdelivery.Outcome{Code: secretdelivery.CodeAppliedCreated, Message: secretdelivery.FormatResultMessage(secretdelivery.CodeAppliedCreated, "wrote "+p.Path, value)}
}

func (f *wsFakeHost) Delete(_ context.Context, _ secretdelivery.PolicySnapshot, p secretdelivery.HostDeletePayload) secretdelivery.Outcome {
	f.record("delete " + p.SecretInjectionID)
	return secretdelivery.Outcome{Code: secretdelivery.CodeDeleted, Message: secretdelivery.FormatResultMessage(secretdelivery.CodeDeleted, "removed "+p.Path)}
}

func (f *wsFakeHost) RevokeCleanup(context.Context, secretdelivery.PolicySnapshot) []secretdelivery.CleanupResult {
	f.record("cleanup")
	return nil
}

func (f *wsFakeHost) ReportTargets() ([]secretdelivery.ReportTarget, error) {
	return []secretdelivery.ReportTarget{}, nil
}
func (f *wsFakeHost) SystemdAvailable() bool { return true }
func (f *wsFakeHost) ManifestError() string  { return "" }

type wsPolicy struct{ snap secretdelivery.PolicySnapshot }

func (p wsPolicy) Current() secretdelivery.PolicySnapshot { return p.snap }

func usableWSPolicy() wsPolicy {
	return wsPolicy{snap: secretdelivery.PolicySnapshot{Policy: secretdelivery.Policy{
		Enabled: true, FilePathPrefixes: []string{secretdelivery.DefaultFilePathPrefix}, CleanupOnRevoke: true,
	}}}
}

// wsPair is a real WebSocket pair: the Client's read loop on one end, the test
// playing agent-gateway on the other.
type wsPair struct {
	client  *Client
	srv     *websocket.Conn
	writeMu sync.Mutex
	frames  chan []byte
	loopErr chan error

	allMu sync.Mutex
	all   []string
}

func newWSPair(t *testing.T, caps []string, host secretdelivery.Deliverer, policy secretdelivery.PolicySource) *wsPair {
	t.Helper()
	return newWSPairWith(t, caps, host, policy, nil)
}

// newWSPairWith is newWSPair with a hook that configures the Client before its read
// loop starts (the signed command tests install their own verifier there).
func newWSPairWith(t *testing.T, caps []string, host secretdelivery.Deliverer, policy secretdelivery.PolicySource, setup func(*Client)) *wsPair {
	t.Helper()
	srvConns := make(chan *websocket.Conn, 1)
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		srvConns <- conn
	}))
	t.Cleanup(srv.Close)

	clientConn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial test server: %v", err)
	}
	p := &wsPair{srv: <-srvConns, frames: make(chan []byte, 64), loopErr: make(chan error, 1)}
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = p.srv.Close()
	})

	c := &Client{
		cfg:          &config.Config{AgentID: wsAgentID, Capabilities: caps},
		agentVersion: "0.9.0-ws-test",
		conn:         clientConn,
		configPath:   filepath.Join(t.TempDir(), "config.yaml"),
	}
	if setup != nil {
		setup(c)
	} else {
		c.fleet = legacyAutoFleet(t)
	}
	c.setProofSigner(wsTestKey(t))
	c.secretDelivery = c.newSecretDeliveryHandler(host, policy)
	p.client = c

	go func() {
		for {
			_, data, err := p.srv.ReadMessage()
			if err != nil {
				return
			}
			p.allMu.Lock()
			p.all = append(p.all, string(data))
			p.allMu.Unlock()
			p.frames <- data
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { p.loopErr <- c.readLoop(ctx, clientConn) }()
	return p
}

func (p *wsPair) push(t *testing.T, v any) {
	t.Helper()
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if err := p.srv.WriteJSON(v); err != nil {
		t.Fatalf("push: %v", err)
	}
}

func (p *wsPair) pushRaw(t *testing.T, b string) {
	t.Helper()
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if err := p.srv.WriteMessage(websocket.TextMessage, []byte(b)); err != nil {
		t.Fatalf("push: %v", err)
	}
}

// next returns the next frame the agent wrote; it must be of type want.
func (p *wsPair) next(t *testing.T, want string) map[string]any {
	t.Helper()
	select {
	case data := <-p.frames:
		var m map[string]any
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatalf("frame is not JSON: %v", err)
		}
		if m["type"] != want {
			t.Fatalf("frame type = %v, want %s: %s", m["type"], want, data)
		}
		return m
	case <-time.After(5 * time.Second):
		t.Fatalf("no %s frame", want)
		return nil
	}
}

func (p *wsPair) allFrames() []string {
	p.allMu.Lock()
	defer p.allMu.Unlock()
	return append([]string(nil), p.all...)
}

func deliveryFrame(t *testing.T, commandID, commandType string, payload any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"type": "secret_delivery", "command_id": commandID, "command_type": commandType, "payload": json.RawMessage(raw)}
}

func wsFileApply(inj, path string, vv, gen uint32) secretdelivery.HostApplyPayload {
	return secretdelivery.HostApplyPayload{V: 1, SecretInjectionID: inj, Method: secretdelivery.MethodFile, Path: path, Mode: "0600", Owner: "root", Group: "root", ValueVersion: vv, Generation: gen}
}

// wsVerifyProof is the backend's §5.6 check with the test key.
func wsVerifyProof(t *testing.T, purpose, commandID string, frame map[string]any, body []byte) {
	t.Helper()
	ts := int64(frame["proof_ts"].(float64))
	input, err := secretdelivery.ProofSigningInput(purpose, wsAgentID, commandID, ts, body)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(frame["proof_sig"].(string))
	if err != nil {
		t.Fatalf("proof_sig is not unpadded base64url: %v", err)
	}
	digest := sha256.Sum256(input)
	if err := rsa.VerifyPSS(&wsTestKey(t).PublicKey, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}); err != nil {
		t.Errorf("%s proof does not verify: %v", purpose, err)
	}
}

// wsSealMaterial is the backend's §5.5 seal, written out here independently of
// the agent's opener.
func wsSealMaterial(t *testing.T, recipientB64, commandID string, b secretdelivery.MaterialBinding, value []byte) map[string]any {
	t.Helper()
	pubBytes, err := base64.RawURLEncoding.DecodeString(recipientB64)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ecdh.X25519().NewPublicKey(pubBytes)
	if err != nil {
		t.Fatal(err)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := eph.ECDH(pub)
	if err != nil {
		t.Fatal(err)
	}
	salt := append(eph.PublicKey().Bytes(), pubBytes...)
	key, err := hkdf.Key(sha256.New, shared, salt, "sencai.host-secret-material.v1", 32)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	aad, err := secretdelivery.MaterialAAD(wsAgentID, commandID, b)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	return map[string]any{
		"type": "secret_material", "command_id": commandID, "alg": secretdelivery.MaterialAlgorithm,
		"epk": enc.EncodeToString(eph.PublicKey().Bytes()), "nonce": enc.EncodeToString(nonce),
		"ct": enc.EncodeToString(gcm.Seal(nil, nonce, value, aad)), "value_version": b.ValueVersion,
	}
}

func valueEncodings(v []byte) []string {
	lower := hex.EncodeToString(v)
	return []string{
		string(v),
		base64.StdEncoding.EncodeToString(v), base64.RawStdEncoding.EncodeToString(v),
		base64.URLEncoding.EncodeToString(v), base64.RawURLEncoding.EncodeToString(v),
		lower, strings.ToUpper(lower),
	}
}

const (
	wsCmd1 = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"
	wsCmd2 = "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2"
	wsCmd3 = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3"
	wsInj1 = "i1i1i1i1i1i1i1i1i1i1i1i1i1i1i1i1"
	wsPath = "/run/sencai-secrets/app/db-password"
)

// TestReadLoopDoesNotWaitForASlowSecretDelivery: while a delivery is stuck in
// the host, the read loop keeps handling frames — here a capabilities_update.
func TestReadLoopDoesNotWaitForASlowSecretDelivery(t *testing.T) {
	host := &wsFakeHost{block: make(chan struct{}), entered: make(chan struct{}, 1), done: true}
	p := newWSPair(t, []string{"secret:deliver"}, host, usableWSPolicy())

	p.push(t, deliveryFrame(t, wsCmd1, secretdelivery.CommandTypeApply, wsFileApply(wsInj1, wsPath, 1, 1)))
	select {
	case <-host.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the delivery never reached the host")
	}
	p.push(t, map[string]any{"type": "capabilities_update", "capabilities": []string{"secret:deliver", "monitor"}})
	waitFor(t, "the capabilities_update to be handled while the delivery is blocked", func() bool {
		return p.client.capabilityGranted("monitor")
	})

	close(host.block)
	result := p.next(t, "secret_delivery_result")
	if result["command_id"] != wsCmd1 || !strings.HasPrefix(result["message"].(string), "already_current: ") {
		t.Errorf("result = %v", result)
	}
}

func TestSecretMaterialFramesTheLoopCannotUseAreDroppedQuietly(t *testing.T) {
	logs := captureLog(t)
	p := newWSPair(t, []string{"secret:deliver"}, &wsFakeHost{}, usableWSPolicy())
	canary := base64.RawURLEncoding.EncodeToString([]byte("sencai-ws-unknown-material-canary"))

	p.push(t, map[string]any{"type": "secret_material", "command_id": wsCmd2, "alg": secretdelivery.MaterialAlgorithm, "epk": canary, "nonce": canary, "ct": canary, "value_version": 3})
	p.pushRaw(t, `{"type":"secret_material","command_id":"`+wsCmd3+`","ct":"`+canary+`","value_version":"`+canary+`"}`)
	waitFor(t, "both frames to be logged", func() bool {
		s := logs.String()
		return strings.Contains(s, "ws: secret_material for unknown command, dropped command_id="+wsCmd2) &&
			strings.Contains(s, "ws: ignoring malformed host secret delivery frame")
	})
	if strings.Contains(logs.String(), canary) {
		t.Errorf("frame content reached the log:\n%s", logs.String())
	}
	if frames := p.allFrames(); len(frames) != 0 {
		t.Errorf("the agent answered frames it could not use: %v", frames)
	}
}

func TestRevokeCleansUpSecretDeliveriesBeforeWipingState(t *testing.T) {
	for _, granted := range []bool{true, false} {
		var mu sync.Mutex
		var events []string
		record := func(s string) {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, s)
		}
		caps := []string{"monitor"}
		if granted {
			caps = append(caps, "secret:deliver")
		}
		c := &Client{cfg: &config.Config{AgentID: wsAgentID, Capabilities: caps}}
		c.fleet = legacyAutoFleet(t)
		host := &wsFakeHost{events: record}
		c.secretDelivery = c.newSecretDeliveryHandler(host, usableWSPolicy())
		c.removeDataDir = func(path string) error {
			record("remove " + path)
			return nil
		}
		c.stopService = func() { record("stop") }

		c.handleRevoke("customer_requested")

		want := []string{"remove " + config.DataDir(), "stop"}
		if granted {
			want = append([]string{"cleanup"}, want...)
		}
		mu.Lock()
		got := strings.Join(events, ",")
		mu.Unlock()
		if got != strings.Join(want, ",") {
			t.Errorf("granted=%v: revoke steps = %s, want %s", granted, got, strings.Join(want, ","))
		}
	}
}

func TestRevokeFrameStillEndsTheSession(t *testing.T) {
	host := &wsFakeHost{}
	p := newWSPair(t, []string{"secret:deliver"}, host, usableWSPolicy())
	removed := make(chan string, 1)
	p.client.removeDataDir = func(path string) error { removed <- path; return nil }
	p.client.stopService = func() {}

	p.push(t, map[string]any{"type": "revoke", "reason": "customer_requested"})
	select {
	case err := <-p.loopErr:
		if err != errRevoked {
			t.Fatalf("readLoop returned %v, want errRevoked", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("readLoop did not end after revoke")
	}
	if path := <-removed; path != config.DataDir() {
		t.Errorf("removed %q", path)
	}
	host.mu.Lock()
	defer host.mu.Unlock()
	if len(host.calls) != 1 || host.calls[0] != "cleanup" {
		t.Errorf("host calls = %v", host.calls)
	}
}

// TestCapabilityPushReachesTheReport: agent-gateway pushes the capability set
// on every connect (§4.3); the next report must say whether secret:deliver
// arrived, and the persisted set keeps it.
func TestCapabilityPushReachesTheReport(t *testing.T) {
	p := newWSPair(t, nil, &wsFakeHost{}, usableWSPolicy())

	report := func() secretdelivery.Report {
		t.Helper()
		if err := p.client.secretDelivery.SendReport(); err != nil {
			t.Fatal(err)
		}
		frame := p.next(t, "secret_delivery_report")
		body, err := base64.RawURLEncoding.DecodeString(frame["report_b64"].(string))
		if err != nil {
			t.Fatalf("report_b64 is not unpadded base64url: %v", err)
		}
		wsVerifyProof(t, secretdelivery.ProofPurposeReport, secretdelivery.ProofNoCommand, frame, body)
		var r secretdelivery.Report
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&r); err != nil {
			t.Fatal(err)
		}
		return r
	}

	if r := report(); r.CapabilityGrantedLocally {
		t.Error("capability_granted_locally = true before any grant")
	}
	p.push(t, map[string]any{"type": "capabilities_update", "capabilities": []string{"monitor", "secret:deliver", "fs:write"}})
	waitFor(t, "the grant to be applied", func() bool { return p.client.capabilityGranted("secret:deliver") })
	if r := report(); !r.CapabilityGrantedLocally {
		t.Error("capability_granted_locally = false after the push")
	}
	// The grant is applied in memory before the config is written (handleCapabilitiesUpdate), and the write is atomic and
	// flushed (temporary file, fsync, rename), so the file appears a moment after the grant: wait for it.
	var persisted *config.Config
	waitFor(t, "the capabilities to be persisted", func() bool {
		c, err := config.Load(p.client.configPath)
		persisted = c
		return err == nil && c != nil && len(c.Capabilities) > 0
	})
	if strings.Join(persisted.Capabilities, ",") != "monitor,secret:deliver" {
		t.Errorf("persisted capabilities = %v", persisted.Capabilities)
	}
}

// TestSecretDeliveryOverTheWebSocketNeverLeaksTheValue runs a delivery end to
// end through the read loop — secret_delivery, secret_material_request with a
// proof, sealed secret_material, secret_delivery_result — plus a refused
// command, a delete and a report, and then searches the captured log output
// and every frame the agent wrote for the value in every encoding. Only a
// secret_material_request may carry key material, and only a public key.
func TestSecretDeliveryOverTheWebSocketNeverLeaksTheValue(t *testing.T) {
	logs := captureLog(t)
	value := []byte("sencai-ws-leak-canary-4d7e9b2f")
	host := &wsFakeHost{}
	p := newWSPair(t, []string{"secret:deliver"}, host, usableWSPolicy())

	payload := wsFileApply(wsInj1, wsPath, 3, 7)
	p.push(t, deliveryFrame(t, wsCmd1, secretdelivery.CommandTypeApply, payload))
	req := p.next(t, "secret_material_request")
	rpk := req["recipient_public_key"].(string)
	wsVerifyProof(t, secretdelivery.ProofPurposeMaterial, wsCmd1, req, []byte(rpk))
	// A transient refusal first: the agent retries with a fresh proof.
	p.push(t, map[string]any{"type": "secret_material_refused", "command_id": wsCmd1, "status": 503})
	retry := p.next(t, "secret_material_request")
	if retry["recipient_public_key"] != rpk || retry["proof_sig"] == req["proof_sig"] {
		t.Error("the retry did not reuse the recipient key with a fresh proof")
	}
	wsVerifyProof(t, secretdelivery.ProofPurposeMaterial, wsCmd1, retry, []byte(rpk))
	binding := secretdelivery.MaterialBinding{InjectionID: payload.SecretInjectionID, Target: payload.Target(), ValueVersion: 3, Generation: 7}
	p.push(t, wsSealMaterial(t, rpk, wsCmd1, binding, value))

	result := p.next(t, "secret_delivery_result")
	if result["command_id"] != wsCmd1 || result["status"] != "completed" {
		t.Fatalf("result = %v", result)
	}
	wsVerifyProof(t, secretdelivery.ProofPurposeResult, wsCmd1, result, []byte(result["status"].(string)+"\n"+result["message"].(string)))
	host.mu.Lock()
	delivered := bytes.Equal(host.values[wsInj1], value)
	host.mu.Unlock()
	if !delivered {
		t.Fatal("the host did not receive the value; this test would prove nothing")
	}

	p.push(t, deliveryFrame(t, wsCmd2, secretdelivery.CommandTypeApply, wsFileApply("i2i2i2i2i2i2i2i2i2i2i2i2i2i2i2i2", wsPath+"-2", 1, 1)))
	p.next(t, "secret_material_request")
	p.push(t, map[string]any{"type": "secret_material_refused", "command_id": wsCmd2, "status": 409})
	if r := p.next(t, "secret_delivery_result"); !strings.HasPrefix(r["message"].(string), "material_refused: ") {
		t.Errorf("refused result = %v", r)
	}
	p.push(t, deliveryFrame(t, wsCmd3, secretdelivery.CommandTypeDelete, secretdelivery.HostDeletePayload{V: 1, SecretInjectionID: wsInj1, Method: secretdelivery.MethodFile, Path: wsPath, Generation: 8}))
	p.next(t, "secret_delivery_result")
	if err := p.client.secretDelivery.SendReport(); err != nil {
		t.Fatal(err)
	}
	p.next(t, "secret_delivery_report")

	haystacks := append(p.allFrames(), logs.String())
	for _, text := range haystacks {
		for _, form := range valueEncodings(value) {
			if strings.Contains(text, form) {
				t.Errorf("the value (form %q) leaked into %q", form, text)
			}
		}
	}
	for _, frame := range p.allFrames() {
		if strings.Contains(frame, "recipient_public_key") && !strings.Contains(frame, `"type":"secret_material_request"`) {
			t.Errorf("key material outside a material request frame: %s", frame)
		}
		for _, sealedField := range []string{`"ct"`, `"epk"`, `"nonce"`, `"payload"`} {
			if strings.Contains(frame, sealedField) {
				t.Errorf("an agent frame carries %s: %s", sealedField, frame)
			}
		}
	}
	if !strings.Contains(logs.String(), "secretdelivery: command "+wsCmd1+" finished: applied_created") {
		t.Errorf("expected per-command log line missing:\n%s", logs.String())
	}
}
