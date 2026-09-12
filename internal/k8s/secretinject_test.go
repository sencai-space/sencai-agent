package k8s

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/client-go/kubernetes/fake"
	metadatafake "k8s.io/client-go/metadata/fake"
	k8stesting "k8s.io/client-go/testing"
)

// Shared fixtures for the Secret Injection tests (this file, material_test.go
// and capability_test.go).

const (
	siAgentID = "agentdoc00000000000000000000aa01"
	siToken   = "conn-token-must-never-leak-7f3e9a1c"
	siWriter  = "system:serviceaccount:sencai-system:sencai-agent"
	siValue   = "s3cr3t-VALUE/that+must=never.appear-in-any-log"
)

var (
	siInjection      = "inj" + strings.Repeat("0", 27) + "a1" // 32 chars
	siOtherInjection = "inj" + strings.Repeat("0", 27) + "b2"
)

// newTestSecretInjectionState is an enabled state for the given namespaces
// with the writer identity already resolved (no token file involved).
func newTestSecretInjectionState(namespaces ...string) *secretInjectionState {
	s := &secretInjectionState{
		cfg:          SecretInjectionConfig{Enabled: true, Namespaces: namespaces},
		ownNamespace: "sencai-system",
		allowed:      map[string]bool{},
		now:          time.Now,
		writer:       siWriter,
		results:      map[string]nsCheck{},
	}
	for _, ns := range namespaces {
		s.allowed[ns] = true
	}
	return s
}

// trackerMetadataReader is the test adapter the design calls for: it reads
// through the fake clientset's object tracker and hands back ObjectMeta only.
// Going through the tracker rather than the typed client keeps these reads
// out of cs.Actions(), so a test can assert that no FULL read of a Secret
// happened.
//
// It narrows through minimalSecretMeta exactly as production's
// metadataSecretReader does. Handing tests the full ObjectMeta would let one
// of them quietly come to depend on a field the real reader drops — and the
// fields it drops are the interesting ones (kubectl's last-applied copy of
// the data, managedFields, every foreign label and annotation).
type trackerMetadataReader struct {
	tracker k8stesting.ObjectTracker
}

func (r trackerMetadataReader) GetSecretMetadata(_ context.Context, ns, name string) (*metav1.ObjectMeta, error) {
	obj, err := r.tracker.Get(secretsResource, ns, name)
	if err != nil {
		return nil, err
	}
	sec := obj.(*corev1.Secret)
	meta := minimalSecretMeta(&sec.ObjectMeta) // copies what it keeps, shares nothing
	zeroSecretData(sec.Data)                   // the tracker returned a copy; drop its values at once
	return meta, nil
}

type siResult struct {
	Status  string
	Message string
}

// siBackend plays sencai-backend for the material and result routes (and,
// for Run-level tests, register and heartbeat). It seals with the real
// construction (sealMaterialForTest) using the AAD it derives from the
// payload it believes the command carries — so any disagreement between
// what the agent was told and what the backend released shows up as an
// authentication failure, exactly as in production.
type siBackend struct {
	t  *testing.T
	mu sync.Mutex

	value    []byte
	payloads map[string]k8sSecretApplyPayload // command id → apply payload

	mutateAAD        func(p *k8sSecretApplyPayload)
	materialStatus   int
	materialBody     string
	responseAlg      string
	responseVersion  uint64
	heartbeatReplies [][]AgentCommand

	materialCalls  int
	materialTokens []string
	recipientKeys  []string
	results        map[string]siResult
	resultLog      []siResult
	heartbeats     []map[string]json.RawMessage
}

func newSIBackend(t *testing.T) *siBackend {
	return &siBackend{
		t:        t,
		value:    []byte(siValue),
		payloads: map[string]k8sSecretApplyPayload{},
		results:  map[string]siResult{},
	}
}

func (b *siBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case strings.HasSuffix(path, "/register"):
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"data":{"agentId":%q,"connectionToken":%q,"clusterName":"c"}}`, siAgentID, siToken)
	case strings.HasSuffix(path, "/heartbeat"):
		var body map[string]json.RawMessage
		_ = json.NewDecoder(r.Body).Decode(&body)
		b.mu.Lock()
		b.heartbeats = append(b.heartbeats, body)
		var cmds []AgentCommand
		if len(b.heartbeatReplies) > 0 {
			cmds, b.heartbeatReplies = b.heartbeatReplies[0], b.heartbeatReplies[1:]
		}
		b.mu.Unlock()
		if cmds == nil {
			cmds = []AgentCommand{}
		}
		out, _ := json.Marshal(map[string]any{"data": map[string]any{"status": "connected", "commands": cmds}})
		_, _ = w.Write(out)
	case strings.HasSuffix(path, "/secret-material"):
		b.serveMaterial(w, r)
	case strings.HasSuffix(path, "/result"):
		parts := strings.Split(strings.Trim(path, "/"), "/")
		var body siResult
		_ = json.NewDecoder(r.Body).Decode(&body)
		b.mu.Lock()
		b.results[parts[len(parts)-2]] = body
		b.resultLog = append(b.resultLog, body)
		b.mu.Unlock()
		_, _ = io.WriteString(w, `{"data":{"status":"ok"}}`)
	default:
		b.t.Errorf("unexpected request %s %s", r.Method, path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (b *siBackend) serveMaterial(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/") // api v1 k8s-agents {agent} commands {cmd} secret-material
	if len(parts) != 7 || r.Method != http.MethodPost {
		b.t.Errorf("malformed material request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	agentID, commandID := parts[3], parts[5]

	b.mu.Lock()
	defer b.mu.Unlock()
	b.materialCalls++
	b.materialTokens = append(b.materialTokens, r.Header.Get("X-K8s-Agent-Token"))

	if b.materialStatus != 0 {
		w.WriteHeader(b.materialStatus)
		_, _ = io.WriteString(w, b.materialBody)
		return
	}

	var req struct {
		RecipientPublicKey string `json:"recipient_public_key"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		b.t.Errorf("material request body: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	b.recipientKeys = append(b.recipientKeys, req.RecipientPublicKey)
	// Strict: the agent sends unpadded base64url.
	pub, err := base64.RawURLEncoding.DecodeString(req.RecipientPublicKey)
	if err != nil {
		b.t.Errorf("recipient_public_key is not unpadded base64url: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	recipient, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		b.t.Errorf("recipient_public_key is not an X25519 key: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	p, ok := b.payloads[commandID]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"detail":"Not Found"}`)
		return
	}
	if b.mutateAAD != nil {
		b.mutateAAD(&p)
	}
	aad, err := materialAAD(agentID, commandID, p.SecretInjectionID, p.Namespace, p.SecretName, p.Key, p.ValueVersion, p.Generation)
	if err != nil {
		b.t.Errorf("backend AAD: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	eph, _ := ecdh.X25519().GenerateKey(rand.Reader)
	nonce := make([]byte, materialNonceLen)
	_, _ = rand.Read(nonce)
	ct := sealMaterialForTest(b.t, eph, recipient, nonce, b.value, aad)

	alg := materialAlgorithm
	if b.responseAlg != "" {
		alg = b.responseAlg
	}
	version := p.ValueVersion
	if b.responseVersion != 0 {
		version = b.responseVersion
	}
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
		"alg":           alg,
		"epk":           base64.RawURLEncoding.EncodeToString(eph.PublicKey().Bytes()),
		"nonce":         base64.RawURLEncoding.EncodeToString(nonce),
		"ct":            base64.RawURLEncoding.EncodeToString(ct),
		"value_version": version,
	}})
}

func (b *siBackend) result(commandID string) (siResult, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	r, ok := b.results[commandID]
	return r, ok
}

func (b *siBackend) materialCallCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.materialCalls
}

// siHarness is one test's world: fake backend, fake cluster, Deps.
type siHarness struct {
	t       *testing.T
	backend *siBackend
	server  *httptest.Server
	cs      *fake.Clientset
	deps    Deps
	logBuf  *bytes.Buffer
}

func newSIHarness(t *testing.T, objects ...runtime.Object) *siHarness {
	t.Helper()
	b := newSIBackend(t)
	srv := httptest.NewServer(b)
	t.Cleanup(srv.Close)
	cs := fake.NewSimpleClientset(objects...)
	var logBuf bytes.Buffer
	h := &siHarness{t: t, backend: b, server: srv, cs: cs, logBuf: &logBuf}
	h.deps = Deps{
		Config:          &Config{Namespace: "sencai-system", APIURL: srv.URL},
		Backend:         NewBackendClient(srv.URL, srv.Client(), "0.1.0-test"),
		Clientset:       cs,
		AgentVersion:    "0.1.0-test",
		Logger:          log.New(&logBuf, "", 0),
		SecretMetadata:  trackerMetadataReader{tracker: cs.Tracker()},
		secretInjection: newTestSecretInjectionState("app-a", "app-b"),
	}
	return h
}

func basicApplyPayload() k8sSecretApplyPayload {
	return k8sSecretApplyPayload{
		V: 1, SecretInjectionID: siInjection, Namespace: "app-a", SecretName: "app-secret",
		Key: "API_KEY", ValueVersion: 3, Generation: 7,
	}
}

func basicDeletePayload() k8sSecretDeletePayload {
	return k8sSecretDeletePayload{
		V: 1, SecretInjectionID: siInjection, Namespace: "app-a", SecretName: "app-secret",
		Key: "API_KEY", Generation: 8,
	}
}

// applyCommand builds an apply command and tells the fake backend what it
// is about, so it can seal to the right AAD.
func (h *siHarness) applyCommand(id string, p k8sSecretApplyPayload) AgentCommand {
	raw, err := json.Marshal(p)
	if err != nil {
		h.t.Fatalf("marshal payload: %v", err)
	}
	h.backend.mu.Lock()
	h.backend.payloads[id] = p
	h.backend.mu.Unlock()
	return AgentCommand{ID: id, Type: commandTypeK8sSecretApply, Payload: raw}
}

func deleteCommand(t *testing.T, id string, p k8sSecretDeletePayload) AgentCommand {
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return AgentCommand{ID: id, Type: commandTypeK8sSecretDelete, Payload: raw}
}

// run executes one command through the real runCommands path (session,
// timeout, rendering, reporting) and returns what the backend received.
func (h *siHarness) run(cmd AgentCommand) siResult {
	h.t.Helper()
	h.deps.runCommands(context.Background(), siAgentID, siToken, []AgentCommand{cmd})
	r, ok := h.backend.result(cmd.ID)
	if !ok {
		h.t.Fatalf("command %s (%s) was never reported to the backend", cmd.ID, cmd.Type)
	}
	return r
}

func assertOutcome(t *testing.T, r siResult, wantStatus, wantCode string) {
	t.Helper()
	if r.Status != wantStatus || !strings.HasPrefix(r.Message, wantCode+": ") {
		t.Fatalf("result = %s %q, want %s with code %s", r.Status, r.Message, wantStatus, wantCode)
	}
}

func (h *siHarness) secret(ns, name string) *corev1.Secret {
	h.t.Helper()
	obj, err := h.cs.Tracker().Get(secretsResource, ns, name)
	if err != nil {
		h.t.Fatalf("get %s/%s from the fake cluster: %v", ns, name, err)
	}
	return obj.(*corev1.Secret)
}

func (h *siHarness) secretExists(ns, name string) bool {
	_, err := h.cs.Tracker().Get(secretsResource, ns, name)
	return err == nil
}

// secretActions counts typed-client calls on secrets with the given verb.
// Metadata reads go through the tracker and are not counted.
func (h *siHarness) secretActions(verb string) int {
	n := 0
	for _, a := range h.cs.Actions() {
		if a.GetResource().Resource == "secrets" && a.GetVerb() == verb {
			n++
		}
	}
	return n
}

func ownedSecret(ns, name string, keys map[string]keyOwnership, data map[string]string) *corev1.Secret {
	d := map[string][]byte{}
	for k, v := range data {
		d[k] = []byte(v)
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: ns, UID: "uid-owned-1", ResourceVersion: "41",
			Labels:      managedSecretLabels(),
			Annotations: managedSecretAnnotations(siAgentID, siWriter, keys),
		},
		Type: corev1.SecretTypeOpaque,
		Data: d,
	}
}

func decodeKeys(t *testing.T, s *corev1.Secret) map[string]keyOwnership {
	t.Helper()
	keys, err := parseInjectionKeys(s.Annotations[annotationInjectionKeys])
	if err != nil {
		t.Fatalf("stored injection-keys annotation does not parse: %v (%q)", err, s.Annotations[annotationInjectionKeys])
	}
	return keys
}

// --- apply ------------------------------------------------------------------

func TestSecretApply_CreatesSecretWithOwnershipContract(t *testing.T) {
	h := newSIHarness(t)
	r := h.run(h.applyCommand("cmd-apply-1", basicApplyPayload()))
	assertOutcome(t, r, commandResultCompleted, codeAppliedCreated)

	s := h.secret("app-a", "app-secret")
	if string(s.Data["API_KEY"]) != siValue {
		t.Fatalf("stored value = %q, want the injected value", s.Data["API_KEY"])
	}
	if len(s.Data) != 1 {
		t.Errorf("data has %d keys, want exactly 1", len(s.Data))
	}
	if s.Type != corev1.SecretTypeOpaque {
		t.Errorf("type = %q, want Opaque", s.Type)
	}
	wantLabels := map[string]string{"app.kubernetes.io/managed-by": "sencai-agent", "app.kubernetes.io/component": "secret-injection"}
	if !reflect.DeepEqual(s.Labels, wantLabels) {
		t.Errorf("labels = %v, want %v", s.Labels, wantLabels)
	}
	if s.Annotations["sencai.space/agent-id"] != siAgentID {
		t.Errorf("agent-id annotation = %q", s.Annotations["sencai.space/agent-id"])
	}
	if s.Annotations["sencai.space/writer"] != siWriter {
		t.Errorf("writer annotation = %q", s.Annotations["sencai.space/writer"])
	}
	if s.Annotations["sencai.space/managed"] == "" {
		t.Error("the human-facing managed annotation is missing")
	}
	wantKeys := `{"API_KEY":{"i":"` + siInjection + `","g":7,"v":3}}`
	if got := s.Annotations["sencai.space/injection-keys"]; got != wantKeys {
		t.Errorf("injection-keys = %s, want %s", got, wantKeys)
	}

	var sawCreate bool
	for _, a := range h.cs.Actions() {
		if ca, ok := a.(k8stesting.CreateActionImpl); ok && a.GetResource().Resource == "secrets" {
			sawCreate = true
			if fm := ca.GetCreateOptions().FieldManager; fm != "sencai-agent" {
				t.Errorf("create FieldManager = %q, want sencai-agent", fm)
			}
		}
	}
	if !sawCreate {
		t.Error("no create call on secrets was recorded")
	}
	if got := h.backend.materialCallCount(); got != 1 {
		t.Errorf("material fetched %d times, want exactly 1", got)
	}
	if tok := h.backend.materialTokens[0]; tok != siToken {
		t.Errorf("material request carried X-K8s-Agent-Token %q, want the connection token", tok)
	}
}

// TestSecretApply_UpdatesOwnedSecretKeepingOtherInjectionsKeys covers the
// multi-key case and replace semantics together: another injection's key
// survives, a key nobody owns is dropped, and kubectl's last-applied
// annotation (which can carry a plaintext copy of the data) is removed.
func TestSecretApply_UpdatesOwnedSecretKeepingOtherInjectionsKeys(t *testing.T) {
	existing := ownedSecret("app-a", "app-secret",
		map[string]keyOwnership{
			"API_KEY":  {I: siInjection, G: 6, V: 2},
			"DB_PASSW": {I: siOtherInjection, G: 1, V: 1},
		},
		map[string]string{"API_KEY": "old-value", "DB_PASSW": "other-injection-value", "HUMAN_ADDED": "typed-by-hand"},
	)
	existing.Labels["team"] = "payments"
	existing.Annotations[annotationLastApplied] = `{"data":{"API_KEY":"b2xkLXZhbHVl"}}`
	h := newSIHarness(t, existing)

	r := h.run(h.applyCommand("cmd-apply-2", basicApplyPayload()))
	assertOutcome(t, r, commandResultCompleted, codeAppliedUpdated)
	if !strings.Contains(r.Message, "1 unmanaged key(s) removed") {
		t.Errorf("the message should say an unmanaged key was dropped: %q", r.Message)
	}

	s := h.secret("app-a", "app-secret")
	if string(s.Data["API_KEY"]) != siValue {
		t.Errorf("API_KEY = %q, want the new value", s.Data["API_KEY"])
	}
	if string(s.Data["DB_PASSW"]) != "other-injection-value" {
		t.Errorf("another injection's key was not preserved: %q", s.Data["DB_PASSW"])
	}
	if _, ok := s.Data["HUMAN_ADDED"]; ok {
		t.Error("a key no injection owns survived an apply — replace semantics must drop it")
	}
	keys := decodeKeys(t, s)
	if keys["API_KEY"] != (keyOwnership{I: siInjection, G: 7, V: 3}) {
		t.Errorf("API_KEY ownership = %+v", keys["API_KEY"])
	}
	if keys["DB_PASSW"] != (keyOwnership{I: siOtherInjection, G: 1, V: 1}) {
		t.Errorf("DB_PASSW ownership was changed: %+v", keys["DB_PASSW"])
	}
	if _, ok := s.Annotations[annotationLastApplied]; ok {
		t.Error("kubectl's last-applied-configuration annotation survived the rewrite")
	}
	if s.Labels["team"] != "payments" {
		t.Error("an unrelated label was dropped")
	}

	var sawUpdate bool
	for _, a := range h.cs.Actions() {
		if ua, ok := a.(k8stesting.UpdateActionImpl); ok && a.GetResource().Resource == "secrets" {
			sawUpdate = true
			if fm := ua.GetUpdateOptions().FieldManager; fm != "sencai-agent" {
				t.Errorf("update FieldManager = %q, want sencai-agent", fm)
			}
			if rv := ua.GetObject().(*corev1.Secret).ResourceVersion; rv != "41" {
				t.Errorf("update sent resourceVersion %q, want the one it read (41) — without it a concurrent change is overwritten", rv)
			}
		}
	}
	if !sawUpdate {
		t.Error("no update call on secrets was recorded")
	}
}

func TestSecretApply_AlreadyCurrentWritesNothing(t *testing.T) {
	existing := ownedSecret("app-a", "app-secret",
		map[string]keyOwnership{"API_KEY": {I: siInjection, G: 7, V: 3}},
		map[string]string{"API_KEY": siValue})
	h := newSIHarness(t, existing)

	r := h.run(h.applyCommand("cmd-apply-3", basicApplyPayload()))
	assertOutcome(t, r, commandResultCompleted, codeAlreadyCurrent)
	if n := h.secretActions("update") + h.secretActions("create"); n != 0 {
		t.Errorf("%d writes happened for an already-current key", n)
	}
}

func TestSecretApply_SupersededFetchesNothing(t *testing.T) {
	existing := ownedSecret("app-a", "app-secret",
		map[string]keyOwnership{"API_KEY": {I: siInjection, G: 9, V: 5}},
		map[string]string{"API_KEY": "newer-value"})
	h := newSIHarness(t, existing)

	r := h.run(h.applyCommand("cmd-apply-4", basicApplyPayload())) // generation 7 < 9
	assertOutcome(t, r, commandResultCompleted, codeSupersededNoop)
	if got := h.backend.materialCallCount(); got != 0 {
		t.Errorf("material fetched %d times for a superseded command, want 0", got)
	}
	if n := len(h.cs.Actions()); n != 0 {
		t.Errorf("%d Kubernetes calls for a superseded command, want none: %v", n, h.cs.Actions())
	}
	if string(h.secret("app-a", "app-secret").Data["API_KEY"]) != "newer-value" {
		t.Error("the newer value was overwritten")
	}
}

// TestSecretApply_RefusesForeignSecrets — the check that keeps the agent
// from overwriting a customer's own Secret that happens to share a name.
// Nothing may be fetched, read in full or written.
func TestSecretApply_RefusesForeignSecrets(t *testing.T) {
	plain := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "app-secret", Namespace: "app-a"},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{"API_KEY": []byte("customer-own-value")},
	}
	otherWriter := ownedSecret("app-a", "app-secret", map[string]keyOwnership{"API_KEY": {I: siInjection, G: 1, V: 1}}, map[string]string{"API_KEY": "customer-own-value"})
	otherWriter.Annotations[annotationWriter] = "system:serviceaccount:other-ns:impostor"
	otherAgent := ownedSecret("app-a", "app-secret", map[string]keyOwnership{"API_KEY": {I: siInjection, G: 1, V: 1}}, map[string]string{"API_KEY": "customer-own-value"})
	otherAgent.Annotations[annotationAgentID] = "someotheragent000000000000000000"
	onlyOneLabel := ownedSecret("app-a", "app-secret", map[string]keyOwnership{"API_KEY": {I: siInjection, G: 1, V: 1}}, map[string]string{"API_KEY": "customer-own-value"})
	delete(onlyOneLabel.Labels, labelComponent)

	for _, tc := range []struct {
		name     string
		obj      *corev1.Secret
		wantCode string
	}{
		{"no Sencai labels", plain, codeRefusedNotOwned},
		{"labels but a different writer", otherWriter, codeRefusedNotOwned},
		{"only the managed-by label", onlyOneLabel, codeRefusedNotOwned},
		{"a different agent registration", otherAgent, codeRefusedForeignAgent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSIHarness(t, tc.obj)
			r := h.run(h.applyCommand("cmd-foreign", basicApplyPayload()))
			assertOutcome(t, r, commandResultFailed, tc.wantCode)
			if got := h.backend.materialCallCount(); got != 0 {
				t.Errorf("the value was fetched (%d calls) for a Secret that is not ours", got)
			}
			if n := len(h.cs.Actions()); n != 0 {
				t.Errorf("%d Kubernetes calls against a foreign Secret, want none (not even a full read): %v", n, h.cs.Actions())
			}
			if string(h.secret("app-a", "app-secret").Data["API_KEY"]) != "customer-own-value" {
				t.Error("the foreign Secret was modified")
			}
		})
	}
}

func TestSecretApply_RefusesKeyOwnedByAnotherInjection(t *testing.T) {
	existing := ownedSecret("app-a", "app-secret",
		map[string]keyOwnership{"API_KEY": {I: siOtherInjection, G: 1, V: 1}},
		map[string]string{"API_KEY": "theirs"})
	h := newSIHarness(t, existing)

	r := h.run(h.applyCommand("cmd-other", basicApplyPayload()))
	assertOutcome(t, r, commandResultFailed, codeRefusedOwnedByOtherInjection)
	if h.backend.materialCallCount() != 0 || len(h.cs.Actions()) != 0 {
		t.Error("a refused command fetched material or touched the cluster")
	}
}

func TestSecretApply_RefusesCorruptOwnership(t *testing.T) {
	for name, mutate := range map[string]func(s *corev1.Secret){
		"unparseable map": func(s *corev1.Secret) { s.Annotations[annotationInjectionKeys] = "{not json" },
		"missing map":     func(s *corev1.Secret) { delete(s.Annotations, annotationInjectionKeys) },
		"malformed entry": func(s *corev1.Secret) {
			s.Annotations[annotationInjectionKeys] = `{"API_KEY":{"i":"UPPER","g":1,"v":1}}`
		},
		"unknown entry keys": func(s *corev1.Secret) {
			s.Annotations[annotationInjectionKeys] = `{"API_KEY":{"i":"` + siInjection + `","g":1,"v":1,"x":1}}`
		},
		"null map": func(s *corev1.Secret) { s.Annotations[annotationInjectionKeys] = "null" },
	} {
		t.Run(name, func(t *testing.T) {
			existing := ownedSecret("app-a", "app-secret", map[string]keyOwnership{"API_KEY": {I: siInjection, G: 1, V: 1}}, map[string]string{"API_KEY": "x"})
			mutate(existing)
			h := newSIHarness(t, existing)
			r := h.run(h.applyCommand("cmd-corrupt", basicApplyPayload()))
			assertOutcome(t, r, commandResultFailed, codeRefusedCorruptOwnership)
			if h.backend.materialCallCount() != 0 || len(h.cs.Actions()) != 0 {
				t.Error("a refused command fetched material or touched the cluster")
			}
		})
	}
}

func TestSecretApply_RefusesTerminatingSecret(t *testing.T) {
	existing := ownedSecret("app-a", "app-secret", map[string]keyOwnership{"API_KEY": {I: siInjection, G: 1, V: 1}}, map[string]string{"API_KEY": "x"})
	now := metav1.Now()
	existing.DeletionTimestamp = &now
	existing.Finalizers = []string{"example.com/hold"}
	h := newSIHarness(t, existing)

	r := h.run(h.applyCommand("cmd-term", basicApplyPayload()))
	assertOutcome(t, r, commandResultFailed, codeRefusedTerminating)
	if h.backend.materialCallCount() != 0 {
		t.Error("material was fetched for a terminating Secret")
	}
}

// TestSecretApply_RedeliveryIsIdempotent — delivery is at-least-once; the
// same command twice must leave the cluster exactly as once.
func TestSecretApply_RedeliveryIsIdempotent(t *testing.T) {
	h := newSIHarness(t)
	cmd := h.applyCommand("cmd-redeliver", basicApplyPayload())

	first := h.run(cmd)
	assertOutcome(t, first, commandResultCompleted, codeAppliedCreated)
	after1 := h.secret("app-a", "app-secret").DeepCopy()

	second := h.run(cmd)
	assertOutcome(t, second, commandResultCompleted, codeAlreadyCurrent)
	after2 := h.secret("app-a", "app-secret")

	if !reflect.DeepEqual(after1.Data, after2.Data) || !reflect.DeepEqual(after1.Labels, after2.Labels) ||
		!reflect.DeepEqual(after1.Annotations, after2.Annotations) {
		t.Errorf("the second delivery changed the Secret:\nfirst:  %+v\nsecond: %+v", after1.ObjectMeta, after2.ObjectMeta)
	}
	if n := h.secretActions("create") + h.secretActions("update"); n != 1 {
		t.Errorf("%d writes across two deliveries, want exactly 1", n)
	}
}

// TestSecretCommands_LocalGatesHoldWhateverTheBackendSays — the agent's own
// allow-list is the real gate. A refused command touches nothing: no
// Kubernetes call, no material fetch.
func TestSecretCommands_LocalGatesHoldWhateverTheBackendSays(t *testing.T) {
	disabled := newTestSecretInjectionState("app-a")
	disabled.cfg.Enabled = false

	for _, tc := range []struct {
		name     string
		ns       string
		setState bool
		state    *secretInjectionState
		wantCode string
	}{
		{"namespace not listed", "default", false, nil, codeRefusedNamespaceNotAllowed},
		{"kube-system", "kube-system", false, nil, codeRefusedProtectedNamespace},
		{"kube-public", "kube-public", false, nil, codeRefusedProtectedNamespace},
		{"the agent's own namespace", "sencai-system", false, nil, codeRefusedProtectedNamespace},
		{"feature disabled", "app-a", true, disabled, codeRefusedDisabled},
		{"no state at all", "app-a", true, nil, codeRefusedDisabled},
	} {
		for _, kind := range []string{commandTypeK8sSecretApply, commandTypeK8sSecretDelete} {
			t.Run(tc.name+"/"+kind, func(t *testing.T) {
				h := newSIHarness(t)
				if tc.setState {
					h.deps.secretInjection = tc.state
				}
				var cmd AgentCommand
				if kind == commandTypeK8sSecretApply {
					p := basicApplyPayload()
					p.Namespace = tc.ns
					cmd = h.applyCommand("cmd-gate", p)
				} else {
					p := basicDeletePayload()
					p.Namespace = tc.ns
					cmd = deleteCommand(t, "cmd-gate", p)
				}
				r := h.run(cmd)
				assertOutcome(t, r, commandResultFailed, tc.wantCode)
				if n := len(h.cs.Actions()); n != 0 {
					t.Errorf("%d Kubernetes calls after a gate refusal: %v", n, h.cs.Actions())
				}
				if h.backend.materialCallCount() != 0 {
					t.Error("material was fetched after a gate refusal")
				}
			})
		}
	}
}

func TestSecretApply_RefusesInvalidPayloads(t *testing.T) {
	good := basicApplyPayload()
	encode := func(mutate func(m map[string]any)) json.RawMessage {
		raw, _ := json.Marshal(good)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		mutate(m)
		out, _ := json.Marshal(m)
		return out
	}
	cases := map[string]json.RawMessage{
		"empty payload":          nil,
		"JSON null":              json.RawMessage(`null`),
		"an array":               json.RawMessage(`[1]`),
		"unknown field value":    encode(func(m map[string]any) { m["value"] = "smuggled" }),
		"version 2":              encode(func(m map[string]any) { m["v"] = 2 }),
		"missing value_version":  encode(func(m map[string]any) { delete(m, "value_version") }),
		"negative value_version": encode(func(m map[string]any) { m["value_version"] = -1 }),
		"generation zero":        encode(func(m map[string]any) { m["generation"] = 0 }),
		"uppercase namespace":    encode(func(m map[string]any) { m["namespace"] = "App-A" }),
		"namespace with a pipe":  encode(func(m map[string]any) { m["namespace"] = "app|a" }),
		"secret name with slash": encode(func(m map[string]any) { m["secret_name"] = "a/b" }),
		"helm release secret":    encode(func(m map[string]any) { m["secret_name"] = "sh.helm.release.v1.myapp.v3" }),
		"key ..":                 encode(func(m map[string]any) { m["key"] = ".." }),
		"key with a space":       encode(func(m map[string]any) { m["key"] = "API KEY" }),
		"short injection id":     encode(func(m map[string]any) { m["secret_injection_id"] = "abc" }),
		"uppercase injection id": encode(func(m map[string]any) { m["secret_injection_id"] = strings.ToUpper(siInjection) }),
		"trailing data":          json.RawMessage(string(encode(func(map[string]any) {})) + ` {}`),
		"oversized payload":      encode(func(m map[string]any) { m["secret_name"] = strings.Repeat("a", 5000) }),
		"delete-only shape to apply": json.RawMessage(`{"v":1,"secret_injection_id":"` + siInjection +
			`","namespace":"app-a","secret_name":"s","key":"k","generation":1}`),
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			h := newSIHarness(t)
			r := h.run(AgentCommand{ID: "cmd-invalid", Type: commandTypeK8sSecretApply, Payload: payload})
			assertOutcome(t, r, commandResultFailed, codeRefusedInvalidPayload)
			if len(h.cs.Actions()) != 0 || h.backend.materialCallCount() != 0 {
				t.Error("an invalid payload reached the cluster or the material route")
			}
		})
	}
}

func TestSecretDelete_RefusesApplyShapedPayload(t *testing.T) {
	h := newSIHarness(t)
	raw, _ := json.Marshal(basicApplyPayload()) // carries value_version, unknown to delete
	r := h.run(AgentCommand{ID: "cmd-del-invalid", Type: commandTypeK8sSecretDelete, Payload: raw})
	assertOutcome(t, r, commandResultFailed, codeRefusedInvalidPayload)
}

// --- delete -----------------------------------------------------------------

func TestSecretDelete_LastKeyDeletesTheSecretWithPreconditions(t *testing.T) {
	existing := ownedSecret("app-a", "app-secret",
		map[string]keyOwnership{"API_KEY": {I: siInjection, G: 7, V: 3}},
		map[string]string{"API_KEY": siValue})
	h := newSIHarness(t, existing)

	r := h.run(deleteCommand(t, "cmd-del-1", basicDeletePayload()))
	assertOutcome(t, r, commandResultCompleted, codeDeleted)
	if h.secretExists("app-a", "app-secret") {
		t.Fatal("the Secret still exists")
	}
	// Exactly one full read, and it is load-bearing.
	//
	// This assertion used to demand ZERO reads, "although the metadata already
	// said ours was the only key" — a premise that is simply false about what
	// metadata contains. The injection-keys annotation lists the keys THIS
	// AGENT manages; a Secret's data keys are invisible in a
	// PartialObjectMetadata, so "ours is the only managed key" never implies
	// "ours is the only key". Deleting the whole Secret destroys any key a
	// human added to it, and the read is what lets the result say so
	// (TestSecretDelete_ReportsUnmanagedKeysItDestroys below is the test that
	// earns it). It also re-checks ownership on the exact object the Delete is
	// conditioned on, rather than on possibly-stale metadata.
	//
	// Reading is safe here in a way it is not before the gate: the Secret is
	// already proven ours, the values are zeroed after use, and a failure's
	// text is redacted of every value the Secret held. What the metadata-first
	// rule protects is a Secret that is NOT ours — that one is never read at
	// all, which TestSecretDelete_ForeignSecretIsLeftUntouched pins by
	// asserting zero typed-client calls of any verb.
	if n := h.secretActions("get"); n != 1 {
		t.Errorf("full reads = %d, want exactly 1 (needed to report hand-added keys the delete destroys)", n)
	}
	var found bool
	for _, a := range h.cs.Actions() {
		if da, ok := a.(k8stesting.DeleteAction); ok && a.GetResource().Resource == "secrets" {
			found = true
			pre := da.GetDeleteOptions().Preconditions
			if pre == nil || pre.UID == nil || *pre.UID != "uid-owned-1" || pre.ResourceVersion == nil || *pre.ResourceVersion != "41" {
				t.Errorf("delete preconditions = %+v, want UID uid-owned-1 and resourceVersion 41", pre)
			}
		}
	}
	if !found {
		t.Error("no delete call was recorded")
	}
}

// The test that earns the full read above: deleting the Secret destroys keys a
// human added to it, and the result has to say so. Without this the delete
// reports a bare "deleted" and the operator finds out the hard way — which is
// the same class of defect as reporting a credential removed while it is still
// there, only pointing the other way.
//
// The `unmanaged > 0` branch of deleteManagedSecret had no test at all; only
// the sibling key-removed (Update) path did.
func TestSecretDelete_ReportsUnmanagedKeysItDestroys(t *testing.T) {
	// One managed key (ours) plus a key a human added by hand — invisible in
	// metadata, which is precisely why the count needs the full read.
	existing := ownedSecret("app-a", "app-secret",
		map[string]keyOwnership{"API_KEY": {I: siInjection, G: 7, V: 3}},
		map[string]string{"API_KEY": siValue, "HAND_ADDED": "operator-put-this-here"})
	h := newSIHarness(t, existing)

	r := h.run(deleteCommand(t, "cmd-del-unmanaged", basicDeletePayload()))
	assertOutcome(t, r, commandResultCompleted, codeDeleted)
	if h.secretExists("app-a", "app-secret") {
		t.Fatal("the Secret still exists")
	}
	if !strings.Contains(r.Message, "1 unmanaged key(s) were deleted with it") {
		t.Errorf("the result does not report the hand-added key it destroyed: %q", r.Message)
	}
	// Reporting the count must never leak the value itself, nor its name's
	// contents — the message carries a number, not the data.
	if strings.Contains(r.Message, "operator-put-this-here") {
		t.Errorf("the hand-added VALUE reached the result message: %q", r.Message)
	}
}

func TestSecretDelete_RemovesOneKeyAmongMany(t *testing.T) {
	existing := ownedSecret("app-a", "app-secret",
		map[string]keyOwnership{
			"API_KEY":  {I: siInjection, G: 7, V: 3},
			"DB_PASSW": {I: siOtherInjection, G: 2, V: 2},
		},
		map[string]string{"API_KEY": siValue, "DB_PASSW": "other-injection-value"})
	h := newSIHarness(t, existing)

	r := h.run(deleteCommand(t, "cmd-del-2", basicDeletePayload()))
	assertOutcome(t, r, commandResultCompleted, codeKeyRemoved)
	s := h.secret("app-a", "app-secret")
	if _, ok := s.Data["API_KEY"]; ok {
		t.Error("the removed key is still in the data")
	}
	if string(s.Data["DB_PASSW"]) != "other-injection-value" {
		t.Error("another injection's key was not preserved")
	}
	keys := decodeKeys(t, s)
	if _, ok := keys["API_KEY"]; ok || len(keys) != 1 {
		t.Errorf("ownership map after removal = %v, want only DB_PASSW", keys)
	}
}

func TestSecretDelete_AbsentSecret(t *testing.T) {
	h := newSIHarness(t)
	r := h.run(deleteCommand(t, "cmd-del-3", basicDeletePayload()))
	assertOutcome(t, r, commandResultCompleted, codeAlreadyAbsent)
}

func TestSecretDelete_ForeignSecretIsLeftUntouched(t *testing.T) {
	foreign := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "app-secret", Namespace: "app-a"},
		Data:       map[string][]byte{"API_KEY": []byte("customer-own-value")},
	}
	h := newSIHarness(t, foreign)
	r := h.run(deleteCommand(t, "cmd-del-4", basicDeletePayload()))
	assertOutcome(t, r, commandResultCompleted, codeNotOwnedLeftUntouched)
	if len(h.cs.Actions()) != 0 {
		t.Errorf("Kubernetes calls against a foreign Secret: %v", h.cs.Actions())
	}
	if string(h.secret("app-a", "app-secret").Data["API_KEY"]) != "customer-own-value" {
		t.Error("the foreign Secret was modified")
	}
}

func TestSecretDelete_KeyHeldByAnotherInjectionOrANewerGeneration(t *testing.T) {
	for name, entry := range map[string]keyOwnership{
		"another injection":  {I: siOtherInjection, G: 1, V: 1},
		"a newer generation": {I: siInjection, G: 12, V: 4},
	} {
		t.Run(name, func(t *testing.T) {
			existing := ownedSecret("app-a", "app-secret", map[string]keyOwnership{"API_KEY": entry}, map[string]string{"API_KEY": "kept"})
			h := newSIHarness(t, existing)
			r := h.run(deleteCommand(t, "cmd-del-5", basicDeletePayload()))
			assertOutcome(t, r, commandResultCompleted, codeKeyNotOwnedLeftUntouched)
			if string(h.secret("app-a", "app-secret").Data["API_KEY"]) != "kept" {
				t.Error("a key this injection does not hold was removed")
			}
		})
	}
}

func TestSecretDelete_RedeliveryIsIdempotent(t *testing.T) {
	existing := ownedSecret("app-a", "app-secret",
		map[string]keyOwnership{
			"API_KEY":  {I: siInjection, G: 7, V: 3},
			"DB_PASSW": {I: siOtherInjection, G: 2, V: 2},
		},
		map[string]string{"API_KEY": siValue, "DB_PASSW": "other"})
	h := newSIHarness(t, existing)
	cmd := deleteCommand(t, "cmd-del-6", basicDeletePayload())

	assertOutcome(t, h.run(cmd), commandResultCompleted, codeKeyRemoved)
	after1 := h.secret("app-a", "app-secret").DeepCopy()
	assertOutcome(t, h.run(cmd), commandResultCompleted, codeAlreadyAbsent)
	after2 := h.secret("app-a", "app-secret")
	if !reflect.DeepEqual(after1.Data, after2.Data) || !reflect.DeepEqual(after1.Annotations, after2.Annotations) {
		t.Error("the redelivered delete changed the Secret again")
	}
}

func TestSecretDelete_CorruptOwnershipFails(t *testing.T) {
	existing := ownedSecret("app-a", "app-secret", map[string]keyOwnership{"API_KEY": {I: siInjection, G: 1, V: 1}}, map[string]string{"API_KEY": "x"})
	existing.Annotations[annotationInjectionKeys] = "{broken"
	h := newSIHarness(t, existing)
	r := h.run(deleteCommand(t, "cmd-del-7", basicDeletePayload()))
	assertOutcome(t, r, commandResultFailed, codeRefusedCorruptOwnership)
	if !h.secretExists("app-a", "app-secret") {
		t.Error("a Secret with a corrupt ownership map was deleted")
	}
}

// --- Kubernetes errors --------------------------------------------------------

// TestSecretApply_KubernetesErrorsAreMappedAndNeverCarryTheValue — an API
// error message is embedded in the result text. If a server, webhook or
// proxy ever echoed the request data back, the value (raw or base64) must
// still not reach the result or the log.
func TestSecretApply_KubernetesErrorsAreMappedAndNeverCarryTheValue(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte(siValue))
	echo := "admission webhook echoed data.API_KEY=" + siValue + " and base64 " + b64 + " and token " + siToken
	gr := schema.GroupResource{Resource: "secrets"}

	for _, tc := range []struct {
		name     string
		verb     string
		err      error
		existing *corev1.Secret
		wantCode string
	}{
		{"forbidden create", "create", apierrors.NewForbidden(gr, "app-secret", errors.New(echo)), nil, codeKubeForbidden},
		{"too large", "create", apierrors.NewRequestEntityTooLargeError(echo), nil, codeKubeTooLarge},
		{"422 too long", "create", apierrors.NewInvalid(schema.GroupKind{Kind: "Secret"}, "app-secret",
			fieldTooLong(echo)), nil, codeKubeTooLarge},
		{"namespace missing", "create", apierrors.NewNotFound(schema.GroupResource{Resource: "namespaces"}, "app-a"), nil, codeKubeNamespaceMissing},
		{"generic error", "create", apierrors.NewInternalError(errors.New(echo)), nil, codeKubeError},
		{"conflict on update", "update", apierrors.NewConflict(gr, "app-secret", errors.New(echo)),
			ownedSecret("app-a", "app-secret", map[string]keyOwnership{"API_KEY": {I: siInjection, G: 6, V: 2}}, map[string]string{"API_KEY": "old"}),
			codeKubeConflict},
		{"forbidden update", "update", apierrors.NewForbidden(gr, "app-secret", errors.New(echo)),
			ownedSecret("app-a", "app-secret", map[string]keyOwnership{"API_KEY": {I: siInjection, G: 6, V: 2}}, map[string]string{"API_KEY": "old"}),
			codeKubeForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var objs []runtime.Object
			if tc.existing != nil {
				objs = append(objs, tc.existing)
			}
			h := newSIHarness(t, objs...)
			h.cs.PrependReactor(tc.verb, "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, tc.err
			})
			r := h.run(h.applyCommand("cmd-kerr", basicApplyPayload()))
			assertOutcome(t, r, commandResultFailed, tc.wantCode)
			for what, s := range map[string]string{"value": siValue, "base64 value": b64, "connection token": siToken} {
				if strings.Contains(r.Message, s) {
					t.Errorf("the result message carries the %s: %q", what, r.Message)
				}
				if strings.Contains(h.logBuf.String(), s) {
					t.Errorf("the log carries the %s:\n%s", what, h.logBuf.String())
				}
			}
		})
	}
}

// fieldTooLong is the error list the API server's Secret validation
// produces for data over 1 MiB.
func fieldTooLong(value string) field.ErrorList {
	return field.ErrorList{field.TooLong(field.NewPath("data"), value, 1<<20)}
}

// TestSecretWrites_RedactEveryValueTheSecretHeld.
//
// The sibling test above covers THIS command's value, which the apply
// handler redacts itself. The values a write can leak are not only that
// one: an admission webhook's denial message can quote anything from the
// request or from `oldObject`, and a Secret this agent owns routinely holds
// another injection's key, a key a human typed in by hand, and — on the
// delete path — our own value, which the delete command never fetched and
// therefore cannot redact from outside.
//
// The message is both logged and stored by the backend in an append-only
// audit trail, so a value in it is a value that cannot be taken back. Both
// write paths therefore redact using every value the Secret held when they
// read it, raw and in standard base64 (the form `data` takes in JSON, and
// therefore in anything a webhook echoes).
func TestSecretWrites_RedactEveryValueTheSecretHeld(t *testing.T) {
	const (
		otherInjectionValue = "other-injection-secret-value"
		handTypedValue      = "typed-in-by-a-human-do-not-log"
		ourStoredValue      = "our-previous-value-still-in-the-secret"
	)
	gr := schema.GroupResource{Resource: "secrets"}

	// webhookEcho is what a webhook that quotes request data looks like:
	// every value, raw and base64, the way the API object carries it.
	values := []string{otherInjectionValue, handTypedValue, ourStoredValue}
	echo := "admission webhook \"policy.example.com\" denied the request:"
	for _, v := range values {
		echo += " " + v + " / " + base64.StdEncoding.EncodeToString([]byte(v))
	}

	// manyKeys: ours, another injection's, and one a human added. Removing
	// ours leaves managed keys behind, so the delete path takes its Update
	// branch. lastKey: ours is the only managed key, so the delete path
	// deletes the whole Secret and the denial comes from the DELETE.
	manyKeys := func() *corev1.Secret {
		return ownedSecret("app-a", "app-secret",
			map[string]keyOwnership{
				"API_KEY":  {I: siInjection, G: 6, V: 2},
				"DB_PASSW": {I: siOtherInjection, G: 1, V: 1},
			},
			map[string]string{
				"API_KEY":     ourStoredValue,
				"DB_PASSW":    otherInjectionValue,
				"HUMAN_ADDED": handTypedValue,
			})
	}
	lastKey := func() *corev1.Secret {
		return ownedSecret("app-a", "app-secret",
			map[string]keyOwnership{"API_KEY": {I: siInjection, G: 6, V: 2}},
			map[string]string{"API_KEY": ourStoredValue, "HUMAN_ADDED": handTypedValue})
	}

	for _, tc := range []struct {
		name       string
		existing   func() *corev1.Secret
		deniedVerb string
		command    func(h *siHarness) AgentCommand
		leaked     []string
	}{
		{
			name:       "apply, denied on update",
			existing:   manyKeys,
			deniedVerb: "update",
			command:    func(h *siHarness) AgentCommand { return h.applyCommand("cmd-echo-apply", basicApplyPayload()) },
			leaked:     values,
		},
		{
			// removeOwnedKey never fetches a value, so nothing outside it
			// knows what to redact — it has to do it itself, including our
			// own key's value.
			name:       "delete one key of several, denied on update",
			existing:   manyKeys,
			deniedVerb: "update",
			command:    func(*siHarness) AgentCommand { return deleteCommand(t, "cmd-echo-del-update", basicDeletePayload()) },
			leaked:     values,
		},
		{
			// deleteManagedSecret itself reads no data, so this is only
			// redacted because removeOwnedKey's deferred redaction wraps
			// the whole call, including this branch. A future "delete a
			// Secret we never read" path would have nothing to redact
			// against — that is the shape to watch for.
			name:       "delete the last key, denied on the DELETE itself",
			existing:   lastKey,
			deniedVerb: "delete",
			command:    func(*siHarness) AgentCommand { return deleteCommand(t, "cmd-echo-del-delete", basicDeletePayload()) },
			leaked:     []string{ourStoredValue, handTypedValue},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSIHarness(t, tc.existing())
			h.cs.PrependReactor(tc.deniedVerb, "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, apierrors.NewForbidden(gr, "app-secret", errors.New(echo))
			})

			r := h.run(tc.command(h))
			assertOutcome(t, r, commandResultFailed, codeKubeForbidden)
			// The denial still has to be usable: an operator who cannot see
			// that a webhook refused has nothing to act on.
			if !strings.Contains(r.Message, "policy.example.com") {
				t.Errorf("the webhook's own identity was redacted away too: %q", r.Message)
			}
			for _, v := range tc.leaked {
				for what, s := range map[string]string{"raw": v, "base64": base64.StdEncoding.EncodeToString([]byte(v))} {
					if strings.Contains(r.Message, s) {
						t.Errorf("the reported result carries the %s form of %q: %s", what, v, r.Message)
					}
					if strings.Contains(h.logBuf.String(), s) {
						t.Errorf("the log carries the %s form of %q:\n%s", what, v, h.logBuf.String())
					}
				}
			}
		})
	}
}

// TestSecretWrites_ZeroTheApiServersCopyOfTheValue — Create and Update both
// answer with the WHOLE object, values included, and that copy is discarded
// without being read. Discarded is not the same as gone: it stays in the
// heap until the GC gets to it, which is exactly the window a core dump or
// a heap profile lands in. Zeroing it is cheap; the alternative is a second
// plaintext copy of every applied value for no benefit at all.
//
// A reactor is used rather than the tracker so the test holds the very
// object the handler is handed back, and can look at its bytes afterwards.
func TestSecretWrites_ZeroTheApiServersCopyOfTheValue(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing *corev1.Secret
		verb     string
		command  func(h *siHarness) AgentCommand
	}{
		{
			name: "apply creates",
			verb: "create",
			command: func(h *siHarness) AgentCommand {
				return h.applyCommand("cmd-zero-create", basicApplyPayload())
			},
		},
		{
			name: "apply updates",
			existing: ownedSecret("app-a", "app-secret",
				map[string]keyOwnership{"API_KEY": {I: siInjection, G: 6, V: 2}},
				map[string]string{"API_KEY": "old-value"}),
			verb: "update",
			command: func(h *siHarness) AgentCommand {
				return h.applyCommand("cmd-zero-update", basicApplyPayload())
			},
		},
		{
			// The delete path's Update answer carries the keys that stay,
			// i.e. another injection's values.
			name: "delete removes one key of several",
			existing: ownedSecret("app-a", "app-secret",
				map[string]keyOwnership{
					"API_KEY":  {I: siInjection, G: 8, V: 2},
					"DB_PASSW": {I: siOtherInjection, G: 1, V: 1},
				},
				map[string]string{"API_KEY": "old-value", "DB_PASSW": "other-injection-value"}),
			verb: "update",
			command: func(*siHarness) AgentCommand {
				return deleteCommand(t, "cmd-zero-delete", basicDeletePayload())
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var objs []runtime.Object
			if tc.existing != nil {
				objs = append(objs, tc.existing)
			}
			h := newSIHarness(t, objs...)

			// The API server's answer: same shape, data populated.
			answer := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "app-secret", Namespace: "app-a", ResourceVersion: "99"},
				Type:       corev1.SecretTypeOpaque,
				Data:       map[string][]byte{"API_KEY": []byte(siValue)},
			}
			held := answer.Data["API_KEY"] // the same backing array the handler receives
			h.cs.PrependReactor(tc.verb, "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, answer, nil
			})

			r := h.run(tc.command(h))
			if r.Status != commandResultCompleted {
				t.Fatalf("result = %s %q", r.Status, r.Message)
			}
			for i, b := range held {
				if b != 0 {
					t.Fatalf("the API server's copy of the value was left in memory: byte %d = %d (%q)", i, b, held)
				}
			}
		})
	}
}

// TestSecretFailures_OnlyADeadlineIsATimeout.
//
// `timeout` is a claim about the cluster or the backend: it says the thing
// we asked did not answer in time, and an operator reads it as "retry, it
// may work". A CANCELLED context says something completely different —
// this pod is shutting down and the command was very likely never even
// attempted. Collapsing the two (which `ctx.Err() != nil` does) mislabels
// a rollout as an infrastructure fault, and the label is what the backend
// stores and the user sees.
func TestSecretFailures_OnlyADeadlineIsATimeout(t *testing.T) {
	gr := schema.GroupResource{Resource: "secrets"}
	target := secretTarget{InjectionID: siInjection, Namespace: "app-a", SecretName: "app-secret", Key: "API_KEY", Generation: 7}

	// expired is a context whose deadline has already passed; cancelled is
	// one that was cancelled. Both have a non-nil Err().
	expired, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	cancelled, cancelNow := context.WithCancel(context.Background())
	cancelNow()

	t.Run("kubeFailure", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			ctx      context.Context
			err      error
			wantCode string
		}{
			{"deadline already passed", expired, apierrors.NewInternalError(errors.New("whatever")), codeTimeout},
			{"the error itself is a deadline", context.Background(), context.DeadlineExceeded, codeTimeout},
			{"the API server says timeout", context.Background(), apierrors.NewTimeoutError("too slow", 1), codeTimeout},
			{"cancelled, generic error", cancelled, apierrors.NewInternalError(errors.New("context canceled")), codeKubeError},
			{"cancelled, forbidden is still forbidden", cancelled, apierrors.NewForbidden(gr, "app-secret", errors.New("nope")), codeKubeForbidden},
			{"cancelled, conflict is still a conflict", cancelled, apierrors.NewConflict(gr, "app-secret", errors.New("changed")), codeKubeConflict},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := kubeFailure(tc.ctx, tc.err, "update", target)
				if got.code != tc.wantCode {
					t.Errorf("code = %q, want %q (text: %s)", got.code, tc.wantCode, got.text)
				}
			})
		}
	})

	t.Run("fetchSecretValue", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			ctx      context.Context
			wantCode string
		}{
			{"deadline already passed", expired, codeTimeout},
			{"cancelled mid-shutdown", cancelled, codeMaterialError},
		} {
			t.Run(tc.name, func(t *testing.T) {
				h := newSIHarness(t)
				cmd := h.applyCommand("cmd-cancel", basicApplyPayload())
				value, o := fetchSecretValue(tc.ctx, h.deps,
					commandSession{AgentID: siAgentID, ConnectionToken: siToken}, cmd, 3, target)
				if value != nil {
					t.Fatalf("no value can come back from a dead context, got %d bytes", len(value))
				}
				if o == nil {
					t.Fatal("a dead context must produce an outcome")
				}
				if o.code != tc.wantCode {
					t.Errorf("code = %q, want %q (text: %s)", o.code, tc.wantCode, o.text)
				}
			})
		}
	})
}

// --- result contract ----------------------------------------------------------

// backendResultCodes is the allow-list from the cross-repo contract. The
// backend stores any other code as "unknown", so every code the agent can
// emit must be here.
var backendResultCodes = map[string]bool{
	"applied_created": true, "applied_updated": true, "already_current": true, "superseded_noop": true,
	"deleted": true, "key_removed": true, "already_absent": true, "not_owned_left_untouched": true,
	"key_not_owned_left_untouched": true,
	"refused_disabled":             true, "refused_namespace_not_allowed": true, "refused_protected_namespace": true,
	"refused_invalid_payload": true, "refused_not_owned": true, "refused_foreign_agent": true,
	"refused_owned_by_other_injection": true, "refused_corrupt_ownership": true, "refused_terminating": true,
	"refused_insecure_transport": true, "material_refused": true, "material_error": true, "kube_conflict": true,
	"kube_forbidden": true, "kube_too_large": true, "kube_namespace_missing": true, "kube_error": true, "timeout": true,
}

func TestSecretResultCodesAreOnTheBackendAllowList(t *testing.T) {
	codePattern := regexp.MustCompile(`^[a-z_]{3,40}$`)
	for _, c := range []string{
		codeAppliedCreated, codeAppliedUpdated, codeAlreadyCurrent, codeSupersededNoop, codeDeleted, codeKeyRemoved,
		codeAlreadyAbsent, codeNotOwnedLeftUntouched, codeKeyNotOwnedLeftUntouched,
		codeRefusedDisabled, codeRefusedNamespaceNotAllowed, codeRefusedProtectedNamespace, codeRefusedInvalidPayload,
		codeRefusedNotOwned, codeRefusedForeignAgent, codeRefusedOwnedByOtherInjection, codeRefusedCorruptOwnership,
		codeRefusedTerminating, codeRefusedInsecureTransport, codeMaterialRefused, codeMaterialError, codeKubeConflict,
		codeKubeForbidden, codeKubeTooLarge, codeKubeNamespaceMissing, codeKubeError, codeTimeout,
	} {
		if !codePattern.MatchString(c) {
			t.Errorf("code %q does not match ^[a-z_]{3,40}$", c)
		}
		if !backendResultCodes[c] {
			t.Errorf("code %q is not on the backend allow-list", c)
		}
	}
}

func TestSecretOutcomeRenderIsOneLineAndStripsTheToken(t *testing.T) {
	o := refused(codeKubeError, "line one\nline two\ttab %s", siToken)
	msg := o.render(siToken)
	if !strings.HasPrefix(msg, "kube_error: ") {
		t.Fatalf("message %q lacks the code prefix", msg)
	}
	if strings.ContainsAny(msg, "\n\r\t") {
		t.Errorf("message %q is not one line", msg)
	}
	if strings.Contains(msg, siToken) {
		t.Errorf("message %q carries the connection token", msg)
	}
	long := succeeded(codeDeleted, "%s", strings.Repeat("x", 5000)).render(siToken)
	if len(long) > 1000 {
		t.Errorf("rendered message is %d bytes, over the 1000 the contract allows", len(long))
	}
	if got := succeeded(codeDeleted, "").render(siToken); got != "deleted: (no detail)" {
		t.Errorf("empty text rendered as %q — the backend parses \"code: text\" and needs the separator", got)
	}
}

// --- hygiene ------------------------------------------------------------------

// TestSecretCommands_NeverLogTheValue runs a whole mix of outcomes through
// runCommands with a buffer logger and a recording backend, then searches
// everything the agent emitted for the value, its base64 form and the
// connection token. The assertion is on captured bytes, not on "the code
// has no Printf with the value in it".
func TestSecretCommands_NeverLogTheValue(t *testing.T) {
	existing := ownedSecret("app-a", "shared", map[string]keyOwnership{"OTHER": {I: siOtherInjection, G: 1, V: 1}}, map[string]string{"OTHER": "o"})
	h := newSIHarness(t, existing)

	create := basicApplyPayload()
	update := basicApplyPayload()
	update.SecretName = "shared"
	forbidden := basicApplyPayload()
	forbidden.Namespace = "app-b"
	forbidden.SecretName = "blocked"

	h.cs.PrependReactor("create", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetNamespace() == "app-b" {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "blocked",
				errors.New("echo "+siValue+" "+base64.StdEncoding.EncodeToString([]byte(siValue))))
		}
		return false, nil, nil
	})

	cmds := []AgentCommand{
		h.applyCommand("c1", create),
		h.applyCommand("c1", create), // redelivery: already_current
		h.applyCommand("c2", update),
		h.applyCommand("c3", forbidden),
		deleteCommand(t, "c4", k8sSecretDeletePayload{V: 1, SecretInjectionID: siInjection, Namespace: "app-a", SecretName: "shared", Key: "API_KEY", Generation: 8}),
		deleteCommand(t, "c5", k8sSecretDeletePayload{V: 1, SecretInjectionID: siInjection, Namespace: "app-a", SecretName: "app-secret", Key: "API_KEY", Generation: 8}),
	}
	h.deps.runCommands(context.Background(), siAgentID, siToken, cmds)

	h.backend.mu.Lock()
	reported := append([]siResult(nil), h.backend.resultLog...)
	h.backend.mu.Unlock()
	if len(reported) != len(cmds) {
		t.Fatalf("%d results reported, want %d", len(reported), len(cmds))
	}
	logged := h.logBuf.String()
	if !strings.Contains(logged, "applied_created") || !strings.Contains(logged, "kube_forbidden") {
		t.Fatalf("the log does not show the outcomes, so the assertions below would pass vacuously:\n%s", logged)
	}

	needles := map[string]string{
		"value":            siValue,
		"base64 value":     base64.StdEncoding.EncodeToString([]byte(siValue)),
		"base64url value":  base64.RawURLEncoding.EncodeToString([]byte(siValue)),
		"connection token": siToken,
	}
	for what, needle := range needles {
		if strings.Contains(logged, needle) {
			t.Errorf("the agent log carries the %s:\n%s", what, logged)
		}
		for _, r := range reported {
			if strings.Contains(r.Message, needle) {
				t.Errorf("a reported result carries the %s: %q", what, r.Message)
			}
		}
	}
}

// TestSecretMetadataReader_ProductionClientReturnsMetadataOnly exercises the
// real metadataSecretReader against client-go's metadata fake.
func TestSecretMetadataReader_ProductionClientReturnsMetadataOnly(t *testing.T) {
	scheme := metadatafake.NewTestScheme()
	if err := metav1.AddMetaToScheme(scheme); err != nil {
		t.Fatalf("scheme: %v", err)
	}
	obj := &metav1.PartialObjectMetadata{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "app-secret", Namespace: "app-a", UID: "u-1", ResourceVersion: "9",
			Labels: managedSecretLabels(),
		},
	}
	client := metadatafake.NewSimpleMetadataClient(scheme, obj)
	r := metadataSecretReader{client: client}

	meta, err := r.GetSecretMetadata(context.Background(), "app-a", "app-secret")
	if err != nil {
		t.Fatalf("GetSecretMetadata: %v", err)
	}
	if meta.UID != "u-1" || meta.ResourceVersion != "9" || meta.Labels[labelManagedBy] != labelValueManagedBy {
		t.Errorf("metadata = %+v", meta)
	}
	if _, err := r.GetSecretMetadata(context.Background(), "app-a", "missing"); !apierrors.IsNotFound(err) {
		t.Errorf("a missing Secret should be NotFound, got %v", err)
	}
}

// TestSecretMetadataReader_ProductionClientNarrowsWhatItReturns — the real
// reader must hand back minimalSecretMeta, not whatever the API server sent.
// Asserted through the reader, not through minimalSecretMeta directly,
// because the defect this guards against is a reader that forwards
// obj.ObjectMeta whole.
func TestSecretMetadataReader_ProductionClientNarrowsWhatItReturns(t *testing.T) {
	const foreignValue = "another-teams-database-password"
	scheme := metadatafake.NewTestScheme()
	if err := metav1.AddMetaToScheme(scheme); err != nil {
		t.Fatalf("scheme: %v", err)
	}
	obj := &metav1.PartialObjectMetadata{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "app-secret", Namespace: "app-a", UID: "u-2", ResourceVersion: "13",
			Labels: map[string]string{"team": "payments"},
			Annotations: map[string]string{
				annotationLastApplied: `{"kind":"Secret","stringData":{"password":"` + foreignValue + `"}}`,
			},
		},
	}
	r := metadataSecretReader{client: metadatafake.NewSimpleMetadataClient(scheme, obj)}
	meta, err := r.GetSecretMetadata(context.Background(), "app-a", "app-secret")
	if err != nil {
		t.Fatalf("GetSecretMetadata: %v", err)
	}
	if rendered := fmt.Sprintf("%+v", *meta); strings.Contains(rendered, foreignValue) {
		t.Errorf("the reader forwarded kubectl's copy of a foreign Secret's data: %s", rendered)
	}
	if len(meta.Annotations) != 0 || len(meta.Labels) != 0 {
		t.Errorf("no ownership label or annotation was set, so both maps must stay empty: %+v", *meta)
	}
}

// TestMinimalSecretMeta_DropsEverythingTheHandlersDoNotUse.
//
// A metadata GET is NOT value-free, and the code used to claim it was.
// `PartialObjectMetadata` carries every annotation, and kubectl's
// client-side apply stores a complete copy of the object it applied —
// `data`/`stringData` included, in plaintext — in
// `kubectl.kubernetes.io/last-applied-configuration`. For a Secret created
// with `kubectl apply`, which is the common case, a foreign Secret's values
// therefore do reach this process on the metadata read.
//
// Narrowing at the boundary cannot undo that; what it buys is that nothing
// downstream — a log line, a result message, the next person's code — can
// PROPAGATE it. That is worth having, and worth pinning, as long as nobody
// mistakes it for the stronger claim.
func TestMinimalSecretMeta_DropsEverythingTheHandlersDoNotUse(t *testing.T) {
	const foreignValue = "another-teams-database-password"
	deleted := metav1.NewTime(time.Unix(1_700_000_000, 0).UTC())

	t.Run("an owned Secret keeps exactly the ownership fields", func(t *testing.T) {
		in := &metav1.ObjectMeta{
			Name:              "app-secret",
			Namespace:         "app-a",
			UID:               "u-7",
			ResourceVersion:   "12",
			Generation:        4,
			DeletionTimestamp: &deleted,
			Finalizers:        []string{"example.com/keep-me"},
			OwnerReferences:   []metav1.OwnerReference{{Kind: "Deployment", Name: "app"}},
			ManagedFields:     []metav1.ManagedFieldsEntry{{Manager: "kubectl-client-side-apply"}},
			Labels: map[string]string{
				labelManagedBy: labelValueManagedBy,
				labelComponent: labelValueComponent,
				"team":         "payments",
			},
			Annotations: map[string]string{
				annotationAgentID:       siAgentID,
				annotationWriter:        siWriter,
				annotationInjectionKeys: `{"API_KEY":{"i":"` + siInjection + `","g":1,"v":1}}`,
				annotationLastApplied:   `{"kind":"Secret","stringData":{"password":"` + foreignValue + `"}}`,
				annotationManaged:       "human notice",
				"custom.example.com/x":  "whatever",
			},
		}

		ts := deleted
		want := &metav1.ObjectMeta{
			Name:              "app-secret",
			Namespace:         "app-a",
			UID:               "u-7",
			ResourceVersion:   "12",
			DeletionTimestamp: &ts,
			Labels: map[string]string{
				labelManagedBy: labelValueManagedBy,
				labelComponent: labelValueComponent,
			},
			Annotations: map[string]string{
				annotationAgentID:       siAgentID,
				annotationWriter:        siWriter,
				annotationInjectionKeys: `{"API_KEY":{"i":"` + siInjection + `","g":1,"v":1}}`,
			},
		}

		got := minimalSecretMeta(in)
		// DeepEqual on the whole struct, not field by field: a field added
		// to the copy later has to fail this test rather than slip in.
		if !reflect.DeepEqual(got, want) {
			t.Errorf("minimalSecretMeta returned\n %+v\nwant\n %+v", *got, *want)
		}
		if rendered := fmt.Sprintf("%+v", *got); strings.Contains(rendered, foreignValue) {
			t.Errorf("kubectl's copy of the data survived: %s", rendered)
		}

		// The maps must be copies. Sharing them would let a handler's
		// bookkeeping mutate the caller's object, and would make the
		// narrowing a view rather than a boundary.
		got.Labels["team"] = "injected"
		got.Annotations[annotationLastApplied] = "injected"
		// Assert on the key that was actually written. Looking for a key
		// named "injected" could never fire — the write above puts the
		// value "injected" under the EXISTING key "team" — so a shared
		// labels map passed this check silently. Content equality is
		// already covered by the DeepEqual above; what this catches is a
		// narrowing that returns the input's own map (copy-then-delete),
		// which mutates the caller's object and leaves DeepEqual happy.
		if in.Labels["team"] != "payments" {
			t.Errorf("labels map is shared with the input: in.Labels[team] = %q, want \"payments\"", in.Labels["team"])
		}
		if in.Annotations[annotationLastApplied] != `{"kind":"Secret","stringData":{"password":"`+foreignValue+`"}}` {
			t.Error("annotations map is shared with the input")
		}
	})

	t.Run("a foreign Secret yields empty maps, not invented ones", func(t *testing.T) {
		got := minimalSecretMeta(&metav1.ObjectMeta{
			Name: "someone-elses", Namespace: "app-a",
			Annotations: map[string]string{annotationLastApplied: foreignValue},
		})
		if got.Labels != nil || got.Annotations != nil {
			t.Errorf("nothing ownership-related was present, so both maps must be nil: %+v", *got)
		}
		// classifySecretOwnership reads straight off those nil maps; a nil
		// map read is the empty string, which is the correct verdict.
		if verdict, _ := classifySecretOwnership(got, siAgentID, siWriter); verdict != notSencaiOwned {
			t.Errorf("verdict = %v, want notSencaiOwned", verdict)
		}
	})
}

// TestRunCommandsMarksProgressBeforeEachCommand — a batch of slow commands
// must never read as a wedged process to the liveness probe.
func TestRunCommandsMarksProgressBeforeEachCommand(t *testing.T) {
	var calls int
	tick := time.Unix(1_700_000_000, 0)
	health := NewHealth(30 * time.Second)
	health.now = func() time.Time {
		calls++
		return tick.Add(time.Duration(calls) * time.Minute)
	}
	handlers["progress-probe"] = func(context.Context, Deps, commandSession, AgentCommand) (string, error) { return "ok", nil }
	defer delete(handlers, "progress-probe")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"data":{"status":"ok"}}`)
	}))
	defer srv.Close()
	d := Deps{Backend: NewBackendClient(srv.URL, srv.Client(), "t"), Logger: quietLogger(), Health: health}
	d.runCommands(context.Background(), siAgentID, siToken, []AgentCommand{
		{ID: "p1", Type: "progress-probe"}, {ID: "p2", Type: "progress-probe"}, {ID: "p3", Type: "progress-probe"},
	})
	if calls != 3 {
		t.Errorf("MarkProgress was called %d times for 3 commands, want 3", calls)
	}
}
