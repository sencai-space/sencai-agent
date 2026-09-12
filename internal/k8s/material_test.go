package k8s

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestFetchSecretMaterial_RequestShape pins the wire contract of the
// material route: POST, the agent-token header (never Authorization), and a
// body carrying only the recipient public key as unpadded base64url.
func TestFetchSecretMaterial_RequestShape(t *testing.T) {
	var method, path, token, auth, cacheControl string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		token, auth = r.Header.Get("X-K8s-Agent-Token"), r.Header.Get("Authorization")
		cacheControl = r.Header.Get("Cache-Control")
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = io.WriteString(w, `{"data":{"alg":"`+materialAlgorithm+`","epk":"AA","nonce":"AA","ct":"AA","value_version":3}}`)
	}))
	defer srv.Close()

	recipient, _ := ecdh.X25519().GenerateKey(rand.Reader)
	c := NewBackendClient(srv.URL, srv.Client(), "0.1.0-test")
	got, err := c.FetchSecretMaterial(context.Background(), "agent-doc", siToken, "cmd-doc", recipient.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("FetchSecretMaterial: %v", err)
	}
	if got.ValueVersion != 3 || got.Alg != materialAlgorithm {
		t.Errorf("decoded response = %+v", got)
	}
	if method != http.MethodPost || path != "/api/v1/k8s-agents/agent-doc/commands/cmd-doc/secret-material" {
		t.Errorf("request = %s %s", method, path)
	}
	if token != siToken || auth != "" {
		t.Errorf("X-K8s-Agent-Token = %q, Authorization = %q — the token goes in the agent header only", token, auth)
	}
	if cacheControl != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cacheControl)
	}
	if len(body) != 1 {
		t.Errorf("request body = %v, want exactly recipient_public_key", body)
	}
	key, _ := body["recipient_public_key"].(string)
	raw, err := base64.RawURLEncoding.DecodeString(key)
	if err != nil || len(raw) != 32 {
		t.Errorf("recipient_public_key %q is not 32 bytes of unpadded base64url (%v)", key, err)
	}
}

func TestFetchSecretMaterial_RefusesRedirects(t *testing.T) {
	var redirectTargetHit bool
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirectTargetHit = true }))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	recipient, _ := ecdh.X25519().GenerateKey(rand.Reader)
	c := NewBackendClient(srv.URL, srv.Client(), "0.1.0-test")
	_, err := c.FetchSecretMaterial(context.Background(), "a", siToken, "c", recipient.PublicKey().Bytes())
	if !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("err = %v, want ErrRedirectRefused", err)
	}
	if redirectTargetHit {
		t.Error("the redirect was followed — the agent token went to another host")
	}
}

func TestMaterialTransportAllowed(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://app.sencai.space":                            true,
		"https://10.0.0.5:8443":                               true,
		"http://127.0.0.1:8080":                               true,
		"http://[::1]:8080":                                   true,
		"http://localhost:8080":                               true,
		"http://sencai-backend.sencai.svc:8080":               true,
		"http://sencai-backend.sencai.svc.cluster.local":      true,
		"http://sencai-backend.sencai.svc.cluster.local.":     true,
		"http://app.sencai.space":                             false,
		"http://10.0.0.5:8080":                                false,
		"http://sencai-backend":                               false,
		"http://svc.example.com":                              false,
		"http://evil.svc.example.com":                         false,
		"http://sencai-backend.sencai.svc.cluster.local.evil": false,
		"ftp://sencai-backend.sencai.svc":                     false,
		"not a url":                                           false,
	} {
		if got := materialTransportAllowed(raw); got != want {
			t.Errorf("materialTransportAllowed(%q) = %v, want %v", raw, got, want)
		}
	}
}

// TestSecretApply_AADMismatchWritesNothing — a backend releasing material
// sealed for anything other than exactly this command (here: another
// generation) must fail authentication, and nothing may be written.
func TestSecretApply_AADMismatchWritesNothing(t *testing.T) {
	h := newSIHarness(t)
	h.backend.mutateAAD = func(p *k8sSecretApplyPayload) { p.Generation++ }

	r := h.run(h.applyCommand("cmd-aad", basicApplyPayload()))
	assertOutcome(t, r, commandResultFailed, codeMaterialError)
	if h.secretExists("app-a", "app-secret") {
		t.Fatal("a value that failed authentication was written")
	}
	if n := h.secretActions("create") + h.secretActions("update"); n != 0 {
		t.Errorf("%d writes after an authentication failure", n)
	}
}

// TestSecretApply_RefusesInsecureTransport — plain http:// to a host outside
// the cluster must be refused before any request leaves the agent.
func TestSecretApply_RefusesInsecureTransport(t *testing.T) {
	h := newSIHarness(t)
	h.deps.Backend = NewBackendClient("http://backend.example.com", &http.Client{Transport: failingTransport{t}}, "0.1.0-test")

	status, message := h.deps.runOneCommand(context.Background(), commandSession{AgentID: siAgentID, ConnectionToken: siToken},
		h.applyCommand("cmd-insecure", basicApplyPayload()))
	if status != commandResultFailed || !strings.HasPrefix(message, codeRefusedInsecureTransport+": ") {
		t.Fatalf("result = %s %q, want failed %s", status, message, codeRefusedInsecureTransport)
	}
	if h.secretExists("app-a", "app-secret") {
		t.Error("a Secret was written without a value fetch")
	}
}

type failingTransport struct{ t *testing.T }

func (f failingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.t.Errorf("a request was sent to %s over an insecure transport", r.URL.Redacted())
	return nil, errors.New("blocked by test")
}

// TestSecretApply_MaterialRefusalsAreRefused — a 4xx is the backend saying
// "not for you, not now" (fence used, command no longer current, agent not
// trusted, version gone). Nothing is written.
func TestSecretApply_MaterialRefusalsAreRefused(t *testing.T) {
	for _, status := range []int{http.StatusConflict, http.StatusGone, http.StatusForbidden, http.StatusNotFound, http.StatusBadRequest} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			h := newSIHarness(t)
			h.backend.materialStatus = status
			h.backend.materialBody = `{"detail":"no"}`
			r := h.run(h.applyCommand("cmd-refused", basicApplyPayload()))
			assertOutcome(t, r, commandResultFailed, codeMaterialRefused)
			if h.secretExists("app-a", "app-secret") {
				t.Error("a Secret was written after the backend refused the material")
			}
		})
	}
}

// TestSecretApply_MaterialErrorsAreSanitized — the backend's error body is
// quoted into the result; a proxy that echoes the request header must not
// get the connection token into the result or the log.
func TestSecretApply_MaterialErrorsAreSanitized(t *testing.T) {
	h := newSIHarness(t)
	h.backend.materialStatus = http.StatusBadGateway
	h.backend.materialBody = "<html>upstream rejected X-K8s-Agent-Token: " + siToken + "</html>"

	r := h.run(h.applyCommand("cmd-502", basicApplyPayload()))
	assertOutcome(t, r, commandResultFailed, codeMaterialError)
	if !strings.Contains(r.Message, "502") {
		t.Errorf("the message should name the status: %q", r.Message)
	}
	if strings.Contains(r.Message, siToken) || strings.Contains(h.logBuf.String(), siToken) {
		t.Errorf("the connection token leaked:\nresult: %q\nlog: %s", r.Message, h.logBuf.String())
	}
}

func TestSecretApply_MaterialResponseMustMatchTheCommand(t *testing.T) {
	t.Run("another value version", func(t *testing.T) {
		h := newSIHarness(t)
		h.backend.responseVersion = 9
		r := h.run(h.applyCommand("cmd-ver", basicApplyPayload()))
		assertOutcome(t, r, commandResultFailed, codeMaterialError)
		if h.secretExists("app-a", "app-secret") {
			t.Error("a value for another version was written")
		}
	})
	t.Run("another algorithm", func(t *testing.T) {
		h := newSIHarness(t)
		h.backend.responseAlg = "X25519-HKDF-SHA256-AES128GCM-v0"
		r := h.run(h.applyCommand("cmd-alg", basicApplyPayload()))
		assertOutcome(t, r, commandResultFailed, codeMaterialError)
	})
	t.Run("backend unreachable", func(t *testing.T) {
		h := newSIHarness(t)
		h.server.Close()
		status, message := h.deps.runOneCommand(context.Background(), commandSession{AgentID: siAgentID, ConnectionToken: siToken},
			h.applyCommand("cmd-down", basicApplyPayload()))
		if status != commandResultFailed || !strings.HasPrefix(message, codeMaterialError+": ") {
			t.Fatalf("result = %s %q, want failed %s", status, message, codeMaterialError)
		}
	})
}

// TestSecretApply_EachDeliveryUsesAFreshKey — the recipient key is per
// command execution, never reused: a captured response is useless for any
// later delivery.
func TestSecretApply_EachDeliveryUsesAFreshKey(t *testing.T) {
	h := newSIHarness(t)
	cmd := h.applyCommand("cmd-fresh", basicApplyPayload())
	h.run(cmd)
	h.run(cmd)
	if len(h.backend.recipientKeys) != 2 {
		t.Fatalf("%d material requests, want 2", len(h.backend.recipientKeys))
	}
	if h.backend.recipientKeys[0] == h.backend.recipientKeys[1] {
		t.Error("the same recipient key was used for two deliveries")
	}
}
