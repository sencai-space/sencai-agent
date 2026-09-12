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
	"net/url"
	"strings"
	"sync/atomic"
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

// countingRoundTripper is a RoundTripper that is deliberately NOT an
// *http.Transport, so its proxy configuration cannot be inspected.
type countingRoundTripper struct{ calls atomic.Int64 }

func (c *countingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return nil, errors.New("blocked by test")
}

// TestFetchSecretMaterial_RefusesAnEffectiveProxy.
//
// Plain http:// is permitted for material only because the host looks
// cluster-internal — a hint, never a proof. A proxy voids that hint
// completely: it receives the absolute URL, the X-K8s-Agent-Token, and the
// sealed response, in plaintext, and sits exactly where an active
// intermediary can substitute its own recipient key, open the value and
// re-seal it to ours (the AAD binds the material to a command, not to an
// honest path — see seal.go). The chart's own extraEnv example is
// HTTP_PROXY, so this is a configuration a real operator reaches for.
//
// The decision must therefore be made from the EFFECTIVE proxy of the
// transport that would carry this request, before a single byte is sent —
// and anything it cannot inspect must fail closed.
func TestFetchSecretMaterial_RefusesAnEffectiveProxy(t *testing.T) {
	recipient, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	pub := recipient.PublicKey().Bytes()

	fetch := func(t *testing.T, baseURL string, client *http.Client) error {
		t.Helper()
		c := NewBackendClient(baseURL, client, "0.1.0-test")
		_, err := c.FetchSecretMaterial(context.Background(), "agent-doc", siToken, "cmd-doc", pub)
		return err
	}

	// backend and proxy both count hits: the refusal is only worth
	// anything if NEITHER of them ever saw the request.
	var backendHits, proxyHits atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		backendHits.Add(1)
		_, _ = io.WriteString(w, `{"data":{"alg":"`+materialAlgorithm+`","epk":"AA","nonce":"AA","ct":"AA","value_version":3}}`)
	}))
	defer backend.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer proxy.Close()
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatalf("proxy url: %v", err)
	}
	alwaysProxy := func(*http.Request) (*url.URL, error) { return proxyURL, nil }
	neverProxy := func(*http.Request) (*url.URL, error) { return nil, nil }

	t.Run("plain http through a proxy is refused before anything is sent", func(t *testing.T) {
		backendHits.Store(0)
		proxyHits.Store(0)
		err := fetch(t, backend.URL, &http.Client{Transport: &http.Transport{Proxy: alwaysProxy}})
		if !errors.Is(err, errInsecureMaterialTransport) {
			t.Fatalf("err = %v, want errInsecureMaterialTransport", err)
		}
		if got := proxyHits.Load(); got != 0 {
			t.Errorf("the proxy was contacted %d time(s) — it saw the token and the sealed value", got)
		}
		if got := backendHits.Load(); got != 0 {
			t.Errorf("the backend was contacted %d time(s) — the refusal came too late", got)
		}
		// Refusing without saying what to do about it strands the
		// operator: the proxy is set in the chart's own extraEnv example,
		// and NO_PROXY is the fix.
		if !strings.Contains(err.Error(), "NO_PROXY") {
			t.Errorf("the refusal must name the way out (NO_PROXY or https://), got: %v", err)
		}
	})

	t.Run("plain http with the host excluded from the proxy is allowed", func(t *testing.T) {
		backendHits.Store(0)
		proxyHits.Store(0)
		if err := fetch(t, backend.URL, &http.Client{Transport: &http.Transport{Proxy: neverProxy}}); err != nil {
			t.Fatalf("a direct in-cluster hop must be allowed, got: %v", err)
		}
		if got := backendHits.Load(); got != 1 {
			t.Errorf("the backend received %d request(s), want 1", got)
		}
		if got := proxyHits.Load(); got != 0 {
			t.Errorf("the proxy received %d request(s), want 0", got)
		}
	})

	t.Run("https through a proxy is not refused by this rule", func(t *testing.T) {
		// The rule is about a PLAINTEXT hop. Over TLS the proxy only sees
		// a CONNECT, so it is not the agent's business to block it. This
		// fetch fails for an unrelated reason (the test proxy speaks no
		// CONNECT) — what matters is which reason.
		tlsBackend := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer tlsBackend.Close()
		tr, ok := tlsBackend.Client().Transport.(*http.Transport)
		if !ok {
			t.Fatalf("httptest TLS client transport is %T, expected *http.Transport", tlsBackend.Client().Transport)
		}
		proxied := tr.Clone()
		proxied.Proxy = alwaysProxy
		err := fetch(t, tlsBackend.URL, &http.Client{Transport: proxied})
		if errors.Is(err, errInsecureMaterialTransport) {
			t.Errorf("https must not be refused for carrying a proxy: %v", err)
		}
	})

	t.Run("a transport that cannot be inspected fails closed", func(t *testing.T) {
		rt := &countingRoundTripper{}
		err := fetch(t, backend.URL, &http.Client{Transport: rt})
		if !errors.Is(err, errInsecureMaterialTransport) {
			t.Fatalf("err = %v, want errInsecureMaterialTransport — an unknown RoundTripper may well be a proxy", err)
		}
		if got := rt.calls.Load(); got != 0 {
			t.Errorf("the unknown transport was used %d time(s) despite the refusal", got)
		}
	})

	t.Run("a nil transport means http.DefaultTransport, proxy included", func(t *testing.T) {
		// This is the production shape: cmd/k8sagent passes a nil client,
		// so NewBackendClient builds &http.Client{Timeout} with no
		// Transport of its own and http.DefaultTransport (with
		// ProxyFromEnvironment) is what actually carries the request.
		// Treating "no transport" as "no proxy" would silently exempt
		// exactly the deployment this check exists for.
		//
		// The environment cannot be used to drive this: net/http reads
		// HTTP_PROXY once per process and caches it, so t.Setenv would
		// only work if this test happened to run first.
		original := http.DefaultTransport
		t.Cleanup(func() { http.DefaultTransport = original })
		http.DefaultTransport = &http.Transport{Proxy: alwaysProxy}

		proxyHits.Store(0)
		err := fetch(t, backend.URL, nil)
		if !errors.Is(err, errInsecureMaterialTransport) {
			t.Fatalf("err = %v, want errInsecureMaterialTransport", err)
		}
		if got := proxyHits.Load(); got != 0 {
			t.Errorf("the proxy was contacted %d time(s)", got)
		}
	})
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
