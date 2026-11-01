package k8s

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestRegister_RequestShapeAndNoAuthHeaders(t *testing.T) {
	var capturedBody map[string]any
	var capturedPath string
	var capturedAuthHeader, capturedServiceSecretHeader string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedPath = r.URL.Path
		capturedAuthHeader = r.Header.Get("Authorization")
		capturedServiceSecretHeader = r.Header.Get("X-Service-Secret")
		if err := json.NewDecoder(r.Body).Decode(&capturedBody); err != nil {
			t.Errorf("decode request body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"data":{"agentId":"agent-doc-id","connectionToken":"conn-tok-123","clusterName":"my-cluster"}}`))
	}))
	defer srv.Close()

	c := NewBackendClient(srv.URL, nil, "0.1.0-test")
	result, err := c.Register(context.Background(), RegisterParams{
		RegistrationToken: "reg-secret-token",
		ClusterName:       "my-cluster",
		OrganisationID:    "org-doc-id",
		Namespace:         "sencai-system",
		AgentVersion:      "0.1.0-test",
		KubernetesVersion: "v1.29.2",
	})
	if err != nil {
		t.Fatalf("Register() unexpected error: %v", err)
	}

	if capturedPath != "/api/v1/k8s-agents/register" {
		t.Errorf("path = %q, want /api/v1/k8s-agents/register", capturedPath)
	}
	// The registration secret travels ONLY in the body — never a header
	// (see package doc comment / CLAUDE.md: "no auth headers").
	if capturedAuthHeader != "" {
		t.Errorf("Authorization header = %q, want empty (registration secret must never be sent as a header)", capturedAuthHeader)
	}
	if capturedServiceSecretHeader != "" {
		t.Errorf("X-Service-Secret header = %q, want empty", capturedServiceSecretHeader)
	}

	wantBody := map[string]any{
		"registrationToken": "reg-secret-token",
		"clusterName":       "my-cluster",
		"organisationId":    "org-doc-id",
		"namespace":         "sencai-system",
		"agentVersion":      "0.1.0-test",
		"kubernetesVersion": "v1.29.2",
	}
	for k, want := range wantBody {
		if got := capturedBody[k]; got != want {
			t.Errorf("request body[%q] = %v, want %v", k, got, want)
		}
	}
	for k := range capturedBody {
		if _, ok := wantBody[k]; !ok {
			t.Errorf("request body has unexpected extra key %q", k)
		}
	}

	if result.AgentID != "agent-doc-id" {
		t.Errorf("AgentID = %q, want agent-doc-id", result.AgentID)
	}
	if result.ConnectionToken != "conn-tok-123" {
		t.Errorf("ConnectionToken = %q, want conn-tok-123", result.ConnectionToken)
	}
	if result.ClusterName != "my-cluster" {
		t.Errorf("ClusterName = %q, want my-cluster", result.ClusterName)
	}
}

func TestRegister_OptionalFieldsOmittedWhenEmpty(t *testing.T) {
	var raw map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&raw)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"data":{"agentId":"a","connectionToken":"t","clusterName":"c"}}`))
	}))
	defer srv.Close()

	c := NewBackendClient(srv.URL, nil, "0.1.0-test")
	_, err := c.Register(context.Background(), RegisterParams{
		RegistrationToken: "reg-secret-token",
		ClusterName:       "my-cluster",
		// OrganisationID/Namespace/AgentVersion/KubernetesVersion left
		// empty — an operator who never set SENCAI_ORGANISATION_ID means
		// "not provided", so these must be omitted, not sent as "".
	})
	if err != nil {
		t.Fatalf("Register() unexpected error: %v", err)
	}
	for _, key := range []string{"organisationId", "namespace", "agentVersion", "kubernetesVersion"} {
		if _, present := raw[key]; present {
			t.Errorf("request body has key %q, want it omitted for an empty value", key)
		}
	}
}

func TestRegister_PermanentVsTransientError(t *testing.T) {
	tests := []struct {
		name          string
		status        int
		wantPermanent bool
	}{
		{"400 bad request", http.StatusBadRequest, true},
		{"403 invalid token", http.StatusForbidden, true},
		{"422 unprocessable", http.StatusUnprocessableEntity, true},
		{"408 request timeout", http.StatusRequestTimeout, false},
		{"429 too many requests", http.StatusTooManyRequests, false},
		{"500 internal error", http.StatusInternalServerError, false},
		{"503 unavailable", http.StatusServiceUnavailable, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Answered the way sencai-backend answers (problem+json), so
			// the verdict is the backend's own.
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeBackendError(w, tt.status)
			}))
			defer srv.Close()

			c := NewBackendClient(srv.URL, nil, "0.1.0-test")
			_, err := c.Register(context.Background(), RegisterParams{RegistrationToken: "x", ClusterName: "y"})
			if err == nil {
				t.Fatalf("Register() error = nil, want error for status %d", tt.status)
			}
			var regErr *RegisterError
			if !errors.As(err, &regErr) {
				t.Fatalf("Register() error is not *RegisterError: %v (%T)", err, err)
			}
			if regErr.StatusCode != tt.status {
				t.Errorf("RegisterError.StatusCode = %d, want %d", regErr.StatusCode, tt.status)
			}
			if regErr.Foreign {
				t.Errorf("a problem+json answer must be recognised as the backend's")
			}
			if regErr.Permanent() != tt.wantPermanent {
				t.Errorf("RegisterError.Permanent() = %v, want %v for status %d", regErr.Permanent(), tt.wantPermanent, tt.status)
			}
		})
	}
}

// foreignAnswers are what answers /api/v1/k8s-agents/* while the ingress is
// not yet routing the API to sencai-backend (platform cold start). None of
// them is sencai-backend, so none may ever be read as a verdict on the agent.
var foreignAnswers = []struct {
	name        string
	status      int
	contentType string
	body        string
}{
	{"frontend html 404", 404, "text/html; charset=utf-8", "<!DOCTYPE html><html><body>Page not found</body></html>"},
	{"frontend html 403", 403, "text/html", "<html>Forbidden</html>"},
	{"frontend html 401", 401, "text/html", "<html>Unauthorized</html>"},
	{"frontend csrf json 403", 403, "application/json", `{"url":"/api/v1/k8s-agents/register","statusCode":403,"statusMessage":"","message":"Cross-origin request rejected (no Origin)"}`},
	{"traefik plain 404", 404, "text/plain; charset=utf-8", "404 page not found"},
	{"empty 404", 404, "", ""},
	{"json of another shape", 404, "application/json", `{"error":"nope"}`},
	{"json status mismatch", 403, "application/json", `{"title":"Not Found","status":404}`},
}

func TestRegister_ForeignAnswerIsNeverPermanent(t *testing.T) {
	for _, tt := range foreignAnswers {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.contentType != "" {
					w.Header().Set("Content-Type", tt.contentType)
				} else {
					w.Header()["Content-Type"] = nil // no sniffed type either
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()

			c := NewBackendClient(srv.URL, nil, "0.1.0-test")
			_, err := c.Register(context.Background(), RegisterParams{RegistrationToken: "x", ClusterName: "y"})
			var regErr *RegisterError
			if !errors.As(err, &regErr) {
				t.Fatalf("Register() error = %v (%T), want *RegisterError", err, err)
			}
			if !regErr.Foreign || regErr.Permanent() {
				t.Errorf("Foreign=%v Permanent=%v, want Foreign=true Permanent=false for %d %q", regErr.Foreign, regErr.Permanent(), tt.status, tt.contentType)
			}
			if !errors.Is(err, ErrNotFromBackend) {
				t.Errorf("errors.Is(err, ErrNotFromBackend) = false, want true")
			}
		})
	}
}

func TestIsBackendResponse(t *testing.T) {
	if !isBackendResponse("application/problem+json", []byte(`{}`), 404) {
		t.Error("problem+json must be the backend's")
	}
	if !isBackendResponse("application/problem+json; charset=utf-8", nil, 403) {
		t.Error("problem+json with a parameter must be the backend's")
	}
	if !isBackendResponse("application/json", []byte(`{"type":"about:blank","title":"Not Found","status":404}`), 404) {
		t.Error("a JSON body with the RFC 7807 members must be the backend's")
	}
	if isBackendResponse("application/json", []byte(`{"title":"Not Found","status":404}`), 403) {
		t.Error("a status that differs from the HTTP status is not the backend's")
	}
	if isBackendResponse("not a media type;;", []byte(`{}`), 404) {
		t.Error("an unparsable content-type is not the backend's")
	}
}

func TestHeartbeat_TokenHeaderNeverRegistrationToken(t *testing.T) {
	var capturedTokenHeader, capturedAuthHeader, capturedPath, capturedMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedMethod = r.Method
		capturedPath = r.URL.Path
		capturedTokenHeader = r.Header.Get("X-K8s-Agent-Token")
		capturedAuthHeader = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":{"status":"connected"}}`))
	}))
	defer srv.Close()

	c := NewBackendClient(srv.URL, nil, "0.1.0-test")
	nodeCount := int32(5)
	_, err := c.Heartbeat(context.Background(), "agent-doc-id", "the-connection-token", Metrics{NodeCount: &nodeCount}, "0.1.0-test", nil, nil)
	if err != nil {
		t.Fatalf("Heartbeat() unexpected error: %v", err)
	}

	if capturedMethod != http.MethodPost {
		t.Errorf("method = %q, want POST", capturedMethod)
	}
	if capturedPath != "/api/v1/k8s-agents/agent-doc-id/heartbeat" {
		t.Errorf("path = %q, want /api/v1/k8s-agents/agent-doc-id/heartbeat", capturedPath)
	}
	// The connection token — from register(), NOT the registration
	// token — must be presented as X-K8s-Agent-Token. Never Authorization.
	if capturedTokenHeader != "the-connection-token" {
		t.Errorf("X-K8s-Agent-Token header = %q, want %q", capturedTokenHeader, "the-connection-token")
	}
	if capturedAuthHeader != "" {
		t.Errorf("Authorization header = %q, want empty (this route authenticates via X-K8s-Agent-Token only)", capturedAuthHeader)
	}
}

func TestHeartbeat_OnlyMeasuredFieldsSent(t *testing.T) {
	var raw map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&raw)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := NewBackendClient(srv.URL, nil, "0.1.0-test")
	podCount := int32(42)
	// NodeCount/NamespaceCount deliberately nil — simulating a partial
	// collection failure (see collector.go) — must NOT appear as 0 on
	// the wire, must be entirely absent.
	_, err := c.Heartbeat(context.Background(), "agent-doc-id", "tok", Metrics{PodCount: &podCount}, "", nil, nil)
	if err != nil {
		t.Fatalf("Heartbeat() unexpected error: %v", err)
	}

	if _, present := raw["nodeCount"]; present {
		t.Errorf("request body has nodeCount, want omitted (nil in Metrics)")
	}
	if _, present := raw["namespaceCount"]; present {
		t.Errorf("request body has namespaceCount, want omitted (nil in Metrics)")
	}
	if _, present := raw["agentVersion"]; present {
		t.Errorf("request body has agentVersion, want omitted (empty string passed)")
	}
	got, ok := raw["podCount"].(float64)
	if !ok || int32(got) != podCount {
		t.Errorf("request body[podCount] = %v, want %d", raw["podCount"], podCount)
	}
}

func TestHeartbeat_404_401_403_AllMapToTokenInvalid(t *testing.T) {
	// The REAL backend contract (sencai-backend/internal/k8sagent/handler.go
	// HeartbeatHandler, verified directly — and sencai-e2e's FLT-17.spec.ts,
	// whose "wrong connection token" case asserts exactly this) always
	// returns 404 for both "no such agent" and "token doesn't match" — an
	// existence-oracle-safe 404-collapse, never 401/403. This client must
	// still recognize all three as "token invalid, go re-register" so it
	// stays correct if the backend contract is ever loosened to a more
	// conventional 401/403 as well (defense in depth, see client.go's
	// ErrHeartbeatTokenInvalid doc comment).
	for _, status := range []int{http.StatusNotFound, http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeBackendError(w, status)
			}))
			defer srv.Close()

			c := NewBackendClient(srv.URL, nil, "0.1.0-test")
			_, err := c.Heartbeat(context.Background(), "agent-doc-id", "stale-token", Metrics{}, "", nil, nil)
			if !errors.Is(err, ErrHeartbeatTokenInvalid) {
				t.Errorf("Heartbeat() error = %v, want ErrHeartbeatTokenInvalid for status %d", err, status)
			}
		})
	}
}

// The mirror of the test above, and the reason it was written: the same
// statuses from something that is NOT sencai-backend are not a dead token.
func TestHeartbeat_ForeignAnswerIsNotTokenInvalid(t *testing.T) {
	for _, tt := range foreignAnswers {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.contentType != "" {
					w.Header().Set("Content-Type", tt.contentType)
				} else {
					w.Header()["Content-Type"] = nil
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()

			c := NewBackendClient(srv.URL, nil, "0.1.0-test")
			_, err := c.Heartbeat(context.Background(), "agent-doc-id", "good-token", Metrics{}, "", nil, nil)
			if errors.Is(err, ErrHeartbeatTokenInvalid) {
				t.Fatalf("Heartbeat() = ErrHeartbeatTokenInvalid for a %d %q that is not the backend's", tt.status, tt.contentType)
			}
			if !errors.Is(err, ErrNotFromBackend) {
				t.Errorf("Heartbeat() error = %v, want it to match ErrNotFromBackend", err)
			}
			if strings.Contains(err.Error(), "good-token") {
				t.Errorf("error text leaks the token: %v", err)
			}
			if len(err.Error()) > 700 {
				t.Errorf("error text is %d bytes, an HTML page must not become a log line", len(err.Error()))
			}
		})
	}
}

func TestHeartbeat_HTMLSuccessIsNotAnAcknowledgement(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html>spa fallback</html>"))
	}))
	defer srv.Close()

	c := NewBackendClient(srv.URL, nil, "0.1.0-test")
	_, err := c.Heartbeat(context.Background(), "agent-doc-id", "tok", Metrics{}, "", nil, nil)
	if !errors.Is(err, ErrNotFromBackend) {
		t.Fatalf("Heartbeat() error = %v, want ErrNotFromBackend for a 200 web page", err)
	}
}

func TestHeartbeat_OtherErrorsAreNotTokenInvalid(t *testing.T) {
	for _, status := range []int{http.StatusInternalServerError, http.StatusBadGateway, http.StatusBadRequest} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
			}))
			defer srv.Close()

			c := NewBackendClient(srv.URL, nil, "0.1.0-test")
			_, err := c.Heartbeat(context.Background(), "agent-doc-id", "tok", Metrics{}, "", nil, nil)
			if err == nil {
				t.Fatalf("Heartbeat() error = nil, want error for status %d", status)
			}
			if errors.Is(err, ErrHeartbeatTokenInvalid) {
				t.Errorf("Heartbeat() returned ErrHeartbeatTokenInvalid for status %d, want a generic error", status)
			}
		})
	}
}

// --- Redirect refusal --------------------------------------------------

// capturedRequest records what a "somewhere else" server actually
// received. Mutex-guarded rather than read directly from the test
// goroutine: httptest handlers run on their own goroutines, and these
// tests are expected to survive `go test -race`.
type capturedRequest struct {
	mu    sync.Mutex
	hits  int
	token string
	auth  string
	body  string
}

func (c *capturedRequest) record(r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hits++
	c.token = r.Header.Get("X-K8s-Agent-Token")
	c.auth = r.Header.Get("Authorization")
	c.body = string(body)
}

func (c *capturedRequest) snapshot() capturedRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return capturedRequest{hits: c.hits, token: c.token, auth: c.auth, body: c.body}
}

// hostAddr strips the scheme off an httptest.Server URL, leaving host:port.
func hostAddr(t *testing.T, serverURL string) string {
	t.Helper()
	return strings.TrimPrefix(serverURL, "http://")
}

// fakeDNSTransport resolves the given hostnames to real listener
// addresses. Needed because Go decides whether a redirect is "cross-host"
// from url.Hostname() alone — two httptest servers are both 127.0.0.1 and
// would count as the SAME host no matter how their ports differ, which
// would quietly make a cross-host redirect test prove nothing.
func fakeDNSTransport(hosts map[string]string) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			real, ok := hosts[host]
			if !ok {
				return nil, fmt.Errorf("fake DNS: no mapping for %q", host)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, real)
		},
	}
}

// TestGoRedirectHeaderStrippingPremise checks the net/http behaviour that
// ErrRedirectRefused's doc comment — and the existence of the CheckRedirect
// guard at all — depends on: across a redirect to a DIFFERENT host the
// stdlib strips Authorization but forwards every custom header verbatim.
//
// It tests the standard library, not this package, on purpose. The premise
// is the whole justification for the guard, so it should fail loudly if a
// future Go release changes it, rather than living on as a comment nobody
// re-checks.
func TestGoRedirectHeaderStrippingPremise(t *testing.T) {
	var elsewhere capturedRequest
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.record(r)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://elsewhere.example/moved", http.StatusFound)
	}))
	defer origin.Close()

	client := &http.Client{Transport: fakeDNSTransport(map[string]string{
		"origin.example":    hostAddr(t, origin.URL),
		"elsewhere.example": hostAddr(t, target.URL),
	})}

	req, err := http.NewRequest(http.MethodGet, "http://origin.example/", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("X-K8s-Agent-Token", "premise-custom-header-value")
	req.Header.Set("Authorization", "Bearer premise-bearer-value")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do() unexpected error: %v", err)
	}
	_ = resp.Body.Close()

	got := elsewhere.snapshot()
	if got.hits != 1 {
		t.Fatalf("redirect target hits = %d, want 1 (the stock client should have followed the redirect)", got.hits)
	}
	if got.token != "premise-custom-header-value" {
		t.Errorf("X-K8s-Agent-Token at the redirect target = %q, want it forwarded verbatim — "+
			"if Go now strips custom headers on cross-host redirects, ErrRedirectRefused's doc comment needs rewriting (the guard itself stays correct)", got.token)
	}
	if got.auth != "" {
		t.Errorf("Authorization at the redirect target = %q, want empty (Go strips it cross-host) — the doc comment's list of stripped headers is wrong", got.auth)
	}
}

func TestHeartbeat_RefusesCrossHostRedirectAndNeverForwardsToken(t *testing.T) {
	const connectionToken = "live-connection-token-0123456789abcdef"

	var elsewhere capturedRequest
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.record(r)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://elsewhere.example/heartbeat", http.StatusFound)
	}))
	defer origin.Close()

	// A caller-supplied client: the guard must be installed over it too,
	// not only over the nil/default one.
	caller := &http.Client{Transport: fakeDNSTransport(map[string]string{
		"origin.example":    hostAddr(t, origin.URL),
		"elsewhere.example": hostAddr(t, target.URL),
	})}
	c := NewBackendClient("http://origin.example", caller, "0.1.0-test")

	_, err := c.Heartbeat(context.Background(), "agent-1", connectionToken, Metrics{}, "", nil, nil)
	if err == nil {
		t.Fatal("Heartbeat() error = nil, want a refused-redirect error")
	}
	if !errors.Is(err, ErrRedirectRefused) {
		t.Errorf("Heartbeat() error = %v, want it to wrap ErrRedirectRefused", err)
	}
	// A redirect must never be mistaken for "token invalid": that would
	// send Run down the re-registration path over a routing problem.
	if errors.Is(err, ErrHeartbeatTokenInvalid) {
		t.Errorf("Heartbeat() error = %v, want it NOT to be ErrHeartbeatTokenInvalid", err)
	}
	if !strings.Contains(err.Error(), "elsewhere.example") {
		t.Errorf("Heartbeat() error = %v, want it to name the refused redirect target so an operator can see where it pointed", err)
	}
	if strings.Contains(err.Error(), connectionToken) {
		t.Errorf("Heartbeat() error contains the connection token: %v", err)
	}

	got := elsewhere.snapshot()
	if got.hits != 0 {
		t.Fatalf("redirect target received %d request(s), want 0 — the token must never leave for another host", got.hits)
	}
	if got.token != "" {
		t.Fatalf("redirect target saw X-K8s-Agent-Token = %q, want it never sent", got.token)
	}
	// caller.CheckRedirect must be untouched — NewBackendClient copies.
	if caller.CheckRedirect != nil {
		t.Errorf("NewBackendClient mutated the caller-supplied http.Client's CheckRedirect")
	}
}

func TestRegister_RefusesRedirectAndNeverReplaysBody(t *testing.T) {
	const registrationToken = "one-time-registration-token-abcdef"

	var elsewhere capturedRequest
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.record(r)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"data":{"agentId":"a","connectionToken":"t","clusterName":"c"}}`))
	}))
	defer target.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 307, not 302: 307 is the one that preserves method AND replays
		// the request body — i.e. the registration token — to the target.
		http.Redirect(w, r, "http://elsewhere.example/register", http.StatusTemporaryRedirect)
	}))
	defer origin.Close()

	c := NewBackendClient("http://origin.example", &http.Client{Transport: fakeDNSTransport(map[string]string{
		"origin.example":    hostAddr(t, origin.URL),
		"elsewhere.example": hostAddr(t, target.URL),
	})}, "0.1.0-test")

	result, err := c.Register(context.Background(), RegisterParams{
		RegistrationToken: registrationToken,
		ClusterName:       "my-cluster",
	})
	if err == nil {
		t.Fatalf("Register() error = nil (result %+v), want a refused-redirect error", result)
	}
	if !errors.Is(err, ErrRedirectRefused) {
		t.Errorf("Register() error = %v, want it to wrap ErrRedirectRefused", err)
	}

	got := elsewhere.snapshot()
	if got.hits != 0 {
		t.Fatalf("redirect target received %d request(s), want 0", got.hits)
	}
	if strings.Contains(got.body, registrationToken) {
		t.Fatalf("redirect target received the registration token in a replayed body: %q", got.body)
	}
}

func TestNewBackendClient_RefusesRedirectOnDefaultClientToo(t *testing.T) {
	// Same-host redirect, default (nil) http.Client — proves the guard is
	// installed on the constructor's own client, not only on a
	// caller-supplied one, and that even a same-host hop is refused rather
	// than followed.
	var followed capturedRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/moved") {
			followed.record(r)
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, "/moved", http.StatusMovedPermanently)
	}))
	defer srv.Close()

	c := NewBackendClient(srv.URL, nil, "0.1.0-test")
	_, err := c.Heartbeat(context.Background(), "agent-1", "tok", Metrics{}, "", nil, nil)
	if !errors.Is(err, ErrRedirectRefused) {
		t.Errorf("Heartbeat() error = %v, want ErrRedirectRefused", err)
	}
	if got := followed.snapshot(); got.hits != 0 {
		t.Errorf("redirect was followed (%d hit(s) on /moved), want it refused", got.hits)
	}
}

// --- Credentials must not survive into error text ----------------------

func TestHeartbeat_ErrorBodyRedactsReflectedToken(t *testing.T) {
	const connectionToken = "live-connection-token-fedcba9876543210"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A middlebox quoting the offending request header back into its
		// own error page. UNVERIFIED against any specific product — this is
		// the shape the redaction defends against, not a capture of a real
		// response. Today's sencai-backend does not reflect the token
		// (checked in internal/k8sagent/handler.go); the point is that
		// whether it does is not this client's decision to depend on.
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprintf(w, `{"error":"upstream rejected X-K8s-Agent-Token: %s"}`, r.Header.Get("X-K8s-Agent-Token"))
	}))
	defer srv.Close()

	c := NewBackendClient(srv.URL, nil, "0.1.0-test")
	_, err := c.Heartbeat(context.Background(), "agent-1", connectionToken, Metrics{}, "", nil, nil)
	if err == nil {
		t.Fatal("Heartbeat() error = nil, want an error for 502")
	}
	// Assert the redaction actually ran, not merely that the token happens
	// to be absent — otherwise a change that stopped including the body at
	// all would leave this test passing for the wrong reason.
	if !strings.Contains(err.Error(), "[redacted]") {
		t.Errorf("Heartbeat() error = %v, want the reflected token replaced by [redacted]", err)
	}
	if strings.Contains(err.Error(), connectionToken) {
		t.Errorf("Heartbeat() error leaks the connection token: %v", err)
	}
}

func TestRegister_ErrorBodyRedactsReflectedRegistrationToken(t *testing.T) {
	const registrationToken = "one-time-registration-token-0f0f0f"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, `{"error":"registrationToken %v is not valid"}`, body["registrationToken"])
	}))
	defer srv.Close()

	c := NewBackendClient(srv.URL, nil, "0.1.0-test")
	_, err := c.Register(context.Background(), RegisterParams{
		RegistrationToken: registrationToken,
		ClusterName:       "my-cluster",
	})
	var regErr *RegisterError
	if !errors.As(err, &regErr) {
		t.Fatalf("Register() error = %v (%T), want *RegisterError", err, err)
	}
	if !strings.Contains(regErr.Body, "[redacted]") {
		t.Errorf("RegisterError.Body = %q, want the reflected registration token replaced by [redacted]", regErr.Body)
	}
	if strings.Contains(regErr.Error(), registrationToken) {
		t.Errorf("RegisterError leaks the registration token: %v", regErr)
	}
}

func TestErrorText_NeverContainsBaseURLPassword(t *testing.T) {
	const password = "hunter2-must-never-be-logged"
	// Port 1 is never listening: the request fails at dial, which is the
	// path that formats the endpoint into the error string.
	base := "http://svc:" + password + "@127.0.0.1:1"

	client := &http.Client{Timeout: 5 * time.Second}
	c := NewBackendClient(base, client, "0.1.0-test")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	t.Run("register", func(t *testing.T) {
		_, err := c.Register(ctx, RegisterParams{RegistrationToken: "t", ClusterName: "c"})
		if err == nil {
			t.Fatal("Register() error = nil, want a dial failure")
		}
		if strings.Contains(err.Error(), password) {
			t.Errorf("Register() error leaks the SENCAI_API_URL password: %v", err)
		}
		// url.Redacted()'s marker — proves this package redacted the
		// endpoint it formats in, independently of net/http redacting its
		// own *url.Error message.
		if !strings.Contains(err.Error(), "svc:xxxxx@") {
			t.Errorf("Register() error = %v, want this package's own endpoint rendered redacted", err)
		}
	})

	t.Run("heartbeat", func(t *testing.T) {
		_, err := c.Heartbeat(ctx, "agent-1", "tok", Metrics{}, "", nil, nil)
		if err == nil {
			t.Fatal("Heartbeat() error = nil, want a dial failure")
		}
		if strings.Contains(err.Error(), password) {
			t.Errorf("Heartbeat() error leaks the SENCAI_API_URL password: %v", err)
		}
		if !strings.Contains(err.Error(), "svc:xxxxx@") {
			t.Errorf("Heartbeat() error = %v, want this package's own endpoint rendered redacted", err)
		}
	})
}

func TestSanitizeErrorBody(t *testing.T) {
	t.Run("empty secret is not spliced between characters", func(t *testing.T) {
		const body = "nothing to hide"
		if got := sanitizeErrorBody(body, ""); got != body {
			t.Errorf("sanitizeErrorBody(%q, \"\") = %q, want it unchanged", body, got)
		}
	})

	t.Run("truncates and stays valid UTF-8", func(t *testing.T) {
		// 3-byte runes chosen on purpose: maxErrorBodyBytes (512) is not a
		// multiple of 3, so the byte-boundary cut genuinely lands mid-rune
		// — with a 2-byte rune it would land cleanly and this assertion
		// would pass without ever exercising the repair.
		got := sanitizeErrorBody(strings.Repeat("€", 400))
		if !utf8.ValidString(got) {
			t.Errorf("sanitizeErrorBody() returned invalid UTF-8: %q", got)
		}
		if !strings.Contains(got, "(truncated)") {
			t.Errorf("sanitizeErrorBody() = %q, want it marked as truncated", got)
		}
		if len(got) > maxErrorBodyBytes+len("… (truncated)") {
			t.Errorf("sanitizeErrorBody() len = %d, want at most %d", len(got), maxErrorBodyBytes+len("… (truncated)"))
		}
	})

	t.Run("secret past the truncation point is still removed", func(t *testing.T) {
		const secret = "secret-value-xyz"
		got := sanitizeErrorBody(strings.Repeat("a", 400)+secret+strings.Repeat("b", 400), secret)
		if strings.Contains(got, secret) {
			t.Errorf("sanitizeErrorBody() = %q, want the secret removed", got)
		}
		if !strings.Contains(got, "[redacted]") {
			t.Errorf("sanitizeErrorBody() = %q, want a [redacted] marker (redaction must run before truncation)", got)
		}
	})
}

func TestHeartbeat_AgentIDIsPathEscaped(t *testing.T) {
	var capturedRequestURI string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedRequestURI = r.RequestURI
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := NewBackendClient(srv.URL, nil, "0.1.0-test")
	// documentIds are alnum-only in practice, but the client must not
	// assume that — a raw path-injection-shaped value must be encoded on
	// the wire, not split into an extra path segment. r.RequestURI is the
	// raw, un-decoded request target as sent by the client (net/http
	// decodes "%2F" back into "/" in r.URL.Path itself, which would make
	// an assertion against that field pass regardless of escaping).
	_, _ = c.Heartbeat(context.Background(), "a/b", "tok", Metrics{}, "", nil, nil)
	const wantEscaped = "/api/v1/k8s-agents/a%2Fb/heartbeat"
	if capturedRequestURI != wantEscaped {
		t.Errorf("request URI = %q, want %q (agentID %q must be percent-escaped)", capturedRequestURI, wantEscaped, "a/b")
	}
}

func TestHeartbeat_UsageSentOnlyWhenMeasured(t *testing.T) {
	var raw map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw = nil
		_ = json.NewDecoder(r.Body).Decode(&raw)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	c := NewBackendClient(srv.URL, nil, "0.1.0-test")

	if _, err := c.Heartbeat(context.Background(), "a", "tok", Metrics{}, "", nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, present := raw["usage"]; present {
		t.Errorf("usage present for an unmeasured heartbeat, want omitted")
	}

	m := Metrics{Usage: &Usage{CPUUsageMillicores: 1500, CPUAllocatableMillicores: 4000, MemUsageBytes: 2 << 30, MemAllocatableBytes: 8 << 30}}
	if _, err := c.Heartbeat(context.Background(), "a", "tok", m, "", nil, nil); err != nil {
		t.Fatal(err)
	}
	u, ok := raw["usage"].(map[string]any)
	if !ok {
		t.Fatalf("usage missing from body: %v", raw)
	}
	if u["cpuUsageMillicores"] != float64(1500) || u["cpuAllocatableMillicores"] != float64(4000) || u["memAllocatableBytes"] != float64(8<<30) {
		t.Errorf("unexpected usage body: %v", u)
	}
}
