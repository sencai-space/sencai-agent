package k8s

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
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
	// (see package doc comment / CLAUDE.md: "žádné auth hlavičky").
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
		{"500 internal error", http.StatusInternalServerError, false},
		{"503 unavailable", http.StatusServiceUnavailable, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(`{"error":"nope"}`))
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
			if regErr.Permanent() != tt.wantPermanent {
				t.Errorf("RegisterError.Permanent() = %v, want %v for status %d", regErr.Permanent(), tt.wantPermanent, tt.status)
			}
		})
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
	err := c.Heartbeat(context.Background(), "agent-doc-id", "the-connection-token", Metrics{NodeCount: &nodeCount}, "0.1.0-test")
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
	err := c.Heartbeat(context.Background(), "agent-doc-id", "tok", Metrics{PodCount: &podCount}, "")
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
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":"nope"}`))
			}))
			defer srv.Close()

			c := NewBackendClient(srv.URL, nil, "0.1.0-test")
			err := c.Heartbeat(context.Background(), "agent-doc-id", "stale-token", Metrics{}, "")
			if !errors.Is(err, ErrHeartbeatTokenInvalid) {
				t.Errorf("Heartbeat() error = %v, want ErrHeartbeatTokenInvalid for status %d", err, status)
			}
		})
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
			err := c.Heartbeat(context.Background(), "agent-doc-id", "tok", Metrics{}, "")
			if err == nil {
				t.Fatalf("Heartbeat() error = nil, want error for status %d", status)
			}
			if errors.Is(err, ErrHeartbeatTokenInvalid) {
				t.Errorf("Heartbeat() returned ErrHeartbeatTokenInvalid for status %d, want a generic error", status)
			}
		})
	}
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
	_ = c.Heartbeat(context.Background(), "a/b", "tok", Metrics{}, "")
	const wantEscaped = "/api/v1/k8s-agents/a%2Fb/heartbeat"
	if capturedRequestURI != wantEscaped {
		t.Errorf("request URI = %q, want %q (agentID %q must be percent-escaped)", capturedRequestURI, wantEscaped, "a/b")
	}
}
