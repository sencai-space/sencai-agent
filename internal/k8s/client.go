package k8s

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// maxResponseBodyBytes bounds how much of a response body this client
// will ever read into memory — mirrors cmd/enroll.go's own
// io.LimitReader(resp.Body, 1<<20) convention.
const maxResponseBodyBytes = 1 << 20

// defaultHTTPTimeout is deliberately shorter than the default 30s
// heartbeat interval so a single slow/hung request can't by itself eat
// the whole interval budget.
const defaultHTTPTimeout = 15 * time.Second

// BackendClient talks to sencai-backend's /api/v1/k8s-agents/* HTTP
// contract — see package doc comment for the exact, verified wire shapes.
// Unlike the host-fleet agent (cmd/enroll.go/internal/ws/client.go), this
// path is never mTLS — registration is gated by the registrationToken in
// the body, heartbeat by the per-record X-K8s-Agent-Token header; both
// travel over whatever TLS the operator's SENCAI_API_URL already
// terminates (normal HTTPS, verified against system CAs).
type BackendClient struct {
	baseURL    string
	httpClient *http.Client
	userAgent  string
}

// NewBackendClient builds a BackendClient. httpClient may be nil, in
// which case a default with defaultHTTPTimeout is used; tests pass their
// own client (or none, using the default) pointed at an httptest.Server.
func NewBackendClient(baseURL string, httpClient *http.Client, agentVersion string) *BackendClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}
	return &BackendClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: httpClient,
		userAgent:  "sencai-k8s-agent/" + agentVersion,
	}
}

// RegisterParams is exactly POST /k8s-agents/register's real body shape
// (sencai-backend/internal/k8sagent/types.go RegisterRequest).
// OrganisationID/Namespace/AgentVersion/KubernetesVersion are all
// genuinely optional server-side — the zero value (empty string) is
// omitted from the wire request entirely (omitempty), never sent as a
// literal empty string, matching what an operator who never set
// SENCAI_ORGANISATION_ID actually means ("not provided"), not "provided
// and empty".
type RegisterParams struct {
	RegistrationToken string
	ClusterName       string
	OrganisationID    string
	Namespace         string
	AgentVersion      string
	KubernetesVersion string
}

type registerRequestBody struct {
	RegistrationToken string `json:"registrationToken"`
	ClusterName       string `json:"clusterName"`
	OrganisationID    string `json:"organisationId,omitempty"`
	Namespace         string `json:"namespace,omitempty"`
	AgentVersion      string `json:"agentVersion,omitempty"`
	KubernetesVersion string `json:"kubernetesVersion,omitempty"`
}

// RegisterResult is register()'s real response shape (backend's
// RegisterResponse, unwrapped from its {"data":{...}} envelope).
// ConnectionToken must never be logged or written to disk — hold it only
// in memory for the process lifetime (see CLAUDE.md).
type RegisterResult struct {
	AgentID         string `json:"agentId"`
	ConnectionToken string `json:"connectionToken"`
	ClusterName     string `json:"clusterName"`
}

type registerResponseEnvelope struct {
	Data RegisterResult `json:"data"`
}

// RegisterError wraps a non-2xx response from /k8s-agents/register with
// its HTTP status, so callers (registerWithBackoff) can distinguish a
// permanent rejection from a transient one without string-matching error
// text.
type RegisterError struct {
	StatusCode int
	Body       string
}

func (e *RegisterError) Error() string {
	return fmt.Sprintf("register: backend returned %d: %s", e.StatusCode, e.Body)
}

// Permanent reports whether retrying this exact request could ever
// succeed. A 4xx here means the registration token/cluster name is
// rejected as-is (e.g. an invalid, expired, or already-consumed token —
// verifyRegistrationToken returns the same generic "Invalid or expired
// registration token" for every failure mode, existence-oracle-safe by
// design) — no amount of waiting fixes that without operator
// intervention, so callers should stop looping and fail loudly instead of
// retrying forever.
func (e *RegisterError) Permanent() bool {
	return e.StatusCode >= 400 && e.StatusCode < 500
}

// Register calls POST /api/v1/k8s-agents/register. Deliberately sets no
// auth header of any kind — the registration secret travels exclusively
// in the JSON body (registrationToken), per the real, verified contract
// (see package doc comment); this is not an oversight.
func (c *BackendClient) Register(ctx context.Context, p RegisterParams) (*RegisterResult, error) {
	body := registerRequestBody{
		RegistrationToken: p.RegistrationToken,
		ClusterName:       p.ClusterName,
		OrganisationID:    p.OrganisationID,
		Namespace:         p.Namespace,
		AgentVersion:      p.AgentVersion,
		KubernetesVersion: p.KubernetesVersion,
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal register request: %w", err)
	}

	endpoint := c.baseURL + "/api/v1/k8s-agents/register"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build register request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("register request to %s failed: %w", endpoint, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("read register response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &RegisterError{StatusCode: resp.StatusCode, Body: strings.TrimSpace(string(respBody))}
	}

	var env registerResponseEnvelope
	if err := json.Unmarshal(respBody, &env); err != nil {
		return nil, fmt.Errorf("parse register response: %w", err)
	}
	if env.Data.AgentID == "" || env.Data.ConnectionToken == "" {
		return nil, fmt.Errorf("register response missing agentId/connectionToken")
	}
	return &env.Data, nil
}

// ErrHeartbeatTokenInvalid is returned by Heartbeat when the backend no
// longer accepts the current connection token — the caller must stop
// heartbeating with this token and attempt Register again rather than
// keep resending the same rejected token forever.
//
// The real backend (sencai-backend/internal/k8sagent/handler.go
// HeartbeatHandler, verified directly, not assumed) deliberately
// collapses "no such agent" and "agent exists but the token doesn't
// match" into the SAME 404 response (an existence-oracle-safe design
// documented in that handler's own doc comment, and exercised exactly
// this way by sencai-e2e's FLT-17.spec.ts, whose "wrong connection token"
// case asserts a 404, not a 401/403). It does NOT return 401/403 for a
// revoked/mismatched token the way a more conventional bearer-auth API
// might — so this client treats 404 as the primary, real-world
// "re-register" signal, and additionally treats 401/403 the same way
// purely as defense-in-depth against a future backend change. Never
// busy-loop heartbeating with a token the server has already rejected
// once.
var ErrHeartbeatTokenInvalid = errors.New("k8s-agent: heartbeat rejected — connection token invalid or agent record not found")

type heartbeatRequestBody struct {
	NodeCount         *int32  `json:"nodeCount,omitempty"`
	PodCount          *int32  `json:"podCount,omitempty"`
	NamespaceCount    *int32  `json:"namespaceCount,omitempty"`
	AgentVersion      *string `json:"agentVersion,omitempty"`
	KubernetesVersion *string `json:"kubernetesVersion,omitempty"`
}

// Heartbeat calls POST /api/v1/k8s-agents/{agentID}/heartbeat with
// X-K8s-Agent-Token: connectionToken (never Authorization, never the
// registration token — see package doc comment). Only fields that were
// actually measured are sent: a nil count in m is omitted from the wire
// request entirely, never coerced to a literal 0 (see collector.go —
// "0 measured" and "failed to measure, omitted" must never be
// indistinguishable on the wire).
func (c *BackendClient) Heartbeat(ctx context.Context, agentID, connectionToken string, m Metrics, agentVersion string) error {
	body := heartbeatRequestBody{
		NodeCount:      m.NodeCount,
		PodCount:       m.PodCount,
		NamespaceCount: m.NamespaceCount,
	}
	if agentVersion != "" {
		body.AgentVersion = &agentVersion
	}
	if m.KubernetesVersion != "" {
		body.KubernetesVersion = &m.KubernetesVersion
	}

	payload, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal heartbeat request: %w", err)
	}

	endpoint := c.baseURL + "/api/v1/k8s-agents/" + url.PathEscape(agentID) + "/heartbeat"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build heartbeat request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-K8s-Agent-Token", connectionToken)
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("heartbeat request to %s failed: %w", endpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		// Drain the body so the connection can be reused, but the exact
		// content is irrelevant — ErrHeartbeatTokenInvalid is the whole
		// signal a caller needs.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBodyBytes))
		return ErrHeartbeatTokenInvalid
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
		return fmt.Errorf("heartbeat failed: backend returned %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}
