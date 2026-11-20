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
	"sync/atomic"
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

// maxErrorBodyBytes bounds how much of a server-supplied error body is
// carried into an error string. Distinct from maxResponseBodyBytes above,
// which bounds what is read off the wire at all: this bounds what ends up
// in a pod log, once per failed request, forever. A backend (or an
// intermediary) answering a heartbeat with a 1 MiB HTML error page every
// 30s would otherwise write ~2.8 GiB/day of attacker-or-misconfiguration
// -controlled text into this cluster's logs.
const maxErrorBodyBytes = 512

// ErrRedirectRefused is what this package's HTTP client returns (wrapped
// by net/http in a *url.Error) instead of following a redirect. Both
// Register and Heartbeat surface it wrapped; use errors.Is to detect it.
//
// Refusing redirects here is a security property, not a convenience
// choice. net/http strips only Authorization, WWW-Authenticate, Cookie
// and Cookie2 when a redirect crosses to a different host — every OTHER
// header is replayed verbatim, and this client's whole authentication
// story is a CUSTOM header (X-K8s-Agent-Token, see Heartbeat). A 307/308
// additionally replays the request BODY, which on the register call is
// the registrationToken. So a backend, a proxy, or a
// hijacked/misconfigured DNS record answering 30x would hand this
// cluster's live credentials to whatever host the Location names, and the
// 2xx at the end of the redirect chain would make the whole thing look
// like a healthy heartbeat.
//
// This is not a hypothetical shape: dns.hetzner.com answers requests with
// a 301 to a different host (observed 2026-08-08).
// TestGoRedirectHeaderStrippingPremise asserts the stdlib behaviour this
// paragraph depends on, rather than trusting this comment to stay true
// across Go releases.
var ErrRedirectRefused = errors.New("k8s-agent: refusing to follow HTTP redirect (would replay the agent token / registration token to the redirect target)")

// refuseRedirect is installed as CheckRedirect on every client this
// package uses — see ErrRedirectRefused. The returned error names the
// hop's target so an operator who redirected on purpose (a moved API URL)
// can see exactly where it pointed; Redacted() keeps any userinfo
// password in that URL out of the log.
func refuseRedirect(req *http.Request, _ []*http.Request) error {
	return fmt.Errorf("%w: %s", ErrRedirectRefused, req.URL.Redacted())
}

// redactedEndpoint renders a URL for inclusion in an error string that
// WILL be logged (agent.go logs every failed register/heartbeat, and
// health.go serves the last heartbeat error in /readyz's body). Callers
// must keep using the un-redacted URL to build the actual request.
//
// net/http's own *url.Error already strips the password from ITS message
// where it can — this keeps the endpoint that this package formats in
// alongside it from putting the password back. See redact.go for why the
// underlying redactURL is fail-closed rather than "parse it and check
// u.User", which this function used to be and which two different shapes
// of malformed SENCAI_API_URL walked straight through.
func redactedEndpoint(rawURL string) string {
	return redactURL(rawURL)
}

// sanitizeErrorBody prepares a server-supplied response body for an error
// string that will be logged verbatim.
//
// secrets are stripped FIRST (before truncation, so a token past the
// truncation point is still removed rather than merely hidden): nothing
// this client sends may come back out of a server — or out of a proxy/WAF
// that echoes the offending request header into its own error page — and
// land in a pod log. Today's sencai-backend does not echo either token
// back (checked in internal/k8sagent/handler.go, not assumed: its error
// bodies are problem+json carrying DB driver messages, which name columns,
// not values) — but "the server never reflects our credentials" is the
// server's property to change at any time, not an invariant a credential
// holder can lean on.
func sanitizeErrorBody(body string, secrets ...string) string {
	for _, s := range secrets {
		if s == "" {
			// ReplaceAll with an empty old string splices the marker
			// between every single character — never do that.
			continue
		}
		// No minimum-length guard on purpose: over-redacting a short
		// coincidental substring is cosmetic, under-redacting a live
		// credential is not.
		body = strings.ReplaceAll(body, s, "[redacted]")
	}
	body = strings.TrimSpace(body)
	if len(body) > maxErrorBodyBytes {
		// ToValidUTF8 drops the partial rune a byte-boundary cut can leave
		// behind, so the log line stays valid UTF-8.
		body = strings.ToValidUTF8(body[:maxErrorBodyBytes], "") + "… (truncated)"
	}
	return body
}

// BackendClient talks to sencai-backend's /api/v1/k8s-agents/* HTTP
// contract — see package doc comment for the exact, verified wire shapes.
// Unlike the host-fleet agent (cmd/enroll.go/internal/ws/client.go), this
// path is never mTLS — registration is gated by the registrationToken in
// the body, heartbeat by the per-record X-K8s-Agent-Token header; both
// travel over whatever TLS the operator's SENCAI_API_URL already
// terminates (normal HTTPS, verified against system CAs), and never one
// hop further than that: this client refuses redirects outright, because
// net/http would replay both of those credentials to the redirect target
// (see ErrRedirectRefused).
type BackendClient struct {
	baseURL    string
	httpClient *http.Client
	userAgent  string
	// traffic is the traffic-switching capability report of the next heartbeats (SetTrafficReport); nil omits it.
	traffic atomic.Pointer[TrafficReport]
}

// SetTrafficReport sets the capability report that every following heartbeat carries as "trafficSwitch"; nil stops sending it.
func (c *BackendClient) SetTrafficReport(r *TrafficReport) { c.traffic.Store(r) }

// NewBackendClient builds a BackendClient. httpClient may be nil, in
// which case a default with defaultHTTPTimeout is used; tests pass their
// own client (or none, using the default) pointed at an httptest.Server.
//
// Redirect refusal (refuseRedirect/ErrRedirectRefused) is installed
// unconditionally, including over a caller-supplied client: it protects
// this package's credentials, so it is not the caller's to opt out of. The
// client is shallow-copied first so a caller-owned *http.Client is never
// mutated behind its back — the Transport pointer is shared deliberately,
// keeping the caller's connection pool and any test instrumentation.
func NewBackendClient(baseURL string, httpClient *http.Client, agentVersion string) *BackendClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}
	guarded := *httpClient
	guarded.CheckRedirect = refuseRedirect
	return &BackendClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: &guarded,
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
	// Foreign is true when the response did not come from sencai-backend
	// (an ingress, the frontend proxy or another proxy answering for it, see transient.go). Such a
	// response says nothing about the registration token, whatever its
	// status is.
	Foreign bool
	// ContentType is the response's, kept for the log line of a Foreign one.
	ContentType string
}

func (e *RegisterError) Error() string {
	if e.Foreign {
		return (&NotFromBackendError{Op: "register", StatusCode: e.StatusCode, ContentType: e.ContentType, Body: shortBody(e.Body)}).Error()
	}
	return fmt.Sprintf("register: backend returned %d: %s", e.StatusCode, e.Body)
}

// Is makes a Foreign rejection match ErrNotFromBackend.
func (e *RegisterError) Is(target error) bool { return e.Foreign && target == ErrNotFromBackend }

// Permanent reports whether retrying this exact request could ever
// succeed. A 4xx from sencai-backend means the registration token/cluster
// name is rejected as-is (e.g. an invalid, expired, or already-consumed
// token — verifyRegistrationToken returns the same generic "Invalid or
// expired registration token" for every failure mode, existence-oracle-safe
// by design) — no amount of waiting fixes that without operator
// intervention, so callers should stop looping and fail loudly instead of
// retrying forever.
//
// Only sencai-backend can say that. A 4xx that is not recognisably its
// (Foreign — the frontend's CSRF guard answering "Cross-origin request
// rejected (no Origin)" for a route the ingress does not send to the backend
// yet, the ingress's own 404) is a statement about the network path at that
// moment, and 408/429 are by definition "later". Treating those as permanent
// is what used to kill the pod on every cold start of the platform.
func (e *RegisterError) Permanent() bool {
	if e.Foreign {
		return false
	}
	switch e.StatusCode {
	case http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests:
		return false
	}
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
		// redactURLError, not the bare err: this is url.Parse's own
		// *url.Error, and its URL field is the raw endpoint — password and
		// all. registerWithBackoff logs whatever comes back from here.
		return nil, fmt.Errorf("build register request: %w", redactURLError(err))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("register request to %s failed: %w", redactedEndpoint(endpoint), redactURLError(err))
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("read register response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// registerWithBackoff logs this error verbatim on every retry —
		// see sanitizeErrorBody. The registration token is the only secret
		// this call sends, so it is the only one that can be reflected back.
		return nil, &RegisterError{
			StatusCode:  resp.StatusCode,
			Body:        sanitizeErrorBody(string(respBody), p.RegistrationToken),
			Foreign:     !isBackendResponse(resp.Header.Get("Content-Type"), respBody, resp.StatusCode),
			ContentType: resp.Header.Get("Content-Type"),
		}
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
//
// Only an answer that is recognisably sencai-backend's counts (RFC 7807
// problem+json, see isBackendResponse). The same 404/401/403 from the
// ingress or the frontend while the API route is not up yet (HTML page,
// the frontend's CSRF 403) is ErrNotFromBackend instead: transient, the
// identity is kept.
var ErrHeartbeatTokenInvalid = errors.New("k8s-agent: heartbeat rejected — connection token invalid or agent record not found")

type heartbeatUsageBody struct {
	CPUUsageMillicores       int64 `json:"cpuUsageMillicores"`
	CPUAllocatableMillicores int64 `json:"cpuAllocatableMillicores"`
	MemUsageBytes            int64 `json:"memUsageBytes"`
	MemAllocatableBytes      int64 `json:"memAllocatableBytes"`
}

type heartbeatRequestBody struct {
	NodeCount         *int32  `json:"nodeCount,omitempty"`
	PodCount          *int32  `json:"podCount,omitempty"`
	NamespaceCount    *int32  `json:"namespaceCount,omitempty"`
	AgentVersion      *string `json:"agentVersion,omitempty"`
	KubernetesVersion *string `json:"kubernetesVersion,omitempty"`
	// Usage is the cluster-wide utilisation (usage.go); omitted when it was not
	// measured. An older backend decodes the heartbeat leniently and ignores it.
	Usage *heartbeatUsageBody `json:"usage,omitempty"`
	// SecretInjection is the capability report (capability.go). Run always
	// sends it; an agent that omits it is "not supported" to the backend,
	// which is exactly how older agents are told apart. An older backend
	// decodes the heartbeat leniently and ignores the field.
	SecretInjection *SecretInjectionReport `json:"secretInjection,omitempty"`
	// Inventory is the cluster-inventory capability report (inventory.go). An agent that knows the feature always sends
	// it, also when the feature is off; an older backend decodes the heartbeat leniently and ignores the field.
	Inventory *InventoryReport `json:"inventory,omitempty"`
	// TrafficSwitch is the traffic-switching capability report (traffic.go). An agent that knows the feature sends it
	// also when it is off; an older backend decodes the heartbeat leniently and ignores the field.
	TrafficSwitch *TrafficReport `json:"trafficSwitch,omitempty"`
}

// Heartbeat calls POST /api/v1/k8s-agents/{agentID}/heartbeat with
// X-K8s-Agent-Token: connectionToken (never Authorization, never the
// registration token — see package doc comment). Only fields that were
// actually measured are sent: a nil count in m is omitted from the wire
// request entirely, never coerced to a literal 0 (see collector.go —
// "0 measured" and "failed to measure, omitted" must never be
// indistinguishable on the wire).
//
// Returns any commands the backend wants this cluster to run (2026-09-11).
// The heartbeat response is the command channel — the agent lives inside a
// customer's cluster, so there is no inbound path to push to; see
// commands.go and sencai-backend's internal/k8sagent/schema_commands.sql.
//
// A malformed or unreadable command list is NOT an error: the heartbeat's
// own job (report liveness) already succeeded by the time the body is read,
// and failing it would mark a healthy cluster unreachable over a payload
// problem. Commands are dropped for this tick and the next tick retries,
// because the backend re-offers anything it never got a result for.
//
// secretInjection is the Secret Injection capability report; nil omits the
// field (which the backend reads as "this agent does not support it").
// inventory is the cluster-inventory capability report, with the same rule.
func (c *BackendClient) Heartbeat(ctx context.Context, agentID, connectionToken string, m Metrics, agentVersion string, secretInjection *SecretInjectionReport, inventory *InventoryReport) ([]AgentCommand, error) {
	body := heartbeatRequestBody{
		NodeCount:       m.NodeCount,
		PodCount:        m.PodCount,
		NamespaceCount:  m.NamespaceCount,
		SecretInjection: secretInjection,
		Inventory:       inventory,
		TrafficSwitch:   c.traffic.Load(),
	}
	if m.Usage != nil {
		body.Usage = &heartbeatUsageBody{
			CPUUsageMillicores: m.Usage.CPUUsageMillicores, CPUAllocatableMillicores: m.Usage.CPUAllocatableMillicores,
			MemUsageBytes: m.Usage.MemUsageBytes, MemAllocatableBytes: m.Usage.MemAllocatableBytes,
		}
	}
	if agentVersion != "" {
		body.AgentVersion = &agentVersion
	}
	if m.KubernetesVersion != "" {
		body.KubernetesVersion = &m.KubernetesVersion
	}

	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal heartbeat request: %w", err)
	}

	endpoint := c.baseURL + "/api/v1/k8s-agents/" + url.PathEscape(agentID) + "/heartbeat"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		// See Register's twin of this branch — url.Parse's *url.Error
		// carries the raw endpoint, and agent.go logs this every tick.
		return nil, fmt.Errorf("build heartbeat request: %w", redactURLError(err))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-K8s-Agent-Token", connectionToken)
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("heartbeat request to %s failed: %w", redactedEndpoint(endpoint), redactURLError(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		// The body is read only to decide WHO answered. 404/401/403 is
		// "the backend no longer knows this token" only when sencai-backend
		// says it; the same status from the ingress or the frontend (HTML
		// page, CSRF 403, Traefik's text 404 while the API route is not up
		// yet) is a transient routing problem, and treating it as a dead
		// token made the agent discard a good identity and re-register
		// against a backend that was not there.
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
		if !isBackendResponse(resp.Header.Get("Content-Type"), respBody, resp.StatusCode) {
			return nil, &NotFromBackendError{
				Op:          "heartbeat",
				StatusCode:  resp.StatusCode,
				ContentType: resp.Header.Get("Content-Type"),
				Body:        shortBody(sanitizeErrorBody(string(respBody), connectionToken)),
			}
		}
		return nil, ErrHeartbeatTokenInvalid
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && looksLikeHTML(resp.Header.Get("Content-Type")) {
		// A web page is never a heartbeat acknowledgement. Without this a
		// catch-all route answering 200 would mark the agent ready.
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
		return nil, &NotFromBackendError{
			Op:          "heartbeat",
			StatusCode:  resp.StatusCode,
			ContentType: resp.Header.Get("Content-Type"),
			Body:        shortBody(sanitizeErrorBody(string(respBody), connectionToken)),
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
		// agent.go's default branch logs this error verbatim on every
		// failed tick — a body echoing back the X-K8s-Agent-Token it just
		// received (an error page from a proxy/WAF that quotes the
		// offending header, say) would otherwise write this cluster's live
		// credential into the pod log. See sanitizeErrorBody.
		return nil, fmt.Errorf("heartbeat failed: backend returned %d: %s", resp.StatusCode, sanitizeErrorBody(string(respBody), connectionToken))
	}

	// Read-and-decode is best-effort by design — see this function's doc
	// comment. The body is length-limited like every other response this
	// client reads: a compromised or misbehaving backend must not be able to
	// make the agent allocate without bound.
	respBody, rerr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if rerr != nil || len(respBody) == 0 {
		return nil, nil
	}
	var decoded heartbeatResponseBody
	if jerr := json.Unmarshal(respBody, &decoded); jerr != nil {
		return nil, nil
	}
	return decoded.Data.Commands, nil
}

// AgentCommand is one instruction handed down on a heartbeat response.
//
// Payload stays raw here: this type is the transport, and each handler knows
// its own shape. Decoding centrally would mean this struct grows a field per
// command type and every new command becomes a change to the transport.
type AgentCommand struct {
	ID      string          `json:"id"`
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload,omitempty"`
	// Signed is the signed_command frame of a command that is accepted only in a signed envelope (k8s_traffic.*). The unsigned
	// Payload is never used for those: the arguments come from the verified envelope.
	Signed json.RawMessage `json:"signed,omitempty"`
}

type heartbeatResponseBody struct {
	Data struct {
		Status   string         `json:"status"`
		Commands []AgentCommand `json:"commands"`
	} `json:"data"`
}

// ReportCommandResult tells the backend how a command ended.
//
// Never returns ErrHeartbeatTokenInvalid-style sentinels: a failure to report
// is not a reason to re-register. The backend re-offers any command it never
// got a result for, so a lost report costs one redelivery, which is exactly
// what the at-least-once contract already requires handlers to tolerate.
func (c *BackendClient) ReportCommandResult(ctx context.Context, agentID, connectionToken, commandID, status, message string) error {
	payload, err := json.Marshal(map[string]string{"status": status, "message": message})
	if err != nil {
		return fmt.Errorf("marshal command result: %w", err)
	}

	endpoint := c.baseURL + "/api/v1/k8s-agents/" + url.PathEscape(agentID) +
		"/commands/" + url.PathEscape(commandID) + "/result"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build command-result request: %w", redactURLError(err))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-K8s-Agent-Token", connectionToken)
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("command-result request to %s failed: %w", redactedEndpoint(endpoint), redactURLError(err))
	}
	defer resp.Body.Close()

	// 409 means the backend already settled this command — the normal
	// outcome of an at-least-once redelivery arriving after the first report
	// landed. Treating it as success is not leniency: retrying would be
	// pointless and logging it as a failure would train an operator to
	// ignore real ones.
	if resp.StatusCode == http.StatusConflict {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBodyBytes))
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
		return fmt.Errorf("command result rejected: backend returned %d: %s",
			resp.StatusCode, sanitizeErrorBody(string(respBody), connectionToken))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBodyBytes))
	return nil
}
