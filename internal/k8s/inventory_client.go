package k8s

// begin / chunk / commit calls against POST /api/v1/k8s-agents/{agentId}/inventory and the classification of every
// answer (cluster-inventory contract §4.6.1, §4.6.2 and the reaction table of §4.7).
//
// The same rules as client.go apply: redirects are refused (the token is a custom header that net/http would replay),
// error bodies are sanitised before they are carried anywhere, and only an answer that is recognisably sencai-backend's
// (isBackendResponse) may say something about the token or the feature. The inventory client has its own http.Client
// with a 45 s timeout (a multi-second upload must not share the heartbeat client's 15 s).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Tunables, package vars so tests can shorten them.
var (
	inventoryHTTPTimeout = 45 * time.Second
	// inventoryRetryDelays are the waits before the 1st, 2nd and 3rd retry of a request that failed with a 5xx, a
	// network error or a timeout (each jittered +-25%).
	inventoryRetryDelays = []time.Duration{1 * time.Second, 3 * time.Second, 9 * time.Second}
	// maxRetryAfter caps a 429 Retry-After.
	maxRetryAfter = 15 * time.Minute
)

// invErrKind is how the runner reacts to a failed request (the table of §4.7).
type invErrKind int

const (
	invErrServer       invErrKind = iota // 5xx from the backend, network error, timeout: retried, then the cycle is aborted
	invErrTokenSuspect                   // 404 from sencai-backend: the token may be dead
	invErrForeign                        // not sencai-backend's answer (HTML, Traefik, 404/405 route not up): transient
	invErrDisabled                       // 501 inventory_disabled: backend feature off
	invErrUnsupported                    // 400 unsupported_protocol
	invErrRateLimited                    // 429
	invErrConflict                       // 409 inventory_busy / snapshot_superseded
	invErrSchema                         // 503 schema_unavailable
	invErrClient                         // 413 / 422 / other 4xx
	invErrBadResponse                    // 2xx that does not decode
)

// invReqError is a failed inventory request. Its text carries a status and a problem title, never the token.
type invReqError struct {
	Kind       invErrKind
	Status     int
	Code       string // the problem document's `code` extension member
	Title      string // sanitised problem title
	RetryAfter time.Duration
	Err        error
}

func (e *invReqError) Error() string {
	switch {
	case e.Err != nil && e.Status == 0:
		return "inventory request failed: " + e.Err.Error()
	case e.Title != "":
		return fmt.Sprintf("inventory request refused: HTTP %d %s", e.Status, e.Title)
	}
	return fmt.Sprintf("inventory request failed: HTTP %d", e.Status)
}

func (e *invReqError) Unwrap() error { return e.Err }

// retryable reports whether the request itself is worth repeating right away.
func (e *invReqError) retryable() bool { return e.Kind == invErrServer }

// shortCode is the <= 100 character code carried in the heartbeat report's last.error.
func (e *invReqError) shortCode() string {
	switch e.Kind {
	case invErrServer:
		if e.Status != 0 {
			return "backend_" + strconv.Itoa(e.Status)
		}
		if e.Err != nil && errors.Is(e.Err, context.DeadlineExceeded) {
			return "timeout"
		}
		return "network"
	case invErrTokenSuspect:
		return "backend_404"
	case invErrForeign:
		return "foreign_response"
	case invErrDisabled:
		return "backend_disabled"
	case invErrUnsupported:
		return "unsupported_protocol"
	case invErrRateLimited:
		return "rate_limited"
	case invErrConflict:
		if e.Code == "snapshot_superseded" {
			return "snapshot_superseded"
		}
		return "inventory_busy"
	case invErrSchema:
		return "schema_unavailable"
	case invErrBadResponse:
		return "bad_response"
	}
	return "rejected_" + strconv.Itoa(e.Status)
}

// invResponse is the decoded {"data":{...}} of a successful answer.
type invResponse struct {
	Action   string
	Chunks   int
	Accepted int
	Rejected int
	Sections map[string]string
	Removed  map[string]int
}

type invResponseEnvelope struct {
	Data struct {
		Action   string            `json:"action"`
		Chunks   int               `json:"chunks"`
		Accepted int               `json:"accepted"`
		Rejected int               `json:"rejected"`
		Sections map[string]string `json:"sections"`
		Removed  map[string]int    `json:"removed"`
	} `json:"data"`
}

// invClient posts the three phases.
type invClient struct {
	baseURL    string
	httpClient *http.Client
	userAgent  string
}

func newInvClient(baseURL, agentVersion string) *invClient {
	return &invClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{Timeout: inventoryHTTPTimeout, CheckRedirect: refuseRedirect},
		userAgent:  "sencai-k8s-agent/" + agentVersion,
	}
}

// post sends one request body once, with no retry.
func (c *invClient) post(ctx context.Context, agentID, token string, body []byte) (*invResponse, error) {
	endpoint := c.baseURL + "/api/v1/k8s-agents/" + url.PathEscape(agentID) + "/inventory"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, &invReqError{Kind: invErrClient, Err: fmt.Errorf("build request: %w", redactURLError(err))}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-K8s-Agent-Token", token)
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, &invReqError{Kind: invErrServer, Err: fmt.Errorf("request to %s: %w", redactedEndpoint(endpoint), redactURLError(err))}
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	return classifyInventoryResponse(resp, respBody, token)
}

// postWithRetry sends a request, repeating it up to len(inventoryRetryDelays) times when it failed with a 5xx, a
// network error or a timeout. Chunks and commit are idempotent on the backend, so a repeat after a lost reply is safe.
// credentials are read for EVERY attempt so a rotated token is used at once.
func (c *invClient) postWithRetry(ctx context.Context, creds func() (id, token string, ok bool), body []byte) (*invResponse, error) {
	var lastErr error
	for attempt := 0; ; attempt++ {
		id, token, ok := creds()
		if !ok {
			return nil, &invReqError{Kind: invErrTokenSuspect, Err: errors.New("no credentials")}
		}
		resp, err := c.post(ctx, id, token, body)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		var ie *invReqError
		if !errors.As(err, &ie) || !ie.retryable() || attempt >= len(inventoryRetryDelays) {
			return nil, lastErr
		}
		select {
		case <-ctx.Done():
			return nil, &invReqError{Kind: invErrServer, Err: ctx.Err()}
		case <-time.After(jittered(inventoryRetryDelays[attempt])):
		}
	}
}

// classifyInventoryResponse maps an HTTP answer to a decoded response or a classified *invReqError.
func classifyInventoryResponse(resp *http.Response, body []byte, token string) (*invResponse, error) {
	status := resp.StatusCode
	ct := resp.Header.Get("Content-Type")

	if status >= 200 && status < 300 {
		if looksLikeHTML(ct) {
			// A web page is never an inventory acknowledgement (an SPA fallback answering 200).
			return nil, &invReqError{Kind: invErrForeign, Status: status}
		}
		var env invResponseEnvelope
		if err := json.Unmarshal(body, &env); err != nil {
			return nil, &invReqError{Kind: invErrBadResponse, Status: status}
		}
		return &invResponse{
			Action: env.Data.Action, Chunks: env.Data.Chunks, Accepted: env.Data.Accepted, Rejected: env.Data.Rejected,
			Sections: env.Data.Sections, Removed: env.Data.Removed,
		}, nil
	}

	// Only sencai-backend can say anything about the token or the feature. Anything else is the network path.
	if !isBackendResponse(ct, body, status) {
		return nil, &invReqError{Kind: invErrForeign, Status: status}
	}
	var prob struct {
		Code  string `json:"code"`
		Title string `json:"title"`
	}
	_ = json.Unmarshal(body, &prob)
	ie := &invReqError{
		Status: status, Code: prob.Code,
		Title:      shortBody(sanitizeErrorBody(prob.Title, token)),
		RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
	}
	switch {
	case status == http.StatusNotFound:
		ie.Kind = invErrTokenSuspect
	case status == http.StatusMethodNotAllowed:
		ie.Kind = invErrForeign
	case status == http.StatusNotImplemented && prob.Code == "inventory_disabled":
		ie.Kind = invErrDisabled
	case status == http.StatusBadRequest && prob.Code == "unsupported_protocol":
		ie.Kind = invErrUnsupported
	case status == http.StatusTooManyRequests:
		ie.Kind = invErrRateLimited
	case status == http.StatusConflict:
		ie.Kind = invErrConflict
	case status == http.StatusServiceUnavailable && prob.Code == "schema_unavailable":
		ie.Kind = invErrSchema
	case status >= 500:
		ie.Kind = invErrServer
	default:
		ie.Kind = invErrClient // 400 (other), 413, 422, other 4xx, 501 without the disabled code
	}
	return nil, ie
}

// parseRetryAfter reads a Retry-After header in seconds; anything else is zero.
func parseRetryAfter(v string) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return 0
	}
	d := time.Duration(n) * time.Second
	if d > maxRetryAfter {
		d = maxRetryAfter
	}
	return d
}
