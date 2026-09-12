package k8s

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// Fetching the value for one k8s_secret.apply command.
//
// The command payload never carries the value — only identifiers and the
// pinned value version. The agent asks for the value at the moment it is
// about to write the Secret, with a key pair generated for that command
// alone (see seal.go), on the same X-K8s-Agent-Token credential the
// heartbeat uses:
//
//	POST {API}/api/v1/k8s-agents/{agentId}/commands/{commandId}/secret-material
//	X-K8s-Agent-Token: <connectionToken>
//	{"recipient_public_key":"<base64url, 32 bytes>"}
//	→ 200 {"data":{"alg","epk","nonce","ct","value_version"}}
//
// The backend releases material at most once per dispatch of a command, and
// only while that command is the current one for its injection. A 4xx is
// therefore an answer ("not for you, not now"), not a fault — it maps to
// material_refused, while everything else (5xx, network, an undecodable or
// unauthenticated response) maps to material_error.

// errInsecureMaterialTransport is returned, before any request is made,
// when SENCAI_API_URL is plain http:// to a host outside the cluster, or
// when a plain http:// request would be sent through an HTTP proxy. The
// heartbeat may run over such a URL (that is the operator's call); secret
// values may not.
var errInsecureMaterialTransport = errors.New("refusing to fetch secret material over plain http://")

// errMaterialHostNotInCluster and errMaterialViaProxy are the two reasons,
// both wrapping errInsecureMaterialTransport.
var (
	errMaterialHostNotInCluster = fmt.Errorf("%w to a host outside the cluster", errInsecureMaterialTransport)
	errMaterialViaProxy         = fmt.Errorf("%w through an HTTP proxy: the proxy would receive the request, the connection token "+
		"and the sealed response in plaintext; exclude the backend's host from the proxy (NO_PROXY=.svc,.svc.cluster.local,.cluster.local) "+
		"or use https://", errInsecureMaterialTransport)
)

// materialError is a non-2xx answer from the material route.
type materialError struct {
	StatusCode int
	Detail     string
}

func (e *materialError) Error() string {
	if e.Detail == "" {
		return fmt.Sprintf("secret-material request rejected: backend returned %d", e.StatusCode)
	}
	return fmt.Sprintf("secret-material request rejected: backend returned %d: %s", e.StatusCode, e.Detail)
}

// refused reports whether the backend answered with a deliberate 4xx.
func (e *materialError) refused() bool {
	return e.StatusCode >= 400 && e.StatusCode < 500
}

// sealedMaterial is the response body's data object. Nothing in it is
// secret on its own: without the recipient private key (which never
// leaves the handler) the ciphertext is inert.
type sealedMaterial struct {
	Alg          string `json:"alg"`
	EPK          string `json:"epk"`
	Nonce        string `json:"nonce"`
	CT           string `json:"ct"`
	ValueVersion uint64 `json:"value_version"`
}

type materialResponseEnvelope struct {
	Data sealedMaterial `json:"data"`
}

// materialTransportAllowed decides, from the URL alone, whether baseURL may
// carry secret material. https:// always may. Plain http:// may only to a
// loopback address, "localhost", or a Kubernetes Service name (*.svc,
// *.svc.cluster.local). Anything else — including an unparseable URL —
// is refused.
//
// For plain http:// that is a strong hint the traffic stays on the machine
// or inside the cluster network, not a proof. Two things can still route a
// *.svc name elsewhere: an HTTP proxy the transport would use
// (HTTP_PROXY without a NO_PROXY entry for the host), and a Service that
// forwards out of the cluster (type ExternalName, or a selector-less
// Service with hand-written endpoints). The proxy case is checked per
// request in FetchSecretMaterial; the Service's own definition is the
// operator's to control and cannot be seen from here.
func materialTransportAllowed(baseURL string) bool {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return true
	case "http":
	default:
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return strings.HasSuffix(host, ".svc") || strings.HasSuffix(host, ".svc.cluster.local")
}

// FetchSecretMaterial asks the backend for the sealed value of one apply
// command. recipientPub is the public half of the key pair the caller
// generated for this command (32 raw bytes).
//
// Errors never contain the connection token (sanitizeErrorBody) and never
// contain the value (the agent has not decrypted anything yet, and the
// response body is only ever read on error, where it holds no material).
func (c *BackendClient) FetchSecretMaterial(ctx context.Context, agentID, connectionToken, commandID string, recipientPub []byte) (*sealedMaterial, error) {
	if !materialTransportAllowed(c.baseURL) {
		return nil, errMaterialHostNotInCluster
	}
	if len(recipientPub) != x25519KeyLen {
		return nil, fmt.Errorf("recipient public key is %d bytes, want %d", len(recipientPub), x25519KeyLen)
	}

	payload, err := json.Marshal(map[string]string{
		"recipient_public_key": base64.RawURLEncoding.EncodeToString(recipientPub),
	})
	if err != nil {
		return nil, fmt.Errorf("marshal secret-material request: %w", err)
	}

	endpoint := c.baseURL + "/api/v1/k8s-agents/" + url.PathEscape(agentID) +
		"/commands/" + url.PathEscape(commandID) + "/secret-material"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build secret-material request: %w", redactURLError(err))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("X-K8s-Agent-Token", connectionToken)
	req.Header.Set("User-Agent", c.userAgent)

	// Plain http:// is allowed above only because the host looks
	// cluster-internal. A proxy would break that premise completely: it
	// receives the absolute URL, the connection token and the sealed
	// response in plaintext, and it sits exactly where an active
	// intermediary can swap the recipient key and re-seal (see seal.go).
	// Decided before a single byte is sent.
	if strings.EqualFold(req.URL.Scheme, "http") && c.plainHTTPWouldBeProxied(req) {
		return nil, errMaterialViaProxy
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("secret-material request to %s failed: %w", redactedEndpoint(endpoint), redactURLError(err))
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("read secret-material response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &materialError{StatusCode: resp.StatusCode, Detail: sanitizeErrorBody(string(body), connectionToken)}
	}

	var env materialResponseEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		// The json error names a position and a character class, never
		// a chunk of the body.
		return nil, fmt.Errorf("parse secret-material response: %w", err)
	}
	if env.Data.Alg == "" || env.Data.EPK == "" || env.Data.Nonce == "" || env.Data.CT == "" {
		return nil, errors.New("secret-material response is missing alg/epk/nonce/ct")
	}
	return &env.Data, nil
}

// plainHTTPWouldBeProxied reports whether c would send req through an HTTP
// proxy, or whether that cannot be ruled out. The production client has no
// Transport of its own, so http.DefaultTransport and its
// ProxyFromEnvironment apply: HTTP_PROXY/http_proxy unless NO_PROXY
// matches the host (loopback and "localhost" are never proxied). A
// RoundTripper that is not an *http.Transport cannot be inspected, so it
// counts as proxied — fail closed.
func (c *BackendClient) plainHTTPWouldBeProxied(req *http.Request) bool {
	rt := c.httpClient.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	tr, ok := rt.(*http.Transport)
	if !ok {
		return true
	}
	if tr.Proxy == nil {
		return false
	}
	proxyURL, err := tr.Proxy(req)
	return err != nil || proxyURL != nil
}
