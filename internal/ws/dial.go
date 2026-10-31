package ws

import (
	"crypto/tls"
	"net/http"
	"net/url"

	"github.com/gorilla/websocket"

	"github.com/sencai/sencai-agent/internal/netproxy"
)

// newDialer builds the WebSocket dialer for the gateway link.
//
// It honours HTTPS_PROXY / NO_PROXY (internal/netproxy, i.e. http.ProxyFromEnvironment):
// the agent runs as a systemd service, so the variables belong in the unit's
// environment (see README, "Behind a proxy"). The mTLS handshake, the server
// certificate check against ca.pem and the client certificate all happen INSIDE the
// HTTP CONNECT tunnel, between the agent and the gateway; the proxy never sees them
// and cannot substitute its own certificate without the handshake failing.
func newDialer(tlsCfg *tls.Config) *websocket.Dialer {
	return &websocket.Dialer{
		TLSClientConfig:  tlsCfg,
		HandshakeTimeout: handshakeTimeout,
		Proxy:            netproxy.ForRequest,
	}
}

// proxyNote says, for a log line, which proxy the gateway link will use. It is
// empty for a direct connection. The proxy URL's credentials never appear in it.
func proxyNote(wsURL string) string {
	u, err := url.Parse(wsURL)
	if err != nil {
		return ""
	}
	// gorilla asks the proxy function about the http(s) form of the URL.
	switch u.Scheme {
	case "wss":
		u.Scheme = "https"
	case "ws":
		u.Scheme = "http"
	}
	req := &http.Request{Method: http.MethodGet, URL: u, Host: u.Host, Header: make(http.Header)}
	p, err := netproxy.ForRequest(req)
	if err != nil {
		return "the proxy configuration cannot be used: " + netproxy.Scrub(err.Error())
	}
	if p == nil {
		return ""
	}
	return "reaching the gateway through the HTTP proxy " + netproxy.Describe(p)
}
