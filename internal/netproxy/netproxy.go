// Package netproxy is how the host agent reaches agent-gateway from behind a
// corporate HTTP proxy: HTTPS_PROXY / NO_PROXY (and the lower-case spellings), as
// every other Go program reads them.
//
// The gateway link is mTLS and the enrollment connection is pinned to the gateway
// certificate's fingerprint. Both are TLS between the agent and the gateway INSIDE
// an HTTP CONNECT tunnel: the proxy sees the destination host and port and the
// amount of traffic, not the traffic, and a proxy that answers the CONNECT but
// terminates TLS itself fails the certificate check like any other impostor.
// Nothing about those checks is relaxed for a proxy.
//
// Two rules keep that true and are enforced here:
//
//   - Only an http:// proxy URL is accepted. For an https:// proxy, net/http runs
//     the TLS handshake with the proxy using the same tls.Config as the gateway
//     connection, so the pinned-fingerprint callback would run against the PROXY's
//     certificate (and with --insecure-tofu nothing would verify the proxy at all).
//     gorilla/websocket does not speak to an https:// proxy either. Refusing it with
//     a clear message beats a connection failure that blames the gateway.
//   - A proxy URL may carry credentials (http://user:password@host:3128). They are
//     never logged: Describe prints scheme and host only, and Scrub removes the
//     userinfo of every proxy in the environment from an error text before it is
//     shown.
//
// Go never proxies requests to localhost or a loopback address, whatever
// NO_PROXY says. That is net/http behaviour and is kept.
package netproxy

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// FromEnvironment decides whether a request goes through a proxy. It is
// http.ProxyFromEnvironment. It is a variable ONLY so tests can replace it:
// net/http reads the environment once per process and caches it, so a test cannot
// change HTTPS_PROXY for the real function after anything has used it. Nothing but
// tests assigns it.
var FromEnvironment = http.ProxyFromEnvironment

// ForRequest returns the proxy for req, nil for a direct connection. It is the
// function to plug into http.Transport.Proxy and websocket.Dialer.Proxy.
func ForRequest(req *http.Request) (*url.URL, error) {
	u, err := FromEnvironment(req)
	if err != nil {
		return nil, fmt.Errorf("proxy configuration is invalid: %s", Scrub(err.Error()))
	}
	if u == nil {
		return nil, nil
	}
	if u.Scheme != "http" {
		return nil, fmt.Errorf("proxy %s: only http:// proxies (HTTP CONNECT) are supported, "+
			"got scheme %q; point HTTPS_PROXY at an http:// address", Describe(u), u.Scheme)
	}
	return u, nil
}

// Describe returns scheme://host[:port] of a proxy URL for a log line: never the
// user info, path or query. A nil URL is "none".
func Describe(u *url.URL) string {
	if u == nil {
		return "none"
	}
	return u.Scheme + "://" + u.Host
}

// envNames are the variables net/http reads a proxy from.
var envNames = []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"}

// Scrub removes the credentials of the proxies in the environment from s: the
// "user:password" text as it was written, its URL-escaped form and the password on
// its own. Error text from the network stack does not normally contain them, so
// this is a second line of defence for text that goes to a log or a terminal, not
// the first.
func Scrub(s string) string {
	for _, name := range envNames {
		raw := strings.TrimSpace(os.Getenv(name))
		if raw == "" {
			continue
		}
		// net/http accepts "host:port" without a scheme and treats it as http://.
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			parsed, err = url.Parse("http://" + raw)
		}
		if err != nil || parsed.User == nil {
			continue
		}
		pw, hasPw := parsed.User.Password()
		for _, secret := range []string{parsed.User.String(), userinfoAsWritten(raw)} {
			if secret != "" {
				s = strings.ReplaceAll(s, secret, "***")
			}
		}
		// A very short password would garble the message more than it protects.
		if hasPw && len(pw) >= 4 {
			s = strings.ReplaceAll(s, pw, "***")
		}
	}
	return s
}

// userinfoAsWritten returns the text between "://" (or the start) and the last "@"
// of the authority in raw, which is how the operator typed the credentials.
func userinfoAsWritten(raw string) string {
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		return rest[:i]
	}
	return ""
}
