package cmd

import (
	"context"
	"crypto/tls"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/netproxy"
	"github.com/sencai/sencai-agent/internal/netproxy/proxytest"
)

// enrollRig is a TLS "gateway" with a self-signed certificate (what a real gateway
// presents on first contact) reachable as gateway.test:<port>.
type enrollRig struct {
	cert     tls.Certificate
	srv      *httptest.Server
	hostport string
	realAddr string
}

func newEnrollRig(t *testing.T) *enrollRig {
	t.Helper()
	cert := proxytest.SelfSigned(t, proxytest.GatewayHost)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.Config.ErrorLog = stdlog.New(io.Discard, "", 0) // rejected handshakes are expected here
	srv.StartTLS()
	t.Cleanup(srv.Close)
	real := srv.Listener.Addr().String()
	return &enrollRig{cert: cert, srv: srv, hostport: proxytest.HostPort(real), realAddr: real}
}

// enrollRequest sends the same kind of request runEnroll sends, with the real
// transport factory.
func (r *enrollRig) post(t *testing.T, fingerprint string, observed *string, tweak func(*http.Transport)) (*http.Response, error) {
	t.Helper()
	tr := newEnrollTransport(fingerprint, observed)
	if tweak != nil {
		tweak(tr)
	}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Timeout: 10 * time.Second, Transport: tr}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+r.hostport+"/enroll", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err == nil {
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
	}
	return resp, err
}

func proxyEnv(t *testing.T, proxyURL, noProxy string) {
	t.Helper()
	proxytest.UseEnv(t)
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(k, "")
	}
	if proxyURL != "" {
		t.Setenv("HTTPS_PROXY", proxyURL)
	}
	if noProxy != "" {
		t.Setenv("NO_PROXY", noProxy)
	}
}

// Through an HTTP CONNECT proxy the pin still applies to the GATEWAY's certificate:
// the right fingerprint enrolls, a wrong one is refused, exactly as without a proxy.
func TestEnrollPinningWorksThroughAConnectProxy(t *testing.T) {
	rig := newEnrollRig(t)
	proxy := proxytest.Start(t, proxytest.Options{Resolve: map[string]string{rig.hostport: rig.realAddr}})
	proxyEnv(t, proxy.URL.String(), "")
	real := proxytest.Fingerprint(rig.cert)

	t.Run("right fingerprint", func(t *testing.T) {
		var observed string
		resp, err := rig.post(t, real, &observed, nil)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("enroll request through the proxy failed: %v (%v)", err, resp)
		}
		if observed != real {
			t.Errorf("observed fingerprint %s, want the gateway's %s", observed, real)
		}
		if got := proxy.Connects(); len(got) != 1 || got[0] != rig.hostport {
			t.Errorf("proxy saw %v, want a single CONNECT to %s (the request must really use the proxy)", got, rig.hostport)
		}
	})

	t.Run("wrong fingerprint is rejected", func(t *testing.T) {
		before := len(proxy.Connects())
		wrong := strings.Repeat("ab", 32)
		var observed string
		resp, err := rig.post(t, wrong, &observed, nil)
		if err == nil {
			t.Fatalf("a wrong fingerprint was accepted through the proxy: %v", resp)
		}
		if !strings.Contains(err.Error(), "fingerprint mismatch") || !strings.Contains(err.Error(), "possible MITM") {
			t.Errorf("error = %v, want the fingerprint mismatch refusal", err)
		}
		if observed != real {
			t.Errorf("the pin must have been checked against the gateway certificate %s, saw %q", real, observed)
		}
		if len(proxy.Connects()) != before+1 {
			t.Errorf("the rejected attempt must still have gone through the proxy, CONNECTs %v", proxy.Connects())
		}
	})
}

// A proxy that answers CONNECT and then terminates TLS itself presents ITS
// certificate; the pin, which belongs to the gateway, rejects it.
func TestEnrollPinRejectsAProxyThatTerminatesTLS(t *testing.T) {
	rig := newEnrollRig(t)
	impostor := proxytest.SelfSigned(t, proxytest.GatewayHost)
	proxy := proxytest.Start(t, proxytest.Options{Impersonate: &impostor})
	proxyEnv(t, proxy.URL.String(), "")

	var observed string
	resp, err := rig.post(t, proxytest.Fingerprint(rig.cert), &observed, nil)
	if err == nil {
		t.Fatalf("the impostor's certificate was accepted: %v", resp)
	}
	if !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Errorf("error = %v, want a fingerprint mismatch", err)
	}
	if observed != proxytest.Fingerprint(impostor) {
		t.Errorf("observed %s, want the impostor's certificate %s", observed, proxytest.Fingerprint(impostor))
	}
}

// The baseline: without a proxy the same pin behaves the same.
func TestEnrollPinningWithoutProxyIsUnchanged(t *testing.T) {
	rig := newEnrollRig(t)
	proxyEnv(t, "", "")
	direct := func(tr *http.Transport) {
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == rig.hostport {
				addr = rig.realAddr
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
	}
	var observed string
	if resp, err := rig.post(t, proxytest.Fingerprint(rig.cert), &observed, direct); err != nil || resp.StatusCode != 200 {
		t.Fatalf("direct enroll with the right pin: %v", err)
	}
	if _, err := rig.post(t, strings.Repeat("cd", 32), &observed, direct); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Errorf("direct enroll with a wrong pin = %v, want a fingerprint mismatch", err)
	}
}

func TestEnrollNoProxyBypassesTheProxy(t *testing.T) {
	rig := newEnrollRig(t)
	proxy := proxytest.Start(t, proxytest.Options{Resolve: map[string]string{rig.hostport: rig.realAddr}})
	proxyEnv(t, proxy.URL.String(), proxytest.GatewayHost)
	direct := func(tr *http.Transport) {
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == rig.hostport {
				addr = rig.realAddr
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
	}
	var observed string
	if resp, err := rig.post(t, proxytest.Fingerprint(rig.cert), &observed, direct); err != nil || resp.StatusCode != 200 {
		t.Fatalf("direct enroll: %v", err)
	}
	if got := proxy.Connects(); len(got) != 0 {
		t.Errorf("NO_PROXY=%s but the proxy was asked: %v", proxytest.GatewayHost, got)
	}
}

// An https:// proxy is refused: net/http would run the gateway pin against the
// PROXY's certificate. The operator is told why.
func TestEnrollRefusesAnHTTPSProxy(t *testing.T) {
	rig := newEnrollRig(t)
	proxyEnv(t, "https://proxy.corp:3129", "")
	var observed string
	_, err := rig.post(t, proxytest.Fingerprint(rig.cert), &observed, nil)
	if err == nil || !strings.Contains(err.Error(), "only http:// proxies") {
		t.Errorf("error = %v, want the refusal naming http:// proxies", err)
	}
	if observed != "" {
		t.Errorf("no certificate may have been checked, observed %q", observed)
	}
}

// What runEnroll prints for a failure goes through netproxy.Scrub; a 407 from a
// proxy whose URL carries the credentials must not echo them.
func TestEnrollFailureThroughAuthenticatingProxyDoesNotLeakCredentials(t *testing.T) {
	const secret = "enrollProxyPw1"
	rig := newEnrollRig(t)
	proxy := proxytest.Start(t, proxytest.Options{
		Resolve:     map[string]string{rig.hostport: rig.realAddr},
		RequireAuth: "bob:" + secret,
	})
	u := *proxy.URL
	u.User = url.UserPassword("bob", "wrong-"+secret)
	proxyEnv(t, u.String(), "")

	var observed string
	_, err := rig.post(t, proxytest.Fingerprint(rig.cert), &observed, nil)
	if err == nil {
		t.Fatal("a wrong proxy password was accepted")
	}
	shown := netproxy.Scrub(err.Error())
	for _, leaked := range []string{secret, "wrong-" + secret, "bob"} {
		if strings.Contains(shown, leaked) {
			t.Errorf("%q is in the text runEnroll would print: %s", leaked, shown)
		}
	}
	if auth := proxy.AuthHeaders(); len(auth) == 0 || !strings.HasPrefix(auth[0], "Basic ") {
		t.Errorf("the credentials from the URL must be sent to the proxy, got %v", auth)
	}

	// And with the right password the request goes through.
	u.User = url.UserPassword("bob", secret)
	proxyEnv(t, u.String(), "")
	if resp, err := rig.post(t, proxytest.Fingerprint(rig.cert), &observed, nil); err != nil || resp.StatusCode != 200 {
		t.Errorf("enroll with the right proxy credentials: %v", err)
	}
}

func TestEnrollProxyNote(t *testing.T) {
	proxyEnv(t, "http://carol:pw123456@proxy.corp:3128", "")
	req, _ := http.NewRequest(http.MethodPost, "https://fleet.sencai.space:4400/enroll", nil)
	note := enrollProxyNote(req)
	if !strings.Contains(note, "http://proxy.corp:3128") || strings.Contains(note, "carol") || strings.Contains(note, "pw123456") {
		t.Errorf("note = %q", note)
	}
	proxyEnv(t, "", "")
	if note := enrollProxyNote(req); note != "" {
		t.Errorf("no proxy configured, note = %q", note)
	}
}
