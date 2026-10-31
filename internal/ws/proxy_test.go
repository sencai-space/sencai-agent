package ws

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/config"
	"github.com/sencai/sencai-agent/internal/netproxy/proxytest"
)

// tunnelRig is an mTLS gateway reachable as gateway.test:<port>, a client
// configuration pointing at that name, and an HTTP proxy that can reach it.
type tunnelRig struct {
	pki      *proxytest.PKI
	gw       *gateway
	hostport string // gateway.test:<port>
	realAddr string // 127.0.0.1:<port>
	cfg      *config.Config
	dir      string
}

func newTunnelRig(t *testing.T, serverCert func(*proxytest.PKI) tls.Certificate) *tunnelRig {
	t.Helper()
	pki := proxytest.NewPKI(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath, caPath := pki.ClientFiles(t, dir, "agent-proxy")
	gw := startGateway(t, &tls.Config{
		Certificates: []tls.Certificate{serverCert(pki)},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pki.CAPool(),
	})
	real := gw.srv.Listener.Addr().String()
	hostport := proxytest.HostPort(real)
	return &tunnelRig{
		pki: pki, gw: gw, hostport: hostport, realAddr: real, dir: dir,
		cfg: &config.Config{
			GatewayURL:   "https://" + hostport,
			AgentID:      "agent-proxy",
			CertPath:     certPath,
			KeyPath:      keyPath,
			CACertPath:   caPath,
			Capabilities: []string{"inventory:scan"},
		},
	}
}

func (r *tunnelRig) client() *Client {
	c := NewAt(r.cfg, "test", filepath.Join(r.dir, "config.yaml"))
	return c
}

func (r *tunnelRig) wsURL() string { return "wss://" + r.hostport + "/ws" }

// useProxy points the proxy environment at p for this test, clearing the rest.
func useProxyEnv(t *testing.T, proxyURL, noProxy string) {
	t.Helper()
	proxytest.UseEnv(t)
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(k, "")
	}
	t.Setenv("HTTPS_PROXY", proxyURL)
	if noProxy != "" {
		t.Setenv("NO_PROXY", noProxy)
	}
}

// With HTTPS_PROXY set, the whole gateway link works through an HTTP CONNECT proxy:
// the server certificate is checked against ca.pem, the client certificate is
// presented (mTLS) INSIDE the tunnel, and a result kept while offline is delivered.
func TestGatewayLinkWorksThroughAConnectProxy(t *testing.T) {
	rig := newTunnelRig(t, func(p *proxytest.PKI) tls.Certificate { return p.ServerCert(t, proxytest.GatewayHost) })
	proxy := proxytest.Start(t, proxytest.Options{Resolve: map[string]string{rig.hostport: rig.realAddr}})
	useProxyEnv(t, proxy.URL.String(), "")
	logs := captureLog(t)

	c := rig.client()
	c.SendInventoryResult(invResult("kept-while-offline"))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	rig.gw.waitFor(t, "the result through the proxy", func() bool { return len(rig.gw.results("inventory_result")) >= 1 })
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run returned %v after cancel", err)
	}

	if got := proxy.Connects(); len(got) == 0 || got[0] != rig.hostport {
		t.Errorf("proxy was asked to CONNECT to %v, want the gateway %q first", got, rig.hostport)
	}
	if got := rig.gw.peerNames(); len(got) == 0 || got[0] != "agent-proxy" {
		t.Errorf("the gateway saw client certificates %v, want the mTLS identity agent-proxy through the tunnel", got)
	}
	if got := rig.gw.results("inventory_result"); fmt.Sprint(got) != "[kept-while-offline]" {
		t.Errorf("gateway received %v", got)
	}
	if !strings.Contains(logs.String(), "through the HTTP proxy http://"+proxy.URL.Host) {
		t.Errorf("the log must say a proxy is used, got:\n%s", logs.String())
	}
}

// A proxy is not trusted with the gateway link: one that terminates TLS itself, or a
// tunnel to a server whose certificate the CA did not sign, fails the same
// certificate check as without a proxy, and no frame reaches anything.
func TestProxyCannotSubstituteTheGatewayCertificate(t *testing.T) {
	t.Run("man in the middle proxy", func(t *testing.T) {
		rig := newTunnelRig(t, func(p *proxytest.PKI) tls.Certificate { return p.ServerCert(t, proxytest.GatewayHost) })
		impostor := proxytest.SelfSigned(t, proxytest.GatewayHost)
		proxy := proxytest.Start(t, proxytest.Options{Impersonate: &impostor})
		useProxyEnv(t, proxy.URL.String(), "")
		c := rig.client()
		tlsCfg, err := c.buildTLSConfig()
		if err != nil {
			t.Fatal(err)
		}
		err = c.runOnce(context.Background(), newDialer(tlsCfg), rig.wsURL())
		if err == nil || !strings.Contains(err.Error(), "certificate") {
			t.Fatalf("runOnce = %v, want a certificate verification failure", err)
		}
		if got := rig.gw.connections(); got != 0 {
			t.Errorf("the real gateway saw %d connections, want none", got)
		}
		if len(proxy.Connects()) != 1 {
			t.Errorf("the proxy should have been asked once, got %v", proxy.Connects())
		}
	})
	t.Run("tunnel to a server signed by another CA", func(t *testing.T) {
		other := proxytest.NewPKI(t)
		rig := newTunnelRig(t, func(*proxytest.PKI) tls.Certificate { return other.ServerCert(t, proxytest.GatewayHost) })
		proxy := proxytest.Start(t, proxytest.Options{Resolve: map[string]string{rig.hostport: rig.realAddr}})
		useProxyEnv(t, proxy.URL.String(), "")
		c := rig.client()
		tlsCfg, err := c.buildTLSConfig()
		if err != nil {
			t.Fatal(err)
		}
		err = c.runOnce(context.Background(), newDialer(tlsCfg), rig.wsURL())
		if err == nil || !strings.Contains(err.Error(), "certificate") {
			t.Fatalf("runOnce = %v, want a certificate verification failure", err)
		}
		if got := rig.gw.connections(); got != 0 {
			t.Errorf("the gateway completed %d upgrades, want none", got)
		}
	})
}

// NO_PROXY is respected: the same configuration connects directly, without the
// proxy ever being asked.
func TestNoProxyBypassesTheProxy(t *testing.T) {
	rig := newTunnelRig(t, func(p *proxytest.PKI) tls.Certificate { return p.ServerCert(t, proxytest.GatewayHost) })
	proxy := proxytest.Start(t, proxytest.Options{Resolve: map[string]string{rig.hostport: rig.realAddr}})
	useProxyEnv(t, proxy.URL.String(), proxytest.GatewayHost)

	c := rig.client()
	tlsCfg, err := c.buildTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	d := newDialer(tlsCfg)
	// There is no DNS for gateway.test: a direct connection has to be told where it is.
	d.NetDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == rig.hostport {
			addr = rig.realAddr
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.runOnce(ctx, d, rig.wsURL()) }()
	rig.gw.waitFor(t, "a direct connection", func() bool { return rig.gw.connections() >= 1 })
	cancel()
	<-done
	if got := proxy.Connects(); len(got) != 0 {
		t.Errorf("NO_PROXY=%s but the proxy was asked to CONNECT to %v", proxytest.GatewayHost, got)
	}
	if got := rig.gw.peerNames(); len(got) == 0 || got[0] != "agent-proxy" {
		t.Errorf("direct connection did not complete mTLS, peers %v", got)
	}
}

// Proxy credentials are used (Proxy-Authorization) but never appear in a log line, in
// the startup note or in a connection error.
func TestProxyCredentialsNeverReachTheLog(t *testing.T) {
	const secret = "s3cretProxyPw"
	rig := newTunnelRig(t, func(p *proxytest.PKI) tls.Certificate { return p.ServerCert(t, proxytest.GatewayHost) })
	proxy := proxytest.Start(t, proxytest.Options{
		Resolve:     map[string]string{rig.hostport: rig.realAddr},
		RequireAuth: "alice:" + secret,
	})
	withCreds := func(user, pw string) string {
		u := *proxy.URL
		u.User = url.UserPassword(user, pw)
		return u.String()
	}

	t.Run("right credentials connect", func(t *testing.T) {
		useProxyEnv(t, withCreds("alice", secret), "")
		logs := captureLog(t)
		c := rig.client()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- c.Run(ctx) }()
		rig.gw.waitFor(t, "a connection through the authenticating proxy", func() bool { return rig.gw.connections() >= 1 })
		cancel()
		<-done
		if auth := proxy.AuthHeaders(); len(auth) == 0 || !strings.HasPrefix(auth[0], "Basic ") {
			t.Errorf("the CONNECT carried no Basic credentials: %v", auth)
		}
		if strings.Contains(logs.String(), secret) || strings.Contains(logs.String(), "alice") {
			t.Errorf("credentials in the log:\n%s", logs.String())
		}
	})

	t.Run("wrong credentials fail without leaking", func(t *testing.T) {
		useProxyEnv(t, withCreds("alice", "wrong"+secret), "")
		logs := captureLog(t)
		c := rig.client()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- c.Run(ctx) }()
		deadline := time.Now().Add(10 * time.Second)
		for !strings.Contains(logs.String(), "connection error") && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
		<-done
		out := logs.String()
		if !strings.Contains(out, "connection error") || !strings.Contains(out, "Proxy Authentication Required") {
			t.Errorf("expected the proxy's 407 in a connection error line, got:\n%s", out)
		}
		for _, leaked := range []string{secret, "wrong" + secret, "alice"} {
			if strings.Contains(out, leaked) {
				t.Errorf("%q leaked into the log:\n%s", leaked, out)
			}
		}
	})
}

func TestUnsupportedProxySchemeIsRefusedWithAReason(t *testing.T) {
	useProxyEnv(t, "https://proxy.corp:3129", "")
	c := &Client{cfg: &config.Config{AgentID: "a"}}
	err := c.runOnce(context.Background(), newDialer(&tls.Config{}), "wss://gateway.test:4400/ws")
	if err == nil || !strings.Contains(err.Error(), "only http:// proxies") {
		t.Errorf("runOnce = %v, want the refusal naming http:// proxies", err)
	}
	if note := proxyNote("wss://gateway.test:4400/ws"); !strings.Contains(note, "cannot be used") {
		t.Errorf("proxyNote = %q", note)
	}
}

func TestProxyNoteNamesHostOnly(t *testing.T) {
	useProxyEnv(t, "http://bob:hunter22@proxy.corp:3128", "")
	note := proxyNote("wss://fleet.sencai.space:4400/ws")
	if !strings.Contains(note, "http://proxy.corp:3128") || strings.Contains(note, "bob") || strings.Contains(note, "hunter22") {
		t.Errorf("proxyNote = %q", note)
	}
	useProxyEnv(t, "", "")
	if note := proxyNote("wss://fleet.sencai.space:4400/ws"); note != "" {
		t.Errorf("no proxy configured but proxyNote = %q", note)
	}
}
