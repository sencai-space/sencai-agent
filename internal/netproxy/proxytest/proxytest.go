// Package proxytest is test support for code that reaches the gateway through an
// HTTP proxy: a small HTTP CONNECT proxy that records what it was asked for, a
// throwaway certificate authority, and a switch that makes internal/netproxy read
// HTTPS_PROXY / NO_PROXY afresh. It is imported by tests only and is not part of
// the agent binary.
//
// Why a name like "gateway.test" and not 127.0.0.1: Go never sends a request for
// localhost or a loopback address through a proxy, so a test against 127.0.0.1
// would prove nothing about the proxy path. The tests dial "gateway.test:<port>";
// only the proxy knows (Options.Resolve) that this is the loopback listener.
package proxytest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http/httpproxy"

	"github.com/sencai/sencai-agent/internal/netproxy"
)

// GatewayHost is the name the tests give the gateway.
const GatewayHost = "gateway.test"

// UseEnv makes netproxy read the proxy environment on every request instead of
// once per process (see netproxy.FromEnvironment). It uses the package net/http
// itself uses, so HTTPS_PROXY, NO_PROXY and the loopback exception behave exactly
// as in the agent. The previous function is restored when the test ends. Tests that
// call it must not run in parallel.
func UseEnv(t testing.TB) {
	t.Helper()
	old := netproxy.FromEnvironment
	netproxy.FromEnvironment = func(req *http.Request) (*url.URL, error) {
		return httpproxy.FromEnvironment().ProxyFunc()(req.URL)
	}
	t.Cleanup(func() { netproxy.FromEnvironment = old })
}

// HostPort turns the address of a loopback listener into the name the tests dial:
// "127.0.0.1:41234" becomes "gateway.test:41234".
func HostPort(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		panic(err)
	}
	return net.JoinHostPort(GatewayHost, port)
}

// Options shape the proxy's behaviour.
type Options struct {
	// Resolve maps a CONNECT target ("gateway.test:41234") to the address to dial
	// instead. A target that is not listed is dialed as written.
	Resolve map[string]string
	// RequireAuth, "user:password", makes the proxy answer 407 unless the CONNECT
	// carries that Basic credential.
	RequireAuth string
	// RejectStatus, when non-zero, is answered to every CONNECT instead of tunnelling.
	RejectStatus int
	// Impersonate makes the proxy a man in the middle: it answers 200 and then
	// terminates TLS itself with this certificate instead of tunnelling to the target.
	Impersonate *tls.Certificate
}

// Proxy is a running CONNECT proxy.
type Proxy struct {
	URL *url.URL // http://127.0.0.1:<port>, without credentials

	opts Options
	ln   net.Listener
	mu   sync.Mutex
	// connects are the CONNECT targets seen, in order; auth the Proxy-Authorization
	// header values (or "" when absent) of the same requests.
	connects []string
	auth     []string
	wg       sync.WaitGroup
	conns    map[net.Conn]struct{}
}

// Start runs a proxy on a loopback port until the test ends.
func Start(t testing.TB, opts Options) *Proxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxytest: listen: %v", err)
	}
	p := &Proxy{
		opts:  opts,
		ln:    ln,
		URL:   &url.URL{Scheme: "http", Host: ln.Addr().String()},
		conns: map[net.Conn]struct{}{},
	}
	p.wg.Add(1)
	go p.serve()
	t.Cleanup(p.Close)
	return p
}

// Connects returns the CONNECT targets the proxy has been asked for.
func (p *Proxy) Connects() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.connects...)
}

// AuthHeaders returns the Proxy-Authorization values of those requests.
func (p *Proxy) AuthHeaders() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.auth...)
}

// Close stops the proxy and every tunnel.
func (p *Proxy) Close() {
	_ = p.ln.Close()
	p.mu.Lock()
	for c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *Proxy) track(c net.Conn) {
	p.mu.Lock()
	p.conns[c] = struct{}{}
	p.mu.Unlock()
}

func (p *Proxy) serve() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.track(c)
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			p.handle(c)
		}()
	}
}

func (p *Proxy) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	p.mu.Lock()
	p.connects = append(p.connects, req.Host)
	p.auth = append(p.auth, req.Header.Get("Proxy-Authorization"))
	p.mu.Unlock()

	reply := func(code int) {
		fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\n\r\n", code, http.StatusText(code))
	}
	if req.Method != http.MethodConnect {
		reply(http.StatusMethodNotAllowed)
		return
	}
	if p.opts.RejectStatus != 0 {
		reply(p.opts.RejectStatus)
		return
	}
	if want := p.opts.RequireAuth; want != "" {
		if req.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte(want)) {
			fmt.Fprint(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\n\r\n")
			return
		}
	}

	if cert := p.opts.Impersonate; cert != nil {
		fmt.Fprint(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		tc := tls.Server(&bufferedConn{Conn: c, r: br}, &tls.Config{Certificates: []tls.Certificate{*cert}})
		_ = tc.Handshake() // the client is expected to walk away
		return
	}

	target := req.Host
	if real, ok := p.opts.Resolve[target]; ok {
		target = real
	}
	up, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		reply(http.StatusBadGateway)
		return
	}
	defer up.Close()
	p.track(up)
	fmt.Fprint(c, "HTTP/1.1 200 Connection established\r\n\r\n")

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, br); _ = up.Close(); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); _ = c.Close(); done <- struct{}{} }()
	<-done
	<-done
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// PKI is a throwaway certificate authority.
type PKI struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  []byte
	serial int64
	mu     sync.Mutex
}

// NewPKI creates a certificate authority.
func NewPKI(t testing.TB) *PKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "proxytest CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &PKI{caCert: cert, caKey: key, caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), serial: 1}
}

// CAPEM is the CA certificate in PEM form.
func (p *PKI) CAPEM() []byte { return p.caPEM }

// CAPool is a pool holding only this CA.
func (p *PKI) CAPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(p.caCert)
	return pool
}

func (p *PKI) next() *big.Int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.serial++
	return big.NewInt(p.serial)
}

// ServerCert issues a server certificate for the given DNS names.
func (p *PKI) ServerCert(t testing.TB, dnsNames ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: p.next(),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// ClientFiles issues an RSA client certificate with CommonName agentID (the gateway
// issues them that way) and writes cert.pem, key.pem and ca.pem into dir.
func (p *PKI) ClientFiles(t testing.TB, dir, agentID string) (certPath, keyPath, caPath string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048) // the secret-delivery proof signer needs RSA >= 2048
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: p.next(),
		Subject:      pkix.Name{CommonName: agentID},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	caPath = filepath.Join(dir, "ca.pem")
	write := func(path string, b []byte, mode os.FileMode) {
		if err := os.WriteFile(path, b, mode); err != nil {
			t.Fatal(err)
		}
	}
	write(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	write(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600)
	write(caPath, p.caPEM, 0o644)
	return certPath, keyPath, caPath
}

// SelfSigned returns a certificate signed by nobody the client knows: what a man in
// the middle would present.
func SelfSigned(t testing.TB, dnsNames ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: strings.Join(dnsNames, ",")},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// Fingerprint is the SHA-256 of the leaf certificate, lower-case hex: the form
// `sencai-agent enroll --gateway-fingerprint` takes.
func Fingerprint(c tls.Certificate) string {
	sum := sha256.Sum256(c.Certificate[0])
	return hex.EncodeToString(sum[:])
}
