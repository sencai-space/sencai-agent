package ws

// Tests of the agent renewing its own client certificate (VULN-59). The end-to-end ones run the real Run loop against a fake gateway
// with a /ws and a /renew route and a client certificate that lives a few seconds.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sencai/sencai-agent/internal/config"
	"github.com/sencai/sencai-agent/internal/credstore"
)

type renewPKI struct {
	ca     *x509.Certificate
	caKey  *rsa.PrivateKey
	caPEM  []byte
	pool   *x509.CertPool
	server tls.Certificate
	serial int64
}

func newRenewPKI(t *testing.T) *renewPKI {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "renew test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	p := &renewPKI{ca: ca, caKey: key, caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pool: x509.NewCertPool(), serial: 100}
	p.pool.AddCert(ca)

	skey, _ := rsa.GenerateKey(rand.Reader, 2048)
	stmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "gateway"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	sder, err := x509.CreateCertificate(rand.Reader, stmpl, ca, &skey.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p.server = tls.Certificate{Certificate: [][]byte{sder}, PrivateKey: skey}
	return p
}

func (p *renewPKI) issue(agentID string, pub any, notBefore, notAfter time.Time) []byte {
	p.serial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: agentID}, NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, pub, p.caKey)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func fpOfDER(der []byte) string {
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}

// renewGateway is a fake gateway: GET /ws accepts a client certificate (or answers 403 for one it was told to refuse) and
// POST /renew issues a renewed certificate for the CSR.
type renewGateway struct {
	t   *testing.T
	pki *renewPKI
	srv *httptest.Server

	mu          sync.Mutex
	wsFPs       []string // fingerprint of the certificate on every accepted /ws connection, in order
	refusedWS   []string
	renewCalls  int
	refuseFP    func(fp string) bool // /ws answers 403 for these
	renewStatus int                  // non-zero: /renew answers this status with renewBody
	renewBody   string
	renewedLife time.Duration
	issued      []string // fingerprints of certificates /renew issued
	badCert     func(csrPub any, agentID string) []byte
}

func newRenewGateway(t *testing.T, pki *renewPKI) *renewGateway {
	g := &renewGateway{t: t, pki: pki, renewedLife: time.Hour}
	up := websocket.Upgrader{}
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "no certificate", http.StatusUnauthorized)
			return
		}
		fp := fpOfDER(r.TLS.PeerCertificates[0].Raw)
		g.mu.Lock()
		refuse := g.refuseFP != nil && g.refuseFP(fp)
		if refuse {
			g.refusedWS = append(g.refusedWS, fp)
		}
		g.mu.Unlock()
		if refuse {
			http.Error(w, "no active agent for presented certificate", http.StatusForbidden)
			return
		}
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		g.mu.Lock()
		g.wsFPs = append(g.wsFPs, fp)
		g.mu.Unlock()
		defer conn.Close()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/renew", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.renewCalls++
		status, body, life, bad := g.renewStatus, g.renewBody, g.renewedLife, g.badCert
		g.mu.Unlock()
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "no certificate", http.StatusUnauthorized)
			return
		}
		if status != 0 {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
			return
		}
		var req struct {
			CSR string `json:"csr"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		block, _ := pem.Decode([]byte(req.CSR))
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil || csr.CheckSignature() != nil {
			http.Error(w, `{"code":"INVALID_CSR"}`, http.StatusBadRequest)
			return
		}
		agentID := r.TLS.PeerCertificates[0].Subject.CommonName
		var certPEM []byte
		if bad != nil {
			certPEM = bad(csr.PublicKey, agentID)
		} else {
			certPEM = g.pki.issue(agentID, csr.PublicKey, time.Now().Add(-time.Second), time.Now().Add(life))
		}
		leaf, _ := credstore.ParseLeaf(certPEM)
		g.mu.Lock()
		g.issued = append(g.issued, fpOfDER(leaf.Raw))
		g.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"cert": string(certPEM), "not_after": leaf.NotAfter.UTC().Format(time.RFC3339), "generation": 1})
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pki.server}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pki.pool}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	g.srv = srv
	return g
}

func (g *renewGateway) fps() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.wsFPs...)
}

func (g *renewGateway) waitFor(what string, d time.Duration, cond func() bool) {
	g.t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	g.t.Fatalf("timed out after %s waiting for %s", d, what)
}

type renewAgent struct {
	pki    *renewPKI
	gw     *renewGateway
	dir    string
	cfg    *config.Config
	client *Client
	key    *rsa.PrivateKey
	certFP string
}

// newRenewAgent installs a client certificate that lives `life`, started a second ago.
func newRenewAgent(t *testing.T, life time.Duration) *renewAgent {
	t.Helper()
	pki := newRenewPKI(t)
	gw := newRenewGateway(t, pki)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	key, err := credstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, _ := credstore.EncodeKeyPEM(key)
	nb := time.Now().Add(-time.Second)
	certPEM := pki.issue("agent-renew-1", &key.PublicKey, nb, nb.Add(life))
	leaf, _ := credstore.ParseLeaf(certPEM)
	cfg := &config.Config{
		GatewayURL: gw.srv.URL, AgentID: "agent-renew-1",
		CertPath: filepath.Join(dir, "cert.pem"), KeyPath: filepath.Join(dir, "key.pem"), CACertPath: filepath.Join(dir, "ca.pem"),
	}
	for path, content := range map[string][]byte{cfg.CertPath: certPEM, cfg.KeyPath: []byte(keyPEM), cfg.CACertPath: pki.caPEM} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := NewAt(cfg, "test", filepath.Join(dir, "config.yaml"))
	return &renewAgent{pki: pki, gw: gw, dir: dir, cfg: cfg, client: c, key: key, certFP: fpOfDER(leaf.Raw)}
}

func (a *renewAgent) run(t *testing.T) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.client.Run(ctx) }()
	return func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("Run did not return after cancel")
		}
	}
}

// TestAgentRenewsItsCertificateAndReconnectsWithIt: the whole loop. The agent connects with the original certificate, renews when it
// is due, reconnects with the NEW certificate without a backoff, and deletes the old pair once the new one has connected.
func TestAgentRenewsItsCertificateAndReconnectsWithIt(t *testing.T) {
	a := newRenewAgent(t, 10*time.Second)
	stop := a.run(t)
	defer stop()

	a.gw.waitFor("the first connection", 5*time.Second, func() bool { return len(a.gw.fps()) >= 1 })
	if got := a.gw.fps()[0]; got != a.certFP {
		t.Fatalf("the first connection used %s, want the enrolled certificate %s", got, a.certFP)
	}
	// Due at 60-67 % of 10 s, so within about 8 s.
	a.gw.waitFor("a second connection with a different certificate", 12*time.Second, func() bool { return len(a.gw.fps()) >= 2 })
	fps := a.gw.fps()
	a.gw.mu.Lock()
	issued := append([]string(nil), a.gw.issued...)
	calls := a.gw.renewCalls
	a.gw.mu.Unlock()
	if calls != 1 || len(issued) != 1 {
		t.Fatalf("/renew was called %d times and issued %d certificates, want exactly one", calls, len(issued))
	}
	if fps[1] == a.certFP || fps[1] != issued[0] {
		t.Fatalf("the second connection presented %s, want the renewed certificate %s (old: %s)", fps[1], issued[0], a.certFP)
	}

	// The new pair is the one on disk, with a NEW key, and the old private key is gone once the new certificate has connected.
	paths := credstore.Paths{Cert: a.cfg.CertPath, Key: a.cfg.KeyPath}
	a.gw.waitFor("the old pair to be deleted after the first connection with the new one", 3*time.Second, func() bool { return !credstore.HasPrev(paths) })
	pair, err := credstore.Load(paths, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if fpOfDER(pair.Certificate[0]) != issued[0] {
		t.Fatal("the pair in use is not the renewed certificate")
	}
	if pair.PrivateKey.(*rsa.PrivateKey).Equal(a.key) {
		t.Fatal("the renewed certificate was installed with the OLD key; a renewal must generate a new key")
	}
	if info, err := os.Stat(a.cfg.KeyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v %v", info, err)
	}
	// The secret delivery proof signer follows the key.
	if s := a.client.proofSigner(); s == nil {
		t.Fatal("no proof signer after the renewal")
	} else if !s.Public().(*rsa.PublicKey).Equal(&pair.PrivateKey.(*rsa.PrivateKey).PublicKey) {
		t.Fatal("the secret delivery proof signer still holds the old key")
	}
}

// TestAgentGoesBackToTheOldCertificateWhenTheNewOneIsRefused: the gateway never activated the renewal (the host was off for longer than
// the platform keeps it pending), so the new certificate gets 403. The agent must not be left without a connection: it goes back to the
// old pair, which the platform still accepts.
func TestAgentGoesBackToTheOldCertificateWhenTheNewOneIsRefused(t *testing.T) {
	a := newRenewAgent(t, 12*time.Second)
	a.gw.mu.Lock()
	a.gw.refuseFP = func(fp string) bool { return fp != a.certFP } // anything but the enrolled certificate is refused
	a.gw.mu.Unlock()
	stop := a.run(t)
	defer stop()

	a.gw.waitFor("the renewal", 12*time.Second, func() bool {
		a.gw.mu.Lock()
		defer a.gw.mu.Unlock()
		return len(a.gw.refusedWS) >= 1
	})
	// After the refusal the agent connects again, with the OLD certificate.
	a.gw.waitFor("a new connection with the old certificate", 8*time.Second, func() bool {
		fps := a.gw.fps()
		return len(fps) >= 2 && fps[len(fps)-1] == a.certFP
	})
	paths := credstore.Paths{Cert: a.cfg.CertPath, Key: a.cfg.KeyPath}
	if credstore.HasPrev(paths) {
		t.Fatal("the rolled back renewal left a previous pair behind")
	}
	pair, err := credstore.Load(paths, time.Now())
	if err != nil || fpOfDER(pair.Certificate[0]) != a.certFP {
		t.Fatalf("the pair in use must be the original certificate again: %v", err)
	}
	if a.client.renew.isUnconfirmed() {
		t.Fatal("the renewal is still marked unconfirmed after the rollback")
	}
	// And it does not hammer the gateway: renewal is paused after a rollback.
	a.gw.mu.Lock()
	calls := a.gw.renewCalls
	a.gw.mu.Unlock()
	time.Sleep(1500 * time.Millisecond)
	a.gw.mu.Lock()
	again := a.gw.renewCalls
	a.gw.mu.Unlock()
	if again != calls || calls != 1 {
		t.Fatalf("/renew calls: %d then %d, want 1 and no more after a rollback", calls, again)
	}
}

// TestAgentDoesNotHammerTheGatewayAfterARefusalThatWillNotChange: REENROLL_REQUIRED is not retried at full speed.
func TestAgentDoesNotHammerTheGatewayAfterARefusalThatWillNotChange(t *testing.T) {
	a := newRenewAgent(t, 6*time.Second)
	a.gw.mu.Lock()
	a.gw.renewStatus, a.gw.renewBody = http.StatusForbidden, `{"error":"too old","code":"REENROLL_REQUIRED"}`
	a.gw.mu.Unlock()
	stop := a.run(t)
	defer stop()

	a.gw.waitFor("the renewal attempt", 8*time.Second, func() bool {
		a.gw.mu.Lock()
		defer a.gw.mu.Unlock()
		return a.gw.renewCalls >= 1
	})
	time.Sleep(1500 * time.Millisecond)
	a.gw.mu.Lock()
	n := a.gw.renewCalls
	a.gw.mu.Unlock()
	if n != 1 {
		t.Fatalf("/renew was called %d times, want 1: a refusal that will not change is retried every few hours", n)
	}
	if fps := a.gw.fps(); len(fps) == 0 || fps[0] != a.certFP {
		t.Fatalf("the agent must stay connected with its certificate meanwhile: %v", fps)
	}
	if credstore.HasPrev(credstore.Paths{Cert: a.cfg.CertPath, Key: a.cfg.KeyPath}) {
		t.Fatal("a refused renewal installed something")
	}
}

// TestARenewedCertificateThatIsNotOursIsNeverInstalled: whatever a gateway (or a man in the middle that passed TLS) returns, the pair in
// use changes only for a certificate for the new key, naming this agent, chained to the CA.
func TestARenewedCertificateThatIsNotOursIsNeverInstalled(t *testing.T) {
	otherKey, _ := credstore.NewKey()
	cases := map[string]func(a *renewAgent) func(pub any, agentID string) []byte{
		"for another key": func(a *renewAgent) func(any, string) []byte {
			return func(_ any, id string) []byte {
				return a.pki.issue(id, &otherKey.PublicKey, time.Now().Add(-time.Second), time.Now().Add(time.Hour))
			}
		},
		"for another agent": func(a *renewAgent) func(any, string) []byte {
			return func(pub any, _ string) []byte {
				return a.pki.issue("some-other-agent", pub, time.Now().Add(-time.Second), time.Now().Add(time.Hour))
			}
		},
		"already expired": func(a *renewAgent) func(any, string) []byte {
			return func(pub any, id string) []byte {
				return a.pki.issue(id, pub, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
			}
		},
		"from another CA": func(a *renewAgent) func(any, string) []byte {
			return func(pub any, id string) []byte {
				return newRenewPKI(t).issue(id, pub, time.Now().Add(-time.Second), time.Now().Add(time.Hour))
			}
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			a := newRenewAgent(t, time.Hour)
			a.gw.mu.Lock()
			a.gw.badCert = mk(a)
			a.gw.mu.Unlock()
			res := a.client.renewCertOnce(context.Background())
			if res.kind == renewDone {
				t.Fatalf("a certificate %s was accepted", name)
			}
			paths := credstore.Paths{Cert: a.cfg.CertPath, Key: a.cfg.KeyPath}
			pair, err := credstore.Load(paths, time.Now())
			if err != nil || fpOfDER(pair.Certificate[0]) != a.certFP || credstore.HasPrev(paths) {
				t.Fatalf("the pair in use changed: %v", err)
			}
		})
	}
}

// TestRenewCertOnceInstallsReloadsAndSignals: the unit of work, without the loop.
func TestRenewCertOnceInstallsReloadsAndSignals(t *testing.T) {
	a := newRenewAgent(t, time.Hour)
	before := a.client.currentDialer()
	res := a.client.renewCertOnce(context.Background())
	if res.kind != renewDone {
		t.Fatalf("renewal: %+v", res)
	}
	paths := credstore.Paths{Cert: a.cfg.CertPath, Key: a.cfg.KeyPath}
	if !credstore.HasPrev(paths) || !a.client.renew.isUnconfirmed() {
		t.Fatal("the old pair must be kept and the renewal marked unconfirmed until the new certificate has connected")
	}
	select {
	case <-a.client.certRenewed:
	default:
		t.Fatal("the running session was not asked to end")
	}
	if d := a.client.currentDialer(); d == nil || d == before {
		t.Fatal("the dialer was not replaced")
	} else if got := fpOfDER(d.TLSClientConfig.Certificates[0].Certificate[0]); got == a.certFP {
		t.Fatal("the dialer still presents the old certificate")
	}
	// The renewal in progress is not renewed again before it has connected.
	if w := a.client.renewalWait(time.Now().Add(100 * 24 * time.Hour)); w <= 0 {
		t.Fatal("renewed again while the previous renewal is unconfirmed")
	}
}

func TestRenewDueAtSpreadsAgentsBetween60And67PercentOfTheLife(t *testing.T) {
	nb := time.Now()
	leaf := &x509.Certificate{NotBefore: nb, NotAfter: nb.Add(365 * 24 * time.Hour)}
	seen := map[time.Duration]bool{}
	for i := 0; i < 200; i++ {
		id := "agent-" + string(rune('a'+i%26)) + big.NewInt(int64(i)).String()
		d := renewDueAt(leaf, id).Sub(nb)
		f := float64(d) / float64(leaf.NotAfter.Sub(leaf.NotBefore))
		if f < 0.60 || f > 0.67 {
			t.Fatalf("%s is due at %.3f of the life, want 0.60..0.67", id, f)
		}
		if renewDueAt(leaf, id) != renewDueAt(leaf, id) {
			t.Fatal("the due time of one agent must not change between calls")
		}
		seen[d.Round(time.Hour)] = true
	}
	if len(seen) < 20 {
		t.Fatalf("only %d distinct due times for 200 agents: the fleet would renew at once", len(seen))
	}
}

func TestRenewRetryDelayScalesWithTheLifeAndIsBounded(t *testing.T) {
	short := 15 * time.Minute
	long := 365 * 24 * time.Hour
	if d := renewRetryDelay(short, 1); d != 10*time.Second {
		t.Errorf("first retry of a 15 minute certificate = %s, want 10s", d)
	}
	if d := renewRetryDelay(long, 1); d != 5*time.Minute {
		t.Errorf("first retry of a one year certificate = %s, want 5m", d)
	}
	for _, life := range []time.Duration{short, long} {
		prev := time.Duration(0)
		for n := 1; n <= 30; n++ {
			d := renewRetryDelay(life, n)
			if d < prev {
				t.Fatalf("the delay shrank at failure %d: %s < %s", n, d, prev)
			}
			prev = d
		}
		if prev > 2*time.Hour {
			t.Errorf("the delay for life %s is unbounded: %s", life, prev)
		}
	}
}

func TestClassifyRenewRefusal(t *testing.T) {
	cases := []struct {
		status int
		code   string
		kind   renewKind
	}{
		{http.StatusForbidden, "REENROLL_REQUIRED", renewPermanent},
		{http.StatusForbidden, "AGENT_NOT_ACTIVE", renewPermanent},
		{http.StatusNotImplemented, "RENEWAL_DISABLED", renewPermanent},
		{http.StatusNotImplemented, "RENEWAL_UNSUPPORTED", renewPermanent},
		{http.StatusConflict, "CERT_SUPERSEDED", renewPermanent},
		{http.StatusConflict, "NOT_CURRENT", renewPermanent},
		{http.StatusNotFound, "", renewPermanent}, // a gateway that does not know /renew
		{http.StatusConflict, "TOO_EARLY", renewTransient},
		{http.StatusTooManyRequests, "TOO_SOON", renewTransient},
		{http.StatusBadGateway, "BACKEND_ERROR", renewTransient},
		{http.StatusInternalServerError, "", renewTransient},
	}
	for _, tc := range cases {
		if got := classifyRenewRefusal(tc.status, renewResponse{Code: tc.code}); got.kind != tc.kind {
			t.Errorf("%d %q -> kind %d, want %d", tc.status, tc.code, got.kind, tc.kind)
		}
	}
	if got := classifyRenewRefusal(403, renewResponse{Code: "REENROLL_REQUIRED"}); got.retry < time.Hour || got.msg == "" {
		t.Errorf("a refusal that will not change must wait hours and tell the operator what to do: %+v", got)
	}
}

func TestRenewEndpoint(t *testing.T) {
	for in, want := range map[string]string{
		"https://fleet.example:4400":  "https://fleet.example:4400/renew",
		"https://fleet.example:4400/": "https://fleet.example:4400/renew",
		"wss://fleet.example:4400":    "https://fleet.example:4400/renew",
		"ws://127.0.0.1:1":            "http://127.0.0.1:1/renew",
	} {
		if got := renewEndpoint(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

// TestAStartAfterAnInterruptedRenewalFindsThePairAndWaitsForConfirmation: the process died between the steps of the installation.
func TestAStartAfterAnInterruptedRenewalFindsThePairAndWaitsForConfirmation(t *testing.T) {
	a := newRenewAgent(t, time.Hour)
	res := a.client.renewCertOnce(context.Background())
	if res.kind != renewDone {
		t.Fatalf("%+v", res)
	}
	// Simulate the restart: a fresh client on the same files, with the renewed pair in use and the old one kept.
	c := NewAt(a.cfg, "test", filepath.Join(a.dir, "config.yaml"))
	c.prepareCredentials()
	if !c.renew.isUnconfirmed() {
		t.Fatal("a restart with an unconfirmed renewal must remember that the old pair can still be gone back to")
	}
	// The key was moved but the certificate was not: the half of an interrupted move.
	paths := credstore.Paths{Cert: a.cfg.CertPath, Key: a.cfg.KeyPath}
	newCert, _ := os.ReadFile(paths.Cert)
	_ = os.Remove(paths.Cert)
	_ = os.WriteFile(paths.Cert+".new", newCert, 0o644)
	if _, err := c.buildTLSConfig(); err != nil {
		t.Fatalf("the agent cannot start after an interrupted renewal: %v", err)
	}
	c.prepareCredentials()
	if _, err := os.Stat(paths.Cert); err != nil {
		t.Fatalf("the interrupted installation was not finished: %v", err)
	}
}
