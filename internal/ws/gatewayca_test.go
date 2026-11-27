package ws

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sencai/sencai-agent/internal/config"
	"github.com/sencai/sencai-agent/internal/fleetsig"
)

type caRoots struct {
	r1, r2 *ecdsa.PrivateKey
	k1, k2 string
	keys   *fleetsig.KeySet
}

func newCARoots(t *testing.T) *caRoots {
	t.Helper()
	mk := func(role fleetsig.Role) (*ecdsa.PrivateKey, *fleetsig.Key) {
		pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, _ := x509.MarshalPKIXPublicKey(&pk.PublicKey)
		sum := sha256.Sum256(der)
		return pk, &fleetsig.Key{KID: fmt.Sprintf("%x", sum), Role: role, Pub: &pk.PublicKey}
	}
	_, ck := mk(fleetsig.RoleCommand)
	p1, rk1 := mk(fleetsig.RoleRoot)
	p2, rk2 := mk(fleetsig.RoleRoot)
	ks, err := fleetsig.NewKeySetFromKeys(ck, rk1, rk2)
	if err != nil {
		t.Fatal(err)
	}
	return &caRoots{r1: p1, r2: p2, k1: rk1.KID, k2: rk2.KID, keys: ks}
}

func (r *caRoots) frame(t *testing.T, epoch int64, set []string, both bool) []byte {
	t.Helper()
	b := map[string]any{"v": 1, "kind": "gateway_ca", "kid": r.k1, "epoch": epoch, "iat": time.Now().Unix(), "why": "ws test",
		"args": map[string]any{"ca_set": set}}
	payload, _ := json.Marshal(b)
	sign := func(pk *ecdsa.PrivateKey) string {
		d := sha256.Sum256(append([]byte(fleetsig.DomTrust), payload...))
		sig, err := ecdsa.SignASN1(rand.Reader, pk, d[:])
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(sig)
	}
	f := map[string]any{"type": "signed_command", "v": 1, "kid": r.k1, "payload": base64.RawURLEncoding.EncodeToString(payload), "sig": sign(r.r1)}
	if both {
		f["cosigs"] = []map[string]string{{"kid": r.k2, "sig": sign(r.r2)}}
	}
	out, _ := json.Marshal(f)
	return out
}

func newCAPEM(t *testing.T, name string) string {
	t.Helper()
	pk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageCertSign,
		BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &pk.PublicKey, pk)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestGatewayCAFrameRewritesCAPEMAtomically(t *testing.T) {
	roots := newCARoots(t)
	ca1, ca2 := newCAPEM(t, "ca1"), newCAPEM(t, "ca2")
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, []byte(ca1), 0o644); err != nil {
		t.Fatal(err)
	}
	p := newWSPairWith(t, nil, &wsFakeHost{}, usableWSPolicy(), func(c *Client) {
		c.cfg.CACertPath = caPath
		c.fleetStore = fleetsig.NewFileStore(t.TempDir())
		c.fleet = fleetsig.New(fleetsig.Options{AgentID: wsAgentID, Mode: fleetsig.ModeRequired, Keys: roots.keys, Store: c.fleetStore,
			CurrentGatewayCAs: c.currentGatewayCAs})
	})

	// one root cannot widen the set: ca.pem stays
	p.pushFrame(t, roots.frame(t, 1, []string{ca1, ca2}, false))
	time.Sleep(300 * time.Millisecond)
	if b, _ := os.ReadFile(caPath); strings.Contains(string(b), strings.TrimSpace(ca2)) {
		t.Fatal("a frame with one root changed ca.pem")
	}
	// two roots can
	p.pushFrame(t, roots.frame(t, 1, []string{ca1, ca2}, true))
	deadline := time.Now().Add(3 * time.Second)
	var got string
	for time.Now().Before(deadline) {
		b, _ := os.ReadFile(caPath)
		got = string(b)
		if strings.Contains(got, strings.TrimSpace(ca2)) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(got, strings.TrimSpace(ca1)) || !strings.Contains(got, strings.TrimSpace(ca2)) {
		t.Fatalf("ca.pem does not hold both CAs after a two-root frame:\n%s", got)
	}
	if prev, err := os.ReadFile(caPath + ".prev"); err != nil || strings.Contains(string(prev), strings.TrimSpace(ca2)) {
		t.Fatalf("ca.pem.prev should hold the old file: %v", err)
	}
	if fi, _ := os.Stat(caPath); fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", fi.Mode())
	}
	// the status the agent reports carries the epoch and both fingerprints
	st := p.client.fleet.Status("t")
	if st.CAEpoch != 1 || len(st.CAFps) != 2 {
		t.Fatalf("status %+v", st)
	}
}

func TestReconcileFinishesAnInterruptedWriteButNeverOverwritesANewerEnrolment(t *testing.T) {
	roots := newCARoots(t)
	ca1, ca2, ca3 := newCAPEM(t, "ca1"), newCAPEM(t, "ca2"), newCAPEM(t, "ca3")
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	store := fleetsig.NewFileStore(t.TempDir())
	_ = os.WriteFile(caPath, []byte(ca1), 0o644)
	mk := func() *Client {
		c := &Client{cfg: &config.Config{AgentID: wsAgentID, CACertPath: caPath}}
		c.fleetStore = store
		c.fleet = fleetsig.New(fleetsig.Options{AgentID: wsAgentID, Mode: fleetsig.ModeRequired, Keys: roots.keys, Store: store,
			CurrentGatewayCAs: c.currentGatewayCAs})
		return c
	}
	c := mk()
	// the decision is taken (state written) but the file write never happened
	res := c.fleet.Process(roots.frame(t, 5, []string{ca1, ca2}, true))
	if !res.Accepted {
		t.Fatalf("setup: %v", res)
	}
	if b, _ := os.ReadFile(caPath); strings.Contains(string(b), strings.TrimSpace(ca2)) {
		t.Fatal("setup: the file must still be old")
	}
	c = mk() // restart
	c.reconcileGatewayCA()
	if b, _ := os.ReadFile(caPath); !strings.Contains(string(b), strings.TrimSpace(ca2)) {
		t.Fatalf("the interrupted write was not finished:\n%s", b)
	}
	// a fresh enrolment wrote a CA the set does not know: a restart must not undo it
	_ = os.WriteFile(caPath, []byte(ca3), 0o644)
	c = mk()
	c.reconcileGatewayCA()
	if b, _ := os.ReadFile(caPath); strings.TrimSpace(string(b)) != strings.TrimSpace(ca3) {
		t.Fatalf("reconcile overwrote a ca.pem that holds a CA outside the set:\n%s", b)
	}
}

func TestWriteCAFileIsIdempotent(t *testing.T) {
	ca1 := newCAPEM(t, "ca1")
	path := filepath.Join(t.TempDir(), "ca.pem")
	if changed, err := writeCAFile(path, []string{ca1}); err != nil || !changed {
		t.Fatalf("first write: %v %v", changed, err)
	}
	if changed, err := writeCAFile(path, []string{ca1}); err != nil || changed {
		t.Fatalf("same content: %v %v", changed, err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
}

// A handshake verified through a CA leaves that CA's fingerprint with the verifier: it is what lets the agent refuse a gateway_ca set that
// would drop the CA the gateway is reached through.
func TestNoteGatewayRootRecordsTheCAThatVerifiedTheHandshake(t *testing.T) {
	roots := newCARoots(t)
	// a CA and a server certificate under it
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "gw"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTpl, caCert, &leafKey.PublicKey, caKey)

	upgrader := websocket.Upgrader{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if conn, err := upgrader.Upgrade(w, r, nil); err == nil {
			defer conn.Close()
			_, _, _ = conn.ReadMessage()
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	srv.StartTLS()
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	conn, _, err := newDialer(&tls.Config{RootCAs: pool}).Dial("wss"+strings.TrimPrefix(srv.URL, "https"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	c := &Client{cfg: &config.Config{AgentID: wsAgentID}}
	store := fleetsig.NewFileStore(t.TempDir())
	c.fleet = fleetsig.New(fleetsig.Options{AgentID: wsAgentID, Mode: fleetsig.ModeRequired, Keys: roots.keys, Store: store})
	c.noteGatewayRoot(conn)
	if _, _, lr := c.fleet.GatewayCA(); lr != fleetsig.CAFingerprint(caDER) {
		t.Fatalf("last root %q, want %q", lr, fleetsig.CAFingerprint(caDER))
	}
}
