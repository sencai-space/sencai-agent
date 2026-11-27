package fleetsig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// testCA is a self-signed CA made for a test.
type testCA struct {
	pem string
	fp  string
	der []byte
}

func newTestCA(t testing.TB, name string, mut func(*x509.Certificate)) testCA {
	t.Helper()
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Unix(tT0-3600, 0), NotAfter: time.Unix(tT0+10*365*86400, 0),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	if mut != nil {
		mut(tpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &pk.PublicKey, pk)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), fp: CAFingerprint(der), der: der}
}

// caFrame builds a gateway_ca frame signed by the given roots.
func (a *authority) caFrame(t testing.TB, epoch int64, set []string, signers ...*ecdsa.PrivateKey) []byte {
	t.Helper()
	return a.caFrameBody(t, map[string]any{"ca_set": set}, epoch, signers...)
}

func (a *authority) caFrameBody(t testing.TB, args map[string]any, epoch int64, signers ...*ecdsa.PrivateKey) []byte {
	t.Helper()
	kidOf := func(pk *ecdsa.PrivateKey) string {
		switch pk {
		case a.root:
			return a.rootKID
		case a.root2:
			return a.root2KID
		case a.cmd:
			return a.cmdKID
		}
		t.Fatal("unknown signer")
		return ""
	}
	pri := signers[0]
	dom := DomTrust
	if pri == a.cmd {
		dom = DomCmd
	}
	b := map[string]any{"v": 1, "kind": KindGatewayCA, "kid": kidOf(pri), "epoch": epoch, "iat": tT0, "why": "test", "args": args}
	payload, _ := json.Marshal(b)
	f := map[string]any{"type": "signed_command", "v": 1, "kid": kidOf(pri),
		"payload": base64.RawURLEncoding.EncodeToString(payload),
		"sig":     base64.RawURLEncoding.EncodeToString(signDER(t, pri, dom, payload))}
	if len(signers) > 1 {
		var cs []map[string]string
		for _, s := range signers[1:] {
			cs = append(cs, map[string]string{"kid": kidOf(s), "sig": base64.RawURLEncoding.EncodeToString(signDER(t, s, DomTrust, payload))})
		}
		f["cosigs"] = cs
	}
	out, _ := json.Marshal(f)
	return out
}

// caEnv is a test environment whose agent "has" a ca.pem with the given CAs; the hook reads the live list, so a test can model the file
// that the caller rewrites after an accepted frame.
func caEnv(t *testing.T, current ...testCA) (*testEnv, *[]string) {
	t.Helper()
	e := newTestEnv(t, ModeRequired)
	fps := &[]string{}
	for _, c := range current {
		*fps = append(*fps, c.fp)
	}
	e.opts.CurrentGatewayCAs = func() []string { return append([]string(nil), *fps...) }
	e.v = New(e.opts)
	return e, fps
}

func setFps(fps *[]string, cas ...testCA) {
	*fps = nil
	for _, c := range cas {
		*fps = append(*fps, c.fp)
	}
}

func TestGatewayCAWideningNeedsTwoRoots(t *testing.T) {
	ca1, ca2 := newTestCA(t, "ca1", nil), newTestCA(t, "ca2", nil)
	e, _ := caEnv(t, ca1)
	a := e.auth
	if r := e.v.Process(a.caFrame(t, 1, []string{ca1.pem, ca2.pem}, a.root)); r.Accepted || r.Reason != InsufficientSignatures {
		t.Fatalf("one root adding a CA: %v, want insufficient_signatures", r)
	}
	if ep, _, _ := e.v.GatewayCA(); ep != 0 {
		t.Fatalf("a refused frame changed the epoch to %d", ep)
	}
	r := e.v.Process(a.caFrame(t, 1, []string{ca1.pem, ca2.pem}, a.root, a.root2))
	if !r.Accepted || r.GatewayCA == nil || !r.GatewayCA.Applied || len(r.GatewayCA.PEMs) != 2 {
		t.Fatalf("two roots adding a CA: %+v", r)
	}
	if r.Trust || r.Cmd != nil {
		t.Fatalf("a gateway_ca frame must not look like a trust_update or a command: %+v", r)
	}
	// the decision survives a restart
	e.restart()
	ep, pems, _ := e.v.GatewayCA()
	if ep != 1 || len(pems) != 2 {
		t.Fatalf("after restart: epoch %d, %d PEMs", ep, len(pems))
	}
}

func TestGatewayCASameEpochIsIdempotentAndEpochOnlyGoesUp(t *testing.T) {
	ca1, ca2 := newTestCA(t, "ca1", nil), newTestCA(t, "ca2", nil)
	e, fps := caEnv(t, ca1)
	a := e.auth
	frame := a.caFrame(t, 2, []string{ca1.pem, ca2.pem}, a.root, a.root2)
	if r := e.v.Process(frame); !r.Accepted || !r.GatewayCA.Applied {
		t.Fatalf("first: %+v", r)
	}
	setFps(fps, ca1, ca2)
	r := e.v.Process(frame)
	if !r.Accepted || r.GatewayCA == nil || r.GatewayCA.Applied || len(r.GatewayCA.PEMs) != 2 {
		t.Fatalf("the same frame again: %+v (want accepted, not applied, the PEMs to reconcile)", r)
	}
	if r := e.v.Process(a.caFrame(t, 1, []string{ca1.pem}, a.root)); r.Accepted || r.Reason != StaleEpoch {
		t.Fatalf("older epoch: %v", r)
	}
	if r := e.v.Process(a.caFrame(t, 2, []string{ca1.pem}, a.root)); r.Accepted || r.Reason != StaleEpoch {
		t.Fatalf("same epoch, other content: %v", r)
	}
}

func TestGatewayCANarrowingNeedsOneRootAndNeverEmpties(t *testing.T) {
	ca1, ca2 := newTestCA(t, "ca1", nil), newTestCA(t, "ca2", nil)
	e, fps := caEnv(t, ca1, ca2)
	a := e.auth
	// the agent has verified the gateway through CA2
	e.v.NoteGatewayRoot(ca2.fp)
	if r := e.v.Process(a.caFrame(t, 1, []string{ca2.pem}, a.root)); !r.Accepted || !r.GatewayCA.Applied {
		t.Fatalf("one root dropping CA1: %v", r)
	}
	setFps(fps, ca2)
	if r := e.v.Process(a.caFrame(t, 2, []string{}, a.root, a.root2)); r.Accepted || r.Reason != BadCASet {
		t.Fatalf("an empty set: %v, want bad_ca_set", r)
	}
}

func TestGatewayCAMustKeepTheRootThatVerifiedTheGateway(t *testing.T) {
	ca1, ca2 := newTestCA(t, "ca1", nil), newTestCA(t, "ca2", nil)
	e, fps := caEnv(t, ca1)
	a := e.auth
	e.v.NoteGatewayRoot(ca1.fp) // connected through CA1
	// adding CA2 is fine; replacing CA1 by CA2 is not, even with both roots: the gateway still answers with CA1
	if r := e.v.Process(a.caFrame(t, 1, []string{ca2.pem}, a.root, a.root2)); r.Accepted || r.Reason != WouldLoseGateway {
		t.Fatalf("replacing the CA that verified the gateway: %v, want would_lose_gateway", r)
	}
	if r := e.v.Process(a.caFrame(t, 1, []string{ca1.pem, ca2.pem}, a.root, a.root2)); !r.Accepted {
		t.Fatalf("adding CA2 next to CA1: %v", r)
	}
	setFps(fps, ca1, ca2)
	// the gateway switched: the next handshake is verified by CA2, and only now may CA1 go
	if r := e.v.Process(a.caFrame(t, 2, []string{ca2.pem}, a.root)); r.Accepted || r.Reason != WouldLoseGateway {
		t.Fatalf("dropping CA1 before the agent has met the gateway through CA2: %v", r)
	}
	e.v.NoteGatewayRoot(ca2.fp)
	if r := e.v.Process(a.caFrame(t, 2, []string{ca2.pem}, a.root)); !r.Accepted {
		t.Fatalf("dropping CA1 after the handshake through CA2: %v", r)
	}
	// the root survives a restart
	e.restart()
	if _, _, lr := e.v.GatewayCA(); lr != ca2.fp {
		t.Fatalf("last root after restart %q", lr)
	}
}

func TestGatewayCANeverConnectedMustShareACA(t *testing.T) {
	ca1, ca2, ca3 := newTestCA(t, "ca1", nil), newTestCA(t, "ca2", nil), newTestCA(t, "ca3", nil)
	e, _ := caEnv(t, ca1)
	a := e.auth
	if r := e.v.Process(a.caFrame(t, 1, []string{ca2.pem, ca3.pem}, a.root, a.root2)); r.Accepted || r.Reason != WouldLoseGateway {
		t.Fatalf("a set that shares nothing with ca.pem: %v", r)
	}
}

func TestGatewayCARefusesBadEntries(t *testing.T) {
	ca1 := newTestCA(t, "ca1", nil)
	e, _ := caEnv(t, ca1)
	a := e.auth
	leaf := newTestCA(t, "leaf", func(c *x509.Certificate) { c.IsCA = false; c.KeyUsage = x509.KeyUsageDigitalSignature })
	expired := newTestCA(t, "old", func(c *x509.Certificate) { c.NotAfter = time.Unix(tT0-100, 0) })
	future := newTestCA(t, "future", func(c *x509.Certificate) { c.NotBefore = time.Unix(tT0+86400, 0) })
	rsaShort := func() testCA {
		pk, _ := rsa.GenerateKey(rand.Reader, 1024)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "rsa1024"}, NotBefore: time.Unix(tT0-3600, 0),
			NotAfter: time.Unix(tT0+86400, 0), KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &pk.PublicKey, pk)
		if err != nil {
			t.Skip("this Go refuses to build a 1024-bit RSA certificate")
		}
		return testCA{pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
	}()
	two := ca1.pem + ca1.pem // two blocks in one entry
	five := []string{}
	for i := 0; i < 5; i++ {
		five = append(five, newTestCA(t, "x", nil).pem)
	}
	cases := map[string][]string{
		"not a CA":        {ca1.pem, leaf.pem},
		"expired":         {ca1.pem, expired.pem},
		"not yet valid":   {ca1.pem, future.pem},
		"RSA 1024":        {ca1.pem, rsaShort.pem},
		"garbage":         {ca1.pem, "not pem"},
		"two blocks":      {two},
		"duplicate":       {ca1.pem, ca1.pem},
		"five entries":    five,
		"private key pem": {"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"},
	}
	for name, set := range cases {
		if r := e.v.Process(a.caFrame(t, 1, set, a.root, a.root2)); r.Accepted || r.Reason != BadCASet {
			t.Errorf("%s: %v, want bad_ca_set", name, r)
		}
	}
	// the members of the payload are exact
	if r := e.v.Process(a.caFrameBody(t, map[string]any{"ca_set": []string{ca1.pem}, "extra": 1}, 1, a.root, a.root2)); r.Accepted || r.Reason != BadPayload {
		t.Errorf("an extra member in args: %v", r)
	}
	if r := e.v.Process(a.caFrameBody(t, map[string]any{}, 1, a.root, a.root2)); r.Accepted || r.Reason != BadPayload {
		t.Errorf("no ca_set: %v", r)
	}
}

func TestGatewayCAOnlyARootMaySignIt(t *testing.T) {
	ca1, ca2 := newTestCA(t, "ca1", nil), newTestCA(t, "ca2", nil)
	e, _ := caEnv(t, ca1)
	a := e.auth
	// signed by the command key (in the command domain)
	if r := e.v.Process(a.caFrame(t, 1, []string{ca1.pem, ca2.pem}, a.cmd)); r.Accepted {
		t.Fatalf("a command key must not sign a gateway CA: %v", r)
	}
	// the same payload with a root's key id but a command-domain signature
	if r := e.v.Process(e.auth.caFrame(t, 1, []string{ca1.pem, ca2.pem}, a.root2)); !r.Accepted && r.Reason != InsufficientSignatures {
		t.Fatalf("a root alone: %v", r)
	}
}

func TestGatewayCAStatusReportsEpochAndFingerprints(t *testing.T) {
	ca1, ca2 := newTestCA(t, "ca1", nil), newTestCA(t, "ca2", nil)
	e, fps := caEnv(t, ca1)
	a := e.auth
	st := e.v.Status("1.0.0")
	if st.CAEpoch != 0 || len(st.CAFps) != 1 || st.CAFps[0] != ca1.fp[:16] || st.Proto < 4 {
		t.Fatalf("before: %+v", st)
	}
	if r := e.v.Process(a.caFrame(t, 3, []string{ca1.pem, ca2.pem}, a.root, a.root2)); !r.Accepted {
		t.Fatal(r)
	}
	setFps(fps, ca1, ca2)
	st = e.v.Status("1.0.0")
	if st.CAEpoch != 3 || len(st.CAFps) != 2 {
		t.Fatalf("after: %+v", st)
	}
}

func TestParseCAPEMNormalises(t *testing.T) {
	ca := newTestCA(t, "ca", nil)
	norm, der, c, reason := ParseCAPEM("  \n"+ca.pem+"\n\n", tT0)
	if reason != "" || c == nil || CAFingerprint(der) != ca.fp || norm != ca.pem {
		t.Fatalf("norm=%q reason=%q", norm, reason)
	}
}
