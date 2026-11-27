package credstore

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T) testCA {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return testCA{cert: c, key: key, pool: pool}
}

// issue makes a client certificate for key with the given validity window.
func (ca testCA) issue(t *testing.T, agentID string, key *rsa.PrivateKey, notBefore, notAfter time.Time) string {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: agentID},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func pairFor(t *testing.T, ca testCA, agentID string, valid time.Duration) (certPEM, keyPEM string, key *rsa.PrivateKey) {
	t.Helper()
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	kp, err := EncodeKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	return ca.issue(t, agentID, key, time.Now().Add(-time.Minute), time.Now().Add(valid)), kp, key
}

func setup(t *testing.T) (Paths, testCA, string, string) {
	t.Helper()
	dir := t.TempDir()
	p := Paths{Cert: filepath.Join(dir, "cert.pem"), Key: filepath.Join(dir, "key.pem")}
	ca := newTestCA(t)
	c, k, _ := pairFor(t, ca, "agent-1", time.Hour)
	if err := os.WriteFile(p.Cert, []byte(c), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.Key, []byte(k), 0o600); err != nil {
		t.Fatal(err)
	}
	return p, ca, c, k
}

func serial(t *testing.T, p Paths) string {
	t.Helper()
	pair, err := Load(p, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return pair.Leaf.SerialNumber.String()
}

func TestInstallKeepsThePreviousPairUntilConfirmed(t *testing.T) {
	p, ca, _, _ := setup(t)
	oldSerial := serial(t, p)
	nc, nk, _ := pairFor(t, ca, "agent-1", 2*time.Hour)

	if err := Install(p, nc, nk); err != nil {
		t.Fatal(err)
	}
	if serial(t, p) == oldSerial {
		t.Fatal("the renewed pair is not the one in use")
	}
	if !HasPrev(p) {
		t.Fatal("the replaced pair must be kept until the new one has connected")
	}
	info, err := os.Stat(p.Key)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the key must be 0600: %v %v", info, err)
	}
	if err := Rollback(p, time.Now()); err != nil {
		t.Fatal(err)
	}
	if serial(t, p) != oldSerial || HasPrev(p) {
		t.Fatal("rollback must bring the old pair back and leave nothing behind")
	}

	// And the confirmed path: the old private key is deleted.
	if err := Install(p, nc, nk); err != nil {
		t.Fatal(err)
	}
	Confirm(p)
	if HasPrev(p) {
		t.Fatal("Confirm must delete the replaced pair")
	}
	for _, f := range []string{p.certPrev(), p.keyPrev(), p.certNew(), p.keyNew()} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatalf("%s survived Confirm", f)
		}
	}
}

func TestInstallRefusesAMismatchedPairAndChangesNothing(t *testing.T) {
	p, ca, _, _ := setup(t)
	before := serial(t, p)
	nc, _, _ := pairFor(t, ca, "agent-1", time.Hour)
	_, otherKey, _ := pairFor(t, ca, "agent-1", time.Hour) // a key that does not belong to nc
	if err := Install(p, nc, otherKey); err == nil {
		t.Fatal("a certificate with someone else's key was installed")
	}
	if serial(t, p) != before || HasPrev(p) {
		t.Fatal("a refused install changed the pair in use")
	}
	for _, f := range []string{p.certNew(), p.keyNew()} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatalf("%s left behind", f)
		}
	}
}

// TestACrashAtAnyStepOfInstallLeavesAUsablePair simulates the process dying after every step of Install and checks that Load finds a
// usable pair and that Recover puts it under the normal names.
func TestACrashAtAnyStepOfInstallLeavesAUsablePair(t *testing.T) {
	ca := newTestCA(t)
	oldC, oldK, _ := pairFor(t, ca, "agent-1", time.Hour)
	newC, newK, _ := pairFor(t, ca, "agent-1", 2*time.Hour)
	oldLeaf, _ := ParseLeaf([]byte(oldC))
	newLeaf, _ := ParseLeaf([]byte(newC))

	// The states after each step; exactly the files Install leaves on disk at that moment.
	steps := []struct {
		name  string
		files map[string]string // suffix -> content ("" suffix = in use)
		want  string            // serial that must be used
	}{
		{"before anything", map[string]string{"c": oldC, "k": oldK}, oldLeaf.SerialNumber.String()},
		{"cert.new written", map[string]string{"c": oldC, "k": oldK, "c.new": newC}, oldLeaf.SerialNumber.String()},
		{"both .new written", map[string]string{"c": oldC, "k": oldK, "c.new": newC, "k.new": newK}, oldLeaf.SerialNumber.String()},
		{"the pair in use moved to .prev", map[string]string{"c.new": newC, "k.new": newK, "c.prev": oldC, "k.prev": oldK}, newLeaf.SerialNumber.String()},
		{"only the key moved into place", map[string]string{"k": newK, "c.new": newC, "c.prev": oldC, "k.prev": oldK}, newLeaf.SerialNumber.String()},
		{"done", map[string]string{"c": newC, "k": newK, "c.prev": oldC, "k.prev": oldK}, newLeaf.SerialNumber.String()},
	}
	for _, st := range steps {
		t.Run(st.name, func(t *testing.T) {
			dir := t.TempDir()
			p := Paths{Cert: filepath.Join(dir, "cert.pem"), Key: filepath.Join(dir, "key.pem")}
			name := map[string]string{"c": p.Cert, "k": p.Key, "c.new": p.certNew(), "k.new": p.keyNew(), "c.prev": p.certPrev(), "k.prev": p.keyPrev()}
			for k, v := range st.files {
				if err := os.WriteFile(name[k], []byte(v), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			pair, err := Load(p, time.Now())
			if err != nil {
				t.Fatalf("no usable pair after a crash at %q: %v", st.name, err)
			}
			if got := pair.Leaf.SerialNumber.String(); got != st.want {
				t.Fatalf("used serial %s, want %s", got, st.want)
			}
			if _, err := Recover(p, time.Now()); err != nil {
				t.Fatal(err)
			}
			if got := serial(t, Paths{Cert: p.Cert, Key: p.Key}); got != st.want {
				t.Fatalf("after Recover the pair in use has serial %s, want %s", got, st.want)
			}
			// The normal names now hold a whole pair.
			if _, _, ok := usable(candidate{p.Cert, p.Key}, time.Now()); !ok {
				t.Fatal("Recover left the normal names without a whole pair")
			}
		})
	}
}

func TestAnExpiredPairIsNotUsedAndRollbackRefusesIt(t *testing.T) {
	dir := t.TempDir()
	p := Paths{Cert: filepath.Join(dir, "cert.pem"), Key: filepath.Join(dir, "key.pem")}
	ca := newTestCA(t)
	key, _ := NewKey()
	kp, _ := EncodeKeyPEM(key)
	expired := ca.issue(t, "agent-1", key, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	_ = os.WriteFile(p.Cert, []byte(expired), 0o644)
	_ = os.WriteFile(p.Key, []byte(kp), 0o600)
	if _, err := Load(p, time.Now()); err == nil {
		t.Fatal("an expired certificate was used")
	}
	// A previous pair that has expired is not a way back.
	_ = os.WriteFile(p.certPrev(), []byte(expired), 0o644)
	_ = os.WriteFile(p.keyPrev(), []byte(kp), 0o600)
	if err := Rollback(p, time.Now()); err == nil {
		t.Fatal("rolled back to an expired certificate")
	}
}

func TestVerifyChecksTheKeyTheNameTheChainAndTheUse(t *testing.T) {
	ca := newTestCA(t)
	otherCA := newTestCA(t)
	key, _ := NewKey()
	otherKey, _ := NewKey()
	now := time.Now()
	good := ca.issue(t, "agent-1", key, now.Add(-time.Minute), now.Add(time.Hour))

	if _, err := Verify(good, key, "agent-1", ca.pool, now); err != nil {
		t.Fatalf("a good certificate was refused: %v", err)
	}
	cases := map[string]func() error{
		"another key":   func() error { _, err := Verify(good, otherKey, "agent-1", ca.pool, now); return err },
		"another agent": func() error { _, err := Verify(good, key, "agent-2", ca.pool, now); return err },
		"another CA":    func() error { _, err := Verify(good, key, "agent-1", otherCA.pool, now); return err },
		"expired":       func() error { _, err := Verify(good, key, "agent-1", ca.pool, now.Add(2*time.Hour)); return err },
		"not PEM":       func() error { _, err := Verify("nonsense", key, "agent-1", ca.pool, now); return err },
	}
	for name, f := range cases {
		if f() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A certificate for a server (no client authentication) is refused.
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "agent-1"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	serverOnly := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if _, err := Verify(serverOnly, key, "agent-1", ca.pool, now); err == nil {
		t.Error("a server-only certificate was accepted for client authentication")
	}
}

func TestVerifyToleratesASmallClockSkewButNotALargeOne(t *testing.T) {
	ca := newTestCA(t)
	key, _ := NewKey()
	now := time.Now()
	// The gateway's clock is 3 minutes ahead of this host's: NotBefore is "in the future" for us.
	skewed := ca.issue(t, "agent-1", key, now.Add(3*time.Minute), now.Add(time.Hour))
	if _, err := Verify(skewed, key, "agent-1", ca.pool, now); err != nil {
		t.Fatalf("a certificate that is 3 minutes ahead of this clock was refused: %v", err)
	}
	far := ca.issue(t, "agent-1", key, now.Add(2*time.Hour), now.Add(3*time.Hour))
	if _, err := Verify(far, key, "agent-1", ca.pool, now); err == nil {
		t.Fatal("a certificate that starts in two hours was accepted")
	}
	// Expiry is not relaxed.
	expired := ca.issue(t, "agent-1", key, now.Add(-2*time.Hour), now.Add(-time.Minute))
	if _, err := Verify(expired, key, "agent-1", ca.pool, now); err == nil {
		t.Fatal("an expired certificate was accepted")
	}
}

func TestNewCSRCarriesTheKeyAndOnlyAHostname(t *testing.T) {
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := NewCSR(key, "host-1")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatalf("the request is not valid: %v", err)
	}
	if !csr.PublicKey.(*rsa.PublicKey).Equal(&key.PublicKey) || key.N.BitLen() != KeyBits {
		t.Fatal("the request does not carry the new 2048 bit key")
	}
}
