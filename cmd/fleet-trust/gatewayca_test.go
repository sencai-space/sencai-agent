package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

// writeTestCA writes a self-signed CA certificate (valid around tNow) and returns the path and its fingerprint.
func writeTestCA(t *testing.T, dir, name string) (path, fp string) {
	t.Helper()
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: tNow.Add(-time.Hour), NotAfter: tNow.Add(5 * 365 * 24 * time.Hour), KeyUsage: x509.KeyUsageCertSign,
		BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &pk.PublicKey, pk)
	if err != nil {
		t.Fatal(err)
	}
	path = dir + "/" + name + ".pem"
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	return path, fleetsig.CAFingerprint(der)
}

func TestCABuildSignVerifyShowRoundTrip(t *testing.T) {
	f := newFixture(t)
	ca1, fp1 := writeTestCA(t, f.dir, "ca1")
	ca2, fp2 := writeTestCA(t, f.dir, "ca2")
	out := f.path("gateway-ca.json")

	b := run(t, "", "ca-build", "--roots", f.rootsPath, "--primary-root", f.a.pubPath, "--epoch", "1", "--why", "add the second gateway CA",
		"--ca", ca1, "--ca", ca2, "--out", out).mustOK(t)
	for _, want := range []string{fp1, fp2, "payload sha256", "COMPLETE"} {
		if !strings.Contains(b.stdout, want) {
			t.Fatalf("ca-build output lacks %q:\n%s", want, b.stdout)
		}
	}
	// not a frame yet
	run(t, "", "verify", "--roots", f.rootsPath, "--in", out).mustFail(t, "no signature of its primary root")
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.a.keyPath).mustOK(t)

	// one root: an agent that trusts ca1 only would refuse to add ca2
	cur := f.path("current-ca.pem")
	data, _ := os.ReadFile(ca1)
	_ = os.WriteFile(cur, data, 0o644)
	run(t, "", "verify", "--roots", f.rootsPath, "--in", out, "--current-ca", cur, "--last-root", fp1).
		mustFail(t, "insufficient_signatures")

	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.b.keyPath).mustOK(t)
	v := run(t, "", "verify", "--roots", f.rootsPath, "--in", out, "--current-ca", cur, "--last-root", fp1).mustOK(t)
	if !strings.Contains(v.stdout, "ACCEPTED") || !strings.Contains(v.stdout, "exactly 2") {
		t.Fatalf("verify: %s", v.stdout)
	}
	s := run(t, "", "show", "--roots", f.rootsPath, "--in", out).mustOK(t)
	if !strings.Contains(s.stdout, "gateway_ca") || !strings.Contains(s.stdout, fp2) || strings.Count(s.stdout, "valid") < 2 {
		t.Fatalf("show: %s", s.stdout)
	}
	// the agent's own verifier agrees with the tool (the frame is what an agent receives)
	rb, _ := os.ReadFile(f.rootsPath)
	ks, err := fleetsig.ParseKeySet(rb, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(out)
	ag := fleetsig.New(fleetsig.Options{AgentID: "a1b2c3d4e5f60718293a4b5c6d7e8f90", Mode: "required", Keys: ks, Store: &fleetsig.MemStore{},
		Now: func() time.Time { return tNow }, CurrentGatewayCAs: func() []string { return []string{fp1} }})
	if r := ag.Process(raw); !r.Accepted || r.GatewayCA == nil || len(r.GatewayCA.PEMs) != 2 {
		t.Fatalf("the agent refused the frame the tool built: %+v", r)
	}
}

func TestCAVerifyShowsTheNoBrickRefusal(t *testing.T) {
	f := newFixture(t)
	ca1, fp1 := writeTestCA(t, f.dir, "ca1")
	ca2, fp2 := writeTestCA(t, f.dir, "ca2")
	out := f.path("drop-ca1.json")
	run(t, "", "ca-build", "--roots", f.rootsPath, "--primary-root", f.a.pubPath, "--epoch", "2", "--why", "retire ca1", "--ca", ca2, "--out", out).mustOK(t)
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.a.keyPath).mustOK(t)
	cur := f.path("cur.pem")
	b1, _ := os.ReadFile(ca1)
	b2, _ := os.ReadFile(ca2)
	_ = os.WriteFile(cur, append(b1, b2...), 0o644)
	// the agent still reached the gateway through ca1
	run(t, "", "verify", "--roots", f.rootsPath, "--in", out, "--current-ca", cur, "--last-root", fp1).mustFail(t, "would_lose_gateway")
	// after it has met the gateway through ca2, one root is enough to drop ca1
	run(t, "", "verify", "--roots", f.rootsPath, "--in", out, "--current-ca", cur, "--last-root", fp2).mustOK(t)
}

func TestCABuildRefusesBadInput(t *testing.T) {
	f := newFixture(t)
	good, _ := writeTestCA(t, f.dir, "ca")
	notCA := f.path("leaf.pem")
	pk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "leaf"}, NotBefore: tNow.Add(-time.Hour), NotAfter: tNow.Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &pk.PublicKey, pk)
	_ = os.WriteFile(notCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	out := f.path("x.json")
	base := []string{"ca-build", "--roots", f.rootsPath, "--primary-root", f.a.pubPath, "--epoch", "1", "--out", out}
	run(t, "", base...).mustFail(t, "at least one --ca")
	run(t, "", append(base, "--ca", notCA)...).mustFail(t, "not a CA certificate")
	run(t, "", append(base, "--ca", good, "--ca", good)...).mustFail(t, "bad_ca_set")
	run(t, "", append(base[:6], "--epoch", "0", "--out", out, "--ca", good)...).mustFail(t, "--epoch")
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a refused build wrote a file")
	}
}
