package cmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func selfSigned(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "agent_1"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
	}, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ca"}}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestNewEnrollKeyMakesAValidSelfSignedCSR(t *testing.T) {
	key, csrPEM, err := newEnrollKey("host-1")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("not a CSR: %q", csrPEM)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("proof of possession: %v", err)
	}
	if !key.PublicKey.Equal(csr.PublicKey) {
		t.Error("the CSR must carry the public key of the generated key")
	}
	if strings.Contains(csrPEM, "PRIVATE") {
		t.Error("the request must not contain private key material")
	}
}

func TestCertMatchesKey(t *testing.T) {
	key, _, _ := newEnrollKey("h")
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := certMatchesKey(selfSigned(t, key), key); err != nil {
		t.Errorf("own certificate: %v", err)
	}
	if err := certMatchesKey(selfSigned(t, other), key); err == nil {
		t.Error("a certificate for another key must be refused")
	}
	if err := certMatchesKey("junk", key); err == nil {
		t.Error("junk must be refused")
	}
}

func TestEncodedKeyLoadsWithTheCertificate(t *testing.T) {
	key, _, _ := newEnrollKey("h")
	keyPEM, err := encodeKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair([]byte(selfSigned(t, key)), []byte(keyPEM)); err != nil {
		t.Fatalf("tls cannot load the written key: %v", err)
	}
}
