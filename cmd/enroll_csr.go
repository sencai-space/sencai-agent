package cmd

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
)

// SEC-17: the agent makes its own private key and enrolls with a certificate signing request, so the gateway signs the
// public key and never sees the private one. The key stays in memory until the gateway has answered, and is written to
// disk (0600) only together with the certificate.

// newEnrollKey makes the agent's key (ECDSA P-256) and the PEM PKCS#10 request for it. The subject only names the host;
// the gateway ignores it and puts the agent id it assigned into the certificate.
func newEnrollKey(hostname string) (*ecdsa.PrivateKey, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("generate agent key: %w", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: hostname, Organization: []string{"Sencai Agent"}},
	}, key)
	if err != nil {
		return nil, "", fmt.Errorf("create certificate request: %w", err)
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// encodeKeyPEM is the PKCS#8 PEM of the agent key, as written to key.pem (tls.LoadX509KeyPair reads it).
func encodeKeyPEM(key *ecdsa.PrivateKey) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", fmt.Errorf("encode agent key: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// certMatchesKey checks that the certificate the gateway returned is for OUR public key: a gateway that signed some
// other key would leave this host with a certificate it cannot use (or, worse, a key it did not make).
func certMatchesKey(certPEM string, key *ecdsa.PrivateKey) error {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return fmt.Errorf("the issued certificate is not PEM")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("the issued certificate cannot be parsed: %w", err)
	}
	pub, ok := c.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(key.Public()) {
		return fmt.Errorf("the issued certificate is not for the key this agent generated")
	}
	return nil
}
