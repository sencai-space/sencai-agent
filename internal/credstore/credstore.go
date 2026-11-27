// Package credstore keeps the agent's client certificate and private key on disk and replaces them without ever leaving the host
// without a usable pair (VULN-59, renewal of the agent client certificate).
//
// The pair lives in the two files the config names (cert_path, key_path). A renewal installs the new pair with Install:
//
//  1. cert.pem.new and key.pem.new are written and flushed (the key 0600);
//  2. the pair in use moves to cert.pem.prev and key.pem.prev;
//  3. the new pair moves into place.
//
// The process can die between any two of those steps, so Load never trusts the file names: it tries the pairs the files can form,
// in a fixed order, and uses the first one whose key matches its certificate and which has not expired. Recover then puts the winner
// under the normal names. The old pair (.prev) stays until the new one has connected once (Confirm); until then Rollback can put it
// back, which is what saves an agent whose renewed certificate was never activated (it was powered off for longer than the pending
// window). Once confirmed, the old private key is deleted.
package credstore

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ClockSkewTolerance is how far behind the gateway's clock this host's clock may be when a freshly issued certificate is checked.
const ClockSkewTolerance = 10 * time.Minute

// KeyBits is the size of the agent key. The host secret delivery proof is signed with it and the platform accepts RSA of at least
// 2048 bits only.
const KeyBits = 2048

// Paths are the two files of the pair in use.
type Paths struct {
	Cert, Key string
}

func (p Paths) certNew() string  { return p.Cert + ".new" }
func (p Paths) keyNew() string   { return p.Key + ".new" }
func (p Paths) certPrev() string { return p.Cert + ".prev" }
func (p Paths) keyPrev() string  { return p.Key + ".prev" }

// NewKey makes a new agent key.
func NewKey() (*rsa.PrivateKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, KeyBits)
	if err != nil {
		return nil, fmt.Errorf("generate agent key: %w", err)
	}
	return key, nil
}

// NewCSR is the PKCS#10 request (PEM) for key. The subject only names the host: the gateway ignores it and puts the agent id it
// knows into the certificate.
func NewCSR(key *rsa.PrivateKey, hostname string) (string, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: hostname, Organization: []string{"Sencai Agent"}},
	}, key)
	if err != nil {
		return "", fmt.Errorf("create certificate request: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// EncodeKeyPEM is the PKCS#8 PEM of the key (what tls.LoadX509KeyPair reads).
func EncodeKeyPEM(key *rsa.PrivateKey) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", fmt.Errorf("encode agent key: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// ParseLeaf reads the first certificate of a PEM.
func ParseLeaf(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("not a PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// LoadLeaf reads the certificate in the file.
func LoadLeaf(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseLeaf(b)
}

// Verify checks a certificate the gateway returned: it is for OUR key, names OUR agent, chains to the CA we trust, is meant for
// client authentication and is valid now.
func Verify(certPEM string, key *rsa.PrivateKey, agentID string, roots *x509.CertPool, now time.Time) (*x509.Certificate, error) {
	leaf, err := ParseLeaf([]byte(certPEM))
	if err != nil {
		return nil, fmt.Errorf("the issued certificate cannot be read: %w", err)
	}
	pub, ok := leaf.PublicKey.(*rsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("the issued certificate is not for the key this agent generated")
	}
	if leaf.Subject.CommonName != agentID {
		return nil, errors.New("the issued certificate names another agent")
	}
	// The gateway stamps NotBefore with ITS clock. A host whose clock is a few seconds behind would see a certificate it was just
	// handed as "not yet valid" and refuse it on every retry. Skew up to ClockSkewTolerance is allowed here (the connection itself is
	// checked by the gateway, with its own clock); anything else about the validity is checked as it is.
	at := now
	if at.Before(leaf.NotBefore) && leaf.NotBefore.Sub(at) <= ClockSkewTolerance {
		at = leaf.NotBefore
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, fmt.Errorf("the issued certificate does not verify against the trusted CA: %w", err)
	}
	return leaf, nil
}

type candidate struct{ cert, key string }

// candidates are the pairs the files can form, best first: the pair in use, a renewed pair that was written but not yet moved,
// the halves of a move that was interrupted, and the previous pair.
func (p Paths) candidates() []candidate {
	return []candidate{
		{p.Cert, p.Key},
		{p.certNew(), p.keyNew()},
		{p.certNew(), p.Key}, // interrupted after the key moved
		{p.Cert, p.keyNew()}, // interrupted after the certificate moved
		{p.certPrev(), p.keyPrev()},
	}
}

// usable loads a pair and says whether it is whole: the key matches the certificate and the certificate has not expired.
func usable(c candidate, now time.Time) (tls.Certificate, *x509.Certificate, bool) {
	pair, err := tls.LoadX509KeyPair(c.cert, c.key)
	if err != nil {
		return tls.Certificate{}, nil, false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || !now.Before(leaf.NotAfter) {
		return tls.Certificate{}, nil, false
	}
	pair.Leaf = leaf
	return pair, leaf, true
}

// Load returns the pair to use. The error says there is none usable (the agent must enrol again).
func Load(p Paths, now time.Time) (tls.Certificate, error) {
	for _, c := range p.candidates() {
		if pair, _, ok := usable(c, now); ok {
			return pair, nil
		}
	}
	return tls.Certificate{}, fmt.Errorf("no usable client certificate and key in %s and %s (or their .new and .prev): enrol the agent again", p.Cert, p.Key)
}

// Recover puts the pair Load would use under the normal names, after an Install that was interrupted. It is a no-op when the pair in
// use is whole. It reports whether it changed anything.
func Recover(p Paths, now time.Time) (bool, error) {
	cands := p.candidates()
	for i, c := range cands {
		if _, _, ok := usable(c, now); !ok {
			continue
		}
		if i == 0 {
			return false, nil
		}
		// Copy, never rename: the files of the winner may be the only copy of that pair.
		if err := copyFile(c.cert, p.Cert, 0o644); err != nil {
			return false, err
		}
		if err := copyFile(c.key, p.Key, 0o600); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, fmt.Errorf("no usable client certificate and key in %s and %s: enrol the agent again", p.Cert, p.Key)
}

// Install makes (certPEM, keyPEM) the pair in use and keeps the pair it replaces as .prev until Confirm.
func Install(p Paths, certPEM, keyPEM string) error {
	if err := writeSync(p.certNew(), []byte(certPEM), 0o644); err != nil {
		return err
	}
	if err := writeSync(p.keyNew(), []byte(keyPEM), 0o600); err != nil {
		return err
	}
	// The pair must work before anything is moved.
	if _, err := tls.LoadX509KeyPair(p.certNew(), p.keyNew()); err != nil {
		_ = os.Remove(p.certNew())
		_ = os.Remove(p.keyNew())
		return fmt.Errorf("the renewed certificate and key do not form a pair: %w", err)
	}
	// The caller never installs while an earlier renewal is unconfirmed (HasPrev), so .prev is always the pair that was in use.
	if err := os.Rename(p.Cert, p.certPrev()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("keep the previous certificate: %w", err)
	}
	if err := os.Rename(p.Key, p.keyPrev()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("keep the previous key: %w", err)
	}
	if err := os.Rename(p.keyNew(), p.Key); err != nil {
		return fmt.Errorf("install the renewed key: %w", err)
	}
	if err := os.Rename(p.certNew(), p.Cert); err != nil {
		return fmt.Errorf("install the renewed certificate: %w", err)
	}
	return syncDir(filepath.Dir(p.Cert))
}

// HasPrev says whether an unconfirmed renewal is waiting (the replaced pair is still on disk).
func HasPrev(p Paths) bool {
	_, errC := os.Stat(p.certPrev())
	_, errK := os.Stat(p.keyPrev())
	return errC == nil && errK == nil
}

// Confirm deletes the replaced pair: the renewed certificate has connected, the old private key has no further use.
func Confirm(p Paths) {
	_ = os.Remove(p.certPrev())
	_ = os.Remove(p.keyPrev())
	_ = os.Remove(p.certNew())
	_ = os.Remove(p.keyNew())
}

// Rollback puts the replaced pair back in use, for a renewed certificate the gateway did not accept. The renewed pair is removed.
func Rollback(p Paths, now time.Time) error {
	if !HasPrev(p) {
		return errors.New("there is no previous certificate to go back to")
	}
	if _, _, ok := usable(candidate{p.certPrev(), p.keyPrev()}, now); !ok {
		return errors.New("the previous certificate has expired; the agent has to enrol again")
	}
	if err := copyFile(p.certPrev(), p.Cert, 0o644); err != nil {
		return err
	}
	if err := copyFile(p.keyPrev(), p.Key, 0o600); err != nil {
		return err
	}
	Confirm(p)
	return syncDir(filepath.Dir(p.Cert))
}

func writeSync(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("flush %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	return os.Chmod(path, mode)
}

func copyFile(from, to string, mode os.FileMode) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return fmt.Errorf("read %s: %w", from, err)
	}
	tmp := to + ".tmp"
	if err := writeSync(tmp, b, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, to); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace %s: %w", to, err)
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return nil // not fatal: the files are flushed, only the directory entry may lag
	}
	defer d.Close()
	_ = d.Sync()
	return nil
}
