package update

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// pinnedKeysPEM is the public half of the release signing key (GCP KMS
// agent-signing, EC P-256), compiled into the binary.
//
// THIS is the trust anchor of the self-updater. Before it existed the updater
// downloaded cosign.pub from the same bucket as the binary and the signature,
// so whoever could write that bucket could serve a binary, a signature and a
// matching key together and every check passed. The key now travels with the
// binary that is already running on the host; the bucket only supplies the
// signature, which is useless without the private key that never leaves KMS.
//
// The file may hold several PEM blocks: during a key rotation a release
// built with both the old and the new key can still verify artifacts signed
// by either. A file with no usable key (a placeholder, a typo) makes every
// update fail with ErrNoPinnedKey instead of installing unverified code, and
// TestEmbeddedKeyIsUsable plus the release workflow's key check keep a
// placeholder from ever reaching a release.
//
//go:embed cosign.pub
var pinnedKeysPEM []byte

// ErrNoPinnedKey is returned when the agent was built without a usable
// signing key.
var ErrNoPinnedKey = errors.New("this agent build carries no usable release signing key")

// maxSignatureBytes bounds a downloaded .sig file (a base64 DER ECDSA
// signature is under 100 bytes).
const maxSignatureBytes = 8 << 10

// parsePinnedKeys extracts every ECDSA P-256 public key from pemData. Any
// PEM block that is not a valid P-256 PKIX public key is an error rather than
// being skipped: a half-valid key file should be loud, not silently weaker.
func parsePinnedKeys(pemData []byte) ([]*ecdsa.PublicKey, error) {
	var keys []*ecdsa.PublicKey
	rest := pemData
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("unexpected PEM block %q in the pinned key file", block.Type)
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse pinned public key: %w", err)
		}
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok || ec.Curve != elliptic.P256() {
			return nil, errors.New("pinned public key is not an ECDSA P-256 key")
		}
		keys = append(keys, ec)
	}
	if len(keys) == 0 {
		return nil, ErrNoPinnedKey
	}
	return keys, nil
}

// pinnedKeys returns the keys compiled into this binary.
var pinnedKeys = func() ([]*ecdsa.PublicKey, error) { return parsePinnedKeys(pinnedKeysPEM) }

// verifyBlobSignature checks that sigFile (the base64 DER ECDSA signature
// `cosign sign-blob --output-signature` writes, SHA-256 of the blob signed)
// is a valid signature of blobPath by one of keys.
//
// This is what `cosign verify-blob --key cosign.pub --signature ...` checks
// for a key-based signature, minus the transparency-log lookup: the pinned
// key is the trust anchor, and doing it in-process means the agent needs no
// cosign binary on a customer host (and no network path to Rekor) to refuse
// an unsigned update. The Rekor entry only adds public auditability of the
// signing key's use; it does not make a signature more or less authentic.
func verifyBlobSignature(blobPath, sigFile string, keys []*ecdsa.PublicKey) error {
	st, err := os.Stat(sigFile)
	if err != nil {
		return fmt.Errorf("read signature: %w", err)
	}
	if st.Size() > maxSignatureBytes {
		return fmt.Errorf("signature file is %d bytes, more than the %d allowed", st.Size(), maxSignatureBytes)
	}
	raw, err := os.ReadFile(sigFile)
	if err != nil {
		return fmt.Errorf("read signature: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(sig) == 0 {
		return errors.New("signature file is not a base64 signature")
	}

	f, err := os.Open(blobPath)
	if err != nil {
		return fmt.Errorf("open signed file: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hash signed file: %w", err)
	}
	digest := h.Sum(nil)

	for _, k := range keys {
		if ecdsa.VerifyASN1(k, digest, sig) {
			return nil
		}
	}
	return errors.New("signature does not verify against the pinned release signing key")
}
