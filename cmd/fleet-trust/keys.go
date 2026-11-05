package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

const maxKeyFile = 64 << 10

// quoteArg shows a command-line value in a message. A value that looks like pasted key
// material (several lines, a PEM header, very long) is never echoed: it may be a secret.
func quoteArg(v string) string {
	if looksLikeContent(v) || !utf8.ValidString(v) {
		return "<value not shown>"
	}
	return fmt.Sprintf("%q", v)
}

func looksLikeContent(v string) bool {
	return len(v) > 1024 || strings.ContainsAny(v, "\n\r") || strings.Contains(v, "-----")
}

// checkPathArg refuses a flag value that is evidently not a path.
func checkPathArg(flagName, v string) error {
	if looksLikeContent(v) {
		return fmt.Errorf("%s must be the PATH of a file, not the content of one (the value was not echoed)", flagName)
	}
	return nil
}

// readSmallFile reads a regular file of at most max bytes.
func readSmallFile(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %s", quoteArg(path), errReason(err))
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %s", quoteArg(path), errReason(err))
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", quoteArg(path))
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %s", quoteArg(path), errReason(err))
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", quoteArg(path), max)
	}
	return data, nil
}

// errReason is the short reason of a file error without the path (the caller names it).
func errReason(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// pubKey is a parsed P-256 public key with the identifiers the agent uses.
type pubKey struct {
	Pub *ecdsa.PublicKey
	DER []byte // the SubjectPublicKeyInfo as it was in the file (the kid is the hash of THESE bytes)
	KID string
}

func blockTypeText(t string) string {
	if len(t) > 40 {
		t = t[:40]
	}
	for _, r := range t {
		if r < 0x20 || r > 0x7e {
			return "?"
		}
	}
	return t
}

// parsePublicKeyPEM parses a file that holds exactly one PEM "PUBLIC KEY" block.
func parsePublicKeyPEM(data []byte) (*pubKey, error) {
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block found (expected -----BEGIN PUBLIC KEY-----)")
	}
	if strings.Contains(block.Type, "PRIVATE") {
		return nil, errors.New("the file holds a PRIVATE key; pass the public key (openssl ec -in KEY -pubout)")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("unexpected PEM block %q (expected PUBLIC KEY)", blockTypeText(block.Type))
	}
	if next, _ := pem.Decode(rest); next != nil {
		return nil, errors.New("the file holds more than one key; pass a file with exactly one")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("the PUBLIC KEY block is not a valid SubjectPublicKeyInfo")
	}
	ec, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("the key must be ECDSA P-256 (prime256v1); this is another key type")
	}
	if ec.Curve != elliptic.P256() {
		return nil, fmt.Errorf("the key must be ECDSA P-256 (prime256v1), found %s", ec.Curve.Params().Name)
	}
	return &pubKey{Pub: ec, DER: block.Bytes, KID: fleetsig.KIDOf(block.Bytes)}, nil
}

func readPublicKey(flagName, path string) (*pubKey, error) {
	if err := checkPathArg(flagName, path); err != nil {
		return nil, err
	}
	data, err := readSmallFile(path, maxKeyFile)
	if err != nil {
		return nil, err
	}
	k, err := parsePublicKeyPEM(data)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %v", flagName, quoteArg(path), err)
	}
	return k, nil
}

// privKey is a parsed private key; the tool derives the kid from its public half.
type privKey struct {
	Priv *ecdsa.PrivateKey
	KID  string
}

// parsePrivateKeyPEM accepts "EC PRIVATE KEY" (openssl ecparam / ec) and unencrypted
// "PRIVATE KEY" (PKCS#8); an "EC PARAMETERS" block in front is skipped. An encrypted key is
// refused with the way to pass it on standard input.
func parsePrivateKeyPEM(data []byte) (*privKey, error) {
	rest := data
	var block *pem.Block
	for {
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, errors.New("no PEM private key found (expected -----BEGIN EC PRIVATE KEY----- or -----BEGIN PRIVATE KEY-----)")
		}
		if block.Type == "EC PARAMETERS" {
			continue
		}
		break
	}
	if _, enc := block.Headers["DEK-Info"]; enc || strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") || block.Type == "ENCRYPTED PRIVATE KEY" {
		return nil, errors.New("the private key is encrypted; decrypt it in a pipe and pass it on standard input, " +
			"for example: openssl ec -in root.key | fleet-trust sign ... --key -")
	}
	var priv *ecdsa.PrivateKey
	switch block.Type {
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("the EC PRIVATE KEY block cannot be parsed")
		}
		priv = k
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("the PRIVATE KEY block cannot be parsed")
		}
		ec, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("the key must be ECDSA P-256 (prime256v1); this is another key type")
		}
		priv = ec
	case "PUBLIC KEY":
		return nil, errors.New("the file holds a public key; the signing key is the private one")
	default:
		return nil, fmt.Errorf("unexpected PEM block %q (expected EC PRIVATE KEY or PRIVATE KEY)", blockTypeText(block.Type))
	}
	if priv.Curve != elliptic.P256() {
		return nil, fmt.Errorf("the key must be ECDSA P-256 (prime256v1), found %s", priv.Curve.Params().Name)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, errors.New("the public half of the key cannot be encoded")
	}
	return &privKey{Priv: priv, KID: fleetsig.KIDOf(der)}, nil
}

// readPrivateKey reads the key from a file, or from standard input when path is "-". Nothing
// about the key is ever written to an output stream. A key file that group or others can read
// is accepted with a warning (an offline medium such as a FAT stick has no modes at all).
func readPrivateKey(e *env, path string) (*privKey, error) {
	if path == "-" {
		data, err := io.ReadAll(io.LimitReader(e.stdin, maxKeyFile+1))
		if err != nil {
			return nil, errors.New("cannot read the key from standard input")
		}
		if len(data) > maxKeyFile {
			return nil, errors.New("the key on standard input is larger than 64 KiB")
		}
		k, err := parsePrivateKeyPEM(data)
		wipe(data)
		if err != nil {
			return nil, fmt.Errorf("--key (standard input): %v", err)
		}
		return k, nil
	}
	if err := checkPathArg("--key", path); err != nil {
		return nil, err
	}
	if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(e.stderr, "warning: the key file %s is accessible by group or others (mode %04o); keep root keys at 0600\n", quoteArg(path), st.Mode().Perm())
	}
	data, err := readSmallFile(path, maxKeyFile)
	if err != nil {
		return nil, err
	}
	k, err := parsePrivateKeyPEM(data)
	wipe(data)
	if err != nil {
		return nil, fmt.Errorf("--key %s: %v", quoteArg(path), err)
	}
	return k, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// loadKeySet returns the keys an agent would trust: the roots compiled into this build of the
// agent, or the roots in a PEM file (one or more PUBLIC KEY blocks, all taken as roots).
func loadKeySet(rootsPath string) (*fleetsig.KeySet, string, error) {
	if rootsPath == "" {
		ks, err := fleetsig.EmbeddedKeySet()
		if err != nil {
			return nil, "", fmt.Errorf("the keys compiled into this build cannot be read: %v", err)
		}
		return ks, "the roots compiled into this build of the agent", nil
	}
	if err := checkPathArg("--roots", rootsPath); err != nil {
		return nil, "", err
	}
	data, err := readSmallFile(rootsPath, maxKeyFile)
	if err != nil {
		return nil, "", err
	}
	ks, err := fleetsig.ParseKeySet(data, nil)
	if err != nil {
		if errors.Is(err, fleetsig.ErrNoKeys) {
			return nil, "", fmt.Errorf("--roots %s holds no PUBLIC KEY block", quoteArg(rootsPath))
		}
		return nil, "", fmt.Errorf("--roots %s: %v", quoteArg(rootsPath), err)
	}
	return ks, "the roots in " + quoteArg(rootsPath), nil
}

func isRoot(ks *fleetsig.KeySet, kid string) bool {
	k := ks.Get(kid)
	return k != nil && k.Role == fleetsig.RoleRoot
}
