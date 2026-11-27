package fleetsig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sort"
)

// Role is the class of a key. The class, not the content of a message, decides
// which signing domain a signature is checked in and which kinds the key may sign.
type Role string

const (
	// RoleRoot keys sign trust_update only (domain DomTrust).
	RoleRoot Role = "root"
	// RoleCommand keys sign every kind except trust_update (domain DomCmd).
	RoleCommand Role = "command"
)

const (
	// DomCmd and DomTrust prefix the signed bytes. The trailing NUL makes a
	// signature made in one domain useless in the other, and useless as a release
	// signature (which signs the bare SHA-256 of the file).
	DomCmd   = "sencai.fleet.cmd.v1\x00"
	DomTrust = "sencai.fleet.trust.v1\x00"
)

// ErrNoKeys is returned when a key file holds no usable key (a placeholder). A
// verifier without roots cannot verify anything; in "required" mode the agent
// then executes nothing privileged.
var ErrNoKeys = errors.New("fleetsig: no usable fleet trust key in this build")

// Embedded key files. They are PEM "PUBLIC KEY" blocks, ECDSA P-256; several
// blocks per file allow an overlap during a rotation. NEVER the release key
// (internal/update/cosign.pub): the release key must not be able to order commands.
//
//go:embed fleet-roots.pub
var embeddedRootsPEM []byte

//go:embed command-keys.pub
var embeddedCommandPEM []byte

// Key is one trusted public key.
type Key struct {
	KID   string
	Role  Role
	Pub   *ecdsa.PublicKey
	Nbf   int64 // valid from (unix seconds), 0 = always
	Naf   int64 // valid until (unix seconds), 0 = no end
	Scope []string
	Extra bool // true for a key added by trust_update (not compiled in)
}

// KeySet is the set of compiled-in keys. Keys added by trust_update live in
// the persisted state, not here.
type KeySet struct {
	keys map[string]*Key
}

// KIDOf returns the key id: the lowercase hex SHA-256 of the DER SubjectPublicKeyInfo.
func KIDOf(spki []byte) string {
	s := sha256.Sum256(spki)
	return hex.EncodeToString(s[:])
}

func parseSPKI(der []byte) (*ecdsa.PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("not an ECDSA P-256 key")
	}
	return ec, nil
}

// parsePEMKeys extracts every key of a PEM file. A block that is not a valid
// P-256 PKIX public key is an error, never skipped: a half-valid key file must be
// loud, not silently weaker. Lines outside PEM blocks (comments) are ignored.
func parsePEMKeys(data []byte, role Role) ([]*Key, error) {
	var out []*Key
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("fleetsig: unexpected PEM block %q in a %s key file", block.Type, role)
		}
		pub, err := parseSPKI(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("fleetsig: parse %s key: %w", role, err)
		}
		out = append(out, &Key{KID: KIDOf(block.Bytes), Role: role, Pub: pub})
	}
	return out, nil
}

// ParseKeySet builds a key set from the two PEM files. A kid that appears twice
// (inside one file or across both) is an error: otherwise a later file would
// silently replace the class of an earlier key. No key at all is ErrNoKeys.
func ParseKeySet(rootsPEM, commandPEM []byte) (*KeySet, error) {
	ks := &KeySet{keys: map[string]*Key{}}
	for _, f := range []struct {
		data []byte
		role Role
	}{{rootsPEM, RoleRoot}, {commandPEM, RoleCommand}} {
		keys, err := parsePEMKeys(f.data, f.role)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			if _, dup := ks.keys[k.KID]; dup {
				return nil, fmt.Errorf("fleetsig: duplicate key id %s in the fleet key files", k.KID[:16])
			}
			ks.keys[k.KID] = k
		}
	}
	if len(ks.keys) == 0 {
		return nil, ErrNoKeys
	}
	return ks, nil
}

// EmbeddedKeySet returns the keys compiled into this binary.
//
// A DEV REFERENCE BUILD (tag devtrust, see devtrust_on.go) additionally carries the pinned dev
// command key; every other build returns exactly the two embedded files.
func EmbeddedKeySet() (*KeySet, error) {
	cmd := embeddedCommandPEM
	dev, err := devCommandPEM()
	if err != nil {
		return nil, err
	}
	if len(dev) > 0 {
		cmd = append(append(append([]byte{}, cmd...), '\n'), dev...)
	}
	roots := embeddedRootsPEM
	devRoots, err := devRootPEM()
	if err != nil {
		return nil, err
	}
	if len(devRoots) > 0 {
		roots = append(append(append([]byte{}, roots...), '\n'), devRoots...)
	}
	return ParseKeySet(roots, cmd)
}

// WithExtra adds keys from files on the host (rotation, development) to a
// base set. It is only used when the service environment allows it, see
// AllowExtraKeysEnv. The files must be owned by root and not writable by
// group or others.
func (ks *KeySet) WithExtra(rootsPath, commandPath string) (*KeySet, error) {
	out := &KeySet{keys: map[string]*Key{}}
	for kid, k := range ks.keys {
		out.keys[kid] = k
	}
	for _, f := range []struct {
		path string
		role Role
	}{{rootsPath, RoleRoot}, {commandPath, RoleCommand}} {
		if f.path == "" {
			continue
		}
		data, err := readRootOwned(f.path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		keys, err := parsePEMKeys(data, f.role)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			if _, dup := out.keys[k.KID]; dup {
				return nil, fmt.Errorf("fleetsig: duplicate key id %s in the extra key files", k.KID[:16])
			}
			k.Extra = true
			out.keys[k.KID] = k
		}
	}
	return out, nil
}

// AllowExtraKeysEnv=true in the SERVICE environment (never in a message) makes
// the agent also read extra-roots.pub and extra-command-keys.pub from its config
// directory. For development hosts; a production host must not set it.
const AllowExtraKeysEnv = "SENCAI_AGENT_ALLOW_EXTRA_KEYS"

// EmptyKeySet returns a set without any key. A verifier over it refuses every
// envelope (unknown_kid): used when a build carries no usable fleet keys, so that
// "required" executes nothing and "auto" stays legacy until its sunset.
func EmptyKeySet() *KeySet { return &KeySet{keys: map[string]*Key{}} }

// Get returns a compiled-in key.
func (ks *KeySet) Get(kid string) *Key { return ks.keys[kid] }

// Has reports whether kid is a compiled-in key.
func (ks *KeySet) Has(kid string) bool { _, ok := ks.keys[kid]; return ok }

// Roots returns the compiled-in roots.
func (ks *KeySet) Roots() []*Key { return ks.byRole(RoleRoot) }

// CommandKeys returns the compiled-in command keys.
func (ks *KeySet) CommandKeys() []*Key { return ks.byRole(RoleCommand) }

func (ks *KeySet) byRole(r Role) []*Key {
	var out []*Key
	for _, k := range ks.keys {
		if k.Role == r {
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].KID < out[j].KID })
	return out
}

func (ks *KeySet) add(k *Key) error {
	if _, dup := ks.keys[k.KID]; dup {
		return fmt.Errorf("fleetsig: duplicate key id %s", k.KID[:16])
	}
	ks.keys[k.KID] = k
	return nil
}

// NewKeySetFromKeys builds a set from already parsed keys (tests, tools).
func NewKeySetFromKeys(keys ...*Key) (*KeySet, error) {
	ks := &KeySet{keys: map[string]*Key{}}
	for _, k := range keys {
		if err := ks.add(k); err != nil {
			return nil, err
		}
	}
	if len(ks.keys) == 0 {
		return nil, ErrNoKeys
	}
	return ks, nil
}

// ParsePublicKeyPEM parses one PEM public key into a Key of the given role.
func ParsePublicKeyPEM(pemText string, role Role) (*Key, error) {
	keys, err := parsePEMKeys([]byte(pemText), role)
	if err != nil {
		return nil, err
	}
	if len(keys) != 1 {
		return nil, fmt.Errorf("fleetsig: expected exactly one PEM key, got %d", len(keys))
	}
	return keys[0], nil
}

func decodeExtra(pubB64 string) (*ecdsa.PublicKey, string, error) {
	der, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		return nil, "", err
	}
	pub, err := parseSPKI(der)
	if err != nil {
		return nil, "", err
	}
	return pub, KIDOf(der), nil
}
