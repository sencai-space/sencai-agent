package k8s

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Opening the sealed secret material the backend releases for one
// k8s_secret.apply command.
//
// # Why the value is sealed at all when the transport is already TLS
//
// TLS protects the value between two endpoints. The path from the backend
// to this agent can have more than two: an ingress, a corporate egress
// proxy that terminates TLS, a service mesh sidecar, a request-logging
// middleware somebody turned on to debug something else. Any of those sees
// the plaintext body of a TLS-terminated response. Sealing the value to a
// key this agent generated a moment ago, for this one command, means every
// hop in between only ever handles ciphertext, and a captured response is
// useless afterwards because the private key it was sealed to was never
// written anywhere and is gone when the handler returns.
//
// It does NOT protect against a compromised backend — the backend holds
// the plaintext by design. It is a passive-observer and log-hygiene
// measure, and is described as exactly that.
//
// # The construction (must match sencai-backend byte for byte)
//
//	shared = X25519(ephemeral_backend_priv, recipient_agent_pub)
//	key    = HKDF-SHA256(ikm = shared,
//	                     salt = ephemeral_backend_pub || recipient_agent_pub,
//	                     info = "sencai.k8s-secret-material.v1", 32 bytes)
//	ct     = AES-256-GCM(key, 12-byte nonce, plaintext, aad)   // tag appended
//	aad    = "v1|agentDocId|commandDocId|injectionDocId|namespace|secretName|key|valueVersion|generation"
//
// The AAD is rebuilt here from the agent's OWN view of the command — its
// own agent id, the command id it was handed, the payload it decoded — and
// never taken from the response. A backend (or anything in the middle)
// that returns material sealed for a different command, a different
// target or a different value version therefore fails authentication
// instead of being written to the wrong Secret. TestSealGoldenVector pins
// the exact bytes against a vector computed by an independent
// implementation, so the two sides cannot drift apart silently.
//
// What the AAD does NOT stop is an active intermediary on a plaintext hop.
// Nothing authenticates the recipient key in the request or the ephemeral
// key in the response, and everything in the AAD can be read off the
// command in the heartbeat response. Something that can rewrite traffic
// can therefore substitute its own recipient key, open the value and
// re-seal it to ours (or seal a value of its own choosing), and the agent
// cannot tell. AAD binding defeats substitution and replay of material
// sealed for another command — not that. It is why plain http:// material
// is refused unless the host is loopback or a cluster Service AND no proxy
// is in between (material.go), and why TLS, not this seal, is what
// authenticates the backend.

const (
	// materialAlgorithm is the only algorithm identifier this agent
	// accepts in a material response. A new construction gets a new name
	// and a new code path — never a reinterpretation of this one.
	materialAlgorithm = "X25519-HKDF-SHA256-AES256GCM-v1"
	// materialHKDFInfo is the HKDF info string. Part of the contract.
	materialHKDFInfo = "sencai.k8s-secret-material.v1"
	materialKeyLen   = 32
	materialNonceLen = 12
	x25519KeyLen     = 32
)

// errMaterialAuthFailed is what openMaterial returns when AES-GCM rejects
// the ciphertext. Deliberately carries no detail: "the tag did not verify"
// is all there is to say, and it must never be confused with a transport
// error an operator could fix by retrying.
var errMaterialAuthFailed = errors.New("sealed material failed authentication (wrong command, target, version, or tampered in transit)")

// newMaterialRecipient generates the per-command X25519 key pair. The
// private half lives only in this handler's stack frame.
func newMaterialRecipient() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

// aadFieldSafe reports whether s may appear as one AAD field: non-empty,
// printable ASCII, and free of the '|' separator. The payload validators
// already restrict every field far more tightly; this is the belt to their
// braces, and the only check applied to the agent id and command id, which
// do not come from the payload.
func aadFieldSafe(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e || c == '|' {
			return false
		}
	}
	return true
}

// materialAAD builds the associated data for one apply command, in the
// exact field order of the contract. Integers are decimal, no padding.
func materialAAD(agentID, commandID, injectionID, namespace, secretName, key string, valueVersion, generation uint64) ([]byte, error) {
	fields := []struct{ name, value string }{
		{"agent id", agentID},
		{"command id", commandID},
		{"secret_injection_id", injectionID},
		{"namespace", namespace},
		{"secret_name", secretName},
		{"key", key},
	}
	for _, f := range fields {
		if !aadFieldSafe(f.value) {
			return nil, fmt.Errorf("%s is empty or contains a character not allowed in the material binding", f.name)
		}
	}
	var b strings.Builder
	b.WriteString("v1")
	for _, f := range fields {
		b.WriteByte('|')
		b.WriteString(f.value)
	}
	b.WriteByte('|')
	b.WriteString(strconv.FormatUint(valueVersion, 10))
	b.WriteByte('|')
	b.WriteString(strconv.FormatUint(generation, 10))
	return []byte(b.String()), nil
}

// deriveMaterialKey is the HKDF step, shared by openMaterial and the
// test-only seal. salt = ephemeral_pub || recipient_pub binds the key to
// both halves of this exchange, not just to the shared secret.
func deriveMaterialKey(shared, ephemeralPub, recipientPub []byte) ([]byte, error) {
	salt := make([]byte, 0, len(ephemeralPub)+len(recipientPub))
	salt = append(salt, ephemeralPub...)
	salt = append(salt, recipientPub...)
	return hkdf.Key(sha256.New, shared, salt, materialHKDFInfo, materialKeyLen)
}

// openMaterial decrypts one sealed value. Every intermediate secret (the
// X25519 shared secret and the derived AES key) is zeroed before return;
// the plaintext is the caller's to zero.
func openMaterial(recipient *ecdh.PrivateKey, ephemeralPub, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(ephemeralPub) != x25519KeyLen {
		return nil, fmt.Errorf("sealed material: ephemeral public key is %d bytes, want %d", len(ephemeralPub), x25519KeyLen)
	}
	if len(nonce) != materialNonceLen {
		return nil, fmt.Errorf("sealed material: nonce is %d bytes, want %d", len(nonce), materialNonceLen)
	}
	epk, err := ecdh.X25519().NewPublicKey(ephemeralPub)
	if err != nil {
		return nil, errors.New("sealed material: ephemeral public key is not a valid X25519 point")
	}
	// ECDH rejects a low-order point (an all-zero shared secret), so a
	// crafted epk cannot force a predictable key.
	shared, err := recipient.ECDH(epk)
	if err != nil {
		return nil, errors.New("sealed material: key agreement failed")
	}
	defer clear(shared)

	key, err := deriveMaterialKey(shared, ephemeralPub, recipient.PublicKey().Bytes())
	if err != nil {
		return nil, errors.New("sealed material: key derivation failed")
	}
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("sealed material: cipher setup failed")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.New("sealed material: cipher setup failed")
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errMaterialAuthFailed
	}
	return plaintext, nil
}

// decodeB64URL decodes a base64url field, with or without '=' padding.
// The contract says base64url; which padding convention the other side
// picks is not worth failing a delivery over, the alphabet is.
func decodeB64URL(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}
