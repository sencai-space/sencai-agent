package k8s

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"encoding/hex"
	"strings"
	"testing"
)

// sealMaterialForTest is the backend's half of the construction, kept
// test-only: the agent never seals anything in production. It exists so the
// tests can play the backend with the real algorithm, and so the golden
// vector below exercises both directions.
func sealMaterialForTest(t testing.TB, ephemeral *ecdh.PrivateKey, recipientPub *ecdh.PublicKey, nonce, plaintext, aad []byte) []byte {
	t.Helper()
	shared, err := ephemeral.ECDH(recipientPub)
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	key, err := deriveMaterialKey(shared, ephemeral.PublicKey().Bytes(), recipientPub.Bytes())
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	return gcm.Seal(nil, nonce, plaintext, aad)
}

// seqBytes returns n bytes counting up from start: seqBytes(0x01, 32) is
// 01 02 … 20.
func seqBytes(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

const (
	goldenAgentID     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	goldenCommandID   = "cccccccccccccccccccccccccccccccc"
	goldenInjectionID = "iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii"
	goldenPlaintext   = "sencai-golden-value"
	goldenAAD         = "v1|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|cccccccccccccccccccccccccccccccc|iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii|app-a|app-secret|API_KEY|3|7"

	// Every constant below was computed by an independent implementation
	// (Python `cryptography`: X25519PrivateKey, HKDF(SHA256), AESGCM) from
	// the same inputs, not by running this code. sencai-backend's
	// TestSealGoldenVector asserts the same ciphertext; if either side
	// changes the construction, one of the two tests fails.
	goldenRecipientPubHex = "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c"
	goldenEphemeralPubHex = "5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b"
	goldenSharedHex       = "a84dc7c3c8f058b1b2dc4cd1e9b5dc0a7987f88b6a9564cde3391fc421159e77"
	goldenKeyHex          = "dd77a7df467730347b86111b90819a68d55b4a8c6ef05357c69d1ecac40f259a"
	goldenCiphertextHex   = "a9ecdf316824e33ca5ed43289360f6b578fefc9228d649f529aa1023fb991596631b4e"
)

// TestSealGoldenVector pins the material construction to fixed bytes shared
// with sencai-backend:
//
//	recipient X25519 private key = 0x01..0x20
//	backend ephemeral private key = 0x21..0x40
//	nonce                         = 0x41..0x4c
//	plaintext                     = "sencai-golden-value"
//	aad                           = goldenAAD
func TestSealGoldenVector(t *testing.T) {
	recipient, err := ecdh.X25519().NewPrivateKey(seqBytes(0x01, 32))
	if err != nil {
		t.Fatalf("recipient key: %v", err)
	}
	ephemeral, err := ecdh.X25519().NewPrivateKey(seqBytes(0x21, 32))
	if err != nil {
		t.Fatalf("ephemeral key: %v", err)
	}
	nonce := seqBytes(0x41, 12)

	if got := hex.EncodeToString(recipient.PublicKey().Bytes()); got != goldenRecipientPubHex {
		t.Fatalf("recipient public key = %s, want %s", got, goldenRecipientPubHex)
	}
	if got := hex.EncodeToString(ephemeral.PublicKey().Bytes()); got != goldenEphemeralPubHex {
		t.Fatalf("ephemeral public key = %s, want %s", got, goldenEphemeralPubHex)
	}
	shared, err := ephemeral.ECDH(recipient.PublicKey())
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	if got := hex.EncodeToString(shared); got != goldenSharedHex {
		t.Fatalf("shared secret = %s, want %s", got, goldenSharedHex)
	}
	key, err := deriveMaterialKey(shared, ephemeral.PublicKey().Bytes(), recipient.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	if got := hex.EncodeToString(key); got != goldenKeyHex {
		t.Fatalf("HKDF key = %s, want %s", got, goldenKeyHex)
	}

	// The AAD the agent rebuilds from its own view of the command must be
	// byte-identical to the contract's example.
	aad, err := materialAAD(goldenAgentID, goldenCommandID, goldenInjectionID, "app-a", "app-secret", "API_KEY", 3, 7)
	if err != nil {
		t.Fatalf("materialAAD: %v", err)
	}
	if string(aad) != goldenAAD {
		t.Fatalf("AAD = %q, want %q", aad, goldenAAD)
	}

	ct := sealMaterialForTest(t, ephemeral, recipient.PublicKey(), nonce, []byte(goldenPlaintext), aad)
	if got := hex.EncodeToString(ct); got != goldenCiphertextHex {
		t.Fatalf("ciphertext = %s, want %s", got, goldenCiphertextHex)
	}

	// And the production open path recovers the plaintext from the pinned
	// ciphertext.
	ctBytes, _ := hex.DecodeString(goldenCiphertextHex)
	plaintext, err := openMaterial(recipient, ephemeral.PublicKey().Bytes(), nonce, ctBytes, aad)
	if err != nil {
		t.Fatalf("openMaterial on the golden vector: %v", err)
	}
	if string(plaintext) != goldenPlaintext {
		t.Fatalf("plaintext = %q, want %q", plaintext, goldenPlaintext)
	}
}

// TestOpenMaterialRejectsEveryAADFieldChange — the AAD is what binds a
// value to one command and one target. Changing any single field must make
// authentication fail, or a backend could hand this agent a value meant
// for a different Secret, key, version or command and have it written.
func TestOpenMaterialRejectsEveryAADFieldChange(t *testing.T) {
	recipient, _ := ecdh.X25519().NewPrivateKey(seqBytes(0x01, 32))
	ephemeral, _ := ecdh.X25519().NewPrivateKey(seqBytes(0x21, 32))
	nonce := seqBytes(0x41, 12)
	ct, _ := hex.DecodeString(goldenCiphertextHex)

	type fields struct {
		agent, command, injection, ns, name, key string
		version, generation                      uint64
	}
	base := fields{goldenAgentID, goldenCommandID, goldenInjectionID, "app-a", "app-secret", "API_KEY", 3, 7}
	cases := map[string]func(f *fields){
		"agent id":            func(f *fields) { f.agent = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
		"command id":          func(f *fields) { f.command = "dddddddddddddddddddddddddddddddd" },
		"secret_injection_id": func(f *fields) { f.injection = "jjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjj" },
		"namespace":           func(f *fields) { f.ns = "app-b" },
		"secret_name":         func(f *fields) { f.name = "other-secret" },
		"key":                 func(f *fields) { f.key = "API_KEY2" },
		"value_version":       func(f *fields) { f.version = 4 },
		"generation":          func(f *fields) { f.generation = 8 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := base
			mutate(&f)
			aad, err := materialAAD(f.agent, f.command, f.injection, f.ns, f.name, f.key, f.version, f.generation)
			if err != nil {
				t.Fatalf("materialAAD: %v", err)
			}
			if _, err := openMaterial(recipient, ephemeral.PublicKey().Bytes(), nonce, ct, aad); err == nil {
				t.Fatalf("changing %s still authenticated — the value is not bound to it", name)
			}
		})
	}

	t.Run("flipped ciphertext bit", func(t *testing.T) {
		tampered := append([]byte(nil), ct...)
		tampered[0] ^= 0x01
		if _, err := openMaterial(recipient, ephemeral.PublicKey().Bytes(), nonce, tampered, []byte(goldenAAD)); err == nil {
			t.Fatal("a tampered ciphertext authenticated")
		}
	})
	t.Run("wrong recipient key", func(t *testing.T) {
		other, _ := ecdh.X25519().NewPrivateKey(seqBytes(0x61, 32))
		if _, err := openMaterial(other, ephemeral.PublicKey().Bytes(), nonce, ct, []byte(goldenAAD)); err == nil {
			t.Fatal("material sealed to one key opened with another")
		}
	})
}

func TestOpenMaterialRejectsMalformedInputs(t *testing.T) {
	recipient, _ := ecdh.X25519().NewPrivateKey(seqBytes(0x01, 32))
	ephemeral, _ := ecdh.X25519().NewPrivateKey(seqBytes(0x21, 32))
	ct, _ := hex.DecodeString(goldenCiphertextHex)

	if _, err := openMaterial(recipient, ephemeral.PublicKey().Bytes()[:31], seqBytes(0x41, 12), ct, []byte(goldenAAD)); err == nil {
		t.Error("a 31-byte ephemeral key was accepted")
	}
	if _, err := openMaterial(recipient, ephemeral.PublicKey().Bytes(), seqBytes(0x41, 11), ct, []byte(goldenAAD)); err == nil {
		t.Error("an 11-byte nonce was accepted")
	}
	// The all-zero point is low-order: X25519 with it yields an all-zero
	// shared secret, which crypto/ecdh refuses.
	if _, err := openMaterial(recipient, make([]byte, 32), seqBytes(0x41, 12), ct, []byte(goldenAAD)); err == nil {
		t.Error("a low-order ephemeral key was accepted")
	}
}

func TestMaterialAADRefusesSeparatorAndEmptyFields(t *testing.T) {
	for name, args := range map[string][6]string{
		"pipe in agent id":   {"agent|x", goldenCommandID, goldenInjectionID, "app-a", "s", "k"},
		"pipe in command id": {goldenAgentID, "cmd|x", goldenInjectionID, "app-a", "s", "k"},
		"empty key":          {goldenAgentID, goldenCommandID, goldenInjectionID, "app-a", "s", ""},
		"space in name":      {goldenAgentID, goldenCommandID, goldenInjectionID, "app-a", "s x", "k"},
	} {
		if _, err := materialAAD(args[0], args[1], args[2], args[3], args[4], args[5], 1, 1); err == nil {
			t.Errorf("%s: materialAAD accepted it", name)
		}
	}
	// Hyphens and dots, as in real ids and names, are fine.
	aad, err := materialAAD("agent-1", "cmd-1", goldenInjectionID, "app-a", "my.secret", "tls.crt", 12, 345)
	if err != nil {
		t.Fatalf("materialAAD: %v", err)
	}
	if !strings.HasSuffix(string(aad), "|my.secret|tls.crt|12|345") {
		t.Errorf("AAD = %q — integers must be plain decimal in field order", aad)
	}
}

func TestDecodeB64URLAcceptsBothPaddingConventions(t *testing.T) {
	for _, s := range []string{"AQID", "AQIDBA", "AQIDBA=="} {
		if _, err := decodeB64URL(s); err != nil {
			t.Errorf("decodeB64URL(%q): %v", s, err)
		}
	}
	if _, err := decodeB64URL("AQ+/"); err == nil {
		t.Error("the standard (non-URL) alphabet was accepted")
	}
}
