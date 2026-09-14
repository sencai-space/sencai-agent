package secretdelivery

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
)

// Golden vectors of the host secret delivery contract, §5.5 (seal) and §3.4
// (target hash). Every constant below was computed by Python `cryptography`
// 49.0.0 (X25519PrivateKey, HKDF(SHA256), AESGCM) — an implementation
// independent of both Go sides — and re-derived with the Go 1.25 standard
// library while the contract was written. sencai-backend's
// TestHostSealGoldenVector pins the same bytes, so neither side can change
// the construction without the other's test failing. A disagreement here
// is a contract bug to report, never something to "fix" locally.
const (
	goldenAgentID     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	goldenCommandID   = "cccccccccccccccccccccccccccccccc"
	goldenInjectionID = "iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii"
	goldenPlaintext   = "sencai-golden-value"
	goldenFilePath    = "/run/sencai-secrets/app/db-password"

	goldenRecipientPubHex = "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c"
	goldenRecipientPubB64 = "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9_AsrhtHHw"
	goldenEphemeralPubHex = "5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b"
	goldenSharedHex       = "a84dc7c3c8f058b1b2dc4cd1e9b5dc0a7987f88b6a9564cde3391fc421159e77"
	goldenFileTargetSHA   = "3bf1826918e11d29edb56c330cf12e987463c4e8e57033881da11cfdaff1ac98"
	goldenEnvTargetSHA    = "9a3678d64e6357574504e999fa94baa29fc62ffcf28c1b65d22b8d5bf32bb208"
	goldenHostAAD         = "h1|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|cccccccccccccccccccccccccccccccc|iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii|file|3bf1826918e11d29edb56c330cf12e987463c4e8e57033881da11cfdaff1ac98|3|7"
	goldenHostKeyHex      = "c8f7da714bd9e749e2c446cb8d5e123bda73b536c48dd9277c6d86736208ceab"
	goldenHostCTHex       = "a07dc945319b798ee8405b40e8fb727ba483b654136addfb8e34e1bce5272722095ad1"

	// The Kubernetes channel's golden vector for the same keys and nonce
	// (internal/k8s/seal_test.go). Copied, not imported: this package must
	// never import internal/k8s, which pulls client-go into the host binary.
	k8sMaterialAlgorithm = "X25519-HKDF-SHA256-AES256GCM-v1"
	k8sMaterialHKDFInfo  = "sencai.k8s-secret-material.v1"
	k8sGoldenAAD         = "v1|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|cccccccccccccccccccccccccccccccc|iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii|app-a|app-secret|API_KEY|3|7"
	k8sGoldenKeyHex      = "dd77a7df467730347b86111b90819a68d55b4a8c6ef05357c69d1ecac40f259a"
	k8sGoldenCTHex       = "a9ecdf316824e33ca5ed43289360f6b578fefc9228d649f529aa1023fb991596631b4e"
)

// seqBytes returns n bytes counting up from start: seqBytes(0x01, 32) is
// 01 02 … 20.
func seqBytes(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex constant %q: %v", s, err)
	}
	return b
}

// goldenKeys returns the contract's recipient key (0x01..0x20), backend
// ephemeral key (0x21..0x40) and nonce (0x41..0x4c).
func goldenKeys(t testing.TB) (recipient, ephemeral *ecdh.PrivateKey, nonce []byte) {
	t.Helper()
	var err error
	recipient, err = ecdh.X25519().NewPrivateKey(seqBytes(0x01, 32))
	if err != nil {
		t.Fatalf("recipient key: %v", err)
	}
	ephemeral, err = ecdh.X25519().NewPrivateKey(seqBytes(0x21, 32))
	if err != nil {
		t.Fatalf("ephemeral key: %v", err)
	}
	return recipient, ephemeral, seqBytes(0x41, 12)
}

func goldenBinding() MaterialBinding {
	return MaterialBinding{
		InjectionID:  goldenInjectionID,
		Target:       Target{Method: MethodFile, Path: goldenFilePath},
		ValueVersion: 3,
		Generation:   7,
	}
}

// sealForTest is the backend's half of the construction. It is test-only:
// the agent never seals anything in production.
func sealForTest(t testing.TB, ephemeral *ecdh.PrivateKey, recipientPub *ecdh.PublicKey, nonce, plaintext, aad []byte) []byte {
	t.Helper()
	shared, err := ephemeral.ECDH(recipientPub)
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	key, err := deriveMaterialKey(shared, ephemeral.PublicKey().Bytes(), recipientPub.Bytes())
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	return gcmSealWithKey(t, key, nonce, plaintext, aad)
}

func gcmSealWithKey(t testing.TB, key, nonce, plaintext, aad []byte) []byte {
	t.Helper()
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

func gcmOpenWithKey(key, nonce, ct, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, aad)
}

func goldenWireMaterial(t testing.TB) SealedMaterial {
	t.Helper()
	_, ephemeral, nonce := goldenKeys(t)
	return SealedMaterial{
		Alg:          MaterialAlgorithm,
		Epk:          base64.RawURLEncoding.EncodeToString(ephemeral.PublicKey().Bytes()),
		Nonce:        base64.RawURLEncoding.EncodeToString(nonce),
		Ct:           base64.RawURLEncoding.EncodeToString(mustHex(t, goldenHostCTHex)),
		ValueVersion: 3,
	}
}

// TestHostSealGoldenVector pins every intermediate of §5.5 and proves the
// production opener recovers the plaintext from the pinned wire form.
func TestHostSealGoldenVector(t *testing.T) {
	recipient, ephemeral, nonce := goldenKeys(t)

	if got := hex.EncodeToString(recipient.PublicKey().Bytes()); got != goldenRecipientPubHex {
		t.Fatalf("recipient public key = %s, want %s", got, goldenRecipientPubHex)
	}
	if got := EncodeRecipientPublicKey(recipient.PublicKey()); got != goldenRecipientPubB64 {
		t.Fatalf("recipient public key wire form = %s, want %s", got, goldenRecipientPubB64)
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

	b := goldenBinding()
	targetSHA, err := TargetSHA256(goldenAgentID, b.Target)
	if err != nil {
		t.Fatalf("TargetSHA256: %v", err)
	}
	if targetSHA != goldenFileTargetSHA {
		t.Fatalf("target sha256 = %s, want %s", targetSHA, goldenFileTargetSHA)
	}
	aad, err := MaterialAAD(goldenAgentID, goldenCommandID, b)
	if err != nil {
		t.Fatalf("MaterialAAD: %v", err)
	}
	if string(aad) != goldenHostAAD {
		t.Fatalf("AAD = %q, want %q", aad, goldenHostAAD)
	}
	key, err := deriveMaterialKey(shared, ephemeral.PublicKey().Bytes(), recipient.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	if got := hex.EncodeToString(key); got != goldenHostKeyHex {
		t.Fatalf("HKDF key = %s, want %s", got, goldenHostKeyHex)
	}
	if got := hex.EncodeToString(sealForTest(t, ephemeral, recipient.PublicKey(), nonce, []byte(goldenPlaintext), aad)); got != goldenHostCTHex {
		t.Fatalf("ciphertext||tag = %s, want %s", got, goldenHostCTHex)
	}

	plaintext, err := OpenHostMaterial(recipient, goldenAgentID, goldenCommandID, b, goldenWireMaterial(t))
	if err != nil {
		t.Fatalf("OpenHostMaterial on the golden vector: %v", err)
	}
	if string(plaintext) != goldenPlaintext {
		t.Fatalf("plaintext = %q, want %q", plaintext, goldenPlaintext)
	}
}

// TestHostMaterialAADForEnvTarget — the env_var AAD carries the env target
// hash of §3.4, not the unit or the name themselves.
func TestHostMaterialAADForEnvTarget(t *testing.T) {
	aad, err := MaterialAAD(goldenAgentID, goldenCommandID, MaterialBinding{
		InjectionID:  goldenInjectionID,
		Target:       Target{Method: MethodEnvVar, Unit: "app.service", Name: "DB_PASSWORD"},
		ValueVersion: 1,
		Generation:   2,
	})
	if err != nil {
		t.Fatalf("MaterialAAD: %v", err)
	}
	want := "h1|" + goldenAgentID + "|" + goldenCommandID + "|" + goldenInjectionID + "|env_var|" + goldenEnvTargetSHA + "|1|2"
	if string(aad) != want {
		t.Fatalf("AAD = %q, want %q", aad, want)
	}
}

// TestHostAndK8sMaterialCannotBeSwapped — material released for the
// Kubernetes channel must never open on the host channel and vice versa,
// and every AAD field must be bound.
func TestHostAndK8sMaterialCannotBeSwapped(t *testing.T) {
	recipient, ephemeral, nonce := goldenKeys(t)
	shared, err := ephemeral.ECDH(recipient.PublicKey())
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	salt := append(append([]byte{}, ephemeral.PublicKey().Bytes()...), recipient.PublicKey().Bytes()...)
	k8sKey, err := hkdf.Key(sha256.New, shared, salt, k8sMaterialHKDFInfo, 32)
	if err != nil {
		t.Fatalf("k8s HKDF: %v", err)
	}
	if got := hex.EncodeToString(k8sKey); got != k8sGoldenKeyHex {
		t.Fatalf("k8s key = %s, want %s — the domain separation test would not be testing the real k8s key", got, k8sGoldenKeyHex)
	}
	hostKey, err := deriveMaterialKey(shared, ephemeral.PublicKey().Bytes(), recipient.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("host HKDF: %v", err)
	}
	hostCT := mustHex(t, goldenHostCTHex)
	k8sCT := mustHex(t, k8sGoldenCTHex)

	// Sanity: each key opens its own channel's ciphertext, so a failure
	// below is domain separation, not a broken fixture.
	if _, err := gcmOpenWithKey(k8sKey, nonce, k8sCT, []byte(k8sGoldenAAD)); err != nil {
		t.Fatalf("sanity: the k8s key does not open the k8s golden ciphertext: %v", err)
	}
	if _, err := gcmOpenWithKey(hostKey, nonce, hostCT, []byte(goldenHostAAD)); err != nil {
		t.Fatalf("sanity: the host key does not open the host golden ciphertext: %v", err)
	}

	t.Run("k8s key does not open the host ciphertext", func(t *testing.T) {
		if _, err := gcmOpenWithKey(k8sKey, nonce, hostCT, []byte(goldenHostAAD)); err == nil {
			t.Fatal("the k8s key opened host material")
		}
	})
	t.Run("host key does not open the k8s ciphertext with the k8s AAD", func(t *testing.T) {
		if _, err := gcmOpenWithKey(hostKey, nonce, k8sCT, []byte(k8sGoldenAAD)); err == nil {
			t.Fatal("the host key opened k8s material")
		}
	})
	t.Run("host opener refuses the k8s golden ciphertext", func(t *testing.T) {
		_, err := openMaterial(recipient, ephemeral.PublicKey().Bytes(), nonce, k8sCT, []byte(k8sGoldenAAD))
		if !errors.Is(err, ErrMaterialAuthFailed) {
			t.Fatalf("openMaterial(k8s ct, k8s aad) = %v, want ErrMaterialAuthFailed", err)
		}
	})
	t.Run("k8s algorithm name is refused before any decryption", func(t *testing.T) {
		m := goldenWireMaterial(t)
		m.Alg = k8sMaterialAlgorithm
		m.Ct = base64.RawURLEncoding.EncodeToString(k8sCT)
		_, err := OpenHostMaterial(recipient, goldenAgentID, goldenCommandID, goldenBinding(), m)
		if !errors.Is(err, ErrMaterialAlgorithm) {
			t.Fatalf("OpenHostMaterial(k8s alg) = %v, want ErrMaterialAlgorithm", err)
		}
	})

	type fields struct {
		agent, command, injection, method, target string
		version, generation                       uint32
	}
	base := fields{goldenAgentID, goldenCommandID, goldenInjectionID, MethodFile, goldenFileTargetSHA, 3, 7}
	if aad, err := materialAAD(base.agent, base.command, base.injection, base.method, base.target, base.version, base.generation); err != nil || string(aad) != goldenHostAAD {
		t.Fatalf("base AAD = %q, %v; want the golden AAD", aad, err)
	}
	for name, mutate := range map[string]func(*fields){
		"agent id":            func(f *fields) { f.agent = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
		"command id":          func(f *fields) { f.command = "dddddddddddddddddddddddddddddddd" },
		"secret_injection_id": func(f *fields) { f.injection = "jjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjj" },
		"method":              func(f *fields) { f.method = MethodEnvVar },
		"host_target_sha256":  func(f *fields) { f.target = goldenEnvTargetSHA },
		"value_version":       func(f *fields) { f.version = 4 },
		"generation":          func(f *fields) { f.generation = 8 },
	} {
		t.Run("AAD field "+name, func(t *testing.T) {
			f := base
			mutate(&f)
			aad, err := materialAAD(f.agent, f.command, f.injection, f.method, f.target, f.version, f.generation)
			if err != nil {
				t.Fatalf("materialAAD: %v", err)
			}
			if _, err := openMaterial(recipient, ephemeral.PublicKey().Bytes(), nonce, hostCT, aad); !errors.Is(err, ErrMaterialAuthFailed) {
				t.Fatalf("changing %s: open = %v, want ErrMaterialAuthFailed — the value is not bound to it", name, err)
			}
		})
	}

	// The binding the agent rebuilds from its own view: a different path
	// (same agent) or a different agent (same path) changes the target hash
	// and must fail too.
	for name, mutate := range map[string]func(agent *string, b *MaterialBinding){
		"other path on this host":   func(_ *string, b *MaterialBinding) { b.Target.Path = goldenFilePath + "2" },
		"same path on another host": func(a *string, _ *MaterialBinding) { *a = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
		"env target instead of file": func(_ *string, b *MaterialBinding) {
			b.Target = Target{Method: MethodEnvVar, Unit: "app.service", Name: "DB_PASSWORD"}
		},
		"newer generation of command": func(_ *string, b *MaterialBinding) { b.Generation = 8 },
	} {
		t.Run("binding "+name, func(t *testing.T) {
			agent, b := goldenAgentID, goldenBinding()
			mutate(&agent, &b)
			_, err := OpenHostMaterial(recipient, agent, goldenCommandID, b, goldenWireMaterial(t))
			if !errors.Is(err, ErrMaterialAuthFailed) {
				t.Fatalf("OpenHostMaterial = %v, want ErrMaterialAuthFailed", err)
			}
		})
	}
}

func TestOpenHostMaterialRefusals(t *testing.T) {
	recipient, _, _ := goldenKeys(t)
	cases := []struct {
		name    string
		mutate  func(m *SealedMaterial, b *MaterialBinding)
		wantErr error
	}{
		{"unknown algorithm", func(m *SealedMaterial, _ *MaterialBinding) { m.Alg = "none" }, ErrMaterialAlgorithm},
		{"empty algorithm", func(m *SealedMaterial, _ *MaterialBinding) { m.Alg = "" }, ErrMaterialAlgorithm},
		{"value version differs from the command", func(m *SealedMaterial, _ *MaterialBinding) { m.ValueVersion = 4 }, ErrMaterialValueVersion},
		{"epk not base64url", func(m *SealedMaterial, _ *MaterialBinding) { m.Epk = "AQ+/" }, ErrMaterialMalformed},
		{"epk 31 bytes", func(m *SealedMaterial, _ *MaterialBinding) {
			m.Epk = base64.RawURLEncoding.EncodeToString(mustHex(t, goldenEphemeralPubHex)[:31])
		}, ErrMaterialMalformed},
		{"epk low-order (all zero)", func(m *SealedMaterial, _ *MaterialBinding) {
			m.Epk = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
		}, ErrMaterialMalformed},
		{"nonce 11 bytes", func(m *SealedMaterial, _ *MaterialBinding) {
			m.Nonce = base64.RawURLEncoding.EncodeToString(seqBytes(0x41, 11))
		}, ErrMaterialMalformed},
		{"ciphertext shorter than the tag", func(m *SealedMaterial, _ *MaterialBinding) {
			m.Ct = base64.RawURLEncoding.EncodeToString(make([]byte, 15))
		}, ErrMaterialMalformed},
		{"flipped ciphertext bit", func(m *SealedMaterial, _ *MaterialBinding) {
			ct := mustHex(t, goldenHostCTHex)
			ct[0] ^= 0x01
			m.Ct = base64.RawURLEncoding.EncodeToString(ct)
		}, ErrMaterialAuthFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, b := goldenWireMaterial(t), goldenBinding()
			tc.mutate(&m, &b)
			pt, err := OpenHostMaterial(recipient, goldenAgentID, goldenCommandID, b, m)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("OpenHostMaterial = %v, want %v", err, tc.wantErr)
			}
			if pt != nil {
				t.Fatal("a refused open returned plaintext")
			}
		})
	}

	t.Run("wrong recipient key", func(t *testing.T) {
		other, err := ecdh.X25519().NewPrivateKey(seqBytes(0x61, 32))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := OpenHostMaterial(other, goldenAgentID, goldenCommandID, goldenBinding(), goldenWireMaterial(t)); !errors.Is(err, ErrMaterialAuthFailed) {
			t.Fatalf("OpenHostMaterial with another recipient = %v, want ErrMaterialAuthFailed", err)
		}
	})
	t.Run("nil recipient", func(t *testing.T) {
		if _, err := openMaterial(nil, mustHex(t, goldenEphemeralPubHex), seqBytes(0x41, 12), mustHex(t, goldenHostCTHex), []byte(goldenHostAAD)); !errors.Is(err, ErrMaterialMalformed) {
			t.Fatalf("openMaterial(nil) = %v, want ErrMaterialMalformed", err)
		}
	})
	t.Run("padded base64url is accepted", func(t *testing.T) {
		m := goldenWireMaterial(t)
		m.Epk = base64.URLEncoding.EncodeToString(mustHex(t, goldenEphemeralPubHex))
		m.Nonce = base64.URLEncoding.EncodeToString(seqBytes(0x41, 12))
		m.Ct = base64.URLEncoding.EncodeToString(mustHex(t, goldenHostCTHex))
		pt, err := OpenHostMaterial(recipient, goldenAgentID, goldenCommandID, goldenBinding(), m)
		if err != nil || string(pt) != goldenPlaintext {
			t.Fatalf("padded wire form: %q, %v", pt, err)
		}
	})
	t.Run("invalid binding never reaches decryption", func(t *testing.T) {
		for name, b := range map[string]MaterialBinding{
			"injection id not a document id": {InjectionID: "not-a-doc-id", Target: goldenBinding().Target, ValueVersion: 3, Generation: 7},
			"zero generation":                {InjectionID: goldenInjectionID, Target: goldenBinding().Target, ValueVersion: 3, Generation: 0},
			"file target with a unit":        {InjectionID: goldenInjectionID, Target: Target{Method: MethodFile, Path: goldenFilePath, Unit: "app.service"}, ValueVersion: 3, Generation: 7},
		} {
			if _, err := OpenHostMaterial(recipient, goldenAgentID, goldenCommandID, b, goldenWireMaterial(t)); err == nil || errors.Is(err, ErrMaterialAuthFailed) {
				t.Errorf("%s: OpenHostMaterial = %v, want a binding error", name, err)
			}
		}
		b := goldenBinding()
		b.ValueVersion = 0
		m := goldenWireMaterial(t)
		m.ValueVersion = 0
		if _, err := OpenHostMaterial(recipient, goldenAgentID, goldenCommandID, b, m); err == nil || errors.Is(err, ErrMaterialAuthFailed) {
			t.Errorf("zero value version: OpenHostMaterial = %v, want a binding error", err)
		}
		if _, err := OpenHostMaterial(recipient, "AAAA", goldenCommandID, goldenBinding(), goldenWireMaterial(t)); err == nil {
			t.Error("an agent id that is not a document id was accepted")
		}
	})
}

func TestMaterialAADRefusesUnsafeFields(t *testing.T) {
	for name, f := range map[string][5]string{
		"pipe in agent id":     {"agent|x", goldenCommandID, goldenInjectionID, MethodFile, goldenFileTargetSHA},
		"space in command id":  {goldenAgentID, "cmd x", goldenInjectionID, MethodFile, goldenFileTargetSHA},
		"empty injection id":   {goldenAgentID, goldenCommandID, "", MethodFile, goldenFileTargetSHA},
		"newline in method":    {goldenAgentID, goldenCommandID, goldenInjectionID, "file\n", goldenFileTargetSHA},
		"non-ASCII in target":  {goldenAgentID, goldenCommandID, goldenInjectionID, MethodFile, "é"},
		"DEL character (0x7f)": {goldenAgentID, goldenCommandID, goldenInjectionID, MethodFile, "a\x7fb"},
	} {
		if _, err := materialAAD(f[0], f[1], f[2], f[3], f[4], 1, 1); err == nil {
			t.Errorf("%s: materialAAD accepted it", name)
		}
	}
}

func TestNewRecipientIsFreshEachTime(t *testing.T) {
	a, err := NewRecipient()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewRecipient()
	if err != nil {
		t.Fatal(err)
	}
	if a.PublicKey().Equal(b.PublicKey()) {
		t.Fatal("two recipient keys are identical")
	}
	if got := len(EncodeRecipientPublicKey(a.PublicKey())); got != 43 {
		t.Fatalf("recipient public key wire form is %d characters, want 43 (32 bytes, base64url, no padding)", got)
	}
}

func TestDecodeB64URLAcceptsBothPaddingConventions(t *testing.T) {
	for _, s := range []string{"AQID", "AQIDBA", "AQIDBA=="} {
		if _, err := DecodeB64URL(s); err != nil {
			t.Errorf("DecodeB64URL(%q): %v", s, err)
		}
	}
	if _, err := DecodeB64URL("AQ+/"); err == nil {
		t.Error("the standard (non-URL) alphabet was accepted")
	}
}
