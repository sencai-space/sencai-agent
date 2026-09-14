package secretdelivery

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Golden proof inputs of the host secret delivery contract, §5.6, and the
// Appendix A verification fixture. The fixture key is TEST ONLY: it was
// generated for the contract, lives only in testdata/, and
// TestPoPFixtureOnlyInTestFiles fails if any non-test file of this
// repository contains it.
const (
	goldenProofTS = int64(1789000000)

	goldenMaterialProofInput    = "sencai-hsd-proof-v1\nmaterial\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\ncccccccccccccccccccccccccccccccc\n1789000000\n552afd05da7c3c0ee18480cde3ebea2553297575b17f80f90745f70196e5f8f5"
	goldenMaterialProofBodySHA  = "552afd05da7c3c0ee18480cde3ebea2553297575b17f80f90745f70196e5f8f5"
	goldenMaterialProofInputSHA = "bd8dac42cca71e45623ae9d989f0b8df148114c216be4899b057c4aeede76d8e"

	goldenResultStatus        = "completed"
	goldenResultMessage       = "applied_created: wrote /run/sencai-secrets/app/db-password (mode 0600, owner root:root)"
	goldenResultProofBodySHA  = "bf12f76ceb49f75c4cb837825dc6dbdb7517cfe93833883121762e31cc34d663"
	goldenResultProofInputSHA = "371d0474264ef2051f1bc45af616683e03919179243625f864218cd50d94ca46"

	fixtureFingerprint = "12d4e063c6f0bedd8f19097ea04037ac3f2b917901a61ef7686e70fbeaf84fda"
	// fixtureMaterialSig is the contract's RSA-PSS signature over
	// goldenMaterialProofInput, made with the fixture key.
	fixtureMaterialSig = "aJhfkaCbze6unCOkMr5KAIiGJLWQbSP48f9ZwkIRact3Sk6YkZk0mB4t6emJ3Eu_VX-GqDNQAxh4teZI_6EKBAAYQ3ZE_XWp31wZ6ZHGPq7csgyCvYLjSvPgmkiwUPv2E6SeP5-cWjRHpnDE_nyxvWUXHak3yMXO2QxAjX4PTb53tXW12lj6srDSvWbj68I9wV1VAAN8nT3Vjag8c8DU6mGtqh1xuQc4QnH4NXiCcun3agcWlFFZ0XNXq65byECZMHiwkKxZ_Q8gWktMvVIEsLjOhvwkZmDRyj0eKNJ6qLjUPa_Ipr2A2IOM9CWTUQfHOnD1J37WpRcsJBS5NVycoA"
)

type popFixture struct {
	key     *rsa.PrivateKey
	keyPEM  []byte
	cert    *x509.Certificate
	certDER []byte
}

func loadPoPFixture(t testing.TB) popFixture {
	t.Helper()
	keyPEM, err := os.ReadFile(filepath.Join("testdata", "pop_fixture_key.pem"))
	if err != nil {
		t.Fatalf("read fixture key: %v", err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil || block.Type != "RSA PRIVATE KEY" {
		t.Fatal("fixture key is not a PKCS#1 PEM block (the type the agent's key.pem uses)")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse fixture key: %v", err)
	}
	certB64, err := os.ReadFile(filepath.Join("testdata", "pop_fixture_cert.der.b64url"))
	if err != nil {
		t.Fatalf("read fixture cert: %v", err)
	}
	der, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(certB64)))
	if err != nil {
		t.Fatalf("decode fixture cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse fixture cert: %v", err)
	}
	return popFixture{key: key, keyPEM: keyPEM, cert: cert, certDER: der}
}

// verifyProofForTest is the backend's verification of §5.6, reduced to the
// signature itself: SHA-256 of the signing input, RSA-PSS with the given
// options. The agent never verifies proofs in production.
func verifyProofForTest(pub *rsa.PublicKey, sigWire string, input []byte, opts *rsa.PSSOptions) error {
	sig, err := base64.RawURLEncoding.DecodeString(sigWire)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(input)
	return rsa.VerifyPSS(pub, crypto.SHA256, digest[:], sig, opts)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

var backendPSSOptions = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}

// TestHostProofGoldenVector pins the signing input bytes and digests of
// §5.6, checks the Appendix A fixture is what the contract says it is,
// verifies the contract's signature with it, and verifies a signature this
// package produces with the fixture certificate's public key.
func TestHostProofGoldenVector(t *testing.T) {
	t.Run("material signing input", func(t *testing.T) {
		body := []byte(goldenRecipientPubB64)
		if got := sha256Hex(body); got != goldenMaterialProofBodySHA {
			t.Fatalf("body digest = %s, want %s", got, goldenMaterialProofBodySHA)
		}
		input, err := ProofSigningInput(ProofPurposeMaterial, goldenAgentID, goldenCommandID, goldenProofTS, body)
		if err != nil {
			t.Fatalf("ProofSigningInput: %v", err)
		}
		if string(input) != goldenMaterialProofInput {
			t.Fatalf("input = %q, want %q", input, goldenMaterialProofInput)
		}
		if got := sha256Hex(input); got != goldenMaterialProofInputSHA {
			t.Fatalf("input digest = %s, want %s", got, goldenMaterialProofInputSHA)
		}
	})

	t.Run("result signing input", func(t *testing.T) {
		body := ResultProofBody(goldenResultStatus, goldenResultMessage)
		if string(body) != goldenResultStatus+"\n"+goldenResultMessage {
			t.Fatalf("result body = %q", body)
		}
		if got := sha256Hex(body); got != goldenResultProofBodySHA {
			t.Fatalf("body digest = %s, want %s", got, goldenResultProofBodySHA)
		}
		input, err := ProofSigningInput(ProofPurposeResult, goldenAgentID, goldenCommandID, goldenProofTS, body)
		if err != nil {
			t.Fatalf("ProofSigningInput: %v", err)
		}
		wantPrefix := "sencai-hsd-proof-v1\nresult\n" + goldenAgentID + "\n" + goldenCommandID + "\n"
		if !strings.HasPrefix(string(input), wantPrefix) || !strings.HasSuffix(string(input), "\n1789000000\n"+goldenResultProofBodySHA) {
			t.Fatalf("input = %q", input)
		}
		if got := sha256Hex(input); got != goldenResultProofInputSHA {
			t.Fatalf("input digest = %s, want %s", got, goldenResultProofInputSHA)
		}
	})

	t.Run("report signing input uses - as the command id", func(t *testing.T) {
		body := []byte(`{"protocol":1}`)
		input, err := ProofSigningInput(ProofPurposeReport, goldenAgentID, ProofNoCommand, goldenProofTS, body)
		if err != nil {
			t.Fatalf("ProofSigningInput: %v", err)
		}
		want := "sencai-hsd-proof-v1\nreport\n" + goldenAgentID + "\n-\n1789000000\n" + sha256Hex(body)
		if string(input) != want {
			t.Fatalf("input = %q, want %q", input, want)
		}
	})

	fx := loadPoPFixture(t)

	t.Run("fixture is the contract's", func(t *testing.T) {
		if got := sha256Hex(fx.certDER); got != fixtureFingerprint {
			t.Errorf("fingerprint = %s, want %s", got, fixtureFingerprint)
		}
		if fx.cert.Subject.CommonName != goldenAgentID {
			t.Errorf("CN = %q, want %q", fx.cert.Subject.CommonName, goldenAgentID)
		}
		if fx.cert.SerialNumber.Int64() != 4242 {
			t.Errorf("serial = %s, want 4242", fx.cert.SerialNumber)
		}
		if !fx.cert.NotBefore.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) || !fx.cert.NotAfter.Equal(time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("validity = %s .. %s, want 2026-01-01 .. 2036-01-01", fx.cert.NotBefore, fx.cert.NotAfter)
		}
		pub, ok := fx.cert.PublicKey.(*rsa.PublicKey)
		if !ok || !pub.Equal(&fx.key.PublicKey) {
			t.Error("the fixture key does not match the fixture certificate")
		}
		if fx.key.N.BitLen() != 2048 {
			t.Errorf("fixture key is %d bits, want 2048", fx.key.N.BitLen())
		}
	})

	pub := fx.cert.PublicKey.(*rsa.PublicKey)

	t.Run("contract signature verifies with the fixture certificate", func(t *testing.T) {
		if err := verifyProofForTest(pub, fixtureMaterialSig, []byte(goldenMaterialProofInput), backendPSSOptions); err != nil {
			t.Fatalf("the Appendix A signature does not verify: %v", err)
		}
	})

	signer, err := ProofSigner(fx.key)
	if err != nil {
		t.Fatalf("ProofSigner(fixture key): %v", err)
	}
	sig, err := SignProof(signer, ProofPurposeMaterial, goldenAgentID, goldenCommandID, goldenProofTS, []byte(goldenRecipientPubB64))
	if err != nil {
		t.Fatalf("SignProof: %v", err)
	}

	t.Run("fresh signature verifies with the fixture certificate", func(t *testing.T) {
		if strings.ContainsAny(sig, "+/=") {
			t.Fatalf("signature %q is not base64url without padding", sig)
		}
		if err := verifyProofForTest(pub, sig, []byte(goldenMaterialProofInput), backendPSSOptions); err != nil {
			t.Fatalf("a fresh agent signature does not verify the way the backend verifies: %v", err)
		}
	})

	t.Run("salt length is exactly 32", func(t *testing.T) {
		if err := verifyProofForTest(pub, sig, []byte(goldenMaterialProofInput), &rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256}); err != nil {
			t.Fatalf("verification with an explicit 32-byte salt failed: %v", err)
		}
		// An explicit salt length is checked by VerifyPSS, so a signature
		// made with Go's default signing salt (the maximum) fails here.
		if err := verifyProofForTest(pub, sig, []byte(goldenMaterialProofInput), &rsa.PSSOptions{SaltLength: 20, Hash: crypto.SHA256}); err == nil {
			t.Fatal("the signature also verifies with a 20-byte salt — the salt length is not pinned")
		}
		maxSalt, err := rsa.SignPSS(rand.Reader, fx.key, crypto.SHA256, func() []byte { d := sha256.Sum256([]byte(goldenMaterialProofInput)); return d[:] }(), &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto})
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyProofForTest(pub, base64.RawURLEncoding.EncodeToString(maxSalt), []byte(goldenMaterialProofInput), backendPSSOptions); err == nil {
			t.Fatal("a maximum-salt signature verified with the backend's options — the pinning test above would prove nothing")
		}
	})

	t.Run("signatures are randomised", func(t *testing.T) {
		again, err := SignProof(signer, ProofPurposeMaterial, goldenAgentID, goldenCommandID, goldenProofTS, []byte(goldenRecipientPubB64))
		if err != nil {
			t.Fatal(err)
		}
		if again == sig {
			t.Fatal("two PSS signatures over the same input are identical")
		}
	})

	t.Run("every signed field is bound", func(t *testing.T) {
		for name, input := range map[string][]byte{
			"purpose":    mustProofInput(t, ProofPurposeResult, goldenAgentID, goldenCommandID, goldenProofTS, []byte(goldenRecipientPubB64)),
			"agent id":   mustProofInput(t, ProofPurposeMaterial, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", goldenCommandID, goldenProofTS, []byte(goldenRecipientPubB64)),
			"command id": mustProofInput(t, ProofPurposeMaterial, goldenAgentID, "dddddddddddddddddddddddddddddddd", goldenProofTS, []byte(goldenRecipientPubB64)),
			"timestamp":  mustProofInput(t, ProofPurposeMaterial, goldenAgentID, goldenCommandID, goldenProofTS+1, []byte(goldenRecipientPubB64)),
			"body":       mustProofInput(t, ProofPurposeMaterial, goldenAgentID, goldenCommandID, goldenProofTS, []byte(goldenRecipientPubB64+"x")),
		} {
			if err := verifyProofForTest(pub, sig, input, backendPSSOptions); err == nil {
				t.Errorf("changing the %s still verifies", name)
			}
		}
	})

	t.Run("result proof round trip", func(t *testing.T) {
		body := ResultProofBody(goldenResultStatus, goldenResultMessage)
		rs, err := SignProof(signer, ProofPurposeResult, goldenAgentID, goldenCommandID, goldenProofTS, body)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyProofForTest(pub, rs, mustProofInput(t, ProofPurposeResult, goldenAgentID, goldenCommandID, goldenProofTS, body), backendPSSOptions); err != nil {
			t.Fatalf("result proof does not verify: %v", err)
		}
		if err := verifyProofForTest(pub, rs, mustProofInput(t, ProofPurposeResult, goldenAgentID, goldenCommandID, goldenProofTS, ResultProofBody(StatusFailed, goldenResultMessage)), backendPSSOptions); err == nil {
			t.Fatal("a result proof for completed verifies as failed")
		}
	})
}

func mustProofInput(t testing.TB, purpose, agentID, commandID string, ts int64, body []byte) []byte {
	t.Helper()
	in, err := ProofSigningInput(purpose, agentID, commandID, ts, body)
	if err != nil {
		t.Fatalf("ProofSigningInput(%s): %v", purpose, err)
	}
	return in
}

func TestProofSigningInputRefusals(t *testing.T) {
	body := []byte("x")
	cases := map[string]struct {
		purpose, agent, command string
		ts                      int64
	}{
		"unknown purpose":              {"exec", goldenAgentID, goldenCommandID, goldenProofTS},
		"empty purpose":                {"", goldenAgentID, goldenCommandID, goldenProofTS},
		"material without a command":   {ProofPurposeMaterial, goldenAgentID, ProofNoCommand, goldenProofTS},
		"result without a command":     {ProofPurposeResult, goldenAgentID, "", goldenProofTS},
		"report tied to a command":     {ProofPurposeReport, goldenAgentID, goldenCommandID, goldenProofTS},
		"agent id not a document id":   {ProofPurposeMaterial, "agent\nx" + strings.Repeat("a", 24), goldenCommandID, goldenProofTS},
		"command id with a newline":    {ProofPurposeResult, goldenAgentID, goldenCommandID[:24] + "\n", goldenProofTS},
		"zero timestamp":               {ProofPurposeMaterial, goldenAgentID, goldenCommandID, 0},
		"negative timestamp":           {ProofPurposeMaterial, goldenAgentID, goldenCommandID, -1},
		"uppercase purpose":            {"MATERIAL", goldenAgentID, goldenCommandID, goldenProofTS},
		"report with an empty command": {ProofPurposeReport, goldenAgentID, "", goldenProofTS},
	}
	for name, tc := range cases {
		if _, err := ProofSigningInput(tc.purpose, tc.agent, tc.command, tc.ts, body); !errors.Is(err, ErrInvalidProofInput) {
			t.Errorf("%s: ProofSigningInput = %v, want ErrInvalidProofInput", name, err)
		}
	}
}

func TestProofSignerAcceptsOnlyRSA2048OrLonger(t *testing.T) {
	fx := loadPoPFixture(t)

	// What buildTLSConfig loads with tls.LoadX509KeyPair must be accepted as
	// is: tls.Certificate.PrivateKey holds a *rsa.PrivateKey for this key.
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fx.certDER})
	pair, err := tls.X509KeyPair(certPEM, fx.keyPEM)
	if err != nil {
		t.Fatalf("tls.X509KeyPair(fixture): %v", err)
	}
	if _, err := ProofSigner(pair.PrivateKey); err != nil {
		t.Fatalf("ProofSigner(tls.Certificate.PrivateKey) = %v, want nil", err)
	}

	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ProofSigner(ec); err == nil {
		t.Error("ProofSigner accepted an ECDSA key")
	}
	if _, err := SignProof(ec, ProofPurposeMaterial, goldenAgentID, goldenCommandID, goldenProofTS, []byte("x")); err == nil {
		t.Error("SignProof signed with an ECDSA key")
	}
	short, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ProofSigner(short); err == nil {
		t.Error("ProofSigner accepted a 1024-bit RSA key")
	}
	if _, err := SignProof(short, ProofPurposeMaterial, goldenAgentID, goldenCommandID, goldenProofTS, []byte("x")); err == nil {
		t.Error("SignProof signed with a 1024-bit RSA key")
	}
	if _, err := ProofSigner((*rsa.PrivateKey)(nil)); err == nil {
		t.Error("ProofSigner accepted a nil RSA key")
	}
	if _, err := ProofSigner(nil); err == nil {
		t.Error("ProofSigner accepted nil")
	}
	if _, err := SignProof(nil, ProofPurposeMaterial, goldenAgentID, goldenCommandID, goldenProofTS, []byte("x")); err == nil {
		t.Error("SignProof accepted a nil signer")
	}
	signer, _ := ProofSigner(fx.key)
	if _, err := SignProof(signer, "exec", goldenAgentID, goldenCommandID, goldenProofTS, []byte("x")); !errors.Is(err, ErrInvalidProofInput) {
		t.Errorf("SignProof with an invalid purpose = %v, want ErrInvalidProofInput", err)
	}
}
