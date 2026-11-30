package shell

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

// streamVectorsSHA256 pins testdata/shell-stream-vectors-v1.json. The same file is copied into
// ssh-proxy-service (src/tests/fixtures); the two copies must stay byte-identical. The RSA parts are
// random per generation (scripts/gen-shell-stream-vectors), so a new file means a new pin in both.
const streamVectorsSHA256 = "13d669cc8c047cd5cd9f8d1b53ec4f0168bfb1deabcd3c759bd1a307fc2ffcd2"

type vDoc struct {
	Format    string `json:"format"`
	Constants struct {
		HKDFInfoPrefix   string `json:"hkdf_info_prefix"`
		AADPrefix        string `json:"aad_prefix"`
		ProofDomain      string `json:"proof_domain"`
		TranscriptDomain string `json:"transcript_domain"`
		DirR2A           uint32 `json:"dir_r2a"`
		DirA2R           uint32 `json:"dir_a2r"`
		FrameHelloAgent  byte   `json:"frame_hello_agent"`
		FrameGWPeer      byte   `json:"frame_gw_peer"`
		FrameGWClose     byte   `json:"frame_gw_close"`
		FrameSealed      byte   `json:"frame_sealed"`
		MaxData          int    `json:"max_data"`
		InitialCredit    int    `json:"initial_credit"`
		WindowStep       int    `json:"window_step"`
		ProofSkewS       int64  `json:"proof_skew_s"`
		PSSSaltLen       int    `json:"pss_salt_len"`
	} `json:"constants"`
	Session struct {
		AgentID     string `json:"agent_id"`
		SID         string `json:"sid"`
		RelayScalar string `json:"relay_scalar_hex"`
		RelayPubHex string `json:"relay_pub_hex"`
		RelayPubB64 string `json:"relay_pub_b64u"`
		AgentScalar string `json:"agent_scalar_hex"`
		AgentPubHex string `json:"agent_pub_hex"`
		AgentPubB64 string `json:"agent_pub_b64u"`
		SharedHex   string `json:"shared_hex"`
		SaltHex     string `json:"salt_hex"`
		Info        string `json:"info"`
		OKMHex      string `json:"okm_hex"`
		KR2AHex     string `json:"k_r2a_hex"`
		KA2RHex     string `json:"k_a2r_hex"`
	} `json:"session"`
	Hello struct {
		ProofTS       int64  `json:"proof_ts"`
		Now           int64  `json:"now"`
		ProofInput    string `json:"proof_input"`
		ProofB64      string `json:"proof_b64u"`
		FrameHex      string `json:"frame_hex"`
		TranscriptHex string `json:"transcript_hex"`
	} `json:"hello"`
	AgentTLS struct {
		SPKI string `json:"rsa_public_spki_b64"`
		Cert string `json:"cert_der_b64"`
		FP   string `json:"cert_sha256_hex"`
		CN   string `json:"common_name"`
	} `json:"agent_tls"`
	Frames []struct {
		ID, Dir, Type string
		Seq           uint64 `json:"seq"`
		InnerHex      string `json:"inner_hex"`
		WireHex       string `json:"wire_hex"`
	} `json:"frames"`
	NegativeFrames []struct {
		ID        string `json:"id"`
		Dir       string `json:"dir"`
		ExpectSeq uint64 `json:"expect_seq"`
		WireHex   string `json:"wire_hex"`
		Expect    string `json:"expect"`
	} `json:"negative_frames"`
	InnerNegative []struct {
		ID       string `json:"id"`
		PlainHex string `json:"plain_hex"`
	} `json:"inner_negative"`
	HelloNegative []struct {
		ID       string `json:"id"`
		FrameHex string `json:"frame_hex"`
	} `json:"hello_negative"`
	ProofCases []struct {
		ID      string `json:"id"`
		AgentID string `json:"agent_id"`
		SID     string `json:"sid"`
		ProofTS int64  `json:"proof_ts"`
		RelayPb string `json:"relay_pub_hex"`
		AgentPb string `json:"agent_pub_hex"`
		SPKI    string `json:"rsa_public_spki_b64"`
		Sig     string `json:"sig_b64u"`
		Expect  string `json:"expect"`
	} `json:"proof_cases"`
	CertCases []struct {
		ID      string `json:"id"`
		Cert    string `json:"cert_der_b64"`
		AgentID string `json:"agent_id"`
		FP      string `json:"expected_fingerprint_hex"`
		Now     int64  `json:"now"`
		Expect  string `json:"expect"`
	} `json:"cert_cases"`
	TSCases []struct {
		Now     int64 `json:"now"`
		ProofTS int64 `json:"proof_ts"`
		OK      bool  `json:"ok"`
	} `json:"proof_timestamp_cases"`
	X25519Negative []struct {
		ID  string `json:"id"`
		Pub string `json:"peer_pub_hex"`
	} `json:"x25519_negative"`
}

func loadVectors(t *testing.T) *vDoc {
	t.Helper()
	raw, err := os.ReadFile("testdata/shell-stream-vectors-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != streamVectorsSHA256 {
		t.Fatalf("testdata/shell-stream-vectors-v1.json is not the normative file: sha256 %s", got)
	}
	var d vDoc
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	if d.Format != "sencai-shell-stream-vectors-v1" {
		t.Fatalf("format %q", d.Format)
	}
	return &d
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func key32(t testing.TB, s string) (k [KeyLen]byte) {
	t.Helper()
	b := unhex(t, s)
	if len(b) != KeyLen {
		t.Fatalf("not 32 bytes: %s", s)
	}
	copy(k[:], b)
	return
}

func TestConstantsMatchTheVectorFile(t *testing.T) {
	d := loadVectors(t)
	c := d.Constants
	if c.HKDFInfoPrefix != HKDFInfoPrefix || c.AADPrefix != AADPrefix || c.ProofDomain != ProofDomain || c.TranscriptDomain != TranscriptDomain ||
		c.DirR2A != DirR2A || c.DirA2R != DirA2R || c.FrameHelloAgent != FrameHelloAgent || c.FrameGWPeer != FrameGWPeer ||
		c.FrameGWClose != FrameGWClose || c.FrameSealed != FrameSealed || c.MaxData != MaxDataPayload ||
		c.InitialCredit != InitialCredit || c.WindowStep != WindowStep || c.ProofSkewS != ProofSkew || c.PSSSaltLen != 32 {
		t.Fatalf("a constant of the package differs from the vector file: %+v", c)
	}
}

func TestKeyScheduleMatchesTheVectors(t *testing.T) {
	d := loadVectors(t)
	s := d.Session
	rPub, aPub := unhex(t, s.RelayPubHex), unhex(t, s.AgentPubHex)
	if base64.RawURLEncoding.EncodeToString(rPub) != s.RelayPubB64 || base64.RawURLEncoding.EncodeToString(aPub) != s.AgentPubB64 {
		t.Fatal("the base64url spelling of a public key differs from its hex")
	}
	rPriv, err := newPrivate(unhex(t, s.RelayScalar))
	if err != nil {
		t.Fatal(err)
	}
	aPriv, err := newPrivate(unhex(t, s.AgentScalar))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rPriv.PublicKey().Bytes(), rPub) || !bytes.Equal(aPriv.PublicKey().Bytes(), aPub) {
		t.Fatal("the public key does not follow from the scalar")
	}
	// both sides reach the same secret
	z1, err := SharedSecret(rPriv, aPub)
	if err != nil {
		t.Fatal(err)
	}
	z2, err := SharedSecret(aPriv, rPub)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(z1) != s.SharedHex || hex.EncodeToString(z2) != s.SharedHex {
		t.Fatalf("shared secret %x / %x, want %s", z1, z2, s.SharedHex)
	}
	if hex.EncodeToString(append(append([]byte(nil), rPub...), aPub...)) != s.SaltHex || HKDFInfoPrefix+s.AgentID+"|"+s.SID != s.Info {
		t.Fatal("salt or info is not what the schedule says")
	}
	k, err := DeriveKeys(z1, rPub, aPub, s.AgentID, s.SID)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(k.R2A[:]) != s.KR2AHex || hex.EncodeToString(k.A2R[:]) != s.KA2RHex ||
		s.KR2AHex+s.KA2RHex != s.OKMHex || s.KR2AHex == s.KA2RHex {
		t.Fatalf("keys %x %x", k.R2A, k.A2R)
	}
	// a changed input changes the keys
	other, _ := DeriveKeys(z1, aPub, rPub, s.AgentID, s.SID) // the roles swapped
	if other.R2A == k.R2A {
		t.Fatal("the salt order must matter")
	}
	other, _ = DeriveKeys(z1, rPub, aPub, s.AgentID, "ckshellvectorsession0002")
	if other.R2A == k.R2A {
		t.Fatal("the session id must matter")
	}
	if _, err := DeriveKeys(z1, rPub, aPub, "Not An Id", s.SID); !errors.Is(err, ErrBadID) {
		t.Fatalf("a bad agent id: %v", err)
	}
}

func TestLowOrderAndMalformedPeerKeysAreRefused(t *testing.T) {
	d := loadVectors(t)
	own, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if len(d.X25519Negative) < 3 {
		t.Fatal("no x25519 negative vectors")
	}
	for _, c := range d.X25519Negative {
		if _, err := SharedSecret(own, unhex(t, c.Pub)); !errors.Is(err, ErrBadPub) {
			t.Errorf("%s: %v", c.ID, err)
		}
	}
}

func TestSealedFramesMatchTheVectorsInBothDirections(t *testing.T) {
	d := loadVectors(t)
	s := d.Session
	kR2A, kA2R := key32(t, s.KR2AHex), key32(t, s.KA2RHex)
	sealR, sealA := NewSealer(kR2A, DirR2A, s.SID), NewSealer(kA2R, DirA2R, s.SID)
	openR, openA := NewOpener(kR2A, DirR2A, s.SID), NewOpener(kA2R, DirA2R, s.SID)
	if len(d.Frames) != 10 {
		t.Fatalf("%d frames", len(d.Frames))
	}
	for _, f := range d.Frames {
		plain, wire := unhex(t, f.InnerHex), unhex(t, f.WireHex)
		sl, op := sealR, openR
		if f.Dir == "a2r" {
			sl, op = sealA, openA
		}
		got, err := sl.Seal(plain)
		if err != nil {
			t.Fatalf("%s: %v", f.ID, err)
		}
		if !bytes.Equal(got, wire) {
			t.Fatalf("%s: sealed %x, vector %x", f.ID, got, wire)
		}
		if op.Next() != f.Seq {
			t.Fatalf("%s: opener expects %d, vector says %d", f.ID, op.Next(), f.Seq)
		}
		back, err := op.Open(wire)
		if err != nil || !bytes.Equal(back, plain) {
			t.Fatalf("%s: open: %v", f.ID, err)
		}
		// every vector plaintext is a valid inner message of the type the vector names
		m, err := ParseInner(plain)
		if err != nil {
			t.Fatalf("%s: %v", f.ID, err)
		}
		want := map[string]MsgType{"HELLO_ACK": MsgHelloAck, "READY": MsgReady, "DATA": MsgData, "RESIZE": MsgResize, "WINDOW": MsgWindow, "PING": MsgPing, "PONG": MsgPong, "CLOSE": MsgClose}
		if m.Type != want[f.Type] {
			t.Fatalf("%s: type %d, want %s", f.ID, m.Type, f.Type)
		}
	}
	// the decoded content of a few of them
	m, _ := ParseInner(unhex(t, d.Frames[4].InnerHex))
	if m.Cols != 120 || m.Rows != 40 {
		t.Fatalf("resize %dx%d", m.Cols, m.Rows)
	}
	m, _ = ParseInner(unhex(t, d.Frames[9].InnerHex))
	if m.Code != 1000 || m.Reason != "exit=0" {
		t.Fatalf("close %d %q", m.Code, m.Reason)
	}
	m, _ = ParseInner(unhex(t, d.Frames[1].InnerHex))
	if m.LocalUser != "alice" {
		t.Fatalf("ready %q", m.LocalUser)
	}
}

func TestFramesThatMustBeRefused(t *testing.T) {
	d := loadVectors(t)
	s := d.Session
	keys := map[string][KeyLen]byte{"r2a": key32(t, s.KR2AHex), "a2r": key32(t, s.KA2RHex)}
	dirs := map[string]uint32{"r2a": DirR2A, "a2r": DirA2R}
	want := map[string]error{"tag_failure": ErrTagFailure, "bad_seq": ErrBadSeq, "bad_type": ErrBadType, "short_frame": ErrShortFrame}
	if len(d.NegativeFrames) < 12 {
		t.Fatalf("%d negative frames", len(d.NegativeFrames))
	}
	for _, n := range d.NegativeFrames {
		_, err := OpenFrame(keys[n.Dir], dirs[n.Dir], s.SID, n.ExpectSeq, unhex(t, n.WireHex))
		if !errors.Is(err, want[n.Expect]) {
			t.Errorf("%s: want %s, got %v", n.ID, n.Expect, err)
		}
	}
}

func TestAnOpenerThatFailedOnceNeverRecovers(t *testing.T) {
	d := loadVectors(t)
	s := d.Session
	k := key32(t, s.KR2AHex)
	op := NewOpener(k, DirR2A, s.SID)
	good := unhex(t, d.Frames[0].WireHex)
	bad := append([]byte(nil), good...)
	bad[len(bad)-1] ^= 1
	if _, err := op.Open(bad); !errors.Is(err, ErrTagFailure) {
		t.Fatal(err)
	}
	if _, err := op.Open(good); !errors.Is(err, ErrTagFailure) {
		t.Fatalf("a failed stream must stay failed, got %v", err)
	}
}

func TestSealRefusesWhatTheReceiverWouldRefuse(t *testing.T) {
	var k [KeyLen]byte
	if _, err := SealFrame(k, DirR2A, "ckshellvectorsession0001", MaxSeq+1, []byte{1}); !errors.Is(err, ErrSeqEnd) {
		t.Fatal(err)
	}
	if _, err := SealFrame(k, DirR2A, "ckshellvectorsession0001", 0, make([]byte, MaxDataPayload+2)); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	// the largest plaintext (DATA of 16384 bytes) fits, and a frame of it is far below the gateway cap
	f, err := SealFrame(k, DirR2A, "ckshellvectorsession0001", 0, append([]byte{byte(MsgData)}, make([]byte, MaxDataPayload)...))
	if err != nil || len(f) > MaxOuterFrame {
		t.Fatalf("%v %d", err, len(f))
	}
}

func TestInnerMessagesTheParserMustRefuse(t *testing.T) {
	d := loadVectors(t)
	if len(d.InnerNegative) < 23 {
		t.Fatalf("%d inner negatives", len(d.InnerNegative))
	}
	for _, n := range d.InnerNegative {
		if _, err := ParseInner(unhex(t, n.PlainHex)); !errors.Is(err, ErrBadMessage) {
			t.Errorf("%s: accepted (%v)", n.ID, err)
		}
	}
	// the limits themselves
	if _, err := ParseInner(append([]byte{byte(MsgData)}, make([]byte, MaxDataPayload)...)); err != nil {
		t.Errorf("DATA of 16384 bytes: %v", err)
	}
	if _, err := ParseInner(append([]byte{byte(MsgData)}, make([]byte, MaxDataPayload+1)...)); err == nil {
		t.Error("DATA of 16385 bytes accepted")
	}
	if _, err := EncodeClose(1000, string(bytes.Repeat([]byte("a"), MaxCloseReason))); err != nil {
		t.Errorf("a 128 byte reason: %v", err)
	}
	if p, err := EncodeWindow(InitialCredit); err != nil {
		t.Errorf("window of the whole credit: %v %x", err, p)
	}
	if _, err := EncodeWindow(InitialCredit + 1); err == nil {
		t.Error("a window above the credit ceiling")
	}
	if _, err := EncodeResize(20, 5); err != nil {
		t.Error(err)
	}
	if _, err := EncodeResize(500, 200); err != nil {
		t.Error(err)
	}
}

func TestHelloFrame(t *testing.T) {
	d := loadVectors(t)
	frame := unhex(t, d.Hello.FrameHex)
	h, err := ParseHello(frame)
	if err != nil {
		t.Fatal(err)
	}
	if h.SID != d.Session.SID || h.ProofTS != d.Hello.ProofTS || hex.EncodeToString(h.AgentPub) != d.Session.AgentPubHex ||
		base64.RawURLEncoding.EncodeToString(h.Proof) != d.Hello.ProofB64 {
		t.Fatalf("%+v", h)
	}
	again, err := EncodeHello(h)
	if err != nil || !bytes.Equal(again, frame) {
		t.Fatalf("the canonical encoding differs: %v", err)
	}
	for _, n := range d.HelloNegative {
		if _, err := ParseHello(unhex(t, n.FrameHex)); err == nil {
			t.Errorf("%s: accepted", n.ID)
		}
	}
	// the transcript hash of the vector
	th := TranscriptHash(d.Session.AgentID, d.Session.SID, d.Hello.ProofTS, unhex(t, d.Session.RelayPubHex), unhex(t, d.Session.AgentPubHex), h.Proof)
	if hex.EncodeToString(th[:]) != d.Hello.TranscriptHex {
		t.Fatalf("transcript %x", th)
	}
	if hex.EncodeToString(unhex(t, d.Frames[0].InnerHex)[1:]) != d.Hello.TranscriptHex {
		t.Fatal("the HELLO_ACK frame does not carry the transcript hash")
	}
}

func rsaFromSPKI(t testing.TB, b64 string) *rsa.PublicKey {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	return k.(*rsa.PublicKey)
}

func TestProofVectors(t *testing.T) {
	d := loadVectors(t)
	in, err := ProofSigningInput(d.Session.AgentID, d.Session.SID, d.Hello.ProofTS, unhex(t, d.Session.RelayPubHex), unhex(t, d.Session.AgentPubHex))
	if err != nil || string(in) != d.Hello.ProofInput {
		t.Fatalf("signing input %q (%v), vector %q", in, err, d.Hello.ProofInput)
	}
	if len(d.ProofCases) < 12 {
		t.Fatalf("%d proof cases", len(d.ProofCases))
	}
	for _, c := range d.ProofCases {
		sig, err := base64.RawURLEncoding.DecodeString(c.Sig)
		if err != nil {
			t.Fatal(err)
		}
		err = VerifyProof(rsaFromSPKI(t, c.SPKI), c.AgentID, c.SID, c.ProofTS, unhex(t, c.RelayPb), unhex(t, c.AgentPb), sig)
		if (c.Expect == "valid") != (err == nil) {
			t.Errorf("%s: expect %s, got %v", c.ID, c.Expect, err)
		}
	}
}

// A signature made now verifies, and one made with Go's default (maximum) salt does not: the verifier
// must pin the salt length at 32.
func TestSignThenVerifyRoundTrip(t *testing.T) {
	d := loadVectors(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rp, ap := unhex(t, d.Session.RelayPubHex), unhex(t, d.Session.AgentPubHex)
	sig, err := SignProof(key, d.Session.AgentID, d.Session.SID, d.Hello.ProofTS, rp, ap)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyProof(&key.PublicKey, d.Session.AgentID, d.Session.SID, d.Hello.ProofTS, rp, ap, sig); err != nil {
		t.Fatal(err)
	}
	in, _ := ProofSigningInput(d.Session.AgentID, d.Session.SID, d.Hello.ProofTS, rp, ap)
	dg := sha256.Sum256(in)
	auto, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, dg[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	if VerifyProof(&key.PublicKey, d.Session.AgentID, d.Session.SID, d.Hello.ProofTS, rp, ap, auto) == nil {
		t.Fatal("a signature with a salt of the maximum length was accepted")
	}
	short, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignProof(short, d.Session.AgentID, d.Session.SID, d.Hello.ProofTS, rp, ap); err == nil {
		t.Fatal("a 1024 bit key signed a proof")
	}
}

func TestProofTimestampWindow(t *testing.T) {
	d := loadVectors(t)
	if len(d.TSCases) != 5 {
		t.Fatalf("%d cases", len(d.TSCases))
	}
	for _, c := range d.TSCases {
		if ProofTimestampOK(c.Now, c.ProofTS) != c.OK {
			t.Errorf("now %d ts %d: want %v", c.Now, c.ProofTS, c.OK)
		}
	}
}

// The checks the relay applies to the certificate of the agent's data leg are not part of this package
// (the relay is TypeScript); this test only proves that the certificates of the vector file are what the
// file says they are, so the TypeScript test of the same cases rests on the same facts.
func TestCertificatesOfTheVectorFile(t *testing.T) {
	d := loadVectors(t)
	der, err := base64.StdEncoding.DecodeString(d.AgentTLS.Cert)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(sum[:]) != d.AgentTLS.FP || c.Subject.CommonName != d.AgentTLS.CN || c.Subject.CommonName != d.Session.AgentID {
		t.Fatal("the certificate is not the one the vector file describes")
	}
	pub := c.PublicKey.(*rsa.PublicKey)
	if !pub.Equal(rsaFromSPKI(t, d.AgentTLS.SPKI)) {
		t.Fatal("the certificate's key is not the proof key")
	}
	for _, cc := range d.CertCases {
		der, err := base64.StdEncoding.DecodeString(cc.Cert)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("%s: %v", cc.ID, err)
		}
		got := "ok"
		now := time.Unix(cc.Now, 0)
		s := sha256.Sum256(der)
		switch {
		case hex.EncodeToString(s[:]) != cc.FP:
			got = "fingerprint_mismatch"
		case c.Subject.CommonName != cc.AgentID:
			got = "cn_mismatch"
		case now.After(c.NotAfter):
			got = "expired"
		case now.Before(c.NotBefore):
			got = "not_yet_valid"
		case c.PublicKey.(*rsa.PublicKey).N.BitLen() < 2048:
			got = "rsa_too_short"
		}
		if got != cc.Expect {
			t.Errorf("%s: expect %s, got %s", cc.ID, cc.Expect, got)
		}
	}
}
