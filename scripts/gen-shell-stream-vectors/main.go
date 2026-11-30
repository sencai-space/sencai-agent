// Command gen-shell-stream-vectors writes internal/shell/testdata/shell-stream-vectors-v1.json, the golden
// vectors of the interactive shell stream (OPS-125, docs/AGENT-SHELL-PROTOCOL.md): the X25519 + HKDF key
// schedule, the sealed AES-256-GCM frames in both directions, the frames a receiver must refuse, the inner
// message grammar, the agent proof (RSASSA-PSS) and the agent certificate checks of the relay.
//
// The same file is copied byte for byte into ssh-proxy-service (src/tests/fixtures) and pinned by SHA-256
// in the tests of both repositories. Everything is deterministic (the X25519 scalars are derived from a
// published seed, AES-GCM nonces come from the direction and the sequence) EXCEPT the RSA material: the
// agent TEST keys and certificates are generated with crypto/rand and the PSS signatures use a random
// salt, so running this program again produces a different file that must be copied to both repositories
// and re-pinned. No RSA private key is written: the tests verify the pinned signatures with the public
// key and, for a sign-then-verify round trip, generate a key of their own.
//
// This program deliberately does NOT import internal/shell: it is the independent writer of the format, so
// a mistake in the package cannot hide behind a vector produced by the same mistake.
//
// Usage: go run ./scripts/gen-shell-stream-vectors > internal/shell/testdata/shell-stream-vectors-v1.json
package main

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"time"
)

const (
	agentID = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
	sid     = "ckshellvectorsession0001"
	sidB    = "ckshellvectorsession0002"
	proofTS = int64(1790000020)
	nowRel  = int64(1790000025)

	infoPrefix  = "sencai.agent-shell.v1|"
	aadPrefix   = "sencai-shell-v1"
	proofDomain = "sencai-agent-shell-proof-v1"
	trDomain    = "sencai-shell-transcript-v1"
)

var b64 = base64.RawURLEncoding

func hx(b []byte) string { return hex.EncodeToString(b) }

func scalar(label string) []byte {
	h := sha256.Sum256([]byte("sencai-shell-stream-vectors-v1 test scalar: " + label))
	return h[:]
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func nonce(dir uint32, seq uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint32(n[:4], dir)
	binary.BigEndian.PutUint64(n[4:], seq)
	return n
}

func seal(k []byte, dir uint32, sidv string, seq uint64, plain []byte) []byte {
	blk := must(aes.NewCipher(k))
	g := must(cipher.NewGCM(blk))
	aad := append([]byte(aadPrefix+sidv), 0x10)
	ct := g.Seal(nil, nonce(dir, seq), plain, aad)
	w := []byte{0x10}
	w = binary.BigEndian.AppendUint64(w, seq)
	return append(w, ct...)
}

func proofInput(agent, sidv string, ts int64, rp, ap []byte) []byte {
	h := sha256.Sum256(append(append([]byte(nil), rp...), ap...))
	return []byte(proofDomain + "\n" + agent + "\n" + sidv + "\n" + strconv.FormatInt(ts, 10) + "\n" + hx(h[:]))
}

func signPSS(k *rsa.PrivateKey, input []byte, salt int) []byte {
	d := sha256.Sum256(input)
	return must(rsa.SignPSS(rand.Reader, k, crypto.SHA256, d[:], &rsa.PSSOptions{SaltLength: salt, Hash: crypto.SHA256}))
}

func spki(k *rsa.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(must(x509.MarshalPKIXPublicKey(&k.PublicKey)))
}

func cert(k *rsa.PrivateKey, cn string, nb, na time.Time) []byte {
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: nb, NotAfter: na,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	return must(x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k))
}

func jsonStr(s string) string { b, _ := json.Marshal(s); return string(b) }

func helloFrame(sidv string, agentPub []byte, ts int64, proof []byte) []byte {
	return append([]byte{0x01}, []byte(`{"v":1,"sid":`+jsonStr(sidv)+`,"agent_pub":"`+b64.EncodeToString(agentPub)+`","proof_ts":`+strconv.FormatInt(ts, 10)+`,"proof":"`+b64.EncodeToString(proof)+`"}`)...)
}

type kv map[string]any

func main() {
	x := ecdh.X25519()
	rPriv := must(x.NewPrivateKey(scalar("relay")))
	aPriv := must(x.NewPrivateKey(scalar("agent")))
	rPub, aPub := rPriv.PublicKey().Bytes(), aPriv.PublicKey().Bytes()
	shared := must(rPriv.ECDH(aPriv.PublicKey()))
	shared2 := must(aPriv.ECDH(rPriv.PublicKey()))
	if hx(shared) != hx(shared2) {
		panic("ecdh is not symmetric")
	}
	salt := append(append([]byte(nil), rPub...), aPub...)
	info := infoPrefix + agentID + "|" + sid
	okm := must(hkdf.Key(sha256.New, shared, salt, info, 64))
	kR2A, kA2R := okm[:32], okm[32:]

	// the agent's TLS material
	rsaA := must(rsa.GenerateKey(rand.Reader, 2048))
	rsaB := must(rsa.GenerateKey(rand.Reader, 2048)) // another agent's key
	rsa1024 := must(rsa.GenerateKey(rand.Reader, 1024))
	nb := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	na := time.Date(2126, 1, 1, 0, 0, 0, 0, time.UTC)
	certOK := cert(rsaA, agentID, nb, na)
	fp := func(der []byte) string { s := sha256.Sum256(der); return hx(s[:]) }

	in := proofInput(agentID, sid, proofTS, rPub, aPub)
	proof := signPSS(rsaA, in, 32)
	tr := sha256.Sum256(append(append(append(append([]byte(nil), []byte(trDomain+"\n"+agentID+"\n"+sid+"\n"+strconv.FormatInt(proofTS, 10)+"\n")...), rPub...), aPub...), proof...))

	// ---- sealed frames, both directions
	type fr struct {
		ID, Dir, Type string
		Seq           uint64
		plain         []byte
	}
	ready := []byte(`{"local_user":"alice"}`)
	be16 := func(a, b uint16) []byte {
		return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, a), b)
	}
	closeMsg := func(code uint16, r string) []byte {
		return append(binary.BigEndian.AppendUint16([]byte{0x06}, code), r...)
	}
	ping := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	frames := []fr{
		{"F01", "r2a", "HELLO_ACK", 0, append([]byte{0x07}, tr[:]...)},
		{"F02", "a2r", "READY", 0, append([]byte{0x08}, ready...)},
		{"F03", "r2a", "DATA", 1, append([]byte{0x01}, "ls -l\r"...)},
		{"F04", "a2r", "DATA", 1, append([]byte{0x01}, "total 0\r\n"...)},
		{"F05", "r2a", "RESIZE", 2, append([]byte{0x02}, be16(120, 40)...)},
		{"F06", "a2r", "WINDOW", 2, binary.BigEndian.AppendUint32([]byte{0x03}, 131072)},
		{"F07", "r2a", "PING", 3, append([]byte{0x04}, ping...)},
		{"F08", "a2r", "PONG", 3, append([]byte{0x05}, ping...)},
		{"F09", "r2a", "CLOSE", 4, closeMsg(1000, "user")},
		{"F10", "a2r", "CLOSE", 4, closeMsg(1000, "exit=0")},
	}
	var outFrames []kv
	wires := map[string][]byte{}
	for _, f := range frames {
		k, d := kR2A, uint32(1)
		if f.Dir == "a2r" {
			k, d = kA2R, 2
		}
		w := seal(k, d, sid, f.Seq, f.plain)
		wires[f.ID] = w
		outFrames = append(outFrames, kv{"id": f.ID, "dir": f.Dir, "seq": f.Seq, "type": f.Type, "inner_hex": hx(f.plain), "wire_hex": hx(w)})
	}
	mut := func(b []byte, i int) []byte { c := append([]byte(nil), b...); c[i] ^= 0x01; return c }
	setSeq := func(b []byte, s uint64) []byte {
		c := append([]byte(nil), b...)
		binary.BigEndian.PutUint64(c[1:9], s)
		return c
	}
	neg := func(id, desc, dir string, expectSeq uint64, wire []byte, expect string) kv {
		return kv{"id": id, "desc": desc, "dir": dir, "expect_seq": expectSeq, "wire_hex": hx(wire), "expect": expect}
	}
	f01, f02, f03, f07 := wires["F01"], wires["F02"], wires["F03"], wires["F07"]
	otherSID := seal(kR2A, 1, sidB, 0, frames[0].plain)
	wrongType := append([]byte(nil), f01...)
	wrongType[0] = 0x11
	hello := helloFrame(sid, aPub, proofTS, proof)
	negFrames := []kv{
		neg("N01", "a bit of the ciphertext flipped", "r2a", 0, mut(f01, 12), "tag_failure"),
		neg("N02", "a bit of the tag flipped", "r2a", 0, mut(f01, len(f01)-1), "tag_failure"),
		neg("N03", "replay: sequence 1 again when 2 is expected", "r2a", 2, f03, "bad_seq"),
		neg("N04", "gap: a genuine frame of sequence 3 when 2 is expected", "r2a", 2, f07, "bad_seq"),
		neg("N05", "the sequence field rewritten to the expected value (the nonce no longer matches)", "r2a", 2, setSeq(f03, 2), "tag_failure"),
		neg("N06", "a frame of the other direction (other key, other nonce prefix)", "r2a", 0, f02, "tag_failure"),
		neg("N07", "sealed under another session id (the AAD differs)", "r2a", 0, otherSID, "tag_failure"),
		neg("N08", "an unknown outer type byte 0x11", "r2a", 0, wrongType, "bad_type"),
		neg("N09", "shorter than type + sequence + tag (24 bytes)", "r2a", 0, f01[:24], "short_frame"),
		neg("N10", "the last three bytes cut off", "r2a", 0, f01[:len(f01)-3], "tag_failure"),
		neg("N11", "a HELLO_AGENT frame on the sealed stream", "r2a", 0, hello, "bad_type"),
		neg("N12", "an empty frame", "r2a", 0, []byte{}, "short_frame"),
	}

	// ---- inner messages the parser must refuse
	long := make([]byte, 129)
	for i := range long {
		long[i] = 'a'
	}
	innerNeg := []kv{}
	addIn := func(id, desc string, plain []byte) {
		innerNeg = append(innerNeg, kv{"id": id, "desc": desc, "plain_hex": hx(plain), "expect": "reject"})
	}
	addIn("I01", "empty plaintext", nil)
	addIn("I02", "type 0x00", []byte{0x00})
	addIn("I03", "type 0x09", []byte{0x09, 0})
	addIn("I04", "DATA without payload", []byte{0x01})
	addIn("I05", "RESIZE of 3 bytes", []byte{0x02, 0, 80})
	addIn("I06", "RESIZE with 19 columns", append([]byte{0x02}, be16(19, 24)...))
	addIn("I07", "RESIZE with 501 columns", append([]byte{0x02}, be16(501, 24)...))
	addIn("I08", "RESIZE with 4 rows", append([]byte{0x02}, be16(80, 4)...))
	addIn("I09", "RESIZE with 201 rows", append([]byte{0x02}, be16(80, 201)...))
	addIn("I10", "WINDOW of 3 bytes", []byte{0x03, 0, 0, 1})
	addIn("I11", "WINDOW of zero", []byte{0x03, 0, 0, 0, 0})
	addIn("I12", "PING of 7 bytes", append([]byte{0x04}, ping[:7]...))
	addIn("I13", "PONG of 9 bytes", append([]byte{0x05}, append(ping, 9)...))
	addIn("I14", "CLOSE of 2 bytes", []byte{0x06, 0x03})
	addIn("I15", "CLOSE with a 129 byte reason", append(closeMsg(1000, ""), long...))
	addIn("I16", "CLOSE with a control character in the reason", closeMsg(1000, "a\x07b"))
	addIn("I17", "CLOSE with invalid UTF-8 in the reason", closeMsg(1000, "\xff"))
	addIn("I18", "HELLO_ACK of 31 bytes", append([]byte{0x07}, tr[:31]...))
	addIn("I19", "READY with an upper-case account", append([]byte{0x08}, `{"local_user":"Alice"}`...))
	addIn("I20", "READY with an extra member", append([]byte{0x08}, `{"local_user":"alice","x":1}`...))
	addIn("I21", "READY that is not canonical (a space after the colon)", append([]byte{0x08}, `{"local_user": "alice"}`...))
	addIn("I22", "READY with an empty account", append([]byte{0x08}, `{"local_user":""}`...))
	addIn("I23", "READY with a 33 byte account", append([]byte{0x08}, `{"local_user":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`...))

	// ---- HELLO_AGENT frames the parser must refuse (all are canonical-form violations or bad values)
	hw := func(body string) []byte { return append([]byte{0x01}, body...) }
	ap, pf := b64.EncodeToString(aPub), b64.EncodeToString(proof)
	pts := strconv.FormatInt(proofTS, 10)
	good := `{"v":1,"sid":"` + sid + `","agent_pub":"` + ap + `","proof_ts":` + pts + `,"proof":"` + pf + `"}`
	helloNeg := []kv{
		{"id": "H01", "desc": "an unknown member", "frame_hex": hx(hw(`{"v":1,"sid":"` + sid + `","agent_pub":"` + ap + `","proof_ts":` + pts + `,"proof":"` + pf + `","x":1}`))},
		{"id": "H02", "desc": "a missing member (no proof)", "frame_hex": hx(hw(`{"v":1,"sid":"` + sid + `","agent_pub":"` + ap + `","proof_ts":` + pts + `}`))},
		{"id": "H03", "desc": "the members in another order", "frame_hex": hx(hw(`{"sid":"` + sid + `","v":1,"agent_pub":"` + ap + `","proof_ts":` + pts + `,"proof":"` + pf + `"}`))},
		{"id": "H04", "desc": "agent_pub with base64 padding", "frame_hex": hx(hw(`{"v":1,"sid":"` + sid + `","agent_pub":"` + ap + `=","proof_ts":` + pts + `,"proof":"` + pf + `"}`))},
		{"id": "H05", "desc": "agent_pub of 31 bytes", "frame_hex": hx(hw(`{"v":1,"sid":"` + sid + `","agent_pub":"` + b64.EncodeToString(aPub[:31]) + `","proof_ts":` + pts + `,"proof":"` + pf + `"}`))},
		{"id": "H06", "desc": "proof_ts as a string", "frame_hex": hx(hw(`{"v":1,"sid":"` + sid + `","agent_pub":"` + ap + `","proof_ts":"` + pts + `","proof":"` + pf + `"}`))},
		{"id": "H07", "desc": "whitespace after the type byte", "frame_hex": hx(hw(" " + good))},
		{"id": "H08", "desc": "version 2", "frame_hex": hx(hw(`{"v":2,"sid":"` + sid + `","agent_pub":"` + ap + `","proof_ts":` + pts + `,"proof":"` + pf + `"}`))},
		{"id": "H09", "desc": "an upper-case session id", "frame_hex": hx(hw(`{"v":1,"sid":"CKSHELLVECTORSESSION0001","agent_pub":"` + ap + `","proof_ts":` + pts + `,"proof":"` + pf + `"}`))},
		{"id": "H10", "desc": "the type byte of a sealed frame", "frame_hex": hx(append([]byte{0x10}, good...))},
	}
	for _, h := range helloNeg {
		h["expect"] = "reject"
	}

	// ---- proofs
	flip := func(b []byte) []byte { c := append([]byte(nil), b...); c[len(c)/2] ^= 0x80; return c }
	otherRP := append([]byte(nil), rPub...)
	otherRP[0] ^= 1
	pc := func(id, desc, agent, sidv string, ts int64, rp, ap []byte, pubSPKI string, sig []byte, expect string) kv {
		return kv{"id": id, "desc": desc, "agent_id": agent, "sid": sidv, "proof_ts": ts, "relay_pub_hex": hx(rp), "agent_pub_hex": hx(ap),
			"rsa_public_spki_b64": pubSPKI, "sig_b64u": b64.EncodeToString(sig), "expect": expect}
	}
	other := "b1b2c3d4e5f60718293a4b5c6d7e8f90"
	proofCases := []kv{
		pc("P01", "the proof of the session", agentID, sid, proofTS, rPub, aPub, spki(rsaA), proof, "valid"),
		pc("P02", "another relay public key", agentID, sid, proofTS, otherRP, aPub, spki(rsaA), proof, "invalid"),
		pc("P03", "the relay and agent public keys swapped", agentID, sid, proofTS, aPub, rPub, spki(rsaA), proof, "invalid"),
		pc("P04", "another agent id", other, sid, proofTS, rPub, aPub, spki(rsaA), proof, "invalid"),
		pc("P05", "another session id", agentID, sidB, proofTS, rPub, aPub, spki(rsaA), proof, "invalid"),
		pc("P06", "another timestamp", agentID, sid, proofTS+1, rPub, aPub, spki(rsaA), proof, "invalid"),
		pc("P07", "a bit of the signature flipped", agentID, sid, proofTS, rPub, aPub, spki(rsaA), flip(proof), "invalid"),
		pc("P08", "a truncated signature", agentID, sid, proofTS, rPub, aPub, spki(rsaA), proof[:len(proof)-1], "invalid"),
		pc("P09", "signed by another agent's key", agentID, sid, proofTS, rPub, aPub, spki(rsaA), signPSS(rsaB, in, 32), "invalid"),
		pc("P10", "a PSS salt of the maximum length instead of 32 bytes", agentID, sid, proofTS, rPub, aPub, spki(rsaA), signPSS(rsaA, in, rsa.PSSSaltLengthAuto), "invalid"),
		pc("P11", "a PSS salt of 0 bytes", agentID, sid, proofTS, rPub, aPub, spki(rsaA), signPSS(rsaA, in, 0), "invalid"),
		pc("P12", "a 1024 bit key (valid signature, key too short)", agentID, sid, proofTS, rPub, aPub, spki(rsa1024), signPSS(rsa1024, in, 32), "invalid"),
	}

	// ---- certificates
	certCases := []kv{}
	cc := func(id, desc string, der []byte, agent, wantFP string, now int64, expect string) {
		certCases = append(certCases, kv{"id": id, "desc": desc, "cert_der_b64": base64.StdEncoding.EncodeToString(der), "agent_id": agent,
			"expected_fingerprint_hex": wantFP, "now": now, "expect": expect})
	}
	cc("C01", "the agent's certificate", certOK, agentID, fp(certOK), nowRel, "ok")
	cc("C02", "the pinned fingerprint is another one", certOK, agentID, fp(cert(rsaB, agentID, nb, na)), nowRel, "fingerprint_mismatch")
	other2 := cert(rsaA, other, nb, na)
	cc("C03", "the common name is another agent's id", other2, agentID, fp(other2), nowRel, "cn_mismatch")
	expired := cert(rsaA, agentID, nb, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	cc("C04", "expired (now is after notAfter)", expired, agentID, fp(expired), nowRel, "expired")
	future := cert(rsaA, agentID, time.Date(2090, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2095, 1, 1, 0, 0, 0, 0, time.UTC))
	cc("C05", "not yet valid (now is before notBefore)", future, agentID, fp(future), nowRel, "not_yet_valid")
	short := cert(rsa1024, agentID, nb, na)
	cc("C06", "an RSA key of 1024 bits", short, agentID, fp(short), nowRel, "rsa_too_short")

	tsCases := []kv{}
	for _, c := range []struct {
		d  int64
		ok bool
	}{{-121, false}, {-120, true}, {0, true}, {120, true}, {121, false}} {
		tsCases = append(tsCases, kv{"now": nowRel, "proof_ts": nowRel + c.d, "ok": c.ok})
	}

	doc := kv{
		"format": "sencai-shell-stream-vectors-v1",
		"note": "Testovaci material: X25519 skalary jsou odvozene z verejneho seedu (scripts/gen-shell-stream-vectors), RSA klice a certifikaty agenta jsou jednorazove nahodne a jejich soukrome casti se nikam nezapisuji. " +
			"Soubor se generuje jednou, je pripnuty SHA-256 v agentovi a v ssh-proxy-service a testy ho OVEROVAJI. Normativni text: docs/AGENT-SHELL-PROTOCOL.md.",
		"constants": kv{
			"hkdf_info_prefix": infoPrefix, "aad_prefix": aadPrefix, "proof_domain": proofDomain, "transcript_domain": trDomain,
			"dir_r2a": 1, "dir_a2r": 2, "frame_hello_agent": 1, "frame_gw_peer": 2, "frame_gw_close": 3, "frame_sealed": 16,
			"max_data": 16384, "initial_credit": 262144, "window_step": 131072, "proof_skew_s": 120, "pss_salt_len": 32,
		},
		"session": kv{
			"agent_id": agentID, "sid": sid,
			"relay_scalar_hex": hx(scalar("relay")), "relay_pub_hex": hx(rPub), "relay_pub_b64u": b64.EncodeToString(rPub),
			"agent_scalar_hex": hx(scalar("agent")), "agent_pub_hex": hx(aPub), "agent_pub_b64u": b64.EncodeToString(aPub),
			"shared_hex": hx(shared), "salt_hex": hx(salt), "info": info, "okm_hex": hx(okm), "k_r2a_hex": hx(kR2A), "k_a2r_hex": hx(kA2R),
		},
		"hello": kv{
			"proof_ts": proofTS, "now": nowRel, "proof_input": string(in), "proof_b64u": b64.EncodeToString(proof), "frame_hex": hx(hello),
			"transcript_hex": hx(tr[:]),
		},
		"agent_tls": kv{"rsa_public_spki_b64": spki(rsaA), "cert_der_b64": base64.StdEncoding.EncodeToString(certOK), "cert_sha256_hex": fp(certOK), "common_name": agentID},
		"frames":    outFrames, "negative_frames": negFrames, "inner_negative": innerNeg, "hello_negative": helloNeg,
		"proof_cases": proofCases, "cert_cases": certCases, "proof_timestamp_cases": tsCases,
		"x25519_negative": []kv{
			{"id": "X01", "desc": "the all-zero public key (a low-order point: the shared secret would be zero)", "peer_pub_hex": hx(make([]byte, 32)), "expect": "reject"},
			{"id": "X02", "desc": "a public key of 31 bytes", "peer_pub_hex": hx(aPub[:31]), "expect": "reject"},
			{"id": "X03", "desc": "a public key of 33 bytes", "peer_pub_hex": hx(append(append([]byte(nil), aPub...), 0)), "expect": "reject"},
		},
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		panic(err)
	}
	fmt.Fprintln(os.Stderr, "ok; relay_pub", b64.EncodeToString(rPub))
}
