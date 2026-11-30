package fleetsig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

const (
	tAgent = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
	tOrg   = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
	tT0    = int64(1790000000)
)

// authority holds freshly generated keys so tests can sign their own envelopes
// (the golden vectors cover the format; these tests cover behaviour).
type authority struct {
	cmd, root, root2 *ecdsa.PrivateKey
	keys             *KeySet
	cmdKID, rootKID  string
	root2KID         string
}

func genKey(t testing.TB) (*ecdsa.PrivateKey, *Key) {
	t.Helper()
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&pk.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pk, &Key{KID: KIDOf(der), Pub: &pk.PublicKey}
}

func newAuthority(t testing.TB) *authority {
	t.Helper()
	a := &authority{}
	var ck, rk, rk2 *Key
	a.cmd, ck = genKey(t)
	a.root, rk = genKey(t)
	a.root2, rk2 = genKey(t)
	ck.Role, rk.Role, rk2.Role = RoleCommand, RoleRoot, RoleRoot
	ks, err := NewKeySetFromKeys(ck, rk, rk2)
	if err != nil {
		t.Fatal(err)
	}
	a.keys, a.cmdKID, a.rootKID, a.root2KID = ks, ck.KID, rk.KID, rk2.KID
	return a
}

func signDER(t testing.TB, pk *ecdsa.PrivateKey, dom string, payload []byte) []byte {
	t.Helper()
	d := sha256.Sum256(append([]byte(dom), payload...))
	sig, err := ecdsa.SignASN1(rand.Reader, pk, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

var jtiCounter atomic.Int64

func newJTI() string { return fmt.Sprintf("%032x", jtiCounter.Add(1)) }

// spec describes one command envelope; zero values get sane defaults.
type spec struct {
	kind   string
	cid    string
	jti    string
	iat    int64
	exp    int64
	ver    int64
	aid    string
	oid    string
	args   string // raw JSON of args
	signer *ecdsa.PrivateKey
	kid    string
	act    string // by.act, default "user"
	sub    string // by.sub, default "u1"
}

type body struct {
	V    int             `json:"v"`
	Kind string          `json:"kind"`
	KID  string          `json:"kid"`
	AID  string          `json:"aid"`
	OID  string          `json:"oid"`
	CID  string          `json:"cid"`
	JTI  string          `json:"jti"`
	IAT  int64           `json:"iat"`
	EXP  int64           `json:"exp"`
	Ver  *int64          `json:"ver,omitempty"`
	By   map[string]any  `json:"by"`
	Why  string          `json:"why"`
	Args json.RawMessage `json:"args"`
}

func defaultArgs(kind string) string {
	switch kind {
	case KindExec:
		return `{"command":"id","timeout_seconds":30}`
	case KindRunbook:
		return `{"actions":[{"type":"restart_service","params":{"service":"nginx"}}],"dry_run":false}`
	case KindPatches:
		return `{"maintenance_windows":["*"]}`
	case KindScan:
		return `{"scans":["inventory"]}`
	case KindK8sTrafficSwitch:
		return `{"deployment":"` + tOrg + `","namespace":"shop","object_kind":"TraefikService","object_name":"api","green_weight":100}`
	case KindK8sTrafficRollback:
		return `{"deployment":"` + tOrg + `","namespace":"shop","object_kind":"TraefikService","object_name":"api"}`
	case KindQuarantine, KindQuarantineRelease, KindRevoke:
		return `{"reason":"test"}`
	case KindCaps:
		return `{"capabilities":["agent:update","exec","monitor","quarantine:isolate","runbook:execute"]}`
	case KindProbes:
		return `{"probes":[]}`
	case KindUpdate:
		z := "0000000000000000000000000000000000000000000000000000000000000000"
		return `{"version":"v1.2.3","ring":10,"sha256":{"linux-amd64":"` + z + `","linux-arm64":"` + z + `"}}`
	case KindSecretDelivery:
		return `{"command_type":"secret_delivery.apply","payload":{"a":1}}`
	case KindPatchPreview:
		return `{"pkg_mgr":"apt","items":[{"name":"openssl","arch":"","min_version":"3.5.1-1+deb13u2","pin_version":""}],"origin":"security_only","exclude":[],"refresh":true}`
	case KindPatchApply:
		return fmt.Sprintf(`{"pkg_mgr":"apt","items":[{"name":"openssl","arch":"","min_version":"3.5.1-1+deb13u2","pin_version":"3.5.1-1+deb13u2"}],"allow_deps":[],"origin":"security_only","exclude":[],"service_restarts":"defer","window_start":%d,"window_end":%d,"min_remaining_s":600,"max_run_s":3600,"restore_point":"","post_scan":true}`, tT0+60, tT0+7260)
	case KindGateCheck:
		return `{"phase":"post","total_timeout_s":300,"checks":[{"id":"c2","type":"service_active","timeout_s":10,"target":"nginx.service","args":[],"expect":"","contains":""}]}`
	case KindSecretMaterial:
		z := "0000000000000000000000000000000000000000000000000000000000000000"
		return `{"alg":"x","epk":"y","nonce":"n","ct":"c","value_version":1,"rpk_sha256":"` + z + `"}`
	}
	return `{}`
}

func (a *authority) frame(t testing.TB, s spec) []byte {
	t.Helper()
	if s.iat == 0 {
		s.iat = tT0
	}
	if s.exp == 0 {
		s.exp = s.iat + 300
		if stateKinds[s.kind] {
			s.exp = s.iat + 86400
		}
	}
	if s.jti == "" {
		s.jti = newJTI()
	}
	if s.cid == "" {
		s.cid = "cid-" + s.jti
	}
	if s.aid == "" {
		s.aid = tAgent
	}
	if s.oid == "" {
		s.oid = tOrg
	}
	if s.args == "" {
		s.args = defaultArgs(s.kind)
	}
	if s.signer == nil {
		s.signer, s.kid = a.cmd, a.cmdKID
	}
	if s.act == "" {
		s.act = "user"
	}
	if s.sub == "" {
		s.sub = "u1"
	}
	b := body{V: 1, Kind: s.kind, KID: s.kid, AID: s.aid, OID: s.oid, CID: s.cid, JTI: s.jti, IAT: s.iat, EXP: s.exp,
		By: map[string]any{"act": s.act, "sub": s.sub, "req": "r1"}, Why: "test", Args: json.RawMessage(s.args)}
	if stateKinds[s.kind] {
		v := s.ver
		if v == 0 {
			v = s.iat * 1000
		}
		b.Ver = &v
	}
	payload, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	sig := signDER(t, s.signer, DomCmd, payload)
	f := map[string]any{"type": "signed_command", "v": 1, "kid": s.kid,
		"payload": base64.RawURLEncoding.EncodeToString(payload), "sig": base64.RawURLEncoding.EncodeToString(sig)}
	out, _ := json.Marshal(f)
	return out
}

// testEnv is a verifier with a controllable clock and a MemStore.
type testEnv struct {
	t     *testing.T
	auth  *authority
	store *MemStore
	v     *Verifier
	now   *atomic.Int64
	opts  Options
	logs  []string
}

func newTestEnv(t *testing.T, mode string) *testEnv {
	t.Helper()
	e := &testEnv{t: t, auth: newAuthority(t), store: &MemStore{}, now: new(atomic.Int64)}
	e.now.Store(tT0 + 10)
	e.opts = Options{AgentID: tAgent, Mode: mode, Keys: e.auth.keys, Store: e.store,
		Now:  func() time.Time { return time.Unix(e.now.Load(), 0) },
		Logf: func(f string, a ...any) { e.logs = append(e.logs, fmt.Sprintf(f, a...)) }}
	e.v = New(e.opts)
	return e
}

func (e *testEnv) restart() {
	e.v = New(e.opts)
}

func (e *testEnv) process(s spec) Result { return e.v.Process(e.auth.frame(e.t, s)) }

func (e *testEnv) mustAccept(s spec) Result {
	e.t.Helper()
	r := e.process(s)
	if !r.Accepted {
		e.t.Fatalf("%s was refused: %v", s.kind, r)
	}
	return r
}

func (e *testEnv) mustReject(s spec, want Reason) {
	e.t.Helper()
	r := e.process(s)
	if r.Accepted || r.Reason != want {
		e.t.Fatalf("%s: want reject/%s, got %v", s.kind, want, r)
	}
}

// trustFrame builds a trust_update signed by the given roots (the first is the
// primary signature, the others cosigns).
func (a *authority) trustFrame(t testing.TB, epoch int64, revoke []string, add []map[string]any, signers ...*ecdsa.PrivateKey) []byte {
	t.Helper()
	return a.trustFrameAt(t, tT0, epoch, revoke, add, signers...)
}

// trustFrameAt is trustFrame with the issue time of the update given.
func (a *authority) trustFrameAt(t testing.TB, iat, epoch int64, revoke []string, add []map[string]any, signers ...*ecdsa.PrivateKey) []byte {
	t.Helper()
	kidOf := func(pk *ecdsa.PrivateKey) string {
		switch pk {
		case a.root:
			return a.rootKID
		case a.root2:
			return a.root2KID
		}
		t.Fatal("unknown signer")
		return ""
	}
	if revoke == nil {
		revoke = []string{}
	}
	if add == nil {
		add = []map[string]any{}
	}
	pri := signers[0]
	b := map[string]any{"v": 1, "kind": "trust_update", "kid": kidOf(pri), "epoch": epoch, "iat": iat, "why": "",
		"args": map[string]any{"revoke_kids": revoke, "add_keys": add}}
	payload, _ := json.Marshal(b)
	f := map[string]any{"type": "signed_command", "v": 1, "kid": kidOf(pri),
		"payload": base64.RawURLEncoding.EncodeToString(payload),
		"sig":     base64.RawURLEncoding.EncodeToString(signDER(t, pri, DomTrust, payload))}
	if len(signers) > 1 {
		var cs []map[string]string
		for _, s := range signers[1:] {
			cs = append(cs, map[string]string{"kid": kidOf(s), "sig": base64.RawURLEncoding.EncodeToString(signDER(t, s, DomTrust, payload))})
		}
		f["cosigs"] = cs
	}
	out, _ := json.Marshal(f)
	return out
}

func x509MarshalPub(k *Key) ([]byte, error) { return x509.MarshalPKIXPublicKey(k.Pub) }

func b64std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
