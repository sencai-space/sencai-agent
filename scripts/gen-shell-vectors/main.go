// Command gen-shell-vectors writes internal/fleetsig/testdata/fleet-vectors-shell-v1.json, the golden
// vectors of the two interactive shell command kinds (shell_open, shell_close; OPS-125, command_proto 5,
// docs/AGENT-SHELL-PROTOCOL.md section 3).
//
// Like fleet-vectors-patch-v1.json the file is generated ONCE and then pinned by SHA-256 in the replay test
// of the agent, the backend and the gateway: ECDSA signatures are not deterministic, so running this again
// produces a different file that must be copied to all three repositories and re-pinned. The payload texts
// are written by hand here (a tiny ordered-JSON writer), not by encoding/json, so the bytes are exactly
// what the backend's canonical writer (fleetsign.Encode) produces; the backend test proves it for every
// well-formed vector.
//
// Keys: the SAME TEST keys as fleet-vectors-patch-v1.json (derived from the published seed of
// scripts/gen-patch-vectors, so the kids are already in testKIDs and scripts/check-fleet-keys.sh already
// refuses them in a release). Anyone can re-sign with them; they must never be compiled into a release.
//
// The relay_pub of the vectors is the relay's public key of shell-stream-vectors-v1.json (the same
// published seed), so a reader can follow one session through both files.
//
// Usage: go run ./scripts/gen-shell-vectors > internal/fleetsig/testdata/fleet-vectors-shell-v1.json
package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
)

const (
	agentID = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
	orgID   = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
	sid     = "ckshellvectorsession0001"
	iat0    = int64(1790000000)
	domCmd  = "sencai.fleet.cmd.v1\x00"
	person  = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d" // a Keycloak subject (fictional)
	email   = "alice@example.com"
)

// ---- ordered JSON ----------------------------------------------------------------

type kv struct{ k, v string } // v is raw JSON text
type obj []kv

func str(s string) string {
	b, _ := json.Marshal(s)
	return strings.NewReplacer(`<`, "<", `>`, ">", `&`, "&").Replace(string(b))
}
func num(n int64) string { return strconv.FormatInt(n, 10) }
func (o obj) String() string {
	parts := make([]string, len(o))
	for i, e := range o {
		parts[i] = str(e.k) + ":" + e.v
	}
	return "{" + strings.Join(parts, ",") + "}"
}
func (o obj) set(k, v string) obj {
	out := append(obj(nil), o...)
	for i := range out {
		if out[i].k == k {
			out[i].v = v
			return out
		}
	}
	panic("no member " + k)
}
func (o obj) add(k, v string) obj { return append(append(obj(nil), o...), kv{k, v}) }
func (o obj) del(k string) obj {
	var out obj
	for _, e := range o {
		if e.k != k {
			out = append(out, e)
		}
	}
	return out
}
func (o obj) dup(k string) obj {
	for _, e := range o {
		if e.k == k {
			return append(append(obj(nil), o...), e)
		}
	}
	panic("no member " + k)
}

func relayPubBytes() []byte {
	h := sha256.Sum256([]byte("sencai-shell-stream-vectors-v1 test scalar: relay"))
	k, err := ecdh.X25519().NewPrivateKey(h[:])
	if err != nil {
		panic(err)
	}
	return k.PublicKey().Bytes()
}

func relayPub() string { return base64.RawURLEncoding.EncodeToString(relayPubBytes()) }

func openBase() obj {
	return obj{
		{"sid", str(sid)}, {"relay_pub", str(relayPub())}, {"email", str(email)},
		{"cols", "120"}, {"rows", "40"}, {"max_s", "14400"}, {"idle_s", "1800"},
	}
}

func closeBase() obj { return obj{{"sid", str(sid)}, {"reason", str("admin")}} }

// ---- envelope --------------------------------------------------------------------

type env struct {
	kind, args string
	aid        string
	iat, exp   int64
	cid, jti   string
	act, sub   string
	ttl        int64
}

var jtiN int

func nextJTI() string { jtiN++; return fmt.Sprintf("%032x", 0x7c000+jtiN) }

func (e env) payload(kid string) string {
	if e.aid == "" {
		e.aid = agentID
	}
	if e.iat == 0 {
		e.iat = iat0
	}
	if e.exp == 0 {
		ttl := e.ttl
		if ttl == 0 {
			ttl = 60
			if e.kind == "shell_close" {
				ttl = 300
			}
		}
		e.exp = e.iat + ttl
	}
	if e.jti == "" {
		e.jti = nextJTI()
	}
	if e.cid == "" {
		e.cid = sid
		if e.kind == "shell_close" {
			e.cid = fmt.Sprintf("shellclose%022x", jtiN)
		}
	}
	if e.act == "" {
		e.act, e.sub = "user", person
	}
	return obj{
		{"v", "1"}, {"kind", str(e.kind)}, {"kid", str(kid)}, {"aid", str(e.aid)}, {"oid", str(orgID)},
		{"cid", str(e.cid)}, {"jti", str(e.jti)}, {"iat", num(e.iat)}, {"exp", num(e.exp)},
		{"by", obj{{"act", str(e.act)}, {"sub", str(e.sub)}, {"req", str("req-1")}}.String()},
		{"why", str("terminal session")}, {"args", e.args},
	}.String()
}

// ---- keys (the seed of gen-patch-vectors, so the kids are the ones already known as test keys) ----

func derive(label string) *ecdsa.PrivateKey {
	h := sha256.Sum256([]byte("sencai-fleet-vectors-patch-v1 test key: " + label))
	n := elliptic.P256().Params().N
	d := new(big.Int).SetBytes(h[:])
	d.Mod(d, new(big.Int).Sub(n, big.NewInt(1)))
	d.Add(d, big.NewInt(1))
	pk, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d.FillBytes(make([]byte, 32)))
	if err != nil {
		panic(err)
	}
	return pk
}

type keyOut struct {
	Kid    string `json:"kid"`
	PubPEM string `json:"pub_pem"`
}

func pub(pk *ecdsa.PrivateKey) keyOut {
	der, err := x509.MarshalPKIXPublicKey(&pk.PublicKey)
	if err != nil {
		panic(err)
	}
	s := sha256.Sum256(der)
	return keyOut{Kid: hex.EncodeToString(s[:]), PubPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
}

// ---- vectors ---------------------------------------------------------------------

type expect struct {
	Result string `json:"result"`
	Reason string `json:"reason,omitempty"`
}

type vector struct {
	ID            string   `json:"id"`
	Desc          string   `json:"desc"`
	Now           int64    `json:"now"`
	Mode          string   `json:"mode"`
	Prelude       []string `json:"prelude,omitempty"`
	Payload       string   `json:"payload"`
	SigningSHA256 string   `json:"signing_input_sha256"`
	Frame         string   `json:"frame"`
	Expect        expect   `json:"expect"`
}

func main() {
	cmd, root := derive("command"), derive("root")
	cmdPub := pub(cmd)
	kid := cmdPub.Kid
	var vecs []vector
	acc := expect{Result: "accept"}
	rej := func(r string) expect { return expect{Result: "reject", Reason: r} }
	now := iat0 + 10
	sign := func(id, desc string, at int64, prelude []string, payload string, ex expect) {
		d := sha256.Sum256(append([]byte(domCmd), payload...))
		sig, err := ecdsa.SignASN1(rand.Reader, cmd, d[:])
		if err != nil {
			panic(err)
		}
		frame, _ := json.Marshal(map[string]any{"type": "signed_command", "v": 1, "kid": kid,
			"payload": base64.RawURLEncoding.EncodeToString([]byte(payload)), "sig": base64.RawURLEncoding.EncodeToString(sig)})
		vecs = append(vecs, vector{ID: id, Desc: desc, Now: at, Mode: "required", Prelude: prelude, Payload: payload,
			SigningSHA256: hex.EncodeToString(d[:]), Frame: string(frame), Expect: ex})
	}
	// open / close build one envelope with the base args changed by mut
	open := func(args obj, mut func(*env)) string {
		e := env{kind: "shell_open", args: args.String()}
		if mut != nil {
			mut(&e)
		}
		return e.payload(kid)
	}
	closeCmd := func(args obj, mut func(*env)) string {
		e := env{kind: "shell_close", args: args.String()}
		if mut != nil {
			mut(&e)
		}
		return e.payload(kid)
	}
	ob := openBase()
	bad := func(id, desc string, args obj) {
		sign(id, "shell_open: "+desc, now, nil, open(args, nil), rej("bad_payload"))
	}

	sign("SO01", "shell_open: a valid command", now, nil, open(ob, nil), acc)
	bad("SO02", "an unknown args member", ob.add("extra", "1"))
	bad("SO03", "a local_user member (the host chooses the account, the platform does not)", ob.add("local_user", str("alice")))
	bad("SO04", "a null member (email)", ob.set("email", "null"))
	bad("SO05", "wrong type (cols as a string)", ob.set("cols", str("120")))
	bad("SO06", "a session id with an upper-case letter", ob.set("sid", str("CkshellvectorsessionA001")))
	sign("SO07", "shell_open: the command id is not the session id", now, nil, open(ob, func(e *env) { e.cid = "othercommandid0000000001" }), rej("bad_payload"))
	bad("SO08", "relay_pub of 31 bytes", ob.set("relay_pub", str(base64.RawURLEncoding.EncodeToString(relayPubBytes()[:31]))))
	bad("SO09", "relay_pub with base64 padding", ob.set("relay_pub", str(relayPub()+"=")))
	bad("SO10", "relay_pub in the standard alphabet (a plus sign)", ob.set("relay_pub", str(strings.Replace(relayPub(), "_", "+", 1))))
	bad("SO11", "relay_pub of 33 bytes", ob.set("relay_pub", str(base64.RawURLEncoding.EncodeToString(append(relayPubBytes(), 0)))))
	sign("SO12", "shell_open: by.act is service (a shell is opened by a person)", now, nil, open(ob, func(e *env) { e.act, e.sub = "service", person }), rej("bad_payload"))
	sign("SO13", "shell_open: by.act is policy", now, nil, open(ob, func(e *env) { e.act, e.sub = "policy", person }), rej("bad_payload"))
	sign("SO14", "shell_open: by.sub is not a Keycloak subject", now, nil, open(ob, func(e *env) { e.act, e.sub = "user", "42" }), rej("bad_payload"))
	sign("SO15", "shell_open: by.sub is an upper-case UUID", now, nil, open(ob, func(e *env) { e.act, e.sub = "user", strings.ToUpper(person) }), rej("bad_payload"))
	bad("SO16", "an upper-case e-mail address", ob.set("email", str("Alice@example.com")))
	bad("SO17", "an e-mail address without @", ob.set("email", str("alice.example.com")))
	bad("SO18", "an e-mail address with two @", ob.set("email", str("a@b@example.com")))
	bad("SO19", "an e-mail address with a space", ob.set("email", str("alice smith@example.com")))
	bad("SO20", "a non-ASCII e-mail address", ob.set("email", str("élise@example.com")))
	long := strings.Repeat("a", 63) + "." + strings.Repeat("a", 63) + "." + strings.Repeat("a", 61)
	bad("SO21", "an e-mail address of 255 bytes", ob.set("email", str(strings.Repeat("l", 65)+"@"+long)))
	sign("SO22", "shell_open: an e-mail address of 254 bytes is the maximum", now, nil, open(ob.set("email", str(strings.Repeat("l", 64)+"@"+long)), nil), acc)
	bad("SO23", "cols 19", ob.set("cols", "19"))
	bad("SO24", "cols 501", ob.set("cols", "501"))
	bad("SO25", "rows 4", ob.set("rows", "4"))
	bad("SO26", "rows 201", ob.set("rows", "201"))
	bad("SO27", "max_s 59", ob.set("max_s", "59"))
	bad("SO28", "max_s 28801", ob.set("max_s", "28801"))
	bad("SO29", "idle_s 59", ob.set("idle_s", "59"))
	bad("SO30", "idle_s 3601", ob.set("idle_s", "3601"))
	sign("SO31", "shell_open: every minimum (20 x 5, 60 s, 60 s)", now, nil,
		open(ob.set("cols", "20").set("rows", "5").set("max_s", "60").set("idle_s", "60"), nil), acc)
	sign("SO32", "shell_open: every maximum (500 x 200, 28800 s, 3600 s)", now, nil,
		open(ob.set("cols", "500").set("rows", "200").set("max_s", "28800").set("idle_s", "3600"), nil), acc)
	bad("SO33", "a duplicate args member (cols)", ob.dup("cols"))
	bad("SO34", "cols as 120.0", ob.set("cols", "120.0"))
	bad("SO35", "cols with a leading zero", ob.set("cols", "0120"))
	bad("SO36", "a session id of 23 characters", ob.set("sid", str("ckshellvectorsession01")))
	bad("SO37", "a session id of 33 characters", ob.set("sid", str("ckshellvectorsession0000000000001")))
	bad("SO38", "a missing member (idle_s)", ob.del("idle_s"))
	sign("SO39", "shell_open: exp - iat is 61 s", now, nil, open(ob, func(e *env) { e.exp = iat0 + 61 }), rej("ttl_too_long"))
	sign("SO40", "shell_open: exp equals iat", now, nil, open(ob, func(e *env) { e.exp = iat0; e.iat = iat0 }), rej("ttl_too_long"))
	sign("SO41a", "shell_open: the first open of the replay pair", now, nil, open(ob, nil), acc)
	sign("SO41", "shell_open: the same session id (= command id) again under a new jti", now, []string{"SO41a"}, open(ob, nil), rej("replay"))
	sign("SO42", "shell_open: meant for another agent", now, nil, open(ob, func(e *env) { e.aid = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }), rej("wrong_agent"))
	sign("SO43", "shell_open: expired (now is 500 s after iat, exp is iat + 60, grace is 120 s)", iat0+500, nil, open(ob, nil), rej("expired"))

	cb := closeBase()
	cbad := func(id, desc string, args obj) {
		sign(id, "shell_close: "+desc, now, nil, closeCmd(args, nil), rej("bad_payload"))
	}
	sign("SC01", "shell_close: a valid command for one session", now, nil, closeCmd(cb, nil), acc)
	sign("SC02", "shell_close: every session of the agent (sid *)", now, nil, closeCmd(cb.set("sid", str("*")), nil), acc)
	for i, r := range []string{"admin", "capability_revoked", "consent_withdrawn", "agent_revoked", "platform"} {
		sign(fmt.Sprintf("SC0%d", 3+i), "shell_close: the reason "+r, now, nil, closeCmd(cb.set("reason", str(r)), nil), acc)
	}
	cbad("SC08", "a reason outside the closed vocabulary", cb.set("reason", str("because")))
	cbad("SC09", "an upper-case reason", cb.set("reason", str("Admin")))
	cbad("SC10", "an empty reason", cb.set("reason", str("")))
	cbad("SC11", "the sid **", cb.set("sid", str("**")))
	cbad("SC12", "an upper-case sid", cb.set("sid", str("CKSHELLVECTORSESSION0001")))
	cbad("SC13", "an empty sid", cb.set("sid", str("")))
	cbad("SC14", "an unknown args member", cb.add("extra", "1"))
	cbad("SC15", "a null reason", cb.set("reason", "null"))
	cbad("SC16", "a missing reason", cb.del("reason"))
	cbad("SC17", "a duplicate args member (reason)", cb.dup("reason"))
	cbad("SC18", "a free-text reason", cb.set("reason", str("admin killed it")))
	sign("SC19", "shell_close: exp - iat is 300 s, the maximum", now, nil, closeCmd(cb, func(e *env) { e.ttl = 300 }), acc)
	sign("SC20", "shell_close: exp - iat is 301 s", now, nil, closeCmd(cb, func(e *env) { e.exp = iat0 + 301 }), rej("ttl_too_long"))
	sign("SC21a", "shell_close: the first close of the replay pair", now, nil, closeCmd(cb, func(e *env) { e.cid = "replaycidshellclose" }), acc)
	sign("SC21", "shell_close: the same command id again under a new jti", now, []string{"SC21a"}, closeCmd(cb, func(e *env) { e.cid = "replaycidshellclose" }), rej("replay"))
	sign("SC22", "shell_close: meant for another agent", now, nil, closeCmd(cb, func(e *env) { e.aid = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }), rej("wrong_agent"))
	sign("SC23", "shell_close: expired (now is 500 s after iat, exp is iat + 300, grace is 120 s)", iat0+500, nil, closeCmd(cb, nil), rej("expired"))
	sign("SC24", "shell_close: any actor type may close (system)", now, nil, closeCmd(cb, func(e *env) { e.act, e.sub = "system", "scheduler" }), acc)
	sign("SC25", "shell_close: any actor type may close (policy)", now, nil, closeCmd(cb, func(e *env) { e.act, e.sub = "policy", "consent-withdrawn" }), acc)

	doc := map[string]any{
		"format": "sencai-fleet-vectors-shell-v1",
		"note": "Testovaci klice jsou stejne jako ve fleet-vectors-patch-v1.json (odvozene z verejneho seedu scripts/gen-patch-vectors); nikdy nejsou soucasti zadneho buildu. " +
			"ECDSA podpisy nejsou deterministicke: soubor se generuje jednou (scripts/gen-shell-vectors), je pripnuty SHA-256 v agentovi, backendu i gateway a testy podpisy OVERUJI. " +
			"Pole 'payload' je presny text podepsaneho tela, 'frame' presny text WS zpravy. Format a pole jsou stejne jako ve fleet-vectors-v1.json.",
		"domains":                     map[string]string{"cmd": "sencai.fleet.cmd.v1\\0", "trust": "sencai.fleet.trust.v1\\0"},
		"keys":                        map[string]keyOut{"command": cmdPub, "root": pub(root)},
		"agent":                       map[string]string{"agent_id": agentID, "org_id": orgID},
		"agent_embedded_command_kids": []string{"command"},
		"agent_embedded_root_kids":    []string{"root"},
		"skew_seconds":                map[string]int{"iat_future": 300, "exp_grace": 120},
		"ttl_max_seconds":             map[string]int{"shell_open": 60, "shell_close": 300},
		"shell": map[string]string{
			"sid": sid, "relay_pub_b64u": relayPub(), "email": email, "by_sub": person,
			"stream_vectors": "shell-stream-vectors-v1.json (the same relay_pub and sid)",
		},
		// A build before command_proto 5 knows neither kind: it refuses EVERY vector of this file with
		// bad_payload (the signature is valid, the kind is unknown).
		"old_build_expect": map[string]string{"result": "reject", "reason": "bad_payload"},
		"vectors":          vecs,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		panic(err)
	}
}
