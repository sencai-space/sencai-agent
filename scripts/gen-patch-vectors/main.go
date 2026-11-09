// Command gen-patch-vectors writes internal/fleetsig/testdata/fleet-vectors-patch-v1.json,
// the golden vectors of the three patch v2 command kinds (patch_preview, patch_apply,
// gate_check; VM-A02, command_proto 3).
//
// The file is generated ONCE and then pinned by SHA-256 in the replay test of the agent, the
// backend and the gateway: ECDSA signatures are not deterministic, so running this again
// produces a different file that must be copied to all three repositories and re-pinned. The
// payload texts are written by hand here (a tiny ordered-JSON writer), not by encoding/json,
// so the bytes are exactly what the backend's canonical writer (fleetsign.Encode) produces;
// the backend test proves it for every well-formed vector.
//
// Keys: the private halves of the fleet-vectors-v1.json keys are held by nobody, so this
// file has its own TEST keys, derived from a published seed (anyone can re-sign). They must
// never be compiled into a release: because anyone can sign with them they are listed in
// testKIDs (internal/fleetsig/status.go) and scripts/check-fleet-keys.sh reads this file
// too, so a build that embeds one reports test_keys and a tag build is refused.
//
// Usage: go run ./scripts/gen-patch-vectors > internal/fleetsig/testdata/fleet-vectors-patch-v1.json
package main

import (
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
	iat0    = int64(1790000000)
	domCmd  = "sencai.fleet.cmd.v1\x00"
)

// ---- ordered JSON ----------------------------------------------------------------

type kv struct{ k, v string } // v is raw JSON text
type obj []kv

func str(s string) string {
	b, _ := json.Marshal(s)
	return strings.NewReplacer(`<`, "<", `>`, ">", `&`, "&").Replace(string(b))
}
func num(n int64) string { return strconv.FormatInt(n, 10) }
func arr(items ...string) string {
	return "[" + strings.Join(items, ",") + "]"
}
func strs(ss ...string) string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = str(s)
	}
	return arr(out...)
}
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
func (o obj) dup(k string) obj {
	for _, e := range o {
		if e.k == k {
			return append(append(obj(nil), o...), e)
		}
	}
	panic("no member " + k)
}

func item(name, arch, minV, pin string) string {
	return obj{{"name", str(name)}, {"arch", str(arch)}, {"min_version", str(minV)}, {"pin_version", str(pin)}}.String()
}

func previewBase() obj {
	return obj{
		{"pkg_mgr", str("apt")},
		{"items", arr(item("libssl3t64", "amd64", "3.5.1-1+deb13u2", ""), item("openssl", "", "3.5.1-1+deb13u2", ""))},
		{"origin", str("security_only")},
		{"exclude", strs("linux-image-*")},
		{"refresh", "true"},
	}
}

func applyBase() obj {
	return obj{
		{"pkg_mgr", str("apt")},
		{"items", arr(item("libssl3t64", "amd64", "3.5.1-1+deb13u2", ""), item("openssl", "", "3.5.1-1+deb13u2", "3.5.1-1+deb13u2"))},
		{"allow_deps", strs("libssl-dev")},
		{"origin", str("security_only")},
		{"exclude", strs()},
		{"service_restarts", str("defer")},
		{"window_start", num(iat0 + 60)},
		{"window_end", num(iat0 + 7260)},
		{"min_remaining_s", num(600)},
		{"max_run_s", num(3600)},
		{"restore_point", str("ckxrestorepoint00000001a")},
		{"post_scan", "true"},
	}
}

func check(id, typ string, timeout int64, target string, args []string, expect, contains string) string {
	return obj{{"id", str(id)}, {"type", str(typ)}, {"timeout_s", num(timeout)}, {"target", str(target)},
		{"args", strs(args...)}, {"expect", str(expect)}, {"contains", str(contains)}}.String()
}

func gateBase() obj {
	return obj{
		{"phase", str("post")},
		{"total_timeout_s", num(300)},
		{"checks", arr(
			check("c1", "script", 60, "/etc/sencai-agent/scripts/smoke.sh", nil, "0", ""),
			check("c2", "service_active", 10, "nginx.service", nil, "", ""),
			check("c3", "probe", 30, "docker", []string{"ps", "--format", "{{.Names}}"}, "", "web"),
			check("c4", "http_agent", 15, "http://127.0.0.1:8080/health", nil, "200", "ok"),
		)},
	}
}

// ---- envelope --------------------------------------------------------------------

type env struct {
	kind, args  string
	aid         string
	iat, exp    int64
	cid, jti    string
	nowOverride int64
}

var jtiN int

func nextJTI() string { jtiN++; return fmt.Sprintf("%032x", 0x7a000+jtiN) }

func (e env) payload(kid string) string {
	if e.aid == "" {
		e.aid = agentID
	}
	if e.iat == 0 {
		e.iat = iat0
	}
	if e.exp == 0 {
		e.exp = e.iat + 300
	}
	if e.jti == "" {
		e.jti = nextJTI()
	}
	if e.cid == "" {
		e.cid = fmt.Sprintf("%032x", 0xc1d000+jtiN)
	}
	return obj{
		{"v", "1"}, {"kind", str(e.kind)}, {"kid", str(kid)}, {"aid", str(e.aid)}, {"oid", str(orgID)},
		{"cid", str(e.cid)}, {"jti", str(e.jti)}, {"iat", num(e.iat)}, {"exp", num(e.exp)},
		{"by", obj{{"act", str("service")}, {"sub", str("fix-plan-runner")}, {"req", str("req-1")}}.String()},
		{"why", str("plan:p1 step:1")}, {"args", e.args},
	}.String()
}

// ---- keys ------------------------------------------------------------------------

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
	var vecs []vector
	sign := func(id, desc string, now int64, prelude []string, payload string, ex expect) {
		d := sha256.Sum256(append([]byte(domCmd), payload...))
		sig, err := ecdsa.SignASN1(rand.Reader, cmd, d[:])
		if err != nil {
			panic(err)
		}
		frame, _ := json.Marshal(map[string]any{"type": "signed_command", "v": 1, "kid": cmdPub.Kid,
			"payload": base64.RawURLEncoding.EncodeToString([]byte(payload)), "sig": base64.RawURLEncoding.EncodeToString(sig)})
		vecs = append(vecs, vector{ID: id, Desc: desc, Now: now, Mode: "required", Prelude: prelude, Payload: payload,
			SigningSHA256: hex.EncodeToString(d[:]), Frame: string(frame), Expect: ex})
	}
	acc := expect{Result: "accept"}
	rej := func(r string) expect { return expect{Result: "reject", Reason: r} }
	now := iat0 + 10

	type kindSet struct {
		prefix, kind string
		base         obj
		ttlMax       int64
	}
	sets := []kindSet{
		{"PP", "patch_preview", previewBase(), 900},
		{"PA", "patch_apply", applyBase(), 900},
		{"PG", "gate_check", gateBase(), 900},
	}
	for _, ks := range sets {
		kid := cmdPub.Kid
		ev := func(args obj, mut func(*env)) string {
			e := env{kind: ks.kind, args: args.String()}
			if mut != nil {
				mut(&e)
			}
			return e.payload(kid)
		}
		valid := ev(ks.base, func(e *env) {
			e.cid = fmt.Sprintf("%032x", 0xc0de00+len(vecs))
			e.jti = fmt.Sprintf("%032x", 0x7b000+len(vecs))
		})
		validID := ks.prefix + "01"
		sign(validID, ks.kind+": a valid command", now, nil, valid, acc)
		sign(ks.prefix+"02", ks.kind+": an unknown args member", now, nil, ev(ks.base.add("extra", "1"), nil), rej("bad_payload"))
		var nullKey string
		switch ks.kind {
		case "patch_preview":
			nullKey = "exclude"
		case "patch_apply":
			nullKey = "allow_deps"
		default:
			nullKey = "total_timeout_s"
		}
		sign(ks.prefix+"03", ks.kind+": a null member ("+nullKey+")", now, nil, ev(ks.base.set(nullKey, "null"), nil), rej("bad_payload"))
		var wrongKey, wrongVal string
		switch ks.kind {
		case "patch_preview":
			wrongKey, wrongVal = "refresh", str("true")
		case "patch_apply":
			wrongKey, wrongVal = "max_run_s", str("3600")
		default:
			wrongKey, wrongVal = "total_timeout_s", str("300")
		}
		sign(ks.prefix+"04", ks.kind+": wrong type ("+wrongKey+" as a string)", now, nil, ev(ks.base.set(wrongKey, wrongVal), nil), rej("bad_payload"))
		switch ks.kind {
		case "gate_check":
			bad := arr(check("C 1", "script", 60, "/etc/sencai-agent/scripts/smoke.sh", nil, "0", ""))
			sign(ks.prefix+"05", ks.kind+": a bad check id", now, nil, ev(ks.base.set("checks", bad), nil), rej("bad_payload"))
		default:
			bad := arr(item("Libssl3", "amd64", "1.0", ""))
			sign(ks.prefix+"05", ks.kind+": an item name with an upper-case letter", now, nil, ev(ks.base.set("items", bad), nil), rej("bad_payload"))
		}
		sign(ks.prefix+"06", ks.kind+": exp - iat is 901 s", now, nil, ev(ks.base, func(e *env) { e.exp = iat0 + 901 }), rej("ttl_too_long"))
		// replay: same cid, new jti
		cidFixed := fmt.Sprintf("%032x", 0xc0de00+len(vecs)-5)
		_ = cidFixed
		first := ev(ks.base, func(e *env) { e.cid = "replaycid" + ks.prefix; e.jti = nextJTI() })
		sign(ks.prefix+"07a", ks.kind+": the first command of the replay pair", now, nil, first, acc)
		sign(ks.prefix+"07", ks.kind+": the same cid again under a new jti", now, []string{ks.prefix + "07a"},
			ev(ks.base, func(e *env) { e.cid = "replaycid" + ks.prefix; e.jti = nextJTI() }), rej("replay"))
		sign(ks.prefix+"08", ks.kind+": meant for another agent", now, nil,
			ev(ks.base, func(e *env) { e.aid = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }), rej("wrong_agent"))
		sign(ks.prefix+"09", ks.kind+": expired (now is 200 s after exp, grace is 120 s)", iat0+500, nil, ev(ks.base, nil), rej("expired"))
		sign(ks.prefix+"10", ks.kind+": a duplicate args member", now, nil, ev(ks.base.dup(ks.base[len(ks.base)-1].k), nil), rej("bad_payload"))
		switch ks.kind {
		case "patch_preview":
			sign(ks.prefix+"11", ks.kind+": 201 items", now, nil, ev(ks.base.set("items", manyItems(201)), nil), rej("bad_payload"))
			sign(ks.prefix+"12", ks.kind+": 200 items is the maximum", now, nil, ev(ks.base.set("items", manyItems(200)), nil), acc)
			sign(ks.prefix+"13", ks.kind+": pkg_mgr dnf", now, nil, ev(ks.base.set("pkg_mgr", str("dnf")), nil), rej("bad_payload"))
			sign(ks.prefix+"14", ks.kind+": no items", now, nil, ev(ks.base.set("items", arr()), nil), rej("bad_payload"))
			sign(ks.prefix+"15", ks.kind+": the same name:arch twice", now, nil,
				ev(ks.base.set("items", arr(item("openssl", "", "1.0", ""), item("openssl", "", "2.0", ""))), nil), rej("bad_payload"))
			sign(ks.prefix+"16", ks.kind+": exclude glob with a slash", now, nil, ev(ks.base.set("exclude", strs("a/b")), nil), rej("bad_payload"))
			sign(ks.prefix+"17", ks.kind+": an item name apt reads as a removal (trailing dash)", now, nil,
				ev(ks.base.set("items", arr(item("dash-", "", "1.0", ""))), nil), rej("bad_payload"))
			sign(ks.prefix+"18", ks.kind+": an item name with the apt install modifier (trailing plus)", now, nil,
				ev(ks.base.set("items", arr(item("dash+", "", "1.0", ""))), nil), rej("bad_payload"))
			sign(ks.prefix+"19", ks.kind+": an item arch apt reads as a removal (trailing dash)", now, nil,
				ev(ks.base.set("items", arr(item("dash", "amd64-", "1.0", ""))), nil), rej("bad_payload"))
			sign(ks.prefix+"20", ks.kind+": real package names ending in ++ and a plus inside (g++, libstdc++6)", now, nil,
				ev(ks.base.set("items", arr(item("g++", "", "4:14.2.0-1", ""), item("libstdc++6", "amd64", "14.2.0-19", ""))), nil), acc)
		case "patch_apply":
			sign(ks.prefix+"11", ks.kind+": window_end equals window_start", now, nil, ev(ks.base.set("window_end", num(iat0+60)), nil), rej("bad_payload"))
			sign(ks.prefix+"12", ks.kind+": window_end before the envelope iat", now, nil,
				ev(ks.base.set("window_start", num(iat0-3600)).set("window_end", num(iat0-60)), nil), rej("bad_payload"))
			sign(ks.prefix+"13", ks.kind+": 401 allow_deps", now, nil, ev(ks.base.set("allow_deps", manyNames(401)), nil), rej("bad_payload"))
			sign(ks.prefix+"14", ks.kind+": 201 items", now, nil, ev(ks.base.set("items", manyItems(201)), nil), rej("bad_payload"))
			sign(ks.prefix+"15", ks.kind+": service_restarts reboot", now, nil, ev(ks.base.set("service_restarts", str("reboot")), nil), rej("bad_payload"))
			sign(ks.prefix+"16", ks.kind+": an allow_deps name that is also an item", now, nil, ev(ks.base.set("allow_deps", strs("openssl")), nil), rej("bad_payload"))
			sign(ks.prefix+"17", ks.kind+": post_scan false", now, nil, ev(ks.base.set("post_scan", "false"), nil), rej("bad_payload"))
			sign(ks.prefix+"18", ks.kind+": min_remaining_s longer than the window", now, nil,
				ev(ks.base.set("window_end", num(iat0+660)).set("min_remaining_s", num(900)), nil), rej("bad_payload"))
			sign(ks.prefix+"19", ks.kind+": restore_point that is not a document id", now, nil, ev(ks.base.set("restore_point", str("RP 1")), nil), rej("bad_payload"))
			sign(ks.prefix+"20", ks.kind+": max_run_s 299", now, nil, ev(ks.base.set("max_run_s", num(299)), nil), rej("bad_payload"))
			sign(ks.prefix+"21", ks.kind+": a 24 h window is the maximum", now, nil, ev(ks.base.set("window_end", num(iat0+60+86400)), nil), acc)
			sign(ks.prefix+"22", ks.kind+": a window longer than 24 h", now, nil, ev(ks.base.set("window_end", num(iat0+60+86401)), nil), rej("bad_payload"))
			sign(ks.prefix+"23", ks.kind+": no restore point and 400 allow_deps", now, nil,
				ev(ks.base.set("restore_point", str("")).set("allow_deps", manyNames(400)), nil), acc)
			sign(ks.prefix+"24", ks.kind+": an allow_deps name apt reads as a removal (trailing dash)", now, nil,
				ev(ks.base.set("allow_deps", strs("dash-")), nil), rej("bad_payload"))
			sign(ks.prefix+"25", ks.kind+": an allow_deps name with the apt install modifier (trailing plus)", now, nil,
				ev(ks.base.set("allow_deps", strs("dash+")), nil), rej("bad_payload"))
			sign(ks.prefix+"26", ks.kind+": an allow_deps entry spelling an item name with the install modifier", now, nil,
				ev(ks.base.set("allow_deps", strs("openssl+")), nil), rej("bad_payload"))
			sign(ks.prefix+"27", ks.kind+": an item name apt reads as a removal (trailing dash)", now, nil,
				ev(ks.base.set("items", arr(item("dash-", "", "1.0", ""))), nil), rej("bad_payload"))
			sign(ks.prefix+"28", ks.kind+": an item arch apt reads as a removal (trailing dash)", now, nil,
				ev(ks.base.set("items", arr(item("dash", "amd64-", "1.0", ""))), nil), rej("bad_payload"))
			sign(ks.prefix+"29", ks.kind+": allow_deps names ending in ++ and with a plus inside", now, nil,
				ev(ks.base.set("allow_deps", strs("g++", "libstdc++6")), nil), acc)
		case "gate_check":
			many := make([]string, 17)
			for i := range many {
				many[i] = check(fmt.Sprintf("c%d", i), "service_active", 5, "nginx.service", nil, "", "")
			}
			sign(ks.prefix+"11", ks.kind+": 17 checks", now, nil, ev(ks.base.set("checks", arr(many...)), nil), rej("bad_payload"))
			sign(ks.prefix+"12", ks.kind+": two checks with the same id", now, nil,
				ev(ks.base.set("checks", arr(check("c1", "service_active", 5, "a.service", nil, "", ""), check("c1", "docker_ps", 5, "web", nil, "", ""))), nil), rej("bad_payload"))
			sign(ks.prefix+"13", ks.kind+": args on a script check", now, nil,
				ev(ks.base.set("checks", arr(check("c1", "script", 5, "/etc/sencai-agent/scripts/a.sh", []string{"x"}, "", ""))), nil), rej("bad_payload"))
			sign(ks.prefix+"14", ks.kind+": phase after", now, nil, ev(ks.base.set("phase", str("after")), nil), rej("bad_payload"))
			sign(ks.prefix+"15", ks.kind+": total_timeout_s 1801", now, nil, ev(ks.base.set("total_timeout_s", num(1801)), nil), rej("bad_payload"))
			sign(ks.prefix+"16", ks.kind+": a check type the agent does not run (http_public)", now, nil,
				ev(ks.base.set("checks", arr(check("c1", "http_public", 5, "https://example.org/", nil, "", ""))), nil), rej("bad_payload"))
			sign(ks.prefix+"17", ks.kind+": 16 checks is the maximum", now, nil, ev(ks.base.set("checks", arr(many[:16]...)), nil), acc)
		}
		_ = validID
	}

	doc := map[string]any{
		"format": "sencai-fleet-vectors-patch-v1",
		"note": "Testovaci klice odvozene z verejneho seedu (viz scripts/gen-patch-vectors); nikdy nejsou soucasti zadneho buildu. " +
			"ECDSA podpisy nejsou deterministicke: soubor se generuje jednou, je pripnuty SHA-256 v agentovi, backendu i gateway a testy podpisy OVERUJI. " +
			"Pole 'payload' je presny text podepsaneho tela, 'frame' presny text WS zpravy. Format a pole jsou stejne jako ve fleet-vectors-v1.json.",
		"domains":                     map[string]string{"cmd": "sencai.fleet.cmd.v1\\0", "trust": "sencai.fleet.trust.v1\\0"},
		"keys":                        map[string]keyOut{"command": cmdPub, "root": pub(root)},
		"agent":                       map[string]string{"agent_id": agentID, "org_id": orgID},
		"agent_embedded_command_kids": []string{"command"},
		"agent_embedded_root_kids":    []string{"root"},
		"skew_seconds":                map[string]int{"iat_future": 300, "exp_grace": 120},
		"ttl_max_seconds":             map[string]int{"patch_preview": 900, "patch_apply": 900, "gate_check": 900},
		// A build without the patch v2 kinds (every release before command_proto 3) refuses EVERY
		// vector of this file with bad_payload: the signature is valid, the kind is unknown.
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

func manyItems(n int) string {
	out := make([]string, n)
	for i := range out {
		out[i] = item(fmt.Sprintf("pkg%d", i), "", "1.0", "")
	}
	return arr(out...)
}

func manyNames(n int) string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("dep%d", i)
	}
	return strs(out...)
}
