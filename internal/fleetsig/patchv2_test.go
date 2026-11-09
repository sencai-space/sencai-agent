package fleetsig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// VM-A02: the patch v2 kinds (patch_preview, patch_apply, gate_check), command_proto 3.
// fleet-vectors-v1.json is untouched and keeps proving the older kinds.

// patchVectorsSHA256 pins testdata/fleet-vectors-patch-v1.json. The same file is copied into
// the backend and the gateway; the three copies must stay byte-identical.
const patchVectorsSHA256 = "5eeff24ba8eaedf2ae95561e68a1cd9868a0136552203a1af0e359636eb7a9e1"

const patchVectorsPath = "testdata/fleet-vectors-patch-v1.json"

func loadPatchVectors(t testing.TB) (*vectorDoc, []byte, map[string]json.RawMessage) {
	t.Helper()
	raw, err := os.ReadFile(patchVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc vectorDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	return &doc, raw, top
}

func TestPatchVectorsFileIsTheNormativeOne(t *testing.T) {
	doc, raw, top := loadPatchVectors(t)
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != patchVectorsSHA256 {
		t.Fatalf("%s is not the normative patch vector file: sha256 %s", patchVectorsPath, got)
	}
	if string(top["format"]) != `"sencai-fleet-vectors-patch-v1"` {
		t.Fatalf("format %s", top["format"])
	}
	kinds := map[string]int{}
	for _, v := range doc.Vectors {
		kinds[payloadKindOf(v.Payload)]++
	}
	for _, k := range []string{KindPatchPreview, KindPatchApply, KindGateCheck} {
		if kinds[k] < 10 {
			t.Errorf("only %d vectors of kind %s", kinds[k], k)
		}
	}
}

func payloadKindOf(p string) string {
	var k struct {
		Kind string `json:"kind"`
	}
	_ = json.Unmarshal([]byte(p), &k)
	return k.Kind
}

// replayPatchVector runs one vector (after its prelude) on a fresh verifier.
func replayPatchVector(t *testing.T, doc *vectorDoc, byID map[string]*vector, vec *vector) Result {
	t.Helper()
	e := newVecEnv(t, doc, &MemStore{}, nil, ModeRequired)
	for _, pid := range vec.Prelude {
		if r := e.run(byID[pid]); !r.Accepted {
			t.Fatalf("prelude %s was not accepted: %v", pid, r)
		}
	}
	return e.run(vec)
}

func TestPatchGoldenVectors(t *testing.T) {
	doc, _, _ := loadPatchVectors(t)
	byID := map[string]*vector{}
	for i := range doc.Vectors {
		byID[doc.Vectors[i].ID] = &doc.Vectors[i]
	}
	accepts, rejects := 0, 0
	for i := range doc.Vectors {
		vec := &doc.Vectors[i]
		t.Run(vec.ID, func(t *testing.T) {
			// the text of the payload is the text in the frame
			if vec.Payload == "" {
				t.Fatal("vector without a payload")
			}
			res := replayPatchVector(t, doc, byID, vec)
			want, _ := vec.Expect["result"].(string)
			wantReason, _ := vec.Expect["reason"].(string)
			switch want {
			case "accept":
				if !res.Accepted || res.Cmd == nil || res.Cmd.Kind != payloadKindOf(vec.Payload) {
					t.Fatalf("want accept, got %v", res)
				}
				accepts++
			case "reject":
				if res.Accepted || string(res.Reason) != wantReason {
					t.Fatalf("want reject/%s, got %v", wantReason, res)
				}
				rejects++
			default:
				t.Fatalf("unexpected expectation %q", want)
			}
		})
	}
	if accepts < 10 || rejects < 40 {
		t.Fatalf("replayed %d accepts and %d rejects, expected at least 10 and 40", accepts, rejects)
	}
}

// A build before command_proto 3 knows none of the three kinds: it refuses EVERY vector of the
// file with bad_payload (the signature is valid, the kind is unknown), which is what makes the
// backend's proto >= 3 rule safe against a wrong command_proto report. The set of kinds is
// narrowed to what such a build had; the real v0.2.0 and level 2 builds were also replayed
// against this file outside the repository (see CHANGELOG).
func TestPatchKindsAreRefusedByABuildThatPredatesThem(t *testing.T) {
	doc, _, top := loadPatchVectors(t)
	var oldExpect map[string]string
	if err := json.Unmarshal(top["old_build_expect"], &oldExpect); err != nil || oldExpect["result"] != "reject" || oldExpect["reason"] != "bad_payload" {
		t.Fatalf("old_build_expect = %s (%v)", top["old_build_expect"], err)
	}
	newKinds := []string{KindPatchPreview, KindPatchApply, KindGateCheck}
	saved := map[string]bool{}
	for _, k := range newKinds {
		saved[k] = commandKinds[k]
		delete(commandKinds, k)
	}
	t.Cleanup(func() {
		for k, v := range saved {
			commandKinds[k] = v
		}
	})
	for i := range doc.Vectors {
		vec := &doc.Vectors[i]
		e := newVecEnv(t, doc, &MemStore{}, nil, ModeRequired)
		res := e.run(vec)
		if res.Accepted || res.Reason != BadPayload {
			t.Errorf("%s: an old build must refuse with bad_payload, got %v", vec.ID, res)
		}
	}
}

func TestPatchKindsOnlyExistSigned(t *testing.T) {
	for _, mode := range []string{ModeAuto, ModeRequired} {
		e := newTestEnv(t, mode)
		for _, typ := range []string{"patch_preview", "patch_apply", "gate_check", "patch_preview_result", "gate_check_now"} {
			if got := e.v.Gate(typ); got != GateIgnore {
				t.Errorf("mode %s: Gate(%q) = %v, want GateIgnore (no unsigned form)", mode, typ, got)
			}
		}
	}
}

func TestPatchKindLifetimeAndSingleUseCommandID(t *testing.T) {
	for _, k := range []string{KindPatchPreview, KindPatchApply, KindGateCheck} {
		e := newTestEnv(t, ModeRequired)
		e.mustAccept(spec{kind: k, args: validPatchArgs(k), iat: tT0, exp: tT0 + 900})
		e.mustReject(spec{kind: k, args: validPatchArgs(k), iat: tT0, exp: tT0 + 901}, TTLTooLong)

		e = newTestEnv(t, ModeRequired)
		e.mustAccept(spec{kind: k, args: validPatchArgs(k), jti: "00000000000000000000000000000001", cid: "cid-1"})
		e.mustReject(spec{kind: k, args: validPatchArgs(k), jti: "00000000000000000000000000000002", cid: "cid-1"}, Replay)
		e.restart()
		e.mustReject(spec{kind: k, args: validPatchArgs(k), jti: "00000000000000000000000000000003", cid: "cid-1"}, Replay)
		// a command id of another kind does not collide
		e.mustAccept(spec{kind: KindScan, jti: "00000000000000000000000000000004", cid: "cid-1"})
	}
}

func TestPatchKindsAreBoundToThisAgentAndOrganisation(t *testing.T) {
	for _, k := range []string{KindPatchPreview, KindPatchApply, KindGateCheck} {
		e := newTestEnv(t, ModeRequired)
		e.mustReject(spec{kind: k, args: validPatchArgs(k), aid: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, WrongAgent)
		e.mustAccept(spec{kind: k, args: validPatchArgs(k)})
		e.mustReject(spec{kind: k, args: validPatchArgs(k), oid: "ffffffffffffffffffffffffffffffff"}, WrongOrg)
	}
}

// patch_apply and gate_check are privileged work and wait for an update drain; patch_preview
// installs nothing and is not drain-gated. A refused (drained) envelope leaves no trace.
func TestDrainRefusesApplyAndGateButNotPreview(t *testing.T) {
	draining := true
	e := newTestEnv(t, ModeRequired)
	e.opts.KindGate = func(kind string) Reason {
		if draining {
			return AgentUpdating
		}
		return ""
	}
	e.restart()
	e.mustReject(spec{kind: KindPatchApply, args: validPatchArgs(KindPatchApply), cid: "a1"}, AgentUpdating)
	e.mustReject(spec{kind: KindGateCheck, args: validPatchArgs(KindGateCheck), cid: "g1"}, AgentUpdating)
	e.mustAccept(spec{kind: KindPatchPreview, args: validPatchArgs(KindPatchPreview), cid: "p1"})
	draining = false
	e.mustAccept(spec{kind: KindPatchApply, args: validPatchArgs(KindPatchApply), cid: "a1"})
	e.mustAccept(spec{kind: KindGateCheck, args: validPatchArgs(KindGateCheck), cid: "g1"})
}

func TestAuthenticatedNowNeverGoesBackwards(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.now.Store(tT0 + 10)
	if got := e.v.AuthenticatedNow(); got != tT0+10 {
		t.Fatalf("AuthenticatedNow = %d, want the wall clock %d", got, tT0+10)
	}
	// a verified envelope raises MaxIAT; a clock set back cannot lower the trusted time
	e.mustAccept(spec{kind: KindScan, iat: tT0 + 200, exp: tT0 + 400})
	e.now.Store(tT0 - 5000)
	if got := e.v.AuthenticatedNow(); got != tT0+200 {
		t.Fatalf("AuthenticatedNow = %d after the clock was set back, want max_iat %d", got, tT0+200)
	}
	e.now.Store(tT0 + 9000)
	if got := e.v.AuthenticatedNow(); got != tT0+9000 {
		t.Fatalf("AuthenticatedNow = %d, a clock set forward closes windows early (fail safe)", got)
	}
}

func validPatchArgs(kind string) string {
	switch kind {
	case KindPatchPreview:
		return `{"pkg_mgr":"apt","items":[{"name":"openssl","arch":"","min_version":"3.5.1-1","pin_version":""}],"origin":"security_only","exclude":[],"refresh":true}`
	case KindPatchApply:
		return `{"pkg_mgr":"apt","items":[{"name":"openssl","arch":"","min_version":"3.5.1-1","pin_version":""}],"allow_deps":[],"origin":"any","exclude":[],"service_restarts":"defer","window_start":1790000000,"window_end":1790003600,"min_remaining_s":600,"max_run_s":3600,"restore_point":"","post_scan":true}`
	case KindGateCheck:
		return `{"phase":"pre","total_timeout_s":60,"checks":[{"id":"c1","type":"service_active","timeout_s":5,"target":"nginx.service","args":[],"expect":"","contains":""}]}`
	}
	panic("kind")
}

// The argument table: each case changes exactly one thing in a valid args object.
func TestPatchArgsAreExact(t *testing.T) {
	type c struct{ name, kind, from, to string }
	cases := []c{
		{"preview: dnf", KindPatchPreview, `"pkg_mgr":"apt"`, `"pkg_mgr":"dnf"`},
		{"preview: origin", KindPatchPreview, `"origin":"security_only"`, `"origin":"newest"`},
		{"preview: refresh null", KindPatchPreview, `"refresh":true`, `"refresh":null`},
		{"preview: refresh string", KindPatchPreview, `"refresh":true`, `"refresh":"true"`},
		{"preview: item with an upper-case name", KindPatchPreview, `"name":"openssl"`, `"name":"OpenSSL"`},
		{"preview: item name starting with a dash", KindPatchPreview, `"name":"openssl"`, `"name":"-openssl"`},
		{"preview: item name that apt reads as a removal (trailing dash)", KindPatchPreview, `"name":"openssl"`, `"name":"openssl-"`},
		{"preview: item name with the apt install modifier (trailing plus)", KindPatchPreview, `"name":"openssl"`, `"name":"openssl+"`},
		{"preview: item arch that apt reads as a removal (trailing dash)", KindPatchPreview, `"arch":""`, `"arch":"amd64-"`},
		{"preview: item arch starting with a dash", KindPatchPreview, `"arch":""`, `"arch":"-amd64"`},
		{"preview: item arch with a space", KindPatchPreview, `"arch":""`, `"arch":"amd 64"`},
		{"preview: min_version empty", KindPatchPreview, `"min_version":"3.5.1-1"`, `"min_version":""`},
		{"preview: min_version with a shell character", KindPatchPreview, `"min_version":"3.5.1-1"`, `"min_version":"1;id"`},
		{"preview: pin_version with a space", KindPatchPreview, `"pin_version":""`, `"pin_version":"1 2"`},
		{"preview: exclude with a slash", KindPatchPreview, `"exclude":[]`, `"exclude":["a/b"]`},
		{"preview: exclude entry null", KindPatchPreview, `"exclude":[]`, `"exclude":[null]`},
		{"preview: item extra member", KindPatchPreview, `"pin_version":""`, `"pin_version":"","x":1`},
		{"preview: item missing member", KindPatchPreview, `"pin_version":""`, `"zz":""`},
		{"preview: items not an array", KindPatchPreview, `"items":[{"name":"openssl","arch":"","min_version":"3.5.1-1","pin_version":""}]`, `"items":{}`},
		{"preview: an item that is null", KindPatchPreview, `"items":[{"name":"openssl","arch":"","min_version":"3.5.1-1","pin_version":""}]`, `"items":[null]`},
		{"apply: window span 59 s", KindPatchApply, `"window_end":1790003600`, `"window_end":1790000059`},
		{"apply: window span 86401 s", KindPatchApply, `"window_end":1790003600`, `"window_end":1790086401`},
		{"apply: window end not after iat", KindPatchApply, `"window_start":1790000000,"window_end":1790003600`, `"window_start":1789990000,"window_end":1789999999`},
		{"apply: min_remaining_s 59", KindPatchApply, `"min_remaining_s":600`, `"min_remaining_s":59`},
		{"apply: min_remaining_s 3601", KindPatchApply, `"min_remaining_s":600`, `"min_remaining_s":3601`},
		{"apply: max_run_s 14401", KindPatchApply, `"max_run_s":3600`, `"max_run_s":14401`},
		{"apply: service_restarts restart", KindPatchApply, `"service_restarts":"defer"`, `"service_restarts":"restart"`},
		{"apply: post_scan false", KindPatchApply, `"post_scan":true`, `"post_scan":false`},
		{"apply: restore point that is not a document id", KindPatchApply, `"restore_point":""`, `"restore_point":"../x"`},
		{"apply: allow_deps is an item", KindPatchApply, `"allow_deps":[]`, `"allow_deps":["openssl"]`},
		{"apply: allow_deps twice", KindPatchApply, `"allow_deps":[]`, `"allow_deps":["libx","libx"]`},
		{"apply: allow_deps name that apt reads as a removal (trailing dash)", KindPatchApply, `"allow_deps":[]`, `"allow_deps":["libx-"]`},
		{"apply: allow_deps name with the apt install modifier (trailing plus)", KindPatchApply, `"allow_deps":[]`, `"allow_deps":["libx+"]`},
		{"apply: allow_deps spelling an item name with the install modifier", KindPatchApply, `"allow_deps":[]`, `"allow_deps":["openssl+"]`},
		{"apply: allow_deps name with an upper-case letter", KindPatchApply, `"allow_deps":[]`, `"allow_deps":["LibX"]`},
		{"apply: window_start negative", KindPatchApply, `"window_start":1790000000`, `"window_start":-1`},
		{"apply: window_start a float", KindPatchApply, `"window_start":1790000000`, `"window_start":1790000000.0`},
		{"apply: window_start beyond 2^53", KindPatchApply, `"window_start":1790000000`, `"window_start":9007199254740993`},
		{"gate: phase", KindGateCheck, `"phase":"pre"`, `"phase":"during"`},
		{"gate: total 0", KindGateCheck, `"total_timeout_s":60`, `"total_timeout_s":0`},
		{"gate: check type manual", KindGateCheck, `"type":"service_active"`, `"type":"manual"`},
		{"gate: check timeout 601", KindGateCheck, `"timeout_s":5`, `"timeout_s":601`},
		{"gate: empty target", KindGateCheck, `"target":"nginx.service"`, `"target":""`},
		{"gate: target with a control character", KindGateCheck, `"target":"nginx.service"`, `"target":"nginx\n.service"`},
		{"gate: check id with an upper-case letter", KindGateCheck, `"id":"c1"`, `"id":"C1"`},
		{"gate: args on a non-probe check", KindGateCheck, `"args":[]`, `"args":["x"]`},
		{"gate: expect longer than 64", KindGateCheck, `"expect":""`, `"expect":"` + strings.Repeat("a", 65) + `"`},
		{"gate: contains longer than 256", KindGateCheck, `"contains":""`, `"contains":"` + strings.Repeat("a", 257) + `"`},
		{"gate: no checks", KindGateCheck, `"checks":[{"id":"c1","type":"service_active","timeout_s":5,"target":"nginx.service","args":[],"expect":"","contains":""}]`, `"checks":[]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := validPatchArgs(tc.kind)
			if !strings.Contains(args, tc.from) {
				t.Fatalf("test bug: %q not in %s", tc.from, args)
			}
			bad := strings.Replace(args, tc.from, tc.to, 1)
			e := newTestEnv(t, ModeRequired)
			e.mustReject(spec{kind: tc.kind, args: bad}, BadPayload)
			e2 := newTestEnv(t, ModeRequired)
			e2.mustAccept(spec{kind: tc.kind, args: args}) // the unchanged object is fine
		})
	}
}

func TestPatchArgsBoundaryValuesAreAccepted(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.mustAccept(spec{kind: KindPatchApply, args: strings.Replace(strings.Replace(validPatchArgs(KindPatchApply), `"window_end":1790003600`, `"window_end":1790000060`, 1), `"min_remaining_s":600`, `"min_remaining_s":60`, 1)})
	e.mustAccept(spec{kind: KindPatchApply, args: strings.Replace(strings.Replace(validPatchArgs(KindPatchApply), `"window_end":1790003600`, `"window_end":1790086400`, 1), `"max_run_s":3600`, `"max_run_s":14400`, 1)})
	e.mustAccept(spec{kind: KindPatchApply, args: strings.Replace(validPatchArgs(KindPatchApply), `"restore_point":""`, `"restore_point":"ckxrestorepoint00000001a"`, 1)})
}

func TestDecodedPatchArgsCarryTheSignedValues(t *testing.T) {
	a, err := DecodePatchApplyArgs([]byte(validPatchArgs(KindPatchApply)))
	if err != nil || a.PkgMgr != "apt" || len(a.Items) != 1 || a.Items[0].Name != "openssl" || a.Origin != OriginAny ||
		a.ServiceRestarts != ServiceRestartsDefer || a.WindowStart != 1790000000 || a.WindowEnd != 1790003600 ||
		a.MinRemainingS != 600 || a.MaxRunS != 3600 || !a.PostScan {
		t.Fatalf("%+v %v", a, err)
	}
	p, err := DecodePatchPreviewArgs([]byte(validPatchArgs(KindPatchPreview)))
	if err != nil || !p.Refresh || p.Origin != OriginSecurityOnly {
		t.Fatalf("%+v %v", p, err)
	}
	g, err := DecodeGateCheckArgs([]byte(validPatchArgs(KindGateCheck)))
	if err != nil || g.Phase != PhasePre || g.TotalTimeoutS != 60 || len(g.Checks) != 1 || g.Checks[0].Type != CheckServiceActive {
		t.Fatalf("%+v %v", g, err)
	}
	// the handlers' own decoders refuse what the verifier would refuse
	if _, err := DecodePatchApplyArgs([]byte(strings.Replace(validPatchArgs(KindPatchApply), `"post_scan":true`, `"post_scan":false`, 1))); err == nil {
		t.Fatal("post_scan false must be refused by the decoder too")
	}
	if _, err := DecodeGateCheckArgs([]byte(`{"phase":"pre","phase":"post","total_timeout_s":60,"checks":[]}`)); err == nil {
		t.Fatal("a duplicate member must be refused by the decoder too")
	}
}

// A key whose scope lists the old kinds cannot send the new ones, and a trust_update may scope a
// key to them.
func TestScopedKeyMustListThePatchKinds(t *testing.T) {
	if !commandKinds[KindPatchPreview] || !commandKinds[KindPatchApply] || !commandKinds[KindGateCheck] {
		t.Fatal("trust_update scopes are validated against commandKinds; the new kinds must be in it")
	}
}

// The package-name rule (fix-design 7.2, tightened after review B2): apt reads a trailing
// '-' on a package argument as REMOVE and a single trailing '+' as the install modifier,
// and `--` does not switch that off. Names such as g++ and libstdc++6 are real packages
// and stay valid; only the last character decides.
func TestPackageNameRuleRefusesAptModifiers(t *testing.T) {
	for _, ok := range []string{"openssl", "libstdc++6", "g++", "gobjc++", "libssl3t64", "python3.13", "a", "lib-foo", "0ad"} {
		if !validPkgName(ok) {
			t.Errorf("%q is a legitimate package name", ok)
		}
	}
	for _, bad := range []string{"", "dash-", "dash+", "libx-", "g+++-", "-dash", "+dash", ".dash", "Dash", "da sh", "dash=1", "dash:amd64", "dash/stable", "dash*", "dash_"} {
		if validPkgName(bad) {
			t.Errorf("%q must be refused", bad)
		}
	}
	if validPkgName(strings.Repeat("a", 129)) || !validPkgName(strings.Repeat("a", 128)) {
		t.Error("the length bound is 128")
	}
	for _, ok := range []string{"amd64", "arm64", "i386", "armhf", "all"} {
		if !validPkgArch(ok) {
			t.Errorf("arch %q is legitimate", ok)
		}
	}
	for _, bad := range []string{"amd64-", "-amd64", "a--", "AMD64", "amd 64", "", strings.Repeat("a", 17)} {
		if validPkgArch(bad) {
			t.Errorf("arch %q must be refused", bad)
		}
	}
}
