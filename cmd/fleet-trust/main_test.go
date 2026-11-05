package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

// buildArgs is the usual `build` of a production command key: epoch 1, signed first by root A.
func (f *fixture) buildArgs(out string, extra ...string) []string {
	a := []string{"build", "--roots", f.rootsPath, "--primary-root", f.a.pubPath, "--epoch", "1",
		"--why", "add the production command key", "--add-command-key", f.cmd.pubPath, "--out", out}
	return append(a, extra...)
}

// signed builds an update and signs it with the given keys (root A first).
func (f *fixture) signed(t *testing.T, name string, signers ...*testKey) string {
	t.Helper()
	out := f.path(name)
	run(t, "", f.buildArgs(out)...).mustOK(t)
	for _, k := range signers {
		runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", k.keyPath).mustOK(t)
	}
	return out
}

// agentProcess feeds the bytes of a file to the agent's own verifier (not through the tool).
func agentProcess(t *testing.T, rootsPath, frameFile string, now time.Time, preload *fleetsig.State) (fleetsig.Result, *fleetsig.MemStore) {
	t.Helper()
	rb, err := os.ReadFile(rootsPath)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := fleetsig.ParseKeySet(rb, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(frameFile)
	if err != nil {
		t.Fatal(err)
	}
	st := &fleetsig.MemStore{}
	if preload != nil {
		if err := st.Save(preload); err != nil {
			t.Fatal(err)
		}
	}
	v := fleetsig.New(fleetsig.Options{AgentID: "a1b2c3d4e5f60718293a4b5c6d7e8f90", Mode: "required", Keys: ks, Store: st,
		Now: func() time.Time { return now }})
	return v.Process(raw), st
}

func TestBuildSignVerifyRoundTripIsAcceptedByTheAgentCode(t *testing.T) {
	f := newFixture(t)
	out := f.path("trust-update.json")
	br := run(t, "", f.buildArgs(out, "--revoke", strings.Repeat("cd", 32))...).mustOK(t)
	// the people who sign compare these against `vault-fleet-signing-setup.sh kids`: they must be on the screen
	for _, want := range []string{f.cmd.kid, strings.Repeat("cd", 32), f.a.kid} {
		if !strings.Contains(br.stdout, want) {
			t.Fatalf("build must print %s:\n%s", want, br.stdout)
		}
	}
	sr := runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.b.keyPath).mustOK(t)
	for _, want := range []string{f.cmd.kid, strings.Repeat("cd", 32), "add the production command key"} {
		if !strings.Contains(sr.stdout, want) {
			t.Fatalf("sign must print what it signs (%s):\n%s", want, sr.stdout)
		}
	}
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.a.keyPath).mustOK(t)
	run(t, "", "verify", "--roots", f.rootsPath, "--in", out).mustOK(t)
	run(t, "", "build", "--roots", f.rootsPath, "--primary-root", f.a.pubPath, "--epoch", "1", "--out", out, "--force",
		"--add-command-key", f.cmd.pubPath).mustOK(t)
	out = f.path("trust-update.json")

	// after build there is no signature yet: not a frame
	run(t, "", "verify", "--roots", f.rootsPath, "--in", out).mustFail(t, "primary")

	// the two operators sign one after another on their own media
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.a.keyPath).mustOK(t)
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.b.keyPath).mustOK(t)

	r := run(t, "", "verify", "--roots", f.rootsPath, "--in", out).mustOK(t)
	if !strings.Contains(r.stdout, "ACCEPTED") || !strings.Contains(r.stdout, "epoch 1") {
		t.Fatalf("unexpected verify output: %s", r.stdout)
	}

	// independent of the tool: the agent's verifier takes the very same bytes
	res, st := agentProcess(t, f.rootsPath, out, tNow, nil)
	if !res.Accepted || !res.Applied || !res.Trust {
		t.Fatalf("the agent refused the frame: %v", res)
	}
	state, _, err := st.Load()
	if err != nil {
		t.Fatal(err)
	}
	if state.Trust.Epoch != 1 || len(state.Trust.Extra) != 1 || state.Trust.Extra[0].Kid != f.cmd.kid || state.Trust.Extra[0].Role != "command" {
		t.Fatalf("the agent state does not hold the new command key: %+v", state.Trust)
	}
	if state.Trust.Extra[0].Pub != f.cmd.derB64 {
		t.Fatalf("the key was not carried as the original SPKI DER")
	}

	// the frame is exactly the documented shape
	var m map[string]json.RawMessage
	raw, _ := os.ReadFile(out)
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"type", "v", "kid", "payload", "sig", "cosigs"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("frame lacks %q: %s", k, raw)
		}
	}
	if len(m) != 6 {
		t.Fatalf("frame has extra members: %s", raw)
	}
}

func TestSigningOrderDoesNotMatterAndPartialIsNotAFrame(t *testing.T) {
	f := newFixture(t)
	out := f.path("u.json")
	run(t, "", f.buildArgs(out)...).mustOK(t)
	// the cosigner (root B) signs first: the file stays a partial, not a frame
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.b.keyPath).mustOK(t)
	raw, _ := os.ReadFile(out)
	if !strings.Contains(string(raw), partialFormat) || strings.Contains(string(raw), `"type"`) {
		t.Fatalf("expected a partial after the cosigner alone: %s", raw)
	}
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.a.keyPath).mustOK(t)
	run(t, "", "verify", "--roots", f.rootsPath, "--in", out).mustOK(t)
	if res, _ := agentProcess(t, f.rootsPath, out, tNow, nil); !res.Accepted {
		t.Fatalf("agent refused: %v", res)
	}
}

func TestOneRootIsNotEnoughToAddAKey(t *testing.T) {
	f := newFixture(t)
	out := f.signed(t, "one.json", f.a)
	r := run(t, "", "verify", "--roots", f.rootsPath, "--in", out).mustFail(t, "REFUSED", "insufficient_signatures")
	_ = r
	if res, _ := agentProcess(t, f.rootsPath, out, tNow, nil); res.Accepted || res.Reason != fleetsig.InsufficientSignatures {
		t.Fatalf("agent should refuse a single signature: %v", res)
	}
}

func TestChangedContentIsRefused(t *testing.T) {
	f := newFixture(t)
	out := f.signed(t, "ok.json", f.a, f.b)

	raw, _ := os.ReadFile(out)
	var fr map[string]any
	if err := json.Unmarshal(raw, &fr); err != nil {
		t.Fatal(err)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(fr["payload"].(string))
	tampered := strings.Replace(string(payload), "add the production command key", "add the production command kez", 1)
	if tampered == string(payload) {
		t.Fatal("test did not change the payload")
	}
	fr["payload"] = base64.RawURLEncoding.EncodeToString([]byte(tampered))
	b, _ := json.Marshal(fr)
	bad := f.path("tampered.json")
	if err := os.WriteFile(bad, b, 0o644); err != nil {
		t.Fatal(err)
	}
	run(t, "", "verify", "--roots", f.rootsPath, "--in", bad).mustFail(t, "bad_signature")

	// a cosignature moved onto another payload is refused as well
	fr2 := map[string]any{}
	_ = json.Unmarshal(raw, &fr2)
	fr2["cosigs"] = []map[string]string{{"kid": f.b.kid, "sig": base64.RawURLEncoding.EncodeToString(make([]byte, 70))}}
	b2, _ := json.Marshal(fr2)
	bad2 := f.path("badcosig.json")
	_ = os.WriteFile(bad2, b2, 0o644)
	run(t, "", "verify", "--roots", f.rootsPath, "--in", bad2).mustFail(t, "REFUSED")
}

func TestVerifyUsesTheCompiledInRootsByDefault(t *testing.T) {
	f := newFixture(t)
	out := f.signed(t, "ok.json", f.a, f.b)
	// without --roots the production roots compiled into the agent are used: the test roots are unknown
	run(t, "", "verify", "--in", out).mustFail(t, "unknown_kid")
}

func TestRollbackOfTheEpochIsRefused(t *testing.T) {
	f := newFixture(t)
	e1 := f.signed(t, "e1.json", f.a, f.b)

	e2 := f.path("e2.json")
	run(t, "", f.buildArgs(e2, "--epoch", "2", "--carry-keys-from", e1, "--revoke", strings.Repeat("ab", 32))...).mustOK(t)
	for _, k := range []*testKey{f.a, f.b} {
		runSign(t, "", "--roots", f.rootsPath, "--in", e2, "--key", k.keyPath).mustOK(t)
	}

	// an agent that applied epoch 2 refuses the older epoch 1
	run(t, "", "verify", "--roots", f.rootsPath, "--in", e1, "--after", e2).mustFail(t, "stale_epoch")
	// the same epoch with other content is refused too
	run(t, "", "verify", "--roots", f.rootsPath, "--in", e2, "--current-epoch", "2").mustFail(t, "stale_epoch")
	run(t, "", "verify", "--roots", f.rootsPath, "--in", e2, "--current-epoch", "7").mustFail(t, "stale_epoch")
	// a newer epoch than the agent holds is fine, and in order e1 then e2 works
	run(t, "", "verify", "--roots", f.rootsPath, "--in", e2, "--after", e1).mustOK(t)
	run(t, "", "verify", "--roots", f.rootsPath, "--in", e2, "--current-epoch", "1").mustOK(t)
	// replaying the very same update is idempotent, not an error
	r := run(t, "", "verify", "--roots", f.rootsPath, "--in", e1, "--after", e1).mustOK(t)
	if !strings.Contains(r.stdout, "already applied") {
		t.Fatalf("expected the idempotent note: %s", r.stdout)
	}

	// the agent itself says the same
	st := &fleetsig.State{V: 1, Trust: fleetsig.Trust{Epoch: 2}}
	if res, _ := agentProcess(t, f.rootsPath, e1, tNow, st); res.Accepted || res.Reason != fleetsig.StaleEpoch {
		t.Fatalf("agent: %v", res)
	}
}

func TestEarlierUpdateThatIsNotAcceptedByItselfStopsVerify(t *testing.T) {
	f := newFixture(t)
	e1 := f.signed(t, "e1.json", f.a) // only one root: not accepted
	e2 := f.signed(t, "e2.json", f.a, f.b)
	run(t, "", "verify", "--roots", f.rootsPath, "--in", e2, "--after", e1).mustFail(t, "e1.json", "insufficient_signatures")
}

func TestBuildMustCarryOrReplaceAddedKeysAfterEpochOne(t *testing.T) {
	f := newFixture(t)
	e1 := f.signed(t, "e1.json", f.a, f.b)
	e2 := f.path("e2.json")
	// forgetting the carry would silently drop the production command key from every agent
	run(t, "", f.buildArgs(e2, "--epoch", "2")...).mustFail(t, "carry-keys-from", "replace-added-keys")
	if _, err := os.Stat(e2); err == nil {
		t.Fatal("a refused build must not write a file")
	}
	// an epoch that does not exceed the carried one
	run(t, "", f.buildArgs(e2, "--epoch", "1", "--carry-keys-from", e1)...).mustFail(t, "epoch")

	// carry keeps the earlier added key and the new one
	k2 := newTestKey(t, f.dir, "cmd2")
	run(t, "", "build", "--roots", f.rootsPath, "--primary-root", f.a.pubPath, "--epoch", "2", "--carry-keys-from", e1,
		"--add-command-key", k2.pubPath, "--out", e2).mustOK(t)
	r := run(t, "", "show", "--roots", f.rootsPath, "--in", e2).mustOK(t)
	if !strings.Contains(r.stdout, f.cmd.kid) || !strings.Contains(r.stdout, k2.kid) {
		t.Fatalf("carried and new key must both be listed:\n%s", r.stdout)
	}

	// replacing on purpose is explicit and leaves only the new key
	e3 := f.path("e3.json")
	run(t, "", "build", "--roots", f.rootsPath, "--primary-root", f.a.pubPath, "--epoch", "3", "--replace-added-keys",
		"--add-command-key", k2.pubPath, "--out", e3).mustOK(t)
	r = run(t, "", "show", "--roots", f.rootsPath, "--in", e3).mustOK(t)
	if strings.Contains(r.stdout, f.cmd.kid) || !strings.Contains(r.stdout, k2.kid) {
		t.Fatalf("replace must leave only the new key:\n%s", r.stdout)
	}
}

func TestRevocationNeedsOnlyOneRoot(t *testing.T) {
	f := newFixture(t)
	out := f.path("revoke.json")
	run(t, "", "build", "--roots", f.rootsPath, "--primary-root", f.a.pubPath, "--epoch", "1", "--revoke", f.cmd.kid,
		"--why", "lost key", "--out", out).mustOK(t)
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.a.keyPath).mustOK(t)
	run(t, "", "verify", "--roots", f.rootsPath, "--in", out).mustOK(t)
}

func TestScopedShortLivedKeyIsRestrictiveAndNeedsOneRoot(t *testing.T) {
	f := newFixture(t)
	out := f.path("jit.json")
	naf := tNow.Add(30 * time.Minute).Unix()
	spec := "file=" + f.cmd.pubPath + ",scope=quarantine+quarantine_release,naf=" + itoa(naf)
	run(t, "", "build", "--roots", f.rootsPath, "--primary-root", f.a.pubPath, "--epoch", "1", "--add-key", spec, "--out", out).mustOK(t)
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.a.keyPath).mustOK(t)
	run(t, "", "verify", "--roots", f.rootsPath, "--in", out).mustOK(t)
	r := run(t, "", "show", "--roots", f.rootsPath, "--in", out).mustOK(t)
	if !strings.Contains(r.stdout, "quarantine") {
		t.Fatalf("scope not shown: %s", r.stdout)
	}
}

func TestBuildRefusesContentTheAgentWouldRefuse(t *testing.T) {
	f := newFixture(t)
	out := f.path("never.json")
	k2 := newTestKey(t, f.dir, "k2")
	naf := tNow.Add(time.Hour).Unix()
	bad := map[string]struct {
		args []string
		want string
	}{
		"root with scope":                {[]string{"--add-key", "file=" + k2.pubPath + ",role=root,scope=quarantine"}, "root key cannot carry a scope"},
		"root with an end of validity":   {[]string{"--add-key", "file=" + k2.pubPath + ",role=root,naf=" + itoa(naf)}, "no end of validity"},
		"time limited key without scope": {[]string{"--add-key", "file=" + k2.pubPath + ",naf=" + itoa(naf)}, "needs a scope"},
		"unknown scope":                  {[]string{"--add-key", "file=" + k2.pubPath + ",scope=format_disk,naf=" + itoa(naf)}, "format_disk"},
		"trust_update as scope":          {[]string{"--add-key", "file=" + k2.pubPath + ",scope=trust_update,naf=" + itoa(naf)}, "trust_update"},
		"unknown role":                   {[]string{"--add-key", "file=" + k2.pubPath + ",role=admin"}, "admin"},
		"unknown spec member":            {[]string{"--add-key", "file=" + k2.pubPath + ",colour=red"}, "colour"},
		"key already compiled in":        {[]string{"--add-command-key", f.a.pubPath}, "already compiled into the agent"},
		"same key twice":                 {[]string{"--add-command-key", k2.pubPath, "--add-command-key", k2.pubPath}, "added twice"},
		"revokes every root":             {[]string{"--revoke", f.a.kid, "--revoke", f.b.kid}, "would_orphan_roots"},
		"why with control character":     {[]string{"--why", "line\nbreak"}, "--why"},
		"why too long":                   {[]string{"--why", strings.Repeat("x", 257)}, "--why"},
		"revoke is not a kid":            {[]string{"--revoke", "zz"}, "not a key id"},
		"epoch zero":                     {[]string{"--epoch", "0"}, "--epoch"},
		"nbf after naf":                  {[]string{"--add-key", "file=" + k2.pubPath + ",scope=scan,nbf=" + itoa(naf) + ",naf=" + itoa(naf-10)}, "later than nbf"},
	}
	for name, c := range bad {
		t.Run(name, func(t *testing.T) {
			args := []string{"build", "--roots", f.rootsPath, "--primary-root", f.a.pubPath, "--epoch", "1", "--out", out}
			args = append(args, c.args...)
			run(t, "", args...).mustFail(t, c.want)
			if _, err := os.Stat(out); err == nil {
				t.Fatal("a refused build wrote a file")
			}
		})
	}
	// too many keys
	args := []string{"build", "--roots", f.rootsPath, "--primary-root", f.a.pubPath, "--epoch", "1", "--out", out}
	for i := 0; i < 17; i++ {
		args = append(args, "--add-command-key", newTestKey(t, f.dir, "many"+itoa(int64(i))).pubPath)
	}
	run(t, "", args...).mustFail(t, "16")
}

func TestScopeNamesAgreeWithTheAgent(t *testing.T) {
	// every name the tool accepts as a scope is accepted by the agent's trust_update parser
	// (the preflight uses the agent's code), and the names it rejects are rejected there too.
	for _, kind := range scopeKinds {
		if err := preflight(trustBody{V: 1, Kind: "trust_update", Epoch: 1, Iat: tNow.Unix(), Args: trustArgs{RevokeKids: []string{}, AddKeys: []addKey{
			testAddKey(t, kind)}}}, tNow); err != nil {
			t.Fatalf("scope %q is in the tool's list but the agent refuses it: %v", kind, err)
		}
	}
	for _, kind := range []string{"trust_update", "bogus", ""} {
		if err := preflight(trustBody{V: 1, Kind: "trust_update", Epoch: 1, Iat: tNow.Unix(), Args: trustArgs{RevokeKids: []string{}, AddKeys: []addKey{
			testAddKey(t, kind)}}}, tNow); err == nil {
			t.Fatalf("scope %q must be refused", kind)
		}
	}
}

func testAddKey(t *testing.T, scope string) addKey {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	return addKey{Kid: fleetsig.KIDOf(der), Role: "command", Pub: base64.StdEncoding.EncodeToString(der), Nbf: 0, Naf: tNow.Unix() + 600, Scope: []string{scope}}
}

func TestBadKeyFilesGiveClearErrorsNotPanics(t *testing.T) {
	f := newFixture(t)
	out := f.path("x.json")
	garbage := f.path("garbage.pub")
	_ = os.WriteFile(garbage, []byte("this is not a key\n"), 0o644)
	empty := f.path("empty.pub")
	_ = os.WriteFile(empty, nil, 0o644)

	// P-384 public and private keys
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der384, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	kder384, _ := x509.MarshalECPrivateKey(p384)
	pub384, key384 := f.path("p384.pub"), f.path("p384.key")
	_ = os.WriteFile(pub384, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der384}), 0o644)
	_ = os.WriteFile(key384, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder384}), 0o600)

	badPub := map[string]string{garbage: "PEM", empty: "PEM", pub384: "P-256", f.a.keyPath: "PRIVATE", f.path("missing.pub"): "missing.pub"}
	for p, want := range badPub {
		r := run(t, "", "build", "--roots", f.rootsPath, "--primary-root", p, "--epoch", "1", "--out", out).mustFail(t, want)
		if strings.Contains(r.err, "goroutine") || strings.Contains(r.err, "panic") {
			t.Fatalf("panic in the output: %s", r.err)
		}
	}
	run(t, "", "build", "--roots", f.rootsPath, "--primary-root", f.a.pubPath, "--epoch", "1", "--add-command-key", garbage, "--out", out).mustFail(t, "PEM")

	// private keys
	run(t, "", "build", "--roots", f.rootsPath, "--primary-root", f.a.pubPath, "--epoch", "1", "--add-command-key", f.cmd.pubPath, "--out", out).mustOK(t)
	badKey := map[string]string{garbage: "PEM", empty: "PEM", key384: "P-256", f.a.pubPath: "public"}
	for p, want := range badKey {
		r := runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", p).mustFail(t, want)
		if strings.Contains(r.err, "goroutine") || strings.Contains(r.err, "panic") {
			t.Fatalf("panic in the output: %s", r.err)
		}
	}
	// a damaged / absent input document
	runSign(t, "", "--roots", f.rootsPath, "--in", garbage, "--key", f.a.keyPath).mustFail(t, "neither")
	run(t, "", "verify", "--roots", f.rootsPath, "--in", garbage).mustFail(t, "neither")
	run(t, "", "show", "--in", f.path("nope.json")).mustFail(t, "nope.json")
	// a broken roots file
	run(t, "", "verify", "--roots", garbage, "--in", out).mustFail(t)
}

func TestEncryptedPrivateKeyIsExplained(t *testing.T) {
	f := newFixture(t)
	out := f.path("x.json")
	run(t, "", f.buildArgs(out)...).mustOK(t)
	kder, _ := x509.MarshalECPrivateKey(f.a.priv)
	enc := f.path("enc.key")
	_ = os.WriteFile(enc, pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: kder}), 0o600)
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", enc).mustFail(t, "encrypted", "--key -")
	legacy := f.path("legacy.key")
	_ = os.WriteFile(legacy, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00"}, Bytes: kder}), 0o600)
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", legacy).mustFail(t, "encrypted")
}

func TestKeyFromStdinAndPKCS8AndEcParametersBlock(t *testing.T) {
	f := newFixture(t)
	out := f.path("x.json")
	run(t, "", f.buildArgs(out)...).mustOK(t)
	kder, _ := x509.MarshalECPrivateKey(f.a.priv)
	// `openssl ecparam -genkey` without -noout writes the parameters block first
	withParams := append(pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})...)
	runSign(t, string(withParams), "--roots", f.rootsPath, "--in", out, "--key", "-").mustOK(t)

	p8, _ := x509.MarshalPKCS8PrivateKey(f.b.priv)
	runSign(t, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})), "--roots", f.rootsPath, "--in", out, "--key", "-").mustOK(t)
	run(t, "", "verify", "--roots", f.rootsPath, "--in", out).mustOK(t)
}

func TestKeyMaterialIsNeverTakenFromTheCommandLineOrEchoed(t *testing.T) {
	f := newFixture(t)
	out := f.path("x.json")
	run(t, "", f.buildArgs(out)...).mustOK(t)
	kb, _ := os.ReadFile(f.a.keyPath)
	// somebody pastes the key text into --key: refused, and the text is not echoed back
	r := runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", string(kb)).mustFail(t, "PATH")
	body := strings.Split(string(kb), "\n")[1]
	if strings.Contains(r.stdout+r.err, body) {
		t.Fatal("the secret was echoed")
	}
	// no flag reads key material from the environment
	t.Setenv("FLEET_TRUST_KEY", string(kb))
	t.Setenv("SENCAI_ROOT_KEY", string(kb))
	runSign(t, "", "--roots", f.rootsPath, "--in", out).mustFail(t, "--key")

	// a successful signing prints no key bytes and no signature of the key
	r = runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.a.keyPath).mustOK(t)
	kder, _ := x509.MarshalECPrivateKey(f.a.priv)
	secret := base64.StdEncoding.EncodeToString(kder)
	if strings.Contains(r.stdout+r.err, secret) || strings.Contains(r.stdout+r.err, secret[:30]) {
		t.Fatal("the key bytes appeared in the output")
	}
	// the written file holds no private key either
	raw, _ := os.ReadFile(out)
	if strings.Contains(string(raw), "PRIVATE") || strings.Contains(string(raw), secret[:30]) {
		t.Fatal("the output file holds key material")
	}
}

func TestSigningRules(t *testing.T) {
	f := newFixture(t)
	out := f.path("x.json")
	run(t, "", f.buildArgs(out)...).mustOK(t)

	// a key that is not a trusted root is refused...
	stranger := newTestKey(t, f.dir, "stranger")
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", stranger.keyPath).mustFail(t, "not one of the trusted roots")
	// ...unless the operator says so on purpose (a new root being introduced); verify then refuses it
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", stranger.keyPath, "--allow-unknown-root").mustOK(t)

	// the same key twice
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.a.keyPath).mustOK(t)
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.a.keyPath).mustFail(t, "already")
}

func TestSignDefaultsToTheCompiledInRoots(t *testing.T) {
	f := newFixture(t)
	out := f.path("x.json")
	run(t, "", f.buildArgs(out)...).mustOK(t)
	// without --roots the compiled-in production roots decide: a test key is not one of them
	runSign(t, "", "--in", out, "--key", f.a.keyPath).mustFail(t, "not one of the trusted roots")
}

func TestExpectSha256ProtectsTheSecondSigner(t *testing.T) {
	f := newFixture(t)
	out := f.path("x.json")
	r := run(t, "", f.buildArgs(out)...).mustOK(t)
	raw, _ := os.ReadFile(out)
	var p struct{ Payload string }
	_ = json.Unmarshal(raw, &p)
	payload, _ := base64.RawURLEncoding.DecodeString(p.Payload)
	sum := sha256.Sum256(payload)
	hexSum := hexOf(sum[:])
	if !strings.Contains(r.stdout, hexSum) {
		t.Fatalf("build must print the payload hash:\n%s", r.stdout)
	}
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.a.keyPath, "--expect-sha256", strings.Repeat("0", 64)).mustFail(t, "sha256")
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.a.keyPath, "--expect-sha256", hexSum).mustOK(t)
}

func TestOutputFilesAreNotOverwrittenSilently(t *testing.T) {
	f := newFixture(t)
	out := f.path("x.json")
	run(t, "", f.buildArgs(out)...).mustOK(t)
	run(t, "", f.buildArgs(out)...).mustFail(t, "exists", "--force")
	run(t, "", f.buildArgs(out, "--force")...).mustOK(t)

	// sign to a different file leaves the input alone and refuses an existing target
	signed := f.path("signed.json")
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.a.keyPath, "--out", signed).mustOK(t)
	before, _ := os.ReadFile(out)
	if strings.Contains(string(before), `"type"`) {
		t.Fatal("the input must stay untouched when --out is given")
	}
	runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", f.a.keyPath, "--out", signed).mustFail(t, "exists")
}

func TestShowPrintsTheContentAndSignatureState(t *testing.T) {
	f := newFixture(t)
	out := f.signed(t, "ok.json", f.a, f.b)
	r := run(t, "", "show", "--roots", f.rootsPath, "--in", out).mustOK(t)
	for _, want := range []string{"epoch", "add the production command key", f.cmd.kid, f.a.kid, f.b.kid, "valid", "command", "no end", "all kinds"} {
		if !strings.Contains(r.stdout, want) {
			t.Fatalf("show lacks %q:\n%s", want, r.stdout)
		}
	}
	// show without trusted roots cannot judge the signatures and says so
	r = run(t, "", "show", "--in", out).mustOK(t)
	if !strings.Contains(r.stdout, "not a trusted root") {
		t.Fatalf("unknown signers must be flagged:\n%s", r.stdout)
	}
	// a damaged signature is flagged
	raw, _ := os.ReadFile(out)
	var fr map[string]any
	_ = json.Unmarshal(raw, &fr)
	sig, _ := base64.RawURLEncoding.DecodeString(fr["sig"].(string))
	sig[len(sig)-1] ^= 0xff
	fr["sig"] = base64.RawURLEncoding.EncodeToString(sig)
	b, _ := json.Marshal(fr)
	bad := f.path("bad.json")
	_ = os.WriteFile(bad, b, 0o644)
	r = run(t, "", "show", "--roots", f.rootsPath, "--in", bad).mustOK(t)
	if !strings.Contains(r.stdout, "INVALID") {
		t.Fatalf("a damaged signature must read INVALID:\n%s", r.stdout)
	}
}

func TestUsageAndExitCodes(t *testing.T) {
	if r := run(t, ""); r.code != 2 || !strings.Contains(r.err, "build") {
		t.Fatalf("no arguments: %d %s", r.code, r.err)
	}
	if r := run(t, "", "frobnicate"); r.code != 2 {
		t.Fatalf("unknown command: %d", r.code)
	}
	if r := run(t, "", "build"); r.code != 2 {
		t.Fatalf("build without flags is a usage error: %d %s", r.code, r.err)
	}
	if r := run(t, "", "help"); r.code != 0 || !strings.Contains(r.stdout, "verify") {
		t.Fatalf("help: %d", r.code)
	}
	if r := run(t, "", "verify", "--bogus"); r.code != 2 {
		t.Fatalf("unknown flag: %d", r.code)
	}
}

func TestAtFlagMovesTheClockForKeyValidity(t *testing.T) {
	f := newFixture(t)
	// a root added with a start date in the future is not valid yet
	later := f.cmd // reuse as a command key with nbf in the future: verify the update itself is accepted anyway
	out := f.path("future.json")
	spec := "file=" + later.pubPath + ",nbf=" + itoa(tNow.Add(48*time.Hour).Unix())
	run(t, "", "build", "--roots", f.rootsPath, "--primary-root", f.a.pubPath, "--epoch", "1", "--add-key", spec, "--out", out).mustOK(t)
	for _, k := range []*testKey{f.a, f.b} {
		runSign(t, "", "--roots", f.rootsPath, "--in", out, "--key", k.keyPath).mustOK(t)
	}
	run(t, "", "verify", "--roots", f.rootsPath, "--in", out).mustOK(t)
	run(t, "", "verify", "--roots", f.rootsPath, "--in", out, "--at", tNow.Add(72*time.Hour).UTC().Format(time.RFC3339)).mustOK(t)
	run(t, "", "verify", "--roots", f.rootsPath, "--in", out, "--at", "notatime").mustFail(t, "--at")
}

// signing is the decision of a person: with nothing that proves one looked at the payload, and
// nobody to ask, `sign` must not sign (a forged update once got a second root's signature and
// `verify` accepted it, because the second signer ran the command with </dev/null).
func TestSignRefusesToSignWithoutConfirmation(t *testing.T) {
	f := newFixture(t)
	out := f.path("x.json")
	run(t, "", f.buildArgs(out)...).mustOK(t)
	before, _ := os.ReadFile(out)

	// the primary root and a cosigner alike: no flag and no terminal is a refusal
	for name, k := range map[string]*testKey{"primary": f.a, "cosigner": f.b} {
		run(t, "", "sign", "--roots", f.rootsPath, "--in", out, "--key", k.keyPath).mustFail(t, "--expect-sha256")
		if after, _ := os.ReadFile(out); string(after) != string(before) {
			t.Fatalf("%s: a refused sign changed the file", name)
		}
	}
	// a key piped on stdin leaves nothing to answer a question with, even at a terminal
	pem, _ := os.ReadFile(f.a.keyPath)
	runTTY(t, string(pem), "sign", "--roots", f.rootsPath, "--in", out, "--key", "-").mustFail(t, "--expect-sha256")
	if after, _ := os.ReadFile(out); string(after) != string(before) {
		t.Fatal("a refused sign changed the file")
	}

	// the right hash signs, the wrong one does not (also in upper case; a prefix is no hash)
	h := payloadHash(t, out)
	run(t, "", "sign", "--roots", f.rootsPath, "--in", out, "--key", f.b.keyPath, "--expect-sha256", strings.Repeat("0", 64)).mustFail(t, "do not sign")
	run(t, "", "sign", "--roots", f.rootsPath, "--in", out, "--key", f.b.keyPath, "--expect-sha256", h[:12]).mustFail(t, "do not sign")
	run(t, "", "sign", "--roots", f.rootsPath, "--in", out, "--key", f.b.keyPath, "--expect-sha256", strings.ToUpper(h)).mustOK(t)
}

func TestSignAtATerminalAsksForTheStartOfTheHash(t *testing.T) {
	f := newFixture(t)
	out := f.path("x.json")
	run(t, "", f.buildArgs(out)...).mustOK(t)
	h := payloadHash(t, out)
	before, _ := os.ReadFile(out)

	// nothing typed, a wrong answer, a too short answer and an answer for another payload
	for name, typed := range map[string]string{"empty": "", "newline": "\n", "wrong": strings.Repeat("0", 12) + "\n", "short": h[:6] + "\n", "yes": "yes\n"} {
		r := runTTY(t, typed, "sign", "--roots", f.rootsPath, "--in", out, "--key", f.b.keyPath).mustFail(t, "not signed")
		if !strings.Contains(r.stdout, "first 12 characters") {
			t.Fatalf("%s: the question must say what to type:\n%s", name, r.stdout)
		}
		if after, _ := os.ReadFile(out); string(after) != string(before) {
			t.Fatalf("%s: a refused sign changed the file", name)
		}
	}
	// the first 12 characters, any case, signs
	runTTY(t, strings.ToUpper(h[:12])+"\n", "sign", "--roots", f.rootsPath, "--in", out, "--key", f.b.keyPath).mustOK(t)
	if after, _ := os.ReadFile(out); string(after) == string(before) {
		t.Fatal("the confirmed sign did not write")
	}
}

// the forged update of the review: a second root signs a document nobody compared.
func TestForgedPayloadIsNotSignedWithoutTheHashOfTheRealOne(t *testing.T) {
	f := newFixture(t)
	real, evil := f.path("real.json"), f.path("evil.json")
	run(t, "", f.buildArgs(real)...).mustOK(t)
	evilCmd := newTestKey(t, f.dir, "evilcmd")
	run(t, "", "build", "--roots", f.rootsPath, "--primary-root", f.a.pubPath, "--epoch", "1", "--why", "add the production command key",
		"--add-command-key", evilCmd.pubPath, "--out", evil).mustOK(t)
	run(t, "", "sign", "--roots", f.rootsPath, "--in", evil, "--key", f.b.keyPath).mustFail(t, "--expect-sha256")
	run(t, "", "sign", "--roots", f.rootsPath, "--in", evil, "--key", f.b.keyPath, "--expect-sha256", payloadHash(t, real)).mustFail(t, "do not sign")
}

// Revoking one of two roots leaves ONE: the agent then takes the next change of trust (a new
// command key, a new root) with a single signature (`nBefore < 2` in internal/fleetsig). That can
// be what the operator wants after losing a root, but never by accident.
func TestBuildRefusesToLeaveFewerThanTwoRootsUnlessAcknowledged(t *testing.T) {
	f := newFixture(t)
	out := f.path("one-root.json")
	args := func(extra ...string) []string {
		return append([]string{"build", "--roots", f.rootsPath, "--primary-root", f.b.pubPath, "--epoch", "1", "--why", "retire root A", "--out", out}, extra...)
	}

	// revoking root A: refused, nothing written, the message names the flag and the consequence
	run(t, "", args("--revoke", f.a.kid)...).mustFail(t, "--i-understand-single-root", "ONE signature")
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a refused build wrote a file")
	}
	// the same through --revoke-file
	rf := f.path("revoke.txt")
	if err := os.WriteFile(rf, []byte("# lost\n"+f.a.kid+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, "", args("--revoke-file", rf)...).mustFail(t, "--i-understand-single-root")

	// acknowledged: written, with a warning on the screen
	r := run(t, "", args("--revoke", f.a.kid, "--i-understand-single-root")...).mustOK(t)
	if !strings.Contains(r.stdout+r.err, "WARNING") || !strings.Contains(r.stdout+r.err, "1 trusted root") {
		t.Fatalf("the acknowledged build must warn:\n%s%s", r.stdout, r.err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("the acknowledged build wrote nothing: %v", err)
	}

	// the flag is not needed when two roots remain: a replacement root is added
	k3 := newTestKey(t, f.dir, "root-c")
	out2 := f.path("replace.json")
	r = run(t, "", "build", "--roots", f.rootsPath, "--primary-root", f.b.pubPath, "--epoch", "1", "--why", "replace root A",
		"--revoke", f.a.kid, "--add-key", "file="+k3.pubPath+",role=root", "--out", out2).mustOK(t)
	if strings.Contains(r.stdout+r.err, "WARNING") {
		t.Fatalf("two roots remain, no warning expected:\n%s%s", r.stdout, r.err)
	}
	// and not when no root is touched
	run(t, "", "build", "--roots", f.rootsPath, "--primary-root", f.a.pubPath, "--epoch", "1", "--revoke", f.cmd.kid, "--out", f.path("cmdonly.json")).mustOK(t)
	// revoking every root stays an error the flag does not excuse
	run(t, "", args("--revoke", f.a.kid, "--revoke", f.b.kid, "--i-understand-single-root", "--out", f.path("none.json"))...).mustFail(t, "would_orphan_roots")
}

// a trust roster that already holds one root (a test or a repaired fleet) is also "fewer than two".
func TestBuildWithASingleRootRosterNeedsTheAcknowledgementToo(t *testing.T) {
	f := newFixture(t)
	one := rootsFile(t, f.dir, "one.pem", f.a)
	args := []string{"build", "--roots", one, "--primary-root", f.a.pubPath, "--epoch", "1", "--revoke", f.cmd.kid, "--out", f.path("x.json")}
	run(t, "", args...).mustFail(t, "--i-understand-single-root")
	run(t, "", append(args, "--i-understand-single-root", "--force")...).mustOK(t)
}
