package fleetsig

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestEmbeddedFleetKeysAreUsable(t *testing.T) {
	ks, err := EmbeddedKeySet()
	if err != nil {
		t.Fatalf("the compiled-in fleet keys are unusable: %v", err)
	}
	if len(ks.Roots()) < 2 {
		t.Fatalf("a build needs at least two independent roots, has %d", len(ks.Roots()))
	}
	if len(ks.CommandKeys()) < 1 {
		t.Fatal("a build needs at least one command key")
	}
}

// The release key must never be able to order commands, and the other way round.
func TestFleetKeysAreNotTheReleaseKey(t *testing.T) {
	release, err := os.ReadFile("../update/cosign.pub")
	if err != nil {
		t.Fatal(err)
	}
	relKeys, err := parsePEMKeys(release, RoleCommand)
	if err != nil || len(relKeys) == 0 {
		t.Fatalf("cannot read the release key: %v", err)
	}
	ks, err := EmbeddedKeySet()
	if err != nil {
		t.Fatal(err)
	}
	for _, rk := range relKeys {
		if ks.Has(rk.KID) {
			t.Fatalf("the release signing key %s is also a fleet key", rk.KID[:16])
		}
	}
}

// vectorDocs loads EVERY vector file whose keys are published test keys: a key whose private
// half anyone can derive or hold must be recognised wherever it is compiled in, so the
// guards below iterate all files (the patch v2 file has its own seed-derived keys).
func vectorDocs(t testing.TB) map[string]*vectorDoc {
	t.Helper()
	docs := map[string]*vectorDoc{}
	v1, _ := loadVectors(t)
	docs["fleet-vectors-v1.json"] = v1
	patch, _, _ := loadPatchVectors(t)
	docs["fleet-vectors-patch-v1.json"] = patch
	return docs
}

// The embedded keys are the published TEST keys until production keys exist;
// the build must know it (status, check-fleet-keys.sh) rather than pretend otherwise.
func TestTestKeysAreRecognisedWhenEmbedded(t *testing.T) {
	ks, _ := EmbeddedKeySet()
	embeddedTest := false
	for file, doc := range vectorDocs(t) {
		for _, k := range append(ks.Roots(), ks.CommandKeys()...) {
			for name, vk := range doc.Keys {
				if vk.Kid == k.KID {
					embeddedTest = true
					if !testKIDs[k.KID] {
						t.Fatalf("test key %s/%q is embedded but not listed in testKIDs", file, name)
					}
				}
			}
		}
	}
	if embeddedTest != EmbeddedHasTestKeys() {
		t.Fatalf("EmbeddedHasTestKeys() = %v, but embedded test keys = %v", EmbeddedHasTestKeys(), embeddedTest)
	}
}

// Every key of every vector file is listed in testKIDs, and testKIDs lists nothing else.
func TestTestKIDsCoverEveryVectorFileKey(t *testing.T) {
	all := map[string]string{}
	for file, doc := range vectorDocs(t) {
		for name, vk := range doc.Keys {
			all[vk.Kid] = file + "/" + name
			if !testKIDs[vk.Kid] {
				t.Errorf("vector key %s/%s (%s) is missing from testKIDs: a build embedding it would not report test_keys",
					file, name, vk.Kid[:16])
			}
		}
	}
	for kid := range testKIDs {
		if _, ok := all[kid]; !ok {
			t.Errorf("testKIDs lists %s which is not a key of any vector file", kid[:16])
		}
	}
}

// Regression for review B1: pasting the PATCH vector keys into the embedded key files must
// be seen as a build with test keys, in the key set, in command_status and in
// KeySetHasTestKeys (which cmd/enroll.go uses to warn).
func TestPatchVectorKeysPastedIntoTheKeyFilesAreTestKeys(t *testing.T) {
	patch, _, _ := loadPatchVectors(t)
	cmdPEM := append(append([]byte(nil), embeddedCommandPEM...), []byte(patch.Keys["command"].PubPEM)...)
	rootPEM := append(append([]byte(nil), embeddedRootsPEM...), []byte(patch.Keys["root"].PubPEM)...)
	for _, c := range []struct {
		name      string
		roots, cm []byte
	}{
		{"the patch command key", embeddedRootsPEM, cmdPEM},
		{"the patch root key", rootPEM, embeddedCommandPEM},
	} {
		ks, err := ParseKeySet(c.roots, c.cm)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !KeySetHasTestKeys(ks) {
			t.Errorf("%s: pasted into the embedded files, the key set is not reported as having test keys", c.name)
		}
		v := New(Options{AgentID: patch.Agent.AgentID, Mode: ModeRequired, Keys: ks, Store: &MemStore{}})
		if !v.Status("test").TestKeys {
			t.Errorf("%s: command_status test_keys is false for a build that embeds it", c.name)
		}
	}
}

func pemOf(t *testing.T, k *Key) []byte {
	t.Helper()
	der, err := x509MarshalPub(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func TestParseKeySet(t *testing.T) {
	a := newAuthority(t)
	root := a.keys.Get(a.rootKID)
	cmd := a.keys.Get(a.cmdKID)

	t.Run("several blocks and comments", func(t *testing.T) {
		data := append([]byte("# comment\n"), pemOf(t, root)...)
		data = append(data, pemOf(t, a.keys.Get(a.root2KID))...)
		ks, err := ParseKeySet(data, pemOf(t, cmd))
		if err != nil || len(ks.Roots()) != 2 || len(ks.CommandKeys()) != 1 {
			t.Fatalf("%v %+v", err, ks)
		}
	})
	t.Run("placeholder is no key", func(t *testing.T) {
		if _, err := ParseKeySet([]byte("# nothing here\n"), []byte("# nor here\n")); !errors.Is(err, ErrNoKeys) {
			t.Fatalf("got %v, want ErrNoKeys", err)
		}
	})
	t.Run("invalid block is an error, not skipped", func(t *testing.T) {
		bad := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("junk")})
		if _, err := ParseKeySet(append(pemOf(t, root), bad...), pemOf(t, cmd)); err == nil {
			t.Fatal("a half-valid key file must be loud")
		}
	})
	t.Run("wrong block type", func(t *testing.T) {
		bad := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")})
		if _, err := ParseKeySet(bad, pemOf(t, cmd)); err == nil {
			t.Fatal("only PUBLIC KEY blocks are accepted")
		}
	})
	t.Run("duplicate kid across files is an error", func(t *testing.T) {
		_, err := ParseKeySet(pemOf(t, root), bytes.Join([][]byte{pemOf(t, cmd), pemOf(t, root)}, nil))
		if err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Fatalf("a kid in both files would let one silently redefine the other's class: %v", err)
		}
	})
	t.Run("duplicate kid inside a file is an error", func(t *testing.T) {
		if _, err := ParseKeySet(append(pemOf(t, root), pemOf(t, root)...), nil); err == nil {
			t.Fatal("duplicate must fail")
		}
	})
}

func TestExtraKeysFilesMustBeRootOwnedAndPrivate(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create root-owned files")
	}
	a := newAuthority(t)
	dir := t.TempDir()
	cmdFile := dir + "/extra-command-keys.pub"
	_, devKey := genKey(t)
	devKey.Role = RoleCommand
	if err := os.WriteFile(cmdFile, pemOf(t, devKey), 0o600); err != nil {
		t.Fatal(err)
	}
	ks, err := a.keys.WithExtra("", cmdFile)
	if err != nil {
		t.Fatal(err)
	}
	if k := ks.Get(devKey.KID); k == nil || !k.Extra || k.Role != RoleCommand {
		t.Fatalf("the extra key was not added as a command key: %+v", k)
	}
	if a.keys.Has(devKey.KID) {
		t.Fatal("WithExtra must not modify the base set")
	}
	if err := os.Chmod(cmdFile, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := a.keys.WithExtra("", cmdFile); err == nil {
		t.Fatal("a key file anyone can write must be refused")
	}
	if ks, err := a.keys.WithExtra(dir+"/missing.pub", ""); err != nil || ks == nil {
		t.Fatalf("a missing optional file is not an error: %v", err)
	}
}

func TestStrictDecoders(t *testing.T) {
	for name, in := range map[string]string{
		"duplicate member": `{"a":1,"a":2}`,
		"nested duplicate": `{"a":{"b":1,"b":2}}`,
		"trailing data":    `{"a":1} {"b":2}`,
		"trailing garbage": `{"a":1}x`,
		"two values":       `{"a":1}{"a":1}`,
		"invalid utf8":     "{\"a\":\"\xff\"}",
		"not an object":    `[1]`,
		"null document":    `null`,
		"truncated":        `{"a":`,
	} {
		if _, err := parseObject([]byte(in)); err == nil {
			t.Errorf("%s: %q must be refused", name, in)
		}
	}
	if _, err := parseObject([]byte(`{"a":1,"b":[1,{"c":null}]}`)); err != nil {
		t.Errorf("a valid object with a null value deep inside is parseable (the getters refuse null): %v", err)
	}
	for _, in := range []string{"null", `"x"`, "-1", "1.5", "1e3", "01", "9007199254740992", "true"} {
		if _, ok := gInt([]byte(in)); ok {
			t.Errorf("gInt accepted %q", in)
		}
	}
	if n, ok := gInt([]byte("9007199254740991")); !ok || n != 1<<53-1 {
		t.Error("2^53-1 is the largest integer")
	}
	if _, ok := gStr([]byte("null")); ok {
		t.Error("null is not a string")
	}
	if _, err := b64uStrict("QUJD\nREVG"); err == nil {
		t.Error("a newline inside base64 must be refused (encoding/base64 would skip it)")
	}
	if _, err := b64uStrict("QUJD="); err == nil {
		t.Error("padding is not allowed")
	}
	if _, err := b64uStrict("QUJ+"); err == nil {
		t.Error("the standard alphabet is not allowed")
	}
}

func TestTrustUpdateWithOwnKeys(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	a := e.auth

	// A new command key needs BOTH roots (it widens power) ...
	newPK, newKey := genKey(t)
	der, _ := x509MarshalPub(newKey)
	add := []map[string]any{{"kid": newKey.KID, "role": "command", "pub": b64std(der), "nbf": 0, "naf": 0, "scope": []string{}}}
	if r := e.v.Process(a.trustFrame(t, 1, nil, add, a.root)); r.Accepted || r.Reason != InsufficientSignatures {
		t.Fatalf("one root must not add a command key: %v", r)
	}
	if r := e.v.Process(a.trustFrame(t, 1, nil, add, a.root, a.root2)); !r.Accepted || !r.Applied {
		t.Fatalf("two roots must: %v", r)
	}
	// ... after which the new key commands the agent.
	e.mustAccept(spec{kind: KindCaps, signer: newPK, kid: newKey.KID})
	e.mustAccept(spec{kind: KindExec, signer: newPK, kid: newKey.KID})

	// Revoking the compiled-in key takes ONE root and drops nothing else.
	rev := []string{a.cmdKID}
	if r := e.v.Process(a.trustFrame(t, 2, rev, add, a.root)); r.Accepted || r.Reason != InsufficientSignatures {
		// the add list repeats a non-restrictive key, which needs two signatures
		t.Fatalf("repeating a widening entry needs two roots: %v", r)
	}
	if r := e.v.Process(a.trustFrame(t, 2, rev, add, a.root, a.root2)); !r.Accepted {
		t.Fatalf("revocation with both roots: %v", r)
	}
	e.mustReject(spec{kind: KindExec}, KeyRevoked)
	e.mustAccept(spec{kind: KindExec, signer: newPK, kid: newKey.KID})

	// Replay and rollback of the trust state.
	if r := e.v.Process(a.trustFrame(t, 1, nil, nil, a.root)); r.Accepted || r.Reason != StaleEpoch {
		t.Fatalf("an old epoch must be refused: %v", r)
	}
	// The remaining state survives a restart.
	e.restart()
	e.mustReject(spec{kind: KindExec}, KeyRevoked)
	e.mustAccept(spec{kind: KindExec, signer: newPK, kid: newKey.KID})
}

func TestRevokingTheKeyThatSetTheStateDropsTheState(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.mustAccept(spec{kind: KindCaps})
	if !contains(e.v.EffectiveCaps(), "exec") {
		t.Fatal("setup: exec expected")
	}
	// Revoke the command key: a caps lease it set is no longer trusted, and a
	// poisoned hw it left behind goes with it. It is the ONLY command key, so two roots sign (SEC-93).
	if r := e.v.Process(e.auth.trustFrame(t, 1, []string{e.auth.cmdKID}, nil, e.auth.root, e.auth.root2)); !r.Accepted {
		t.Fatalf("revocation refused: %v", r)
	}
	if got := e.v.EffectiveCaps(); len(got) != 1 || got[0] != "monitor" {
		t.Fatalf("caps set by a revoked key must be dropped, got %v", got)
	}
	if _, has := e.v.st.HW[KindCaps]; has {
		t.Fatal("hw set by a revoked key must be dropped")
	}
}

func TestACommandKeyCannotSignTrustUpdateAndARootCannotSignCommands(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	a := e.auth
	// A root signing a command: the class decides the domain, so the signature is
	// checked in the trust domain, and the command body hashes differently there.
	e.mustReject(spec{kind: KindExec, signer: a.root, kid: a.rootKID}, BadSignature)

	// A command key signing a trust_update body in its own (command) domain.
	body := map[string]any{"v": 1, "kind": "trust_update", "kid": a.cmdKID, "epoch": 1, "iat": tT0, "why": "",
		"args": map[string]any{"revoke_kids": []string{}, "add_keys": []any{}}}
	payload, _ := json.Marshal(body)
	f, _ := json.Marshal(map[string]any{"type": "signed_command", "v": 1, "kid": a.cmdKID,
		"payload": base64.RawURLEncoding.EncodeToString(payload),
		"sig":     base64.RawURLEncoding.EncodeToString(signDER(t, a.cmd, DomCmd, payload))})
	if r := e.v.Process(f); r.Accepted || r.Reason != KindNotAllowedForKey {
		t.Fatalf("a command key must not be able to change trust: %v", r)
	}
}
