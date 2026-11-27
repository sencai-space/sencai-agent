package fleetsig

import (
	"crypto/ecdsa"
	"testing"
)

// SEC-93 (owner decision 2026-11-27): the last general command key cannot be revoked by one root signature. The test authority has
// two roots and one compiled-in command key; the extra keys below are added with two signatures first.

func addGeneralKey(t *testing.T, e *testEnv, epoch int64) (kid string) {
	t.Helper()
	_, key := genKey(t)
	der, _ := x509MarshalPub(key)
	add := []map[string]any{{"kid": key.KID, "role": "command", "pub": b64std(der), "nbf": 0, "naf": 0, "scope": []string{}}}
	if r := e.v.Process(e.auth.trustFrame(t, epoch, nil, add, e.auth.root, e.auth.root2)); !r.Accepted {
		t.Fatalf("setup: an unscoped command key with two roots: %v", r)
	}
	return key.KID
}

func TestOneRootCannotRevokeTheLastCommandKey(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	a := e.auth
	if r := e.v.Process(a.trustFrame(t, 1, []string{a.cmdKID}, nil, a.root)); r.Accepted || r.Reason != InsufficientSignatures {
		t.Fatalf("one root revoking the only command key: %v, want insufficient_signatures", r)
	}
	// nothing changed: the key still signs
	e.mustAccept(spec{kind: KindExec})
	// the other root alone is no better
	if r := e.v.Process(a.trustFrame(t, 1, []string{a.cmdKID}, nil, a.root2)); r.Accepted || r.Reason != InsufficientSignatures {
		t.Fatalf("the other root alone: %v", r)
	}
	// two different roots can
	if r := e.v.Process(a.trustFrame(t, 1, []string{a.cmdKID}, nil, a.root, a.root2)); !r.Accepted {
		t.Fatalf("two roots revoking the last command key: %v", r)
	}
	e.mustReject(spec{kind: KindExec}, KeyRevoked)
}

// twoCommandKeyEnv is an agent with two compiled-in command keys (the real agents have two: the current one and `old`, vector V33).
func twoCommandKeyEnv(t *testing.T) (*testEnv, *ecdsa.PrivateKey, string) {
	t.Helper()
	e := newTestEnv(t, ModeRequired)
	pk2, k2 := genKey(t)
	var keys []*Key
	for _, k := range e.auth.keys.CommandKeys() {
		keys = append(keys, k)
	}
	keys = append(keys, e.auth.keys.Roots()...)
	keys = append(keys, &Key{KID: k2.KID, Pub: k2.Pub, Role: RoleCommand})
	ks, err := NewKeySetFromKeys(keys...)
	if err != nil {
		t.Fatal(err)
	}
	e.opts.Keys = ks
	e.v = New(e.opts)
	return e, pk2, k2.KID
}

func TestOneRootCanRevokeACommandKeyWhileAnotherRemains(t *testing.T) {
	e, pk2, kid2 := twoCommandKeyEnv(t)
	a := e.auth
	// the stolen key is answered by one signature: the other compiled-in key keeps the fleet manageable (this is vector V33)
	if r := e.v.Process(a.trustFrame(t, 1, []string{a.cmdKID}, nil, a.root)); !r.Accepted {
		t.Fatalf("one root revoking one of two command keys: %v", r)
	}
	e.mustReject(spec{kind: KindExec}, KeyRevoked)
	e.mustAccept(spec{kind: KindExec, signer: pk2, kid: kid2})
	// and now the other one is the last: one root cannot take it away
	if r := e.v.Process(a.trustFrame(t, 2, []string{kid2}, nil, a.root)); r.Accepted || r.Reason != InsufficientSignatures {
		t.Fatalf("one root revoking the now last command key: %v", r)
	}
	if r := e.v.Process(a.trustFrame(t, 2, []string{kid2}, nil, a.root, a.root2)); !r.Accepted {
		t.Fatalf("two roots: %v", r)
	}
}

// The added keys of an update REPLACE the earlier added set, so an update that does not list an added general key drops it. When that
// leaves no general key, it is the same loss as revoking the last one and takes two roots too.
func TestDroppingTheLastAddedCommandKeyByOmissionTakesTwoRoots(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	a := e.auth
	addGeneralKey(t, e, 1)
	if r := e.v.Process(a.trustFrame(t, 2, []string{a.cmdKID}, nil, a.root)); r.Accepted || r.Reason != InsufficientSignatures {
		t.Fatalf("revoking the compiled-in key and omitting the added one with one root: %v", r)
	}
}

func TestRevokingTheOnlyCommandKeyAndAddingItsSuccessorTakesTwoRootsAsBefore(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	a := e.auth
	pk, key := genKey(t)
	der, _ := x509MarshalPub(key)
	add := []map[string]any{{"kid": key.KID, "role": "command", "pub": b64std(der), "nbf": 0, "naf": 0, "scope": []string{}}}
	// the swap (a stolen only key): adding an unscoped command key was never restrictive, so it takes two roots whatever else it does
	if r := e.v.Process(a.trustFrame(t, 1, []string{a.cmdKID}, add, a.root)); r.Accepted || r.Reason != InsufficientSignatures {
		t.Fatalf("a swap with one root: %v", r)
	}
	if r := e.v.Process(a.trustFrame(t, 1, []string{a.cmdKID}, add, a.root, a.root2)); !r.Accepted {
		t.Fatalf("a swap with two roots: %v", r)
	}
	e.mustReject(spec{kind: KindExec}, KeyRevoked)
	e.mustAccept(spec{kind: KindExec, signer: pk, kid: key.KID})
}

func TestAScopedKeyDoesNotCountAsACommandKeyForTheRule(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	a := e.auth
	// a short JIT quarantine key (one root may add it) is not a general command key: revoking the only general key still takes two roots
	_, key := genKey(t)
	der, _ := x509MarshalPub(key)
	jit := []map[string]any{{"kid": key.KID, "role": "command", "pub": b64std(der), "nbf": 0, "naf": tT0 + 1800, "scope": []string{KindQuarantine}}}
	if r := e.v.Process(a.trustFrame(t, 1, nil, jit, a.root)); !r.Accepted {
		t.Fatalf("setup: a JIT key with one root: %v", r)
	}
	if r := e.v.Process(a.trustFrame(t, 2, []string{a.cmdKID}, jit, a.root)); r.Accepted || r.Reason != InsufficientSignatures {
		t.Fatalf("revoking the only general key with a JIT key present: %v", r)
	}
}

func TestAnAgentWithNoCommandKeyLeftIsNotHeldBackByTheRule(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	a := e.auth
	if r := e.v.Process(a.trustFrame(t, 1, []string{a.cmdKID}, nil, a.root, a.root2)); !r.Accepted {
		t.Fatalf("setup: %v", r)
	}
	// nothing general is left to lose: a restrictive no-op revocation of the same key stays a one-root change
	if r := e.v.Process(a.trustFrame(t, 2, []string{a.cmdKID}, nil, a.root)); !r.Accepted {
		t.Fatalf("a repeated revocation with one root: %v", r)
	}
}
