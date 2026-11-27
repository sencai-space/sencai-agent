package fleetsig

import "testing"

// SEC-83: a command key that trust_update adds with a scope naming the fix kinds becomes the only key that signs them; the
// unscoped compiled-in key keeps every other kind. Nothing changes until such a key is added.

func TestFixKindsAreSignedByTheDedicatedKeyOnceOneIsTrusted(t *testing.T) {
	fix := []string{KindPatchPreview, KindPatchApply, KindGateCheck}
	e := newTestEnv(t, ModeRequired)

	// Before: the compiled-in key signs the fix kinds, as it always did.
	for _, k := range fix {
		e.mustAccept(spec{kind: k})
	}

	priv, key := genKey(t)
	der, _ := x509MarshalPub(key)
	add := []map[string]any{{"kid": key.KID, "role": "command", "pub": b64std(der), "nbf": 0, "naf": 0, "scope": fix}}
	if r := e.v.Process(e.auth.trustFrame(t, 1, nil, add, e.auth.root)); r.Accepted || r.Reason != InsufficientSignatures {
		t.Fatalf("one root must not add the dedicated key (it widens power): %v", r)
	}
	if r := e.v.Process(e.auth.trustFrame(t, 1, nil, add, e.auth.root, e.auth.root2)); !r.Accepted || !r.Applied {
		t.Fatalf("two roots add it: %v", r)
	}

	// After: the compiled-in key no longer signs the three kinds ...
	for _, k := range fix {
		e.mustReject(spec{kind: k}, ScopeViolation)
		// ... the dedicated key does.
		e.mustAccept(spec{kind: k, signer: priv, kid: key.KID})
	}
	// The dedicated key signs nothing else (its scope), and the general key keeps everything else.
	e.mustReject(spec{kind: KindExec, signer: priv, kid: key.KID}, ScopeViolation)
	e.mustAccept(spec{kind: KindExec})
	e.mustAccept(spec{kind: KindScan})
}

func TestADedicatedKeyForOneKindLeavesTheOtherFixKindsAlone(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	priv, key := genKey(t)
	der, _ := x509MarshalPub(key)
	add := []map[string]any{{"kid": key.KID, "role": "command", "pub": b64std(der), "nbf": 0, "naf": 0, "scope": []string{KindGateCheck}}}
	if r := e.v.Process(e.auth.trustFrame(t, 1, nil, add, e.auth.root, e.auth.root2)); !r.Accepted {
		t.Fatalf("%v", r)
	}
	e.mustReject(spec{kind: KindGateCheck}, ScopeViolation)
	e.mustAccept(spec{kind: KindGateCheck, signer: priv, kid: key.KID})
	e.mustAccept(spec{kind: KindPatchPreview}) // no dedicated key names it
	e.mustAccept(spec{kind: KindPatchApply})
}

func TestRevokingTheDedicatedKeyGivesTheKindsBackToTheGeneralKey(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	fix := []string{KindPatchPreview, KindPatchApply, KindGateCheck}
	priv, key := genKey(t)
	der, _ := x509MarshalPub(key)
	add := []map[string]any{{"kid": key.KID, "role": "command", "pub": b64std(der), "nbf": 0, "naf": 0, "scope": fix}}
	if r := e.v.Process(e.auth.trustFrame(t, 1, nil, add, e.auth.root, e.auth.root2)); !r.Accepted {
		t.Fatalf("%v", r)
	}
	e.mustReject(spec{kind: KindPatchApply}, ScopeViolation)

	// Revoking it is the restrictive direction (one root) and ends the exclusivity: the key is gone, so is the rule.
	if r := e.v.Process(e.auth.trustFrame(t, 2, []string{key.KID}, nil, e.auth.root)); !r.Accepted {
		t.Fatalf("revocation: %v", r)
	}
	e.mustReject(spec{kind: KindPatchApply, signer: priv, kid: key.KID}, KeyRevoked)
	e.mustAccept(spec{kind: KindPatchApply})
}

func TestADedicatedKeyNotYetValidOrExpiredDoesNotTakeTheKindsOver(t *testing.T) {
	fix := []string{KindPatchApply}
	for name, c := range map[string]struct{ nbf, naf int64 }{
		"not yet valid": {nbf: tT0 + 100000},
		"expired":       {nbf: 0, naf: tT0 - 100000},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t, ModeRequired)
			priv, key := genKey(t)
			_ = priv
			der, _ := x509MarshalPub(key)
			add := []map[string]any{{"kid": key.KID, "role": "command", "pub": b64std(der), "nbf": c.nbf, "naf": c.naf, "scope": fix}}
			if r := e.v.Process(e.auth.trustFrame(t, 1, nil, add, e.auth.root, e.auth.root2)); !r.Accepted {
				t.Fatalf("%v", r)
			}
			e.mustAccept(spec{kind: KindPatchApply})
		})
	}
}

func TestTheDedicatedRuleSurvivesARestart(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	fix := []string{KindPatchPreview, KindPatchApply, KindGateCheck}
	_, key := genKey(t)
	der, _ := x509MarshalPub(key)
	add := []map[string]any{{"kid": key.KID, "role": "command", "pub": b64std(der), "nbf": 0, "naf": 0, "scope": fix}}
	if r := e.v.Process(e.auth.trustFrame(t, 1, nil, add, e.auth.root, e.auth.root2)); !r.Accepted {
		t.Fatalf("%v", r)
	}
	e.restart()
	e.mustReject(spec{kind: KindGateCheck}, ScopeViolation)
}
