package fleetsig

import "testing"

// SEC-89 N3: the issue time of a trust_update is held against the authenticated clock.
func TestATrustUpdateSignedInTheFutureIsRefusedWhateverItDoes(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	a := e.auth
	now := e.now.Load()

	// the only use of the iat that matters: a JIT quarantine key one root may add lives until iat + 1 h, so a far-future iat would
	// have made it last for as long as the signer liked
	priv, key := genKey(t)
	_ = priv
	der, _ := x509MarshalPub(key)
	far := now + 10*86400
	jit := []map[string]any{{"kid": key.KID, "role": "command", "pub": b64std(der), "nbf": 0, "naf": far + 3600, "scope": []string{KindQuarantine, KindQuarantineRelease}}}
	if r := e.v.Process(a.trustFrameAt(t, far, 1, nil, jit, a.root)); r.Accepted || r.Reason != NotYetValid {
		t.Fatalf("a JIT key anchored on a future iat: %v, want not_yet_valid", r)
	}
	// even a harmless revocation signed in the future is refused
	if r := e.v.Process(a.trustFrameAt(t, far, 1, []string{a.cmdKID}, nil, a.root)); r.Accepted || r.Reason != NotYetValid {
		t.Fatalf("a revocation with a future iat: %v", r)
	}
	// a little ahead is within the clock tolerance, like the iat of a command
	if r := e.v.Process(a.trustFrameAt(t, now+skewFuture, 1, nil, nil, a.root)); !r.Accepted {
		t.Fatalf("iat within the tolerance: %v", r)
	}
	// an update signed long ago still applies (an agent may have been offline)
	if r := e.v.Process(a.trustFrameAt(t, now-30*86400, 2, nil, nil, a.root)); !r.Accepted {
		t.Fatalf("an old update: %v", r)
	}
	// and the JIT key with an honest iat is still accepted with one root
	honest := []map[string]any{{"kid": key.KID, "role": "command", "pub": b64std(der), "nbf": 0, "naf": now + 1800, "scope": []string{KindQuarantine}}}
	if r := e.v.Process(a.trustFrameAt(t, now, 3, nil, honest, a.root)); !r.Accepted {
		t.Fatalf("a JIT key with an honest iat: %v", r)
	}
}
