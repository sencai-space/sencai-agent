package fleetsig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
)

func sameSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// rootsOf is the set of root key ids (compiled in plus added) that are not revoked.
func (v *Verifier) rootsOf(extra []ExtraKey, revoked []string) map[string]bool {
	m := map[string]bool{}
	for _, k := range v.keys.Roots() {
		if !contains(revoked, k.KID) {
			m[k.KID] = true
		}
	}
	for _, e := range extra {
		if e.Role == string(RoleRoot) && !contains(revoked, e.Kid) {
			m[e.Kid] = true
		}
	}
	return m
}

// generalCommandKeys counts the command keys that can sign the general kinds (exec, runbook, patch, ...): the compiled-in command
// keys and the added unscoped ones, none of them revoked. A scoped key (the short JIT quarantine key, a dedicated key of the fix
// kinds) is not one of them: it signs only the kinds its scope names.
func (v *Verifier) generalCommandKeys(extra []ExtraKey, revoked []string) int {
	n := 0
	for _, k := range v.keys.CommandKeys() {
		if !contains(revoked, k.KID) {
			n++
		}
	}
	for _, e := range extra {
		if e.Role == string(RoleCommand) && len(e.Scope) == 0 && !contains(revoked, e.Kid) {
			n++
		}
	}
	return n
}

// processTrust applies a verified trust_update body. The signature(s) have been
// verified by the caller; nsig is the number of distinct root signatures.
func (v *Verifier) processTrust(a *attempt, pm map[string]json.RawMessage, payload []byte, kid string, k *Key, nsig int, nowEff int64) Result {
	if k.Role != RoleRoot {
		return v.reject(a, KindNotAllowedForKey)
	}
	if !exactKeys(pm, []string{"v", "kind", "kid", "epoch", "iat", "why", "args"}) {
		return v.reject(a, BadPayload)
	}
	pkid, c1 := gStr(pm["kid"])
	epoch, c2 := gInt(pm["epoch"])
	tiat, c3 := gInt(pm["iat"])
	why, c4 := gStr(pm["why"])
	if !c1 || !c2 || !c3 || !c4 || pkid != kid || epoch < 1 || len(why) > 256 || !noCtl(why) {
		return v.reject(a, BadPayload)
	}
	// SEC-89 N3: the issue time of the update is checked against the authenticated clock like the iat of a command. It is the
	// anchor of the life of a short JIT key (naf <= iat + 1 h) that one root may add, so an iat far in the future made such a
	// key last for as long as the signer liked. An update signed long ago is fine (an agent may have been offline); one signed in
	// the future is not.
	if tiat > nowEff+skewFuture {
		a.skew = tiat - nowEff
		return v.reject(a, NotYetValid)
	}
	am, err := parseObject(pm["args"])
	if err != nil || !exactKeys(am, []string{"revoke_kids", "add_keys"}) {
		return v.reject(a, BadPayload)
	}
	revoke, d1 := gStrArray(am["revoke_kids"])
	if !d1 || len(revoke) > 64 {
		return v.reject(a, BadPayload)
	}
	for _, r := range revoke {
		if !reHex64.MatchString(r) {
			return v.reject(a, BadPayload)
		}
	}
	var addRaw []json.RawMessage
	if len(am["add_keys"]) == 0 || am["add_keys"][0] != '[' || json.Unmarshal(am["add_keys"], &addRaw) != nil || len(addRaw) > 16 {
		return v.reject(a, BadPayload)
	}
	var adds []ExtraKey
	seenAdd := map[string]bool{}
	for _, ar := range addRaw {
		em, err := parseObject(ar)
		if err != nil || !exactKeys(em, []string{"kid", "role", "pub", "nbf", "naf", "scope"}) {
			return v.reject(a, BadPayload)
		}
		ak, e1 := gStr(em["kid"])
		role, e2 := gStr(em["role"])
		pub, e3 := gStr(em["pub"])
		nbf, e4 := gInt(em["nbf"])
		naf, e5 := gInt(em["naf"])
		scope, e6 := gStrArray(em["scope"])
		if !e1 || !e2 || !e3 || !e4 || !e5 || !e6 || (role != string(RoleCommand) && role != string(RoleRoot)) || seenAdd[ak] {
			return v.reject(a, BadPayload)
		}
		seenAdd[ak] = true
		if _, got, err := decodeExtra(pub); err != nil || got != ak {
			return v.reject(a, BadPayload)
		}
		if role == string(RoleRoot) && len(scope) > 0 {
			return v.reject(a, BadPayload)
		}
		if v.keys.Has(ak) {
			// A compiled-in key may not be added again: a collision of classes would let
			// a later entry quietly redefine what an earlier key may do.
			return v.reject(a, BadPayload)
		}
		if role == string(RoleRoot) && naf != 0 {
			return v.reject(a, BadPayload) // a root has no end of validity
		}
		if role == string(RoleCommand) && naf != 0 && len(scope) == 0 {
			return v.reject(a, BadPayload) // a time-limited command key must have a scope
		}
		for _, s := range scope {
			if !commandKinds[s] {
				return v.reject(a, BadPayload)
			}
		}
		adds = append(adds, ExtraKey{Kid: ak, Role: role, Pub: pub, Nbf: nbf, Naf: naf, Scope: scope})
	}
	h := sha256.Sum256(payload)
	hh := hex.EncodeToString(h[:])
	st := v.st
	if epoch < st.Trust.Epoch {
		return v.reject(a, StaleEpoch)
	}
	if epoch == st.Trust.Epoch {
		if st.Trust.Hash == hh {
			return Result{Accepted: true, Trust: true, Applied: false, Kind: KindTrustUpdate, KID: kid}
		}
		return v.reject(a, StaleEpoch)
	}
	// Cumulative: revocations only grow; the added keys replace the previous added set.
	newRevoked := append([]string{}, st.Trust.Revoked...)
	for _, r := range revoke {
		if !contains(newRevoked, r) {
			newRevoked = append(newRevoked, r)
		}
	}
	sort.Strings(newRevoked)

	// How many root signatures are needed. A change that widens power (any change of
	// the root set, and EVERY entry in add_keys that is not a short JIT quarantine key)
	// needs min(2, n) different roots; a purely restrictive one (revocations, JIT
	// quarantine with naf <= iat + 1 h) needs one.
	oldRoots := v.rootsOf(st.Trust.Extra, st.Trust.Revoked)
	newRoots := v.rootsOf(adds, newRevoked)
	restrictive := sameSet(oldRoots, newRoots)
	for _, ad := range adds {
		onlyQ := len(ad.Scope) > 0
		for _, sc := range ad.Scope {
			if sc != KindQuarantine && sc != KindQuarantineRelease {
				onlyQ = false
			}
		}
		if !(ad.Role == string(RoleCommand) && onlyQ && ad.Naf > 0 && ad.Naf <= tiat+jitMaxLife) {
			restrictive = false
		}
	}
	// SEC-93 (owner decision 2026-11-27, replaces the SEC-89 N3 decision "one root may revoke the last command key"): an update that
	// leaves the agent with NO general command key where it had one is not restrictive, whoever it names. One root signature would
	// let a single compromised root take every command away from the agents that trust it; it now takes min(2, n) different roots,
	// like any change that widens power. A stolen command key is still answered by one signature while another command key remains
	// (V33: revoking `old`), and a stolen ONLY key by a two-root update that adds its successor (that update is not restrictive
	// either way, and the revocation rides with it). The roots stay out of reach of the revocation.
	if restrictive && v.generalCommandKeys(st.Trust.Extra, st.Trust.Revoked) > 0 && v.generalCommandKeys(adds, newRevoked) == 0 {
		restrictive = false
	}
	nBefore := 0
	for kidR := range oldRoots {
		if v.keys.Has(kidR) {
			nBefore++
			continue
		}
		for _, x := range st.Trust.Extra {
			if x.Kid == kidR && nowEff+skewPast >= x.Nbf && (x.Naf == 0 || nowEff <= x.Naf+skewPast) {
				nBefore++
			}
		}
	}
	required := 1
	if !restrictive {
		required = 2
		if nBefore < 2 {
			required = 1
		}
	}
	if nsig < required {
		return v.reject(a, InsufficientSignatures)
	}
	// At least one root that is valid RIGHT NOW must remain, or the agent could never
	// be managed again.
	rootLeft := false
	for _, e := range v.keys.Roots() {
		if !contains(newRevoked, e.KID) {
			rootLeft = true
		}
	}
	for _, ad := range adds {
		if ad.Role == string(RoleRoot) && !contains(newRevoked, ad.Kid) && nowEff+skewPast >= ad.Nbf {
			rootLeft = true
		}
	}
	if !rootLeft {
		return v.reject(a, WouldOrphanRoots)
	}

	ns := st.clone()
	ns.Trust = Trust{Epoch: epoch, Hash: hh, Revoked: newRevoked, Extra: adds}
	// State accepted under a key that is revoked from now on is dropped: no stale hw
	// or lease survives the loss of trust in the key that set it.
	for _, kind := range []string{KindCaps, KindProbes} {
		if hk, ok := ns.HWKid[kind]; ok && contains(newRevoked, hk) {
			delete(ns.HW, kind)
			delete(ns.Hash, kind)
			delete(ns.HWKid, kind)
			if kind == KindCaps {
				ns.Caps = nil
			} else {
				ns.Probes = nil
			}
		}
	}
	// A trust_update never creates or removes the latch.
	if err := v.store.Save(ns); err != nil {
		v.logf("ERROR fleetsig: cannot persist the trust state: %v", err)
		return v.reject(a, StateUnavailable)
	}
	v.degraded = false
	v.st = ns
	return Result{Accepted: true, Trust: true, Applied: true, Kind: KindTrustUpdate, KID: kid}
}
