package fleetsig

import (
	"sort"
	"time"
)

// ProtoVersion is the command signing protocol this build speaks. The backend
// reads it from command_status to decide whether it may send an envelope.
//
// Levels are cumulative and monotone: level N verifies every kind introduced at levels <= N
// and none above. 1 = the kinds of fleet-vectors-v1.json. 2 = also the "scan" kind (VM-204);
// the backend sends a scan command only to an agent that reports 2 or more. 3 = also the
// patch v2 kinds patch_preview, patch_apply and gate_check (VM-A02, fleet-vectors-patch-v1.json);
// the backend sends them only to an agent that reports 3 or more, an older agent would
// reject them as bad_payload. 4 = also the root-signed gateway_ca frame (VULN-61); the gateway sends it
// only to an agent that reports 4 or more.
//
// Level 5 (OPS-125, the interactive shell kinds shell_open and shell_close, fleet-vectors-shell-v1.json)
// is NOT reported yet. Since F0 the verifier already knows the two kinds so that the golden vectors can be
// replayed, but nothing dispatches them and the capability "shell" does not exist: the build keeps
// reporting 4, so no backend sends one, and a stray one is consumed and logged as "no handler". The level
// is raised to 5 by the change that adds the handler (F2), together with the doc comment above.
const ProtoVersion = 4

// StatusFrameType is the type of the agent-to-gateway report.
const StatusFrameType = "command_status"

// Status is the (unsigned, informational) command_status frame. The backend
// treats it as a hint, never as proof: whoever controls the gateway can drop or
// forge it. Nothing in here is ever copied into a signed value.
type Status struct {
	Type          string            `json:"type"`
	V             int               `json:"v"`
	Proto         int               `json:"proto"`
	AgentVersion  string            `json:"agent_version"`
	Mode          string            `json:"mode"`
	Ratchet       bool              `json:"ratchet"`
	TrustEpoch    int64             `json:"trust_epoch"`
	CAEpoch       int64             `json:"ca_epoch"`
	CAFps         []string          `json:"ca_fps"`
	Kids          []string          `json:"kids"`
	CapsVer       int64             `json:"caps_ver"`
	CapsExp       int64             `json:"caps_exp"`
	Fence         int64             `json:"fence"`
	ExtraKeys     bool              `json:"extra_keys"`
	TestKeys      bool              `json:"test_keys"`
	StateReset    bool              `json:"state_reset"`
	StateDegraded bool              `json:"state_degraded"`
	Resync        bool              `json:"resync"`
	Rej           map[Reason]uint64 `json:"rej"`
	LastRej       []RejRecord       `json:"last_rej"`
}

// Status snapshots the report. agentVersion is the running binary's version.
func (v *Verifier) Status(agentVersion string) Status {
	v.mu.Lock()
	defer v.mu.Unlock()
	st := Status{
		Type: StatusFrameType, V: 1, Proto: ProtoVersion, AgentVersion: agentVersion, Mode: v.mode,
		Ratchet: v.latched, TrustEpoch: v.st.Trust.Epoch, CAEpoch: v.st.GatewayCA.Epoch, CAFps: v.gatewayCAFingerprints(), Fence: v.st.Fence,
		StateReset: v.stateReset, StateDegraded: v.degraded,
		Rej: map[Reason]uint64{}, LastRej: append([]RejRecord(nil), v.lastRej...),
		CapsVer: v.st.HW[KindCaps],
	}
	if v.st.Caps != nil {
		st.CapsExp = v.st.Caps.Exp
	}
	for r, n := range v.rej {
		st.Rej[r] = n
	}
	for _, k := range v.keys.keys {
		if k.Extra {
			st.ExtraKeys = true
		}
	}
	st.TestKeys = v.keys.hasTestKey()
	// kids: first 16 hex characters of every trusted command-class key id (at most 8).
	var kids []string
	for _, k := range v.keys.CommandKeys() {
		if !v.revoked(k.KID) {
			kids = append(kids, k.KID[:16])
		}
	}
	for _, e := range v.st.Trust.Extra {
		if e.Role == string(RoleCommand) && !v.revoked(e.Kid) && len(e.Kid) >= 16 {
			kids = append(kids, e.Kid[:16])
		}
	}
	sort.Strings(kids)
	if len(kids) > 8 {
		kids = kids[:8]
	}
	st.Kids = kids
	st.Resync = !v.healthyLocked()
	return st
}

// healthyLocked: false while the agent needs a fresh trust, caps or probes frame:
// one of them was refused in the last hour, the capability lease ran out, or the
// state was reset or is degraded.
func (v *Verifier) healthyLocked() bool {
	if v.stateReset || v.degraded {
		return false
	}
	if !v.lastStateRej.IsZero() && v.now().Sub(v.lastStateRej) < time.Hour {
		return false
	}
	if v.enforceLocked() {
		c := v.st.Caps
		if c == nil || v.nowEff() > c.Exp+skewPast {
			return false
		}
	}
	return true
}

// Healthy reports whether command_status should be sent every minute (false) or
// only every ten minutes (true).
func (v *Verifier) Healthy() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.healthyLocked()
}

// Degraded reports whether the state could not be persisted.
func (v *Verifier) Degraded() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.degraded
}

// hasTestKey reports whether a compiled-in key is one of the published test keys
// (whose private halves nobody holds). A production release must not carry any.
func (ks *KeySet) hasTestKey() bool {
	for kid := range ks.keys {
		if testKIDs[kid] {
			return true
		}
	}
	return false
}

// testKIDs are the test keys of EVERY golden vector file: testdata/fleet-vectors-v1.json
// (private halves discarded) and testdata/fleet-vectors-patch-v1.json (private halves derived
// from a published seed, so anyone can sign with them: the worse case). keys_test.go
// iterates all vector files and fails when a key of one is missing here.
var testKIDs = map[string]bool{
	"c5539e2ade8c5a52a0efb272ef101bdd6636a1553652c5accdbc99de4ba6f817": true, // command
	"9ea0420d16a813670d0841a5fdcfff385eb54abe18ac2c4c0d9180aa67dfe156": true, // root
	"b8d5fcd32057d9d7e4c77488433232001493690bbbc9e418f133bb0460c99edc": true, // other
	"8d93f5b87ae05ffd01406a12abeeea422dead40d1a527002c841814b9f1caa31": true, // jit
	"63b7790425a4b3e7df020d1d73324e4ee2ca759d01afe1586e73e89ea680d484": true, // old
	"247198c1fa0e3892b5cfe91e486db3d91d7fcd14c142828d1d74dd26bb4a3ba5": true, // root2
	"d1e78e6307ac52f087b4cdc8a71641eb042351c27c96bf7b4afcd6e5fb8893f9": true, // cmd2
	"d538d82b2c5a86bb832803f7a0fc4dc75bd9aefe4709b6fc184cb6c0ec5c6284": true, // rootB

	// fleet-vectors-patch-v1.json (VM-A02): seed-derived, the private halves are public
	"3ed388907ff9cb8a2bb75956da3cc17672e838aa83c7e0728613cdcddd536700": true, // patch command
	"e5594c707ed72429a08fb1bf6b25f1a15cd1fe92e7fb703dbcf64eeb138b0434": true, // patch root
}

// EmbeddedHasTestKeys reports whether this build carries test keys.
func EmbeddedHasTestKeys() bool {
	ks, err := EmbeddedKeySet()
	return err == nil && ks.hasTestKey()
}

// KeySetHasTestKeys reports whether a key set contains a published test key.
func KeySetHasTestKeys(ks *KeySet) bool { return ks != nil && ks.hasTestKey() }
