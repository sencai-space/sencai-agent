package fleetsig

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// By identifies who ordered a command; it is part of the signed body and is
// only informational for the agent (log, audit).
type By struct {
	Act string
	Sub string
	Req string
}

// Command is a verified envelope. Args holds the exact signed bytes of the args
// object: decode it with the kind's own struct, never trust anything else.
type Command struct {
	Kind string
	KID  string
	AID  string
	OID  string
	CID  string
	JTI  string
	IAT  int64
	EXP  int64
	Ver  int64
	By   By
	Why  string
	Args json.RawMessage
}

// Result is the outcome of Process.
type Result struct {
	// Accepted is true when the envelope is valid AND its decision has been
	// written to disk (or the degraded rules allow running without it).
	Accepted bool
	// Reason is set when Accepted is false.
	Reason Reason
	// Applied is false for an accepted renewal of an already applied state and for
	// an idempotent trust_update: nothing new to apply.
	Applied bool
	// Trust is true for an accepted trust_update (Cmd is nil).
	Trust bool
	// GatewayCA is set for an accepted gateway_ca frame (Cmd is nil): the caller makes ca.pem hold exactly its set.
	GatewayCA *GatewayCAResult
	// Cmd is the verified command (not for trust_update).
	Cmd *Command
	// Kind and KID are for logging only; Kind is set only once the signature verified.
	Kind string
	KID  string
}

// RejRecord is one entry of the last_rej list in command_status.
type RejRecord struct {
	Reason Reason `json:"reason"`
	Kind   string `json:"kind"`
	CID    string `json:"cid"`
	JTI    string `json:"jti"`
	SkewS  int64  `json:"skew_s"`
}

// Options configures a Verifier.
type Options struct {
	AgentID string
	// Mode is the raw config value (command_signing).
	Mode  string
	Keys  *KeySet
	Store Store
	Now   Clock
	// AutoSunsetUnix is the compiled-in end of the auto mode; 0 = none.
	AutoSunsetUnix int64
	// KindGate, if set, is asked right before a decision is committed for exec,
	// runbook, patches, scan, patch_apply, gate_check, secret_delivery, secret_material and update. A non-empty
	// reason refuses the envelope (agent_updating during an update drain).
	KindGate func(kind string) Reason
	// RunningVersion and VersionCmp confirm the running version: once this build
	// has verified a signed envelope, min_version in the state is raised to it
	// (anti-downgrade). Both may be nil.
	RunningVersion string
	VersionCmp     func(a, b string) (int, bool)
	// Profile selects the command kinds this verifier accepts: ProfileHost (default) every host
	// kind, ProfileK8s only the k8s traffic kinds. The two sets never overlap.
	Profile string
	// CurrentGatewayCAs returns the SHA-256 fingerprints (hex) of the CA certificates the agent trusts for the gateway now, i.e. what ca.pem
	// holds. gateway_ca needs it to tell a widening set from a narrowing one and to keep the agent connected. nil = none known.
	CurrentGatewayCAs func() []string
	// Logf receives diagnostics; it never gets a value taken from an envelope
	// unquoted. nil = silent.
	Logf func(format string, args ...any)
}

// Verifier decides on envelopes. All methods are safe for concurrent use; one
// mutex covers verification, commit and the file write, so two read loops (a
// reconnect) can never both accept the same envelope.
type Verifier struct {
	mu sync.Mutex

	agentID string
	mode    string
	modeOK  bool
	keys    *KeySet
	store   Store
	now     Clock
	sunset  int64
	gate    func(kind string) Reason
	version string
	vcmp    func(a, b string) (int, bool)
	logf    func(format string, args ...any)
	profile string
	curCAs  func() []string

	st         *State
	latched    bool
	degraded   bool
	stateReset bool

	rej            map[Reason]uint64
	lastRej        []RejRecord
	legacyAccepted uint64
	unknownType    uint64
	lastStateRej   time.Time
}

// New builds a verifier and loads its state. It never fails: a state that cannot
// be loaded or written leaves the verifier running in the fail-closed (degraded)
// mode described in the package documentation.
func New(o Options) *Verifier {
	v := &Verifier{
		agentID: o.AgentID, keys: o.Keys, store: o.Store, now: o.Now, sunset: o.AutoSunsetUnix,
		gate: o.KindGate, profile: o.Profile, curCAs: o.CurrentGatewayCAs, version: o.RunningVersion, vcmp: o.VersionCmp, logf: o.Logf,
		rej: map[Reason]uint64{},
	}
	if v.now == nil {
		v.now = time.Now
	}
	if v.logf == nil {
		v.logf = func(string, ...any) {}
	}
	v.mode, v.modeOK = NormaliseMode(o.Mode)
	if !v.modeOK {
		v.logf("ERROR fleetsig: unrecognised command_signing value, behaving as %q", ModeRequired)
	}

	// The latch: any error other than "does not exist" means locked.
	locked, lerr := v.store.LockExists()
	v.latched = locked || lerr != nil
	if lerr != nil {
		v.logf("ERROR fleetsig: cannot read the command signing lock, treating it as set: %v", lerr)
	}

	now := v.now().Unix()
	st, info, err := v.store.Load()
	needSave := false
	switch {
	case err != nil:
		v.logf("ERROR fleetsig: the command state is unusable, running degraded: %v", err)
		st = newState(o.AgentID)
		st.Fence = now + skewFuture
		v.stateReset, v.degraded = true, true
	case st == nil || info.Reset || (!info.Existed && v.latched):
		// First start (no file, no latch) has nothing to protect. Lost or damaged
		// state, or a missing file next to a latch, may have lost the seen set.
		st = newState(o.AgentID)
		if info.Reset || v.latched {
			st.Fence = now + skewFuture
			v.stateReset = true
			needSave = true
			v.logf("ERROR fleetsig: the command state was lost or damaged; fence set, envelopes issued before %d are refused", st.Fence)
		}
	default:
		st.normalise()
	}
	if st.AgentID != "" && st.AgentID != o.AgentID {
		st.resetPerAgent(o.AgentID)
		st.Fence = now + skewFuture
		v.stateReset = true
		needSave = true
		v.logf("fleetsig: the command state belonged to another agent identity; per-agent state cleared")
	}
	st.AgentID = o.AgentID
	v.st = st
	if needSave && !v.degraded {
		if err := v.store.Save(st); err != nil {
			v.logf("ERROR fleetsig: cannot persist the fence: %v", err)
			v.degraded = true
		}
	}
	return v
}

// Mode returns the effective configured mode.
func (v *Verifier) Mode() string { return v.mode }

// ModeRecognised is false when the configured value was not understood.
func (v *Verifier) ModeRecognised() bool { return v.modeOK }

func (v *Verifier) nowEff() int64 {
	n := v.now().Unix()
	if v.st.MaxIAT > n {
		return v.st.MaxIAT
	}
	return n
}

// AuthenticatedNow is the agent's trusted clock: max(wall clock, highest authenticated iat
// seen). A clock set back cannot reopen a closed window (the MaxIAT bound), a clock set
// forward closes it early (fail safe). The apply window check uses it (fix-design 8.8).
func (v *Verifier) AuthenticatedNow() int64 {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.nowEff()
}

func (v *Verifier) enforceLocked() bool {
	return v.mode == ModeRequired || v.latched || (v.mode == ModeAuto && v.sunset > 0 && v.nowEff() >= v.sunset)
}

// Enforce reports whether unsigned privileged frames are refused.
func (v *Verifier) Enforce() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.enforceLocked()
}

// Latched reports whether the one-way latch exists.
func (v *Verifier) Latched() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.latched
}

// legacyPrivileged are the dnešní (unsigned) message types that change host
// state or carry a secret. They are exactly the kinds that have an envelope.
var legacyPrivileged = map[string]bool{
	"capabilities_update": true, "probes_update": true, "revoke": true, "execute_runbook": true,
	"exec": true, "quarantine": true, "quarantine_release": true, "update_available": true,
	"apply_patches": true, "secret_delivery": true, "secret_material": true,
}

// GateAction is the decision for an unsigned (legacy) frame.
type GateAction int

const (
	// GateIgnore: not a privileged type; handle as before (unknown types are only logged).
	GateIgnore GateAction = iota
	// GateLegacy: process the frame through the legacy handler.
	GateLegacy
	// GateRefuse: refuse an unsigned privileged frame.
	GateRefuse
)

// Gate decides what to do with a frame that is not a signed_command.
func (v *Verifier) Gate(msgType string) GateAction {
	v.mu.Lock()
	defer v.mu.Unlock()
	switch {
	case msgType == "secret_material_refused":
		// Informational, cannot change anything on the host: stays unsigned.
		return GateLegacy
	case !legacyPrivileged[msgType]:
		if v.enforceLocked() {
			v.unknownType++
		}
		return GateIgnore
	case v.enforceLocked():
		v.rej[UnsignedRefused]++
		return GateRefuse
	}
	v.legacyAccepted++
	return GateLegacy
}

// EffectiveCaps returns the verified capability set (always containing "monitor")
// as it stands now. Only meaningful when Enforce() is true.
func (v *Verifier) EffectiveCaps() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.st.effectiveCaps(v.nowEff())
}

// EffectiveProbes returns the verified probe definitions (a JSON array) while
// their lease holds, nil otherwise. Only meaningful when Enforce() is true.
func (v *Verifier) EffectiveProbes() json.RawMessage {
	v.mu.Lock()
	defer v.mu.Unlock()
	p := v.st.Probes
	if p == nil || v.nowEff() > p.Exp+skewPast {
		return nil
	}
	return append(json.RawMessage(nil), p.Defs...)
}

// MinVersion returns the persisted anti-downgrade floor.
func (v *Verifier) MinVersion() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.st.MinVersion
}

// attempt carries what is known about an envelope for the rejection record.
type attempt struct {
	kid, kind, cid, jti string
	skew                int64
	// stateKind marks a rejection of trust_update, caps or probes (for the health
	// of the agent's trust state).
	stateKind bool
}

func (v *Verifier) reject(a *attempt, r Reason) Result {
	v.rej[r]++
	rec := RejRecord{Reason: r, Kind: a.kind, CID: trunc(a.cid, 64), JTI: trunc(a.jti, 64), SkewS: a.skew}
	v.lastRej = append(v.lastRej, rec)
	if len(v.lastRej) > maxRejKept {
		v.lastRej = v.lastRej[len(v.lastRej)-maxRejKept:]
	}
	if a.stateKind {
		v.lastStateRej = v.now()
	}
	v.logf("fleetsig rejected reason=%s kind=%q kid=%q", r, trunc(a.kind, 64), trunc(a.kid, 16))
	return Result{Reason: r, Kind: a.kind, KID: a.kid}
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

type cosig struct {
	kid string
	sig []byte
}

// lookup finds a trusted key: compiled-in first, then keys added by trust_update.
// A revoked key is not looked up (the caller checks revoked first).
func (v *Verifier) lookup(kid string) *Key {
	if k := v.keys.Get(kid); k != nil {
		return k
	}
	for _, e := range v.st.Trust.Extra {
		if e.Kid != kid {
			continue
		}
		pub, got, err := decodeExtra(e.Pub)
		if err != nil || got != kid {
			return nil
		}
		return &Key{KID: kid, Role: Role(e.Role), Pub: pub, Nbf: e.Nbf, Naf: e.Naf, Scope: e.Scope, Extra: true}
	}
	return nil
}

// fixKinds are the kinds of the controlled fix (patch_preview, patch_apply, gate_check): they install packages as root and run
// customer scripts, so the key that signs them can be a key of its own (SEC-83, design: sencai-backend
// internal/fleetsign/KEY-SEPARATION.md).
var fixKinds = map[string]bool{KindPatchPreview: true, KindPatchApply: true, KindGateCheck: true}

// dedicatedKeyFor reports whether a command key added by trust_update, valid now and not revoked, names kind in its scope. From
// that moment a key WITHOUT a scope (the compiled-in command key and any unscoped added key) no longer signs that kind: only a
// scoped key that lists it does. Nothing in the wire format changes: the rule is derived from the trust state the agent already
// keeps, so an agent that has not taken the update behaves as before and the update itself is the ordinary two-root add_keys.
//
// What it does NOT do: it does not narrow a key that is itself scoped to more than the fix kinds (that scope is checked above), and it
// does not outlive the dedicated key. When that key is revoked, expires (naf), or is replaced by an update that no longer lists it,
// the unscoped keys sign the kind again; a dedicated key is therefore added with naf 0 and replaced by a new dedicated key in one
// update, never removed on its own unless going back is the intent. Not-yet-valid (nbf in the future) counts as absent.
func (v *Verifier) dedicatedKeyFor(kind string, nowEff int64) bool {
	for _, e := range v.st.Trust.Extra {
		if e.Role != string(RoleCommand) || !contains(e.Scope, kind) || v.revoked(e.Kid) {
			continue
		}
		if nowEff+skewPast < e.Nbf || (e.Naf > 0 && nowEff > e.Naf+skewPast) {
			continue
		}
		return true
	}
	return false
}

func (v *Verifier) revoked(kid string) bool { return contains(v.st.Trust.Revoked, kid) }

// Process verifies one signed_command frame (the raw WebSocket text) and, if it
// is acceptable, commits the decision to the state BEFORE returning. The caller
// executes the command only when Accepted is true.
func (v *Verifier) Process(raw []byte) (res Result) {
	v.mu.Lock()
	defer v.mu.Unlock()
	a := &attempt{}
	defer func() {
		if p := recover(); p != nil {
			v.logf("ERROR fleetsig: panic while verifying an envelope: %v", p)
			res = v.reject(a, BadFrame)
		}
	}()
	return v.process(raw, a)
}

func (v *Verifier) process(raw []byte, a *attempt) Result {
	// 1. outer frame
	if len(raw) > maxFrame {
		return v.reject(a, FrameTooLarge)
	}
	fm, err := parseObject(raw)
	if err != nil || !exactKeys(fm, []string{"type", "v", "kid", "payload", "sig"}, "cosigs") {
		return v.reject(a, BadFrame)
	}
	var cosigs []cosig
	_, hasCosigs := fm["cosigs"]
	if hasCosigs {
		var ok bool
		if cosigs, ok = parseCosigs(fm["cosigs"]); !ok {
			return v.reject(a, BadFrame)
		}
	}
	ftype, ok1 := gStr(fm["type"])
	fv, ok2 := gInt(fm["v"])
	fkid, ok3 := gStr(fm["kid"])
	fpay, ok4 := gStr(fm["payload"])
	fsig, ok5 := gStr(fm["sig"])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || ftype != "signed_command" {
		return v.reject(a, BadFrame)
	}
	if fv != 1 {
		return v.reject(a, UnsupportedVersion)
	}
	if !reHex64.MatchString(fkid) {
		return v.reject(a, BadFrame)
	}
	a.kid = fkid
	if len(fpay) > maxPayload*4/3+4 {
		return v.reject(a, BadFrame)
	}
	payload, err := b64uStrict(fpay)
	if err != nil || len(payload) == 0 || len(payload) > maxPayload {
		return v.reject(a, BadFrame)
	}
	sig, err := b64uStrict(fsig)
	if err != nil || len(sig) < minSigBytes || len(sig) > maxSigBytes {
		return v.reject(a, BadFrame)
	}

	// 2. key lookup
	nowEff := v.nowEff()
	if v.revoked(fkid) {
		return v.reject(a, KeyRevoked)
	}
	k := v.lookup(fkid)
	if k == nil {
		return v.reject(a, UnknownKID)
	}
	if nowEff+skewPast < k.Nbf {
		return v.reject(a, KeyNotYetValid)
	}
	if k.Naf > 0 && nowEff > k.Naf+skewPast {
		return v.reject(a, KeyExpired)
	}
	if hasCosigs && k.Role != RoleRoot {
		return v.reject(a, BadFrame) // cosigs only ever accompany a root-signed frame
	}

	// 3. signature, in the domain of the key's class; only then is the payload interpreted
	dom := DomCmd
	if k.Role == RoleRoot {
		dom = DomTrust
	}
	digest := sha256.Sum256(append([]byte(dom), payload...))
	if !ecdsa.VerifyASN1(k.Pub, digest[:], sig) {
		return v.reject(a, BadSignature)
	}
	// 3b. further root signatures: each valid, from a different trusted, unrevoked root
	if hasCosigs {
		used := map[string]bool{fkid: true}
		for _, c := range cosigs {
			if used[c.kid] {
				return v.reject(a, BadFrame)
			}
			used[c.kid] = true
			if v.revoked(c.kid) {
				return v.reject(a, KeyRevoked)
			}
			ck := v.lookup(c.kid)
			if ck == nil || ck.Role != RoleRoot {
				return v.reject(a, UnknownKID)
			}
			if nowEff+skewPast < ck.Nbf {
				return v.reject(a, KeyNotYetValid)
			}
			if ck.Naf > 0 && nowEff > ck.Naf+skewPast {
				return v.reject(a, KeyExpired)
			}
			if !ecdsa.VerifyASN1(ck.Pub, digest[:], c.sig) {
				return v.reject(a, BadSignature)
			}
		}
	}

	// 4. payload: exact member names, no duplicates, no null
	pm, err := parseObject(payload)
	if err != nil {
		return v.reject(a, BadPayload)
	}
	pv, okv := gInt(pm["v"])
	if _, has := pm["v"]; !has || !okv {
		return v.reject(a, BadPayload)
	}
	if pv != 1 {
		return v.reject(a, UnsupportedVersion)
	}
	kind, okk := gStr(pm["kind"])
	if !okk {
		return v.reject(a, BadPayload)
	}
	if kind == KindTrustUpdate {
		a.kind, a.stateKind = kind, true
		return v.processTrust(a, pm, payload, fkid, k, 1+len(cosigs), nowEff)
	}
	if kind == KindGatewayCA {
		a.kind, a.stateKind = kind, true
		return v.processGatewayCA(a, pm, payload, fkid, k, 1+len(cosigs), nowEff)
	}
	if !commandKinds[kind] || k8sKinds[kind] != (v.profile == ProfileK8s) {
		return v.reject(a, BadPayload)
	}
	a.kind = kind
	a.stateKind = stateKinds[kind]

	// 5-6. envelope members and args
	opt := []string{}
	if stateKinds[kind] {
		opt = append(opt, "ver")
	}
	if !exactKeys(pm, []string{"v", "kind", "kid", "aid", "oid", "cid", "jti", "iat", "exp", "by", "why", "args"}, opt...) {
		return v.reject(a, BadPayload)
	}
	if _, hasVer := pm["ver"]; hasVer != stateKinds[kind] {
		return v.reject(a, BadPayload)
	}
	pkid, c1 := gStr(pm["kid"])
	aid, c2 := gStr(pm["aid"])
	oid, c3 := gStr(pm["oid"])
	cid, c4 := gStr(pm["cid"])
	jti, c5 := gStr(pm["jti"])
	iat, c6 := gInt(pm["iat"])
	exp, c7 := gInt(pm["exp"])
	why, c8 := gStr(pm["why"])
	if !c1 || !c2 || !c3 || !c4 || !c5 || !c6 || !c7 || !c8 {
		return v.reject(a, BadPayload)
	}
	a.cid, a.jti = cid, jti
	var ver int64
	if stateKinds[kind] {
		var okver bool
		ver, okver = gInt(pm["ver"])
		if !okver || ver < 1 {
			return v.reject(a, BadPayload)
		}
	}
	bm, err := parseObject(pm["by"])
	if err != nil || !exactKeys(bm, []string{"act", "sub", "req"}) {
		return v.reject(a, BadPayload)
	}
	act, b1 := gStr(bm["act"])
	sub, b2 := gStr(bm["sub"])
	req, b3 := gStr(bm["req"])
	if !b1 || !b2 || !b3 || !actorTypes[act] || len(sub) > 64 || len(req) > 64 || len(why) > 256 ||
		!noCtl(sub) || !noCtl(req) || !noCtl(why) {
		return v.reject(a, BadPayload)
	}
	if !reHex64.MatchString(pkid) || !reDocID.MatchString(aid) || !reDocID.MatchString(oid) ||
		!reCID.MatchString(cid) || !reHex32.MatchString(jti) {
		return v.reject(a, BadPayload)
	}
	args, err := parseObject(pm["args"])
	if err != nil {
		return v.reject(a, BadPayload)
	}
	info, argsOK := validateArgs(kind, args)
	if !argsOK {
		return v.reject(a, BadPayload)
	}
	// patch_apply: a window that is already over when the envelope was signed is not a window
	if kind == KindPatchApply && info.windowEnd <= iat {
		return v.reject(a, BadPayload)
	}
	// shell_open: the command id is the session id and the actor is a person (OPS-125)
	if kind == KindShellOpen && !checkShellOpenEnvelope(info, cid, act, sub) {
		return v.reject(a, BadPayload)
	}

	// 7. the body's kid must be the outer kid (a signature cannot be moved under another key record)
	if pkid != fkid {
		return v.reject(a, KIDMismatch)
	}
	// 8. class and scope of the key
	if k.Role != RoleCommand {
		return v.reject(a, KindNotAllowedForKey)
	}
	if len(k.Scope) > 0 && !contains(k.Scope, kind) {
		return v.reject(a, ScopeViolation)
	}
	// A key without a scope signs every command kind, except one that a DEDICATED key has taken over (see dedicatedKeyFor).
	if len(k.Scope) == 0 && fixKinds[kind] && v.dedicatedKeyFor(kind, nowEff) {
		return v.reject(a, ScopeViolation)
	}
	// 9. target binding
	if aid != v.agentID {
		return v.reject(a, WrongAgent)
	}
	if v.st.OID != "" && v.st.OID != oid {
		return v.reject(a, WrongOrg)
	}
	// 10. time
	if iat > nowEff+skewFuture {
		a.skew = iat - nowEff
		return v.reject(a, NotYetValid)
	}
	if nowEff > exp+skewPast {
		a.skew = nowEff - exp
		return v.reject(a, Expired)
	}
	if exp <= iat || exp-iat > ttlMax[kind] {
		return v.reject(a, TTLTooLong)
	}
	if stateKinds[kind] && ver > (iat+verAhead)*1000 {
		return v.reject(a, VerInFuture)
	}
	if iat < v.st.Fence {
		return v.reject(a, BeforeReset)
	}

	// 11. replay and version
	prio := kind == KindRevoke || kind == KindQuarantine || kind == KindQuarantineRelease || kind == KindShellClose
	isQ := kind == KindQuarantine || kind == KindQuarantineRelease
	cidKey := ""
	if oneShotCID[kind] {
		cidKey = "c|" + kind + "|" + cid
	}
	applied := true
	hsum := sha256.Sum256(pm["args"])
	argsHash := hex.EncodeToString(hsum[:])
	st := v.st
	if stateKinds[kind] {
		hw, have := st.HW[kind]
		switch {
		case have && ver < hw:
			return v.reject(a, StaleVersion)
		case have && ver == hw && st.Hash[kind] != argsHash:
			return v.reject(a, VersionConflict)
		case have && ver == hw:
			applied = false
		}
	} else {
		// An entry whose exp + tolerance lies behind the authenticated clock
		// (max_iat) no longer needs remembering; wall clocks are never used here.
		live := 0
		for sk, e := range st.Seen {
			if st.MaxIAT > e+skewPast {
				continue
			}
			live++
			if sk == jti || (cidKey != "" && sk == cidKey) {
				return v.reject(a, Replay)
			}
		}
		if isQ && iat <= st.LastQ {
			return v.reject(a, StaleOrder)
		}
		need := 1
		if cidKey != "" {
			need = 2
		}
		if !prio && live+need > maxSeen-seenReserve {
			return v.reject(a, ReplayStoreFull)
		}
	}
	if v.gate != nil && gatedKinds[kind] {
		if r := v.gate(kind); r != "" {
			return v.reject(a, r)
		}
	}

	// 12. commit BEFORE running: at-most-once. Work on a copy so a failed write
	// leaves the verified state untouched.
	ns := st.clone()
	nowWall := v.now().Unix()
	if stateKinds[kind] {
		ns.HW[kind], ns.Hash[kind], ns.HWKid[kind] = ver, argsHash, fkid
		if applied {
			if kind == KindCaps {
				ns.Caps = &Lease{List: info.caps, Exp: exp}
			} else {
				ns.Probes = &ProbeLease{Defs: info.probesRaw, Exp: exp}
			}
		} else if kind == KindCaps && ns.Caps != nil && exp > ns.Caps.Exp {
			ns.Caps.Exp = exp
		} else if kind == KindProbes && ns.Probes != nil && exp > ns.Probes.Exp {
			ns.Probes.Exp = exp
		}
	} else {
		for sk, e := range ns.Seen {
			if ns.MaxIAT > e+skewPast {
				delete(ns.Seen, sk)
			}
		}
		if prio {
			// Room for revoke and quarantine is made by dropping the entry that
			// expires first; the reserve exists so these can never be locked out.
			for len(ns.Seen) >= maxSeen {
				minK, minE := "", int64(-1)
				for sk, e := range ns.Seen {
					if minE < 0 || e < minE || (e == minE && sk < minK) {
						minK, minE = sk, e
					}
				}
				delete(ns.Seen, minK)
			}
		}
		ns.Seen[jti] = exp
		if cidKey != "" {
			ns.Seen[cidKey] = exp
		}
		if isQ {
			ns.LastQ = iat
		}
	}
	if iat <= nowWall+skewFuture && iat > ns.MaxIAT {
		ns.MaxIAT = iat
	}
	if ns.OID == "" {
		ns.OID = oid
	}
	// Having verified a signed envelope, this build is "confirmed": it can no longer
	// be replaced by a lower version.
	if v.version != "" && v.vcmp != nil {
		if _, valid := v.vcmp(v.version, v.version); valid {
			if c, ok := v.vcmp(v.version, ns.MinVersion); ns.MinVersion == "" || (ok && c > 0) {
				ns.MinVersion = v.version
			}
		}
	}
	// revoke wipes the state directory anyway; it needs no commit. Protective and
	// idempotent kinds may run without a persisted record when the disk is full.
	degradable := kind == KindQuarantine || kind == KindQuarantineRelease ||
		(kind == KindRunbook && info.allClearDisk)
	switch {
	case kind == KindRevoke:
		v.st = ns
	default:
		if err := v.store.Save(ns); err != nil {
			if !degradable {
				v.logf("ERROR fleetsig: cannot persist the command state: %v", err)
				return v.reject(a, StateUnavailable)
			}
			v.logf("ERROR fleetsig: cannot persist the command state, running %s degraded: %v", kind, err)
			v.degraded = true
			v.st = ns
			break
		}
		v.degraded = false
		v.st = ns
		if !v.latched {
			if err := v.store.CreateLock(); err != nil {
				v.logf("ERROR fleetsig: cannot create the command signing lock: %v", err)
				return v.reject(a, StateUnavailable)
			}
			v.latched = true
		}
	}
	if kind == KindCaps {
		v.stateReset = false
	}
	return Result{Accepted: true, Applied: applied, Kind: kind, KID: fkid, Cmd: &Command{
		Kind: kind, KID: fkid, AID: aid, OID: oid, CID: cid, JTI: jti, IAT: iat, EXP: exp, Ver: ver,
		By: By{Act: act, Sub: sub, Req: req}, Why: why, Args: append(json.RawMessage(nil), pm["args"]...),
	}}
}

// gatedKinds are refused while an update drains. patch_preview is deliberately not in the
// list: it installs nothing (it only refreshes package lists), like a scan it may run while
// a drain waits; patch_apply and gate_check run privileged work and are drained.
var gatedKinds = map[string]bool{
	KindExec: true, KindRunbook: true, KindPatches: true,
	KindSecretDelivery: true, KindSecretMaterial: true, KindUpdate: true,
	KindScan: true, KindPatchApply: true, KindGateCheck: true, KindShellOpen: true,
}

// oneShotCID kinds have a single-use command id on top of the single-use jti: a lost
// command is re-issued under a new id, never re-sent.
var oneShotCID = map[string]bool{
	KindExec: true, KindRunbook: true, KindPatches: true, KindScan: true,
	KindPatchPreview: true, KindPatchApply: true, KindGateCheck: true,
	KindShellOpen: true, KindShellClose: true,
	KindK8sTrafficSwitch: true, KindK8sTrafficRollback: true,
}

func parseCosigs(raw json.RawMessage) ([]cosig, bool) {
	if len(raw) == 0 || raw[0] != '[' {
		return nil, false
	}
	var els []json.RawMessage
	if json.Unmarshal(raw, &els) != nil || len(els) < 1 || len(els) > maxCosigs {
		return nil, false
	}
	out := make([]cosig, 0, len(els))
	for _, e := range els {
		m, err := parseObject(e)
		if err != nil || !exactKeys(m, []string{"kid", "sig"}) {
			return nil, false
		}
		kid, ok1 := gStr(m["kid"])
		sg, ok2 := gStr(m["sig"])
		if !ok1 || !ok2 || !reHex64.MatchString(kid) {
			return nil, false
		}
		b, err := b64uStrict(sg)
		if err != nil || len(b) < minSigBytes || len(b) > maxSigBytes {
			return nil, false
		}
		out = append(out, cosig{kid: kid, sig: b})
	}
	return out, true
}

// String is only for debugging.
func (r Result) String() string {
	if r.Accepted {
		return fmt.Sprintf("accept(applied=%v)", r.Applied)
	}
	return fmt.Sprintf("reject(%s)", r.Reason)
}
