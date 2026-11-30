package fleetsig

import (
	"encoding/json"
	"regexp"
)

// The interactive shell kinds (OPS-125, command_proto 5): shell_open and shell_close. The
// normative text is docs/AGENT-SHELL-PROTOCOL.md; the golden vectors are
// testdata/fleet-vectors-shell-v1.json (the same file is copied into the backend and the
// gateway). F0 (this change) only teaches the VERIFIER the two kinds, so the vectors can be
// replayed; nothing dispatches them (dispatchSigned answers "no handler"), ProtoVersion
// stays 4 and the capability "shell" does not exist yet. A signed command of these kinds
// that reaches this build does nothing and is never advertised.
//
// Like every other kind the args are an exact member set: an unknown member (a local_user
// among them: the host decides the account, not the platform), a null, a duplicate, a wrong
// type or a value outside its range is a bad_payload.

// Kinds.
const (
	KindShellOpen  = "shell_open"  // open one interactive terminal session (single use, 60 s)
	KindShellClose = "shell_close" // end one session or every session (300 s)
)

// ShellAllSessions is the sid of a shell_close that ends every session of the agent.
const ShellAllSessions = "*"

// Bounds of the contract (AGENT-SHELL-PROTOCOL.md section 3).
const (
	ShellMinCols  = 20
	ShellMaxCols  = 500
	ShellMinRows  = 5
	ShellMaxRows  = 200
	ShellMinMaxS  = 60
	ShellMaxMaxS  = 28800
	ShellMinIdleS = 60
	ShellMaxIdleS = 3600
	// ShellEmailMax is the longest e-mail address (RFC 5321 path limit).
	ShellEmailMax = 254
)

// The closed vocabulary of a shell_close reason. Extending it is a protocol change.
const (
	ShellReasonAdmin             = "admin"
	ShellReasonCapabilityRevoked = "capability_revoked"
	ShellReasonConsentWithdrawn  = "consent_withdrawn"
	ShellReasonAgentRevoked      = "agent_revoked"
	ShellReasonPlatform          = "platform"
)

var shellCloseReasons = map[string]bool{
	ShellReasonAdmin: true, ShellReasonCapabilityRevoked: true, ShellReasonConsentWithdrawn: true,
	ShellReasonAgentRevoked: true, ShellReasonPlatform: true,
}

var (
	// reShellEmail: one lower-case address, ASCII only. The local part allows the RFC 5322
	// atext characters and the dot; no quoting, no comments, no non-ASCII (an address that
	// needs those is mapped by its KC sub instead).
	reShellEmail = regexp.MustCompile("^[a-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}@[a-z0-9.-]{1,189}$")
	// reShellSub is a Keycloak subject: a lower-case UUID.
	reShellSub = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// ValidShellEmail reports whether s is an address a shell_open may carry (and shell.yaml may map).
func ValidShellEmail(s string) bool { return len(s) <= ShellEmailMax && reShellEmail.MatchString(s) }

// ValidShellSub reports whether s is a Keycloak subject as shell_open's by.sub and shell.yaml carry it.
func ValidShellSub(s string) bool { return reShellSub.MatchString(s) }

// ShellOpenArgs are the verified args of a shell_open command. The person is not in the args:
// the envelope's by.sub is their Keycloak subject (by.act is "user") and Email is the address
// the host's shell.yaml may map to a local account.
type ShellOpenArgs struct {
	SID      string `json:"sid"`
	RelayPub string `json:"relay_pub"` // base64url, 32 bytes, the relay's ephemeral X25519 public key
	Email    string `json:"email"`
	Cols     int64  `json:"cols"`
	Rows     int64  `json:"rows"`
	MaxS     int64  `json:"max_s"`
	IdleS    int64  `json:"idle_s"`
}

// ShellCloseArgs are the verified args of a shell_close command.
type ShellCloseArgs struct {
	SID    string `json:"sid"` // a session id or ShellAllSessions
	Reason string `json:"reason"`
}

func validateShellOpen(a map[string]json.RawMessage) (argsInfo, bool) {
	var info argsInfo
	if !exactKeys(a, []string{"sid", "relay_pub", "email", "cols", "rows", "max_s", "idle_s"}) {
		return info, false
	}
	sid, o1 := gStr(a["sid"])
	rp, o2 := gStr(a["relay_pub"])
	em, o3 := gStr(a["email"])
	cols, o4 := gInt(a["cols"])
	rows, o5 := gInt(a["rows"])
	maxS, o6 := gInt(a["max_s"])
	idleS, o7 := gInt(a["idle_s"])
	if !(o1 && o2 && o3 && o4 && o5 && o6 && o7) || !reDocID.MatchString(sid) || !ValidShellEmail(em) ||
		cols < ShellMinCols || cols > ShellMaxCols || rows < ShellMinRows || rows > ShellMaxRows ||
		maxS < ShellMinMaxS || maxS > ShellMaxMaxS || idleS < ShellMinIdleS || idleS > ShellMaxIdleS {
		return info, false
	}
	if b, err := b64uStrict(rp); err != nil || len(b) != 32 {
		return info, false
	}
	info.shellSID = sid
	return info, true
}

func validateShellClose(a map[string]json.RawMessage) (argsInfo, bool) {
	var info argsInfo
	if !exactKeys(a, []string{"sid", "reason"}) {
		return info, false
	}
	sid, o1 := gStr(a["sid"])
	reason, o2 := gStr(a["reason"])
	if !o1 || !o2 || (sid != ShellAllSessions && !reDocID.MatchString(sid)) || !shellCloseReasons[reason] {
		return info, false
	}
	return info, true
}

// DecodeShellOpenArgs re-reads VERIFIED args of a shell_open. It repeats the checks, so a
// caller that decodes anything else gets an error, never a half-valid value.
func DecodeShellOpenArgs(raw json.RawMessage) (ShellOpenArgs, error) {
	var out ShellOpenArgs
	m, err := parseObject(raw)
	if err != nil {
		return out, errBadArgs
	}
	if _, ok := validateShellOpen(m); !ok {
		return out, errBadArgs
	}
	out.SID, _ = gStr(m["sid"])
	out.RelayPub, _ = gStr(m["relay_pub"])
	out.Email, _ = gStr(m["email"])
	out.Cols, _ = gInt(m["cols"])
	out.Rows, _ = gInt(m["rows"])
	out.MaxS, _ = gInt(m["max_s"])
	out.IdleS, _ = gInt(m["idle_s"])
	return out, nil
}

// DecodeShellCloseArgs re-reads VERIFIED args of a shell_close.
func DecodeShellCloseArgs(raw json.RawMessage) (ShellCloseArgs, error) {
	var out ShellCloseArgs
	m, err := parseObject(raw)
	if err != nil {
		return out, errBadArgs
	}
	if _, ok := validateShellClose(m); !ok {
		return out, errBadArgs
	}
	out.SID, _ = gStr(m["sid"])
	out.Reason, _ = gStr(m["reason"])
	return out, nil
}

// checkShellOpenEnvelope holds the rules of a shell_open that need the envelope, not only
// the args: the command id IS the session id (so a replayed open is the replay of a
// one-shot cid) and the actor is a person (by.act "user", by.sub a Keycloak subject): a
// shell is never opened by a service or a policy, and the host maps a person.
func checkShellOpenEnvelope(info argsInfo, cid, act, sub string) bool {
	return cid == info.shellSID && act == "user" && ValidShellSub(sub)
}
