package secretdelivery

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// Target hash and serial key (contract §3.4).
//
//	target             = file:    <path>
//	                     env_var: <unit> "\n" <name>
//	host_target_sha256 = hex(SHA-256("hsd1\n" agentDocumentId "\n" method "\n" target))
//	serial_key         = "hsd:" hex(SHA-256(method "\n" (file: <path> | env_var: <unit>)))[0:40]
//
// The agent recomputes the target hash from its OWN agent id and the payload
// it decoded; it never takes one from a frame. That is what makes the hash
// in the material AAD (§5.5) bind a value to this host and this target.

const (
	MethodFile   = "file"
	MethodEnvVar = "env_var"
)

// Target is where one injection delivers: a file path, or a variable name
// in a systemd unit's Sencai-owned EnvironmentFile. Exactly the fields of
// its method are set.
type Target struct {
	Method string
	Path   string // file only
	Unit   string // env_var only
	Name   string // env_var only
}

// ErrInvalidTarget is returned when a Target does not satisfy §3.3 for its
// method. It names no field value.
var ErrInvalidTarget = errors.New("delivery target is not valid for its method")

// check validates the shape of the target: the method is known, exactly the
// fields of that method are set, and each passes its §3.3 rule. Denylists
// are deliberately NOT applied: a denied target still has a well-defined
// identity, and refusing it is a policy decision made elsewhere.
func (t Target) check() error {
	switch t.Method {
	case MethodFile:
		if t.Unit != "" || t.Name != "" || ValidateFilePath(t.Path) != nil {
			return ErrInvalidTarget
		}
	case MethodEnvVar:
		if t.Path != "" || !ValidUnitName(t.Unit) || !ValidEnvName(t.Name) {
			return ErrInvalidTarget
		}
	default:
		return ErrInvalidTarget
	}
	return nil
}

// targetString is the §3.4 "target" of a checked Target.
func (t Target) targetString() string {
	if t.Method == MethodFile {
		return t.Path
	}
	return t.Unit + "\n" + t.Name
}

// TargetSHA256 computes host_target_sha256 for a target on the agent with
// the given document id.
func TargetSHA256(agentDocumentID string, t Target) (string, error) {
	if !ValidDocumentID(agentDocumentID) {
		return "", errors.New("agent id is not a document id")
	}
	if err := t.check(); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte("hsd1\n" + agentDocumentID + "\n" + t.Method + "\n" + t.targetString()))
	return hex.EncodeToString(sum[:]), nil
}

// SerialKey computes the per-target serialisation key. For env_var it is
// per UNIT, not per variable: every variable of one unit shares one
// EnvironmentFile, so two deliveries to the same unit must not overlap.
func SerialKey(t Target) (string, error) {
	if err := t.check(); err != nil {
		return "", err
	}
	scope := t.Path
	if t.Method == MethodEnvVar {
		scope = t.Unit
	}
	sum := sha256.Sum256([]byte(t.Method + "\n" + scope))
	return "hsd:" + hex.EncodeToString(sum[:])[:40], nil
}
