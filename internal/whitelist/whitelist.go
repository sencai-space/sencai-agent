// Package whitelist implements a deny-by-default list of the command and capability
// names the agent will act on. A name that is not listed here is refused, whatever the
// control plane sends, so the agent's surface is a named set that can be reviewed.
//
// What it does NOT do is stop a compromised control plane from running code on the host.
// The list itself holds entries that are code execution by design: "exec" is root remote
// exec (see its entry), "runbook:execute" and "probe" run operator-defined actions, and
// "secret:deliver" writes files and service environments. Whether the agent runs one of
// them depends on the capabilities it holds, and today those arrive from the control
// plane (agent-gateway) in the enrollment response and in "capabilities_update" frames,
// without a signature. So this list limits the VOCABULARY the control plane can use, not
// its AUTHORITY: whoever controls the gateway or the backend can grant "exec" and run
// anything. The narrower checks live next to each entry's implementation (the argument
// policy in internal/probe, the action types in internal/runbook, the path policy in
// internal/secretdelivery); the claim that a compromised control plane cannot run
// arbitrary code needs signed commands and capabilities, which do not exist yet.
package whitelist

import (
	"fmt"
	"strings"
)

// AllowedCommands is the scoped whitelist of permitted agent actions.
// Format: "category:action" (matches capability grant format).
// Expand this list only with explicit security review.
var AllowedCommands = map[string]bool{
	// Monitoring (read-only, always safe).
	"monitor":           true,
	"monitor:metrics":   true,
	"monitor:processes": true,
	"monitor:services":  true,

	// Patch management (requires explicit capability grant).
	"patch_management:scan":  true,
	"patch_management:apply": true,
	// patch_management:gate (VM-A02) runs the checks of a post-fix gate (signed kind
	// gate_check): scripts that already exist under the root-owned
	// /etc/sencai-agent/scripts/ and allow-listed read-only probes. Not exec-equivalent,
	// because Sencai cannot create the scripts.
	"patch_management:gate": true,

	// Inventory (read-only).
	"inventory:scan": true,

	// CIS hardening scan (F2.AGT.06 — requires explicit capability grant,
	// same tier as patch_management:scan/inventory:scan above — gates
	// reporting the scan result to the gateway, F6.FLEET.01 B15; the local
	// Lynis scan itself always runs regardless of grant).
	"cis:scan": true,

	// Log shipping (read-only).
	"log_shipping:system": true,
	"log_shipping:app":    true,

	// Self-management.
	"agent:update": true,
	"agent:status": true,

	// Runbook execution (F2.AGT.07 — requires explicit capability grant).
	"runbook:execute": true,

	// Remote exec (F2.FLEET.07 — requires explicit capability grant).
	// Gates agent-gateway's POST /dispatch-exec push ({"type":"exec",...}),
	// which agent-gateway itself only dispatches after checking this exact
	// capability string is granted (see agent-gateway's SEC-193 comment,
	// containsCapability(caps, "exec")). Unlike "runbook:execute" (further
	// restricted to a fixed set of action *types* in internal/runbook),
	// there is no secondary command whitelist here — grant is intentionally
	// coarse-grained (equivalent to root remote exec) and must be given out
	// deliberately. Distinct from the "exec:arbitrary" placeholder name
	// below, which was never wired to anything real and remains banned.
	"exec": true,

	// Fleet quarantine — network isolation of the agent's own host
	// (F2.FLEET.08). Split into isolate/release so a grant of one does not
	// implicitly authorize the other; releasing an isolated host can be as
	// consequential as isolating it in the first place.
	"quarantine:isolate": true,
	"quarantine:release": true,

	// Custom probes (Modul B, FLEET.B.06) — gates EXECUTION of an
	// operator-defined probe, not just reporting its result (unlike
	// patch_management:scan/inventory:scan/cis:scan above, where the local
	// scan always runs and only the upload is gated). Deliberately distinct
	// from "exec": a probe can only ever run a binary from
	// internal/probe.AllowedBinaries (a separate, hardcoded, narrower
	// allowlist), never an arbitrary command — see internal/probe's package
	// doc for why this isn't just a reuse of "exec".
	"probe": true,

	// Host secret delivery (host secret delivery contract v2, §5.1) — writes
	// a Secret Injection value of type file or env_var onto this host.
	// Deliberately narrow, NOT "fs:write": it writes only (a) files strictly
	// under path prefixes that the host's OWN policy file
	// (/etc/sencai-agent/secret-delivery.yaml, which neither the agent nor
	// any server frame ever writes) allows, minus a compiled-in denylist
	// (internal/secretdelivery), and (b) Sencai-owned EnvironmentFiles plus
	// a runtime drop-in for systemd units that same local policy allows.
	// Treat it as equivalent in sensitivity to "exec": a value placed in a
	// file or in a service's environment can change what that service does,
	// which is why only an admin of the host's organisation can grant it.
	// The grant alone does nothing: the local policy must say enabled: true,
	// and the backend releases a value only to a host an admin of its
	// organisation explicitly trusted. The host secret delivery contract v2
	// was design-reviewed on 2026-09-14 (revised against three independent
	// critiques); this implementation has not been security-reviewed yet, so
	// do not read this entry as a sign-off. "fs:write" stays banned below.
	"secret:deliver": true,

	// Interactive terminal relayed by the agent (OPS-125, signed kinds shell_open and shell_close).
	// SENSITIVE: a grant plus a signed command plus the host's own /etc/sencai-agent/shell.yaml
	// give a named person an interactive login shell as THEIR OWN local account on this host
	// (root only when that file says allow_root: true), with everything that account may do
	// (sudo included). It is not exec: it is interactive, bound to one person, and audited as a
	// session. The grant alone does nothing: the file must say enabled: true and map the person
	// to an account that the host administrator created; the agent never creates accounts and no
	// server frame can write that file (the secret delivery denylist covers /etc/sencai-agent/).
	"shell": true,

	// Explicit denials (listed for documentation — the deny is implicit for
	// anything not in AllowedCommands):
	//   "exec:arbitrary" — NEVER allowed
	//   "fs:write"       — NEVER allowed
	//   "network:scan"   — NEVER allowed
}

// ErrDenied is returned when a command is not in the whitelist.
type ErrDenied struct {
	Command string
}

func (e *ErrDenied) Error() string {
	return fmt.Sprintf("command denied by whitelist: %q (not in allowed list)", e.Command)
}

// Check returns nil if the command is allowed, or ErrDenied if not.
// Command matching is case-insensitive and ignores trailing whitespace.
func Check(command string) error {
	cmd := strings.ToLower(strings.TrimSpace(command))
	if AllowedCommands[cmd] {
		return nil
	}
	return &ErrDenied{Command: command}
}

// CheckCapability verifies a capability string is in the allowed set.
// Called before granting a capability to an agent from server-push.
func CheckCapability(capability string) error {
	return Check(capability)
}

// IsDenied returns true if the command is not allowed.
func IsDenied(command string) bool {
	return Check(command) != nil
}
