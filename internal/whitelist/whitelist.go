// Package whitelist implements a deny-by-default command whitelist for agent operations.
// Only commands explicitly listed here may be executed by the agent.
// This prevents arbitrary code execution even if the control plane is compromised.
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

	// Inventory (read-only).
	"inventory:scan": true,

	// Log shipping (read-only).
	"log_shipping:system": true,
	"log_shipping:app":    true,

	// Self-management.
	"agent:update": true,
	"agent:status": true,

	// Runbook execution (F2.AGT.07 — requires explicit capability grant).
	"runbook:execute": true,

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
