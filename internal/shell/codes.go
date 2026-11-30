package shell

// Close codes (AGENT-SHELL-PROTOCOL.md section 10.1). Origins A = sent by the agent.
const (
	CodeNormal            uint16 = 1000
	CodeIdle              uint16 = 1001
	CodeMaxDuration       uint16 = 1002
	CodeProtocolError     uint16 = 1003
	CodeAdmin             uint16 = 1010
	CodeCapabilityRevoked uint16 = 1011
	CodeConsentWithdrawn  uint16 = 1012
	CodeAgentRevoked      uint16 = 1013
	CodeAgentUpdating     uint16 = 1014
	CodeAgentShutdown     uint16 = 1015
	CodePolicyDisabled    uint16 = 1016

	CodeCapabilityMissing uint16 = 2001
	CodeShellDisabledOpen uint16 = 2002
	CodeUserNotMappedOpen uint16 = 2003
	CodeUserMissing       uint16 = 2004
	CodeRootNotAllowed    uint16 = 2005
	CodeTooManySessions   uint16 = 2006
	CodeSpawnFailed       uint16 = 2007
)

// CodeName is the short reason text that travels with a code (at most 128 bytes, no control characters).
func CodeName(code uint16) string {
	switch code {
	case CodeNormal:
		return "normal"
	case CodeIdle:
		return "idle"
	case CodeMaxDuration:
		return "max_duration"
	case CodeProtocolError:
		return "protocol_error"
	case CodeAdmin:
		return "admin"
	case CodeCapabilityRevoked:
		return "capability_revoked"
	case CodeConsentWithdrawn:
		return "consent_withdrawn"
	case CodeAgentRevoked:
		return "agent_revoked"
	case CodeAgentUpdating:
		return "agent_updating"
	case CodeAgentShutdown:
		return "agent_shutdown"
	case CodePolicyDisabled:
		return "policy_disabled"
	case CodeCapabilityMissing:
		return "capability_missing"
	case CodeShellDisabledOpen:
		return "shell_disabled"
	case CodeUserNotMappedOpen:
		return "user_not_mapped"
	case CodeUserMissing:
		return "user_missing"
	case CodeRootNotAllowed:
		return "root_not_allowed"
	case CodeTooManySessions:
		return "too_many_sessions"
	case CodeSpawnFailed:
		return "spawn_failed"
	}
	return "unknown"
}

// CodeForCloseReason maps the closed vocabulary of a shell_close to its close code (section 10.1). ok is
// false for a reason outside the vocabulary (the verifier already refuses such a command).
func CodeForCloseReason(reason string) (uint16, bool) {
	switch reason {
	case "admin", "platform":
		return CodeAdmin, true
	case "capability_revoked":
		return CodeCapabilityRevoked, true
	case "consent_withdrawn":
		return CodeConsentWithdrawn, true
	case "agent_revoked":
		return CodeAgentRevoked, true
	}
	return 0, false
}
