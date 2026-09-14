//go:build !linux

package secretdelivery

import "context"

// Host secret delivery writes through Linux-only system calls (openat2,
// renameat2, statfs flags) and systemd. On any other GOOS the package still
// compiles so the agent binary builds, but every operation refuses.

const unsupportedText = "host secret delivery is only supported on Linux"

// Host is the non-Linux stand-in: every command is refused_disabled.
type Host struct{}

// NewHost returns the stand-in.
func NewHost() *Host { return &Host{} }

// PrepareApply refuses.
func (h *Host) PrepareApply(PolicySnapshot, HostApplyPayload) (Outcome, bool) {
	return outcome(CodeRefusedDisabled, unsupportedText), true
}

// Apply refuses and zeroes value.
func (h *Host) Apply(_ context.Context, _ PolicySnapshot, _ HostApplyPayload, value []byte) Outcome {
	clear(value)
	return outcome(CodeRefusedDisabled, unsupportedText)
}

// Delete refuses.
func (h *Host) Delete(context.Context, PolicySnapshot, HostDeletePayload) Outcome {
	return outcome(CodeRefusedDisabled, unsupportedText)
}

// ReportTargets lists nothing.
func (h *Host) ReportTargets() ([]ReportTarget, error) { return []ReportTarget{}, nil }

// SystemdAvailable is false.
func (h *Host) SystemdAvailable() bool { return false }

// ManifestError is empty: there is no manifest.
func (h *Host) ManifestError() string { return "" }

// RevokeCleanup does nothing.
func (h *Host) RevokeCleanup(context.Context, PolicySnapshot) []CleanupResult { return nil }

// PolicyLoader is the non-Linux stand-in.
type PolicyLoader struct{}

// NewPolicyLoader returns the stand-in.
func NewPolicyLoader() *PolicyLoader { return &PolicyLoader{} }

// Current reports delivery as unavailable.
func (l *PolicyLoader) Current() PolicySnapshot { return PolicySnapshot{ConfigError: unsupportedText} }
