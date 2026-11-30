//go:build !linux

package shell

// PolicyPath is where the host's administrator puts the policy.
const PolicyPath = "/etc/sencai-agent/shell.yaml"

// PolicyLoader is inert off Linux: the interactive shell exists only there.
type PolicyLoader struct {
	Path       string
	TrustedUID uint32
}

// NewPolicyLoader returns the loader of PolicyPath.
func NewPolicyLoader() *PolicyLoader { return &PolicyLoader{Path: PolicyPath} }

// Load always reports a disabled policy.
func (l *PolicyLoader) Load() Snapshot { return Snapshot{} }
