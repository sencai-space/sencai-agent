// Package probe implements operator-defined custom probes: a fixed,
// hardcoded set of allowlisted binaries the agent may run locally on a
// server-defined schedule, reporting output back over the same WS control
// channel already used for exec_result/patch_scan_result/etc.
//
// This is deliberately NOT a generic remote-exec facility. A probe
// definition ("run this binary with these args") arrives from the gateway
// as data, but the *set of binaries that may ever be invoked* is fixed at
// compile time in allowlist.go — extending it requires a new agent release,
// not a runtime/server-side change. See allowlist.go's doc comment for the
// full reasoning (why this does not simply reuse the "exec" capability).
package probe

// ProbeDefinition describes one operator-defined probe. The wire shape
// (JSON tags) is shared verbatim between:
//   - the "probes_update" server-push message (gateway -> agent), and
//   - persisted storage in the agent's own config.yaml (via internal/config,
//     reusing the same struct — see that package's Probes field), which is
//     why this also carries yaml tags.
type ProbeDefinition struct {
	ID              string   `json:"id" yaml:"id"`
	Name            string   `json:"name" yaml:"name"`
	Binary          string   `json:"binary" yaml:"binary"`
	Args            []string `json:"args" yaml:"args"`
	TimeoutSeconds  int      `json:"timeout_seconds" yaml:"timeout_seconds"`
	IntervalMinutes int      `json:"interval_minutes" yaml:"interval_minutes"`
}

// Result is the outcome of a single probe execution.
type Result struct {
	Output    string `json:"output"`
	ExitCode  int    `json:"exit_code"`
	Truncated bool   `json:"truncated"`
	Error     string `json:"error,omitempty"`
}
