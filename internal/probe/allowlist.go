package probe

import "fmt"

// AllowedBinaries is the hardcoded, compile-time-fixed set of binaries a
// probe definition may invoke. Extending this list requires a new agent
// release, not a runtime/server-side configuration change — that is
// deliberate, not an oversight.
//
// Why a probe can't just reuse the existing "exec" capability
// (internal/whitelist): "exec" is documented there as intentionally
// coarse-grained "root remote exec", with no secondary whitelist —
// handing that same power to a customer-authored probe definition would
// be exactly the kind of unrestricted host execution internal/whitelist's
// own "exec:arbitrary" entry explicitly refuses to allow. A probe is
// instead gated at the binary level: only entries in this map may ever be
// spawned, regardless of what a probe_definition's Binary field says.
var AllowedBinaries = map[string]bool{
	"docker":     true, // docker ps/inspect/images/version/info only — see argpolicy.go
	"kubectl":    true, // kubectl get/describe/version only
	"systemctl":  true, // systemctl is-active/is-enabled/is-failed/status/show only (read-only)
	"journalctl": true, // read-only flags only (no --vacuum-*, --file, -D, --rotate ...)
	"cat":        true, // restricted further to AllowedCatPaths below
	"dpkg-query": true, // query flags only
	"rpm":        true, // query mode only (-q ...) or --version; no --eval, -i, -e, -U
}

// AllowedCatPaths restricts the "cat" binary to a fixed set of harmless,
// specific paths (version/release files), never arbitrary filesystem reads.
var AllowedCatPaths = map[string]bool{
	"/etc/os-release": true,
}

// ValidateDefinition returns nil if def's Binary is within the hardcoded
// allowlist above AND its Args pass that binary's argument policy (for "cat":
// every element of Args must be an AllowedCatPaths entry; for everything else:
// the subcommand/flag allowlist in argpolicy.go), or a
// descriptive error otherwise. Called both when a probes_update message is
// first accepted (internal/ws) and again, defense-in-depth, immediately
// before Execute ever spawns a subprocess — a definition that somehow
// bypassed the first check (e.g. a config.yaml hand-edited or corrupted on
// disk) still cannot result in an unlisted binary being run.
func ValidateDefinition(def ProbeDefinition) error {
	if def.Binary == "" {
		return fmt.Errorf("probe %q: binary must not be empty", def.ID)
	}
	if !AllowedBinaries[def.Binary] {
		return fmt.Errorf("probe %q: binary %q is not in the allowlist", def.ID, def.Binary)
	}
	if def.Binary == "cat" {
		for _, arg := range def.Args {
			if !AllowedCatPaths[arg] {
				return fmt.Errorf("probe %q: cat path %q is not in AllowedCatPaths", def.ID, arg)
			}
		}
		return nil
	}
	// Every other binary: subcommand and flag allowlist (argpolicy.go). A bare
	// binary allowlist would hand a probe author root execution through
	// `docker run`, `rpm --eval`, `kubectl exec`, `systemctl restart`, ...
	if err := validateArgs(def.Binary, def.Args); err != nil {
		return fmt.Errorf("probe %q: %w", def.ID, err)
	}
	return nil
}
