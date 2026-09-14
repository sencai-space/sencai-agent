package secretdelivery

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"
)

// The host's local policy file (contract §5.2).
//
// The policy lives in its own file that the agent only ever READS. It cannot
// live in config.yaml: the agent rewrites that whole file from memory on every
// capabilities_update and probes_update, so an operator's edit — including
// enabled: false used as a kill switch — would be silently reverted by the
// next push. internal/config.Config therefore gains nothing, no server frame
// changes this file, and the agent never creates, writes or rewrites it.
//
//	# /etc/sencai-agent/secret-delivery.yaml — read by sencai-agent, never written by it
//	enabled: false                  # default false
//	file_path_prefixes:             # omitted → ["/run/sencai-secrets/"]; [] → no file delivery
//	  - /run/sencai-secrets/
//	env_units: []                   # default [] → no env_var delivery
//	try_restart_units: []           # default []; every entry must also match env_units
//	cleanup_on_revoke: true         # omitted → true
//
// An invalid policy never crashes the agent: the feature is disabled and the
// first error becomes config_error (at most 255 bytes), which the capability
// report sends to the platform.

const (
	// PolicyPath is where the host's owner puts the policy.
	PolicyPath = "/etc/sencai-agent/secret-delivery.yaml"
	// DefaultFilePathPrefix is the only file location allowed when the policy
	// does not list any. /run is a tmpfs, so a reboot removes what was
	// delivered there.
	DefaultFilePathPrefix = "/run/sencai-secrets/"
	// MaxConfigErrorBytes bounds config_error.
	MaxConfigErrorBytes = 255

	maxPolicyFileBytes = 16 << 10
	maxPolicyPrefixes  = 20
	maxPolicyUnits     = 50

	// readOnlyPrefixText is the contract's config_error suffix for a prefix
	// the agent could never write to under the shipped systemd unit.
	readOnlyPrefixText = "is on a read-only mount for the agent (the systemd unit's ProtectSystem=full keeps /etc, /usr and /boot read-only)"
)

// Config is the policy file's YAML shape, exactly as the contract gives it.
type Config struct {
	Enabled          bool      `yaml:"enabled"`
	FilePathPrefixes *[]string `yaml:"file_path_prefixes,omitempty"`
	EnvUnits         []string  `yaml:"env_units,omitempty"`
	TryRestartUnits  []string  `yaml:"try_restart_units,omitempty"`
	CleanupOnRevoke  *bool     `yaml:"cleanup_on_revoke,omitempty"`
}

// Policy is a validated policy with every default applied.
type Policy struct {
	Enabled          bool
	FilePathPrefixes []string
	EnvUnits         []string
	TryRestartUnits  []string
	CleanupOnRevoke  bool
}

// PolicySnapshot is the policy as the agent sees it at one moment. When
// ConfigError is set, Policy is the zero value (delivery disabled).
type PolicySnapshot struct {
	Policy      Policy
	ConfigError string
}

// Usable reports whether this snapshot allows running a secret_delivery
// command at all. The secret:deliver capability is checked separately by the
// frame handler.
func (s PolicySnapshot) Usable() bool { return s.ConfigError == "" && s.Policy.Enabled }

// ReadOnlyMountFunc reports whether the deepest existing ancestor of dir is on
// a read-only mount. Production uses statfs; tests inject a fake.
type ReadOnlyMountFunc func(dir string) (bool, error)

// ParseConfig decodes and validates a policy file's bytes. It never panics:
// a panic inside the YAML decoder becomes an error. Only the first error is
// returned. enabled: false with other keys set is NOT an error (a policy can be
// staged), but a staged policy is still validated, so a mistake in it is
// reported before anyone switches it on.
func ParseConfig(data []byte, readOnly ReadOnlyMountFunc) (pol Policy, err error) {
	defer func() {
		if r := recover(); r != nil {
			pol, err = Policy{}, errors.New("policy file could not be parsed")
		}
	}()

	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if derr := dec.Decode(&c); derr != nil {
		if !errors.Is(derr, io.EOF) {
			return Policy{}, policyYAMLError(derr)
		}
		// An empty file is a policy with every default: delivery disabled.
	} else {
		var extra yaml.Node
		if derr := dec.Decode(&extra); !errors.Is(derr, io.EOF) {
			return Policy{}, errors.New("policy file must hold exactly one YAML document")
		}
	}

	pol = Policy{Enabled: c.Enabled, CleanupOnRevoke: true}
	if c.CleanupOnRevoke != nil {
		pol.CleanupOnRevoke = *c.CleanupOnRevoke
	}
	if c.FilePathPrefixes == nil {
		pol.FilePathPrefixes = []string{DefaultFilePathPrefix}
	} else {
		pol.FilePathPrefixes = append([]string{}, (*c.FilePathPrefixes)...)
	}
	pol.EnvUnits = append([]string{}, c.EnvUnits...)
	pol.TryRestartUnits = append([]string{}, c.TryRestartUnits...)

	if err := validatePolicyPrefixes(pol.FilePathPrefixes, readOnly); err != nil {
		return Policy{}, err
	}
	if err := validatePolicyUnits(pol.EnvUnits, pol.TryRestartUnits); err != nil {
		return Policy{}, err
	}
	return pol, nil
}

func validatePolicyPrefixes(prefixes []string, readOnly ReadOnlyMountFunc) error {
	if len(prefixes) > maxPolicyPrefixes {
		return fmt.Errorf("file_path_prefixes has %d entries; at most %d are allowed", len(prefixes), maxPolicyPrefixes)
	}
	seen := make(map[string]bool, len(prefixes))
	for _, p := range prefixes {
		if err := ValidatePrefix(p); err != nil {
			return err
		}
		if seen[p] {
			return fmt.Errorf("prefix %s is listed twice", p)
		}
		seen[p] = true
	}
	for _, a := range prefixes {
		for _, b := range prefixes {
			if a != b && strings.HasPrefix(b, a) {
				return fmt.Errorf("prefix %s is inside prefix %s; list only one of them", b, a)
			}
		}
	}
	// The mount check last: nothing touches the filesystem for a policy that
	// is already invalid on paper.
	for _, p := range prefixes {
		if readOnly == nil {
			break
		}
		ro, err := readOnly(strings.TrimSuffix(p, "/"))
		if err != nil {
			return fmt.Errorf("prefix %s could not be checked for a read-only mount", p)
		}
		if ro {
			return fmt.Errorf("prefix %s %s", p, readOnlyPrefixText)
		}
	}
	return nil
}

func validatePolicyUnits(envUnits, tryRestart []string) error {
	if len(envUnits) > maxPolicyUnits {
		return fmt.Errorf("env_units has %d entries; at most %d are allowed", len(envUnits), maxPolicyUnits)
	}
	seen := make(map[string]bool, len(envUnits))
	for _, u := range envUnits {
		if !ValidUnitName(u) {
			return fmt.Errorf("env_units entry %s is not a .service unit name or a <name>@.service template", quoteForConfigError(u))
		}
		if UnitDenied(u) {
			return fmt.Errorf("env_units entry %s is a unit Sencai never delivers to", u)
		}
		if seen[u] {
			return fmt.Errorf("env_units entry %s is listed twice", u)
		}
		seen[u] = true
	}
	if len(tryRestart) > maxPolicyUnits {
		return fmt.Errorf("try_restart_units has %d entries; at most %d are allowed", len(tryRestart), maxPolicyUnits)
	}
	seenTry := make(map[string]bool, len(tryRestart))
	for _, u := range tryRestart {
		if !ValidUnitName(u) {
			return fmt.Errorf("try_restart_units entry %s is not a .service unit name or a <name>@.service template", quoteForConfigError(u))
		}
		if seenTry[u] {
			return fmt.Errorf("try_restart_units entry %s is listed twice", u)
		}
		seenTry[u] = true
		if !UnitListContains(envUnits, u) {
			return fmt.Errorf("try_restart_units entry %s is not matched by env_units", u)
		}
	}
	return nil
}

// policyYAMLError renders a decoder error as one line. Only the first of
// several unmarshal errors is kept (the contract reports the first error
// only). Policy contents are configuration, not secrets.
func policyYAMLError(err error) error {
	msg := err.Error()
	var te *yaml.TypeError
	if errors.As(err, &te) && len(te.Errors) > 0 {
		msg = te.Errors[0]
	}
	msg = strings.TrimPrefix(msg, "yaml: ")
	return errors.New("policy file is not valid: " + msg)
}

// configErrorText bounds and flattens an error for config_error.
func configErrorText(err error) string {
	return sanitizeResultText(err.Error(), MaxConfigErrorBytes)
}

// policyErrorSnapshot is the snapshot of a policy that cannot be used.
func policyErrorSnapshot(text string) PolicySnapshot {
	return PolicySnapshot{ConfigError: sanitizeResultText(text, MaxConfigErrorBytes)}
}

// longestPrefix returns the longest configured prefix the path lies strictly
// below, or "" when there is none.
func longestPrefix(prefixes []string, p string) string {
	best := ""
	for _, prefix := range prefixes {
		if PathStrictlyUnder(p, prefix) && len(prefix) > len(best) {
			best = prefix
		}
	}
	return best
}
