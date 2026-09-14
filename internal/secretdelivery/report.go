package secretdelivery

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
)

// The capability report (contract §5.9): what this host allows and what it
// currently holds, sent to the platform so it can refuse a target the host
// would refuse anyway and show whether a delivered file or variable is still
// there.
//
//	{"protocol":1,"agent_version":"0.9.0","enabled":true,"config_error":"",
//	 "file_path_prefixes":["/run/sencai-secrets/"],"env_units":["app.service"],"try_restart_units":[],
//	 "systemd":"available","cleanup_on_revoke":true,"capability_granted_locally":true,
//	 "targets":[{"secret_injection_id":"<doc>","generation":7,"state":"present"}]}
//
// No value, no size, no hash: a target is its injection id, the generation
// the manifest records and a state (present, missing, modified).

// ReportProtocol is the report's protocol number.
const ReportProtocol = 1

const (
	// MaxReportBytes bounds the report JSON (the decoded report_b64), the
	// limit sencai-backend and agent-gateway enforce (§2.9, §4.2).
	MaxReportBytes = 64 << 10

	maxReportAgentVersionBytes = 64
	maxReportPrefixes          = maxPolicyPrefixes
	maxReportUnits             = maxPolicyUnits
)

// Report is the report's JSON shape. Every list is always an array, never
// null.
type Report struct {
	Protocol                 int            `json:"protocol"`
	AgentVersion             string         `json:"agent_version"`
	Enabled                  bool           `json:"enabled"`
	ConfigError              string         `json:"config_error"`
	FilePathPrefixes         []string       `json:"file_path_prefixes"`
	EnvUnits                 []string       `json:"env_units"`
	TryRestartUnits          []string       `json:"try_restart_units"`
	Systemd                  string         `json:"systemd"`
	CleanupOnRevoke          bool           `json:"cleanup_on_revoke"`
	CapabilityGrantedLocally bool           `json:"capability_granted_locally"`
	Targets                  []ReportTarget `json:"targets"`
}

// Report systemd values.
const (
	ReportSystemdAvailable   = "available"
	ReportSystemdUnavailable = "unavailable"
)

// ReportSource is the host state a report is built from. *Host implements it.
type ReportSource interface {
	ReportTargets() ([]ReportTarget, error)
	SystemdAvailable() bool
	ManifestError() string
}

var errReportTooLarge = errors.New("the capability report does not fit in 64 KiB even without targets")

// BuildReport renders the report for a policy snapshot, the host's state and
// whether secret:deliver is granted locally right now.
//
// config_error is the policy's error, or — when the policy has none — the
// manifest's (a manifest this agent cannot read disables delivery, §5.11).
// enabled stays what the policy says, so the platform shows the configuration
// error rather than "set enabled: true".
//
// The report must fit in MaxReportBytes. With every list at its maximum
// (20 prefixes, 50 units in each list, all at their longest) and 500 targets it
// would not, so targets are dropped until it fits: present targets first, and
// among equals the ones with the highest injection ids. A dropped target keeps
// its last state on the platform.
func BuildReport(agentVersion string, snap PolicySnapshot, host ReportSource, capabilityGranted bool) ([]byte, error) {
	r := Report{
		Protocol:                 ReportProtocol,
		AgentVersion:             sanitizeResultText(agentVersion, maxReportAgentVersionBytes),
		Enabled:                  snap.Policy.Enabled,
		ConfigError:              sanitizeResultText(snap.ConfigError, MaxConfigErrorBytes),
		FilePathPrefixes:         boundedList(snap.Policy.FilePathPrefixes, maxReportPrefixes),
		EnvUnits:                 boundedList(snap.Policy.EnvUnits, maxReportUnits),
		TryRestartUnits:          boundedList(snap.Policy.TryRestartUnits, maxReportUnits),
		Systemd:                  ReportSystemdUnavailable,
		CleanupOnRevoke:          snap.Policy.CleanupOnRevoke,
		CapabilityGrantedLocally: capabilityGranted,
		Targets:                  []ReportTarget{},
	}
	if host.SystemdAvailable() {
		r.Systemd = ReportSystemdAvailable
	}
	if r.ConfigError == "" {
		r.ConfigError = host.ManifestError()
	}
	targets, err := host.ReportTargets()
	if err != nil {
		targets = nil
		if r.ConfigError == "" {
			r.ConfigError = ManifestUnreadableError
		}
	}
	if len(targets) > maxReportTargets {
		targets = targets[:maxReportTargets]
	}

	r.Targets = slices.Clone(targets)
	if r.Targets == nil {
		r.Targets = []ReportTarget{}
	}
	body, err := encodeReport(r)
	if err != nil {
		return nil, err
	}
	if len(body) <= MaxReportBytes {
		return body, nil
	}

	// Too large: keep the targets the platform most needs to hear about.
	ranked := slices.Clone(targets)
	slices.SortStableFunc(ranked, func(a, b ReportTarget) int {
		ap, bp := a.State == TargetPresent, b.State == TargetPresent
		switch {
		case ap == bp:
			return 0
		case !ap:
			return -1
		default:
			return 1
		}
	})
	// The largest n such that the report with the first n ranked targets fits.
	lo, hi := 0, len(ranked)
	var best []byte
	for lo <= hi {
		mid := (lo + hi) / 2
		kept := slices.Clone(ranked[:mid])
		slices.SortFunc(kept, func(a, b ReportTarget) int {
			switch {
			case a.SecretInjectionID < b.SecretInjectionID:
				return -1
			case a.SecretInjectionID > b.SecretInjectionID:
				return 1
			}
			return 0
		})
		r.Targets = kept
		if r.Targets == nil {
			r.Targets = []ReportTarget{}
		}
		b, err := encodeReport(r)
		if err != nil {
			return nil, err
		}
		if len(b) <= MaxReportBytes {
			best, lo = b, mid+1
		} else {
			hi = mid - 1
		}
	}
	if best == nil {
		return nil, errReportTooLarge
	}
	return best, nil
}

// encodeReport marshals without HTML escaping, so the bytes that are signed
// are exactly the bytes a reader of the JSON sees, and without the encoder's
// trailing newline.
func encodeReport(r Report) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return nil, errors.New("the capability report could not be encoded")
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func boundedList(in []string, limit int) []string {
	out := slices.Clone(in)
	if len(out) > limit {
		out = out[:limit]
	}
	if out == nil {
		out = []string{}
	}
	return out
}
