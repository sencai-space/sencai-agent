package k8s

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
)

// defaultHeartbeatIntervalSeconds matches k8s-agent's own Helm
// chart/flat manifest ConfigMap default (SENCAI_HEARTBEAT_INTERVAL: "30").
const defaultHeartbeatIntervalSeconds = 30

// defaultIdentitySecretName matches k8s-agent's own Helm chart/flat
// manifest default for the Secret this agent uses to persist its
// registration identity (agentId + connectionToken) across restarts — see
// identity.go's own doc comment for why this exists. A fixed, well-known
// default lets the flat manifest (which has no Helm release-name
// templating) work without setting SENCAI_IDENTITY_SECRET_NAME at all; the
// Helm chart sets it explicitly to a release-name-prefixed value so
// multiple releases in the same namespace never collide.
const defaultIdentitySecretName = "sencai-agent-identity"

// Config is this binary's env-derived configuration. Field names below
// are chosen for Go readability; the env var names LoadConfig actually
// reads are fixed by k8s-agent's already-deployed Helm chart/flat
// manifest (see that repo's manifest/sencai-agent-daemonset.yaml
// ConfigMap+Secret) — this binary must never require renaming any of
// them, or every existing deployment silently breaks on the next image
// upgrade with no manifest change to blame.
type Config struct {
	// APIURL is sencai-backend's base URL (SENCAI_API_URL), e.g.
	// "https://app.sencai.space". Required.
	APIURL string
	// ClusterName is this cluster's human-readable name
	// (SENCAI_CLUSTER_NAME). Required.
	ClusterName string
	// OrganisationID is the target organisation's documentId
	// (SENCAI_ORGANISATION_ID). Optional as of 2026-08-08 — the real
	// registration token already resolves the target organisation
	// authoritatively; when set, it is only ever used server-side as a
	// consistency check against that derived org (see sencai-backend's
	// internal/k8sagent/handler.go RegisterHandler doc comment).
	OrganisationID string
	// RegistrationToken is the one-time-use-until-revoked, org-scoped
	// registration secret (SENCAI_REGISTRATION_TOKEN). Required. Never
	// logged.
	RegistrationToken string
	// Namespace is where this agent believes it's deployed
	// (SENCAI_NAMESPACE). Optional — the backend defaults to
	// "sencai-system" server-side when empty/omitted.
	Namespace string
	// HeartbeatInterval is how often Run sends a heartbeat
	// (SENCAI_HEARTBEAT_INTERVAL, seconds). Defaults to 30s.
	HeartbeatInterval time.Duration
	// IdentitySecretName is the name of the Kubernetes Secret, in this
	// agent's own namespace (see Namespace above), used to persist the
	// registration identity (agentId + connectionToken) across restarts
	// (SENCAI_IDENTITY_SECRET_NAME). Optional — defaults to
	// defaultIdentitySecretName. Never empty after LoadConfig returns.
	IdentitySecretName string
	// HealthAddr is the listen address for the liveness/readiness probe
	// endpoints (SENCAI_HEALTH_ADDR, e.g. ":8081"). Optional — defaults
	// to defaultHealthAddr. An explicitly EMPTY value disables the
	// listener entirely (os.LookupEnv, not os.Getenv, is what lets
	// "set to empty" mean something different from "not set"), which is
	// only sensible for a deployment that also removes the probes.
	HealthAddr string
	// SecretInjection is the opt-in for writing Kubernetes Secrets on the
	// platform's behalf (SENCAI_SECRET_INJECTION_ENABLED and
	// SENCAI_SECRET_INJECTION_NAMESPACES). Unlike every field above, a bad
	// value here is NEVER a LoadConfig error — see
	// parseSecretInjectionConfig for why.
	SecretInjection SecretInjectionConfig
	// Traffic is the opt-in for switching traffic between two versions of a service (SENCAI_TRAFFIC_*, traffic.go).
	Traffic TrafficConfig
	// Inventory is the opt-in for the cluster inventory (SENCAI_INVENTORY_*, inventory_config.go). Like SecretInjection,
	// a bad value is NEVER a LoadConfig error: the feature stays off and the reason is reported on the heartbeat.
	Inventory InventoryConfig
}

// SecretInjectionConfig is the parsed Secret Injection opt-in.
//
// The namespace list is the agent's own, local gate: every k8s_secret.*
// command is checked against it before anything else happens, whatever the
// backend believes the scope to be. The Helm chart grants RBAC for exactly
// these namespaces, so the two are meant to agree, but the agent never
// relies on that — a Role applied by hand to one more namespace does not
// widen what this binary will touch.
type SecretInjectionConfig struct {
	// Enabled is true only when SENCAI_SECRET_INJECTION_ENABLED parsed as
	// true AND the namespace list was valid. Any ConfigError forces false.
	Enabled bool
	// Namespaces is the validated, sorted allow-list. Empty whenever
	// Enabled is false.
	Namespaces []string
	// ConfigError explains why the feature is off when the operator
	// evidently meant to configure it. Reported in the heartbeat, so the
	// platform UI can say "config error" instead of "disabled".
	ConfigError string
}

// maxSecretInjectionNamespaces matches the Helm chart's own render-time
// limit. A list longer than this is almost certainly a mistake (a whole
// cluster pasted in), and each entry costs five API calls per capability
// refresh.
const maxSecretInjectionNamespaces = 50

// maxConfigErrorLen bounds the configError string carried on every
// heartbeat. The text names the offending entry, and an entry is operator
// input of any length.
const maxConfigErrorLen = 255

// isProtectedNamespace reports whether ns may never hold an injected
// Secret. kube-* (kube-system, kube-public, kube-node-lease and anything a
// distribution adds under that prefix) belongs to the cluster itself; the
// agent's own namespace holds its identity Secret, and letting injected
// Secrets live next to it would put the agent's credential one bad command
// away from being overwritten. The chart and the backend refuse the same
// set, but this check is the one that runs where the write happens.
func isProtectedNamespace(ns, ownNamespace string) bool {
	return strings.HasPrefix(ns, "kube-") || ns == ownNamespace
}

// parseSecretInjectionConfig validates the two Secret Injection variables.
//
// It never returns an error, on purpose: an invalid value turns the FEATURE
// off and records why, while monitoring keeps running. A typo in an opt-in
// feature must not become a CrashLoopBackOff of the whole agent — that
// would take the cluster's heartbeat down over something the operator can
// see and fix in the platform UI, where the ConfigError is shown.
//
// Rules (the Helm chart enforces the same ones at render time):
//   - SENCAI_SECRET_INJECTION_ENABLED is a boolean; unset or empty is false;
//   - namespaces are comma-separated DNS-1123 labels, at most 50, no
//     duplicates, none of them protected (see isProtectedNamespace);
//   - enabled with no namespaces, or namespaces without enabled, is an
//     error rather than a silent guess at which half the operator meant.
func parseSecretInjectionConfig(enabledRaw, namespacesRaw, ownNamespace string) SecretInjectionConfig {
	fail := func(format string, args ...any) SecretInjectionConfig {
		return SecretInjectionConfig{ConfigError: truncateText(fmt.Sprintf(format, args...), maxConfigErrorLen)}
	}

	enabled := false
	if v := strings.TrimSpace(enabledRaw); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fail("SENCAI_SECRET_INJECTION_ENABLED=%q is not a boolean (use \"true\" or \"false\")", v)
		}
		enabled = b
	}

	var namespaces []string
	seen := map[string]bool{}
	for _, raw := range strings.Split(namespacesRaw, ",") {
		ns := strings.TrimSpace(raw)
		if ns == "" {
			// Tolerated: a trailing comma or ", ," carries no intent.
			continue
		}
		if errs := validation.IsDNS1123Label(ns); len(errs) > 0 {
			return fail("SENCAI_SECRET_INJECTION_NAMESPACES entry %q is not a valid namespace name: %s", ns, strings.Join(errs, "; "))
		}
		if isProtectedNamespace(ns, ownNamespace) {
			return fail("SENCAI_SECRET_INJECTION_NAMESPACES entry %q is refused: kube-* namespaces and the agent's own namespace (%s) never receive injected Secrets", ns, ownNamespace)
		}
		if seen[ns] {
			return fail("SENCAI_SECRET_INJECTION_NAMESPACES lists %q more than once", ns)
		}
		seen[ns] = true
		namespaces = append(namespaces, ns)
		if len(namespaces) > maxSecretInjectionNamespaces {
			return fail("SENCAI_SECRET_INJECTION_NAMESPACES lists more than %d namespaces", maxSecretInjectionNamespaces)
		}
	}

	switch {
	case enabled && len(namespaces) == 0:
		return fail("SENCAI_SECRET_INJECTION_ENABLED is true but SENCAI_SECRET_INJECTION_NAMESPACES names no namespace — nothing could ever be injected")
	case !enabled && len(namespaces) > 0:
		return fail("SENCAI_SECRET_INJECTION_NAMESPACES is set but SENCAI_SECRET_INJECTION_ENABLED is not true — secret injection stays off")
	case !enabled:
		return SecretInjectionConfig{}
	}

	sort.Strings(namespaces)
	return SecretInjectionConfig{Enabled: true, Namespaces: namespaces}
}

// truncateText cuts s to at most max bytes without leaving a partial rune.
func truncateText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "") + "…"
}

// LoadConfig reads Config from the environment and validates it
// fail-closed: a missing SENCAI_API_URL, SENCAI_CLUSTER_NAME, or
// SENCAI_REGISTRATION_TOKEN — or a SENCAI_HEARTBEAT_INTERVAL set to
// something that doesn't parse as a positive number of seconds — is a
// hard error, never a silently-degraded default. This discipline is the
// entire reason this package exists (see package doc comment): the
// previous state of the world was a DaemonSet running forever, reporting
// healthy, having never read its own configuration at all. LoadConfig
// must never let that class of failure happen again by tolerating a
// missing/malformed critical setting and looping anyway.
func LoadConfig() (*Config, error) {
	apiURL := os.Getenv("SENCAI_API_URL")
	clusterName := os.Getenv("SENCAI_CLUSTER_NAME")
	registrationToken := os.Getenv("SENCAI_REGISTRATION_TOKEN")

	var missing []string
	if apiURL == "" {
		missing = append(missing, "SENCAI_API_URL")
	}
	if clusterName == "" {
		missing = append(missing, "SENCAI_CLUSTER_NAME")
	}
	if registrationToken == "" {
		missing = append(missing, "SENCAI_REGISTRATION_TOKEN")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("missing required environment variable(s): %s — refusing to start "+
			"rather than run a loop that can never successfully register (see k8s-agent's Helm "+
			"chart/flat manifest for how these are meant to be set)", strings.Join(missing, ", "))
	}

	if parsed, err := url.Parse(apiURL); err != nil || parsed.Scheme == "" || parsed.Host == "" {
		// redactURL, not apiURL: cmd/k8sagent hands this error straight to
		// log.Fatalf, and the URLs that reach this branch are by definition
		// the malformed ones — including "svc:pw@host" (no scheme, so
		// url.Parse yields an opaque URL with no userinfo to strip) and
		// "http://svc:pw@host:notaport" (url.Parse fails outright). Both
		// carry a live basic-auth password into the pod log otherwise.
		return nil, fmt.Errorf("SENCAI_API_URL %q is not a valid absolute URL", redactURL(apiURL))
	}

	// VULN-72: the registration token, the connection token of every heartbeat and the sealed Secret material all travel to
	// SENCAI_API_URL, so a plain http:// URL to a host outside the cluster would put them on the wire in clear. Refuse it at
	// startup instead of letting every request carry them: https is accepted anywhere, http only to loopback and to an
	// in-cluster Service name (*.svc, *.svc.cluster.local), the same rule material.go applies to secret material. Any other
	// scheme is not a Sencai API URL at all.
	if !materialTransportAllowed(apiURL) {
		return nil, fmt.Errorf("SENCAI_API_URL %q must be https:// (plain http:// is accepted only for localhost and in-cluster "+
			"*.svc / *.svc.cluster.local Service names): the registration and connection tokens travel to it — refusing to start", redactURL(apiURL))
	}

	interval := defaultHeartbeatIntervalSeconds
	if raw := os.Getenv("SENCAI_HEARTBEAT_INTERVAL"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("SENCAI_HEARTBEAT_INTERVAL %q must be a positive integer number of seconds", raw)
		}
		interval = n
	}

	identitySecretName := os.Getenv("SENCAI_IDENTITY_SECRET_NAME")
	if identitySecretName == "" {
		identitySecretName = defaultIdentitySecretName
	}

	// LookupEnv, not Getenv: an operator who deliberately sets
	// SENCAI_HEALTH_ADDR="" is asking for no probe listener at all (and
	// must remove the probes from their manifest to match), which is a
	// different intent from never having set the variable — the latter
	// gets the default so a stock deployment's probes work with no extra
	// configuration.
	healthAddr := defaultHealthAddr
	if raw, ok := os.LookupEnv("SENCAI_HEALTH_ADDR"); ok {
		healthAddr = raw
	}
	if healthAddr != "" {
		// SplitHostPort alone is NOT validation: it only splits on the last
		// colon and never looks at what follows it. ":abc", ":-1", ":0" and
		// even ":" all come back with err == nil, so a config that looked
		// fail-closed accepted every one of them. The port has to be checked
		// explicitly.
		//
		// This matters more than a typo usually would, because none of those
		// values produces a loud failure downstream. cmd/k8sagent treats a
		// bind error as non-fatal on purpose (killing a working agent over a
		// port conflict is the worse outcome), so ":abc" gives a pod that
		// runs, logs one line, and fails every probe. ":0" is worse still:
		// it BINDS, successfully, to a random ephemeral port — the startup
		// log says the listener is up, and the kubelet keeps probing 8081
		// where nothing answers, restarting the pod forever for a reason the
		// logs actively contradict.
		_, port, err := net.SplitHostPort(healthAddr)
		if err != nil {
			return nil, fmt.Errorf("SENCAI_HEALTH_ADDR %q must be a host:port listen address (e.g. \":8081\"), "+
				"or explicitly empty to disable the liveness/readiness listener: %w", healthAddr, err)
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("SENCAI_HEALTH_ADDR %q has port %q, which is not a number between 1 and 65535 — "+
				"refusing to start rather than run with a listener that binds somewhere unexpected (or not at all) "+
				"while the manifest's probes keep pointing at the configured port", healthAddr, port)
		}
	}

	namespace := os.Getenv("SENCAI_NAMESPACE")

	return &Config{
		APIURL:             apiURL,
		ClusterName:        clusterName,
		OrganisationID:     os.Getenv("SENCAI_ORGANISATION_ID"),
		RegistrationToken:  registrationToken,
		Namespace:          namespace,
		HeartbeatInterval:  time.Duration(interval) * time.Second,
		IdentitySecretName: identitySecretName,
		HealthAddr:         healthAddr,
		SecretInjection: parseSecretInjectionConfig(
			os.Getenv("SENCAI_SECRET_INJECTION_ENABLED"),
			os.Getenv("SENCAI_SECRET_INJECTION_NAMESPACES"),
			namespaceOrDefault(namespace),
		),
		Traffic: parseTrafficConfig(
			os.Getenv("SENCAI_TRAFFIC_ENABLED"),
			os.Getenv("SENCAI_TRAFFIC_ALLOW"),
			namespaceOrDefault(namespace),
		),
		Inventory: parseInventoryConfig(os.LookupEnv),
	}, nil
}

// StartupLogLine renders the single line cmd/k8sagent logs before handing
// off to Run — the very first line in every pod's log, on every restart.
//
// It lives here, next to the Config it renders, rather than as a Printf in
// main(), for one reason: main() is not reachable from a test (it exits at
// rest.InClusterConfig long before it would log anything), so a Printf
// there can only ever be guarded by a test that re-types the same format
// string and asserts on its own copy. This function is the real thing the
// binary calls, so TestAPIURLPasswordNeverReachesLog asserts on real
// output. APIURL goes through redactURL for the reason redact.go explains.
func (c *Config) StartupLogLine(agentVersion string) string {
	return fmt.Sprintf("starting: version=%s cluster=%s api=%s heartbeat_interval=%s",
		agentVersion, c.ClusterName, redactURL(c.APIURL), c.HeartbeatInterval)
}
