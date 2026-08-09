package k8s

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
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

	return &Config{
		APIURL:             apiURL,
		ClusterName:        clusterName,
		OrganisationID:     os.Getenv("SENCAI_ORGANISATION_ID"),
		RegistrationToken:  registrationToken,
		Namespace:          os.Getenv("SENCAI_NAMESPACE"),
		HeartbeatInterval:  time.Duration(interval) * time.Second,
		IdentitySecretName: identitySecretName,
		HealthAddr:         healthAddr,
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
