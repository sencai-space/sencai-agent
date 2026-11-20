package k8s

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

// RegisterInitialBackoff/RegisterMaxBackoff control registerWithBackoff's
// retry pacing. Package vars, not consts — overridable in tests exactly
// like sencai-agent's own update.DownloadBaseURL convention (see that
// package), so a test exercising "keeps retrying until the backend comes
// up" doesn't have to wait for real wall-clock seconds/minutes.
var (
	RegisterInitialBackoff = 2 * time.Second
	RegisterMaxBackoff     = 60 * time.Second
)

// maxReRegistrationAttempts caps how many times in a row Run will attempt
// to re-register after a heartbeat rejects the current connection token
// (ErrHeartbeatTokenInvalid) before giving up and returning an error. A
// SINGLE re-registration already handles the overwhelmingly common real
// cause (the backend's own record for this agent is gone — deleted via the
// fleet UI, a database restore, a revoked/expired registration situation
// resolved by a fresh token, ...): the very next heartbeat succeeds with
// the freshly issued connection token, and the counter resets. Needing
// MORE than a handful of consecutive re-registrations points at something
// structurally broken (the backend accepting a registration it then
// immediately, repeatedly treats as invalid) that no amount of
// client-side retrying can fix — bounding attempts here matches this
// package's wider "never spin forever on something that can never
// succeed" discipline (see registerWithBackoff's own Permanent()
// handling) and lets the failure surface loudly (a real, visible
// CrashLoopBackOff/non-zero exit an operator can act on) instead of
// looping quietly forever.
const maxReRegistrationAttempts = 5

// ReRegistrationCooldown is the minimum spacing Run enforces between two
// heartbeat-triggered re-registration ATTEMPTS — as opposed to
// registerWithBackoff's own per-attempt retry pacing, which already
// governs transient failures WITHIN a single such attempt. Without this,
// a backend that keeps rejecting freshly issued connection tokens would
// call /register once per HeartbeatInterval forever (default 30s) —
// exactly the flood this mechanism exists to prevent, and one that isn't
// bounded by maxReRegistrationAttempts alone if HeartbeatInterval is set
// low. Decoupling this from HeartbeatInterval (an operator-adjustable,
// per-deployment value) means the anti-flood pacing holds regardless of
// how a given cluster is configured. Package var, not a const — tests
// override it the same way they override RegisterInitialBackoff/
// RegisterMaxBackoff above, so a test proving "this doesn't loop forever"
// doesn't have to wait real wall-clock minutes.
var ReRegistrationCooldown = 5 * time.Minute

// registerWithBackoff retries Register with capped exponential backoff
// (1s → 60s doubling by default, mirroring sencai-agent's own WS
// reconnect backoff convention documented in this repo's CLAUDE.md) — the
// backend "doesn't have to be up right away" at DaemonSet startup, so a transient
// network error or 5xx is worth retrying indefinitely. A *RegisterError
// whose Permanent() is true (4xx — the registration token/cluster name is
// rejected as-is) is never retried: no amount of waiting fixes a bad
// token, so it's returned immediately for the caller to fail loudly
// instead of looping forever on something that can never succeed.
//
// health may be nil (no probe listener wired) — every Health method is a
// no-op on a nil receiver. Each attempt marks progress so that a long
// backend outage, which this function absorbs by design, never reads as a
// wedged process to the liveness probe (see health.go's own header).
//
// The pacing is exponential with jitter (2 s → 60 s, ±25%), the log is rate
// limited (first failure always, then once per FailureLogInterval, plus a line
// when it recovers), and only a rejection that sencai-backend itself
// pronounced is permanent — see RegisterError.Permanent.
func registerWithBackoff(ctx context.Context, backend *BackendClient, params RegisterParams, logger *log.Logger, health *Health) (*RegisterResult, error) {
	backoff := RegisterInitialBackoff
	limiter := newLogLimiter(FailureLogInterval)
	for {
		health.MarkProgress()
		result, err := backend.Register(ctx, params)
		if err == nil {
			limiter.Recovered(logger, "register", "registration")
			return result, nil
		}

		var regErr *RegisterError
		if errors.As(err, &regErr) && regErr.Permanent() {
			return nil, err
		}

		wait := jittered(backoff)
		if wait > RegisterMaxBackoff {
			wait = RegisterMaxBackoff
		}
		limiter.Failure(logger, "register", "registration attempt failed (retrying with backoff, next in about %s): %v", wait.Round(time.Millisecond), err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
		backoff *= 2
		if backoff > RegisterMaxBackoff {
			backoff = RegisterMaxBackoff
		}
	}
}

// Deps bundles Run's dependencies so tests can substitute a
// k8s.io/client-go/kubernetes/fake clientset and an httptest.Server-backed
// BackendClient instead of the real in-cluster ones cmd/k8sagent/main.go
// wires up.
type Deps struct {
	Config       *Config
	Backend      *BackendClient
	Clientset    kubernetes.Interface
	AgentVersion string
	Logger       *log.Logger
	// Health, when non-nil, is updated as the loop registers and
	// heartbeats so the liveness/readiness endpoints answer from real
	// state (see health.go). May be nil — every Mark* call is a no-op on
	// a nil receiver, so a caller that serves no probes needs no changes.
	Health *Health
	// SecretMetadata reads Secret metadata without data, for the
	// k8s_secret.* ownership checks (secretmeta.go). cmd/k8sagent builds
	// it from the in-cluster config. May be nil, in which case every
	// secret command fails with kube_error rather than falling back to a
	// full read of a Secret that may not be ours.
	SecretMetadata SecretMetadataReader

	// secretInjection is the Secret Injection state and capability cache
	// (capability.go). Run builds it from Config when nil; tests set it
	// directly.
	secretInjection *secretInjectionState

	// Dynamic reads and writes TraefikService objects for k8s_traffic.* (traffic.go). nil = those commands answer kube_error.
	Dynamic dynamic.Interface
	// trafficVerifiers holds the per-agent signed-command verifiers; the zero value is ready to use.
	trafficVerifiers *trafficVerifiers

	// creds is where Run publishes (agentId, connectionToken) for the inventory
	// runner (inventory.go). Run builds it when nil; tests set it directly.
	creds *credentialHolder
	// inventory is the cluster-inventory runner. Run builds it from Config when
	// nil (and starts it only when the feature is enabled); tests set it directly.
	inventory *inventoryRunner
}

// Run performs the full register→heartbeat lifecycle described in this
// repo's CLAUDE.md until ctx is cancelled (SIGTERM/SIGINT — see
// cmd/k8sagent/main.go's signal.NotifyContext). It returns nil for a
// clean, requested shutdown. It returns a non-nil error only when
// registration (initial or after a rejected heartbeat) is permanently
// rejected — never for a transient outage, which registerWithBackoff
// already absorbs — so cmd/k8sagent/main.go can exit non-zero and let
// Kubernetes surface the failure as CrashLoopBackOff instead of leaving a
// pod stuck Running forever, doing nothing, exactly the failure mode this
// package exists to close (see package doc comment).
func Run(ctx context.Context, d Deps) error {
	kubernetesVersion := ServerVersion(ctx, d.Clientset, d.Logger)
	ns := namespaceOrDefault(d.Config.Namespace)

	// Built once per process: it logs the Secret Injection configuration
	// outcome (loudly when it was refused) and caches the capability
	// report the heartbeat carries. Never fatal — see
	// parseSecretInjectionConfig.
	if d.secretInjection == nil {
		d.secretInjection = newSecretInjectionState(d.Config, d.Logger)
	}

	// The inventory runner is built always (its capability report goes on every heartbeat, also when the feature is off)
	// but started only when SENCAI_INVENTORY_ENABLED is true: with the feature off there is no goroutine and no request.
	// It has its own goroutine and never touches Health (inventory.go).
	if d.creds == nil {
		d.creds = &credentialHolder{}
	}
	if d.trafficVerifiers == nil {
		d.trafficVerifiers = &trafficVerifiers{}
	}
	if d.inventory == nil {
		d.inventory = newInventoryRunnerFromDeps(d)
	}
	d.inventory.Start(ctx)

	registerParams := RegisterParams{
		RegistrationToken: d.Config.RegistrationToken,
		ClusterName:       d.Config.ClusterName,
		OrganisationID:    d.Config.OrganisationID,
		Namespace:         d.Config.Namespace,
		AgentVersion:      d.AgentVersion,
		KubernetesVersion: kubernetesVersion,
	}

	var agentID, connectionToken string

	// Prefer an identity persisted by a previous run over registering
	// fresh — this is the whole point of this mechanism (see identity.go's
	// own doc comment): a restart must not mint a brand-new cluster record
	// and must not depend on the one-time registration token still being
	// valid (it may have long since expired, or been revoked, once this
	// agent is already registered — that's fine, it's never needed
	// again unless the persisted identity itself turns out to be stale,
	// see the ErrHeartbeatTokenInvalid handling below).
	identity, loadErr := LoadIdentity(ctx, d.Clientset, ns, d.Config.IdentitySecretName)
	if loadErr != nil {
		// A genuine Kubernetes API problem reading our own Secret (as
		// opposed to it simply not existing yet, which LoadIdentity
		// reports as (nil, nil) with no error) — fall back to registering
		// fresh rather than aborting startup: a fresh registration is
		// always a safe, if suboptimal, recovery, and refusing to start
		// over a Secret-read glitch would reintroduce exactly the
		// unnecessary-crash failure mode this whole mechanism exists to
		// close.
		d.Logger.Printf("failed to read persisted identity Secret %s/%s (will register fresh): %v", ns, d.Config.IdentitySecretName, loadErr)
	}

	if identity != nil {
		agentID, connectionToken = identity.AgentID, identity.ConnectionToken
		d.creds.Set(agentID, connectionToken)
		d.Logger.Printf("reusing persisted identity: agent_id=%s (skipping registration)", agentID)
		// A reused identity is just as much "this agent has an identity"
		// as a fresh registration is — readiness must not stay false for
		// the entire lifetime of a pod that skipped registration.
		d.Health.MarkRegistered()
	} else {
		result, err := registerWithBackoff(ctx, d.Backend, registerParams, d.Logger, d.Health)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return fmt.Errorf("initial registration failed: %w", err)
		}
		agentID, connectionToken = result.AgentID, result.ConnectionToken
		d.creds.Set(agentID, connectionToken)
		d.Health.MarkRegistered()
		d.Logger.Printf("registered: agent_id=%s cluster=%s", agentID, result.ClusterName)
		if serr := SaveIdentity(ctx, d.Clientset, ns, d.Config.IdentitySecretName, Identity{AgentID: agentID, ConnectionToken: connectionToken}); serr != nil {
			// Best-effort — see SaveIdentity's own doc comment. Worst
			// case, the next restart just fails to find a valid identity
			// and registers again, same as every restart did before this
			// mechanism existed.
			d.Logger.Printf("failed to persist identity Secret %s/%s (a future restart will register again): %v", ns, d.Config.IdentitySecretName, serr)
		}
	}

	ticker := time.NewTicker(d.Config.HeartbeatInterval)
	defer ticker.Stop()

	// reRegistrationAttempts counts consecutive heartbeat ticks that
	// needed a re-registration, in a row, with no successful heartbeat in
	// between — reset to 0 on any successful heartbeat. lastReRegistrationAt
	// paces re-registration ATTEMPTS at least ReRegistrationCooldown apart.
	// See maxReRegistrationAttempts/ReRegistrationCooldown's own doc
	// comments above for the full reasoning.
	var reRegistrationAttempts int
	var lastReRegistrationAt time.Time

	// Failed heartbeats are paced (exponential, jittered, capped) and logged
	// rate-limited, so a backend that is still starting is neither hammered
	// by every cluster on every tick nor allowed to fill the log.
	hbBackoff := newFailureBackoff(HeartbeatFailureInitialBackoff, HeartbeatFailureMaxBackoff)
	hbLog := newLogLimiter(FailureLogInterval)

	for {
		select {
		case <-ctx.Done():
			d.Logger.Println("shutting down (context cancelled)")
			return nil
		case <-ticker.C:
			// The loop is alive on every tick, including the ones skipped
			// below: liveness asks "is the process wedged", not "is the
			// backend up" (health.go).
			d.Health.MarkProgress()
			if hbBackoff.Held(time.Now()) {
				continue
			}
			m := Collect(ctx, d.Clientset, d.Logger)
			// Refreshed at most every few minutes and bounded to a 10s
			// budget (capability.go), so it cannot hold the heartbeat back
			// for longer than that.
			report := d.secretInjection.Report(ctx, d.Clientset)
			d.Backend.SetTrafficReport(d.Config.Traffic.Report())
			commands, hbErr := d.Backend.Heartbeat(ctx, agentID, connectionToken, m, d.AgentVersion, report, d.inventory.Report())
			// Record the real outcome — including ErrHeartbeatTokenInvalid
			// and any other failure — before the switch below decides what
			// to do about it. Readiness must reflect "the backend accepted
			// a heartbeat", not "we managed to send one".
			d.Health.MarkHeartbeat(hbErr)

			switch {
			case hbErr == nil:
				reRegistrationAttempts = 0
				hbBackoff.Reset()
				hbLog.Recovered(d.Logger, "heartbeat", "heartbeat")
				d.Logger.Printf("heartbeat ok: nodes=%s pods=%s namespaces=%s kubernetes_version=%q",
					fmtCount(m.NodeCount), fmtCount(m.PodCount), fmtCount(m.NamespaceCount), m.KubernetesVersion)
				// Commands ride the heartbeat response (commands.go). Run
				// them INLINE on the heartbeat goroutine rather than
				// spawning per command: that bounds how much work one
				// cluster can have in flight to a single batch, and makes
				// "the agent is busy" visible as a late heartbeat instead of
				// as an unbounded pile of goroutines nobody is counting.
				if len(commands) > 0 {
					d.runCommands(ctx, agentID, connectionToken, commands)
				}

			case errors.Is(hbErr, ErrHeartbeatTokenInvalid):
				if !lastReRegistrationAt.IsZero() {
					if remaining := ReRegistrationCooldown - time.Since(lastReRegistrationAt); remaining > 0 {
						d.Logger.Printf("heartbeat rejected (token invalid or agent record gone) — re-registration on cooldown (%s remaining), waiting for a later tick: %v",
							remaining.Round(time.Second), hbErr)
						continue
					}
				}
				reRegistrationAttempts++
				if reRegistrationAttempts > maxReRegistrationAttempts {
					return fmt.Errorf("giving up after %d consecutive re-registration attempts triggered by heartbeat rejection — "+
						"the backend keeps rejecting a freshly issued connection token, which retrying can never fix on its own; "+
						"check this cluster's k8s-agent record on the backend (%w)", maxReRegistrationAttempts, hbErr)
				}
				lastReRegistrationAt = time.Now()
				d.Logger.Printf("heartbeat rejected (token invalid or agent record gone) — re-registering (attempt %d/%d): %v",
					reRegistrationAttempts, maxReRegistrationAttempts, hbErr)
				newResult, rerr := registerWithBackoff(ctx, d.Backend, registerParams, d.Logger, d.Health)
				if rerr != nil {
					if errors.Is(rerr, context.Canceled) {
						return nil
					}
					var regErr *RegisterError
					if errors.As(rerr, &regErr) && regErr.Permanent() {
						return fmt.Errorf("re-registration permanently rejected, giving up: %w", rerr)
					}
					// Re-registration failed without being permanently
					// rejected. registerWithBackoff already absorbs
					// transient failures internally — it returns only on
					// success, on a Permanent() 4xx (handled just above),
					// or on ctx.Err() — so in practice reaching here means
					// the context ended mid-attempt, and the next select
					// will see ctx.Done() and shut down cleanly. Either
					// way, don't spin a second retry loop inside this tick.
					//
					// NB: an earlier version of this comment claimed the
					// outer heartbeat ticker paces the next attempt, "so
					// this naturally rate-limits to once per
					// HeartbeatInterval". That stopped being true when
					// ReRegistrationCooldown/maxReRegistrationAttempts were
					// added, and it is the wrong thing to believe about a
					// guardrail: reRegistrationAttempts was already
					// incremented and lastReRegistrationAt already stamped
					// ABOVE, before the attempt, so this failure counts
					// against the bound and the next attempt is gated by
					// the cooldown — not by HeartbeatInterval, which an
					// operator can set arbitrarily low.
					d.Logger.Printf("re-registration failed, will retry after the re-registration cooldown: %v", rerr)
					continue
				}
				agentID, connectionToken = newResult.AgentID, newResult.ConnectionToken
				// The inventory runner reads its credentials from this holder for every request: without this the
				// runner would keep sending the dead token until the pod restarts.
				d.creds.Set(agentID, connectionToken)
				d.Health.MarkRegistered()
				d.Logger.Printf("re-registered: agent_id=%s", agentID)
				if serr := SaveIdentity(ctx, d.Clientset, ns, d.Config.IdentitySecretName, Identity{AgentID: agentID, ConnectionToken: connectionToken}); serr != nil {
					d.Logger.Printf("failed to persist identity Secret %s/%s after re-registration (a future restart will register again): %v", ns, d.Config.IdentitySecretName, serr)
				}

			default:
				// Network error, 5xx, or an answer that is not
				// sencai-backend's (ErrNotFromBackend: an ingress or the
				// frontend proxy answering while the API is not up). None of them says anything about
				// the token, so the identity is kept and the loop goes on.
				wait := hbBackoff.Failed(time.Now())
				hbLog.Failure(d.Logger, "heartbeat", "heartbeat failed (identity kept, next attempt in about %s): %v", wait.Round(time.Second), hbErr)
			}
		}
	}
}

// newInventoryRunnerFromDeps builds the inventory runner from what Run already has. A clientset without a REST transport
// (client-go's fake) yields a runner with no Kubernetes reader, which reports itself as failed instead of collecting.
func newInventoryRunnerFromDeps(d Deps) *inventoryRunner {
	var kr kubeReader
	if d.Config.Inventory.Enabled {
		var err error
		if kr, err = newRESTKubeReader(d.Clientset); err != nil {
			d.Logger.Printf("inventory: %v", err)
			kr = nil
		}
	}
	return newInventoryRunner(inventoryDeps{
		Config:       d.Config.Inventory,
		APIURL:       d.Config.APIURL,
		AgentVersion: d.AgentVersion,
		Creds:        d.creds,
		Kube:         kr,
		KubeVersion: func(ctx context.Context) string {
			return ServerVersion(ctx, d.Clientset, d.Logger)
		},
		Logger: d.Logger,
	})
}

func fmtCount(n *int32) string {
	if n == nil {
		return "n/a"
	}
	return strconv.Itoa(int(*n))
}
