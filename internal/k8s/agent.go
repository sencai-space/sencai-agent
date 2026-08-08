package k8s

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"time"

	"k8s.io/client-go/kubernetes"
)

// RegisterInitialBackoff/RegisterMaxBackoff control registerWithBackoff's
// retry pacing. Package vars, not consts — overridable in tests exactly
// like sencai-agent's own update.DownloadBaseURL convention (see that
// package), so a test exercising "keeps retrying until the backend comes
// up" doesn't have to wait for real wall-clock seconds/minutes.
var (
	RegisterInitialBackoff = 1 * time.Second
	RegisterMaxBackoff     = 60 * time.Second
)

// registerWithBackoff retries Register with capped exponential backoff
// (1s → 60s doubling by default, mirroring sencai-agent's own WS
// reconnect backoff convention documented in this repo's CLAUDE.md) — the
// backend "nemusí být hned nahoře" at DaemonSet startup, so a transient
// network error or 5xx is worth retrying indefinitely. A *RegisterError
// whose Permanent() is true (4xx — the registration token/cluster name is
// rejected as-is) is never retried: no amount of waiting fixes a bad
// token, so it's returned immediately for the caller to fail loudly
// instead of looping forever on something that can never succeed.
func registerWithBackoff(ctx context.Context, backend *BackendClient, params RegisterParams, logger *log.Logger) (*RegisterResult, error) {
	backoff := RegisterInitialBackoff
	for {
		result, err := backend.Register(ctx, params)
		if err == nil {
			return result, nil
		}

		var regErr *RegisterError
		if errors.As(err, &regErr) && regErr.Permanent() {
			return nil, err
		}

		logger.Printf("registration attempt failed (retrying in %s): %v", backoff, err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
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

	registerParams := RegisterParams{
		RegistrationToken: d.Config.RegistrationToken,
		ClusterName:       d.Config.ClusterName,
		OrganisationID:    d.Config.OrganisationID,
		Namespace:         d.Config.Namespace,
		AgentVersion:      d.AgentVersion,
		KubernetesVersion: kubernetesVersion,
	}

	result, err := registerWithBackoff(ctx, d.Backend, registerParams, d.Logger)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return fmt.Errorf("initial registration failed: %w", err)
	}
	agentID, connectionToken := result.AgentID, result.ConnectionToken
	d.Logger.Printf("registered: agent_id=%s cluster=%s", agentID, result.ClusterName)

	ticker := time.NewTicker(d.Config.HeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			d.Logger.Println("shutting down (context cancelled)")
			return nil
		case <-ticker.C:
			m := Collect(ctx, d.Clientset, d.Logger)
			hbErr := d.Backend.Heartbeat(ctx, agentID, connectionToken, m, d.AgentVersion)

			switch {
			case hbErr == nil:
				d.Logger.Printf("heartbeat ok: nodes=%s pods=%s namespaces=%s kubernetes_version=%q",
					fmtCount(m.NodeCount), fmtCount(m.PodCount), fmtCount(m.NamespaceCount), m.KubernetesVersion)

			case errors.Is(hbErr, ErrHeartbeatTokenInvalid):
				d.Logger.Printf("heartbeat rejected (token invalid or agent record gone) — re-registering: %v", hbErr)
				newResult, rerr := registerWithBackoff(ctx, d.Backend, registerParams, d.Logger)
				if rerr != nil {
					if errors.Is(rerr, context.Canceled) {
						return nil
					}
					var regErr *RegisterError
					if errors.As(rerr, &regErr) && regErr.Permanent() {
						return fmt.Errorf("re-registration permanently rejected, giving up: %w", rerr)
					}
					// Transient failure re-registering — don't spin a
					// second retry loop inside this tick; the outer
					// heartbeat ticker already paces the next attempt,
					// so this naturally rate-limits to once per
					// HeartbeatInterval rather than busy-looping.
					d.Logger.Printf("re-registration failed, will retry at next heartbeat tick: %v", rerr)
					continue
				}
				agentID, connectionToken = newResult.AgentID, newResult.ConnectionToken
				d.Logger.Printf("re-registered: agent_id=%s", agentID)

			default:
				d.Logger.Printf("heartbeat failed: %v", hbErr)
			}
		}
	}
}

func fmtCount(n *int32) string {
	if n == nil {
		return "n/a"
	}
	return strconv.Itoa(int(*n))
}
