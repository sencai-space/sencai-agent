// Command k8sagent is the in-cluster Kubernetes fleet monitoring agent —
// the client this repo's own package doc comment (internal/k8s) explains
// k8s-agent's DaemonSet has been missing since it was first deployed.
//
// Built and shipped as a SEPARATE image from the host-fleet sencai-agent
// binary (package main at the repo root, cmd/{enroll,start,status,update}.go)
// — see Dockerfile.k8sagent. The two share this module/go.sum but nothing
// else at runtime: this binary never touches agent-gateway, mTLS
// certificates, or /etc/sencai-agent — it only ever talks to
// sencai-backend's /api/v1/k8s-agents/* HTTP contract (internal/k8s) and
// the in-cluster Kubernetes API (client-go, rest.InClusterConfig).
//
// Deployed by the sibling k8s-agent repo's Helm chart
// (helm/sencai-agent/templates/deployment.yaml) or flat manifest
// (manifest/sencai-agent-deployment.yaml) as a single-replica Deployment
// — this binary reads exactly the env var names those manifests already
// set (internal/k8s/config.go's LoadConfig). (Both were DaemonSets, and
// this comment named the old filenames, until 2026-08-08; one pod per
// node produced one independent cluster registration per node.)
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/sencai/sencai-agent/internal/k8s"
)

// AgentVersion mirrors cmd.AgentVersion's own ldflags-override convention
// (see that package's doc comment for the full rationale) — a distinct
// var because this binary has its own main package / build target
// (Dockerfile.k8sagent), not cmd.AgentVersion's cobra command tree.
// Overridden at build time via
// -ldflags "-X main.AgentVersion=<version>".
var AgentVersion = "0.1.0-dev"

func main() {
	logger := log.New(os.Stderr, "k8s-agent: ", log.LstdFlags)

	cfg, err := k8s.LoadConfig()
	if err != nil {
		// Fail-closed: a misconfigured agent must exit loudly (non-zero,
		// visible as CrashLoopBackOff via `kubectl get pods`), never sit
		// Running forever having never even tried to register — see
		// internal/k8s's package doc comment for exactly the failure
		// mode this refusal exists to prevent.
		logger.Fatalf("fatal: %v", err)
	}

	restConfig, err := rest.InClusterConfig()
	if err != nil {
		logger.Fatalf("fatal: not running in-cluster (rest.InClusterConfig failed): %v — this binary is "+
			"only meant to run as a Kubernetes pod with a mounted ServiceAccount token", err)
	}
	clientset, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		logger.Fatalf("fatal: build Kubernetes clientset: %v", err)
	}
	// Dynamic client for the Traefik objects of k8s_traffic.* (internal/k8s/traffic.go). Not fatal on failure: those commands
	// then answer kube_error and monitoring continues.
	var dynClient dynamic.Interface // stays a bare nil interface on failure: a typed nil would pass Deps.Dynamic == nil checks
	if dc, derr := dynamic.NewForConfig(restConfig); derr != nil {
		logger.Printf("ERROR: build Kubernetes dynamic client: %v — k8s_traffic.* commands will fail until this is fixed (monitoring continues)", derr)
	} else {
		dynClient = dc
	}
	// Metadata-only Secret reads for Secret Injection's ownership checks
	// (internal/k8s/secretmeta.go). Not fatal on failure: monitoring does
	// not need it, and a nil reader makes every secret command fail loudly
	// with kube_error instead of taking the whole agent down.
	secretMetadata, err := k8s.NewSecretMetadataReader(restConfig)
	if err != nil {
		logger.Printf("ERROR: %v — k8s_secret.* commands will fail until this is fixed (monitoring continues)", err)
		secretMetadata = nil
	}

	// SIGTERM/SIGINT — Kubernetes sends SIGTERM on pod termination
	// (rollout, node drain, scale-down); cancelling ctx lets Run finish
	// its current tick and exit cleanly instead of being killed mid-request.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	backend := k8s.NewBackendClient(cfg.APIURL, nil, AgentVersion)

	// Liveness/readiness probe listener (see internal/k8s/health.go for
	// why this binary has an HTTP surface at all, and why the answers are
	// computed rather than a static 200). Started before Run so the very
	// first probe after container start gets a real "not registered yet"
	// answer instead of a connection refused.
	health := k8s.NewHealth(cfg.HeartbeatInterval)
	if cfg.HealthAddr != "" {
		srv := health.Server(cfg.HealthAddr)
		go func() {
			// A bind failure is NOT fatal here: the agent's actual job —
			// register + heartbeat — works without a probe listener, and
			// killing a functioning agent over a port conflict would be a
			// worse outcome than degraded observability. It is logged
			// loudly because with probes configured (the default in both
			// k8s-agent deployment artifacts) this WILL show up as a
			// failing liveness probe, and the operator needs the real
			// reason in the logs, not a bare "connection refused".
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Printf("ERROR: health listener on %s failed — liveness/readiness probes will fail "+
					"(the agent itself keeps running): %v", cfg.HealthAddr, err)
			}
		}()
		defer func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutdownCtx)
		}()
		logger.Printf("health endpoints listening on %s (/healthz liveness, /readyz readiness)", cfg.HealthAddr)
	} else {
		logger.Println("health listener disabled (SENCAI_HEALTH_ADDR is explicitly empty) — " +
			"remove the liveness/readiness probes from your manifest to match")
	}

	// Formatted by k8s.Config, not here: SENCAI_API_URL may carry
	// basic-auth userinfo, and this line used to print it verbatim. See
	// StartupLogLine's doc comment for why the formatting lives in a
	// testable function rather than as a Printf in an untestable main().
	logger.Print(cfg.StartupLogLine(AgentVersion))

	if err := k8s.Run(ctx, k8s.Deps{
		Config:         cfg,
		Backend:        backend,
		Clientset:      clientset,
		AgentVersion:   AgentVersion,
		Logger:         logger,
		Health:         health,
		SecretMetadata: secretMetadata,
		Dynamic:        dynClient,
	}); err != nil {
		logger.Fatalf("fatal: %v", err)
	}

	logger.Println("stopped")
}
