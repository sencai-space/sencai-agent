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
// (helm/sencai-agent/templates/daemonset.yaml) or flat manifest
// (manifest/sencai-agent-daemonset.yaml) as a DaemonSet — this binary
// reads exactly the env var names those manifests already set
// (internal/k8s/config.go's LoadConfig), so shipping this binary needed
// no manifest changes at all beyond the image reference itself.
package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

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

	// SIGTERM/SIGINT — Kubernetes sends SIGTERM on pod termination
	// (rollout, node drain, scale-down); cancelling ctx lets Run finish
	// its current tick and exit cleanly instead of being killed mid-request.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	backend := k8s.NewBackendClient(cfg.APIURL, nil, AgentVersion)

	logger.Printf("starting: version=%s cluster=%s api=%s heartbeat_interval=%s",
		AgentVersion, cfg.ClusterName, cfg.APIURL, cfg.HeartbeatInterval)

	if err := k8s.Run(ctx, k8s.Deps{
		Config:       cfg,
		Backend:      backend,
		Clientset:    clientset,
		AgentVersion: AgentVersion,
		Logger:       logger,
	}); err != nil {
		logger.Fatalf("fatal: %v", err)
	}

	logger.Println("stopped")
}
