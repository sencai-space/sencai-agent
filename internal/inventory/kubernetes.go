package inventory

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// kubeletCandidatePaths are the well-known locations checked to decide
// whether this host runs a kubelet node agent at all, before ever trying to
// run it. This is node-level Kubernetes awareness (is *this VM* a K8s
// node?), distinct from — and unrelated to — cluster-level workload/image
// inventory (which runs as its own in-cluster k8s-agent process, not this
// package).
var kubeletCandidatePaths = []string{"/usr/bin/kubelet", "/usr/local/bin/kubelet"}

// kubernetesMarkerDir is checked as a fallback signal when no kubelet
// binary is found on the well-known paths, before falling back further to
// a PATH lookup.
const kubernetesMarkerDir = "/etc/kubernetes"

// CollectKubernetesNodeVersion returns kubelet's reported version if this
// host runs one, or "" (no error) if it doesn't — a VM with no Kubernetes
// at all (e.g. a plain Docker Compose host) is the common, expected case,
// not a failure.
//
// Never shells out via /bin/sh — the kubelet path is resolved from a fixed
// candidate list (or a PATH lookup, still via exec.LookPath, not a shell)
// and invoked with a single fixed "--version" argument via
// exec.CommandContext, so there is no user/host-controlled string that
// could be interpreted as a shell command.
func CollectKubernetesNodeVersion(ctx context.Context) (string, error) {
	kubeletPath := findKubeletBinary()
	if kubeletPath == "" {
		return "", nil
	}

	out, err := exec.CommandContext(ctx, kubeletPath, "--version").Output()
	if err != nil {
		return "", fmt.Errorf("kubelet --version: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func findKubeletBinary() string {
	for _, p := range kubeletCandidatePaths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}

	// No kubelet on the well-known paths. Only bother with a PATH lookup if
	// there's at least a hint this might be a Kubernetes node — avoids a
	// pointless exec.LookPath (and its own PATH-directory stats) on the
	// overwhelming majority of hosts that plainly aren't nodes at all.
	if _, err := os.Stat(kubernetesMarkerDir); err != nil {
		return ""
	}
	if p, err := exec.LookPath("kubelet"); err == nil {
		return p
	}
	return ""
}
