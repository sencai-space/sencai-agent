package k8s

import (
	"context"
	"log"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Metrics is what one Collect cycle measured. Every count field is a
// pointer — nil means "this read failed", never a fabricated zero. A
// heartbeat with e.g. PodCount == nil (because listing pods errored) must
// stay distinguishable on the wire from a heartbeat that genuinely
// measured zero pods; client.go's Heartbeat only ever sends the fields
// that were actually measured (omitempty on a nil pointer omits the
// field entirely).
type Metrics struct {
	NodeCount         *int32
	PodCount          *int32
	NamespaceCount    *int32
	KubernetesVersion string
	// Usage is nil when utilisation could not be measured (no metrics-server,
	// no RBAC, partial samples) — never a zero.
	Usage *Usage
}

// Collect gathers node/pod/namespace counts and the API server version
// against the given clientset (the real in-cluster one in production, a
// k8s.io/client-go/kubernetes/fake one in tests). A failure reading any
// ONE resource type never aborts the others — mirrors sencai-agent's own
// internal/metrics.Collect partial-failure convention (never fail the
// whole collection because one sub-metric errored; log and leave that one
// field unset).
//
// The RBAC this agent is granted (k8s-agent/manifest/sencai-agent-daemonset.yaml's
// ClusterRole, SEC-259) deliberately omits "get" on pods/services/deployments
// — only "list"/"watch" — since this agent only ever reports counts, never
// a single object's full spec. Every List call below is therefore built to
// work under list/watch alone; none ever does a Get.
func Collect(ctx context.Context, clientset kubernetes.Interface, logger *log.Logger) Metrics {
	return Metrics{
		NodeCount:         countNodes(ctx, clientset, logger),
		PodCount:          countPods(ctx, clientset, logger),
		NamespaceCount:    countNamespaces(ctx, clientset, logger),
		KubernetesVersion: ServerVersion(ctx, clientset, logger),
		Usage:             collectUsage(ctx, clientset, logger),
	}
}

// countViaLimit implements the RBAC-cheap counting trick: a List with
// Limit=1 makes the API server (etcd3 continuation-based paging) report
// exactly how many more items exist beyond this single-item page in
// ListMeta.RemainingItemCount — so counting a cluster's pods (which can
// number in the thousands) costs one single-item page fetch instead of
// transferring every pod's metadata just to call len(). This is strictly
// cheaper than the alternative (a full, unbounded List every heartbeat
// cycle) and needs no extra RBAC beyond the "list" verb this agent
// already has.
//
// RemainingItemCount is only reliably populated when the API server
// genuinely paginated the response (more items exist beyond the limit).
// For a list that legitimately has 0 or 1 total items, or against an
// older/nonstandard API server that never sets it, it comes back nil —
// in that ambiguous case (head returned exactly 1 item with no
// continuation info) we fall back to `full`, a real unlimited List, to
// get an exact answer rather than risk silently under-reporting a
// cluster that actually has more than 1 of the resource in question. A
// head result of 0 items is never ambiguous — the list is empty.
func countViaLimit(head func(metav1.ListOptions) (int, *int64, error), full func() (int, error)) (int32, error) {
	n, remaining, err := head(metav1.ListOptions{Limit: 1})
	if err != nil {
		return 0, err
	}
	if remaining != nil {
		return int32(int64(n) + *remaining), nil
	}
	if n == 0 {
		return 0, nil
	}
	total, err := full()
	if err != nil {
		return 0, err
	}
	return int32(total), nil
}

func countNodes(ctx context.Context, cs kubernetes.Interface, logger *log.Logger) *int32 {
	n, err := countViaLimit(
		func(opts metav1.ListOptions) (int, *int64, error) {
			list, err := cs.CoreV1().Nodes().List(ctx, opts)
			if err != nil {
				return 0, nil, err
			}
			return len(list.Items), list.RemainingItemCount, nil
		},
		func() (int, error) {
			list, err := cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
			if err != nil {
				return 0, err
			}
			return len(list.Items), nil
		},
	)
	if err != nil {
		logger.Printf("k8s: counting nodes failed, omitting node_count from this heartbeat: %v", err)
		return nil
	}
	return &n
}

func countPods(ctx context.Context, cs kubernetes.Interface, logger *log.Logger) *int32 {
	// metav1.NamespaceAll ("") lists across every namespace — pod counts
	// are cluster-wide, matching the heartbeat contract's podCount field.
	n, err := countViaLimit(
		func(opts metav1.ListOptions) (int, *int64, error) {
			list, err := cs.CoreV1().Pods(metav1.NamespaceAll).List(ctx, opts)
			if err != nil {
				return 0, nil, err
			}
			return len(list.Items), list.RemainingItemCount, nil
		},
		func() (int, error) {
			list, err := cs.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
			if err != nil {
				return 0, err
			}
			return len(list.Items), nil
		},
	)
	if err != nil {
		logger.Printf("k8s: counting pods failed, omitting pod_count from this heartbeat: %v", err)
		return nil
	}
	return &n
}

func countNamespaces(ctx context.Context, cs kubernetes.Interface, logger *log.Logger) *int32 {
	n, err := countViaLimit(
		func(opts metav1.ListOptions) (int, *int64, error) {
			list, err := cs.CoreV1().Namespaces().List(ctx, opts)
			if err != nil {
				return 0, nil, err
			}
			return len(list.Items), list.RemainingItemCount, nil
		},
		func() (int, error) {
			list, err := cs.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
			if err != nil {
				return 0, err
			}
			return len(list.Items), nil
		},
	)
	if err != nil {
		logger.Printf("k8s: counting namespaces failed, omitting namespace_count from this heartbeat: %v", err)
		return nil
	}
	return &n
}

// ServerVersion returns the Kubernetes API server's reported version
// string, or "" (never an error the caller must handle) if the lookup
// fails — a version string is a nice-to-have on the heartbeat, not worth
// failing the whole cycle over. The Kubernetes API server's /version
// endpoint (what Discovery().ServerVersion() calls) is bound to
// system:discovery by default for any authenticated caller — no
// additional RBAC rule is needed for this beyond an authenticated
// ServiceAccount.
//
// ctx is accepted (unused) only so this function's signature matches
// every other collector call Collect makes — DiscoveryInterface's
// ServerVersion has no context parameter of its own (client-go's
// discovery client predates context-aware methods).
func ServerVersion(ctx context.Context, cs kubernetes.Interface, logger *log.Logger) string {
	info, err := cs.Discovery().ServerVersion()
	if err != nil {
		logger.Printf("k8s: server version lookup failed, omitting kubernetes_version from this heartbeat: %v", err)
		return ""
	}
	return info.GitVersion
}
