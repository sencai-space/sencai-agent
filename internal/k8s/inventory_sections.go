package k8s

// The collector interface and the registry of the seven collectors (cluster-inventory contract §4.1). VM-301 owns this
// file: the registry names collectNetworkPolicies, collectIngresses, collectRBAC and collectArgo, and the stubs in
// inventory_*_stub.go satisfy them until VM-302/VM-303 replace each stub with the real collector (the real owner deletes
// the stub in the same commit, so a leftover stub is a compile error, which is the signal).

import (
	"context"
	"log"
	"net/url"
	"strconv"
)

// sectionCollector lists one Kubernetes collection through kr, applies the namespace filter and returns projected,
// sorted records. It never sends anything and never returns records for a section whose status is not ok/partial.
//
// A collector that pages (every list does) must go through listAll, not kr.ListPages: listAll owns the restart rule for
// an expired continue token and calls the collector's reset func so a half-built list is never mixed with a fresh one.
type sectionCollector interface {
	Name() string // wire name: nodes|namespaces|networkPolicies|workloads|ingresses|rbac|argo
	Collect(ctx context.Context, kr kubeReader, f nsFilter, cf *cycleFacts, lg *log.Logger) sectionResult
}

// cycleFacts is read-only shared state of ONE cycle. NodePlatform maps node name -> "linux/amd64" (os/architecture from
// status.nodeInfo). The runner fills it once, before any collector runs, whenever `workloads` is enabled (a nodes list
// with limit=250, even when the `nodes` section itself is disabled; nothing from it is sent unless that section is
// enabled). A failed or empty read leaves the map empty: containers then simply have no platform.
type cycleFacts struct {
	NodePlatform map[string]string
}

// inventoryCollectors is the registry, in canonical section order.
func inventoryCollectors() []sectionCollector {
	return []sectionCollector{
		collectNodes{}, collectNamespaces{}, collectNetworkPolicies{}, collectWorkloads{},
		collectIngresses{}, collectRBAC{}, collectArgo{},
	}
}

// Page sizes of the list calls (§4.3). Pods are the heavy ones, hence the smaller page.
const (
	pageSizePods        = 250
	pageSizeNodes       = 250
	pageSizeNamespaces  = 500
	pageSizeNetPols     = 500
	pageSizeIngresses   = 500
	pageSizeRBAC        = 500
	pageSizeArgo        = 250
	podPhaseSelector    = "status.phase!=Succeeded,status.phase!=Failed"
	kubeSystemNamespace = "kube-system"
)

// kubeErrorResult turns a failed list into the status and reason of its section. The reason names a resource kind and
// a class, never an object, a namespace list or an error text from the API server.
func kubeErrorResult(resource string, err error) sectionResult {
	switch classOf(err) {
	case kubeForbidden:
		return sectionResult{Status: invForbidden, Reason: "forbidden:" + resource}
	case kubeTimeout:
		return sectionResult{Status: invError, Reason: "timeout"}
	case kubeGoneExhausted:
		return sectionResult{Status: invError, Reason: "gone_exhausted"}
	case kubePageTooLarge:
		return sectionResult{Status: invError, Reason: "page_too_large"}
	case kubeNotFound:
		return sectionResult{Status: invError, Reason: "not_found:" + resource}
	}
	reason := "error:" + resource
	var ke *kubeError
	if asKubeError(err, &ke) && ke.Status != 0 {
		reason += ":" + strconv.Itoa(ke.Status)
	}
	return sectionResult{Status: invError, Reason: reason}
}

// disabledResult is the result of a section that is switched off.
func disabledResult() sectionResult { return sectionResult{Status: invDisabled} }

// qv builds url.Values from alternating key/value strings.
func qv(kv ...string) url.Values {
	q := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			q.Set(kv[i], kv[i+1])
		}
	}
	return q
}
