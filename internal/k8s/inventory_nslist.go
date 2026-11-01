package k8s

// Listing plan for the NAMESPACED collections of the inventory that are not pods (network policies, ingresses, roles,
// role bindings, Argo CD Applications; cluster-inventory contract §4.3, decision D-12). podListPlan in
// inventory_workloads.go does the same for pods.
//
// An allow list made of exact names lists one namespace at a time, so objects of a namespace that is not allowed never
// enter the agent's memory. Otherwise there is one cluster-wide list narrowed by `metadata.namespace!=x` for every
// exact deny entry. A glob entry cannot be written as a field selector, and a server may ignore a selector: the
// collector therefore ALWAYS applies nsFilter.Allowed to every object as well, and nothing relies on the selector.

import (
	"context"
	"net/url"
	"strings"
)

// nsListCall is one list request of a namespaced collection.
type nsListCall struct {
	Path  string
	Query url.Values
}

// namespacedListPlan returns the list requests for `resource` below apiBase (e.g. "/apis/networking.k8s.io/v1").
func namespacedListPlan(f nsFilter, apiBase, resource string) []nsListCall {
	if names, ok := f.scopedNamespaces(); ok {
		calls := make([]nsListCall, 0, len(names))
		for _, ns := range names {
			calls = append(calls, nsListCall{Path: apiBase + "/namespaces/" + ns + "/" + resource})
		}
		return calls
	}
	var sel []string
	for _, ns := range f.ExactDeny() {
		sel = append(sel, "metadata.namespace!="+ns)
	}
	return []nsListCall{{Path: apiBase + "/" + resource, Query: qv("fieldSelector", strings.Join(sel, ","))}}
}

// listNamespaced lists a namespaced collection through its plan. newPass starts one pass over one list request and
// returns the function that consumes each page and the function that publishes the pass once its list finished:
// when an expired continue token (410) restarts a list, listAll calls the reset below, which starts a NEW pass, so what
// the abandoned pass accumulated is never mixed with the fresh one. A namespace is listed by one request only, so
// publishing the passes one after the other is a plain union.
func listNamespaced(ctx context.Context, kr kubeReader, f nsFilter, apiBase, resource string, pageSize int,
	newPass func() (page func([]byte) error, publish func())) error {
	for _, call := range namespacedListPlan(f, apiBase, resource) {
		page, publish := newPass()
		err := listAll(ctx, kr, call.Path, call.Query, pageSize,
			func() { page, publish = newPass() },
			func(b []byte) error { return page(b) })
		if err != nil {
			return err
		}
		publish()
	}
	return nil
}
