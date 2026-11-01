package k8s

import (
	"context"
	"errors"
	"log"
)

// collectNamespaces is the `namespaces` section: the name of every namespace the filter lets through and its three Pod
// Security Admission levels. Allowlist: Namespace row of cluster-inventory contract §4.4 (all other labels and every
// annotation are discarded while the object is scanned).
type collectNamespaces struct{}

func (collectNamespaces) Name() string { return secNamespaces }

func (collectNamespaces) Collect(ctx context.Context, kr kubeReader, f nsFilter, _ *cycleFacts, _ *log.Logger) sectionResult {
	var recs []wireNamespace
	err := listAll(ctx, kr, "/api/v1/namespaces", nil, pageSizeNamespaces, func() { recs = nil }, func(page []byte) error {
		var l namespaceList
		if err := decodeJSON(page, &l); err != nil {
			return errors.New("unparseable namespace list")
		}
		for _, it := range l.Items {
			name := it.Metadata.Name
			// The filter is always applied here as well: a denied name never appears in output.
			if name == "" || !f.Allowed(name) {
				continue
			}
			recs = append(recs, wireNamespace{
				Name:       name,
				PSAEnforce: psaLevel(it.Metadata.Labels[labelPSAEnforce]),
				PSAAudit:   psaLevel(it.Metadata.Labels[labelPSAAudit]),
				PSAWarn:    psaLevel(it.Metadata.Labels[labelPSAWarn]),
			})
		}
		return nil
	})
	if err != nil {
		return kubeErrorResult("namespaces", err)
	}
	res := sectionResult{Status: invOK, Namespaces: recs}
	res.normalizeAndSort(secNamespaces)
	return res
}

// readClusterUID reads metadata.uid of namespace kube-system with its own GET (§4.3): independent of the namespace
// filter and of whether the namespaces section is enabled. Any failure returns "" (the backend reads an empty uid as
// "unknown", never as "changed") and is not a section failure.
func readClusterUID(ctx context.Context, kr kubeReader) string {
	uid := ""
	err := kr.ListPages(ctx, "/api/v1/namespaces/"+kubeSystemNamespace, nil, 0, func(page []byte) error {
		var o namespaceUID
		if err := decodeJSON(page, &o); err != nil {
			return errors.New("unparseable namespace")
		}
		if validClusterUID(o.Metadata.UID) {
			uid = o.Metadata.UID
		}
		return nil
	})
	if err != nil {
		return ""
	}
	return uid
}
