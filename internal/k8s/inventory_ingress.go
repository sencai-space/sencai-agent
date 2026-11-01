package k8s

// The `ingresses` section (cluster-inventory contract §4.4/§4.6.1): which hostnames an Ingress serves and which of them
// a TLS entry covers. Hostnames and TLS secret NAMES only: annotations (which can carry credentials, snippets and
// auth URLs), paths, backends and status are never decoded, and no Secret is ever read (the TLS entry names a Secret,
// the agent only copies that name).

import (
	"context"
	"errors"
	"log"
)

const (
	ingressAPIBase  = "/apis/networking.k8s.io/v1"
	ingressResource = "ingresses"
)

type ingressList struct {
	Items []ingressProj `json:"items"`
}

// ingressProj is the Ingress allowlist of §4.4: metadata.namespace, metadata.name, spec.ingressClassName,
// spec.rules[].host and spec.tls[].{hosts,secretName}. There is deliberately no field for annotations (the legacy
// `kubernetes.io/ingress.class` annotation is therefore NOT read: the class is spec.ingressClassName or nothing),
// rules[].http (paths and backends), defaultBackend or status.
type ingressProj struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		IngressClassName string `json:"ingressClassName"`
		Rules            []struct {
			Host string `json:"host"`
		} `json:"rules"`
		TLS []struct {
			Hosts      []string `json:"hosts"`
			SecretName string   `json:"secretName"`
		} `json:"tls"`
	} `json:"spec"`
}

type collectIngresses struct{}

func (collectIngresses) Name() string { return secIngresses }

func (collectIngresses) Collect(ctx context.Context, kr kubeReader, f nsFilter, _ *cycleFacts, _ *log.Logger) sectionResult {
	var recs []wireIngress
	err := listNamespaced(ctx, kr, f, ingressAPIBase, ingressResource, pageSizeIngresses, func() (func([]byte) error, func()) {
		var pass []wireIngress
		page := func(b []byte) error {
			var l ingressList
			if err := decodeJSON(b, &l); err != nil {
				return errors.New("unparseable ingress list")
			}
			for i := range l.Items {
				if rec, ok := ingressRecord(&l.Items[i], f); ok {
					pass = append(pass, rec)
				}
			}
			return nil
		}
		return page, func() { recs = append(recs, pass...) }
	})
	if err != nil {
		return kubeErrorResult(ingressResource, err)
	}
	res := sectionResult{Status: invOK, Ingresses: recs}
	res.normalizeAndSort(secIngresses)
	return res
}

// ingressRecord projects one Ingress. An Ingress without a name or namespace, or in a namespace the filter denies, is
// not a record.
//
// The lists are bounded while they are built (one past the limit is kept on purpose, exactly as the workload collector
// does): that keeps a hostile object from growing a record without end and still makes applyLimits omit the whole record
// and mark the section partial, instead of the agent shortening a host list silently.
func ingressRecord(p *ingressProj, f nsFilter) (wireIngress, bool) {
	ns, name := p.Metadata.Namespace, p.Metadata.Name
	if ns == "" || name == "" || !f.Allowed(ns) {
		return wireIngress{}, false
	}
	rec := wireIngress{Namespace: ns, Name: name, Class: p.Spec.IngressClassName, Hosts: []string{}, TLS: []wireIngressTLS{}}
	seen := map[string]bool{}
	for _, r := range p.Spec.Rules {
		// A rule without a host matches every host; it names nothing to report.
		if r.Host == "" || seen[r.Host] || len(rec.Hosts) > limitIngressHosts {
			continue
		}
		seen[r.Host] = true
		rec.Hosts = append(rec.Hosts, r.Host)
	}
	for _, t := range p.Spec.TLS {
		if len(rec.TLS) > limitIngressTLS {
			break
		}
		// An entry with no hosts is kept as it is: the backend reads it as covering every host (rule k8s.ingress.no_tls).
		entry := wireIngressTLS{Hosts: []string{}, SecretName: t.SecretName}
		seenTLS := map[string]bool{}
		for _, h := range t.Hosts {
			if h == "" || seenTLS[h] || len(entry.Hosts) > limitIngressHosts {
				continue
			}
			seenTLS[h] = true
			entry.Hosts = append(entry.Hosts, h)
		}
		rec.TLS = append(rec.TLS, entry)
	}
	return rec, true
}
