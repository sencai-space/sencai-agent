package k8s

// The `networkPolicies` section (cluster-inventory contract §4.5.3): per inventoried namespace one record saying how
// many NetworkPolicies it has and whether one of them is a default-deny policy. NOT a copy of any policy: rule
// contents, CIDRs, ports, selectors' labels and names are never decoded (allowlist row "NetworkPolicy" of §4.4). Whether
// the CNI enforces policies cannot be detected and is not claimed.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
)

const (
	netpolAPIBase  = "/apis/networking.k8s.io/v1"
	policyIngress  = "Ingress"
	policyEgress   = "Egress"
	netpolResource = "networkpolicies"
)

// objectCount records the number of members of a JSON object and nothing of them: neither keys nor values are kept.
// It answers "is matchLabels empty" without the labels ever being retained (the same idea as countOnly for arrays).
type objectCount int

func (c *objectCount) UnmarshalJSON(data []byte) error {
	*c = 0
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	var skip json.RawMessage
	n := 0
	for dec.More() {
		if _, err := dec.Token(); err != nil { // the key: not retained
			break
		}
		if err := dec.Decode(&skip); err != nil { // the value: not retained
			break
		}
		n++
	}
	*c = objectCount(n)
	return nil
}

// netpolList / netpolProj are the NetworkPolicy allowlist of §4.4: metadata.namespace, spec.podSelector (only whether
// matchLabels and matchExpressions are empty), spec.policyTypes, and the LENGTH of spec.ingress and spec.egress. There
// is deliberately no field for a name, a label, an annotation, a rule, a CIDR or a port.
type netpolList struct {
	Items []netpolProj `json:"items"`
}

type netpolProj struct {
	Metadata struct {
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		PodSelector struct {
			MatchLabels      objectCount `json:"matchLabels"`
			MatchExpressions countOnly   `json:"matchExpressions"`
		} `json:"podSelector"`
		PolicyTypes []string  `json:"policyTypes"`
		Ingress     countOnly `json:"ingress"`
		Egress      countOnly `json:"egress"`
	} `json:"spec"`
}

// namespaceNameList reads nothing but namespace names (the netpol section needs the set of inventoried namespaces so
// that "no policy" is a record with policies: 0 and not an absence).
type namespaceNameList struct {
	Items []struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
	} `json:"items"`
}

// netpolFacts is what is kept of one namespace's policies.
type netpolFacts struct {
	policies    int
	denyIngress bool
	denyEgress  bool
}

// add folds one policy into the namespace's facts (§4.5.3).
//
// A policy is a default-deny CANDIDATE when its podSelector selects everything (no matchLabels, no matchExpressions).
// Effective types are spec.policyTypes (only the two known values count), or, when that leaves nothing, Ingress plus
// Egress when the policy has egress rules (the API server defaults them the same way). A candidate with Ingress among
// its types and no ingress rule denies all ingress; with Egress and no egress rule it denies all egress.
func (nf *netpolFacts) add(p *netpolProj) {
	nf.policies++
	if p.Spec.PodSelector.MatchLabels != 0 || p.Spec.PodSelector.MatchExpressions != 0 {
		return
	}
	var hasIngress, hasEgress bool
	for _, t := range p.Spec.PolicyTypes {
		switch t {
		case policyIngress:
			hasIngress = true
		case policyEgress:
			hasEgress = true
		}
	}
	if !hasIngress && !hasEgress {
		hasIngress = true
		hasEgress = p.Spec.Egress > 0
	}
	if hasIngress && p.Spec.Ingress == 0 {
		nf.denyIngress = true
	}
	if hasEgress && p.Spec.Egress == 0 {
		nf.denyEgress = true
	}
}

func (nf *netpolFacts) merge(o *netpolFacts) {
	nf.policies += o.policies
	nf.denyIngress = nf.denyIngress || o.denyIngress
	nf.denyEgress = nf.denyEgress || o.denyEgress
}

type collectNetworkPolicies struct{}

func (collectNetworkPolicies) Name() string { return secNetworkPolicies }

func (collectNetworkPolicies) Collect(ctx context.Context, kr kubeReader, f nsFilter, _ *cycleFacts, _ *log.Logger) sectionResult {
	// 1. The inventoried namespaces. A failure here fails the section: without the namespace set a namespace with no
	// policy at all (the very thing worth reporting) could not be told from a namespace that was not looked at.
	names := map[string]bool{}
	err := listAll(ctx, kr, "/api/v1/namespaces", nil, pageSizeNamespaces, func() { names = map[string]bool{} }, func(page []byte) error {
		var l namespaceNameList
		if err := decodeJSON(page, &l); err != nil {
			return errors.New("unparseable namespace list")
		}
		for _, it := range l.Items {
			if n := it.Metadata.Name; n != "" && f.Allowed(n) {
				names[n] = true
			}
		}
		return nil
	})
	if err != nil {
		return kubeErrorResult("namespaces", err)
	}

	// 2. The policies, folded per namespace.
	byNS := map[string]*netpolFacts{}
	err = listNamespaced(ctx, kr, f, netpolAPIBase, netpolResource, pageSizeNetPols, func() (func([]byte) error, func()) {
		pass := map[string]*netpolFacts{}
		page := func(b []byte) error {
			var l netpolList
			if err := decodeJSON(b, &l); err != nil {
				return errors.New("unparseable network policy list")
			}
			for i := range l.Items {
				ns := l.Items[i].Metadata.Namespace
				if ns == "" || !f.Allowed(ns) {
					continue // client-side filter, always: field selectors are an optimisation
				}
				nf := pass[ns]
				if nf == nil {
					nf = &netpolFacts{}
					pass[ns] = nf
				}
				nf.add(&l.Items[i])
			}
			return nil
		}
		publish := func() {
			for ns, nf := range pass {
				if cur := byNS[ns]; cur != nil {
					cur.merge(nf)
				} else {
					byNS[ns] = nf
				}
			}
		}
		return page, publish
	})
	if err != nil {
		return kubeErrorResult(netpolResource, err)
	}

	// 3. One record per namespace: every inventoried one (policies: 0 when it has none), plus any namespace that has a
	// policy but was created after the namespace list was read.
	for ns := range byNS {
		names[ns] = true
	}
	recs := make([]wireNetworkPolicy, 0, len(names))
	for ns := range names {
		rec := wireNetworkPolicy{Namespace: ns}
		if nf := byNS[ns]; nf != nil {
			rec.Policies, rec.DefaultDenyIngress, rec.DefaultDenyEgress = nf.policies, nf.denyIngress, nf.denyEgress
		}
		recs = append(recs, rec)
	}
	res := sectionResult{Status: invOK, NetworkPolicies: recs}
	res.normalizeAndSort(secNetworkPolicies)
	return res
}
