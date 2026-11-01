package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// invIngress builds an Ingress with canaries in every place the allowlist must not read.
func invIngress(ns, name string, mod func(spec map[string]any)) map[string]any {
	spec := map[string]any{}
	if mod != nil {
		mod(spec)
	}
	return map[string]any{
		"metadata": map[string]any{
			"name": name, "namespace": ns, "uid": "CANARY-ING-UID",
			"labels": map[string]any{"team": "CANARY-ING-LABEL"},
			"annotations": map[string]any{
				"kubernetes.io/ingress.class":                       "CANARY-ING-LEGACY-CLASS",
				"nginx.ingress.kubernetes.io/configuration-snippet": "CANARY-ING-SNIPPET",
				"kubectl.kubernetes.io/last-applied-configuration":  "CANARY-ING-LASTAPPLIED",
			},
		},
		"spec":   spec,
		"status": map[string]any{"loadBalancer": map[string]any{"ingress": []any{map[string]any{"ip": "CANARY-ING-LB-IP"}}}},
	}
}

func invRuleHost(host string) map[string]any {
	r := map[string]any{"http": map[string]any{"paths": []any{map[string]any{
		"path": "/CANARY-ING-PATH", "backend": map[string]any{"service": map[string]any{"name": "CANARY-ING-BACKEND"}},
	}}}}
	if host != "" {
		r["host"] = host
	}
	return r
}

func invCollectIngresses(t testing.TB, f nsFilter, ings ...map[string]any) sectionResult {
	t.Helper()
	items := make([]any, 0, len(ings))
	for _, i := range ings {
		items = append(items, i)
	}
	kr := newFakeKube().list(t, ingressAPIBase+"/ingresses", items...)
	res := collectIngresses{}.Collect(context.Background(), kr, f, nil, invQuiet())
	res.applyLimits(secIngresses)
	return res
}

func TestIngressProjection(t *testing.T) {
	res := invCollectIngresses(t, nsFilter{},
		invIngress("web", "b-ing", func(s map[string]any) {
			s["ingressClassName"] = "traefik"
			s["defaultBackend"] = map[string]any{"service": map[string]any{"name": "CANARY-ING-DEFAULT-BACKEND"}}
			s["rules"] = []any{invRuleHost("www.example.test"), invRuleHost("api.example.test"), invRuleHost("api.example.test"), invRuleHost("")}
			s["tls"] = []any{
				map[string]any{"hosts": []any{"www.example.test", "api.example.test", ""}, "secretName": "site-tls"},
				map[string]any{"secretName": "default-tls"}, // an entry without hosts is kept: the backend reads it as covering every host
			}
		}),
		// The legacy class annotation is NOT read: no spec.ingressClassName means no class.
		invIngress("web", "a-ing", func(s map[string]any) { s["rules"] = []any{invRuleHost("only.example.test")} }),
		invIngress("web", "", nil),          // no name: not a record
		invIngress("", "no-namespace", nil), // no namespace: not a record
	)
	if res.Status != invOK || len(res.Ingresses) != 2 {
		t.Fatalf("%+v", res)
	}
	a, b := res.Ingresses[0], res.Ingresses[1]
	if a.Name != "a-ing" || a.Class != "" || !reflect.DeepEqual(a.Hosts, []string{"only.example.test"}) || len(a.TLS) != 0 {
		t.Errorf("a-ing = %+v", a)
	}
	if b.Name != "b-ing" || b.Class != "traefik" || !reflect.DeepEqual(b.Hosts, []string{"api.example.test", "www.example.test"}) {
		t.Errorf("b-ing = %+v", b)
	}
	// TLS entries sorted by their joined hosts, hosts sorted, empties dropped, the secret NAME kept.
	wantTLS := []wireIngressTLS{
		{Hosts: []string{}, SecretName: "default-tls"},
		{Hosts: []string{"api.example.test", "www.example.test"}, SecretName: "site-tls"},
	}
	if !reflect.DeepEqual(b.TLS, wantTLS) {
		t.Errorf("tls = %+v, want %+v", b.TLS, wantTLS)
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), "CANARY") {
		t.Errorf("a canary reached the records: %s", raw)
	}
	for _, banned := range []string{"annotations", "paths", "backend", "status", "loadBalancer"} {
		if strings.Contains(string(raw), banned) {
			t.Errorf("the records mention %q", banned)
		}
	}
}

func TestIngressNamespaceFilter(t *testing.T) {
	deny, _ := parseNsFilter("", "private")
	res := invCollectIngresses(t, deny,
		invIngress("web", "ok", func(s map[string]any) { s["rules"] = []any{invRuleHost("ok.example.test")} }),
		invIngress("private", "CANARY-DENIED-ING-NAME", func(s map[string]any) {
			s["rules"] = []any{invRuleHost("CANARY-DENIED-ING-HOST.example.test")}
			s["tls"] = []any{map[string]any{"secretName": "CANARY-DENIED-ING-TLS-SECRET"}}
		}))
	if raw, _ := json.Marshal(res); len(res.Ingresses) != 1 || strings.Contains(string(raw), "CANARY") || strings.Contains(string(raw), "private") {
		t.Errorf("%s", raw)
	}
}

// The lists are bounded while they are built, but one past the limit is kept on purpose so applyLimits omits the whole
// record and marks the section partial: the agent never shortens a host list silently.
func TestIngressLimitsOmitTheRecordAndMarkThePartial(t *testing.T) {
	many := func(n int) []any {
		var rules []any
		for i := 0; i < n; i++ {
			rules = append(rules, invRuleHost(fmt.Sprintf("h%d.example.test", i)))
		}
		return rules
	}
	t.Run("hosts at the limit are kept", func(t *testing.T) {
		res := invCollectIngresses(t, nsFilter{}, invIngress("web", "ok", func(s map[string]any) { s["rules"] = many(limitIngressHosts) }))
		if res.Status != invOK || len(res.Ingresses) != 1 || len(res.Ingresses[0].Hosts) != limitIngressHosts {
			t.Errorf("%s %d", res.Status, len(res.Ingresses))
		}
	})
	t.Run("one host too many omits the record", func(t *testing.T) {
		res := invCollectIngresses(t, nsFilter{},
			invIngress("web", "fine", func(s map[string]any) { s["rules"] = many(2) }),
			invIngress("web", "wide", func(s map[string]any) { s["rules"] = many(5000) }))
		if res.Status != invPartial || len(res.Ingresses) != 1 || res.Ingresses[0].Name != "fine" || !strings.Contains(res.Reason, reasonRecordTooLong) {
			t.Errorf("%+v", res)
		}
	})
	t.Run("too many TLS entries omit the record", func(t *testing.T) {
		var tls []any
		for i := 0; i < limitIngressTLS+5; i++ {
			tls = append(tls, map[string]any{"hosts": []any{fmt.Sprintf("t%d.example.test", i)}})
		}
		res := invCollectIngresses(t, nsFilter{}, invIngress("web", "tls-heavy", func(s map[string]any) { s["tls"] = tls }))
		if res.Status != invPartial || len(res.Ingresses) != 0 {
			t.Errorf("%+v", res)
		}
	})
	t.Run("a control character in a host omits the record", func(t *testing.T) {
		res := invCollectIngresses(t, nsFilter{}, invIngress("web", "evil", func(s map[string]any) { s["rules"] = []any{invRuleHost("a.example.test\nb")} }))
		if res.Status != invPartial || len(res.Ingresses) != 0 || res.Reason != reasonRecordInvalid {
			t.Errorf("%+v", res)
		}
	})
}

func TestIngressFailuresSendNoRecords(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status string
		reason string
	}{
		{&kubeError{Class: kubeForbidden, Status: 403}, invForbidden, "forbidden:ingresses"},
		{&kubeError{Class: kubeOther, Status: 502}, invError, "error:ingresses:502"},
		{&kubeError{Class: kubeNotFound, Status: 404}, invError, "not_found:ingresses"},
	} {
		kr := newFakeKube().list(t, ingressAPIBase+"/ingresses", invIngress("web", "x", nil)).fail(ingressAPIBase+"/ingresses", tc.err)
		res := collectIngresses{}.Collect(context.Background(), kr, nsFilter{}, nil, invQuiet())
		res.applyLimits(secIngresses)
		if res.Status != tc.status || res.Reason != tc.reason || res.Ingresses != nil || res.Records != 0 {
			t.Errorf("%v: %+v", tc.err, res)
		}
	}
}

func TestIngressRestartAfter410DiscardsThePartialPass(t *testing.T) {
	page := func(ings ...map[string]any) []byte {
		items := make([]any, 0, len(ings))
		for _, i := range ings {
			items = append(items, i)
		}
		return invJSON(t, map[string]any{"items": items})
	}
	calls := 0
	kr := invScriptKube(func(ctx context.Context, path string, q url.Values, size int, fn func([]byte) error) error {
		calls++
		if calls == 1 {
			_ = fn(page(invIngress("web", "stale", nil)))
			return &kubeError{Class: kubeGone, Status: 410}
		}
		return fn(page(invIngress("web", "fresh", nil)))
	})
	res := collectIngresses{}.Collect(context.Background(), kr, nsFilter{}, nil, invQuiet())
	if calls != 2 || len(res.Ingresses) != 1 || res.Ingresses[0].Name != "fresh" {
		t.Fatalf("calls=%d %+v", calls, res.Ingresses)
	}
}

// The ingress allowlist has no field for any of the members the contract says are never read.
func TestIngressProjectionHasNoForbiddenFields(t *testing.T) {
	forbidden := map[string]bool{"annotations": true, "labels": true, "uid": true, "http": true, "paths": true, "backend": true,
		"defaultBackend": true, "status": true, "loadBalancer": true, "managedFields": true, "ownerReferences": true}
	// items, metadata, name, namespace, spec, ingressClassName, rules, host, tls, hosts, secretName.
	if n := invWalkProjection(t, forbidden, ingressList{}); n != 11 {
		t.Errorf("ingressList decodes %d JSON members, want exactly the 11 of the allowlist; a new member is a reviewed change", n)
	}
}
