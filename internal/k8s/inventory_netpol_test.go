package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// invNamespaces is a namespace list holding just the given names.
func invNamespaces(t testing.TB, names ...string) []any {
	t.Helper()
	items := make([]any, 0, len(names))
	for _, n := range names {
		items = append(items, map[string]any{"metadata": map[string]any{"name": n, "uid": "CANARY-NS-UID", "labels": map[string]any{"team": "CANARY-NS-LABEL"}}})
	}
	return items
}

// invPolicy builds a NetworkPolicy; mod edits its spec. The default selects every pod.
func invPolicy(ns string, mod func(spec map[string]any)) map[string]any {
	spec := map[string]any{"podSelector": map[string]any{}}
	if mod != nil {
		mod(spec)
	}
	return map[string]any{"metadata": map[string]any{"name": "CANARY-NP-NAME", "namespace": ns}, "spec": spec}
}

func invRule() []any {
	return []any{map[string]any{"from": []any{map[string]any{"ipBlock": map[string]any{"cidr": "10.0.0.0/8"}}}}}
}

// invCollectNetpol runs the real collector over a fake API holding the given namespaces and policies.
func invCollectNetpol(t testing.TB, f nsFilter, namespaces []string, policies ...map[string]any) sectionResult {
	t.Helper()
	items := make([]any, 0, len(policies))
	for _, p := range policies {
		items = append(items, p)
	}
	kr := newFakeKube().list(t, "/api/v1/namespaces", invNamespaces(t, namespaces...)...)
	kr.list(t, netpolAPIBase+"/networkpolicies", items...)
	res := collectNetworkPolicies{}.Collect(context.Background(), kr, f, nil, invQuiet())
	res.applyLimits(secNetworkPolicies)
	return res
}

func TestNetpolDefaultDeny(t *testing.T) {
	cases := []struct {
		name               string
		policies           []map[string]any
		wantPolicies       int
		wantIngress, wantE bool
	}{
		{"empty selector, Ingress type, no rules denies ingress", []map[string]any{
			invPolicy("ns", func(s map[string]any) { s["policyTypes"] = []any{"Ingress"} })}, 1, true, false},
		{"policyTypes omitted and no rules: defaults to Ingress", []map[string]any{invPolicy("ns", nil)}, 1, true, false},
		{"policyTypes omitted but egress rules present: Ingress+Egress, ingress still denied", []map[string]any{
			invPolicy("ns", func(s map[string]any) { s["egress"] = invRule() })}, 1, true, false},
		{"Egress type with no egress rules denies egress only", []map[string]any{
			invPolicy("ns", func(s map[string]any) { s["policyTypes"] = []any{"Egress"} })}, 1, false, true},
		{"both types, no rules, denies both", []map[string]any{
			invPolicy("ns", func(s map[string]any) { s["policyTypes"] = []any{"Ingress", "Egress"} })}, 1, true, true},
		{"both types, ingress rules present: egress denied, ingress not", []map[string]any{
			invPolicy("ns", func(s map[string]any) { s["policyTypes"] = []any{"Ingress", "Egress"}; s["ingress"] = invRule() })}, 1, false, true},
		{"an allow-all rule ({}) is not a deny", []map[string]any{
			invPolicy("ns", func(s map[string]any) { s["policyTypes"] = []any{"Ingress"}; s["ingress"] = []any{map[string]any{}} })}, 1, false, false},
		{"non-empty matchLabels is not a default-deny candidate", []map[string]any{
			invPolicy("ns", func(s map[string]any) {
				s["podSelector"] = map[string]any{"matchLabels": map[string]any{"app": "CANARY-NP-SELECTOR-LABEL"}}
				s["policyTypes"] = []any{"Ingress", "Egress"}
			})}, 1, false, false},
		{"matchExpressions alone is not a candidate either", []map[string]any{
			invPolicy("ns", func(s map[string]any) {
				s["podSelector"] = map[string]any{"matchExpressions": []any{map[string]any{"key": "k", "operator": "Exists"}}}
				s["policyTypes"] = []any{"Ingress"}
			})}, 1, false, false},
		{"explicitly empty matchLabels and matchExpressions still select everything", []map[string]any{
			invPolicy("ns", func(s map[string]any) {
				s["podSelector"] = map[string]any{"matchLabels": map[string]any{}, "matchExpressions": []any{}}
				s["policyTypes"] = []any{"Ingress"}
			})}, 1, true, false},
		{"unknown policy types are ignored, then the default applies", []map[string]any{
			invPolicy("ns", func(s map[string]any) { s["policyTypes"] = []any{"CANARY-BOGUS-TYPE"} })}, 1, true, false},
		{"a deny plus an allow policy: the namespace has two and a default-deny ingress", []map[string]any{
			invPolicy("ns", func(s map[string]any) { s["policyTypes"] = []any{"Ingress"} }),
			invPolicy("ns", func(s map[string]any) {
				s["podSelector"] = map[string]any{"matchLabels": map[string]any{"app": "x"}}
				s["policyTypes"] = []any{"Ingress"}
				s["ingress"] = invRule()
			})}, 2, true, false},
		{"only allow policies: none is a default-deny", []map[string]any{
			invPolicy("ns", func(s map[string]any) { s["policyTypes"] = []any{"Ingress"}; s["ingress"] = invRule() }),
			invPolicy("ns", func(s map[string]any) { s["policyTypes"] = []any{"Egress"}; s["egress"] = invRule() })}, 2, false, false},
		{"no policy at all: a record with zero", nil, 0, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := invCollectNetpol(t, nsFilter{}, []string{"ns"}, tc.policies...)
			if res.Status != invOK || len(res.NetworkPolicies) != 1 {
				t.Fatalf("%+v", res)
			}
			want := wireNetworkPolicy{Namespace: "ns", Policies: tc.wantPolicies, DefaultDenyIngress: tc.wantIngress, DefaultDenyEgress: tc.wantE}
			if got := res.NetworkPolicies[0]; got != want {
				t.Errorf("got %+v, want %+v", got, want)
			}
		})
	}
}

func TestNetpolOneRecordPerInventoriedNamespace(t *testing.T) {
	deny, err := parseNsFilter("", "private-*")
	if err != nil {
		t.Fatal(err)
	}
	res := invCollectNetpol(t, deny, []string{"web", "empty", "private-data", "late"},
		invPolicy("web", nil),
		invPolicy("private-data", nil), // denied: client-side, even though a careless server returned it
		invPolicy("created-after-the-namespace-list", nil))
	got := map[string]wireNetworkPolicy{}
	for _, r := range res.NetworkPolicies {
		got[r.Namespace] = r
	}
	names := make([]string, 0, len(got))
	for n := range got {
		names = append(names, n)
	}
	sort.Strings(names)
	if want := "created-after-the-namespace-list,empty,late,web"; strings.Join(names, ",") != want {
		t.Fatalf("namespaces = %v, want %s", names, want)
	}
	if got["empty"].Policies != 0 || got["late"].Policies != 0 {
		t.Errorf("a namespace without a policy is a record with policies: 0, not an absence: %+v %+v", got["empty"], got["late"])
	}
	if !got["web"].DefaultDenyIngress || got["web"].Policies != 1 {
		t.Errorf("web: %+v", got["web"])
	}
	if got["created-after-the-namespace-list"].Policies != 1 {
		t.Errorf("a namespace that has a policy but was created after the list was read is still a record: %+v", got["created-after-the-namespace-list"])
	}
	if raw, _ := json.Marshal(res.NetworkPolicies); strings.Contains(string(raw), "private") {
		t.Errorf("a denied namespace was named: %s", raw)
	}
}

func TestNetpolListPlan(t *testing.T) {
	mustFilter := func(allow, deny string) nsFilter {
		f, err := parseNsFilter(allow, deny)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	paths := func(kr *fakeKube) []string {
		var out []string
		for _, c := range kr.calls {
			out = append(out, c.Path+"?"+c.Query.Encode())
		}
		return out
	}
	t.Run("exact allow lists one namespace at a time", func(t *testing.T) {
		kr := newFakeKube().list(t, "/api/v1/namespaces", invNamespaces(t, "a", "b", "c")...)
		kr.list(t, netpolAPIBase+"/namespaces/a/networkpolicies", invPolicy("a", nil))
		kr.list(t, netpolAPIBase+"/namespaces/b/networkpolicies")
		res := collectNetworkPolicies{}.Collect(context.Background(), kr, mustFilter("a,b", "b"), nil, invQuiet())
		// b is denied (deny wins), so only a is listed, and the cluster-wide list is never requested.
		if want := []string{"/api/v1/namespaces?", netpolAPIBase + "/namespaces/a/networkpolicies?"}; !reflect.DeepEqual(paths(kr), want) {
			t.Errorf("calls = %v, want %v", paths(kr), want)
		}
		if res.Status != invOK || len(res.NetworkPolicies) != 1 || res.NetworkPolicies[0].Namespace != "a" || res.NetworkPolicies[0].Policies != 1 {
			t.Errorf("%+v", res)
		}
	})
	t.Run("exact deny becomes field selectors", func(t *testing.T) {
		kr := newFakeKube().list(t, "/api/v1/namespaces", invNamespaces(t, "a")...)
		kr.list(t, netpolAPIBase+"/networkpolicies")
		collectNetworkPolicies{}.Collect(context.Background(), kr, mustFilter("", "zed,other-*,alpha"), nil, invQuiet())
		c := kr.callsTo(netpolAPIBase + "/networkpolicies")
		if len(c) != 1 || c[0].Query.Get("fieldSelector") != "metadata.namespace!=alpha,metadata.namespace!=zed" || c[0].PageSize != pageSizeNetPols {
			t.Errorf("%+v", c)
		}
	})
	t.Run("a glob allow list lists cluster-wide and filters client side", func(t *testing.T) {
		kr := newFakeKube().list(t, "/api/v1/namespaces", invNamespaces(t, "team-a", "team-b", "other")...)
		kr.list(t, netpolAPIBase+"/networkpolicies", invPolicy("team-a", nil), invPolicy("other", nil))
		res := collectNetworkPolicies{}.Collect(context.Background(), kr, mustFilter("team-*", ""), nil, invQuiet())
		if len(res.NetworkPolicies) != 2 || res.NetworkPolicies[0].Namespace != "team-a" || res.NetworkPolicies[1].Namespace != "team-b" {
			t.Errorf("%+v", res.NetworkPolicies)
		}
	})
	t.Run("an allow list that is entirely denied makes no policy request", func(t *testing.T) {
		kr := newFakeKube().list(t, "/api/v1/namespaces", invNamespaces(t, "a")...)
		res := collectNetworkPolicies{}.Collect(context.Background(), kr, mustFilter("a", "a"), nil, invQuiet())
		if res.Status != invOK || len(res.NetworkPolicies) != 0 || len(kr.callsTo(netpolAPIBase+"/networkpolicies")) != 0 {
			t.Errorf("%+v %v", res, paths(kr))
		}
	})
}

func TestNetpolFailuresSendNoRecords(t *testing.T) {
	forbidden := &kubeError{Class: kubeForbidden, Status: 403}
	cases := []struct {
		name         string
		failPath     string
		err          error
		wantStatus   string
		wantReason   string
		wantRequests int
	}{
		{"policies forbidden", netpolAPIBase + "/networkpolicies", forbidden, invForbidden, "forbidden:networkpolicies", 2},
		{"namespaces forbidden: a namespace with no policy could not be told from one never looked at", "/api/v1/namespaces", forbidden, invForbidden, "forbidden:namespaces", 1},
		{"server error", netpolAPIBase + "/networkpolicies", &kubeError{Class: kubeOther, Status: 500}, invError, "error:networkpolicies:500", 2},
		{"timeout", netpolAPIBase + "/networkpolicies", &kubeError{Class: kubeTimeout}, invError, "timeout", 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kr := newFakeKube().list(t, "/api/v1/namespaces", invNamespaces(t, "a")...)
			kr.list(t, netpolAPIBase+"/networkpolicies", invPolicy("a", nil))
			kr.fail(tc.failPath, tc.err)
			res := collectNetworkPolicies{}.Collect(context.Background(), kr, nsFilter{}, nil, invQuiet())
			res.applyLimits(secNetworkPolicies)
			if res.Status != tc.wantStatus || res.Reason != tc.wantReason || res.Records != 0 || res.NetworkPolicies != nil {
				t.Errorf("%+v", res)
			}
			if len(kr.calls) != tc.wantRequests {
				t.Errorf("%d requests", len(kr.calls))
			}
		})
	}
}

// A list restarted after an expired continue token (410) starts again from the beginning; what the abandoned pass had
// counted must not be counted twice.
func TestNetpolRestartAfter410DiscardsThePartialPass(t *testing.T) {
	page := func(t *testing.T, ps ...map[string]any) []byte {
		items := make([]any, 0, len(ps))
		for _, p := range ps {
			items = append(items, p)
		}
		return invJSON(t, map[string]any{"items": items})
	}
	calls := 0
	kr := invScriptKube(func(ctx context.Context, path string, q url.Values, size int, fn func([]byte) error) error {
		switch path {
		case "/api/v1/namespaces":
			return fn(page(t, invNamespaces(t, "a")[0].(map[string]any)))
		case netpolAPIBase + "/networkpolicies":
			calls++
			if calls == 1 {
				if err := fn(page(t, invPolicy("a", nil), invPolicy("a", nil))); err != nil {
					return err
				}
				return &kubeError{Class: kubeGone, Status: 410}
			}
			return fn(page(t, invPolicy("a", nil)))
		}
		return &kubeError{Class: kubeNotFound, Status: 404}
	})
	res := collectNetworkPolicies{}.Collect(context.Background(), kr, nsFilter{}, nil, invQuiet())
	if calls != 2 || res.Status != invOK || len(res.NetworkPolicies) != 1 || res.NetworkPolicies[0].Policies != 1 {
		t.Fatalf("calls=%d %+v: the two policies of the abandoned pass must be discarded", calls, res)
	}
	// Three expirations in a row: the section fails and nothing is sent.
	kr2 := invScriptKube(func(ctx context.Context, path string, q url.Values, size int, fn func([]byte) error) error {
		if path == "/api/v1/namespaces" {
			return fn(page(t, invNamespaces(t, "a")[0].(map[string]any)))
		}
		_ = fn(page(t, invPolicy("a", nil)))
		return &kubeError{Class: kubeGone, Status: 410}
	})
	res = collectNetworkPolicies{}.Collect(context.Background(), kr2, nsFilter{}, nil, invQuiet())
	if res.Status != invError || res.Reason != "gone_exhausted" || res.NetworkPolicies != nil {
		t.Errorf("%+v", res)
	}
}

// invScriptKube is a kubeReader driven by a function, for the cases a static list cannot express.
type invScriptKube func(ctx context.Context, path string, q url.Values, pageSize int, fn func([]byte) error) error

func (s invScriptKube) ListPages(ctx context.Context, path string, q url.Values, pageSize int, fn func([]byte) error) error {
	return s(ctx, path, q, pageSize, fn)
}

// objectCount keeps a number and nothing else: not the keys, not the values.
func TestObjectCountNeverKeepsKeysOrValues(t *testing.T) {
	cases := []struct {
		in   string
		want objectCount
	}{
		{`{}`, 0}, {`null`, 0}, {`[]`, 0}, {`"x"`, 0}, {`7`, 0},
		{`{"a":"CANARY-1"}`, 1},
		{`{"a":"CANARY-1","b":{"deep":["CANARY-2"]},"c":[1,2,3]}`, 3},
	}
	for _, tc := range cases {
		var c objectCount
		if err := json.Unmarshal([]byte(tc.in), &c); err != nil || c != tc.want {
			t.Errorf("%s: %v %d, want %d", tc.in, err, c, tc.want)
		}
	}
	if reflect.TypeOf(objectCount(0)).Kind() != reflect.Int {
		t.Error("objectCount must stay a plain number, so there is nowhere to keep a key or a value")
	}
	// The canary of a policy's selector, rules and annotations never reaches a decoded policy.
	var l netpolList
	body := invJSON(t, map[string]any{"items": []any{invPolicy("ns", func(s map[string]any) {
		s["podSelector"] = map[string]any{"matchLabels": map[string]any{"app": "CANARY-SEL"}, "matchExpressions": []any{map[string]any{"key": "CANARY-EXPR"}}}
		s["ingress"] = []any{map[string]any{"from": []any{map[string]any{"ipBlock": map[string]any{"cidr": "CANARY-CIDR"}}}}}
	})}})
	if err := decodeJSON(body, &l); err != nil {
		t.Fatal(err)
	}
	if dump := fmt.Sprintf("%+v", l); strings.Contains(dump, "CANARY") {
		t.Errorf("a decoded policy holds %s", dump)
	}
}

// invWalkProjection walks the struct types behind roots and fails when a JSON member of the forbidden set is decoded
// anywhere in them, so a well-meaning "just read the annotations too" cannot slip into a projection unnoticed. It
// returns the number of JSON members it inspected, so a caller can show the walk was not vacuous.
func invWalkProjection(t *testing.T, forbidden map[string]bool, roots ...any) int {
	t.Helper()
	seen := map[reflect.Type]bool{}
	members := 0
	var walk func(typ reflect.Type, path string)
	walk = func(typ reflect.Type, path string) {
		for typ.Kind() == reflect.Ptr || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Map {
			typ = typ.Elem()
		}
		if typ.Kind() != reflect.Struct || seen[typ] {
			return
		}
		seen[typ] = true
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if name != "" {
				members++
			}
			if forbidden[name] {
				t.Errorf("%s.%s decodes %q, which must never be read", path, f.Name, name)
			}
			walk(f.Type, path+"."+f.Name)
		}
	}
	for _, v := range roots {
		walk(reflect.TypeOf(v), reflect.TypeOf(v).Name())
	}
	if members == 0 {
		t.Fatal("the projection walk inspected nothing")
	}
	return members
}

func TestNetpolProjectionHasNoForbiddenFields(t *testing.T) {
	forbidden := map[string]bool{
		"name": true, "labels": true, "annotations": true, "uid": true, "managedFields": true, "ownerReferences": true,
		"from": true, "to": true, "ports": true, "ipBlock": true, "cidr": true, "except": true, "namespaceSelector": true,
		"podSelectorLabels": true, "values": true, "key": true,
	}
	// items, metadata, namespace, spec, podSelector, matchLabels, matchExpressions, policyTypes, ingress, egress.
	if n := invWalkProjection(t, forbidden, netpolList{}); n != 10 {
		t.Errorf("netpolList decodes %d JSON members, want exactly the 10 of the allowlist; a new member is a reviewed change", n)
	}
	var l namespaceNameList
	body := invJSON(t, map[string]any{"items": invNamespaces(t, "a")})
	if err := decodeJSON(body, &l); err != nil || len(l.Items) != 1 || l.Items[0].Metadata.Name != "a" {
		t.Fatalf("%v %+v", err, l)
	}
	if dump := fmt.Sprintf("%+v", l); strings.Contains(dump, "CANARY") {
		t.Errorf("a namespace name list holds %s", dump)
	}
}
