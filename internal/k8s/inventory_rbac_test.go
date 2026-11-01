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

// ---------------------------------------------------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------------------------------------------------

type invRbacRule struct {
	Groups, Resources, Verbs, Names []string
}

func (r invRbacRule) json() map[string]any {
	m := map[string]any{"apiGroups": r.Groups, "resources": r.Resources, "verbs": r.Verbs}
	if r.Names != nil {
		m["resourceNames"] = r.Names
	}
	return m
}

func invRoleObj(ns, name string, rules ...invRbacRule) map[string]any {
	rs := []any{}
	for _, r := range rules {
		rs = append(rs, r.json())
	}
	meta := map[string]any{"name": name, "uid": "CANARY-RBAC-UID", "labels": map[string]any{"team": "CANARY-RBAC-LABEL"}, "annotations": map[string]any{"owner": "CANARY-RBAC-ANNOTATION"}}
	if ns != "" {
		meta["namespace"] = ns
	}
	return map[string]any{"metadata": meta, "rules": rs, "aggregationRule": map[string]any{"clusterRoleSelectors": []any{map[string]any{"matchLabels": map[string]any{"a": "CANARY-RBAC-AGGREGATE"}}}}}
}

type invSubj struct{ Kind, Name, NS string }

func (s invSubj) json() map[string]any {
	m := map[string]any{"kind": s.Kind, "name": s.Name}
	if s.NS != "" {
		m["namespace"] = s.NS
	}
	return m
}

func invBindingObj(ns, name, refKind, refName string, subs ...invSubj) map[string]any {
	ss := []any{}
	for _, s := range subs {
		ss = append(ss, s.json())
	}
	meta := map[string]any{"name": name, "uid": "CANARY-RBAC-UID", "labels": map[string]any{"team": "CANARY-RBAC-LABEL"}, "annotations": map[string]any{"owner": "CANARY-RBAC-ANNOTATION"}}
	if ns != "" {
		meta["namespace"] = ns
	}
	return map[string]any{"metadata": meta, "roleRef": map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": refKind, "name": refName}, "subjects": ss}
}

// invRbacWorld is a fake API holding the four RBAC lists.
type invRbacWorld struct {
	clusterRoles, roles, clusterBindings, bindings []any
}

func (w invRbacWorld) kube(t testing.TB) *fakeKube {
	return newFakeKube().
		list(t, rbacAPIBase+"/clusterroles", w.clusterRoles...).
		list(t, rbacAPIBase+"/roles", w.roles...).
		list(t, rbacAPIBase+"/clusterrolebindings", w.clusterBindings...).
		list(t, rbacAPIBase+"/rolebindings", w.bindings...)
}

func (w invRbacWorld) collect(t testing.TB, f nsFilter) sectionResult {
	t.Helper()
	res := collectRBAC{}.Collect(context.Background(), w.kube(t), f, nil, invQuiet())
	res.applyLimits(secRBAC)
	return res
}

func (w invRbacWorld) byName(t testing.TB, f nsFilter) map[string]wireRBAC {
	t.Helper()
	res := w.collect(t, f)
	if res.Status != invOK {
		t.Fatalf("%+v", res)
	}
	out := map[string]wireRBAC{}
	for _, r := range res.RBAC {
		out[r.Scope+"/"+r.Namespace+"/"+r.Name] = r
	}
	return out
}

// ---------------------------------------------------------------------------------------------------------------------
// Risk tags of a role
// ---------------------------------------------------------------------------------------------------------------------

func TestRBACRiskTags(t *testing.T) {
	star := []string{"*"}
	cases := []struct {
		name string
		rule invRbacRule
		want []string
	}{
		{"nothing risky", invRbacRule{[]string{""}, []string{"pods"}, []string{"get", "list"}, nil}, []string{}},
		// wildcard_all does not hide the other tags: a rule that matches everything also reads secrets and execs.
		{"wildcard everything", invRbacRule{star, star, star, nil}, []string{riskWildcardAll, riskSecretsRead, riskPodsExec}},
		{"wildcard verbs only", invRbacRule{[]string{"apps"}, []string{"deployments"}, star, nil}, []string{riskWildcardVerbs}},
		{"wildcard resources only", invRbacRule{[]string{"apps"}, star, []string{"get"}, nil}, []string{riskWildcardResources}},
		{"wildcard verbs and resources but not groups", invRbacRule{[]string{"apps"}, star, star, nil}, []string{riskWildcardVerbs, riskWildcardResources, riskPodsExec}},
		{"secrets get", invRbacRule{[]string{""}, []string{"secrets"}, []string{"get"}, nil}, []string{riskSecretsRead}},
		{"secrets list", invRbacRule{[]string{""}, []string{"secrets"}, []string{"list"}, nil}, []string{riskSecretsRead}},
		{"secrets watch", invRbacRule{[]string{""}, []string{"secrets"}, []string{"watch"}, nil}, []string{riskSecretsRead}},
		{"secrets with any group", invRbacRule{star, []string{"secrets"}, []string{"get"}, nil}, []string{riskSecretsRead}},
		{"secrets create only is not a read", invRbacRule{[]string{""}, []string{"secrets"}, []string{"create", "update"}, nil}, []string{}},
		{"secrets read restricted by resourceNames is not secrets_read", invRbacRule{[]string{""}, []string{"secrets"}, []string{"get"}, []string{"CANARY-ONE-SECRET"}}, []string{}},
		{"secrets in another API group is not the core secrets", invRbacRule{[]string{"example.test"}, []string{"secrets"}, []string{"get"}, nil}, []string{}},
		{"wildcard resources with a read verb reads secrets too", invRbacRule{[]string{""}, star, []string{"get"}, nil}, []string{riskWildcardResources, riskSecretsRead}},
		{"wildcard verbs on secrets", invRbacRule{[]string{""}, []string{"secrets"}, star, nil}, []string{riskWildcardVerbs, riskSecretsRead}},
		{"pods/exec create", invRbacRule{[]string{""}, []string{"pods/exec"}, []string{"create"}, nil}, []string{riskPodsExec}},
		{"pods/attach create", invRbacRule{[]string{""}, []string{"pods/attach"}, []string{"create"}, nil}, []string{riskPodsExec}},
		{"pods/exec get is not the create verb", invRbacRule{[]string{""}, []string{"pods/exec"}, []string{"get"}, nil}, []string{}},
		{"*/exec spelling matches pods/exec in Kubernetes", invRbacRule{[]string{""}, []string{"*/exec"}, []string{"create"}, nil}, []string{riskPodsExec}},
		{"*/attach spelling", invRbacRule{[]string{""}, []string{"*/attach"}, []string{"*"}, nil}, []string{riskWildcardVerbs, riskPodsExec}},
		{"wildcard resources with create can exec", invRbacRule{[]string{""}, star, []string{"create"}, nil}, []string{riskWildcardResources, riskPodsExec}},
		{"impersonate", invRbacRule{[]string{""}, []string{"users"}, []string{"impersonate"}, nil}, []string{riskImpersonateEscalate}},
		{"escalate", invRbacRule{[]string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"escalate"}, nil}, []string{riskImpersonateEscalate}},
		{"bind", invRbacRule{[]string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"bind"}, nil}, []string{riskImpersonateEscalate}},
		{"nodes/proxy get", invRbacRule{[]string{""}, []string{"nodes/proxy"}, []string{"get"}, nil}, []string{riskNodesProxy}},
		{"nodes/proxy create", invRbacRule{[]string{""}, []string{"nodes/proxy"}, []string{"create"}, nil}, []string{riskNodesProxy}},
		{"nodes/proxy list is not on the table", invRbacRule{[]string{""}, []string{"nodes/proxy"}, []string{"list"}, nil}, []string{}},
		{"*/proxy spelling", invRbacRule{[]string{""}, []string{"*/proxy"}, []string{"get"}, nil}, []string{riskNodesProxy}},
		{"nodes (no proxy) is nothing", invRbacRule{[]string{""}, []string{"nodes"}, []string{"get", "list"}, nil}, []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := rulesRisks([]rbacRuleProj{decodeRule(t, tc.rule)}).names()
			if !reflect.DeepEqual(got, sortedCopy(tc.want)) {
				t.Errorf("got %v, want %v", got, sortedCopy(tc.want))
			}
		})
	}

	t.Run("tags are the union over the rules, and 'not wildcard_all' is per rule", func(t *testing.T) {
		rules := []rbacRuleProj{
			decodeRule(t, invRbacRule{star, star, star, nil}),                                        // wildcard_all
			decodeRule(t, invRbacRule{[]string{"apps"}, []string{"deployments"}, star, nil}),         // wildcard_verbs on another rule
			decodeRule(t, invRbacRule{[]string{""}, []string{"pods/exec"}, []string{"create"}, nil}), // pods_exec
		}
		want := sortedCopy([]string{riskWildcardAll, riskWildcardVerbs, riskPodsExec, riskSecretsRead})
		if got := rulesRisks(rules).names(); !reflect.DeepEqual(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})
	t.Run("a role with no rules has no tags", func(t *testing.T) {
		if got := rulesRisks(nil).names(); len(got) != 0 {
			t.Errorf("%v", got)
		}
	})
}

func decodeRule(t testing.TB, r invRbacRule) rbacRuleProj {
	t.Helper()
	var out rbacRuleProj
	if err := json.Unmarshal(invJSON(t, r.json()), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// sortedCopy sorts like rbacRisks.names does; the tables list tags in the order a human reads them.
func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

// roleRisks keeps the set of tags and nothing of the rules: resourceNames values, verbs and groups are gone once the
// array has been scanned, and an array that cannot be decoded is an error, never "no risk".
func TestRoleRisksKeepsNoRuleContent(t *testing.T) {
	var p roleProj
	body := invJSON(t, invRoleObj("", "r", invRbacRule{[]string{""}, []string{"secrets"}, []string{"get"}, []string{"CANARY-RESOURCE-NAME"}}))
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatal(err)
	}
	if dump := fmt.Sprintf("%+v", p); strings.Contains(dump, "CANARY") {
		t.Errorf("a decoded role holds %s", dump)
	}
	if reflect.TypeOf(roleRisks(0)).Kind() != reflect.Uint16 {
		t.Error("roleRisks must stay a bit set, so there is nowhere to keep a rule")
	}
	if p.Rules != 0 {
		t.Errorf("a secrets read restricted by resourceNames must not be tagged: %v", rbacRisks(p.Rules).names())
	}
	for _, bad := range []string{`{"metadata":{"name":"r"},"rules":"CANARY-NOT-AN-ARRAY"}`, `{"metadata":{"name":"r"},"rules":[1,2]}`} {
		var q roleProj
		if err := json.Unmarshal([]byte(bad), &q); err == nil {
			t.Errorf("%s decoded without an error: an unreadable rule set must not read as clean", bad)
		}
	}
	var n roleProj
	if err := json.Unmarshal([]byte(`{"metadata":{"name":"r"},"rules":null}`), &n); err != nil || n.Rules != 0 {
		t.Errorf("null rules: %v %v", err, n.Rules)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Bindings
// ---------------------------------------------------------------------------------------------------------------------

var (
	invSecretsRead = invRbacRule{[]string{""}, []string{"secrets"}, []string{"get", "list"}, nil}
	invWildcardAll = invRbacRule{[]string{"*"}, []string{"*"}, []string{"*"}, nil}
	invHarmless    = invRbacRule{[]string{""}, []string{"pods"}, []string{"get"}, nil}
	invNodeRole    = invRbacRule{[]string{""}, []string{"secrets", "configmaps"}, []string{"get", "list", "watch"}, nil}
)

func TestRBACBindingTags(t *testing.T) {
	w := invRbacWorld{
		clusterRoles: []any{
			invRoleObj("", "cluster-admin", invWildcardAll),
			invRoleObj("", "secret-reader", invSecretsRead),
			invRoleObj("", "harmless", invHarmless),
		},
		roles: []any{
			invRoleObj("web", "local-secrets", invSecretsRead),
			invRoleObj("web", "local-harmless", invHarmless),
		},
		clusterBindings: []any{
			// cluster-admin: the role's own wildcard_all is not added, cluster_admin stands for it
			invBindingObj("", "ops", kindClusterRole, "cluster-admin", invSubj{subjectUser, "ops@example.test", ""}),
			invBindingObj("", "readers", kindClusterRole, "secret-reader", invSubj{subjectGroup, "devs", ""}),
			invBindingObj("", "nobody-risky", kindClusterRole, "harmless", invSubj{subjectGroup, "devs", ""}),
			// anonymous alone is enough
			invBindingObj("", "anon-harmless", kindClusterRole, "harmless", invSubj{subjectUser, "system:anonymous", ""}),
			invBindingObj("", "unauth-harmless", kindClusterRole, "harmless", invSubj{subjectGroup, "system:unauthenticated", ""}),
			// broad group alone is context and never emits
			invBindingObj("", "broad-harmless", kindClusterRole, "harmless", invSubj{subjectGroup, "system:authenticated", ""}),
			invBindingObj("", "broad-sa-harmless", kindClusterRole, "harmless", invSubj{subjectGroup, "system:serviceaccounts", ""}),
			invBindingObj("", "broad-ns-harmless", kindClusterRole, "harmless", invSubj{subjectGroup, "system:serviceaccounts:web", ""}),
			// on a binding that is emitted the broad tag stays in roleRisks
			invBindingObj("", "broad-readers", kindClusterRole, "secret-reader", invSubj{subjectGroup, "system:authenticated", ""}),
			// a role that is not in the lists contributes no tags
			invBindingObj("", "dangling", kindClusterRole, "gone-role", invSubj{subjectGroup, "devs", ""}),
		},
		bindings: []any{
			invBindingObj("web", "local", kindRole, "local-secrets", invSubj{subjectServiceAccount, "app", "web"}),
			invBindingObj("web", "local-ok", kindRole, "local-harmless", invSubj{subjectServiceAccount, "app", "web"}),
			invBindingObj("web", "via-cluster-role", kindClusterRole, "secret-reader", invSubj{subjectUser, "bob", ""}),
			invBindingObj("web", "admin-in-ns", kindClusterRole, "cluster-admin", invSubj{subjectUser, "carol", ""}),
			// a Role of ANOTHER namespace with the same name must not be picked up
			invBindingObj("other", "wrong-ns", kindRole, "local-secrets", invSubj{subjectUser, "dave", ""}),
		},
	}
	got := w.byName(t, nsFilter{})
	risks := func(key string) string {
		r, ok := got[key]
		if !ok {
			return "<absent>"
		}
		return strings.Join(r.RoleRisks, ",")
	}
	want := map[string]string{
		"cluster//ops":                   "cluster_admin",
		"cluster//readers":               "secrets_read",
		"cluster//nobody-risky":          "<absent>",
		"cluster//anon-harmless":         "anonymous_subject",
		"cluster//unauth-harmless":       "anonymous_subject",
		"cluster//broad-harmless":        "<absent>",
		"cluster//broad-sa-harmless":     "<absent>",
		"cluster//broad-ns-harmless":     "<absent>",
		"cluster//broad-readers":         "broad_group_subject,secrets_read",
		"cluster//dangling":              "<absent>",
		"namespace/web/local":            "secrets_read",
		"namespace/web/local-ok":         "<absent>",
		"namespace/web/via-cluster-role": "secrets_read",
		"namespace/web/admin-in-ns":      "cluster_admin",
		"namespace/other/wrong-ns":       "<absent>",
	}
	for key, wantRisks := range want {
		if g := risks(key); g != wantRisks {
			t.Errorf("%s: risks %q, want %q", key, g, wantRisks)
		}
	}
	if len(got) != 8 {
		t.Errorf("%d records: %v", len(got), keysOf(got))
	}
	// Wire shape of a cluster-scoped and a namespaced record.
	ops := got["cluster//ops"]
	if ops.Scope != "cluster" || ops.Namespace != "" || ops.RoleKind != "ClusterRole" || ops.RoleName != "cluster-admin" || ops.SubjectsTruncated ||
		!reflect.DeepEqual(ops.Subjects, []wireSubject{{Kind: "User", Name: "ops@example.test"}}) {
		t.Errorf("ops = %+v", ops)
	}
	loc := got["namespace/web/local"]
	if loc.Scope != "namespace" || loc.Namespace != "web" || loc.RoleKind != "Role" || loc.RoleName != "local-secrets" ||
		!reflect.DeepEqual(loc.Subjects, []wireSubject{{Kind: "ServiceAccount", Namespace: "web", Name: "app"}}) {
		t.Errorf("local = %+v", loc)
	}
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestRBACNamespacedBindingInExcludedNamespaceIsSkipped(t *testing.T) {
	deny, _ := parseNsFilter("", "private")
	w := invRbacWorld{
		clusterRoles: []any{invRoleObj("", "secret-reader", invSecretsRead)},
		bindings: []any{
			invBindingObj("web", "kept", kindClusterRole, "secret-reader", invSubj{subjectUser, "bob", ""}),
			invBindingObj("private", "CANARY-DENIED-RB", kindClusterRole, "secret-reader", invSubj{subjectUser, "CANARY-DENIED-USER", ""}),
		},
	}
	res := w.collect(t, deny)
	raw, _ := json.Marshal(res)
	if res.Status != invOK || len(res.RBAC) != 1 || res.RBAC[0].Name != "kept" || strings.Contains(string(raw), "CANARY") || strings.Contains(string(raw), "private") {
		t.Errorf("%s", raw)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Kubernetes' own bindings
// ---------------------------------------------------------------------------------------------------------------------

func TestRBACBootstrapFilter(t *testing.T) {
	w := invRbacWorld{
		clusterRoles: []any{
			invRoleObj("", "cluster-admin", invWildcardAll),
			invRoleObj("", "system:node", invNodeRole),
			invRoleObj("", "system:controller:x", invWildcardAll),
			invRoleObj("", "system:kube-scheduler", invHarmless),
			invRoleObj("", "system:basic-user", invRbacRule{[]string{"authorization.k8s.io"}, []string{"selfsubjectaccessreviews"}, []string{"create"}, nil}),
			invRoleObj("", "system:discovery", invRbacRule{nil, nil, []string{"get"}, nil}),
			invRoleObj("", "system:public-info-viewer", invRbacRule{nil, nil, []string{"get"}, nil}),
			invRoleObj("", "system:service-account-issuer-discovery", invRbacRule{nil, nil, []string{"get"}, nil}),
			invRoleObj("", "wild", invWildcardAll),
			invRoleObj("", "reader", invSecretsRead),
			invRoleObj("", "foo", invSecretsRead),
		},
		clusterBindings: []any{
			// --- Kubernetes' own bindings, nothing added: all skipped
			invBindingObj("", "cluster-admin", kindClusterRole, "cluster-admin", invSubj{subjectGroup, "system:masters", ""}),
			invBindingObj("", "system:node", kindClusterRole, "system:node"), // the default has no subjects
			invBindingObj("", "system:controller:x", kindClusterRole, "system:controller:x", invSubj{subjectServiceAccount, "x-controller", "kube-system"}),
			invBindingObj("", "system:kube-scheduler", kindClusterRole, "system:kube-scheduler", invSubj{subjectUser, "system:kube-scheduler", ""}),
			invBindingObj("", "system:basic-user", kindClusterRole, "system:basic-user", invSubj{subjectGroup, "system:authenticated", ""}),
			invBindingObj("", "system:discovery", kindClusterRole, "system:discovery", invSubj{subjectGroup, "system:authenticated", ""}),
			invBindingObj("", "system:public-info-viewer", kindClusterRole, "system:public-info-viewer",
				invSubj{subjectGroup, "system:authenticated", ""}, invSubj{subjectGroup, "system:unauthenticated", ""}),
			invBindingObj("", "system:service-account-issuer-discovery", kindClusterRole, "system:service-account-issuer-discovery", invSubj{subjectGroup, "system:serviceaccounts", ""}),

			// --- everything below must be reported
			invBindingObj("", "e-admin-authenticated", kindClusterRole, "cluster-admin", invSubj{subjectGroup, "system:authenticated", ""}),
			invBindingObj("", "e-wild-sas", kindClusterRole, "wild", invSubj{subjectGroup, "system:serviceaccounts", ""}),
			invBindingObj("", "e-wild-sas-ns", kindClusterRole, "wild", invSubj{subjectGroup, "system:serviceaccounts:web", ""}),
			invBindingObj("", "e-user-system-foo", kindClusterRole, "foo", invSubj{subjectUser, "mallory", ""}), // named like a default, roleRef has another name
			invBindingObj("", "system:foo", kindClusterRole, "foo", invSubj{subjectUser, "mallory", ""}),        // name starts with system: but the roleRef is another name
			invBindingObj("", "system:unauth-wild", kindClusterRole, "wild", invSubj{subjectGroup, "system:unauthenticated", ""}),
		},
	}
	got := w.byName(t, nsFilter{})
	for _, name := range []string{"cluster-admin", "system:node", "system:controller:x", "system:kube-scheduler", "system:basic-user", "system:discovery", "system:public-info-viewer", "system:service-account-issuer-discovery"} {
		if r, ok := got["cluster//"+name]; ok {
			t.Errorf("%s is a Kubernetes default with nothing added and must be skipped, got %+v", name, r)
		}
	}
	for _, name := range []string{"e-admin-authenticated", "e-wild-sas", "e-wild-sas-ns", "e-user-system-foo", "system:foo", "system:unauth-wild"} {
		if _, ok := got["cluster//"+name]; !ok {
			t.Errorf("%s must be reported", name)
		}
	}
	// broad_group_subject stays on an emitted binding.
	if r := got["cluster//e-wild-sas"]; !reflect.DeepEqual(r.RoleRisks, []string{riskBroadGroupSubject, riskPodsExec, riskSecretsRead, riskWildcardAll}) {
		t.Errorf("roleRisks = %v", r.RoleRisks)
	}
	if r := got["cluster//e-admin-authenticated"]; !reflect.DeepEqual(r.RoleRisks, []string{riskBroadGroupSubject, riskClusterAdmin}) {
		t.Errorf("roleRisks = %v", r.RoleRisks)
	}
	if r := got["cluster//system:unauth-wild"]; !reflect.DeepEqual(r.RoleRisks, []string{riskAnonymousSubject, riskPodsExec, riskSecretsRead, riskWildcardAll}) {
		t.Errorf("roleRisks = %v", r.RoleRisks)
	}
}

func TestRBACSomethingAddedToADefaultBindingIsReported(t *testing.T) {
	w := invRbacWorld{
		clusterRoles: []any{
			invRoleObj("", "cluster-admin", invWildcardAll),
			invRoleObj("", "system:node", invNodeRole),
			invRoleObj("", "system:basic-user", invHarmless),
			invRoleObj("", "system:discovery", invSecretsRead), // a default role someone made risky
		},
		clusterBindings: []any{
			invBindingObj("", "cluster-admin", kindClusterRole, "cluster-admin", invSubj{subjectGroup, "system:masters", ""}, invSubj{subjectUser, "mallory", ""}),
			invBindingObj("", "system:node", kindClusterRole, "system:node", invSubj{subjectUser, "mallory", ""}),
			// a human added to a default whose role is harmless: nothing is granted, nothing to report
			invBindingObj("", "system:basic-user", kindClusterRole, "system:basic-user", invSubj{subjectGroup, "system:authenticated", ""}, invSubj{subjectUser, "mallory", ""}),
			invBindingObj("", "system:discovery", kindClusterRole, "system:discovery", invSubj{subjectGroup, "system:authenticated", ""}),
		},
	}
	got := w.byName(t, nsFilter{})
	if r := got["cluster//cluster-admin"]; !reflect.DeepEqual(r.RoleRisks, []string{riskClusterAdmin}) || len(r.Subjects) != 2 {
		t.Errorf("an extra subject on cluster-admin must be reported: %+v", r)
	}
	if r := got["cluster//system:node"]; !reflect.DeepEqual(r.RoleRisks, []string{riskSecretsRead}) {
		t.Errorf("a human on system:node must be reported: %+v", r)
	}
	if r, ok := got["cluster//system:basic-user"]; ok {
		t.Errorf("a harmless default role has nothing to report: %+v", r)
	}
	if r := got["cluster//system:discovery"]; !reflect.DeepEqual(r.RoleRisks, []string{riskBroadGroupSubject, riskSecretsRead}) {
		t.Errorf("a default binding whose role carries a risk tag must be reported: %+v", r)
	}
}

// A subject name that merely starts with `system:` is not a Kubernetes system identity (§4.5.4: nothing is skipped on the
// strength of a `system:` prefix alone). Every binding here has the bootstrap SHAPE (name `system:*`, roleRef of the same
// name) and a role with risk tags, so the only thing that can hide it is the subject test.
func TestRBACBootstrapSkipNeedsRealSystemIdentities(t *testing.T) {
	w := invRbacWorld{
		clusterRoles: []any{
			invRoleObj("", "system:node", invNodeRole),
			invRoleObj("", "system:controller:x", invWildcardAll),
			invRoleObj("", "system:controller:y", invWildcardAll),
			invRoleObj("", "system:controller:z", invWildcardAll),
			invRoleObj("", "system:controller:v", invWildcardAll),
			invRoleObj("", "system:controller:w", invWildcardAll),
			invRoleObj("", "system:controller:ok1", invWildcardAll),
			invRoleObj("", "system:controller:ok2", invWildcardAll),
			invRoleObj("", "system:kube-scheduler", invSecretsRead),
			invRoleObj("", "system:kube-controller-manager", invSecretsRead),
			invRoleObj("", "system:node-proxier", invSecretsRead),
			invRoleObj("", "foo", invSecretsRead),
			invRoleObj("", "cluster-admin", invWildcardAll),
		},
		clusterBindings: []any{
			// --- the evasions: each of these must be reported
			invBindingObj("", "system:node", kindClusterRole, "system:node", invSubj{subjectUser, "system:foo", ""}),
			invBindingObj("", "system:controller:x", kindClusterRole, "system:controller:x", invSubj{subjectUser, "system:serviceaccount:app:evil", ""}),
			invBindingObj("", "system:controller:y", kindClusterRole, "system:controller:y",
				invSubj{subjectServiceAccount, "default", "kube-system"}, invSubj{subjectGroup, "system:ci-admins", ""}),
			invBindingObj("", "system:controller:z", kindClusterRole, "system:controller:z", invSubj{subjectGroup, "system:bootstrappersX", ""}),
			invBindingObj("", "system:controller:v", kindClusterRole, "system:controller:v", invSubj{subjectUser, "system:serviceaccount:", ""}),
			// a ServiceAccount of another namespace on a default binding
			invBindingObj("", "system:controller:w", kindClusterRole, "system:controller:w", invSubj{subjectServiceAccount, "x-controller", "app"}),
			// the bootstrap shape with a risky role bound to Group system:authenticated
			invBindingObj("", "system:kube-scheduler", kindClusterRole, "system:kube-scheduler", invSubj{subjectGroup, "system:authenticated", ""}),
			// the binding name is system:foo, the roleRef is another name: no bootstrap shape, whoever the subject is
			invBindingObj("", "system:foo", kindClusterRole, "foo", invSubj{subjectUser, "system:kube-scheduler", ""}),

			// --- the real thing, nothing added: skipped
			invBindingObj("", "system:controller:ok1", kindClusterRole, "system:controller:ok1",
				invSubj{subjectServiceAccount, "ok-controller", "kube-system"}, invSubj{subjectUser, "system:serviceaccount:kube-system:other-controller", ""}),
			invBindingObj("", "system:controller:ok2", kindClusterRole, "system:controller:ok2",
				invSubj{subjectGroup, "system:masters", ""}, invSubj{subjectGroup, "system:nodes", ""},
				invSubj{subjectGroup, "system:bootstrappers", ""}, invSubj{subjectGroup, "system:bootstrappers:kubeadm:default-node-token", ""}),
			invBindingObj("", "system:kube-controller-manager", kindClusterRole, "system:kube-controller-manager", invSubj{subjectUser, "system:kube-controller-manager", ""}),
			invBindingObj("", "system:node-proxier", kindClusterRole, "system:node-proxier", invSubj{subjectUser, "system:kube-proxy", ""}),
		},
		// A ServiceAccount of a namespace other than kube-system on a NAMESPACED default-shaped binding is reported too.
		roles:    []any{invRoleObj("web", "system:node", invNodeRole)},
		bindings: []any{invBindingObj("web", "system:node", kindRole, "system:node", invSubj{subjectServiceAccount, "n", "web"})},
	}

	got := w.byName(t, nsFilter{})
	for _, name := range []string{
		"system:node", "system:controller:x", "system:controller:y", "system:controller:z", "system:controller:v", "system:controller:w",
		"system:kube-scheduler", "system:foo",
	} {
		if _, ok := got["cluster//"+name]; !ok {
			t.Errorf("cluster binding %s must be reported", name)
		}
	}
	if _, ok := got["namespace/web/system:node"]; !ok {
		t.Errorf("a ServiceAccount of a non-kube-system namespace on a default-shaped binding must be reported")
	}
	for _, name := range []string{"system:controller:ok1", "system:controller:ok2", "system:kube-controller-manager", "system:node-proxier"} {
		if r, ok := got["cluster//"+name]; ok {
			t.Errorf("%s is Kubernetes' own binding with real system identities and must be skipped, got %+v", name, r)
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Subjects
// ---------------------------------------------------------------------------------------------------------------------

func TestRBACSubjectMasking(t *testing.T) {
	deny, _ := parseNsFilter("", "private")
	w := invRbacWorld{
		clusterRoles: []any{invRoleObj("", "cluster-admin", invWildcardAll)},
		clusterBindings: []any{invBindingObj("", "admins", kindClusterRole, "cluster-admin",
			invSubj{subjectServiceAccount, "CANARY-SA-1", "private"},
			invSubj{subjectServiceAccount, "CANARY-SA-2", "private"}, // collapses with the one above once masked
			invSubj{subjectServiceAccount, "kept", "web"},
			invSubj{subjectGroup, "system:serviceaccounts:private", ""},
			invSubj{subjectGroup, "system:serviceaccounts:web", ""},
			invSubj{subjectUser, "system:serviceaccount:private:CANARY-USER", ""},
			invSubj{subjectUser, "system:serviceaccount:web:fine", ""},
			invSubj{subjectUser, "alice@example.test", ""})},
	}
	got := w.byName(t, deny)["cluster//admins"]
	want := []wireSubject{
		{Kind: "Group", Name: "excluded"},
		{Kind: "Group", Name: "system:serviceaccounts:web"},
		{Kind: "ServiceAccount", Namespace: "excluded", Name: "excluded"},
		{Kind: "ServiceAccount", Namespace: "web", Name: "kept"},
		{Kind: "User", Name: "alice@example.test"},
		{Kind: "User", Name: "excluded"},
		{Kind: "User", Name: "system:serviceaccount:web:fine"},
	}
	if !reflect.DeepEqual(got.Subjects, want) {
		t.Errorf("subjects = %+v\nwant      %+v", got.Subjects, want)
	}
	if raw, _ := json.Marshal(got); strings.Contains(string(raw), "CANARY") || strings.Contains(string(raw), "private") {
		t.Errorf("an excluded namespace leaked: %s", raw)
	}
	// An allow list masks everything outside it, the same way (it lists namespace by namespace, so those paths exist).
	allow, _ := parseNsFilter("web", "")
	kr := w.kube(t).
		list(t, rbacAPIBase+"/namespaces/web/roles").
		list(t, rbacAPIBase+"/namespaces/web/rolebindings")
	res := collectRBAC{}.Collect(context.Background(), kr, allow, nil, invQuiet())
	if raw, _ := json.Marshal(res); res.Status != invOK || len(res.RBAC) != 1 || strings.Contains(string(raw), "private") || strings.Contains(string(raw), "CANARY") {
		t.Errorf("a namespace outside the allow list leaked: %s", raw)
	}
}

func TestRBACSubjectsAreCappedAtFiftyAndSorted(t *testing.T) {
	var subs []invSubj
	for i := 99; i >= 0; i-- { // reversed: the cut must be of the sorted list, not of the arrival order
		subs = append(subs, invSubj{subjectUser, fmt.Sprintf("user-%03d", i), ""})
	}
	w := invRbacWorld{
		clusterRoles:    []any{invRoleObj("", "cluster-admin", invWildcardAll)},
		clusterBindings: []any{invBindingObj("", "many", kindClusterRole, "cluster-admin", subs...)},
	}
	r := w.byName(t, nsFilter{})["cluster//many"]
	if len(r.Subjects) != limitRBACSubjects || !r.SubjectsTruncated || r.Subjects[0].Name != "user-000" || r.Subjects[49].Name != "user-049" {
		t.Errorf("%d subjects, truncated=%v, first=%v last=%v", len(r.Subjects), r.SubjectsTruncated, r.Subjects[0], r.Subjects[len(r.Subjects)-1])
	}
	// Exactly fifty is not truncated.
	w.clusterBindings = []any{invBindingObj("", "fifty", kindClusterRole, "cluster-admin", subs[:50]...)}
	if r := w.byName(t, nsFilter{})["cluster//fifty"]; len(r.Subjects) != 50 || r.SubjectsTruncated {
		t.Errorf("%d subjects, truncated=%v", len(r.Subjects), r.SubjectsTruncated)
	}
	// A subject that cannot be one is dropped and the list is then reported as incomplete.
	w.clusterBindings = []any{invBindingObj("", "odd", kindClusterRole, "cluster-admin", invSubj{"Robot", "r2d2", ""}, invSubj{subjectUser, "", ""}, invSubj{subjectUser, "real", ""})}
	if r := w.byName(t, nsFilter{})["cluster//odd"]; !reflect.DeepEqual(r.Subjects, []wireSubject{{Kind: "User", Name: "real"}}) || !r.SubjectsTruncated {
		t.Errorf("%+v", r)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Failures and limits
// ---------------------------------------------------------------------------------------------------------------------

func TestRBACAnInvalidBindingMakesTheSectionPartial(t *testing.T) {
	w := invRbacWorld{
		clusterRoles: []any{invRoleObj("", "cluster-admin", invWildcardAll)},
		clusterBindings: []any{
			invBindingObj("", "good", kindClusterRole, "cluster-admin", invSubj{subjectUser, "ops", ""}),
			invBindingObj("", "bad-kind", "Pod", "cluster-admin", invSubj{subjectUser, "ops", ""}),
			invBindingObj("", "role-in-a-cluster-binding", kindRole, "x", invSubj{subjectUser, "ops", ""}),
			invBindingObj("", "no-ref-name", kindClusterRole, "", invSubj{subjectUser, "ops", ""}),
		},
		bindings: []any{invBindingObj("", "namespaced-without-namespace", kindClusterRole, "cluster-admin", invSubj{subjectUser, "ops", ""})},
	}
	res := w.collect(t, nsFilter{})
	if res.Status != invPartial || res.Reason != reasonRecordInvalid || len(res.RBAC) != 1 || res.RBAC[0].Name != "good" {
		t.Errorf("a binding that was dropped must not look like a clean one: %+v", res)
	}
}

func TestRBACEveryListMustSucceed(t *testing.T) {
	forbidden := &kubeError{Class: kubeForbidden, Status: 403}
	for _, tc := range []struct{ path, reason string }{
		{rbacAPIBase + "/clusterroles", "forbidden:clusterroles"},
		{rbacAPIBase + "/roles", "forbidden:roles"},
		{rbacAPIBase + "/clusterrolebindings", "forbidden:clusterrolebindings"},
		{rbacAPIBase + "/rolebindings", "forbidden:rolebindings"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			w := invRbacWorld{
				clusterRoles:    []any{invRoleObj("", "cluster-admin", invWildcardAll)},
				clusterBindings: []any{invBindingObj("", "ops", kindClusterRole, "cluster-admin", invSubj{subjectUser, "ops", ""})},
			}
			kr := w.kube(t).fail(tc.path, forbidden)
			res := collectRBAC{}.Collect(context.Background(), kr, nsFilter{}, nil, invQuiet())
			res.applyLimits(secRBAC)
			if res.Status != invForbidden || res.Reason != tc.reason || res.RBAC != nil || res.Records != 0 {
				t.Errorf("%+v: a missing permission must show as forbidden and never as clean, and no record may be sent", res)
			}
		})
	}
}

func TestRBACRestartAfter410DiscardsThePartialPass(t *testing.T) {
	page := func(items ...map[string]any) []byte {
		out := make([]any, 0, len(items))
		for _, i := range items {
			out = append(out, i)
		}
		return invJSON(t, map[string]any{"items": out})
	}
	calls := map[string]int{}
	kr := invScriptKube(func(ctx context.Context, path string, q url.Values, size int, fn func([]byte) error) error {
		calls[path]++
		switch path {
		case rbacAPIBase + "/clusterroles":
			return fn(page(invRoleObj("", "cluster-admin", invWildcardAll)))
		case rbacAPIBase + "/roles":
			return fn(page())
		case rbacAPIBase + "/clusterrolebindings":
			if calls[path] == 1 {
				_ = fn(page(invBindingObj("", "stale", kindClusterRole, "cluster-admin", invSubj{subjectUser, "ghost", ""})))
				return &kubeError{Class: kubeGone, Status: 410}
			}
			return fn(page(invBindingObj("", "fresh", kindClusterRole, "cluster-admin", invSubj{subjectUser, "ops", ""})))
		case rbacAPIBase + "/rolebindings":
			return fn(page())
		}
		return &kubeError{Class: kubeNotFound, Status: 404}
	})
	res := collectRBAC{}.Collect(context.Background(), kr, nsFilter{}, nil, invQuiet())
	if res.Status != invOK || len(res.RBAC) != 1 || res.RBAC[0].Name != "fresh" {
		t.Fatalf("%+v: the binding of the abandoned pass must be discarded", res)
	}
}

func TestRBACListPlanFiltersRolesAndBindingsByNamespace(t *testing.T) {
	allow, _ := parseNsFilter("web,api", "")
	kr := newFakeKube().
		list(t, rbacAPIBase+"/clusterroles").
		list(t, rbacAPIBase+"/clusterrolebindings").
		list(t, rbacAPIBase+"/namespaces/api/roles").list(t, rbacAPIBase+"/namespaces/web/roles").
		list(t, rbacAPIBase+"/namespaces/api/rolebindings").list(t, rbacAPIBase+"/namespaces/web/rolebindings")
	res := collectRBAC{}.Collect(context.Background(), kr, allow, nil, invQuiet())
	if res.Status != invOK {
		t.Fatalf("%+v", res)
	}
	var paths []string
	for _, c := range kr.calls {
		paths = append(paths, c.Path)
	}
	want := []string{
		rbacAPIBase + "/clusterroles", rbacAPIBase + "/namespaces/api/roles", rbacAPIBase + "/namespaces/web/roles",
		rbacAPIBase + "/clusterrolebindings", rbacAPIBase + "/namespaces/api/rolebindings", rbacAPIBase + "/namespaces/web/rolebindings",
	}
	if !reflect.DeepEqual(paths, want) {
		t.Errorf("calls = %v\nwant    %v", paths, want)
	}
	// Cluster-scoped lists carry no namespace selector, ever.
	for _, c := range kr.calls {
		if strings.HasSuffix(c.Path, "/clusterroles") || strings.HasSuffix(c.Path, "/clusterrolebindings") {
			if c.Query.Get("fieldSelector") != "" {
				t.Errorf("%s has a field selector", c.Path)
			}
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// The allowlist itself
// ---------------------------------------------------------------------------------------------------------------------

func TestRBACProjectionHasNoForbiddenFields(t *testing.T) {
	forbidden := map[string]bool{
		"labels": true, "annotations": true, "uid": true, "managedFields": true, "aggregationRule": true, "clusterRoleSelectors": true,
		"nonResourceURLs": true, "apiGroup": true, "resourceVersion": true, "creationTimestamp": true,
	}
	// roleList: items, metadata, name, namespace, rules; the rules member is a bit set, not a struct.
	if n := invWalkProjection(t, forbidden, roleList{}); n != 5 {
		t.Errorf("roleList decodes %d JSON members, want exactly the 5 of the allowlist; a new member is a reviewed change", n)
	}
	// bindingList: items, metadata, name, namespace, roleRef, kind, name, subjects, kind, name, namespace.
	if n := invWalkProjection(t, forbidden, bindingList{}); n != 11 {
		t.Errorf("bindingList decodes %d JSON members, want exactly the 11 of the allowlist; a new member is a reviewed change", n)
	}
	// The rule struct that is scanned (and dropped) reads three lists and the LENGTH of resourceNames, nothing else.
	if n := invWalkProjection(t, forbidden, rbacRuleProj{}); n != 4 {
		t.Errorf("rbacRuleProj decodes %d JSON members, want 4", n)
	}
	if reflect.TypeOf(rbacRuleProj{}.ResourceNames) != reflect.TypeOf(countOnly(0)) {
		t.Error("resourceNames must be read as a length only")
	}
}
