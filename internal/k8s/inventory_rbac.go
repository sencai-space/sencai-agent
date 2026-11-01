package k8s

// The `rbac` section (cluster-inventory contract §4.5.4, decision D-31): which RoleBindings and ClusterRoleBindings
// grant something risky, and to whom. It is a SUMMARY, not a copy of the RBAC objects: a role's rules are reduced to a
// handful of risk tags while the JSON is scanned and are never retained; resourceNames values, labels, annotations and
// aggregation rules are never decoded; bindings that carry no risk are not sent at all.
//
// Subject names are personal data (a User subject may be an e-mail address): they are sent only for emitted (risky)
// bindings, at most 50 per binding, and a subject that lives in a namespace the filter excludes is masked.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"sort"
	"strings"
)

const (
	rbacAPIBase = "/apis/rbac.authorization.k8s.io/v1"

	rbacScopeCluster   = "cluster"
	rbacScopeNamespace = "namespace"

	kindRole        = "Role"
	kindClusterRole = "ClusterRole"

	// maskedSubject replaces the namespace and the name of a subject that lives in a namespace the filter excludes.
	maskedSubject = "excluded"
)

// Risk tags (§4.5.4). The first seven describe what a role can do, the last three come from who is bound to it.
const (
	riskWildcardAll         = "wildcard_all"
	riskWildcardVerbs       = "wildcard_verbs"
	riskWildcardResources   = "wildcard_resources"
	riskSecretsRead         = "secrets_read"
	riskPodsExec            = "pods_exec"
	riskImpersonateEscalate = "impersonate_escalate"
	riskNodesProxy          = "nodes_proxy"
	riskClusterAdmin        = "cluster_admin"
	riskAnonymousSubject    = "anonymous_subject"
	riskBroadGroupSubject   = "broad_group_subject"
)

// rbacRisks is a set of risk tags.
type rbacRisks uint16

const (
	bitWildcardAll rbacRisks = 1 << iota
	bitWildcardVerbs
	bitWildcardResources
	bitSecretsRead
	bitPodsExec
	bitImpersonateEscalate
	bitNodesProxy
	bitClusterAdmin
	bitAnonymousSubject
	bitBroadGroupSubject
)

var rbacRiskNames = []struct {
	bit  rbacRisks
	name string
}{
	{bitWildcardAll, riskWildcardAll}, {bitWildcardVerbs, riskWildcardVerbs}, {bitWildcardResources, riskWildcardResources},
	{bitSecretsRead, riskSecretsRead}, {bitPodsExec, riskPodsExec}, {bitImpersonateEscalate, riskImpersonateEscalate},
	{bitNodesProxy, riskNodesProxy}, {bitClusterAdmin, riskClusterAdmin}, {bitAnonymousSubject, riskAnonymousSubject},
	{bitBroadGroupSubject, riskBroadGroupSubject},
}

// names lists the tags of the set, sorted.
func (r rbacRisks) names() []string {
	out := []string{}
	for _, e := range rbacRiskNames {
		if r&e.bit != 0 {
			out = append(out, e.name)
		}
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------------------------------------------------------------
// Projection
// ---------------------------------------------------------------------------------------------------------------------

// rbacRuleProj is one PolicyRule as far as the risk tags need it. resourceNames is reduced to its length: the names
// themselves (which can be Secret names) are never decoded.
type rbacRuleProj struct {
	APIGroups     []string  `json:"apiGroups"`
	Resources     []string  `json:"resources"`
	Verbs         []string  `json:"verbs"`
	ResourceNames countOnly `json:"resourceNames"`
}

// roleRisks is the `rules` member of a Role/ClusterRole. It is decoded straight into the SET of risk tags, so the rules
// themselves are not retained by the object that holds them (the same idea as labelSubset and presenceSet). A rules
// member that cannot be decoded is an error, never "no risk": a fail-closed read of a list that looks clean is the
// wrong way round for a security finding.
type roleRisks rbacRisks

func (r *roleRisks) UnmarshalJSON(data []byte) error {
	*r = 0
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rules []rbacRuleProj
	if err := json.Unmarshal(trimmed, &rules); err != nil {
		return errors.New("unparseable rbac rules")
	}
	*r = roleRisks(rulesRisks(rules))
	return nil
}

// roleList / roleProj are the Role and ClusterRole allowlist of §4.4: name, namespace and the rules reduced to tags.
// There is deliberately no field for labels, annotations or aggregationRule.
type roleList struct {
	Items []roleProj `json:"items"`
}

type roleProj struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Rules roleRisks `json:"rules"`
}

// bindingList / bindingProj are the RoleBinding and ClusterRoleBinding allowlist of §4.4: name, namespace,
// roleRef.{kind,name} and subjects[].{kind,name,namespace}. No labels, no annotations.
type bindingList struct {
	Items []bindingProj `json:"items"`
}

type bindingProj struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	RoleRef struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"roleRef"`
	Subjects []subjectProj `json:"subjects"`
}

type subjectProj struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

// ---------------------------------------------------------------------------------------------------------------------
// Risk tags of a role
// ---------------------------------------------------------------------------------------------------------------------

func hasAny(list []string, wanted ...string) bool {
	for _, v := range list {
		for _, w := range wanted {
			if v == w {
				return true
			}
		}
	}
	return false
}

// ruleRisk computes the tags of ONE rule (§4.5.4). wildcard_verbs and wildcard_resources are "and not wildcard_all" of
// the same rule; the other tags are independent.
//
// Two spellings are matched beyond the contract's table, because Kubernetes' own matcher accepts them: `*/exec` and
// `*/attach` grant the same as `pods/exec` and `pods/attach` on pods, and `*/proxy` the same as `nodes/proxy`
// (ResourceMatches in the RBAC authorizer allows `*/<subresource>`). Without them a role written that way would read as
// clean, which is the wrong direction to be wrong in.
func ruleRisk(r *rbacRuleProj) rbacRisks {
	var t rbacRisks
	allV, allR, allG := hasAny(r.Verbs, "*"), hasAny(r.Resources, "*"), hasAny(r.APIGroups, "*")
	switch {
	case allV && allR && allG:
		t |= bitWildcardAll
	default:
		if allV {
			t |= bitWildcardVerbs
		}
		if allR {
			t |= bitWildcardResources
		}
	}
	if (hasAny(r.Resources, "secrets") || allR) && hasAny(r.Verbs, "get", "list", "watch", "*") &&
		r.ResourceNames == 0 && hasAny(r.APIGroups, "", "*") {
		t |= bitSecretsRead
	}
	if (hasAny(r.Resources, "pods/exec", "pods/attach", "*/exec", "*/attach") || allR) && hasAny(r.Verbs, "create", "*") {
		t |= bitPodsExec
	}
	if hasAny(r.Verbs, "impersonate", "escalate", "bind") {
		t |= bitImpersonateEscalate
	}
	if hasAny(r.Resources, "nodes/proxy", "*/proxy") && hasAny(r.Verbs, "get", "create", "*") {
		t |= bitNodesProxy
	}
	return t
}

// rulesRisks is the union of the tags of every rule of a role.
func rulesRisks(rules []rbacRuleProj) rbacRisks {
	var t rbacRisks
	for i := range rules {
		t |= ruleRisk(&rules[i])
	}
	return t
}

// ---------------------------------------------------------------------------------------------------------------------
// Subjects
// ---------------------------------------------------------------------------------------------------------------------

const (
	subjectUser           = "User"
	subjectGroup          = "Group"
	subjectServiceAccount = "ServiceAccount"

	groupSAs             = "system:serviceaccounts"
	groupSAsPrefix       = "system:serviceaccounts:"
	userSAPrefix         = "system:serviceaccount:"
	groupAuthenticated   = "system:authenticated"
	groupUnauthenticated = "system:unauthenticated"
	userAnonymous        = "system:anonymous"
	groupMasters         = "system:masters"
	namespaceKubeSystem  = "kube-system"
)

// subjectFlags reports the two subject-side tags of §4.5.4.
//
//	anonymous_subject   User/Group system:anonymous or Group system:unauthenticated
//	broad_group_subject Group system:authenticated, system:serviceaccounts or system:serviceaccounts:<namespace>
func subjectFlags(s *subjectProj) (anonymous, broad bool) {
	switch s.Kind {
	case subjectUser:
		anonymous = s.Name == userAnonymous
	case subjectGroup:
		anonymous = s.Name == userAnonymous || s.Name == groupUnauthenticated
		broad = s.Name == groupAuthenticated || s.Name == groupSAs ||
			(strings.HasPrefix(s.Name, groupSAsPrefix) && len(s.Name) > len(groupSAsPrefix))
	}
	return anonymous, broad
}

// embeddedNamespace returns the namespace a subject NAME carries inside itself: `system:serviceaccounts:<ns>` (a Group)
// and `system:serviceaccount:<ns>:<name>` (the user name of a service account). Both would otherwise print the name of
// a namespace the filter excludes.
func embeddedNamespace(s *subjectProj) (string, bool) {
	switch {
	case s.Kind == subjectGroup && strings.HasPrefix(s.Name, groupSAsPrefix):
		if ns := strings.TrimPrefix(s.Name, groupSAsPrefix); ns != "" {
			return ns, true
		}
	case s.Kind == subjectUser && strings.HasPrefix(s.Name, userSAPrefix):
		rest := strings.TrimPrefix(s.Name, userSAPrefix)
		if i := strings.Index(rest, ":"); i > 0 {
			return rest[:i], true
		}
	}
	return "", false
}

// projectSubjects turns a binding's subjects into wire subjects: invalid ones are dropped (and the list is then
// reported as truncated), subjects of an excluded namespace are masked (kind kept, namespace and name replaced by the
// literal `excluded`), duplicates collapse (so the number of masked subjects is not visible), the rest is sorted by
// (kind, namespace, name) and cut to 50 with subjectsTruncated.
func projectSubjects(subs []subjectProj, f nsFilter) (out []wireSubject, truncated bool) {
	seen := map[wireSubject]bool{}
	for i := range subs {
		s := &subs[i]
		if (s.Kind != subjectUser && s.Kind != subjectGroup && s.Kind != subjectServiceAccount) || s.Name == "" {
			truncated = true
			continue
		}
		ws := wireSubject{Kind: s.Kind, Namespace: s.Namespace, Name: s.Name}
		switch ns, embedded := embeddedNamespace(s); {
		case s.Namespace != "" && !f.Allowed(s.Namespace):
			ws = wireSubject{Kind: s.Kind, Namespace: maskedSubject, Name: maskedSubject}
		case embedded && !f.Allowed(ns):
			ws = wireSubject{Kind: s.Kind, Name: maskedSubject}
		}
		if !seen[ws] {
			seen[ws] = true
			out = append(out, ws)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	if len(out) > limitRBACSubjects {
		out, truncated = out[:limitRBACSubjects], true
	}
	return out, truncated
}

// ---------------------------------------------------------------------------------------------------------------------
// Bindings
// ---------------------------------------------------------------------------------------------------------------------

// defaultBroadBindings are the four Kubernetes default ClusterRoleBindings that natively name broad groups
// (system:authenticated, system:unauthenticated, system:serviceaccounts). They are skipped only while the role they
// reference carries no risk tag. The names are from the Kubernetes documentation, not read from a live cluster.
var defaultBroadBindings = map[string]bool{
	"system:basic-user":                       true,
	"system:discovery":                        true,
	"system:public-info-viewer":               true,
	"system:service-account-issuer-discovery": true,
}

// systemUsers are the Users Kubernetes' own default bindings name (core component roles in the Kubernetes RBAC
// documentation; written from documentation, not read from a live cluster, like defaultBroadBindings).
var systemUsers = map[string]bool{
	"system:kube-scheduler":          true,
	"system:kube-controller-manager": true,
	"system:kube-proxy":              true,
}

// systemGroups are the Groups Kubernetes' own bootstrap bindings name besides the broad ones (system:authenticated and
// the like are handled by subjectFlags, never skipped here). `system:bootstrappers` and `system:bootstrappers:<token>`
// are matched as a name or a `system:bootstrappers:` prefix, not as a bare string prefix.
func systemGroup(name string) bool {
	return name == groupMasters || name == "system:nodes" || name == "system:bootstrappers" ||
		strings.HasPrefix(name, "system:bootstrappers:")
}

// systemIdentity reports whether a subject is an identity Kubernetes' own bootstrap bindings name: a ServiceAccount of
// kube-system (also in its User spelling `system:serviceaccount:kube-system:<name>`), one of the component Users of
// systemUsers, or one of the Groups of systemGroup. A name that merely starts with `system:` is none of these (§4.5.4:
// nothing is skipped on the strength of a `system:` prefix alone), nor is a ServiceAccount of any other namespace.
func systemIdentity(s *subjectProj) bool {
	switch s.Kind {
	case subjectUser:
		if ns, ok := embeddedNamespace(s); ok {
			return ns == namespaceKubeSystem
		}
		return systemUsers[s.Name]
	case subjectGroup:
		return systemGroup(s.Name)
	case subjectServiceAccount:
		return s.Namespace == namespaceKubeSystem
	}
	return false
}

// isBootstrapBinding decides whether a binding is one of Kubernetes' own default bindings with nothing added to it, in
// which case it is not reported (§4.5.4). NOTHING is skipped on the strength of a `system:` prefix alone:
//
//   - the ClusterRoleBinding `cluster-admin` is skipped only while its one subject is Group system:masters;
//   - the four default bindings of defaultBroadBindings are skipped only while the role they reference has no risk tag;
//   - any other binding whose name starts with `system:` and whose roleRef carries that very name is skipped only when
//     it has no anonymous or broad-group subject AND every subject is a system identity (so a human added to
//     `system:node`, or `cluster-admin` bound to Group system:authenticated, is reported).
func isBootstrapBinding(scope string, b *bindingProj, roleBase rbacRisks, anonymous, broad bool) bool {
	name := b.Metadata.Name
	if scope == rbacScopeCluster && name == "cluster-admin" && b.RoleRef.Kind == kindClusterRole && b.RoleRef.Name == "cluster-admin" {
		return len(b.Subjects) == 1 && b.Subjects[0].Kind == subjectGroup && b.Subjects[0].Name == groupMasters
	}
	if !strings.HasPrefix(name, "system:") || b.RoleRef.Name != name {
		return false
	}
	if scope == rbacScopeCluster && defaultBroadBindings[name] {
		return roleBase == 0
	}
	if anonymous || broad {
		return false
	}
	for i := range b.Subjects {
		if !systemIdentity(&b.Subjects[i]) {
			return false
		}
	}
	return true
}

// roleLookup returns the risk tags of the role a roleRef names (0 when it is not in the lists).
type roleLookup func(kind, namespace, name string) rbacRisks

// bindingRecord projects one binding. The first result is the record, emit says whether it is to be reported at all
// (a binding without a risk tag is not), valid is false for an object that cannot be a binding (counted by the caller:
// the section then becomes partial, because a binding that was dropped must not look like a binding that was clean).
func bindingRecord(b *bindingProj, scope string, f nsFilter, lookup roleLookup) (rec wireRBAC, emit, valid bool) {
	name, ns := b.Metadata.Name, b.Metadata.Namespace
	refKind, refName := b.RoleRef.Kind, b.RoleRef.Name
	if name == "" || refName == "" || (refKind != kindRole && refKind != kindClusterRole) ||
		(scope == rbacScopeCluster && refKind != kindClusterRole) || (scope == rbacScopeNamespace && ns == "") {
		return wireRBAC{}, false, false
	}
	if scope == rbacScopeNamespace && !f.Allowed(ns) {
		return wireRBAC{}, false, true // a namespaced binding in an excluded namespace is skipped
	}

	var base rbacRisks
	if refKind == kindClusterRole && refName == "cluster-admin" {
		base = bitClusterAdmin // cluster-admin implies every rule tag, so the role's own tags are not added
	} else {
		base = lookup(refKind, ns, refName)
	}
	tags := base
	var anonymous, broad bool
	for i := range b.Subjects {
		an, br := subjectFlags(&b.Subjects[i])
		anonymous, broad = anonymous || an, broad || br
	}
	if anonymous {
		tags |= bitAnonymousSubject
	}
	if broad {
		tags |= bitBroadGroupSubject
	}
	if tags&^bitBroadGroupSubject == 0 { // broad_group_subject is context; it never makes a binding reported by itself
		return wireRBAC{}, false, true
	}
	if isBootstrapBinding(scope, b, base, anonymous, broad) {
		return wireRBAC{}, false, true
	}

	subjects, truncated := projectSubjects(b.Subjects, f)
	rec = wireRBAC{
		Scope: scope, Name: name, RoleKind: refKind, RoleName: refName, RoleRisks: tags.names(),
		Subjects: subjects, SubjectsTruncated: truncated,
	}
	if scope == rbacScopeNamespace {
		rec.Namespace = ns
	}
	return rec, true, true
}

// ---------------------------------------------------------------------------------------------------------------------
// Collector
// ---------------------------------------------------------------------------------------------------------------------

type collectRBAC struct{}

func (collectRBAC) Name() string { return secRBAC }

func (collectRBAC) Collect(ctx context.Context, kr kubeReader, f nsFilter, _ *cycleFacts, _ *log.Logger) sectionResult {
	// 1. Roles first: a binding's tags come from the role it references, so all four lists must be complete before any
	// record exists. One failing list fails the whole section (no record of it is sent).
	clusterRoles := map[string]rbacRisks{}
	err := listAll(ctx, kr, rbacAPIBase+"/clusterroles", nil, pageSizeRBAC, func() { clusterRoles = map[string]rbacRisks{} }, func(b []byte) error {
		var l roleList
		if err := decodeJSON(b, &l); err != nil {
			return errors.New("unparseable cluster role list")
		}
		for i := range l.Items {
			if n := l.Items[i].Metadata.Name; n != "" {
				clusterRoles[n] = rbacRisks(l.Items[i].Rules)
			}
		}
		return nil
	})
	if err != nil {
		return kubeErrorResult("clusterroles", err)
	}

	roles := map[string]rbacRisks{} // "<namespace>/<name>"
	err = listNamespaced(ctx, kr, f, rbacAPIBase, "roles", pageSizeRBAC, func() (func([]byte) error, func()) {
		pass := map[string]rbacRisks{}
		page := func(b []byte) error {
			var l roleList
			if err := decodeJSON(b, &l); err != nil {
				return errors.New("unparseable role list")
			}
			for i := range l.Items {
				ns, n := l.Items[i].Metadata.Namespace, l.Items[i].Metadata.Name
				if ns != "" && n != "" && f.Allowed(ns) {
					pass[ns+"/"+n] = rbacRisks(l.Items[i].Rules)
				}
			}
			return nil
		}
		return page, func() {
			for k, v := range pass {
				roles[k] = v
			}
		}
	})
	if err != nil {
		return kubeErrorResult("roles", err)
	}

	lookup := func(kind, ns, name string) rbacRisks {
		if kind == kindClusterRole {
			return clusterRoles[name]
		}
		return roles[ns+"/"+name]
	}

	// 2. Bindings.
	var recs []wireRBAC
	invalid := 0
	var crbRecs []wireRBAC
	crbInvalid := 0
	err = listAll(ctx, kr, rbacAPIBase+"/clusterrolebindings", nil, pageSizeRBAC, func() { crbRecs, crbInvalid = nil, 0 }, func(b []byte) error {
		var l bindingList
		if err := decodeJSON(b, &l); err != nil {
			return errors.New("unparseable cluster role binding list")
		}
		for i := range l.Items {
			rec, emit, valid := bindingRecord(&l.Items[i], rbacScopeCluster, f, lookup)
			switch {
			case !valid:
				crbInvalid++
			case emit:
				crbRecs = append(crbRecs, rec)
			}
		}
		return nil
	})
	if err != nil {
		return kubeErrorResult("clusterrolebindings", err)
	}
	recs, invalid = append(recs, crbRecs...), invalid+crbInvalid

	err = listNamespaced(ctx, kr, f, rbacAPIBase, "rolebindings", pageSizeRBAC, func() (func([]byte) error, func()) {
		var passRecs []wireRBAC
		passInvalid := 0
		page := func(b []byte) error {
			var l bindingList
			if err := decodeJSON(b, &l); err != nil {
				return errors.New("unparseable role binding list")
			}
			for i := range l.Items {
				rec, emit, valid := bindingRecord(&l.Items[i], rbacScopeNamespace, f, lookup)
				switch {
				case !valid:
					passInvalid++
				case emit:
					passRecs = append(passRecs, rec)
				}
			}
			return nil
		}
		return page, func() { recs, invalid = append(recs, passRecs...), invalid+passInvalid }
	})
	if err != nil {
		return kubeErrorResult("rolebindings", err)
	}

	res := sectionResult{Status: invOK, RBAC: recs}
	if invalid > 0 {
		// A binding that could not be read is not "clean": the section is partial, so the backend sweeps nothing.
		res.Status, res.Reason = invPartial, reasonRecordInvalid
	}
	res.normalizeAndSort(secRBAC)
	return res
}
