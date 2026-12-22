package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// invArgoApp builds an Application with a secret in every place the allowlist must not read (Helm values and
// parameters, kustomize, plugin env, jsonnet, comparison, resource list, operation state, annotations, last-applied).
func invArgoApp(ns, name string, mod func(spec, status map[string]any)) map[string]any {
	spec := map[string]any{
		"project":     "default",
		"destination": map[string]any{"server": "https://kubernetes.default.svc", "namespace": "web"},
		"source": map[string]any{
			"repoURL": "https://git.example.test/team/deploy", "targetRevision": "main", "path": "envs/prod",
			"helm":      map[string]any{"values": "CANARY-ARGO-HELM-VALUES", "valuesObject": map[string]any{"k": "CANARY-ARGO-HELM-VALUESOBJECT"}, "parameters": []any{map[string]any{"value": "CANARY-ARGO-HELM-PARAMETER"}}},
			"kustomize": map[string]any{"namePrefix": "CANARY-ARGO-KUSTOMIZE-PREFIX"},
			"plugin":    map[string]any{"env": []any{map[string]any{"name": "T", "value": "CANARY-ARGO-PLUGIN-ENV"}}},
			"directory": map[string]any{"jsonnet": map[string]any{"extVars": []any{map[string]any{"value": "CANARY-ARGO-JSONNET"}}}},
		},
		"syncPolicy": map[string]any{"automated": map[string]any{"prune": true}, "syncOptions": []any{"CANARY-ARGO-SYNCOPTION"}},
	}
	status := map[string]any{
		"sync":           map[string]any{"status": "Synced", "revision": "abc123", "comparedTo": map[string]any{"source": map[string]any{"repoURL": "https://CANARY-ARGO-COMPAREDTO.example.test"}}},
		"health":         map[string]any{"status": "Healthy", "message": "CANARY-ARGO-HEALTH-MESSAGE"},
		"resources":      []any{map[string]any{"kind": "Secret", "name": "CANARY-ARGO-RESOURCE"}},
		"operationState": map[string]any{"message": "CANARY-ARGO-OPERATION"},
		"summary":        map[string]any{"images": []any{"CANARY-ARGO-SUMMARY-IMAGE"}},
	}
	if mod != nil {
		mod(spec, status)
	}
	return map[string]any{
		"metadata": map[string]any{"name": name, "namespace": ns, "uid": "CANARY-ARGO-UID", "labels": map[string]any{"team": "CANARY-ARGO-LABEL"},
			"annotations": map[string]any{"kubectl.kubernetes.io/last-applied-configuration": "CANARY-ARGO-LASTAPPLIED"}},
		"spec": spec, "status": status,
	}
}

func invCollectArgo(t testing.TB, f nsFilter, apps ...map[string]any) sectionResult {
	t.Helper()
	items := make([]any, 0, len(apps))
	for _, a := range apps {
		items = append(items, a)
	}
	kr := newFakeKube().list(t, argoAPIBase+"/applications", items...)
	res := collectArgo{}.Collect(context.Background(), kr, f, nil, invQuiet())
	res.applyLimits(secArgo)
	return res
}

func TestArgoProjection(t *testing.T) {
	res := invCollectArgo(t, nsFilter{},
		invArgoApp("argocd", "b-app", func(spec, status map[string]any) { status["sync"].(map[string]any)["status"] = "OutOfSync" }),
		invArgoApp("argocd", "a-app", func(spec, status map[string]any) {
			delete(spec, "syncPolicy")
			delete(spec["destination"].(map[string]any), "namespace")
			spec["source"].(map[string]any)["repoURL"] = "git@git.example.test:team/deploy.git"
			delete(status, "sync")
			status["health"] = map[string]any{"status": "Degraded"}
		}),
		invArgoApp("argocd", "", nil), // no name: not a record
		invArgoApp("", "no-ns", nil),  // no namespace: not a record
	)
	if res.Status != invOK || len(res.Argo) != 2 {
		t.Fatalf("%+v", res)
	}
	want := []wireArgo{
		{Namespace: "argocd", Name: "a-app", Project: "default", Sync: "Unknown", Health: "Degraded", TargetRevision: "main", Repo: "git.example.test/team/deploy.git", Path: "envs/prod"},
		{Namespace: "argocd", Name: "b-app", Project: "default", Sync: "OutOfSync", Health: "Healthy", Revision: "abc123", TargetRevision: "main", Repo: "git.example.test/team/deploy", Path: "envs/prod", DestNamespace: "web", AutoSync: true},
	}
	if !reflect.DeepEqual(res.Argo, want) {
		t.Errorf("got  %+v\nwant %+v", res.Argo, want)
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), "CANARY") {
		t.Errorf("a canary reached the records: %s", raw)
	}
}

func TestArgoSourceSelection(t *testing.T) {
	multi := func(spec, status map[string]any) {
		delete(spec, "source")
		spec["sources"] = []any{
			map[string]any{"repoURL": "https://git.example.test/first", "targetRevision": "v1", "path": "one", "helm": map[string]any{"values": "CANARY-ARGO-MULTI-VALUES-0"}},
			map[string]any{"repoURL": "https://CANARY-ARGO-SECOND-SOURCE.example.test/second", "targetRevision": "CANARY-ARGO-SECOND-REV", "path": "CANARY-ARGO-SECOND-PATH"},
		}
	}
	both := func(spec, status map[string]any) {
		multi(spec, status)
		spec["source"] = map[string]any{"repoURL": "https://git.example.test/single", "targetRevision": "main", "path": "s"}
	}
	none := func(spec, status map[string]any) { delete(spec, "source") }
	for _, tc := range []struct {
		name      string
		mod       func(spec, status map[string]any)
		repo, rev string
		path      string
	}{
		{"multi-source reads the first source only", multi, "git.example.test/first", "v1", "one"},
		{"spec.source wins over spec.sources", both, "git.example.test/single", "main", "s"},
		{"no source at all leaves the source members out", none, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := invCollectArgo(t, nsFilter{}, invArgoApp("argocd", "app", tc.mod))
			if len(res.Argo) != 1 {
				t.Fatalf("%+v", res)
			}
			got := res.Argo[0]
			if got.Repo != tc.repo || got.TargetRevision != tc.rev || got.Path != tc.path {
				t.Errorf("%+v", got)
			}
			if raw, _ := json.Marshal(res); strings.Contains(string(raw), "CANARY") {
				t.Errorf("a canary reached the records: %s", raw)
			}
		})
	}
}

func TestArgoStatusVocabulary(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"Synced", "Synced"}, {"OutOfSync", "OutOfSync"}, {"Unknown", "Unknown"}, {"", "Unknown"}, {"synced", "Unknown"}, {"CANARY-ARGO-BOGUS-SYNC", "Unknown"},
	} {
		if got := argoEnum(tc.in, argoSyncValues); got != tc.want {
			t.Errorf("sync %q = %q, want %q", tc.in, got, tc.want)
		}
	}
	for _, tc := range []struct{ in, want string }{
		{"Healthy", "Healthy"}, {"Progressing", "Progressing"}, {"Degraded", "Degraded"}, {"Suspended", "Suspended"}, {"Missing", "Missing"},
		{"Unknown", "Unknown"}, {"", "Unknown"}, {"healthy", "Unknown"}, {"CANARY-ARGO-BOGUS-HEALTH", "Unknown"},
	} {
		if got := argoEnum(tc.in, argoHealthValues); got != tc.want {
			t.Errorf("health %q = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestArgoAutoSyncIsPresenceOnly(t *testing.T) {
	for _, tc := range []struct {
		name string
		sp   any
		want bool
	}{
		{"absent", nil, false},
		{"automated {}", map[string]any{"automated": map[string]any{}}, true},
		{"automated with settings", map[string]any{"automated": map[string]any{"prune": true, "selfHeal": true, "CANARY-X": "CANARY-ARGO-AUTOMATED-VALUE"}}, true},
		{"automated null", map[string]any{"automated": nil}, false},
		{"syncPolicy without automated", map[string]any{"syncOptions": []any{"CreateNamespace=true"}}, false},
		{"automated that is not an object", map[string]any{"automated": "CANARY-ARGO-AUTOMATED-STRING"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := invCollectArgo(t, nsFilter{}, invArgoApp("argocd", "app", func(spec, status map[string]any) {
				delete(spec, "syncPolicy")
				if tc.sp != nil {
					spec["syncPolicy"] = tc.sp
				}
			}))
			if len(res.Argo) != 1 || res.Argo[0].AutoSync != tc.want {
				t.Errorf("%+v", res.Argo)
			}
			if raw, _ := json.Marshal(res); strings.Contains(string(raw), "CANARY") {
				t.Errorf("a canary reached the records: %s", raw)
			}
		})
	}
}

func TestArgoRepoSanitised(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://u:p@git.example/x.git?a=b", "git.example/x.git"}, // the contract's example
		{"git@host:org/r.git", "host/org/r.git"},                   // the contract's ssh example
		{"https://git.example.test/team/deploy", "git.example.test/team/deploy"},
		{"https://TOKEN@git.example/x.git", "git.example/x.git"},
		{"https://user:pass@git.example:8443/x.git", "git.example:8443/x.git"},
		{"ssh://git@host:22/org/r.git", "host:22/org/r.git"},
		{"https://a@b@host/x", "host/x"},
		{"https://git.example/x.git#frag", "git.example/x.git"},
		{"https://git.example/x.git?token=SECRET", "git.example/x.git"},
		{"https://git.example/x.git?token=SECRET#frag", "git.example/x.git"},
		{"HTTPS://Git.Example/X", "Git.Example/X"},
		{"oci://registry.example/charts/app", "registry.example/charts/app"},
		{"github.com:org/r.git", "github.com/org/r.git"},
		{"file:///srv/git/repo", "/srv/git/repo"},
		{"  https://git.example/x  ", "git.example/x"},
		{"https://git.example", "git.example"},
		// Fail closed: where the user info cannot be located, nothing is reported.
		{"https://user:p/ss@host/x", ""},  // raw '/' in the password
		{"https://user:pa?ss@host/x", ""}, // raw '?' in the password
		{"https://user:pa#ss@host/x", ""}, // raw '#' in the password
		{"https://host/x?mail=a@b", ""},   // an '@' in the query, no user info: ambiguous, so dropped
		{"https://host/org/@scope/x", ""}, // likewise in the path
		{"https://git.example/a b", ""},   // whitespace
		{"https://git.example/a\nb", ""},  // control character
		{"://host/x", ""},                 // no scheme name
		{"1http://host/x", ""},            // invalid scheme
		{"a/b://host", ""},                // not a scheme
		{"https://", ""},
		{"", ""},
		{"   ", ""},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got := sanitizeRepoURL(tc.in)
			if got != tc.want {
				t.Errorf("sanitizeRepoURL(%q) = %q, want %q", tc.in, got, tc.want)
			}
			// Whatever it returns satisfies what the backend refuses: no '@', '?', '#', whitespace or "://".
			if strings.ContainsAny(got, "@?# \t\r\n") || strings.Contains(got, "://") {
				t.Errorf("the result %q holds a character the backend refuses", got)
			}
		})
	}
	// A credential never survives, whatever surrounds it.
	for _, in := range []string{
		"https://deploy-bot:CANARY-ARGO-REPO-PASSWORD@git.example.test/team/deploy?token=CANARY-ARGO-REPO-QUERY#CANARY-ARGO-REPO-FRAGMENT",
		"CANARY-ARGO-USER@git.example.test:org/r.git",
		"https://CANARY-ARGO-REPO-PASSWORD@git.example.test/x",
		"https://user:CANARY-ARGO-REPO-PASSWORD/x@host/y",
	} {
		if got := sanitizeRepoURL(in); strings.Contains(got, "CANARY") {
			t.Errorf("sanitizeRepoURL(%q) = %q keeps a credential", in, got)
		}
	}
}

// invArgoDest is an Application in the argocd namespace that deploys into dest ("" = no destination namespace). Its
// name, project, path, repository and revision all carry `mark`, so a test can tell whether ANY of it left the cluster.
func invArgoDest(name, mark, dest string) map[string]any {
	return invArgoApp("argocd", name, func(spec, status map[string]any) {
		if dest == "" {
			delete(spec["destination"].(map[string]any), "namespace")
		} else {
			spec["destination"].(map[string]any)["namespace"] = dest
		}
		if mark != "" {
			spec["project"] = mark + "-project"
			spec["source"] = map[string]any{"repoURL": "https://git.example.test/" + mark + "-repo", "targetRevision": mark + "-rev", "path": mark + "-path"}
			status["sync"] = map[string]any{"status": "Synced", "revision": mark + "-sha"}
		}
	})
}

func invArgoNames(recs []wireArgo) []string {
	var out []string
	for _, a := range recs {
		out = append(out, a.Name+">"+a.DestNamespace)
	}
	return out
}

// An Application that deploys into a namespace the filter excludes is not sent at all: its name, project, path,
// revision and repository describe what runs in that namespace.
func TestArgoNamespaceFilter(t *testing.T) {
	deny, _ := parseNsFilter("", "private,secret-*")
	res := invCollectArgo(t, deny,
		invArgoDest("kept", "", "web"),
		invArgoApp("private", "CANARY-DENIED-ARGO-APP", nil), // its own namespace is excluded: never a record, not counted
		invArgoDest("CANARY-to-exact", "CANARY-exact", "private"),
		invArgoDest("CANARY-to-glob", "CANARY-glob", "secret-data"),
	)
	if got, want := invArgoNames(res.Argo), []string{"kept>web"}; !reflect.DeepEqual(got, want) {
		t.Errorf("records = %v, want %v", got, want)
	}
	if res.Status != invOK || res.Records != 1 || res.Reason != "2 applications left out: destination namespace excluded or not set" {
		t.Errorf("status=%s records=%d reason=%q", res.Status, res.Records, res.Reason)
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), "CANARY") || strings.Contains(string(raw), "private") || strings.Contains(string(raw), "secret-data") {
		t.Errorf("something about an excluded namespace leaked: %s", raw)
	}
}

// The shared cluster: every Application lives in argocd and the allow list names argocd and one product. The parent
// Application (destination argocd) stays; the other product's Application is not sent.
func TestArgoAllowListOnASharedCluster(t *testing.T) {
	allow, _ := parseNsFilter("argocd,web", "")
	kr := newFakeKube().
		list(t, argoAPIBase+"/namespaces/argocd/applications",
			invArgoDest("parent", "", "argocd"),
			invArgoDest("mine", "", "web"),
			invArgoDest("CANARY-theirs", "CANARY-theirs", "CANARY-other")).
		list(t, argoAPIBase+"/namespaces/web/applications")
	var logs strings.Builder
	res := collectArgo{}.Collect(context.Background(), kr, allow, nil, log.New(&logs, "", 0))
	res.applyLimits(secArgo)
	if got, want := invArgoNames(res.Argo), []string{"mine>web", "parent>argocd"}; !reflect.DeepEqual(got, want) {
		t.Errorf("records = %v, want %v", got, want)
	}
	if res.Status != invOK || res.Reason != "1 application left out: destination namespace excluded or not set" {
		t.Errorf("status=%s reason=%q", res.Status, res.Reason)
	}
	if got, want := logs.String(), "inventory: argo: applications left out: 1 with an excluded destination namespace, 0 with no destination namespace\n"; got != want {
		t.Errorf("log = %q, want %q", got, want)
	}
	if raw, _ := json.Marshal(res); strings.Contains(string(raw), "CANARY") || strings.Contains(logs.String(), "CANARY") {
		t.Errorf("the excluded application leaked: %s %s", raw, logs.String())
	}
	if c := kr.calls; len(c) != 2 || c[0].Path != argoAPIBase+"/namespaces/argocd/applications" || c[0].PageSize != pageSizeArgo {
		t.Errorf("an exact allow list must list namespace by namespace: %+v", c)
	}
}

// Without a destination namespace the manifests decide where an Application deploys, which the agent does not read. Under
// any filter it is therefore left out and counted; with no filter there is nothing to protect and it is sent.
func TestArgoEmptyDestinationNamespace(t *testing.T) {
	app := invArgoDest("spread", "", "")
	for _, tc := range []struct{ name, allow, deny string }{
		{"deny list", "", "private"},
		{"allow glob", "argo*", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := parseNsFilter(tc.allow, tc.deny)
			var logs strings.Builder
			kr := newFakeKube().list(t, argoAPIBase+"/applications", app)
			res := collectArgo{}.Collect(context.Background(), kr, f, nil, log.New(&logs, "", 0))
			res.applyLimits(secArgo)
			if len(res.Argo) != 0 || res.Status != invOK || res.Reason != "1 application left out: destination namespace excluded or not set" {
				t.Errorf("%+v", res)
			}
			if !strings.Contains(logs.String(), "0 with an excluded destination namespace, 1 with no destination namespace") {
				t.Errorf("log = %q", logs.String())
			}
		})
	}
	t.Run("no filter", func(t *testing.T) {
		var logs strings.Builder
		kr := newFakeKube().list(t, argoAPIBase+"/applications", app)
		res := collectArgo{}.Collect(context.Background(), kr, nsFilter{}, nil, log.New(&logs, "", 0))
		res.applyLimits(secArgo)
		if len(res.Argo) != 1 || res.Reason != "" || logs.Len() != 0 {
			t.Errorf("%+v log=%q", res, logs.String())
		}
	})
}

// The count belongs to the content hash (through the section reason), so a change of it alone is uploaded; a list
// restarted after 410 does not count twice; and it survives a section that is also partial for another reason.
func TestArgoLeftOutCount(t *testing.T) {
	deny, _ := parseNsFilter("", "private")
	hashOf := func(res sectionResult) string {
		h, err := computeContentHash(map[string]*sectionResult{secArgo: &res})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	one := invCollectArgo(t, deny, invArgoDest("a", "", "private"))
	two := invCollectArgo(t, deny, invArgoDest("a", "", "private"), invArgoDest("b", "", "private"))
	if hashOf(one) == hashOf(two) {
		t.Error("a change of the number left out must change the content hash")
	}

	page := invJSON(t, map[string]any{"items": []any{invArgoDest("a", "", "private")}})
	calls := 0
	kr := invScriptKube(func(ctx context.Context, path string, q url.Values, size int, fn func([]byte) error) error {
		calls++
		_ = fn(page)
		if calls == 1 {
			return &kubeError{Class: kubeGone, Status: 410}
		}
		return nil
	})
	res := collectArgo{}.Collect(context.Background(), kr, deny, nil, invQuiet())
	if calls != 2 || !strings.HasPrefix(res.Reason, "1 application left out") {
		t.Errorf("calls=%d reason=%q", calls, res.Reason)
	}

	partial := invCollectArgo(t, deny, invArgoDest("a", "", "private"),
		invArgoApp("argocd", "ctrl-char", func(spec, status map[string]any) { spec["source"].(map[string]any)["path"] = "a\nb" }))
	if partial.Status != invPartial || partial.Reason != "1 application left out: destination namespace excluded or not set; record_invalid" {
		t.Errorf("status=%s reason=%q", partial.Status, partial.Reason)
	}
}

func TestArgoNotInstalledOn404(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    nsFilter
		path string
	}{
		{"cluster-wide list", nsFilter{}, argoAPIBase + "/applications"},
		{"namespace by namespace", func() nsFilter { f, _ := parseNsFilter("argocd", ""); return f }(), argoAPIBase + "/namespaces/argocd/applications"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kr := newFakeKube().fail(tc.path, &kubeError{Class: kubeNotFound, Status: 404})
			res := collectArgo{}.Collect(context.Background(), kr, tc.f, nil, invQuiet())
			res.applyLimits(secArgo)
			// Complete, with no record: the backend empties the section; this is not an error and not "forbidden".
			if res.Status != invNotInstalled || res.Reason != "" || res.Argo != nil || res.Records != 0 {
				t.Errorf("%+v", res)
			}
		})
	}
	// A 404 after an earlier list of the same cycle succeeded: the API is gone, so are its objects.
	f, _ := parseNsFilter("a,b", "")
	kr := newFakeKube().
		list(t, argoAPIBase+"/namespaces/a/applications", invArgoApp("a", "x", nil)).
		fail(argoAPIBase+"/namespaces/b/applications", &kubeError{Class: kubeNotFound, Status: 404})
	res := collectArgo{}.Collect(context.Background(), kr, f, nil, invQuiet())
	if res.Status != invNotInstalled || res.Argo != nil {
		t.Errorf("%+v", res)
	}
}

func TestArgoForbiddenOn403(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status string
		reason string
	}{
		{&kubeError{Class: kubeForbidden, Status: 403}, invForbidden, "forbidden:applications"},
		{&kubeError{Class: kubeForbidden, Status: 401}, invForbidden, "forbidden:applications"},
		{&kubeError{Class: kubeOther, Status: 500}, invError, "error:applications:500"},
		{&kubeError{Class: kubeTimeout}, invError, "timeout"},
	} {
		kr := newFakeKube().list(t, argoAPIBase+"/applications", invArgoApp("argocd", "x", nil)).fail(argoAPIBase+"/applications", tc.err)
		res := collectArgo{}.Collect(context.Background(), kr, nsFilter{}, nil, invQuiet())
		res.applyLimits(secArgo)
		// A missing permission is never "not installed" and never "clean", and no record is sent.
		if res.Status != tc.status || res.Reason != tc.reason || res.Argo != nil || res.Records != 0 {
			t.Errorf("%v: %+v", tc.err, res)
		}
	}
}

// Nothing a source can carry besides the three members the inventory reads is decoded, whatever the fixture holds.
func TestArgoNeverDecodesHelmValues(t *testing.T) {
	// 1. through the real collector over the shared fixture (Helm values and valuesObject and parameters, kustomize, plugin
	// env, jsonnet, the comparison, the resource list, the operation state, annotations, last-applied, a second source)
	kr := newFakeKube().raw(argoAPIBase+"/applications", invFixture(t, "argo-applications.json"))
	res := collectArgo{}.Collect(context.Background(), kr, nsFilter{}, nil, invQuiet())
	res.applyLimits(secArgo)
	raw, _ := json.Marshal(res)
	for _, c := range invFixtureCanaries(t) {
		if strings.Contains(c, "ARGO") && !strings.Contains(c, "DENIED") && strings.Contains(string(raw), c) {
			t.Errorf("the canary %q reached an Argo record: %s", c, raw)
		}
	}
	if !strings.Contains(string(raw), `"repo":"git.example.test/team/deploy"`) {
		t.Errorf("the sanitised repository is missing: %s", raw)
	}
	// 2. through the decoded object itself: the struct holds nothing but the allowlist
	var l argoList
	if err := decodeJSON(invFixture(t, "argo-applications.json"), &l); err != nil {
		t.Fatal(err)
	}
	if dump := fmt.Sprintf("%+v", l); strings.Contains(dump, "CANARY-ARGO-HELM") || strings.Contains(dump, "CANARY-ARGO-PLUGIN") ||
		strings.Contains(dump, "CANARY-ARGO-KUSTOMIZE") || strings.Contains(dump, "CANARY-ARGO-OPERATION") || strings.Contains(dump, "CANARY-ARGO-LASTAPPLIED") {
		t.Errorf("a decoded Application holds something it must not: %.300s", dump)
	}
	// 3. the structure itself has no field for it
	forbidden := map[string]bool{
		"helm": true, "values": true, "valuesObject": true, "valueFiles": true, "parameters": true, "kustomize": true, "plugin": true, "env": true,
		"directory": true, "jsonnet": true, "chart": true, "ref": true, "annotations": true, "labels": true, "uid": true, "finalizers": true,
		"resources": true, "operationState": true, "summary": true, "images": true, "comparedTo": true, "message": true, "syncOptions": true,
		"ignoreDifferences": true, "info": true, "history": true, "conditions": true, "server": true,
	}
	// items, metadata, name, namespace, spec, project, source, repoURL, targetRevision, path, sources, destination, namespace,
	// syncPolicy, automated, status, sync, status, revision, health, status: the 21 members of the allowlist.
	if n := invWalkProjection(t, forbidden, argoList{}); n != 21 {
		t.Errorf("argoList decodes %d JSON members, want exactly the 21 of the allowlist; a new member is a reviewed change", n)
	}
	var p objectPresent
	if err := json.Unmarshal([]byte(`{"prune":true,"x":"CANARY-ARGO-AUTOMATED"}`), &p); err != nil || !bool(p) {
		t.Errorf("%v %v", p, err)
	}
	if reflect.TypeOf(objectPresent(false)).Kind() != reflect.Bool {
		t.Error("objectPresent must stay a bool, so there is nowhere to keep the automation settings")
	}
}

func TestArgoRecordLimits(t *testing.T) {
	long := strings.Repeat("a", 300)
	res := invCollectArgo(t, nsFilter{},
		invArgoApp("argocd", "fine", nil),
		invArgoApp("argocd", "long-repo", func(spec, status map[string]any) {
			spec["source"].(map[string]any)["repoURL"] = "https://git.example.test/" + long
		}),
		invArgoApp("argocd", "ctrl-char", func(spec, status map[string]any) { spec["source"].(map[string]any)["path"] = "a\nb" }),
	)
	// A record is omitted, never shortened, and the section is then partial so the backend sweeps nothing.
	if res.Status != invPartial || len(res.Argo) != 1 || res.Argo[0].Name != "fine" {
		t.Errorf("%+v", res)
	}
}

func TestArgoRestartAfter410DiscardsThePartialPass(t *testing.T) {
	page := func(apps ...map[string]any) []byte {
		items := make([]any, 0, len(apps))
		for _, a := range apps {
			items = append(items, a)
		}
		return invJSON(t, map[string]any{"items": items})
	}
	calls := 0
	kr := invScriptKube(func(ctx context.Context, path string, q url.Values, size int, fn func([]byte) error) error {
		calls++
		if calls == 1 {
			_ = fn(page(invArgoApp("argocd", "stale", nil)))
			return &kubeError{Class: kubeGone, Status: 410}
		}
		return fn(page(invArgoApp("argocd", "fresh", nil)))
	})
	res := collectArgo{}.Collect(context.Background(), kr, nsFilter{}, nil, invQuiet())
	if calls != 2 || len(res.Argo) != 1 || res.Argo[0].Name != "fresh" {
		t.Fatalf("calls=%d %+v", calls, res.Argo)
	}
}

func TestArgoListPlan(t *testing.T) {
	deny, _ := parseNsFilter("", "zed,other-*,alpha")
	kr := newFakeKube().list(t, argoAPIBase+"/applications")
	collectArgo{}.Collect(context.Background(), kr, deny, nil, invQuiet())
	c := kr.callsTo(argoAPIBase + "/applications")
	if len(c) != 1 || c[0].Query.Get("fieldSelector") != "metadata.namespace!=alpha,metadata.namespace!=zed" || c[0].PageSize != pageSizeArgo {
		t.Errorf("%+v", c)
	}
}
