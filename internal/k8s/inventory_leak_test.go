package k8s

// The binding leak tests of cluster-inventory contract §4.11 (VM-301 part): fixture API JSON with CANARY- strings
// planted in every place the allowlist must not reach, run through the REAL pipeline (a real client-go REST client
// against an httptest API server, the real collectors, the real runner, a capturing fake backend). Every request body,
// the dry-run output, the log buffer and the heartbeat report must contain none of the canaries, while the allowed
// fields must be present.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math/rand"
	"strings"
	"testing"
	"time"
)

// invPipeline runs one cycle of the real runner over a kube API server and returns everything it produced.
type invPipelineOutput struct {
	Bodies  string // every request body sent to the backend
	Logs    string
	Report  string
	Begin   wireBegin
	Chunks  []string
	Outcome cycleOutcome
}

// invSectionsWithRBAC is the default section set plus the two opt-in sections (rbac and argo): the leak tests run every
// projection that is not behind a missing permission. (The name is older than the argo section.)
func invSectionsWithRBAC() []string {
	return append(append([]string(nil), defaultInventorySections...), secRBAC, secArgo)
}

func invRunPipeline(t *testing.T, api *invKubeAPI, filter nsFilter, dryRun string) invPipelineOutput {
	t.Helper()
	return invRunPipelineSections(t, api, filter, dryRun, defaultInventorySections)
}

func invRunPipelineSections(t *testing.T, api *invKubeAPI, filter nsFilter, dryRun string, sections []string) invPipelineOutput {
	t.Helper()
	be := newInvBackend(t, nil)
	var logs bytes.Buffer
	cs := invClientset(t, api.URL)
	kr, err := newRESTKubeReader(cs)
	if err != nil {
		t.Fatal(err)
	}
	oldDelays := inventoryRetryDelays
	inventoryRetryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	defer func() { inventoryRetryDelays = oldDelays }()
	creds := &credentialHolder{}
	creds.Set("agent-1", "tok-1")
	runnerLog := log.New(&logs, "", 0)
	r := newInventoryRunner(inventoryDeps{
		Config: InventoryConfig{
			Enabled: true, Interval: 900 * time.Second, DryRun: dryRun, Filter: filter,
			Sections: append([]string(nil), sections...),
		},
		APIURL: be.URL, AgentVersion: "0.2.0-test", Creds: creds, Kube: kr,
		KubeVersion: func(ctx context.Context) string { return ServerVersion(ctx, cs, runnerLog) }, Logger: runnerLog,
	})
	out := invPipelineOutput{Outcome: r.runCycle(context.Background())}
	var bodies strings.Builder
	for _, q := range be.requests() {
		bodies.Write(q.Body)
		bodies.WriteByte('\n')
		switch q.Phase {
		case "begin":
			_ = json.Unmarshal(q.Body, &out.Begin)
		case "chunk":
			out.Chunks = append(out.Chunks, string(q.Body))
		}
	}
	out.Bodies = bodies.String()
	out.Logs = logs.String()
	rep, _ := json.Marshal(r.Report())
	out.Report = string(rep)
	return out
}

func TestProjectionNeverLeaks(t *testing.T) {
	canaries := invFixtureCanaries(t)
	// A fixture that lost its canaries would make this test pass vacuously.
	if len(canaries) < 150 {
		t.Fatalf("only %d distinct canaries in the fixtures", len(canaries))
	}
	for _, category := range []string{
		"ENV-VALUE", "SECRETKEYREF-NAME", "SECRETKEYREF-KEY", "CMKEYREF", "ENVFROM-SECRET", "ENVFROM-CM", "COMMAND", "ARGS", "WORKDIR", "PORTNAME",
		"MOUNT", "PROBE-HEADER", "LIMIT", "SELINUX", "VOLUME-SECRET", "VOLUME-CM", "PROJECTED-AUD", "HOSTPATH", "PULLSECRET", "HOSTALIAS", "ANNOTATION",
		"LASTAPPLIED", "LABEL-APP", "LABEL-TIER", "MANAGER", "POD-UID", "OWNER-UID", "POD-IP", "HOST-IP", "CONDITION", "UNKNOWN-META", "UNKNOWN-SPEC",
		"UNKNOWN-STATUS", "UNKNOWN-CONTAINER", "CONTAINERID", "NODE-NOT-IN-NODE-LIST", "MACHINE-ID", "SYSTEM-UUID", "BOOT-ID", "NODE-IMAGE", "NODE-ARGS",
		"NODE-ENV-TOKEN", "TAINT", "PODCIDR", "NS-LABEL", "NS-ANNOTATION", "PSA-BOGUS", "PSA-VERSION", "DENIED-POD", "DENIED-WORKLOAD", "DENIED-IMAGE",
		// network policies (VM-302)
		"NP-NAME", "NP-UID", "NP-LABEL", "NP-ANNOTATION", "NP-LASTAPPLIED", "NP-SELECTOR", "NP-EXPR", "NP-EXCEPT", "NP-NS-SELECTOR", "NP-PORT",
		"NP-EGRESS", "DENIED-NP",
		// ingresses (VM-302)
		"ING-UID", "ING-LABEL", "ING-LEGACY-CLASS", "ING-MIDDLEWARE", "ING-AUTH-URL", "ING-SNIPPET", "ING-LASTAPPLIED", "ING-DEFAULT-BACKEND",
		"ING-PATH", "ING-BACKEND", "ING-LB", "ING-HOSTLESS", "DENIED-ING",
		// RBAC (VM-302)
		"RBAC-UID", "RBAC-LABEL", "RBAC-ANNOTATION", "RBAC-LASTAPPLIED", "RBAC-RESOURCENAME", "RBAC-AGGREGATE", "RBAC-DENIED-SA", "RBAC-DENIED-USER",
		"RBAC-HARMLESS", "DENIED-ROLE", "DENIED-RB",
		// Argo CD (VM-303)
		"ARGO-UID", "ARGO-LABEL", "ARGO-ANNOTATION", "ARGO-LASTAPPLIED", "ARGO-SYNCOPTION", "ARGO-COMPAREDTO", "ARGO-HEALTH-MESSAGE", "ARGO-RESOURCE",
		"ARGO-OPERATION", "ARGO-SUMMARY-IMAGE", "ARGO-REPO-PASSWORD", "ARGO-REPO-QUERY", "ARGO-REPO-FRAGMENT", "ARGO-HELM-VALUES", "ARGO-HELM-VALUESOBJECT",
		"ARGO-HELM-PARAMETER", "ARGO-HELM-VALUEFILE", "ARGO-KUSTOMIZE-PREFIX", "ARGO-KUSTOMIZE-ANNOTATION", "ARGO-PLUGIN-NAME", "ARGO-PLUGIN-ENV",
		"ARGO-JSONNET", "ARGO-BOGUS-SYNC", "ARGO-BOGUS-HEALTH", "ARGO-MULTI-VALUES", "ARGO-SECOND-SOURCE", "ARGO-SECOND-REV", "ARGO-SECOND-PATH", "DENIED-ARGO",
	} {
		found := false
		for _, c := range canaries {
			if strings.Contains(c, category) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("the fixtures have no canary for %q: the leak test would not notice that class of leak", category)
		}
	}

	api := newInvKubeAPI(t)
	deny, err := parseNsFilter("", "canary-denied-ns")
	if err != nil {
		t.Fatal(err)
	}

	// 1. A real upload, then 2. the dry-run output (both the summary and the print mode), under the same filter.
	sent := invRunPipelineSections(t, api, deny, dryRunOff, invSectionsWithRBAC())
	printed := invRunPipelineSections(t, api, deny, dryRunPrint, invSectionsWithRBAC())
	summary := invRunPipelineSections(t, api, deny, dryRunSummary, invSectionsWithRBAC())
	if sent.Outcome.Result != "sent" || printed.Outcome.Result != "none" || summary.Outcome.Result != "none" {
		t.Fatalf("outcomes: %+v / %+v / %+v\n%s", sent.Outcome, printed.Outcome, summary.Outcome, sent.Logs)
	}
	everything := map[string]string{
		"request bodies": sent.Bodies, "log of the upload": sent.Logs, "heartbeat report": sent.Report,
		"print-mode log": printed.Logs, "summary-mode log": summary.Logs, "print-mode report": printed.Report,
	}
	for what, text := range everything {
		for _, c := range canaries {
			if strings.Contains(text, c) {
				t.Errorf("%s contain the canary %q", what, c)
			}
		}
		// The denied namespace's own name is only ever allowed inside the filter hash, never as text.
		if strings.Contains(text, "canary-denied-ns") {
			t.Errorf("%s name the denied namespace", what)
		}
		// Neither does anything from the fields the allowlist never reads.
		for _, banned := range []string{`"env"`, `"args"`, `"command"`, `"volumes"`, `"annotations"`, `"imagePullSecrets"`, `"labels"`, `"uid":"CANARY`, `last-applied`, `secretKeyRef`} {
			if strings.Contains(text, banned) {
				t.Errorf("%s contain %s", what, banned)
			}
		}
	}
	// The print mode really printed the payload: the test above is not vacuous for it.
	if !strings.Contains(printed.Logs, `"phase":"chunk"`) || !strings.Contains(printed.Logs, `"name":"api"`) {
		t.Fatalf("print mode did not print the chunks:\n%s", printed.Logs)
	}

	// 3. The allowed fields ARE present.
	joined := strings.Join(sent.Chunks, "\n")
	for _, want := range []string{
		`"namespace":"inv-app","kind":"Deployment","name":"api","controllerInferred":true`,
		`"digest":"sha256:` + strings.Repeat("b", 64) + `"`, `"digestKind":"repo_digest"`, `"platform":"linux/amd64"`,
		`"name":"debug-shell"`, `"hostNetwork":true,"hostPid":true`, `"digestKind":"config_id"`,
		`"kind":"StatefulSet","name":"db"`, `"kind":"DaemonSet","name":"svclb-traefik"`, `"capabilitiesAdd":["NET_ADMIN"]`,
		`"name":"node-cp-1"`, `"controlPlane":true`, `"providerId":"hetzner://12345678"`, `"internalIp":"10.0.0.2"`,
		`"name":"inv-app","psaEnforce":"baseline","psaAudit":"restricted","psaWarn":"restricted"`,
		// network policies: the denied namespace is absent, inv-app has two policies and a default-deny ingress
		`{"namespace":"inv-app","policies":2,"defaultDenyIngress":true,"defaultDenyEgress":false}`,
		`{"namespace":"default","policies":0,"defaultDenyIngress":false,"defaultDenyEgress":false}`,
		// ingresses: hostnames sorted and deduplicated, the TLS secret NAME, the class from spec.ingressClassName only
		`{"namespace":"inv-app","name":"api","class":"traefik","hosts":["api.example.test","www.example.test"],"tls":[{"hosts":["api.example.test"],"secretName":"api-tls"}]}`,
		// RBAC: the cluster-admin binding with its subjects, an excluded namespace's subjects masked, bindings that are
		// not risky or are Kubernetes' own defaults not sent
		`"name":"ops-admins","roleKind":"ClusterRole","roleName":"cluster-admin","roleRisks":["broad_group_subject","cluster_admin"]`,
		`{"kind":"Group","name":"excluded"}`, `{"kind":"ServiceAccount","namespace":"excluded","name":"excluded"}`, `{"kind":"User","name":"excluded"}`,
		`{"kind":"ServiceAccount","namespace":"inv-app","name":"deployer"}`, `{"kind":"User","name":"ops@example.test"}`,
		`"name":"secret-readers","roleKind":"ClusterRole","roleName":"secret-reader-cr","roleRisks":["secrets_read"]`,
		`"scope":"namespace","namespace":"inv-app","name":"api-secrets-reader","roleKind":"Role","roleName":"secret-reader","roleRisks":["secrets_read"]`,
		// Argo CD: the repository without scheme, credentials, query or fragment; multi-source reads the first source; unknown
		// statuses are Unknown; a destination in an excluded namespace is masked
		`{"namespace":"argocd","name":"inv-app","project":"default","sync":"OutOfSync","health":"Healthy","revision":"0123456789abcdef0123456789abcdef01234567","targetRevision":"main","repo":"git.example.test/team/deploy","path":"envs/prod","destNamespace":"inv-app","autoSync":true}`,
		`{"namespace":"argocd","name":"multi","project":"default","sync":"Unknown","health":"Unknown","revision":"0123456789abcdef0123456789abcdef01234567","targetRevision":"v1","repo":"git.example.test/team/multi.git","path":"chart","destNamespace":"inv-app","autoSync":false}`,
		`"name":"deploys-to-denied"`, `"destNamespace":"excluded"`,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("the allowed field %s is missing from the chunks", want)
		}
	}
	// The completed (Succeeded) job pod and the denied namespace's pods are not workloads.
	for _, banned := range []string{"backup-28111111", "CANARY-DENIED"} {
		if strings.Contains(joined, banned) {
			t.Errorf("chunks contain %s", banned)
		}
	}
	// Bindings that must not be reported: Kubernetes' bootstrap bindings with nothing added to them, and a binding whose
	// role carries no risk (its subject is a canary only a leak could print).
	for _, banned := range []string{`"name":"system:basic-user"`, `"name":"system:public-info-viewer"`, `"name":"system:node"`, `"name":"named-readers"`, `"name":"cluster-admin","roleKind"`} {
		if strings.Contains(joined, banned) {
			t.Errorf("chunks report %s, which is not a risky binding", banned)
		}
	}
	if sent.Begin.NamespaceFilter.Mode != "deny" || sent.Begin.NamespaceFilter.DenyCount != 1 || sent.Begin.NamespaceFilter.Hash != deny.Hash() {
		t.Errorf("filter on the wire: %+v", sent.Begin.NamespaceFilter)
	}
	// 4. The pending pod has no imageId and no platform, the init container is its own record.
	if !strings.Contains(joined, `"name":"migrate","init":true`) {
		t.Error("the init container is missing")
	}
}

// With the kube-system namespace denied and the namespaces section off, the cluster uid still comes from its own GET.
func TestClusterUIDIndependentOfFilterAndSection(t *testing.T) {
	api := newInvKubeAPI(t)
	filter, _ := parseNsFilter("", "kube-system")
	out := invRunPipeline(t, api, filter, dryRunOff)
	if out.Begin.Cluster.UID != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("uid = %q with kube-system denied", out.Begin.Cluster.UID)
	}
	for _, c := range out.Chunks {
		if strings.Contains(c, `"name":"kube-system"`) && strings.Contains(c, `"namespaces"`) {
			t.Error("a denied namespace was listed")
		}
	}
	// An unreadable kube-system leaves the uid empty: a member omitted, not a failure.
	api2 := newInvKubeAPI(t)
	api2.status["/api/v1/namespaces/kube-system"] = 403
	out2 := invRunPipeline(t, api2, nsFilter{}, dryRunOff)
	if out2.Outcome.Result != "sent" || out2.Begin.Cluster.UID != "" {
		t.Errorf("%+v uid=%q", out2.Outcome, out2.Begin.Cluster.UID)
	}
	if strings.Contains(out2.Bodies, `"uid"`) {
		t.Error("an unknown uid must be omitted from the wire")
	}
}

// TestPlatformsResolvedWithTheNodesSectionOff: containers still get a platform when the nodes section is disabled, and
// nothing about nodes is sent.
func TestPlatformsResolvedWithTheNodesSectionOff(t *testing.T) {
	api := newInvKubeAPI(t)
	be := newInvBackend(t, nil)
	cs := invClientset(t, api.URL)
	kr, _ := newRESTKubeReader(cs)
	creds := &credentialHolder{}
	creds.Set("a", "t")
	r := newInventoryRunner(inventoryDeps{
		Config: InventoryConfig{Enabled: true, Interval: time.Hour, DryRun: dryRunOff, Sections: []string{secWorkloads}},
		APIURL: be.URL, AgentVersion: "t", Creds: creds, Kube: kr, Logger: invQuiet(),
	})
	if out := r.runCycle(context.Background()); out.Result != "sent" {
		t.Fatalf("%+v", out)
	}
	all := ""
	for _, q := range be.requests() {
		all += string(q.Body)
	}
	if !strings.Contains(all, `"platform":"linux/amd64"`) {
		t.Error("the platform of a node must be resolved even with the nodes section off")
	}
	for _, banned := range []string{`"nodes":[`, "node-cp-1", "node-w-1", "hetzner://", "10.0.0."} {
		if strings.Contains(all, banned) {
			t.Errorf("node data was sent although the nodes section is off: %s", banned)
		}
	}
	var begin wireBegin
	_ = json.Unmarshal(be.requests()[0].Body, &begin)
	if begin.Sections.Nodes.Status != invDisabled || begin.Sections.Workloads.Status != invOK {
		t.Errorf("%+v", begin.Sections)
	}
	// The cluster uid does not depend on the namespaces section being on (it has its own GET).
	if begin.Sections.Namespaces.Status != invDisabled || begin.Cluster.UID != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("namespaces=%s uid=%q", begin.Sections.Namespaces.Status, begin.Cluster.UID)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Property variant: unknown keys at random depths change nothing
// ---------------------------------------------------------------------------------------------------------------------

// invInject returns a copy of a decoded JSON value with extra keys planted into random objects at every depth.
func invInject(rng *rand.Rand, v any, n *int) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x)+2)
		for k, e := range x {
			out[k] = invInject(rng, e, n)
		}
		for rng.Intn(3) == 0 {
			*n++
			key := fmt.Sprintf("x-injected-%d", *n)
			switch rng.Intn(3) {
			case 0:
				out[key] = fmt.Sprintf("CANARY-INJECTED-%d", *n)
			case 1:
				out[key] = map[string]any{"deep": []any{fmt.Sprintf("CANARY-INJECTED-%d", *n), map[string]any{"deeper": fmt.Sprintf("CANARY-INJECTED-%d-b", *n)}}}
			default:
				out[key] = []any{float64(*n), nil, true}
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = invInject(rng, e, n)
		}
		return out
	}
	return v
}

func invInjectItems(t *testing.T, rng *rand.Rand, items []json.RawMessage, n *int) []json.RawMessage {
	out := make([]json.RawMessage, 0, len(items))
	for _, it := range items {
		var v any
		if err := json.Unmarshal(it, &v); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(invInject(rng, v, n))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

func TestProjectionIgnoresInjectedKeys(t *testing.T) {
	base := newInvKubeAPI(t)
	deny, _ := parseNsFilter("", "canary-denied-ns")
	want := invRunPipelineSections(t, base, deny, dryRunOff, invSectionsWithRBAC())
	norm := func(o invPipelineOutput) string {
		s := strings.ReplaceAll(strings.Join(o.Chunks, "\n"), o.Begin.SnapshotID, "SNAPSHOT")
		return s + "|" + o.Begin.ContentHash
	}
	for seed := int64(1); seed <= 6; seed++ {
		rng := rand.New(rand.NewSource(seed))
		n := 0
		pods := invInjectItems(t, rng, invListItems(t, "pods.json"), &n)
		nodes := invInjectItems(t, rng, invListItems(t, "nodes.json"), &n)
		nss := invInjectItems(t, rng, invListItems(t, "namespaces.json"), &n)
		ks := invInjectItems(t, rng, []json.RawMessage{invFixture(t, "namespace-kube-system.json")}, &n)
		if n < 50 {
			t.Fatalf("seed %d injected only %d keys", seed, n)
		}
		api := newInvKubeAPIFrom(t, pods, nodes, nss, ks[0])
		for _, path := range invExtraListPaths() { // sorted: a failing seed must reproduce
			api.lists[path] = invInjectItems(t, rng, invListItems(t, invExtraLists[path]), &n)
		}
		got := invRunPipelineSections(t, api, deny, dryRunOff, invSectionsWithRBAC())
		if got.Outcome.Result != "sent" {
			t.Fatalf("seed %d: %+v", seed, got.Outcome)
		}
		if norm(got) != norm(want) {
			t.Errorf("seed %d (%d injected keys): the output changed. Unknown keys must be invisible.\n got %.400s\nwant %.400s", seed, n, norm(got), norm(want))
		}
		if strings.Contains(got.Bodies, "CANARY-INJECTED") || strings.Contains(got.Logs, "CANARY-INJECTED") {
			t.Errorf("seed %d: an injected key leaked", seed)
		}
	}
}
