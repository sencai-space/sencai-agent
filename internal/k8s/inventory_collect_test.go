package k8s

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestWorkloadDerivation(t *testing.T) {
	yes := bptr(true)
	cases := []struct {
		name         string
		pod          invPod
		kind, owner  string
		wantInferred bool
	}{
		{"deployment via pod-template-hash", invPod{Name: "api-7d9f-x", OwnerKind: "ReplicaSet", OwnerName: "api-7d9f", Hash: "7d9f"}, "Deployment", "api", true},
		{"deployment name with dashes", invPod{Name: "p", OwnerKind: "ReplicaSet", OwnerName: "my-api-svc-5c8d9", Hash: "5c8d9"}, "Deployment", "my-api-svc", true},
		{"replicaset without the hash label", invPod{Name: "p", OwnerKind: "ReplicaSet", OwnerName: "api-7d9f"}, "ReplicaSet", "api-7d9f", false},
		{"replicaset whose name does not end in the hash", invPod{Name: "p", OwnerKind: "ReplicaSet", OwnerName: "api-7d9f", Hash: "abcd"}, "ReplicaSet", "api-7d9f", false},
		{"replicaset named exactly the hash", invPod{Name: "p", OwnerKind: "ReplicaSet", OwnerName: "7d9f", Hash: "7d9f"}, "ReplicaSet", "7d9f", false},
		{"hash label that is not a hash", invPod{Name: "p", OwnerKind: "ReplicaSet", OwnerName: "api-AB", Hash: "AB"}, "ReplicaSet", "api-AB", false},
		{"statefulset", invPod{Name: "db-0", OwnerKind: "StatefulSet", OwnerName: "db"}, "StatefulSet", "db", false},
		{"daemonset", invPod{Name: "p", OwnerKind: "DaemonSet", OwnerName: "node-exporter"}, "DaemonSet", "node-exporter", false},
		{"job", invPod{Name: "p", OwnerKind: "Job", OwnerName: "backup-28111"}, "Job", "backup-28111", false},
		{"replicationcontroller", invPod{Name: "p", OwnerKind: "ReplicationController", OwnerName: "legacy"}, "ReplicationController", "legacy", false},
		{"bare pod", invPod{Name: "debug-shell"}, "Pod", "debug-shell", false},
		{"node-owned mirror pod", invPod{Name: "kube-apiserver-node1", OwnerKind: "Node", OwnerName: "node1"}, "Pod", "kube-apiserver-node1", false},
		{"custom owner kind as written", invPod{Name: "p", OwnerKind: "Rollout", OwnerName: "canary-app"}, "Rollout", "canary-app", false},
		{"invalid owner kind falls back to the pod", invPod{Name: "my-pod", OwnerKind: "bad kind!", OwnerName: "x"}, "Pod", "my-pod", false},
		{"owner kind starting with a digit falls back", invPod{Name: "my-pod", OwnerKind: "1Kind", OwnerName: "x"}, "Pod", "my-pod", false},
		{"owner without a name falls back", invPod{Name: "my-pod", OwnerKind: "StatefulSet"}, "Pod", "my-pod", false},
		{"controller reference is preferred", invPod{Name: "p", OwnerKind: "StatefulSet", OwnerName: "db", Controller: yes}, "StatefulSet", "db", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.pod.NS = "ns"
			kind, name, inferred := deriveOwner(invDecodePod(t, tc.pod))
			if kind != tc.kind || name != tc.owner || inferred != tc.wantInferred {
				t.Errorf("got %s/%s inferred=%v, want %s/%s inferred=%v", kind, name, inferred, tc.kind, tc.owner, tc.wantInferred)
			}
		})
	}

	// Two owner references: the one marked controller wins even when it is not first.
	p := invDecodePod(t, invPod{NS: "ns", Name: "p", OwnerKind: "StatefulSet", OwnerName: "db"})
	p.Metadata.OwnerReferences = append([]ownerRefProj{{Kind: "ConfigMap", Name: "not-the-controller"}}, ownerRefProj{Kind: "StatefulSet", Name: "db", Controller: bptr(true)})
	if kind, name, _ := deriveOwner(p); kind != "StatefulSet" || name != "db" {
		t.Errorf("controller reference not preferred: %s/%s", kind, name)
	}
}

func TestContainerMergeWorstCase(t *testing.T) {
	img := "registry.example.test/app:1"
	id := map[string]string{"app": "registry.example.test/app@" + invDigest('a')}
	mk := func(name string, c invCtr, mod func(*invPod)) invPod {
		p := invPod{NS: "ns", Name: name, OwnerKind: "StatefulSet", OwnerName: "app", SA: "sa-a", Containers: []invCtr{c}, ImageIDs: id}
		if mod != nil {
			mod(&p)
		}
		return p
	}
	good := invCtr{Name: "app", Image: img, Pull: "IfNotPresent", RunAsNonRoot: bptr(true), ReadOnly: bptr(true), CPU: true, Memory: true, Caps: []string{"NET_BIND_SERVICE"}}
	// The privileged, host-network pod comes FIRST on purpose: a merge that let the last pod win would lose both flags.
	res := invCollectWorkloads(t, nsFilter{}, nil,
		// explicit false, privileged
		mk("app-2", invCtr{Name: "app", Image: img, Pull: "IfNotPresent", RunAsNonRoot: bptr(false), ReadOnly: bptr(true), Privileged: bptr(true), CPU: true, Memory: true},
			func(p *invPod) { p.SA = "sa-b"; p.HostNet = true }),
		mk("app-0", good, func(p *invPod) { p.Automount = bptr(false) }),
		// unset runAsNonRoot and no readOnlyRootFilesystem; limits missing; one more capability
		mk("app-1", invCtr{Name: "app", Image: img, Pull: "IfNotPresent", CPU: true, Caps: []string{"SYS_TIME", "NET_BIND_SERVICE"}}, func(p *invPod) { p.Automount = bptr(false) }),
	)
	if res.Status != invOK || len(res.Workloads) != 1 {
		t.Fatalf("%+v", res)
	}
	w := res.Workloads[0]
	if w.Pods != 3 || len(w.Containers) != 1 {
		t.Fatalf("one workload with one merged container expected: %+v", w)
	}
	c := w.Containers[0]
	if c.Pods != 3 {
		t.Errorf("container pods = %d", c.Pods)
	}
	if !c.Privileged {
		t.Error("privileged must OR")
	}
	if c.RunAsNonRoot == nil || *c.RunAsNonRoot {
		t.Errorf("runAsNonRoot: false < unset < true, the lowest wins: %v", c.RunAsNonRoot)
	}
	if c.ReadOnlyRootFs != nil {
		t.Errorf("readOnlyRootFs: true, unset, true => unset (lowest), got %v", *c.ReadOnlyRootFs)
	}
	if c.RequestsSet {
		t.Error("requestsSet must AND: one pod had no memory request")
	}
	if got := strings.Join(c.CapabilitiesAdd, ","); got != "NET_BIND_SERVICE,SYS_TIME" {
		t.Errorf("capabilitiesAdd must be the sorted union, got %s", got)
	}
	if !w.HostNetwork || w.HostPid {
		t.Errorf("hostNetwork must OR: %+v", w)
	}
	if w.ServiceAccount != "sa-a" {
		t.Errorf("serviceAccount = the most frequent (2 of 3): %s", w.ServiceAccount)
	}
	// automount: false, false, unset => unset (the least protective present).
	if w.AutomountToken != nil {
		t.Errorf("automountToken must be unset when one pod leaves it unset: %v", *w.AutomountToken)
	}
}

func TestWorkloadLevelMergeRules(t *testing.T) {
	pod := func(n string, sa string, automount *bool) invPod {
		return invPod{NS: "ns", Name: n, OwnerKind: "DaemonSet", OwnerName: "d", SA: sa, Automount: automount,
			Containers: []invCtr{{Name: "c", Image: "x:1"}}}
	}
	cases := []struct {
		name string
		pods []invPod
		sa   string
		am   string // "true" | "false" | "unset"
	}{
		{"tie goes to the smallest string", []invPod{pod("a", "zeta", bptr(false)), pod("b", "alpha", bptr(false))}, "alpha", "false"},
		{"any true wins", []invPod{pod("a", "s", bptr(false)), pod("b", "s", bptr(true)), pod("c", "s", nil)}, "s", "true"},
		{"all false stays false", []invPod{pod("a", "s", bptr(false)), pod("b", "s", bptr(false))}, "s", "false"},
		{"all unset stays unset", []invPod{pod("a", "s", nil)}, "s", "unset"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := invCollectWorkloads(t, nsFilter{}, nil, tc.pods...)
			w := res.Workloads[0]
			got := "unset"
			if w.AutomountToken != nil {
				got = map[bool]string{true: "true", false: "false"}[*w.AutomountToken]
			}
			if w.ServiceAccount != tc.sa || got != tc.am {
				t.Errorf("serviceAccount=%s automount=%s, want %s/%s", w.ServiceAccount, got, tc.sa, tc.am)
			}
		})
	}
}

// The agent's container merge key is the backend's container row key: one record per (init, name, image, imageId,
// platform), so the backend's row count equals the declared count.
func TestContainerMergeKeyIsBackendRowKey(t *testing.T) {
	d := invDigest('a')
	pods := []invPod{
		// The same digest under two tags.
		{NS: "ns", Name: "a", OwnerKind: "Deployment2", OwnerName: "w", Containers: []invCtr{{Name: "c", Image: "reg.test/app:1"}}, ImageIDs: map[string]string{"c": "reg.test/app@" + d}},
		{NS: "ns", Name: "b", OwnerKind: "Deployment2", OwnerName: "w", Containers: []invCtr{{Name: "c", Image: "reg.test/app:2"}}, ImageIDs: map[string]string{"c": "reg.test/app@" + d}},
		// Two imageId strings under one tag (a re-tagged image).
		{NS: "ns", Name: "c", OwnerKind: "Deployment2", OwnerName: "w", Containers: []invCtr{{Name: "c", Image: "reg.test/app:3"}}, ImageIDs: map[string]string{"c": "reg.test/app@" + invDigest('b')}},
		{NS: "ns", Name: "d", OwnerKind: "Deployment2", OwnerName: "w", Containers: []invCtr{{Name: "c", Image: "reg.test/app:3"}}, ImageIDs: map[string]string{"c": "reg.test/app@" + invDigest('c')}},
		// The same container again: merges, pods sum.
		{NS: "ns", Name: "e", OwnerKind: "Deployment2", OwnerName: "w", Containers: []invCtr{{Name: "c", Image: "reg.test/app:3"}}, ImageIDs: map[string]string{"c": "reg.test/app@" + invDigest('c')}},
	}
	res := invCollectWorkloads(t, nsFilter{}, nil, pods...)
	if len(res.Workloads) != 1 {
		t.Fatalf("%d workloads", len(res.Workloads))
	}
	cs := res.Workloads[0].Containers
	if len(cs) != 4 || res.Containers != 4 {
		t.Fatalf("want 4 records (2 tags, 2 imageIds), got %d (Containers=%d): %+v", len(cs), res.Containers, cs)
	}
	seen := map[[5]any]bool{}
	for _, c := range cs {
		k := [5]any{c.Init, c.Name, c.Image, c.ImageID, c.Platform}
		if seen[k] {
			t.Errorf("two records share the key %v", k)
		}
		seen[k] = true
	}
	pods3 := 0
	for _, c := range cs {
		if c.Image == "reg.test/app:3" && c.ImageID == "reg.test/app@"+invDigest('c') {
			pods3 = c.Pods
		}
	}
	if pods3 != 2 {
		t.Errorf("identical containers must merge and sum their pods, got %d", pods3)
	}
}

func TestInitContainersAreSeparateRecords(t *testing.T) {
	res := invCollectWorkloads(t, nsFilter{}, nil, invPod{
		NS: "ns", Name: "p", OwnerKind: "StatefulSet", OwnerName: "s", PodNonRoot: bptr(true),
		Containers:   []invCtr{{Name: "app", Image: "app:1"}},
		Inits:        []invCtr{{Name: "app", Image: "app:1"}, {Name: "migrate", Image: "mig:1", RunAsNonRoot: bptr(false)}},
		ImageIDs:     map[string]string{"app": "docker.io/library/app@" + invDigest('a')},
		InitImageIDs: map[string]string{"migrate": "docker.io/library/mig@" + invDigest('b')},
	})
	cs := res.Workloads[0].Containers
	if len(cs) != 3 {
		t.Fatalf("a container and an init container of the same name are different records: %+v", cs)
	}
	if cs[0].Init || cs[1].Init == cs[0].Init && cs[1].Name == "app" && false {
		t.Errorf("containers sort init=false first: %+v", cs)
	}
	for _, c := range cs {
		if c.Name == "migrate" && (!c.Init || c.RunAsNonRoot == nil || *c.RunAsNonRoot) {
			t.Errorf("init container flags wrong (explicit false beats the pod's true): %+v", c)
		}
		if c.Name == "app" && !c.Init && (c.RunAsNonRoot == nil || !*c.RunAsNonRoot) {
			t.Errorf("a container without its own runAsNonRoot inherits the pod's: %+v", c)
		}
		if c.Name == "app" && c.Init && c.ImageID != "" {
			t.Errorf("the init container's imageId must come from initContainerStatuses, not containerStatuses: %+v", c)
		}
	}
}

func TestPullPolicyAndCapabilitiesAreSanitised(t *testing.T) {
	var caps []string
	for i := 0; i < 20; i++ {
		caps = append(caps, "CAP_"+string(rune('A'+i)))
	}
	caps = append(caps, "ALL", "net_admin", "NET ADMIN", "", "X"+strings.Repeat("A", 40))
	res := invCollectWorkloads(t, nsFilter{}, nil, invPod{NS: "ns", Name: "p", Containers: []invCtr{{Name: "c", Image: "x:1", Pull: "Sometimes", Caps: caps}}})
	c := res.Workloads[0].Containers[0]
	if c.PullPolicy != "" {
		t.Errorf("an unknown pull policy must be dropped: %q", c.PullPolicy)
	}
	if len(c.CapabilitiesAdd) != limitCapabilitiesAdd {
		t.Errorf("capabilitiesAdd must be capped at %d: %v", limitCapabilitiesAdd, c.CapabilitiesAdd)
	}
	for _, name := range c.CapabilitiesAdd {
		if !capabilityRe.MatchString(name) {
			t.Errorf("capability %q should have been dropped", name)
		}
	}
}

func TestPhaseFilterQuery(t *testing.T) {
	// 1. No filter: one cluster-wide list with the phase selector only.
	kr := newFakeKube()
	kr.list(t, "/api/v1/pods", invPod{NS: "a", Name: "p", Containers: []invCtr{{Name: "c", Image: "x:1"}}}.json(),
		invPod{NS: "a", Name: "done", Phase: "Succeeded", Containers: []invCtr{{Name: "c", Image: "x:1"}}}.json(),
		invPod{NS: "a", Name: "failed", Phase: "Failed", Containers: []invCtr{{Name: "c", Image: "x:1"}}}.json(),
		invPod{NS: "a", Name: "pending", Phase: "Pending", Containers: []invCtr{{Name: "c", Image: "x:1"}}}.json(),
		invPod{NS: "a", Name: "unknown", Phase: "Unknown", Containers: []invCtr{{Name: "c", Image: "x:1"}}}.json())
	res := collectWorkloads{}.Collect(context.Background(), kr, nsFilter{}, nil, invQuiet())
	calls := kr.callsTo("/api/v1/pods")
	if len(calls) != 1 || calls[0].Query.Get("fieldSelector") != "status.phase!=Succeeded,status.phase!=Failed" || calls[0].PageSize != 250 {
		t.Fatalf("calls: %+v", calls)
	}
	var names []string
	for _, w := range res.Workloads {
		names = append(names, w.Name)
	}
	// Completed pods are excluded even though this API (like a careless one) ignored the selector.
	if got := strings.Join(names, ","); got != "p,pending,unknown" {
		t.Fatalf("workloads: %v", names)
	}
	pods := 0
	for _, w := range res.Workloads {
		pods += w.Pods
	}
	if pods != 3 {
		t.Errorf("Pending, Running and Unknown pods count, Succeeded and Failed do not: %d", pods)
	}

	// 2. Exact deny entries become field selectors; a glob cannot, and does not.
	f, _ := parseNsFilter("", "private-b, private-a, secret-*")
	kr2 := newFakeKube().list(t, "/api/v1/pods")
	collectWorkloads{}.Collect(context.Background(), kr2, f, nil, invQuiet())
	if got := kr2.callsTo("/api/v1/pods")[0].Query.Get("fieldSelector"); got != "status.phase!=Succeeded,status.phase!=Failed,metadata.namespace!=private-a,metadata.namespace!=private-b" {
		t.Errorf("selector = %q", got)
	}

	// 3. An exact allow list lists per allowed namespace (a denied one is skipped), never cluster-wide.
	f3, _ := parseNsFilter("web,api,hidden", "hidden")
	kr3 := newFakeKube().list(t, "/api/v1/namespaces/web/pods").list(t, "/api/v1/namespaces/api/pods")
	collectWorkloads{}.Collect(context.Background(), kr3, f3, nil, invQuiet())
	if len(kr3.callsTo("/api/v1/pods")) != 0 || len(kr3.callsTo("/api/v1/namespaces/hidden/pods")) != 0 {
		t.Errorf("denied or cluster-wide list happened: %+v", kr3.calls)
	}
	if len(kr3.callsTo("/api/v1/namespaces/web/pods")) != 1 || len(kr3.callsTo("/api/v1/namespaces/api/pods")) != 1 {
		t.Errorf("per-namespace lists missing: %+v", kr3.calls)
	}
	if got := kr3.callsTo("/api/v1/namespaces/web/pods")[0].Query.Get("fieldSelector"); got != podPhaseSelector {
		t.Errorf("per-namespace selector = %q", got)
	}
}

func TestClientSideFilterAlwaysRuns(t *testing.T) {
	f, _ := parseNsFilter("", "secret-*, hidden")
	res := invCollectWorkloads(t, f, nil,
		invPod{NS: "ok", Name: "p", Containers: []invCtr{{Name: "c", Image: "x:1"}}},
		invPod{NS: "secret-a", Name: "p", Containers: []invCtr{{Name: "c", Image: "x:1"}}},
		invPod{NS: "hidden", Name: "p", Containers: []invCtr{{Name: "c", Image: "x:1"}}},
	)
	if len(res.Workloads) != 1 || res.Workloads[0].Namespace != "ok" {
		t.Fatalf("a field selector is an optimisation, not the filter: %+v", res.Workloads)
	}
}

func TestPlatformFromNode(t *testing.T) {
	facts := &cycleFacts{NodePlatform: map[string]string{"n-amd": "linux/amd64", "n-arm": "linux/arm64"}}
	img := "reg.test/ds:1"
	mk := func(name, node string, id string) invPod {
		return invPod{NS: "kube-system", Name: name, OwnerKind: "DaemonSet", OwnerName: "ds", Node: node,
			Containers: []invCtr{{Name: "c", Image: img}}, ImageIDs: map[string]string{"c": id}}
	}
	res := invCollectWorkloads(t, nsFilter{}, facts,
		mk("a", "n-amd", "reg.test/ds@"+invDigest('a')),
		mk("b", "n-arm", "reg.test/ds@"+invDigest('b')),
		mk("c", "n-arm", "reg.test/ds@"+invDigest('b')),
		mk("d", "node-not-in-the-list-CANARY-NODE", ""), // node missing from the map
		mk("e", "", ""), // Pending, no node yet
	)
	cs := res.Workloads[0].Containers
	platforms := map[string]int{}
	for _, c := range cs {
		platforms[c.Platform] += c.Pods
	}
	if platforms["linux/amd64"] != 1 || platforms["linux/arm64"] != 2 || platforms[""] != 2 {
		t.Errorf("platforms %v (a mixed-architecture DaemonSet yields one record per platform; unknown stays empty)", platforms)
	}
	if len(cs) != 3 {
		t.Errorf("want 3 records (amd64, arm64, none), got %d: %+v", len(cs), cs)
	}
	for _, c := range cs {
		if c.Platform == "" && c.ImageID != "" {
			t.Errorf("only the pods without a known node have an empty platform: %+v", c)
		}
	}
	// spec.nodeName is read to look the platform up and is never stored in or sent as a record.
	raw, _ := json.Marshal(res.Workloads)
	if strings.Contains(string(raw), "CANARY-NODE") || strings.Contains(string(raw), "n-amd") || strings.Contains(string(raw), "nodeName") {
		t.Errorf("a node name leaked into a workload record: %s", raw)
	}
}

func TestReadNodePlatformsFromFixture(t *testing.T) {
	kr := newFakeKube().raw("/api/v1/nodes", invFixture(t, "nodes.json"))
	got := readNodePlatforms(context.Background(), kr)
	if len(got) != 2 || got["node-cp-1"] != "linux/amd64" || got["node-w-1"] != "linux/amd64" {
		t.Errorf("%v", got)
	}
	// A failed read leaves the map empty, never nil: containers simply have no platform.
	failing := newFakeKube().fail("/api/v1/nodes", &kubeError{Class: kubeForbidden})
	if m := readNodePlatforms(context.Background(), failing); m == nil || len(m) != 0 {
		t.Errorf("%v", m)
	}
	// A node without an operating system or architecture has no platform.
	odd := newFakeKube().list(t, "/api/v1/nodes",
		map[string]any{"metadata": map[string]any{"name": "a"}, "status": map[string]any{"nodeInfo": map[string]any{"architecture": "arm64"}}},
		map[string]any{"metadata": map[string]any{"name": "b"}, "status": map[string]any{"nodeInfo": map[string]any{"operatingSystem": "linux", "architecture": "arm64"}}})
	if m := readNodePlatforms(context.Background(), odd); len(m) != 1 || m["b"] != "linux/arm64" {
		t.Errorf("%v", m)
	}
}

func TestNodeProjection(t *testing.T) {
	kr := newFakeKube().raw("/api/v1/nodes", invFixture(t, "nodes.json"))
	res := collectNodes{}.Collect(context.Background(), kr, nsFilter{}, nil, invQuiet())
	res.applyLimits(secNodes)
	if res.Status != invOK || len(res.Nodes) != 2 {
		t.Fatalf("%+v", res)
	}
	cp, w := res.Nodes[0], res.Nodes[1]
	ready := true
	want := wireNode{
		Name: "node-cp-1", OSImage: "Debian GNU/Linux 13 (trixie)", KernelVersion: "6.12.48+deb13-amd64", KubeletVersion: "v1.30.4+k3s1",
		ContainerRuntime: "containerd://1.7.20-k3s1", Architecture: "amd64", ControlPlane: true, Ready: &ready, ProviderID: "hetzner://12345678", InternalIP: "10.0.0.2",
	}
	if invMust(t, cp) != invMust(t, want) {
		t.Errorf("control-plane node\n got %s\nwant %s", invMust(t, cp), invMust(t, want))
	}
	if w.ControlPlane || w.ProviderID != "" || w.InternalIP != "10.0.0.3" {
		t.Errorf("worker: %+v (the first InternalIP wins, a missing providerID is omitted)", w)
	}

	// Ready: True / False / Unknown / missing.
	check := func(cond any, want *bool) {
		t.Helper()
		item := map[string]any{"metadata": map[string]any{"name": "n"}, "status": map[string]any{}}
		if cond != nil {
			item["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": cond}}}
		}
		r := collectNodes{}.Collect(context.Background(), newFakeKube().list(t, "/api/v1/nodes", item), nsFilter{}, nil, invQuiet())
		got := r.Nodes[0].Ready
		if (got == nil) != (want == nil) || got != nil && *got != *want {
			t.Errorf("ready for %v = %v, want %v", cond, got, want)
		}
	}
	check("True", bptr(true))
	check("False", bptr(false))
	check("Unknown", nil)
	check(nil, nil)

	// The legacy master label also marks a control plane.
	r := collectNodes{}.Collect(context.Background(), newFakeKube().list(t, "/api/v1/nodes",
		map[string]any{"metadata": map[string]any{"name": "m", "labels": map[string]any{"node-role.kubernetes.io/master": ""}}}), nsFilter{}, nil, invQuiet())
	if !r.Nodes[0].ControlPlane {
		t.Error("node-role.kubernetes.io/master must mark a control-plane node")
	}
}

func TestNamespaceProjection(t *testing.T) {
	f, _ := parseNsFilter("", "canary-denied-ns")
	kr := newFakeKube().raw("/api/v1/namespaces", invFixture(t, "namespaces.json"))
	res := collectNamespaces{}.Collect(context.Background(), kr, f, nil, invQuiet())
	res.applyLimits(secNamespaces)
	got := map[string]wireNamespace{}
	for _, n := range res.Namespaces {
		got[n.Name] = n
	}
	if len(got) != 4 {
		t.Fatalf("the denied namespace must be absent, the others present: %+v", res.Namespaces)
	}
	if n := got["inv-app"]; n.PSAEnforce != "baseline" || n.PSAAudit != "restricted" || n.PSAWarn != "restricted" {
		t.Errorf("PSA levels: %+v", n)
	}
	if n := got["inv-bad-psa"]; n.PSAEnforce != "" {
		t.Errorf("an unknown PSA level must be omitted, never copied: %+v", n)
	}
	if _, denied := got["canary-denied-ns"]; denied {
		t.Error("denied namespace in output")
	}
}

func TestClusterUIDFromOwnGet(t *testing.T) {
	kr := newFakeKube().raw("/api/v1/namespaces/kube-system", invFixture(t, "namespace-kube-system.json"))
	if got := readClusterUID(context.Background(), kr); got != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("uid = %q", got)
	}
	call := kr.callsTo("/api/v1/namespaces/kube-system")[0]
	if call.PageSize != 0 {
		t.Errorf("a single object is fetched without a limit: %+v", call)
	}
	// Any failure leaves the uid empty (the backend reads empty as "unknown", never "changed").
	for name, err := range map[string]error{"forbidden": &kubeError{Class: kubeForbidden}, "not found": &kubeError{Class: kubeNotFound}, "other": errors.New("boom")} {
		if got := readClusterUID(context.Background(), newFakeKube().fail("/api/v1/namespaces/kube-system", err)); got != "" {
			t.Errorf("%s: uid %q", name, got)
		}
	}
	// A value that is not a plausible UID is not used.
	bad := newFakeKube().raw("/api/v1/namespaces/kube-system", []byte(`{"metadata":{"uid":"CANARY uid with spaces"}}`))
	if got := readClusterUID(context.Background(), bad); got != "" {
		t.Errorf("uid %q", got)
	}
	// It is the only thing decoded from that object.
	if strings.Contains(invMust(t, namespaceUID{}), "label") {
		t.Error("namespaceUID grew a field")
	}
}

func TestKubeErrorsBecomeSectionStatuses(t *testing.T) {
	cases := []struct {
		err    error
		status string
		reason string
	}{
		{&kubeError{Class: kubeForbidden, Status: 403}, invForbidden, "forbidden:pods"},
		{&kubeError{Class: kubeTimeout}, invError, "timeout"},
		{&kubeError{Class: kubeGoneExhausted}, invError, "gone_exhausted"},
		{&kubeError{Class: kubePageTooLarge}, invError, "page_too_large"},
		{&kubeError{Class: kubeNotFound, Status: 404}, invError, "not_found:pods"},
		{&kubeError{Class: kubeOther, Status: 500}, invError, "error:pods:500"},
		{errors.New("boom"), invError, "error:pods"},
	}
	for _, tc := range cases {
		kr := newFakeKube().fail("/api/v1/pods", tc.err)
		res := collectWorkloads{}.Collect(context.Background(), kr, nsFilter{}, nil, invQuiet())
		if res.Status != tc.status || res.Reason != tc.reason || len(res.Workloads) != 0 {
			t.Errorf("%v => %s %q workloads=%d, want %s %q", tc.err, res.Status, res.Reason, len(res.Workloads), tc.status, tc.reason)
		}
	}
}

// When a list fails half-way, nothing of that section is sent: a prefix of a list must never look like the list.
func TestHalfFailedListSendsNoRecords(t *testing.T) {
	page := invJSON(t, map[string]any{"items": []any{invPod{NS: "a", Name: "p", Containers: []invCtr{{Name: "c", Image: "x:1"}}}.json()}})
	res := collectWorkloads{}.Collect(context.Background(), halfReader{page: page, err: &kubeError{Class: kubeTimeout}}, nsFilter{}, nil, invQuiet())
	if res.Status != invError || res.Reason != "timeout" || len(res.Workloads) != 0 {
		t.Fatalf("%+v", res)
	}
}

// halfReader delivers one good page and then fails.
type halfReader struct {
	page []byte
	err  error
}

func (h halfReader) ListPages(_ context.Context, _ string, _ url.Values, _ int, fn func([]byte) error) error {
	if err := fn(h.page); err != nil {
		return err
	}
	return h.err
}

// A collector returns sorted records however its internal maps happen to iterate (it used to be random).
func TestCollectorsReturnSortedRecords(t *testing.T) {
	var pods []any
	for _, ns := range []string{"z", "a", "m"} {
		for _, name := range []string{"y", "b", "q"} {
			pods = append(pods, invPod{NS: ns, Name: name, Containers: []invCtr{{Name: "z", Image: "x:1"}, {Name: "a", Image: "x:1"}}}.json())
		}
	}
	for i := 0; i < 20; i++ {
		res := collectWorkloads{}.Collect(context.Background(), newFakeKube().list(t, "/api/v1/pods", pods...), nsFilter{}, nil, invQuiet())
		var got []string
		for _, w := range res.Workloads {
			got = append(got, w.Namespace+"/"+w.Name+":"+w.Containers[0].Name)
		}
		if want := "a/b:a,a/q:a,a/y:a,m/b:a,m/q:a,m/y:a,z/b:a,z/q:a,z/y:a"; strings.Join(got, ",") != want {
			t.Fatalf("pass %d: %v", i, got)
		}
	}
}
