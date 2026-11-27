package k8s

// Tests of the wire contract: the shared golden fixture (testdata/cluster-inventory-v1.golden.json, byte-identical to
// the one sencai-backend tests against), the content hash, the field-name golden and the limits.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"math/rand"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

var updateWireGolden = flag.Bool("update-wire-golden", false, "rewrite testdata/inventory-wire-fields.golden.txt")

// The two shared fixtures are pinned by hash: the integration step compares these values with the other repos'.
const (
	goldenSHA256  = "0fed678027fa906c5098f1cfb6e97c0551bc0167c6985d3b88048a260f1ccb9f"
	vectorsSHA256 = "0f9f7ac801815adcee6bed744ed64370b521e3f064b1ec93a9e88180616ffd13"
)

type invGolden struct {
	Begin  json.RawMessage   `json:"begin"`
	Chunks []json.RawMessage `json:"chunks"`
	Commit json.RawMessage   `json:"commit"`
}

func invLoadGolden(t *testing.T) (invGolden, []byte) {
	t.Helper()
	raw, err := os.ReadFile("testdata/cluster-inventory-v1.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var g invGolden
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	return g, raw
}

func invCompact(t *testing.T, raw []byte) string {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func invMust(t *testing.T, v any) string {
	t.Helper()
	b, err := marshalCompact(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestGoldenFixturesArePinned(t *testing.T) {
	for file, want := range map[string]string{
		"testdata/cluster-inventory-v1.golden.json": goldenSHA256,
		"testdata/image-ref-vectors.json":           vectorsSHA256,
	} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Errorf("%s sha256 = %s, want %s: the shared fixture must stay byte-identical across repos", file, got, want)
		}
	}
}

// golden -> wire structs -> compact JSON must equal the compacted golden, per record and per request: that proves
// member order and omitempty.
func TestWireGoldenRoundTrip(t *testing.T) {
	g, _ := invLoadGolden(t)

	var begin wireBegin
	if err := json.Unmarshal(g.Begin, &begin); err != nil {
		t.Fatal(err)
	}
	if got, want := invMust(t, begin), invCompact(t, g.Begin); got != want {
		t.Errorf("begin\n got %s\nwant %s", got, want)
	}

	for i, raw := range g.Chunks {
		var chunk wireChunk
		if err := json.Unmarshal(raw, &chunk); err != nil {
			t.Fatal(err)
		}
		if got, want := invMust(t, chunk), invCompact(t, raw); got != want {
			t.Errorf("chunk %d\n got %s\nwant %s", i, got, want)
		}
		// Per record, so a failure names the record.
		var generic map[string]json.RawMessage
		_ = json.Unmarshal(raw, &generic)
		checkRecords := func(section string, recs any) {
			var rawRecs []json.RawMessage
			if r, ok := generic[section]; ok {
				_ = json.Unmarshal(r, &rawRecs)
			}
			v := reflect.ValueOf(recs)
			if v.Len() != len(rawRecs) {
				t.Errorf("chunk %d %s: %d records decoded, %d in the fixture", i, section, v.Len(), len(rawRecs))
				return
			}
			for j := range rawRecs {
				if got, want := invMust(t, v.Index(j).Interface()), invCompact(t, rawRecs[j]); got != want {
					t.Errorf("chunk %d %s[%d]\n got %s\nwant %s", i, section, j, got, want)
				}
			}
		}
		checkRecords("nodes", chunk.Nodes)
		checkRecords("namespaces", chunk.Namespaces)
		checkRecords("networkPolicies", chunk.NetworkPolicies)
		checkRecords("workloads", chunk.Workloads)
		checkRecords("ingresses", chunk.Ingresses)
		checkRecords("rbac", chunk.RBAC)
		checkRecords("argo", chunk.Argo)
	}

	var commit wireCommit
	if err := json.Unmarshal(g.Commit, &commit); err != nil {
		t.Fatal(err)
	}
	if got, want := invMust(t, commit), invCompact(t, g.Commit); got != want {
		t.Errorf("commit\n got %s\nwant %s", got, want)
	}
}

// invGoldenResults rebuilds the section results from the golden: every record of every chunk, statuses from begin.
func invGoldenResults(t *testing.T) (map[string]*sectionResult, wireBegin) {
	t.Helper()
	g, _ := invLoadGolden(t)
	var begin wireBegin
	if err := json.Unmarshal(g.Begin, &begin); err != nil {
		t.Fatal(err)
	}
	res := map[string]*sectionResult{}
	for _, name := range inventorySectionOrder {
		st := begin.Sections.set(name)
		res[name] = &sectionResult{Status: st.Status, Reason: st.Reason}
	}
	for _, raw := range g.Chunks {
		var c wireChunk
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		res[secNodes].Nodes = append(res[secNodes].Nodes, c.Nodes...)
		res[secNamespaces].Namespaces = append(res[secNamespaces].Namespaces, c.Namespaces...)
		res[secNetworkPolicies].NetworkPolicies = append(res[secNetworkPolicies].NetworkPolicies, c.NetworkPolicies...)
		res[secWorkloads].Workloads = append(res[secWorkloads].Workloads, c.Workloads...)
		res[secIngresses].Ingresses = append(res[secIngresses].Ingresses, c.Ingresses...)
		res[secRBAC].RBAC = append(res[secRBAC].RBAC, c.RBAC...)
		res[secArgo].Argo = append(res[secArgo].Argo, c.Argo...)
	}
	return res, begin
}

func TestContentHashMatchesGolden(t *testing.T) {
	res, begin := invGoldenResults(t)
	got, err := computeContentHash(res)
	if err != nil {
		t.Fatal(err)
	}
	if got != begin.ContentHash {
		t.Fatalf("contentHash = %s, golden says %s", got, begin.ContentHash)
	}
}

// The same hash must come out of the full pipeline (limits, sort, normalisation), not only out of the raw records.
func TestContentHashSurvivesTheSnapshotPipeline(t *testing.T) {
	res, begin := invGoldenResults(t)
	snap, err := buildSnapshot(res)
	if err != nil {
		t.Fatal(err)
	}
	got, err := computeContentHash(snap.Results)
	if err != nil {
		t.Fatal(err)
	}
	if got != begin.ContentHash {
		t.Fatalf("contentHash after buildSnapshot = %s, golden says %s", got, begin.ContentHash)
	}
	for name, r := range snap.Results {
		if r.Status != invOK {
			t.Errorf("section %s became %s (%s): the golden is within every limit", name, r.Status, r.Reason)
		}
	}
}

func TestContentHashIgnoresPodCounts(t *testing.T) {
	res, _ := invGoldenResults(t)
	before, _ := computeContentHash(res)
	for i := range res[secWorkloads].Workloads {
		w := &res[secWorkloads].Workloads[i]
		w.Pods += 7
		for j := range w.Containers {
			w.Containers[j].Pods += 3
		}
	}
	after, _ := computeContentHash(res)
	if before != after {
		t.Fatal("pod counts changed the content hash: a replica count flapping would turn an unchanged cluster into a full upload")
	}
	// ...but a real change does change it.
	res[secWorkloads].Workloads[0].Containers[0].Image += "x"
	changed, _ := computeContentHash(res)
	if changed == before {
		t.Fatal("an image change did not change the content hash")
	}
}

func TestContentHashStableUnderInputOrder(t *testing.T) {
	res, begin := invGoldenResults(t)
	rng := rand.New(rand.NewSource(1))
	shuffle := func(n int, swap func(i, j int)) { rng.Shuffle(n, swap) }
	shuffle(len(res[secNodes].Nodes), func(i, j int) { n := res[secNodes].Nodes; n[i], n[j] = n[j], n[i] })
	shuffle(len(res[secNamespaces].Namespaces), func(i, j int) { n := res[secNamespaces].Namespaces; n[i], n[j] = n[j], n[i] })
	shuffle(len(res[secNetworkPolicies].NetworkPolicies), func(i, j int) { n := res[secNetworkPolicies].NetworkPolicies; n[i], n[j] = n[j], n[i] })
	shuffle(len(res[secWorkloads].Workloads), func(i, j int) { n := res[secWorkloads].Workloads; n[i], n[j] = n[j], n[i] })
	for k := range res[secWorkloads].Workloads {
		cs := res[secWorkloads].Workloads[k].Containers
		shuffle(len(cs), func(i, j int) { cs[i], cs[j] = cs[j], cs[i] })
	}
	shuffle(len(res[secRBAC].RBAC), func(i, j int) { n := res[secRBAC].RBAC; n[i], n[j] = n[j], n[i] })
	for k := range res[secRBAC].RBAC {
		s := res[secRBAC].RBAC[k].Subjects
		shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
	}
	for k := range res[secIngresses].Ingresses {
		h := res[secIngresses].Ingresses[k].Hosts
		shuffle(len(h), func(i, j int) { h[i], h[j] = h[j], h[i] })
	}
	snap, err := buildSnapshot(res)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := computeContentHash(snap.Results)
	if got != begin.ContentHash {
		t.Fatalf("shuffled input hashed to %s, golden says %s: ordering is not canonical", got, begin.ContentHash)
	}
}

// buildBegin must reproduce the golden begin member for member (it is the request the backend test ingests).
func TestBuildBeginMatchesGolden(t *testing.T) {
	res, goldenBegin := invGoldenResults(t)
	snap, err := buildSnapshot(res)
	if err != nil {
		t.Fatal(err)
	}
	filter, err := parseNsFilter("", "private-data")
	if err != nil {
		t.Fatal(err)
	}
	body, err := buildBegin(goldenBegin.SnapshotID, goldenBegin.CollectedAt, goldenBegin.Cluster.UID, goldenBegin.Cluster.KubernetesVersion,
		goldenBegin.Agent.Version, filter, snap, goldenBegin.Chunks, goldenBegin.ContentHash)
	if err != nil {
		t.Fatal(err)
	}
	g, _ := invLoadGolden(t)
	if got, want := string(body), invCompact(t, g.Begin); got != want {
		t.Fatalf("begin\n got %s\nwant %s", got, want)
	}
}

func TestHashViewMatchesWireTypes(t *testing.T) {
	fields := func(typ reflect.Type) []string {
		var out []string
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			tag := f.Tag.Get("json")
			if tag == "pods" {
				continue
			}
			out = append(out, f.Name+" "+tag+" "+f.Type.String())
		}
		return out
	}
	w, h := fields(reflect.TypeOf(wireWorkload{})), fields(reflect.TypeOf(hashWorkload{}))
	// The nested element type differs by name only.
	for i := range w {
		w[i] = strings.ReplaceAll(w[i], "wireContainer", "hashContainer")
	}
	if !reflect.DeepEqual(w, h) {
		t.Errorf("hashWorkload drifted from wireWorkload minus pods:\n wire %v\n hash %v", w, h)
	}
	cw, ch := fields(reflect.TypeOf(wireContainer{})), fields(reflect.TypeOf(hashContainer{}))
	if !reflect.DeepEqual(cw, ch) {
		t.Errorf("hashContainer drifted from wireContainer minus pods:\n wire %v\n hash %v", cw, ch)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Field-name golden
// ---------------------------------------------------------------------------------------------------------------------

// wireTypesForGolden is every wire type; the test below proves the list is complete by parsing the source.
var wireTypesForGolden = map[string]reflect.Type{
	"wireBegin": reflect.TypeOf(wireBegin{}), "wireCluster": reflect.TypeOf(wireCluster{}), "wireAgent": reflect.TypeOf(wireAgent{}),
	"wireNamespaceFilter": reflect.TypeOf(wireNamespaceFilter{}), "wireSections": reflect.TypeOf(wireSections{}),
	"wireSectionState": reflect.TypeOf(wireSectionState{}), "wireChunk": reflect.TypeOf(wireChunk{}), "wireCommit": reflect.TypeOf(wireCommit{}),
	"wireNode": reflect.TypeOf(wireNode{}), "wireNamespace": reflect.TypeOf(wireNamespace{}), "wireNetworkPolicy": reflect.TypeOf(wireNetworkPolicy{}),
	"wireWorkload": reflect.TypeOf(wireWorkload{}), "wireContainer": reflect.TypeOf(wireContainer{}), "wireIngress": reflect.TypeOf(wireIngress{}),
	"wireIngressTLS": reflect.TypeOf(wireIngressTLS{}), "wireRBAC": reflect.TypeOf(wireRBAC{}), "wireSubject": reflect.TypeOf(wireSubject{}),
	"wireArgo": reflect.TypeOf(wireArgo{}),
}

func invWireFieldsText() string {
	names := make([]string, 0, len(wireTypesForGolden))
	for n := range wireTypesForGolden {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		typ := wireTypesForGolden[n]
		members := make([]string, 0, typ.NumField())
		for i := 0; i < typ.NumField(); i++ {
			members = append(members, typ.Field(i).Tag.Get("json"))
		}
		b.WriteString(n + ": " + strings.Join(members, " ") + "\n")
	}
	return b.String()
}

func TestWireFieldNamesGolden(t *testing.T) {
	got := invWireFieldsText()
	const path = "testdata/inventory-wire-fields.golden.txt"
	if *updateWireGolden {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("the JSON members of the wire types changed. Review the diff (this is the contract with sencai-backend), then regenerate with -update-wire-golden.\n got:\n%s\nwant:\n%s", got, want)
	}
}

// Every struct called wire* in inventory_wire.go must be covered by the golden, so adding a type cannot skip the review.
func TestWireTypesAreAllInTheGolden(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "inventory_wire.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		for _, spec := range gd.Specs {
			ts := spec.(*ast.TypeSpec)
			if _, isStruct := ts.Type.(*ast.StructType); isStruct && strings.HasPrefix(ts.Name.Name, "wire") {
				if _, ok := wireTypesForGolden[ts.Name.Name]; !ok {
					t.Errorf("%s is a wire type but is missing from wireTypesForGolden / the field-name golden", ts.Name.Name)
				}
			}
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------------------------------------------------

func invDigest(c byte) string { return "sha256:" + strings.Repeat(string(c), 64) }

func invWorkload(ns, name string, containers ...wireContainer) wireWorkload {
	return wireWorkload{Namespace: ns, Kind: "Deployment", Name: name, Pods: 1, ServiceAccount: "default", Containers: containers}
}

func invContainer(name, image string) wireContainer {
	return wireContainer{Name: name, Image: image, PullPolicy: "IfNotPresent", DigestKind: digestNone, Pods: 1}
}

func TestApplyLimitsOmitsInvalidRecordsAndMarksPartial(t *testing.T) {
	long := strings.Repeat("a", limImage+1)
	r := &sectionResult{Status: invOK, Workloads: []wireWorkload{
		invWorkload("ns", "ok", invContainer("c", "nginx:1")),
		invWorkload("ns", "long-image", invContainer("c", long)),
		invWorkload("ns", "control\x01char", invContainer("c", "nginx:1")),
	}}
	r.applyLimits(secWorkloads)
	if r.Status != invPartial || !strings.Contains(r.Reason, reasonRecordTooLong) {
		t.Fatalf("status=%s reason=%q, want partial with %s", r.Status, r.Reason, reasonRecordTooLong)
	}
	if len(r.Workloads) != 1 || r.Workloads[0].Name != "ok" {
		t.Fatalf("workloads = %+v, want only the valid one", r.Workloads)
	}
	if r.Records != 1 || r.Containers != 1 {
		t.Errorf("Records=%d Containers=%d, want 1/1", r.Records, r.Containers)
	}
	// The identifier is omitted, never shortened.
	for _, w := range r.Workloads {
		if len(w.Containers[0].Image) > limImage {
			t.Error("an over-long image was kept")
		}
	}
}

func TestApplyLimitsTooManyContainersOmitsTheWorkload(t *testing.T) {
	var cs []wireContainer
	for i := 0; i <= limitContainersPerWorkload; i++ {
		cs = append(cs, invContainer("c"+string(rune('a'+i%26))+string(rune('a'+i/26)), "nginx:1"))
	}
	r := &sectionResult{Status: invOK, Workloads: []wireWorkload{invWorkload("ns", "big", cs...), invWorkload("ns", "fine", invContainer("c", "x:1"))}}
	r.applyLimits(secWorkloads)
	if r.Status != invPartial || r.Reason != reasonTooManyContainer || len(r.Workloads) != 1 {
		t.Fatalf("status=%s reason=%q workloads=%d", r.Status, r.Reason, len(r.Workloads))
	}
}

func TestTruncationIsPartial(t *testing.T) {
	r := &sectionResult{Status: invOK}
	for i := 0; i < limitNodes+5; i++ {
		r.Nodes = append(r.Nodes, wireNode{Name: "n" + strings.Repeat("0", 5-len(strconv.Itoa(i))) + strconv.Itoa(i)})
	}
	r.applyLimits(secNodes)
	if r.Status != invPartial || !strings.Contains(r.Reason, reasonTruncated) {
		t.Fatalf("status=%s reason=%q, want partial truncated", r.Status, r.Reason)
	}
	if len(r.Nodes) != limitNodes || r.Records != limitNodes {
		t.Fatalf("kept %d records (Records=%d), want %d", len(r.Nodes), r.Records, limitNodes)
	}
	// The deterministic prefix is kept, not an arbitrary slice.
	if r.Nodes[0].Name != "n00000" || r.Nodes[limitNodes-1].Name != "n00999" {
		t.Errorf("not the sorted prefix: first=%s last=%s", r.Nodes[0].Name, r.Nodes[limitNodes-1].Name)
	}
}

func TestContainersInTheWholeSnapshotAreCapped(t *testing.T) {
	r := &sectionResult{Status: invOK}
	// 50 000 containers fit; one workload more does not.
	for i := 0; i < limitContainersTotal/limitContainersPerWorkload+1; i++ {
		var cs []wireContainer
		for j := 0; j < limitContainersPerWorkload; j++ {
			cs = append(cs, invContainer("c"+strconv.Itoa(j), "img:1"))
		}
		r.Workloads = append(r.Workloads, invWorkload("ns", "w"+strings.Repeat("0", 6-len(strconv.Itoa(i)))+strconv.Itoa(i), cs...))
	}
	r.applyLimits(secWorkloads)
	if r.Status != invPartial || r.Containers > limitContainersTotal {
		t.Fatalf("status=%s containers=%d", r.Status, r.Containers)
	}
}

func TestForbiddenSectionSendsNoRecords(t *testing.T) {
	r := &sectionResult{Status: invForbidden, Reason: "forbidden:pods", Workloads: []wireWorkload{invWorkload("ns", "leaked", invContainer("c", "x:1"))}, Records: 1}
	r.applyLimits(secWorkloads)
	if len(r.Workloads) != 0 || r.Records != 0 || r.Containers != 0 {
		t.Fatalf("a forbidden section kept records: %+v", r)
	}
	snap, err := buildSnapshot(map[string]*sectionResult{secWorkloads: r})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Encoded[secWorkloads]) != 0 {
		t.Fatal("encoded records of a forbidden section")
	}
	body, err := buildBegin("0f8e7d6c5b4a39281706f5e4d3c2b1a0", "2026-11-01T10:00:00Z", "", "", "t", nsFilter{}, snap, 0, "h")
	if err != nil {
		t.Fatal(err)
	}
	var b wireBegin
	if err := json.Unmarshal(body, &b); err != nil {
		t.Fatal(err)
	}
	if b.Sections.Workloads.Status != invForbidden || b.Sections.Workloads.Records != 0 || b.Sections.Workloads.Reason != "forbidden:pods" {
		t.Errorf("begin says %+v", b.Sections.Workloads)
	}
	if b.Sections.Workloads.Containers == nil || *b.Sections.Workloads.Containers != 0 {
		t.Error("the workloads section must declare containers=0 explicitly")
	}
	if b.Sections.Nodes.Containers != nil {
		t.Error("only workloads carries containers")
	}
	// All seven names are always present, the missing ones as disabled.
	if b.Sections.Nodes.Status != invDisabled || b.Sections.Argo.Status != invDisabled {
		t.Errorf("missing sections must read as disabled: %+v", b.Sections)
	}
}

func TestSnapshotMemoryBudgetCutsTheLargestSection(t *testing.T) {
	old := snapshotBudgetBytes
	defer func() { snapshotBudgetBytes = old }()
	r := &sectionResult{Status: invOK}
	for i := 0; i < 200; i++ {
		r.Nodes = append(r.Nodes, wireNode{Name: "node-" + strconv.Itoa(1000+i), OSImage: strings.Repeat("o", 200)})
	}
	small := &sectionResult{Status: invOK, Namespaces: []wireNamespace{{Name: "default"}}}
	snapshotBudgetBytes = 10 * 1024
	snap, err := buildSnapshot(map[string]*sectionResult{secNodes: r, secNamespaces: small})
	if err != nil {
		t.Fatal(err)
	}
	if snap.Bytes > 10*1024 {
		t.Fatalf("snapshot is %d bytes, budget 10240", snap.Bytes)
	}
	if snap.Results[secNodes].Status != invPartial || !strings.Contains(snap.Results[secNodes].Reason, reasonTruncated) {
		t.Errorf("the largest section must become partial/truncated: %s %q", snap.Results[secNodes].Status, snap.Results[secNodes].Reason)
	}
	if snap.Results[secNamespaces].Status != invOK {
		t.Error("a small section must be left alone")
	}
	if snap.Results[secNodes].Records != len(snap.Encoded[secNodes]) || snap.Results[secNodes].Records == 0 {
		t.Errorf("records %d vs encoded %d", snap.Results[secNodes].Records, len(snap.Encoded[secNodes]))
	}
}
