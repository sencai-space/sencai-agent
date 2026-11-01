package k8s

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func invBigWorkloads(n, containersEach int) []wireWorkload {
	var out []wireWorkload
	for i := 0; i < n; i++ {
		var cs []wireContainer
		for j := 0; j < containersEach; j++ {
			c := invContainer("c"+strconv.Itoa(j), "registry.example.test/team/some-service-"+strconv.Itoa(i)+":1.2.3")
			c.ImageID = "registry.example.test/team/some-service-" + strconv.Itoa(i) + "@" + invDigest('a')
			c.Digest, c.DigestKind, c.Platform = invDigest('a'), digestRepo, "linux/amd64"
			cs = append(cs, c)
		}
		out = append(out, invWorkload("ns-"+strconv.Itoa(i%7), "w"+strings.Repeat("0", 5-len(strconv.Itoa(i)))+strconv.Itoa(i), cs...))
	}
	return out
}

func TestChunkerRespectsBudgetAndNeverSplitsAWorkload(t *testing.T) {
	res := map[string]*sectionResult{
		secNodes:      {Status: invOK, Nodes: []wireNode{{Name: "n1"}, {Name: "n2"}}},
		secNamespaces: {Status: invOK, Namespaces: []wireNamespace{{Name: "default"}}},
		secWorkloads:  {Status: invOK, Workloads: invBigWorkloads(300, 4)},
	}
	snap, err := buildSnapshot(res)
	if err != nil {
		t.Fatal(err)
	}
	const budget = 20 * 1024
	chunks, err := buildChunks("0f8e7d6c5b4a39281706f5e4d3c2b1a0", snap, budget)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) < 5 {
		t.Fatalf("only %d chunks: the test would not exercise the split", len(chunks))
	}
	var gotWorkloads []wireWorkload
	var gotNodes []wireNode
	for i, body := range chunks {
		if len(body) > budget {
			t.Errorf("chunk %d is %d bytes, budget %d", i, len(body), budget)
		}
		var c wireChunk
		if err := json.Unmarshal(body, &c); err != nil {
			t.Fatalf("chunk %d is not valid JSON: %v", i, err)
		}
		if c.Index != i || c.Phase != "chunk" || c.Protocol != 1 || c.SnapshotID != "0f8e7d6c5b4a39281706f5e4d3c2b1a0" {
			t.Errorf("chunk %d header: %+v", i, c)
		}
		gotWorkloads = append(gotWorkloads, c.Workloads...)
		gotNodes = append(gotNodes, c.Nodes...)
		// A chunk is exactly what marshalling the typed struct gives: the hand-assembled bytes cannot drift.
		if re := invMust(t, c); re != string(body) {
			t.Errorf("chunk %d is not canonical JSON\n got %.200s\nwant %.200s", i, body, re)
		}
	}
	// Every workload arrived whole (all its containers), in sorted order, none twice, none lost.
	if len(gotWorkloads) != 300 {
		t.Fatalf("%d workloads across the chunks, want 300", len(gotWorkloads))
	}
	if !reflect.DeepEqual(gotWorkloads, snap.Results[secWorkloads].Workloads) {
		t.Error("the chunks do not reassemble into the section")
	}
	for _, w := range gotWorkloads {
		if len(w.Containers) != 4 {
			t.Fatalf("workload %s arrived with %d containers: a record was split", w.Name, len(w.Containers))
		}
	}
	if len(gotNodes) != 2 {
		t.Errorf("nodes lost: %d", len(gotNodes))
	}
}

func TestChunkerEdgeCases(t *testing.T) {
	// Nothing to send: no chunks at all (a begin with chunks=0 is legal).
	empty, _ := buildSnapshot(map[string]*sectionResult{secNodes: {Status: invForbidden, Reason: "forbidden:nodes"}})
	if chunks, err := buildChunks("id", empty, chunkBudgetBytes); err != nil || len(chunks) != 0 {
		t.Fatalf("%d chunks, %v", len(chunks), err)
	}
	// A section spanning several chunks keeps its key in each.
	res := map[string]*sectionResult{secNodes: {Status: invOK}}
	for i := 0; i < 50; i++ {
		res[secNodes].Nodes = append(res[secNodes].Nodes, wireNode{Name: "node-" + strconv.Itoa(1000+i), OSImage: strings.Repeat("o", 100)})
	}
	snap, _ := buildSnapshot(res)
	chunks, err := buildChunks("id", snap, 2000)
	if err != nil || len(chunks) < 3 {
		t.Fatalf("%d chunks, %v", len(chunks), err)
	}
	for _, c := range chunks {
		if !strings.Contains(string(c), `"nodes":[`) || len(c) > 2000 {
			t.Errorf("chunk %.80s", c)
		}
	}
	// A single record that cannot fit is an error, never a split or a silent drop.
	if _, err := buildChunks("id", snap, 100); err == nil {
		t.Error("a record bigger than the budget must be an error")
	}
	// More than 200 chunks aborts the cycle.
	many := map[string]*sectionResult{secNodes: {Status: invOK}}
	for i := 0; i < 300; i++ {
		many[secNodes].Nodes = append(many[secNodes].Nodes, wireNode{Name: "node-" + strconv.Itoa(1000+i), OSImage: strings.Repeat("o", 100)})
	}
	manySnap, _ := buildSnapshot(many)
	if _, err := buildChunks("id", manySnap, 340); err != errTooManyChunks {
		t.Errorf("expected errTooManyChunks for one record per chunk x 300, got %v", err)
	}
}

// The limits make the worst legal records fit the budget with room to spare, so buildChunks' single-record error
// cannot happen in production: this is the arithmetic, checked on maximal records.
func TestWorstCaseRecordsFitTheChunkBudget(t *testing.T) {
	var cs []wireContainer
	for j := 0; j < limitContainersPerWorkload; j++ {
		c := invContainer(strings.Repeat("c", limContainerName), strings.Repeat("i", limImage))
		c.ImageID, c.Digest, c.DigestKind, c.Platform = strings.Repeat("d", limImageID), invDigest('a'), digestRepo, strings.Repeat("p", limPlatform)
		for k := 0; k < limitCapabilitiesAdd; k++ {
			c.CapabilitiesAdd = append(c.CapabilitiesAdd, strings.Repeat("A", 32))
		}
		cs = append(cs, c)
	}
	w := wireWorkload{Namespace: strings.Repeat("n", limNamespace), Kind: strings.Repeat("K", limKind), Name: strings.Repeat("w", limName), ServiceAccount: strings.Repeat("s", limName), Containers: cs}
	if why := w.invalidReason(); why != "" {
		t.Fatalf("the maximal workload is rejected by its own limits: %s", why)
	}
	ing := wireIngress{Namespace: "n", Name: "i", Hosts: []string{}, TLS: []wireIngressTLS{}}
	for i := 0; i < limitIngressHosts; i++ {
		ing.Hosts = append(ing.Hosts, strings.Repeat("h", limName))
	}
	for i := 0; i < limitIngressTLS; i++ {
		ing.TLS = append(ing.TLS, wireIngressTLS{Hosts: ing.Hosts, SecretName: strings.Repeat("s", limName)})
	}
	if why := ing.invalidReason(); why != "" {
		t.Fatalf("the maximal ingress is rejected by its own limits: %s", why)
	}
	for name, rec := range map[string]any{"workload": w, "ingress": ing} {
		if n := len(invMust(t, rec)); n > chunkBudgetBytes/2 {
			t.Errorf("a maximal %s record is %d bytes, more than half the %d byte chunk budget", name, n, chunkBudgetBytes)
		}
	}
}
