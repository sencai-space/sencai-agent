package ws

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/inventory"
)

// goldenInventoryPath is the canonical inventory-v2 example shared by
// sencai-agent, agent-gateway and sencai-backend (copied byte for byte).
const goldenInventoryPath = "../../testdata/inventory-v2.golden.json"

// goldenInventorySHA256 is the contract's pin; the integration step compares it
// across the three repositories.
const goldenInventorySHA256 = "e4e9d8e399d589544953019e970334b58b393045c4fd389107e3cec76fd7a131"

func readGolden(t *testing.T) ([]byte, map[string]any) {
	t.Helper()
	raw, err := os.ReadFile(goldenInventoryPath)
	if err != nil {
		t.Fatalf("read golden fixture: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("golden fixture is not JSON: %v", err)
	}
	return raw, m
}

// goldenScanResult is the scan result the fixture describes.
func goldenScanResult(t *testing.T) inventory.ScanResult {
	t.Helper()
	at, err := time.Parse(time.RFC3339, "2026-11-01T10:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	return inventory.ScanResult{
		FormatVersion: inventory.FormatVersion,
		CollectedAt:   at,
		Host: &inventory.HostFacts{
			OS:                     inventory.OSInfo{ID: "debian", VersionID: "13", VersionCodename: "trixie", PrettyName: "Debian GNU/Linux 13 (trixie)"},
			Arch:                   "amd64",
			KernelRelease:          "6.12.48+deb13-amd64",
			RebootRequired:         &yes,
			RebootRequiredPackages: []string{"linux-image-6.12.48+deb13-amd64"},
			K3sVersion:             "v1.36.5+k3s1",
			ContainerdVersion:      "2.3.4-k3s1.36",
		},
		Packages: []inventory.Package{
			{Name: "libssl3t64", Version: "3.5.1-1", Source: "dpkg", Arch: "amd64", SrcName: "openssl", SrcVersion: "3.5.1-1"},
			{Name: "libc6", Version: "2.41-12", Source: "dpkg", Arch: "amd64", SrcName: "glibc", SrcVersion: "2.41-12"},
			{Name: "bash", Version: "5.2.37-2", Source: "dpkg", Arch: "amd64", SrcName: "bash", SrcVersion: "5.2.37-2"},
		},
		Docker: &inventory.DockerInfo{
			Version: "29.9.1",
			Containers: []inventory.ContainerInfo{{
				Name:        "traefik",
				Image:       "traefik:v3.1",
				Digest:      "sha256:1111111111111111111111111111111111111111111111111111111111111111",
				ImageID:     "sha256:1111111111111111111111111111111111111111111111111111111111111111",
				RepoDigests: []string{"traefik@sha256:2222222222222222222222222222222222222222222222222222222222222222"},
				Status:      "Up 3 hours",
			}},
		},
		KubernetesVersion: "Kubernetes v1.36.5+k3s1",
	}
}

// shape renders keys and JSON value types of a decoded document, so a mismatch
// reads as "key X is a string, fixture says number" and not as a wall of values.
func shape(v any, path string, out map[string]string) {
	switch x := v.(type) {
	case map[string]any:
		out[path] = "object"
		for k, child := range x {
			shape(child, path+"."+k, out)
		}
	case []any:
		out[path] = "array"
		for i, child := range x {
			shape(child, fmt.Sprintf("%s[%d]", path, i), out)
		}
	case string:
		out[path] = "string"
	case float64:
		out[path] = "number"
	case bool:
		out[path] = "bool"
	case nil:
		out[path] = "null"
	}
}

func shapeLines(m map[string]any) []string {
	s := map[string]string{}
	shape(m, "$", s)
	lines := make([]string, 0, len(s))
	for k, v := range s {
		lines = append(lines, k+" "+v)
	}
	sort.Strings(lines)
	return lines
}

func TestGoldenFixtureIsTheContractOne(t *testing.T) {
	raw, _ := readGolden(t)
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != goldenInventorySHA256 {
		t.Fatalf("testdata/inventory-v2.golden.json sha256 = %s, want %s (the fixture is copied byte for byte, never edited)", got, goldenInventorySHA256)
	}
}

func TestInventoryResultMatchesGoldenFixture(t *testing.T) {
	_, golden := readGolden(t)

	frame, err := EncodeInventoryResult("agent-under-test", goldenScanResult(t))
	if err != nil {
		t.Fatalf("EncodeInventoryResult: %v", err)
	}
	if bytes.ContainsRune(frame, '\n') {
		t.Fatal("the frame must be a single line")
	}
	var got map[string]any
	if err := json.Unmarshal(frame, &got); err != nil {
		t.Fatalf("frame is not JSON: %v", err)
	}
	// The gateway strips type/agent_id and wraps the rest; the fixture is that
	// remainder plus "type", so the agent-only key is the one to drop.
	if got["agent_id"] != "agent-under-test" {
		t.Errorf("agent_id = %v", got["agent_id"])
	}
	delete(got, "agent_id")

	if gs, ws := shapeLines(got), shapeLines(golden); !reflect.DeepEqual(gs, ws) {
		t.Fatalf("keys/types differ from the fixture:\n got:  %s\n want: %s", strings.Join(gs, "\n       "), strings.Join(ws, "\n       "))
	}
	if !reflect.DeepEqual(got, golden) {
		t.Fatalf("values differ from the fixture:\n got:  %v\n want: %v", got, golden)
	}
}

// TestInventoryResultKeepsEveryV1Key pins that v2 is additive: the names and
// the shape of the keys a v1 consumer reads are unchanged.
func TestInventoryResultKeepsEveryV1Key(t *testing.T) {
	frame, err := EncodeInventoryResult("a", goldenScanResult(t))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(frame, &m)
	for _, k := range []string{"type", "agent_id", "collected_at", "packages", "eol_findings", "docker", "kubernetes_version"} {
		if _, ok := m[k]; !ok {
			t.Errorf("v1 key %q is gone", k)
		}
	}
	p := m["packages"].([]any)[0].(map[string]any)
	for _, k := range []string{"name", "version", "source"} {
		if _, ok := p[k].(string); !ok {
			t.Errorf("v1 package key %q is gone or not a string", k)
		}
	}
	if p["source"] != "dpkg" {
		t.Errorf("packages[].source = %v: it keeps meaning 'package manager'", p["source"])
	}
	c := m["docker"].(map[string]any)["containers"].([]any)[0].(map[string]any)
	if c["digest"] != c["image_id"] {
		t.Errorf("docker digest %v must stay equal to image_id %v", c["digest"], c["image_id"])
	}
}

func TestInventoryResultOptionalBlocksAreOmittedNotInvented(t *testing.T) {
	frame, err := EncodeInventoryResult("a", inventory.ScanResult{
		FormatVersion: 2,
		Host:          &inventory.HostFacts{}, // nothing could be read
	})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(frame, &m)
	if _, ok := m["docker"]; ok {
		t.Error("docker must be absent when Docker is not there")
	}
	if _, ok := m["kubernetes_version"]; ok {
		t.Error("kubernetes_version must be absent when there is no kubelet")
	}
	host := m["host"].(map[string]any)
	if _, ok := host["reboot_required"]; ok {
		t.Error("reboot_required must be omitted when the check could not be made")
	}
	for _, k := range []string{"packages", "eol_findings"} {
		if arr, ok := m[k].([]any); !ok || len(arr) != 0 {
			t.Errorf("%s = %#v, want an empty array", k, m[k])
		}
	}
	if arr, ok := host["reboot_required_packages"].([]any); !ok || len(arr) != 0 {
		t.Errorf("reboot_required_packages = %#v, want an empty array", host["reboot_required_packages"])
	}
	// A v1-style result (no format_version) stays recognisable as v1.
	frame, _ = EncodeInventoryResult("a", inventory.ScanResult{})
	m = nil
	_ = json.Unmarshal(frame, &m)
	if _, ok := m["format_version"]; ok {
		t.Error("format_version must be absent on a result that is not v2")
	}
}

func TestInventoryResultFitsTheGatewayLimit(t *testing.T) {
	long := strings.Repeat("x", inventory.MaxStringBytes)
	pkgs := make([]inventory.Package, inventory.MaxPackages)
	for i := range pkgs {
		pkgs[i] = inventory.Package{Name: long, Version: long, Source: "dpkg", Arch: long, SrcName: long, SrcVersion: long}
	}
	frame, err := EncodeInventoryResult("a", inventory.ScanResult{FormatVersion: 2, Packages: pkgs})
	if err != nil {
		t.Fatal(err)
	}
	if len(frame) > maxInventoryMessageBytes {
		t.Fatalf("frame is %d bytes, over the %d limit", len(frame), maxInventoryMessageBytes)
	}
	var m struct {
		Packages []inventory.Package `json:"packages"`
		Error    string              `json:"error"`
	}
	if err := json.Unmarshal(frame, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Packages) == 0 || len(m.Packages) >= inventory.MaxPackages {
		t.Errorf("kept %d packages, want some but fewer than %d", len(m.Packages), inventory.MaxPackages)
	}
	if !strings.Contains(m.Error, "truncated") {
		t.Errorf("error must name the truncation: %q", m.Error)
	}
	// Close to the limit, not a drastic cut.
	if len(frame) < maxInventoryMessageBytes*8/10 {
		t.Errorf("frame is only %d bytes: the cut was far deeper than needed", len(frame))
	}
}

func TestSendInventoryResultSendsTheGoldenMessage(t *testing.T) {
	_, golden := readGolden(t)
	c, readNext := newTestClient(t, []string{"inventory:scan"})

	c.SendInventoryResult(goldenScanResult(t))

	got := readNext(t)
	if got["agent_id"] != "test-agent-1" {
		t.Errorf("agent_id = %v", got["agent_id"])
	}
	delete(got, "agent_id")
	if !reflect.DeepEqual(got, golden) {
		t.Fatalf("the frame written to the socket differs from the fixture:\n got:  %v\n want: %v", got, golden)
	}
}
