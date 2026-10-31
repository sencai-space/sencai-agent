package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/config"
	"github.com/sencai/sencai-agent/internal/inventory"
)

func runInventoryWith(t *testing.T, res inventory.ScanResult, loaded *config.Config) (string, error) {
	t.Helper()
	prevCollect, prevCfg := collectInventory, cfg
	t.Cleanup(func() { collectInventory, cfg = prevCollect, prevCfg })
	collectInventory = func(context.Context, string) inventory.ScanResult { return res }
	cfg = loaded

	var out bytes.Buffer
	inventoryCmd.SetOut(&out)
	t.Cleanup(func() { inventoryCmd.SetOut(nil) })
	err := runInventory(inventoryCmd, nil)
	return out.String(), err
}

func TestInventoryCommandPrintsOneLineMessageWithoutEnrolment(t *testing.T) {
	res := inventory.ScanResult{
		FormatVersion: inventory.FormatVersion,
		CollectedAt:   time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC),
		Host:          &inventory.HostFacts{OS: inventory.OSInfo{ID: "debian", VersionID: "13"}},
		Packages: []inventory.Package{
			{Name: "libssl3t64", Version: "3.5.1-1", Source: "dpkg", Arch: "amd64", SrcName: "openssl", SrcVersion: "3.5.1-1"},
		},
	}
	out, err := runInventoryWith(t, res, nil) // cfg == nil: not enrolled
	if err != nil {
		t.Fatalf("runInventory: %v", err)
	}
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("want exactly one line, got %q", out)
	}
	var msg map[string]any
	if err := json.Unmarshal([]byte(out), &msg); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, out)
	}
	if msg["type"] != "inventory_result" || msg["format_version"] != float64(2) || msg["agent_id"] != "" {
		t.Fatalf("unexpected message header: type=%v format_version=%v agent_id=%v", msg["type"], msg["format_version"], msg["agent_id"])
	}
	pkgs, _ := msg["packages"].([]any)
	if len(pkgs) != 1 || pkgs[0].(map[string]any)["src_name"] != "openssl" {
		t.Fatalf("packages = %v", msg["packages"])
	}
}

func TestInventoryCommandUsesEnrolledAgentID(t *testing.T) {
	res := inventory.ScanResult{Packages: []inventory.Package{{Name: "a", Version: "1", Source: "dpkg"}}}
	out, err := runInventoryWith(t, res, &config.Config{AgentID: "agent-7"})
	if err != nil {
		t.Fatalf("runInventory: %v", err)
	}
	if !strings.Contains(out, `"agent_id":"agent-7"`) {
		t.Fatalf("agent_id of the enrolled agent missing: %s", out)
	}
}

func TestInventoryCommandFailsWithoutPackageManagerButStillPrints(t *testing.T) {
	res := inventory.ScanResult{FormatVersion: inventory.FormatVersion, Error: "no package manager found (dpkg/rpm)"}
	out, err := runInventoryWith(t, res, nil)
	if err == nil || !strings.Contains(err.Error(), "no package manager") {
		t.Fatalf("want a 'no package manager' error, got %v", err)
	}
	if !strings.Contains(out, `"type":"inventory_result"`) || !strings.Contains(out, `"packages":[]`) {
		t.Fatalf("the message must still be printed, with an empty array: %s", out)
	}
}
