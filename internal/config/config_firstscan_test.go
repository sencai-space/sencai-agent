package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFirstScanDelaysAreReadFromTheConfigFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	yaml := "gateway_url: https://gw\nagent_id: a1\nfirst_scan_inventory_seconds: 30\nfirst_scan_patches_seconds: 90\nfirst_scan_cis_seconds: 150\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil || c == nil {
		t.Fatalf("load: %v %v", c, err)
	}
	if c.FirstScanInventorySeconds != 30 || c.FirstScanPatchesSeconds != 90 || c.FirstScanCISSeconds != 150 {
		t.Fatalf("got %d/%d/%d, want 30/90/150", c.FirstScanInventorySeconds, c.FirstScanPatchesSeconds, c.FirstScanCISSeconds)
	}
}

// A config written by an agent that never set the delays must not grow the keys: an
// enrolled host's config.yaml stays as it was (0 = the built-in defaults).
func TestUnsetFirstScanDelaysAreNotWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := Save(path, &Config{GatewayURL: "https://gw", AgentID: "a1"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "first_scan") {
		t.Fatalf("unset delays were written:\n%s", raw)
	}
	c, err := Load(path)
	if err != nil || c.FirstScanInventorySeconds != 0 {
		t.Fatalf("reload: %+v %v", c, err)
	}
}
