package k8s

import (
	"strings"
	"testing"
	"time"
)

func invEnv(kv map[string]string) inventoryEnv {
	return func(k string) (string, bool) { v, ok := kv[k]; return v, ok }
}

func TestParseInventoryConfigDefaults(t *testing.T) {
	c := parseInventoryConfig(invEnv(nil))
	if c.Enabled || c.ConfigError != "" {
		t.Fatalf("unset must mean off with no error: %+v", c)
	}
	if c.Interval != 900*time.Second || c.DryRun != "off" {
		t.Errorf("defaults: interval %s dryRun %s", c.Interval, c.DryRun)
	}
	if strings.Join(c.Sections, ",") != "nodes,namespaces,networkPolicies,workloads,ingresses" {
		t.Errorf("default sections %v", c.Sections)
	}
	if c.Filter.Mode() != "all" || !c.Filter.Allowed("anything") {
		t.Errorf("default filter %+v", c.Filter)
	}
}

func TestParseInventoryConfigValid(t *testing.T) {
	c := parseInventoryConfig(invEnv(map[string]string{
		"SENCAI_INVENTORY_ENABLED":          "true",
		"SENCAI_INVENTORY_INTERVAL":         "60",
		"SENCAI_INVENTORY_SECTIONS":         "rbac, workloads,nodes,workloads",
		"SENCAI_INVENTORY_NAMESPACES_ALLOW": "app,kube-*",
		"SENCAI_INVENTORY_NAMESPACES_DENY":  "kube-system, ",
		"SENCAI_INVENTORY_DRY_RUN":          "print",
	}))
	if !c.Enabled || c.ConfigError != "" {
		t.Fatalf("%+v", c)
	}
	if c.Interval != time.Minute || c.DryRun != "print" {
		t.Errorf("interval %s dryRun %s", c.Interval, c.DryRun)
	}
	if got := strings.Join(c.Sections, ","); got != "nodes,workloads,rbac" {
		t.Errorf("sections must be canonical order and de-duplicated: %s", got)
	}
	if c.Filter.Mode() != "allowDeny" {
		t.Errorf("mode %s", c.Filter.Mode())
	}
}

func TestParseInventoryConfigErrorsSwitchTheFeatureOffAndAreReported(t *testing.T) {
	long := make([]string, 51)
	for i := range long {
		long[i] = "ns" + strings.Repeat("a", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	cases := map[string]map[string]string{
		"bool":           {"SENCAI_INVENTORY_ENABLED": "yes please"},
		"interval low":   {"SENCAI_INVENTORY_ENABLED": "true", "SENCAI_INVENTORY_INTERVAL": "59"},
		"interval high":  {"SENCAI_INVENTORY_ENABLED": "true", "SENCAI_INVENTORY_INTERVAL": "86401"},
		"interval text":  {"SENCAI_INVENTORY_ENABLED": "true", "SENCAI_INVENTORY_INTERVAL": "15m"},
		"section":        {"SENCAI_INVENTORY_ENABLED": "true", "SENCAI_INVENTORY_SECTIONS": "nodes,pods"},
		"empty sections": {"SENCAI_INVENTORY_ENABLED": "true", "SENCAI_INVENTORY_SECTIONS": " , "},
		"dry run":        {"SENCAI_INVENTORY_ENABLED": "true", "SENCAI_INVENTORY_DRY_RUN": "verbose"},
		"ns uppercase":   {"SENCAI_INVENTORY_ENABLED": "true", "SENCAI_INVENTORY_NAMESPACES_ALLOW": "Prod"},
		"ns bad glob":    {"SENCAI_INVENTORY_ENABLED": "true", "SENCAI_INVENTORY_NAMESPACES_DENY": "*"},
		"ns mid glob":    {"SENCAI_INVENTORY_ENABLED": "true", "SENCAI_INVENTORY_NAMESPACES_DENY": "a*b*"},
		"ns leading -":   {"SENCAI_INVENTORY_ENABLED": "true", "SENCAI_INVENTORY_NAMESPACES_DENY": "-a*"},
		"ns 51":          {"SENCAI_INVENTORY_ENABLED": "true", "SENCAI_INVENTORY_NAMESPACES_ALLOW": strings.Join(long, ",")},
	}
	for name, env := range cases {
		t.Run(name, func(t *testing.T) {
			c := parseInventoryConfig(invEnv(env))
			if c.Enabled {
				t.Error("a bad value must switch the feature off")
			}
			if c.ConfigError == "" || len(c.ConfigError) > maxConfigErrorLen+3 {
				t.Errorf("configError = %q", c.ConfigError)
			}
		})
	}
}

func TestNamespaceFilter(t *testing.T) {
	f, err := parseNsFilter("app,staging-*", "staging-secret, kube-*")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"app": true, "staging-a": true, "staging-secret": false /* deny wins over the allow glob */, "kube-system": false,
		"prod": false /* not in the allow list */, "application": false, /* exact entries are not prefixes */
	}
	for ns, want := range cases {
		if got := f.Allowed(ns); got != want {
			t.Errorf("Allowed(%q) = %v, want %v", ns, got, want)
		}
	}
	deny, _ := parseNsFilter("", "a,b*")
	if !deny.Allowed("c") || deny.Allowed("a") || deny.Allowed("bxyz") || deny.Mode() != "deny" {
		t.Error("deny-only filter wrong")
	}
	if _, perNS := deny.scopedNamespaces(); perNS {
		t.Error("a deny-only filter must list cluster-wide")
	}
	if got := deny.ExactDeny(); len(got) != 1 || got[0] != "a" {
		t.Errorf("exact deny = %v: a glob cannot be a field selector", got)
	}

	exact, _ := parseNsFilter("web,api,hidden", "hidden")
	names, perNS := exact.scopedNamespaces()
	if !perNS || strings.Join(names, ",") != "api,web" {
		t.Errorf("exact allow must list per namespace, minus what is denied: %v %v", names, perNS)
	}
	glob, _ := parseNsFilter("web,api-*", "")
	if _, perNS := glob.scopedNamespaces(); perNS {
		t.Error("an allow list with a glob must list cluster-wide and filter client-side")
	}
}

// TestNamespaceFilterHash pins the golden's value for deny [private-data] and the two properties the scope-change
// detection depends on: order independence, and sensitivity to a swap with equal counts.
func TestNamespaceFilterHash(t *testing.T) {
	const goldenHash = "0ea56181e1ed3d703b257972f6ca5fcb9e6ccc64f257e95dc188bdddf09557a4"
	f, err := parseNsFilter("", "private-data")
	if err != nil {
		t.Fatal(err)
	}
	if f.Hash() != goldenHash {
		t.Fatalf("hash = %s, want the golden's %s (text allow=;deny=private-data)", f.Hash(), goldenHash)
	}
	g, _ := invLoadGolden(t)
	if !strings.Contains(string(g.Begin), goldenHash) {
		t.Fatal("the golden does not carry the hash this test pins")
	}

	a, _ := parseNsFilter("x,y", "b,a")
	b, _ := parseNsFilter("y,x", "a, b ,a")
	if a.Hash() != b.Hash() {
		t.Error("the hash must not depend on entry order or repeats")
	}
	swapDeny1, _ := parseNsFilter("", "a")
	swapDeny2, _ := parseNsFilter("", "b")
	if swapDeny1.Mode() != swapDeny2.Mode() || len(swapDeny1.Deny) != len(swapDeny2.Deny) || swapDeny1.Hash() == swapDeny2.Hash() {
		t.Error("deny [a] -> [b] keeps mode and counts but MUST change the hash")
	}
	swapAllow1, _ := parseNsFilter("a", "")
	swapAllow2, _ := parseNsFilter("b", "")
	if swapAllow1.Hash() == swapAllow2.Hash() {
		t.Error("an allow swap must change the hash")
	}
	if swapDeny1.Hash() == swapAllow1.Hash() {
		t.Error("allow [a] and deny [a] are different scopes")
	}
	if len(f.Hash()) != 64 {
		t.Errorf("hash length %d", len(f.Hash()))
	}
}

func TestLoadConfigCarriesInventory(t *testing.T) {
	setRequiredEnv(t)
	t.Setenv("SENCAI_INVENTORY_ENABLED", "true")
	t.Setenv("SENCAI_INVENTORY_INTERVAL", "120")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Inventory.Enabled || cfg.Inventory.Interval != 2*time.Minute {
		t.Errorf("%+v", cfg.Inventory)
	}
	t.Setenv("SENCAI_INVENTORY_INTERVAL", "nonsense")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatalf("a bad inventory value must never be a LoadConfig error: %v", err)
	}
	if cfg.Inventory.Enabled || cfg.Inventory.ConfigError == "" {
		t.Errorf("%+v", cfg.Inventory)
	}
}
