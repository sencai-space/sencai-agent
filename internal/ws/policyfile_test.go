package ws

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/sencai/sencai-agent/internal/config"
	"github.com/sencai/sencai-agent/internal/probe"
)

// TestServerPushesNeverTouchTheSecretDeliveryPolicy: the host secret delivery
// policy lives in its own file (/etc/sencai-agent/secret-delivery.yaml)
// precisely because capabilities_update and probes_update rewrite config.yaml
// from memory. Both pushes must leave the policy file byte-identical (same
// inode, same mtime) and must not grow a secret delivery section in
// config.yaml.
func TestServerPushesNeverTouchTheSecretDeliveryPolicy(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "secret-delivery.yaml")
	policy := []byte("# staged by the host's owner; the agent must never rewrite this\nenabled: false\nenv_units: [app.service]\n")
	if err := os.WriteFile(policyPath, policy, 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(policyPath)
	if err != nil {
		t.Fatal(err)
	}

	c := &Client{cfg: &config.Config{AgentID: "test-agent-1"}, configPath: filepath.Join(dir, "config.yaml")}
	c.handleCapabilitiesUpdate([]string{"monitor", "secret:deliver", "fs:write"})
	c.handleProbesUpdate([]probe.ProbeDefinition{{ID: "p1", Name: "docker version", Binary: "docker", Args: []string{"version"}, IntervalMinutes: 60}})

	after, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, policy) {
		t.Errorf("policy file changed:\n%s", after)
	}
	st, err := os.Stat(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, st) || !st.ModTime().Equal(before.ModTime()) {
		t.Error("policy file was replaced or rewritten")
	}

	cfg, err := os.ReadFile(c.configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"secret_delivery", "secret-delivery", "file_path_prefixes", "env_units", "try_restart_units", "cleanup_on_revoke"} {
		if strings.Contains(string(cfg), key) {
			t.Errorf("config.yaml contains %q:\n%s", key, cfg)
		}
	}
	persisted, err := config.Load(c.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(persisted.Capabilities, []string{"monitor", "secret:deliver"}) {
		t.Errorf("persisted capabilities = %v", persisted.Capabilities)
	}

	typ := reflect.TypeOf(config.Config{})
	for i := 0; i < typ.NumField(); i++ {
		tag := typ.Field(i).Tag.Get("yaml")
		for _, bad := range []string{"secret", "prefix", "env_units", "restart", "cleanup"} {
			if strings.Contains(tag, bad) {
				t.Errorf("config.Config field %s (%s) looks like secret delivery policy; the policy must stay out of config.yaml", typ.Field(i).Name, tag)
			}
		}
	}
}
