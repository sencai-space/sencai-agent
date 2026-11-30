// Package config manages persistence of the agent's configuration on disk.
//
// The configuration lives in /etc/sencai-agent/config.yaml and contains references to
// mTLS certificates issued by agent-gateway during enrollment.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"github.com/sencai/sencai-agent/internal/probe"
)

const (
	// ConfigDir is the root directory for the agent's configuration and certificates.
	ConfigDir = "/etc/sencai-agent"
	// DefaultConfigPath is the default location of the configuration file.
	DefaultConfigPath = "/etc/sencai-agent/config.yaml"
	// defaultDockerSocketPath is the default path to the Docker Engine API unix
	// socket, used if DockerSocketPath is not set in the config
	// (Module B, FLEET.B.02).
	defaultDockerSocketPath = "/var/run/docker.sock"
)

// Config is the agent's persisted state after enrollment.
type Config struct {
	GatewayURL string `yaml:"gateway_url"`
	AgentID    string `yaml:"agent_id"`
	CertPath   string `yaml:"cert_path"`
	KeyPath    string `yaml:"key_path"`
	CACertPath string `yaml:"ca_cert_path"`
	// Capabilities is the legacy, UNSIGNED capability set (enrollment response,
	// capabilities_update). Once the agent enforces signed commands it is not read any
	// more: the verified set lives in command-state.json and is reached only through
	// ws.Client.effectiveCaps (a test fails on any other read).
	Capabilities []string `yaml:"capabilities"`

	// CommandSigning is "auto" or "required" (empty = auto; there is no "off").
	// "required" refuses every unsigned privileged frame from the first moment.
	// "auto" does too once the first signed envelope was accepted (a one-way latch
	// file) and after the build's compiled-in sunset. An unrecognised value behaves
	// as "required". See internal/fleetsig.
	CommandSigning string `yaml:"command_signing,omitempty"`

	// TrustUpdateURL is where the agent pulls the fleet trust update (a frame signed by the offline roots) from, once
	// an hour, independently of the gateway (internal/trustpull). Empty = <release mirror>/trust/trust-update.json;
	// "off" switches the pull off; anything but an https URL is ignored with a log line.
	TrustUpdateURL string `yaml:"trust_update_url,omitempty"`

	// GatewayCAURL is where the agent pulls the gateway CA set (a gateway_ca frame signed by the offline roots, VULN-61) from, once an
	// hour, independently of the gateway. Empty = <release mirror>/trust/gateway-ca.json; "off" switches the pull off.
	GatewayCAURL string `yaml:"gateway_ca_url,omitempty"`

	// Log shipping configuration (F2.AGT.03)
	LogShippingEnabled bool     `yaml:"log_shipping_enabled"`
	LokiURL            string   `yaml:"loki_url"`
	LogFilePatterns    []string `yaml:"log_file_patterns"`
	OrgID              string   `yaml:"org_id"`

	// DockerSocketPath is the path to the Docker Engine API unix socket used
	// during BOM collection (internal/inventory.CollectDocker). An empty value
	// means the default "/var/run/docker.sock" — see Load() below.
	DockerSocketPath string `yaml:"docker_socket_path"`

	// First scan delays, in seconds after the gateway connection first comes up
	// (internal/scanrun.ResolveFirstDelays). 0 = the default: inventory 60, patch scan
	// 120, CIS 180. A random share of the same value is added (scanrun.NewSchedule), so
	// the defaults land in 60-120, 120-240 and 180-360 s. The environment
	// (SENCAI_FIRST_SCAN_INVENTORY_SECONDS, _PATCHES_SECONDS, _CIS_SECONDS) overrides
	// these; a value outside 1..86400 is ignored with a log line. The cadence after the
	// first scan (24 h plus up to 5 %) is not configurable.
	FirstScanInventorySeconds int `yaml:"first_scan_inventory_seconds,omitempty"`
	FirstScanPatchesSeconds   int `yaml:"first_scan_patches_seconds,omitempty"`
	FirstScanCISSeconds       int `yaml:"first_scan_cis_seconds,omitempty"`

	// Probes is the current set of operator-defined custom probes, delivered
	// via the server-push "probes_update" message and persisted the same way as
	// Capabilities (Module B, FLEET.B.05/B.06). Each element is re-validated
	// against internal/probe.AllowedBinaries before being stored — see
	// internal/ws/client.go handleProbesUpdate.
	Probes []probe.ProbeDefinition `yaml:"probes"`
}

// Load reads the configuration from the given path.
//
// If the file does not exist, it returns (nil, nil) — the caller decides whether
// that is fatal (e.g. `start` requires it, `enroll` does not). It returns an error
// only for a read problem or malformed YAML.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	// Default file patterns for log shipping if none are configured.
	if len(c.LogFilePatterns) == 0 {
		c.LogFilePatterns = []string{
			"/var/log/syslog",
			"/var/log/messages",
			"/var/log/*.log",
		}
	}
	if c.DockerSocketPath == "" {
		c.DockerSocketPath = defaultDockerSocketPath
	}
	return &c, nil
}

// Save writes the configuration to disk. It creates the directory with permissions 0700,
// and writes the file with permissions 0600 (it contains paths to sensitive keys).
func Save(path string, c *Config) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir %q: %w", dir, err)
	}

	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	// An existing file keeps its permissions (an operator may have tightened or loosened them on purpose);
	// a new one is 0600.
	mode := os.FileMode(0o600)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	if err := writeFileAtomic(path, data, mode); err != nil {
		return fmt.Errorf("write config %q: %w", path, err)
	}
	return nil
}

// renameFile is os.Rename; a test replaces it to simulate a write that is interrupted at the last step.
var renameFile = os.Rename

// writeFileAtomic replaces path with data so that a crash or a full disk at any point leaves either the old file
// whole or the new file whole, never a truncated one: the data goes to a temporary file in the same directory (the
// rename must stay on one file system), is flushed to disk, the temporary file is renamed over the target, and the
// directory entry is flushed. The target is opened for writing by os.WriteFile truncating it first, which is what
// this replaces: Save runs on every capabilities_update and probes_update, and a power loss in the middle of a
// truncating write leaves an empty config.yaml that the agent cannot start from.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := renameFile(tmpName, path); err != nil {
		cleanup()
		return err
	}
	// Flush the directory entry so the rename itself survives a crash. Not fatal when the directory cannot be
	// opened: the file content is already on disk.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// DataDir returns the directory that revoke deletes (configuration + certificates).
func DataDir() string {
	return ConfigDir
}
