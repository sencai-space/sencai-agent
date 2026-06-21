// Package config spravuje perzistenci konfigurace agenta na disku.
//
// Konfigurace žije v /etc/sencai-agent/config.yaml a obsahuje odkazy na
// mTLS certifikáty vydané agent-gateway během enrollmentu.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

const (
	// ConfigDir je kořenový adresář pro konfiguraci a certifikáty agenta.
	ConfigDir = "/etc/sencai-agent"
	// DefaultConfigPath je výchozí umístění konfiguračního souboru.
	DefaultConfigPath = "/etc/sencai-agent/config.yaml"
)

// Config je perzistovaný stav agenta po enrollmentu.
type Config struct {
	GatewayURL   string   `yaml:"gateway_url"`
	AgentID      string   `yaml:"agent_id"`
	CertPath     string   `yaml:"cert_path"`
	KeyPath      string   `yaml:"key_path"`
	CACertPath   string   `yaml:"ca_cert_path"`
	Capabilities []string `yaml:"capabilities"`

	// Log shipping konfigurace (F2.AGT.03)
	LogShippingEnabled bool     `yaml:"log_shipping_enabled"`
	LokiURL            string   `yaml:"loki_url"`
	LogFilePatterns    []string `yaml:"log_file_patterns"`
	OrgID              string   `yaml:"org_id"`
}

// Load načte konfiguraci ze zadané cesty.
//
// Pokud soubor neexistuje, vrací (nil, nil) — volající se rozhodne, zda je to
// fatální (např. `start` to vyžaduje, `enroll` ne). Chybu vrací jen při
// problému se čtením nebo při poškozeném YAML.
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
	// Výchozí vzory souborů pro log shipping pokud nejsou nakonfigurované.
	if len(c.LogFilePatterns) == 0 {
		c.LogFilePatterns = []string{
			"/var/log/syslog",
			"/var/log/messages",
			"/var/log/*.log",
		}
	}
	return &c, nil
}

// Save zapíše konfiguraci na disk. Adresář vytvoří s právy 0700,
// soubor zapíše s právy 0600 (obsahuje cesty k citlivým klíčům).
func Save(path string, c *Config) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir %q: %w", dir, err)
	}

	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write config %q: %w", path, err)
	}
	return nil
}

// DataDir vrací adresář, který revoke maže (konfigurace + certifikáty).
func DataDir() string {
	return ConfigDir
}
