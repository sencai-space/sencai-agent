package k8s

import (
	"os"
	"testing"
	"time"
)

func TestLoadConfig_FailClosedOnMissingRequired(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		wantErr bool
	}{
		{
			name:    "all required present",
			env:     map[string]string{"SENCAI_API_URL": "https://backend.example", "SENCAI_CLUSTER_NAME": "my-cluster", "SENCAI_REGISTRATION_TOKEN": "tok"},
			wantErr: false,
		},
		{
			name:    "missing API URL",
			env:     map[string]string{"SENCAI_CLUSTER_NAME": "my-cluster", "SENCAI_REGISTRATION_TOKEN": "tok"},
			wantErr: true,
		},
		{
			name:    "missing cluster name",
			env:     map[string]string{"SENCAI_API_URL": "https://backend.example", "SENCAI_REGISTRATION_TOKEN": "tok"},
			wantErr: true,
		},
		{
			name:    "missing registration token",
			env:     map[string]string{"SENCAI_API_URL": "https://backend.example", "SENCAI_CLUSTER_NAME": "my-cluster"},
			wantErr: true,
		},
		{
			name:    "everything missing",
			env:     map[string]string{},
			wantErr: true,
		},
		{
			name:    "API URL not an absolute URL",
			env:     map[string]string{"SENCAI_API_URL": "not-a-url", "SENCAI_CLUSTER_NAME": "my-cluster", "SENCAI_REGISTRATION_TOKEN": "tok"},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, k := range []string{"SENCAI_API_URL", "SENCAI_CLUSTER_NAME", "SENCAI_ORGANISATION_ID", "SENCAI_REGISTRATION_TOKEN", "SENCAI_NAMESPACE", "SENCAI_HEARTBEAT_INTERVAL"} {
				t.Setenv(k, "")
			}
			for k, v := range tt.env {
				t.Setenv(k, v)
			}

			cfg, err := LoadConfig()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("LoadConfig() error = nil, want error")
				}
				if cfg != nil {
					t.Fatalf("LoadConfig() returned a non-nil config alongside an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadConfig() unexpected error: %v", err)
			}
			if cfg == nil {
				t.Fatalf("LoadConfig() returned nil config with no error")
			}
		})
	}
}

func TestLoadConfig_Defaults(t *testing.T) {
	for _, k := range []string{"SENCAI_API_URL", "SENCAI_CLUSTER_NAME", "SENCAI_ORGANISATION_ID", "SENCAI_REGISTRATION_TOKEN", "SENCAI_NAMESPACE", "SENCAI_HEARTBEAT_INTERVAL"} {
		t.Setenv(k, "")
	}
	t.Setenv("SENCAI_API_URL", "https://backend.example")
	t.Setenv("SENCAI_CLUSTER_NAME", "my-cluster")
	t.Setenv("SENCAI_REGISTRATION_TOKEN", "tok")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig() unexpected error: %v", err)
	}
	if cfg.HeartbeatInterval != 30*time.Second {
		t.Errorf("HeartbeatInterval = %v, want 30s default", cfg.HeartbeatInterval)
	}
	if cfg.OrganisationID != "" {
		t.Errorf("OrganisationID = %q, want empty (not set)", cfg.OrganisationID)
	}
	if cfg.Namespace != "" {
		t.Errorf("Namespace = %q, want empty (not set)", cfg.Namespace)
	}
}

func TestLoadConfig_HeartbeatIntervalOverride(t *testing.T) {
	for _, k := range []string{"SENCAI_API_URL", "SENCAI_CLUSTER_NAME", "SENCAI_ORGANISATION_ID", "SENCAI_REGISTRATION_TOKEN", "SENCAI_NAMESPACE", "SENCAI_HEARTBEAT_INTERVAL"} {
		t.Setenv(k, "")
	}
	t.Setenv("SENCAI_API_URL", "https://backend.example")
	t.Setenv("SENCAI_CLUSTER_NAME", "my-cluster")
	t.Setenv("SENCAI_REGISTRATION_TOKEN", "tok")
	t.Setenv("SENCAI_HEARTBEAT_INTERVAL", "45")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig() unexpected error: %v", err)
	}
	if cfg.HeartbeatInterval != 45*time.Second {
		t.Errorf("HeartbeatInterval = %v, want 45s", cfg.HeartbeatInterval)
	}
}

func TestLoadConfig_HeartbeatIntervalInvalid(t *testing.T) {
	tests := []string{"abc", "0", "-5", "3.5"}
	for _, raw := range tests {
		t.Run(raw, func(t *testing.T) {
			for _, k := range []string{"SENCAI_API_URL", "SENCAI_CLUSTER_NAME", "SENCAI_ORGANISATION_ID", "SENCAI_REGISTRATION_TOKEN", "SENCAI_NAMESPACE", "SENCAI_HEARTBEAT_INTERVAL"} {
				t.Setenv(k, "")
			}
			t.Setenv("SENCAI_API_URL", "https://backend.example")
			t.Setenv("SENCAI_CLUSTER_NAME", "my-cluster")
			t.Setenv("SENCAI_REGISTRATION_TOKEN", "tok")
			t.Setenv("SENCAI_HEARTBEAT_INTERVAL", raw)

			_, err := LoadConfig()
			if err == nil {
				t.Fatalf("LoadConfig() with SENCAI_HEARTBEAT_INTERVAL=%q: error = nil, want fail-closed error", raw)
			}
		})
	}
}

func TestLoadConfig_OptionalFieldsPassThrough(t *testing.T) {
	for _, k := range []string{"SENCAI_API_URL", "SENCAI_CLUSTER_NAME", "SENCAI_ORGANISATION_ID", "SENCAI_REGISTRATION_TOKEN", "SENCAI_NAMESPACE", "SENCAI_HEARTBEAT_INTERVAL"} {
		t.Setenv(k, "")
	}
	t.Setenv("SENCAI_API_URL", "https://backend.example")
	t.Setenv("SENCAI_CLUSTER_NAME", "my-cluster")
	t.Setenv("SENCAI_REGISTRATION_TOKEN", "tok")
	t.Setenv("SENCAI_ORGANISATION_ID", "org-doc-id")
	t.Setenv("SENCAI_NAMESPACE", "custom-ns")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig() unexpected error: %v", err)
	}
	if cfg.OrganisationID != "org-doc-id" {
		t.Errorf("OrganisationID = %q, want %q", cfg.OrganisationID, "org-doc-id")
	}
	if cfg.Namespace != "custom-ns" {
		t.Errorf("Namespace = %q, want %q", cfg.Namespace, "custom-ns")
	}
}

// setRequiredEnv sets the three fail-closed-required variables and clears
// every optional one this package reads, so a test only sees the values it
// sets itself. SENCAI_HEALTH_ADDR is deliberately UNSET (os.Unsetenv) and
// not set-to-empty: for that variable the two are different inputs — unset
// means "give me the default listener", explicitly empty means "run no
// listener at all" (see LoadConfig's LookupEnv call).
func setRequiredEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"SENCAI_ORGANISATION_ID", "SENCAI_NAMESPACE", "SENCAI_HEARTBEAT_INTERVAL", "SENCAI_IDENTITY_SECRET_NAME"} {
		t.Setenv(k, "")
	}
	t.Setenv("SENCAI_HEALTH_ADDR", "")
	if err := os.Unsetenv("SENCAI_HEALTH_ADDR"); err != nil {
		t.Fatalf("unset SENCAI_HEALTH_ADDR: %v", err)
	}
	t.Setenv("SENCAI_API_URL", "https://backend.example")
	t.Setenv("SENCAI_CLUSTER_NAME", "my-cluster")
	t.Setenv("SENCAI_REGISTRATION_TOKEN", "tok")
}

func TestLoadConfig_HealthAddrDefault(t *testing.T) {
	setRequiredEnv(t)

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig() unexpected error: %v", err)
	}
	if cfg.HealthAddr != defaultHealthAddr {
		t.Errorf("HealthAddr = %q, want the %q default — a deployment whose manifest configures probes "+
			"but never sets SENCAI_HEALTH_ADDR must still get a listener", cfg.HealthAddr, defaultHealthAddr)
	}
}

func TestLoadConfig_HealthAddrOverrideAndDisable(t *testing.T) {
	t.Run("override", func(t *testing.T) {
		setRequiredEnv(t)
		t.Setenv("SENCAI_HEALTH_ADDR", "127.0.0.1:9999")
		cfg, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig() unexpected error: %v", err)
		}
		if cfg.HealthAddr != "127.0.0.1:9999" {
			t.Errorf("HealthAddr = %q, want %q", cfg.HealthAddr, "127.0.0.1:9999")
		}
	})

	t.Run("explicitly empty disables the listener", func(t *testing.T) {
		setRequiredEnv(t)
		t.Setenv("SENCAI_HEALTH_ADDR", "")
		cfg, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig() unexpected error: %v", err)
		}
		if cfg.HealthAddr != "" {
			t.Errorf("HealthAddr = %q, want empty — an explicitly empty value must not silently fall back "+
				"to the default", cfg.HealthAddr)
		}
	})
}

func TestLoadConfig_HealthAddrInvalidFailsClosed(t *testing.T) {
	// Not host:port. Accepting these would produce a listener that binds
	// somewhere unexpected (or not at all) while the probes keep pointing
	// at the manifest's port — a green config with red probes.
	for _, raw := range []string{"8081", "not a port", "http://0.0.0.0:8081"} {
		t.Run(raw, func(t *testing.T) {
			setRequiredEnv(t)
			t.Setenv("SENCAI_HEALTH_ADDR", raw)
			if _, err := LoadConfig(); err == nil {
				t.Fatalf("LoadConfig() with SENCAI_HEALTH_ADDR=%q: error = nil, want fail-closed error", raw)
			}
		})
	}
}
