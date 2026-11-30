package k8s

import (
	"fmt"
	"net"
	"os"
	"reflect"
	"strings"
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
	for _, k := range []string{"SENCAI_ORGANISATION_ID", "SENCAI_NAMESPACE", "SENCAI_HEARTBEAT_INTERVAL", "SENCAI_IDENTITY_SECRET_NAME",
		"SENCAI_SECRET_INJECTION_ENABLED", "SENCAI_SECRET_INJECTION_NAMESPACES"} {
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
	//
	// The second group is the one that regressed: net.SplitHostPort splits
	// on the last colon and never inspects what follows, so it returns
	// err == nil for every one of them. A check that only tested
	// SplitHostPort's error looked fail-closed and was not — which is why
	// these are asserted individually rather than trusted to one helper.
	cases := []string{
		"8081",                // no colon at all — SplitHostPort does reject this
		"not a port",          // ditto
		"http://0.0.0.0:8081", // too many colons — rejected too
		":abc",                // SplitHostPort: host="", port="abc", err=nil
		":-1",                 // negative
		":0",                  // binds! to a random ephemeral port, see below
		":",                   // empty port
		": ",                  // whitespace port
		":65536",              // one past the top of the range
		":99999",              // well past it
		"127.0.0.1:abc",       // host is fine, port is not
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			setRequiredEnv(t)
			t.Setenv("SENCAI_HEALTH_ADDR", raw)
			if _, err := LoadConfig(); err == nil {
				t.Fatalf("LoadConfig() with SENCAI_HEALTH_ADDR=%q: error = nil, want fail-closed error", raw)
			}
		})
	}
}

// TestHealthAddrZeroPortWouldBindSomewhereElse pins down why ":0" is in the
// reject list above even though it is a syntactically valid listen address.
//
// It is the worst of the accepted-but-wrong values, not the most harmless:
// ListenAndServe SUCCEEDS on it, binding a random ephemeral port. So the
// agent logs "health endpoints listening on :0", reports no error at all,
// and the kubelet goes on probing the port in the manifest — where nothing
// is listening — restarting the pod forever while the logs insist the
// listener came up fine. This test asserts the OS behaviour that makes that
// true, so nobody later "relaxes" the check on the grounds that :0 parses.
func TestHealthAddrZeroPortWouldBindSomewhereElse(t *testing.T) {
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Skipf("cannot bind :0 in this environment: %v", err)
	}
	defer ln.Close()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", ln.Addr().String(), err)
	}
	if port == "0" {
		t.Fatalf("expected :0 to bind an ephemeral port, got %q — if this ever holds, "+
			"revisit the reasoning above", port)
	}
	t.Logf(":0 bound successfully on port %s — a listener up on a port no probe targets", port)
}

func TestParseSecretInjectionConfig(t *testing.T) {
	fifty := make([]string, 0, 51)
	for i := 0; i < 51; i++ {
		fifty = append(fifty, fmt.Sprintf("ns-%02d", i))
	}

	for _, tc := range []struct {
		name           string
		enabled, list  string
		wantEnabled    bool
		wantNamespaces []string
		wantErr        string // substring of ConfigError; "" means no error
	}{
		{name: "unset is off, no error", enabled: "", list: ""},
		{name: "explicitly off", enabled: "false", list: ""},
		{name: "on with two namespaces, sorted", enabled: "true", list: "app-b, app-a", wantEnabled: true, wantNamespaces: []string{"app-a", "app-b"}},
		{name: "trailing comma tolerated", enabled: "true", list: "app-a,", wantEnabled: true, wantNamespaces: []string{"app-a"}},
		{name: "not a boolean", enabled: "yes please", list: "app-a", wantErr: "not a boolean"},
		{name: "on with no namespaces", enabled: "true", list: "", wantErr: "names no namespace"},
		{name: "namespaces without on", enabled: "false", list: "app-a", wantErr: "not true"},
		{name: "kube-system", enabled: "true", list: "app-a,kube-system", wantErr: "kube-system"},
		{name: "kube-public", enabled: "true", list: "kube-public", wantErr: "refused"},
		{name: "kube-node-lease", enabled: "true", list: "kube-node-lease", wantErr: "refused"},
		{name: "any kube- prefix", enabled: "true", list: "kube-flannel", wantErr: "refused"},
		{name: "own namespace", enabled: "true", list: "sencai-system", wantErr: "own namespace"},
		{name: "uppercase", enabled: "true", list: "App-A", wantErr: "not a valid namespace name"},
		{name: "too long", enabled: "true", list: strings.Repeat("a", 64), wantErr: "not a valid namespace name"},
		{name: "duplicate", enabled: "true", list: "app-a,app-a", wantErr: "more than once"},
		{name: "51 namespaces", enabled: "true", list: strings.Join(fifty, ","), wantErr: "more than 50"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := parseSecretInjectionConfig(tc.enabled, tc.list, "sencai-system")
			if tc.wantErr != "" {
				if !strings.Contains(got.ConfigError, tc.wantErr) {
					t.Fatalf("ConfigError = %q, want it to contain %q", got.ConfigError, tc.wantErr)
				}
				if got.Enabled || len(got.Namespaces) != 0 {
					t.Errorf("a config error must leave the feature off with no namespaces, got %+v", got)
				}
				if len(got.ConfigError) > maxConfigErrorLen+len("…") {
					t.Errorf("ConfigError is %d bytes, over the cap", len(got.ConfigError))
				}
				return
			}
			if got.ConfigError != "" {
				t.Fatalf("unexpected ConfigError %q", got.ConfigError)
			}
			if got.Enabled != tc.wantEnabled || !reflect.DeepEqual(got.Namespaces, tc.wantNamespaces) {
				t.Errorf("got %+v, want enabled=%v namespaces=%v", got, tc.wantEnabled, tc.wantNamespaces)
			}
		})
	}
}

// TestLoadConfig_SecretInjectionErrorIsNeverFatal — an invalid Secret
// Injection value must not stop the agent from starting: monitoring keeps
// running and the error travels in the heartbeat instead.
func TestLoadConfig_SecretInjectionErrorIsNeverFatal(t *testing.T) {
	setRequiredEnv(t)
	t.Setenv("SENCAI_NAMESPACE", "sencai-system")
	t.Setenv("SENCAI_SECRET_INJECTION_ENABLED", "true")
	t.Setenv("SENCAI_SECRET_INJECTION_NAMESPACES", "kube-system")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig() error = %v — a Secret Injection typo must not stop the agent", err)
	}
	if cfg.SecretInjection.Enabled || cfg.SecretInjection.ConfigError == "" {
		t.Errorf("SecretInjection = %+v, want disabled with a ConfigError", cfg.SecretInjection)
	}
}

func TestLoadConfig_SecretInjectionOwnNamespaceDefault(t *testing.T) {
	// With SENCAI_NAMESPACE unset the agent's own namespace defaults to
	// sencai-system, and that namespace is refused like any other own one.
	setRequiredEnv(t)
	t.Setenv("SENCAI_SECRET_INJECTION_ENABLED", "true")
	t.Setenv("SENCAI_SECRET_INJECTION_NAMESPACES", "sencai-system")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.SecretInjection.ConfigError == "" {
		t.Error("the default own namespace was accepted as an injection target")
	}
}

func TestLoadConfig_SecretInjectionValid(t *testing.T) {
	setRequiredEnv(t)
	t.Setenv("SENCAI_NAMESPACE", "sencai-system")
	t.Setenv("SENCAI_SECRET_INJECTION_ENABLED", "true")
	t.Setenv("SENCAI_SECRET_INJECTION_NAMESPACES", "app-a,app-b")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !cfg.SecretInjection.Enabled || !reflect.DeepEqual(cfg.SecretInjection.Namespaces, []string{"app-a", "app-b"}) {
		t.Errorf("SecretInjection = %+v", cfg.SecretInjection)
	}
}

// VULN-72: the registration and connection tokens travel to SENCAI_API_URL, so plain http:// outside the cluster is refused at startup.
func TestLoadConfig_APIURLTransport(t *testing.T) {
	tests := []struct {
		url     string
		wantErr bool
	}{
		{"https://app.sencai.space", false},
		{"https://203.0.113.7:8443", false},
		{"http://sencai-backend.sencai.svc.cluster.local:8080", false},
		{"http://sencai-backend.sencai.svc:8080", false},
		{"http://localhost:8080", false},
		{"http://127.0.0.1:8080", false},
		{"http://[::1]:8080", false},
		{"http://app.sencai.space", true},
		{"http://203.0.113.7:8080", true},
		{"http://sencai-backend:8080", true}, // a bare name is not provably in the cluster
		{"http://evil.svc.example.com", true},
		{"http://x.svc.cluster.local.evil.example", true},
		{"ftp://app.sencai.space", true},
		{"ws://app.sencai.space", true},
	}
	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			t.Setenv("SENCAI_API_URL", tt.url)
			t.Setenv("SENCAI_CLUSTER_NAME", "c")
			t.Setenv("SENCAI_REGISTRATION_TOKEN", "tok")
			_, err := LoadConfig()
			if (err != nil) != tt.wantErr {
				t.Fatalf("LoadConfig() with %q: error = %v, wantErr %v", tt.url, err, tt.wantErr)
			}
		})
	}
}

func TestLoadConfig_PlainHTTPRefusalDoesNotLeakTheURLPassword(t *testing.T) {
	t.Setenv("SENCAI_API_URL", "http://svc:hunter2secret@app.sencai.space")
	t.Setenv("SENCAI_CLUSTER_NAME", "c")
	t.Setenv("SENCAI_REGISTRATION_TOKEN", "tok")
	_, err := LoadConfig()
	if err == nil {
		t.Fatal("plain http to a public host must be refused")
	}
	if strings.Contains(err.Error(), "hunter2secret") {
		t.Fatalf("the refusal leaks the URL password: %v", err)
	}
}
