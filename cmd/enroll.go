package cmd

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sencai/sencai-agent/internal/config"
)

var (
	enrollGateway string
	enrollToken   string
)

var enrollCmd = &cobra.Command{
	Use:   "enroll",
	Short: "Zaregistruje agenta u agent-gateway a uloží vydané mTLS certifikáty",
	Long:  "Vymění enrollment token za mTLS klientský certifikát a uloží konfiguraci do /etc/sencai-agent/.",
	RunE:  runEnroll,
}

func init() {
	enrollCmd.Flags().StringVar(&enrollGateway, "gateway", "", "URL agent-gateway (např. https://agent-gateway:4400)")
	enrollCmd.Flags().StringVar(&enrollToken, "token", "", "jednorázový enrollment token")
	_ = enrollCmd.MarkFlagRequired("gateway")
	_ = enrollCmd.MarkFlagRequired("token")
}

// enrollRequest je tělo POST /enroll.
type enrollRequest struct {
	EnrollmentToken string `json:"enrollment_token"`
	Hostname        string `json:"hostname"`
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	Version         string `json:"version"`
}

// enrollResponse je odpověď gateway s vydanými certifikáty.
type enrollResponse struct {
	AgentID      string   `json:"agent_id"`
	Cert         string   `json:"cert"`
	Key          string   `json:"key"`
	CACert       string   `json:"ca_cert"`
	Capabilities []string `json:"capabilities"`
}

func runEnroll(cmd *cobra.Command, args []string) error {
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}

	reqBody := enrollRequest{
		EnrollmentToken: enrollToken,
		Hostname:        hostname,
		OS:              "linux",
		Arch:            runtime.GOARCH,
		Version:         AgentVersion,
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("marshal enroll request: %w", err)
	}

	endpoint := strings.TrimRight(enrollGateway, "/") + "/enroll"

	// Trust-on-first-use (TOFU): gateway při prvním kontaktu používá
	// self-signed server certifikát a teprve v odpovědi pošle CA, které má
	// agent napříště důvěřovat. Proto JEN pro tento enroll call vypínáme
	// ověření serverového certifikátu. Po enrollmentu už klient používá
	// RootCAs z ca.pem (viz internal/ws/client.go).
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // bootstrap TOFU pro enroll
		},
	}

	req, err := http.NewRequestWithContext(cmd.Context(), http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build enroll request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "sencai-agent/"+AgentVersion)

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("enroll request to %s failed: %w", endpoint, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read enroll response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("enroll failed: gateway returned %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}

	var er enrollResponse
	if err := json.Unmarshal(body, &er); err != nil {
		return fmt.Errorf("parse enroll response: %w", err)
	}
	if er.AgentID == "" || er.Cert == "" || er.Key == "" {
		return fmt.Errorf("enroll response missing required fields (agent_id/cert/key)")
	}

	// Zápis certifikátů do /etc/sencai-agent/certs (0700).
	certsDir := filepath.Join(config.ConfigDir, "certs")
	if err := os.MkdirAll(certsDir, 0o700); err != nil {
		return fmt.Errorf("create certs dir %q: %w", certsDir, err)
	}

	certPath := filepath.Join(certsDir, "cert.pem")
	keyPath := filepath.Join(certsDir, "key.pem")
	caPath := filepath.Join(certsDir, "ca.pem")

	// Klíč 0600, certifikáty 0644 (veřejné, ale držíme je v 0700 adresáři).
	if err := os.WriteFile(certPath, []byte(er.Cert), 0o644); err != nil {
		return fmt.Errorf("write cert: %w", err)
	}
	if err := os.WriteFile(keyPath, []byte(er.Key), 0o600); err != nil {
		return fmt.Errorf("write key: %w", err)
	}
	if err := os.WriteFile(caPath, []byte(er.CACert), 0o644); err != nil {
		return fmt.Errorf("write ca cert: %w", err)
	}

	newCfg := &config.Config{
		GatewayURL:   enrollGateway,
		AgentID:      er.AgentID,
		CertPath:     certPath,
		KeyPath:      keyPath,
		CACertPath:   caPath,
		Capabilities: er.Capabilities,
	}
	if err := config.Save(configPath, newCfg); err != nil {
		return fmt.Errorf("save config: %w", err)
	}

	fmt.Printf("Enrollment successful.\n")
	fmt.Printf("  agent_id:     %s\n", er.AgentID)
	fmt.Printf("  gateway:      %s\n", enrollGateway)
	fmt.Printf("  capabilities: %s\n", strings.Join(er.Capabilities, ", "))
	fmt.Printf("  config:       %s\n", configPath)
	fmt.Printf("\nStart the agent with: sencai-agent start\n")
	return nil
}
