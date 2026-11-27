package cmd

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sencai/sencai-agent/internal/config"
	"github.com/sencai/sencai-agent/internal/credstore"
	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/netproxy"
)

var (
	enrollGateway            string
	enrollToken              string
	enrollTokenFile          string
	enrollGatewayFingerprint string
	enrollInsecureTOFU       bool
	enrollCommandSigning     string
)

var enrollCmd = &cobra.Command{
	Use:   "enroll",
	Short: "Enrolls the agent with agent-gateway and stores the issued mTLS certificates",
	Long:  "Exchanges the enrollment token for an mTLS client certificate and stores the configuration in /etc/sencai-agent/.",
	RunE:  runEnroll,
}

func init() {
	enrollCmd.Flags().StringVar(&enrollGateway, "gateway", "", "public agent-gateway URL (e.g. https://fleet.sencai.space:4400; dev: https://fleet.dev.sencai.space:4400)")
	enrollCmd.Flags().StringVar(&enrollToken, "token", "", "one-time enrollment token (visible to other local users in the process list — prefer --token-file or $"+enrollTokenEnv+")")
	enrollCmd.Flags().StringVar(&enrollTokenFile, "token-file", "", "file holding the one-time enrollment token (preferred over --token; keep it mode 0600)")
	enrollCmd.Flags().StringVar(&enrollGatewayFingerprint, "gateway-fingerprint", "",
		"expected SHA-256 fingerprint of the gateway's TLS certificate (hex, with or without ':'), passed out of band "+
			"(by the operator together with the enrollment token) — pins the TOFU connection against MITM")
	enrollCmd.Flags().BoolVar(&enrollInsecureTOFU, "insecure-tofu", false,
		"allows trust-on-first-use WITHOUT verifying the gateway certificate's fingerprint (DANGEROUS — vulnerable to "+
			"MITM during enrollment); required if --gateway-fingerprint is not provided")
	enrollCmd.Flags().StringVar(&enrollCommandSigning, "command-signing", "",
		"command signing mode: \"required\" (refuse every unsigned privileged frame from the first moment) or \"auto\" "+
			"(accept unsigned frames until the first signed command). Default: the mode already in config.yaml, else "+
			"\"required\" for a build with production fleet keys and \"auto\" for a development build")
	_ = enrollCmd.MarkFlagRequired("gateway")
	// --token is no longer required at the cobra level: the token may also come
	// from --token-file or $SENCAI_ENROLL_TOKEN (resolveEnrollToken enforces that
	// exactly one usable source exists).
}

// normalizeFingerprint normalizes the SHA-256 fingerprint's notation to plain
// lowercase hex without separators — it accepts "sha256:AA:BB:...", "aa:bb:...",
// and contiguous hex as well.
func normalizeFingerprint(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.NewReplacer(":", "", " ", "").Replace(s)
	return s
}

// enrollRequest is the body of POST /enroll.
type enrollRequest struct {
	EnrollmentToken string `json:"enrollment_token"`
	Hostname        string `json:"hostname"`
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	Version         string `json:"version"`
	// CSR is the PKCS#10 request for the key this agent made itself (SEC-17). An older gateway ignores it and answers
	// with a key of its own; see runEnroll.
	CSR string `json:"csr,omitempty"`
}

// enrollResponse is the gateway's response with the issued certificates.
type enrollResponse struct {
	AgentID      string   `json:"agent_id"`
	Cert         string   `json:"cert"`
	Key          string   `json:"key,omitempty"` // only an older gateway (no CSR support) returns a key
	CACert       string   `json:"ca_cert"`
	Capabilities []string `json:"capabilities"`
}

// validateGatewayURL rejects gateway addresses that cannot work from a customer
// host: cluster-internal names (the Kubernetes Service "agent-gateway", *.svc,
// *.cluster.local) and agent.sencai.space, which has no DNS record. Failing here
// gives a clear error up front instead of a DNS failure (or a cert hostname error
// after enrollment). Plain http is refused: it would skip fingerprint pinning and
// send the enrollment token and the issued private key in cleartext. Setting
// SENCAI_ALLOW_INTERNAL_GATEWAY=1 permits cluster-internal names for local
// compose/cluster development.
func validateGatewayURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.Scheme != "https" {
		return fmt.Errorf("invalid --gateway %q: expected https://<host>:<port> (e.g. https://fleet.sencai.space:4400)", raw)
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	internal := host == "agent-gateway" || strings.HasPrefix(host, "agent-gateway.") ||
		strings.HasSuffix(host, ".svc") || strings.Contains(host, ".svc.") ||
		strings.HasSuffix(host, ".cluster.local")
	if internal && os.Getenv("SENCAI_ALLOW_INTERNAL_GATEWAY") != "1" {
		return fmt.Errorf("--gateway %q is a cluster-internal address and is not reachable from this host: "+
			"use the public fleet gateway (https://fleet.sencai.space:4400; dev: https://fleet.dev.sencai.space:4400)", raw)
	}
	if host == "agent.sencai.space" {
		return fmt.Errorf("--gateway %q: agent.sencai.space has no DNS record: "+
			"use https://fleet.sencai.space:4400 (dev: https://fleet.dev.sencai.space:4400)", raw)
	}
	return nil
}

func runEnroll(cmd *cobra.Command, args []string) error {
	if err := validateGatewayURL(enrollGateway); err != nil {
		return err
	}
	token, err := resolveEnrollToken(enrollToken, enrollTokenFile, os.Getenv, func(m string) {
		fmt.Fprintln(os.Stderr, "WARNING: "+m)
	})
	if err != nil {
		return err
	}
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}

	agentKey, csrPEM, err := newEnrollKey(hostname)
	if err != nil {
		return err
	}
	reqBody := enrollRequest{
		EnrollmentToken: token,
		Hostname:        hostname,
		OS:              "linux",
		Arch:            runtime.GOARCH,
		Version:         AgentVersion,
		CSR:             csrPEM,
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("marshal enroll request: %w", err)
	}

	endpoint := strings.TrimRight(enrollGateway, "/") + "/enroll"

	// Trust-on-first-use (TOFU): on first contact the gateway uses a
	// self-signed server certificate, so standard verification against the system
	// CAs has nothing to compare against. That does not mean unconditional InsecureSkipVerify
	// without a replacement, though — an MITM in this window could steal the enrollment token and/or
	// substitute its own CA, which the agent would then trust for the rest of its
	// lifetime (see ca_cert in the response + internal/ws/client.go RootCAs).
	//
	// We therefore require one of:
	//   --gateway-fingerprint  pins the connection to the expected SHA-256 fingerprint
	//                          of the gateway certificate (preferred — the fingerprint
	//                          is passed by the operator out of band together with the token)
	//   --insecure-tofu        an explicit opt-in to unverified TOFU, if the
	//                          fingerprint is not available
	expectedFingerprint := normalizeFingerprint(enrollGatewayFingerprint)
	if expectedFingerprint != "" {
		if len(expectedFingerprint) != sha256.Size*2 {
			return fmt.Errorf("invalid --gateway-fingerprint %q: expected 64 hex characters (SHA-256)", enrollGatewayFingerprint)
		}
		if _, err := hex.DecodeString(expectedFingerprint); err != nil {
			return fmt.Errorf("invalid --gateway-fingerprint %q: %w", enrollGatewayFingerprint, err)
		}
	} else if !enrollInsecureTOFU {
		return fmt.Errorf("refusing to enroll without gateway certificate verification: pass " +
			"--gateway-fingerprint <sha256> (preferred — obtained out-of-band from whoever issued the " +
			"enrollment token) or explicitly accept the MITM risk with --insecure-tofu")
	} else {
		fmt.Fprintln(os.Stderr, "WARNING: enrolling with --insecure-tofu — the gateway TLS certificate will "+
			"NOT be verified. Anyone able to intercept this connection can steal the enrollment token and/or "+
			"supply a malicious CA that this agent will trust for its entire lifetime. Prefer --gateway-fingerprint.")
	}

	var observedFingerprint string
	client := &http.Client{
		Timeout:   30 * time.Second,
		Transport: newEnrollTransport(expectedFingerprint, &observedFingerprint),
	}

	req, err := http.NewRequestWithContext(cmd.Context(), http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build enroll request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "sencai-agent/"+AgentVersion)

	// Through a proxy, say so: "enroll failed" with a proxy in the way is otherwise
	// hard to tell from a gateway that is down. Only scheme and host are printed.
	if note := enrollProxyNote(req); note != "" {
		fmt.Fprintln(os.Stderr, note)
	}

	resp, err := client.Do(req)
	if err != nil {
		// Scrub: the failure may come from a connection through a proxy whose URL
		// carries credentials.
		return fmt.Errorf("enroll request to %s failed: %s", endpoint, netproxy.Scrub(err.Error()))
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read enroll response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if msg := consentRequiredMessage(resp.StatusCode, body); msg != "" {
			return fmt.Errorf("%s", msg)
		}
		return fmt.Errorf("enroll failed: gateway returned %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}

	var er enrollResponse
	if err := json.Unmarshal(body, &er); err != nil {
		return fmt.Errorf("parse enroll response: %w", err)
	}
	if er.AgentID == "" || er.Cert == "" {
		return fmt.Errorf("enroll response missing required fields (agent_id/cert)")
	}
	// The key this host uses is the one it made. A gateway that predates CSR enrollment ignores the request, makes a
	// key itself and returns it: that still works (the key is used as given, with a warning), so an agent can be
	// updated before its gateway. A gateway that returns no key must have signed OUR key.
	keyPEM := ""
	if er.Key != "" {
		fmt.Fprintln(os.Stderr, "WARNING: this gateway does not support certificate signing requests and generated the private key of this "+
			"agent itself; update the gateway so that the key never leaves this host.")
		keyPEM = er.Key
	} else {
		if err := certMatchesKey(er.Cert, agentKey); err != nil {
			return fmt.Errorf("enroll response rejected: %w", err)
		}
		if keyPEM, err = encodeKeyPEM(agentKey); err != nil {
			return err
		}
	}

	// The certificate must be for the agent id the gateway reports: a gateway that
	// hands this host someone else's identity would otherwise have it accept that
	// agent's envelopes (aid is checked against this id).
	if err := certMatchesAgent(er.Cert, er.AgentID); err != nil {
		return fmt.Errorf("enroll response rejected: %w", err)
	}
	signingMode, err := resolveCommandSigning(enrollCommandSigning, cfg)
	if err != nil {
		return err
	}

	// Write certificates to /etc/sencai-agent/certs (0700).
	certsDir := filepath.Join(config.ConfigDir, "certs")
	if err := os.MkdirAll(certsDir, 0o700); err != nil {
		return fmt.Errorf("create certs dir %q: %w", certsDir, err)
	}

	certPath := filepath.Join(certsDir, "cert.pem")
	keyPath := filepath.Join(certsDir, "key.pem")
	caPath := filepath.Join(certsDir, "ca.pem")

	// Key 0600, certificates 0644 (public, but we keep them in a 0700 directory).
	if err := os.WriteFile(certPath, []byte(er.Cert), 0o644); err != nil {
		return fmt.Errorf("write cert: %w", err)
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM), 0o600); err != nil {
		return fmt.Errorf("write key: %w", err)
	}
	if err := os.WriteFile(caPath, []byte(er.CACert), 0o644); err != nil {
		return fmt.Errorf("write ca cert: %w", err)
	}
	// VULN-59: a pair left by an earlier certificate renewal (.prev, .new) belongs to the identity that was just replaced; its private
	// key must not linger next to the new enrolment.
	credstore.Confirm(credstore.Paths{Cert: certPath, Key: keyPath})

	newCfg := &config.Config{
		GatewayURL:     enrollGateway,
		AgentID:        er.AgentID,
		CertPath:       certPath,
		KeyPath:        keyPath,
		CACertPath:     caPath,
		Capabilities:   er.Capabilities,
		CommandSigning: signingMode,
	}
	// A re-enrollment must not drop settings the response knows nothing about.
	carryOverSettings(newCfg, cfg)
	if err := config.Save(configPath, newCfg); err != nil {
		return fmt.Errorf("save config: %w", err)
	}

	fmt.Printf("Enrollment successful.\n")
	fmt.Printf("  agent_id:               %s\n", er.AgentID)
	fmt.Printf("  gateway:                %s\n", enrollGateway)
	fmt.Printf("  gateway_cert_fingerprint: sha256:%s\n", observedFingerprint)
	fmt.Printf("  capabilities:           %s\n", strings.Join(er.Capabilities, ", "))
	fmt.Printf("  command_signing:        %s\n", signingMode)
	fmt.Printf("  config:                 %s\n", configPath)
	fmt.Printf("\nStart the agent with: sencai-agent start\n")
	return nil
}

// newEnrollTransport is the transport of the enrollment request. On first contact
// the gateway presents a self-signed certificate, so the system CAs cannot vouch for
// it: the connection is accepted only through VerifyPeerCertificate, which pins it
// to expectedFingerprint when one was given (and records what was seen in observed).
//
// It honours HTTPS_PROXY / NO_PROXY (internal/netproxy). Through a proxy the request
// is an HTTP CONNECT tunnel and the TLS handshake with the gateway happens inside
// it, so the callback still sees the GATEWAY's certificate: a proxy that terminates
// TLS itself presents a different certificate and the pin rejects it. An https://
// proxy URL is refused by netproxy, because for such a proxy net/http would run this
// same callback against the proxy's certificate.
func newEnrollTransport(expectedFingerprint string, observed *string) *http.Transport {
	return &http.Transport{
		Proxy: netproxy.ForRequest,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // TOFU bootstrap; pinned/gated via VerifyPeerCertificate below
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return fmt.Errorf("gateway presented no TLS certificate")
				}
				sum := sha256.Sum256(rawCerts[0])
				*observed = hex.EncodeToString(sum[:])
				if expectedFingerprint != "" && *observed != expectedFingerprint {
					return fmt.Errorf("gateway certificate fingerprint mismatch: expected %s, got %s — "+
						"possible MITM, refusing to enroll", expectedFingerprint, *observed)
				}
				return nil
			},
		},
	}
}

// enrollProxyNote returns a line saying which proxy the request will use, "" when
// it goes direct. A configuration that cannot be used is reported by the request
// itself, so it is not repeated here.
func enrollProxyNote(req *http.Request) string {
	p, err := netproxy.ForRequest(req)
	if err != nil || p == nil {
		return ""
	}
	return "Connecting through the HTTP proxy " + netproxy.Describe(p) + " (HTTPS_PROXY / NO_PROXY)."
}

// resolveCommandSigning picks the mode for a new config: the flag, else what the
// existing config.yaml already says, else "required" for a build that carries
// production fleet keys and "auto" for a development build (whose keys are test keys,
// so "required" would leave the agent unable to do anything).
func resolveCommandSigning(flag string, existing *config.Config) (string, error) {
	switch flag {
	case "":
	case fleetsig.ModeAuto, fleetsig.ModeRequired:
		return flag, nil
	default:
		return "", fmt.Errorf("invalid --command-signing %q: expected auto or required", flag)
	}
	if existing != nil && existing.CommandSigning != "" {
		return existing.CommandSigning, nil
	}
	if fleetsig.EmbeddedHasTestKeys() {
		return fleetsig.ModeAuto, nil
	}
	return fleetsig.ModeRequired, nil
}

// carryOverSettings copies the settings an enrollment response does not carry from the
// config that was there before (log shipping, probes, socket path...). The command
// state files are never touched by enrollment: when the agent id does not change they
// stay valid, and when it does the agent clears its per-agent state on the next start.
func carryOverSettings(dst, prev *config.Config) {
	if prev == nil {
		return
	}
	dst.LogShippingEnabled = prev.LogShippingEnabled
	dst.LokiURL = prev.LokiURL
	dst.LogFilePatterns = prev.LogFilePatterns
	dst.OrgID = prev.OrgID
	dst.DockerSocketPath = prev.DockerSocketPath
	dst.Probes = prev.Probes
}

// certMatchesAgent checks that certPEM is a certificate whose CommonName is agentID,
// which is how agent-gateway issues them.
func certMatchesAgent(certPEM, agentID string) error {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return fmt.Errorf("the issued certificate is not PEM")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("the issued certificate cannot be parsed: %w", err)
	}
	if c.Subject.CommonName != agentID {
		return fmt.Errorf("the issued certificate is for %q, but the gateway reported agent_id %q", c.Subject.CommonName, agentID)
	}
	return nil
}

// consentRequiredMessage turns the gateway's 409 root_agent_consent_required into a sentence a person can act on, or
// returns "" for any other answer. The organization has to give a written consent to the root agent for the
// environment the token was created for before a host can be enrolled; without this the user would see only a status
// code and a JSON body. Only the safe fields of the body are used, stripped of control characters (the text is printed
// on the customer's terminal).
func consentRequiredMessage(status int, body []byte) string {
	if status != http.StatusConflict {
		return ""
	}
	var b struct {
		Code        string `json:"code"`
		AcceptPage  string `json:"accept_page"`
		State       string `json:"state"`
		Environment *struct {
			Name string `json:"name"`
		} `json:"environment"`
	}
	if json.Unmarshal(body, &b) != nil || b.Code != "root_agent_consent_required" {
		return ""
	}
	clean := func(s string, max int) string {
		s = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, s)
		if len(s) > max {
			s = s[:max]
		}
		return s
	}
	env := "this enrollment"
	if b.Environment != nil && b.Environment.Name != "" {
		env = "environment " + clean(b.Environment.Name, 128)
	}
	what := "is missing"
	switch clean(b.State, 16) {
	case "outdated":
		what = "must be confirmed again (the text changed)"
	case "withdrawn":
		what = "was withdrawn"
	}
	msg := "enroll refused: the organization's consent to the root agent for " + env + " " + what + "; this host is not enrolled and the agent is not started"
	if page := clean(b.AcceptPage, 300); strings.HasPrefix(page, "https://") || strings.HasPrefix(page, "http://") {
		msg += ". Give it at " + page + " and run the same command again (the token stays valid)"
	} else {
		msg += ". Ask an owner or admin of the organization to give it in the Sencai app (Environments), then run the same command again (the token stays valid)"
	}
	return msg
}
