package cmd

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Displays the agent's status — configuration, certificate validity, and gateway reachability",
	RunE:  runStatus,
}

func runStatus(cmd *cobra.Command, args []string) error {
	if cfg == nil {
		return errors.New("not enrolled; run 'sencai-agent enroll' first")
	}

	fmt.Printf("agent_id:      %s\n", cfg.AgentID)
	fmt.Printf("gateway_url:   %s\n", cfg.GatewayURL)
	fmt.Printf("version:       %s\n", AgentVersion)
	if in := fleetsig.Inspect(stateDir(), cfg.CommandSigning, time.Now()); in.Enforce {
		// Signed commands are enforced: config.yaml's list is not what the agent obeys.
		fmt.Printf("capabilities:  %s  (verified, signed)\n", strings.Join(in.EffectiveCaps, ", "))
		fmt.Printf("signing:       %s, enforced\n", in.Mode)
	} else if len(cfg.Capabilities) > 0 {
		fmt.Printf("capabilities:  %s\n", strings.Join(cfg.Capabilities, ", "))
		fmt.Printf("signing:       %s, not yet enforced\n", in.Mode)
	} else {
		fmt.Printf("capabilities:  (none)\n")
		fmt.Printf("signing:       %s, not yet enforced\n", in.Mode)
	}
	fmt.Printf("cert_path:     %s\n", cfg.CertPath)

	// Certificate existence and validity.
	printCertStatus(cfg.CertPath)

	// Quick TCP/TLS dial to determine gateway reachability (without a WS handshake).
	printReachability(cfg.GatewayURL)

	return nil
}

// printCertStatus prints whether the certificate exists and its NotAfter (expiry).
func printCertStatus(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Printf("cert_exists:   no\n")
		} else {
			fmt.Printf("cert_exists:   error (%v)\n", err)
		}
		return
	}
	fmt.Printf("cert_exists:   yes\n")

	block, _ := pem.Decode(data)
	if block == nil {
		fmt.Printf("cert_expiry:   error (no PEM block)\n")
		return
	}
	crt, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		fmt.Printf("cert_expiry:   error (%v)\n", err)
		return
	}

	remaining := time.Until(crt.NotAfter)
	status := ""
	if remaining < 0 {
		status = " (EXPIRED)"
	} else if remaining < 7*24*time.Hour {
		status = " (expiring soon)"
	}
	fmt.Printf("cert_expiry:   %s%s\n", crt.NotAfter.UTC().Format(time.RFC3339), status)
}

// printReachability performs a TCP dial to the host:port derived from the gateway URL.
func printReachability(gateway string) {
	addr, err := hostPort(gateway)
	if err != nil {
		fmt.Printf("reachable:     unknown (%v)\n", err)
		return
	}

	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		fmt.Printf("reachable:     no (%v)\n", err)
		return
	}
	_ = conn.Close()
	fmt.Printf("reachable:     yes (%s)\n", addr)
}

// hostPort derives "host:port" from the gateway URL; fills in the default port based on the scheme.
func hostPort(gateway string) (string, error) {
	u, err := url.Parse(gateway)
	if err != nil {
		return "", fmt.Errorf("parse gateway URL: %w", err)
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("gateway URL has no host")
	}
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "https", "wss":
			port = "443"
		case "http", "ws":
			port = "80"
		default:
			return "", fmt.Errorf("unknown scheme %q and no explicit port", u.Scheme)
		}
	}
	return net.JoinHostPort(host, port), nil
}
