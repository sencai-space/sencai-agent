// Package logshipper collects logs from journald and files and ships them to Loki.
// Logs are passed through PII redaction before being sent.
package logshipper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/sencai/sencai-agent/internal/config"
)

// piiPatterns contains the regular expressions used to redact sensitive data.
var piiPatterns = []*regexp.Regexp{
	regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`), // email
	regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`),                          // IPv4
	regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b`),             // MAC address
	regexp.MustCompile(`(?i)(?:password|passwd|secret|token|key)[=: ]+\S+`),    // credentials
	regexp.MustCompile(`\b\d{16}\b`),                                           // credit card (16-digit)
}

// RedactPII replaces every occurrence of sensitive data in the text with a placeholder string.
func RedactPII(text string) string {
	for _, p := range piiPatterns {
		text = p.ReplaceAllString(text, "[REDACTED]")
	}
	return text
}

// LogEntry is a single log line prepared for Loki.
type LogEntry struct {
	Timestamp int64 // Unix nanoseconds
	Line      string
}

// CollectJournal collects logs from the systemd journal for the last N minutes.
func CollectJournal(ctx context.Context, since time.Duration) ([]LogEntry, error) {
	sinceStr := fmt.Sprintf("-%ds", int(since.Seconds()))
	cmd := exec.CommandContext(ctx, "journalctl", "--no-pager", "--output=short-iso", "--since="+sinceStr)
	out, err := cmd.Output()
	if err != nil {
		// journalctl not found or no entries — this is not an error
		if strings.Contains(err.Error(), "executable file not found") {
			return nil, nil
		}
		return nil, fmt.Errorf("journalctl: %w", err)
	}
	return parseLines(out), nil
}

// CollectFiles collects logs from files matching the patterns (glob).
func CollectFiles(ctx context.Context, patterns []string, lastRun time.Time) ([]LogEntry, error) {
	var entries []LogEntry
	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		for _, path := range matches {
			info, err := os.Stat(path)
			if err != nil || info.ModTime().Before(lastRun) {
				continue
			}
			f, err := os.Open(path)
			if err != nil {
				continue
			}
			scanner := bufio.NewScanner(f)
			scanner.Buffer(make([]byte, 64*1024), 64*1024)
			for scanner.Scan() {
				if ctx.Err() != nil {
					f.Close()
					return entries, nil
				}
				entries = append(entries, LogEntry{
					Timestamp: time.Now().UnixNano(),
					Line:      scanner.Text(),
				})
			}
			f.Close()
		}
	}
	return entries, nil
}

func parseLines(data []byte) []LogEntry {
	var entries []LogEntry
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		entries = append(entries, LogEntry{
			Timestamp: time.Now().UnixNano(),
			Line:      line,
		})
	}
	return entries
}

// PushToLoki sends the entries to the Loki HTTP API.
// Uses the Loki push API: POST /loki/api/v1/push
func PushToLoki(ctx context.Context, lokiURL, agentID, orgID string, entries []LogEntry) error {
	if len(entries) == 0 {
		return nil
	}

	// PII redaction before sending.
	values := make([][]string, 0, len(entries))
	for _, e := range entries {
		line := RedactPII(e.Line)
		values = append(values, []string{fmt.Sprintf("%d", e.Timestamp), line})
	}

	// Loki push format.
	payload := map[string]any{
		"streams": []map[string]any{
			{
				"stream": map[string]string{
					"job":      "sencai-agent",
					"agent_id": agentID,
					"org_id":   orgID,
				},
				"values": values,
			},
		},
	}

	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal loki payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, lokiURL+"/loki/api/v1/push", bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	// Loki multi-tenant: X-Scope-OrgID header.
	if orgID != "" {
		req.Header.Set("X-Scope-OrgID", orgID)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("loki push: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("loki push: status %d", resp.StatusCode)
	}
	return nil
}

// DefaultFilePatterns returns the default file patterns for log collection.
func DefaultFilePatterns() []string {
	return []string{
		"/var/log/syslog",
		"/var/log/messages",
		"/var/log/*.log",
	}
}

// hasCapability returns true if caps contains item (exact match).
// A small local duplicate of internal/ws's function of the same name — log shipping
// doesn't need to share a package with the WS client just for one comparison
// function; see shipOnce's doc comment below for why this package
// checks capabilities at all.
func hasCapability(caps []string, item string) bool {
	for _, c := range caps {
		if c == item {
			return true
		}
	}
	return false
}

// shipOnce performs a single collect+send cycle for logs. Extracted from RunShipper's
// loop (same rationale as selectDueProbes in internal/ws/client.go) —
// so the capability/enabled gating can be verified directly by tests, without waiting for
// RunShipper's 5-minute ticker. Returns the new lastRun timestamp, which the calling
// loop passes into the next call.
//
// Gating (F6.FLEET.01 — capability.LogShippingEnabled and
// log_shipping:system/log_shipping:app previously existed in the whitelist, but nothing
// checked them):
//   - cfg.LogShippingEnabled must be true (ANDed with a non-empty LokiURL, which
//     RunShipper already checks before entering the loop) — an explicit opt-in,
//     the same deny-by-default discipline as the rest of the agent.
//   - "log_shipping:system" gates collection from journald (CollectJournal).
//   - "log_shipping:app" gates collection from files (CollectFiles) —
//     independently of the system capability, symmetric to how
//     "quarantine:isolate"/"quarantine:release" don't grant one another.
func shipOnce(ctx context.Context, cfg *config.Config, lastRun time.Time) time.Time {
	return shipOnceWithCaps(ctx, cfg, cfg.Capabilities, lastRun)
}

// shipOnceWithCaps is shipOnce with an explicit capability set (the agent passes
// the verified one once it enforces signed commands).
func shipOnceWithCaps(ctx context.Context, cfg *config.Config, caps []string, lastRun time.Time) time.Time {
	if !cfg.LogShippingEnabled {
		log.Printf("log shipping: log_shipping_enabled is false — skipping this cycle")
		return lastRun
	}

	var entries []LogEntry
	if hasCapability(caps, "log_shipping:system") {
		journalEntries, err := CollectJournal(ctx, 5*time.Minute)
		if err != nil {
			log.Printf("log shipping: journal collect error: %v", err)
		}
		entries = append(entries, journalEntries...)
	}
	if hasCapability(caps, "log_shipping:app") {
		fileEntries, _ := CollectFiles(ctx, cfg.LogFilePatterns, lastRun)
		entries = append(entries, fileEntries...)
	}
	newLastRun := time.Now()

	if len(entries) > 0 {
		if err := PushToLoki(ctx, cfg.LokiURL, cfg.AgentID, cfg.OrgID, entries); err != nil {
			log.Printf("log shipping: loki push error: %v", err)
		} else {
			log.Printf("log shipping: pushed %d entries to loki", len(entries))
		}
	}
	return newLastRun
}

// RunShipper starts the log shipping loop — call it as a goroutine.
// Returns immediately if cfg.LokiURL is empty — unchanged from the
// previous behavior, LokiURL remains the "is log shipping configured at all"
// gate. cfg.LogShippingEnabled and the log_shipping:system/log_shipping:app
// capabilities gate EVERY cycle individually (see shipOnce) — read again on
// every iteration, so a capabilities_update delivered at runtime
// (internal/ws) takes effect without restarting the agent, because cfg is a
// shared pointer with ws.Client.
func RunShipper(ctx context.Context, cfg *config.Config) {
	RunShipperWithCaps(ctx, cfg, nil)
}

// RunShipperWithCaps is RunShipper with a capability source: caps is called on
// every cycle. nil means cfg.Capabilities (the legacy, unsigned set).
func RunShipperWithCaps(ctx context.Context, cfg *config.Config, caps func() []string) {
	if cfg == nil || cfg.LokiURL == "" {
		return
	}
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	var lastRun time.Time
	for {
		current := cfg.Capabilities
		if caps != nil {
			current = caps()
		}
		lastRun = shipOnceWithCaps(ctx, cfg, current, lastRun)

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
