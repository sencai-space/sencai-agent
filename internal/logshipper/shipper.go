// Package logshipper sbírá logy z journald a souborů a odesílá je do Loki.
// Logy jsou před odesláním prochozeny PII redakcí.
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
)

// piiPatterns obsahuje regulární výrazy pro redakci citlivých dat.
var piiPatterns = []*regexp.Regexp{
	regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`),  // email
	regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`),                             // IPv4
	regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b`),               // MAC address
	regexp.MustCompile(`(?i)(?:password|passwd|secret|token|key)[=: ]+\S+`),        // credentials
	regexp.MustCompile(`\b\d{16}\b`),                                                // credit card (16-digit)
}

// RedactPII nahradí všechny výskyty citlivých dat v textu zástupným řetězcem.
func RedactPII(text string) string {
	for _, p := range piiPatterns {
		text = p.ReplaceAllString(text, "[REDACTED]")
	}
	return text
}

// LogEntry je jeden řádek logu připravený pro Loki.
type LogEntry struct {
	Timestamp int64  // Unix nanoseconds
	Line      string
}

// CollectJournal sbírá logy z systemd journalu za poslední N minut.
func CollectJournal(ctx context.Context, since time.Duration) ([]LogEntry, error) {
	sinceStr := fmt.Sprintf("-%ds", int(since.Seconds()))
	cmd := exec.CommandContext(ctx, "journalctl", "--no-pager", "--output=short-iso", "--since="+sinceStr)
	out, err := cmd.Output()
	if err != nil {
		// journalctl nenalezeno nebo žádné záznamy — nejedná se o chybu
		if strings.Contains(err.Error(), "executable file not found") {
			return nil, nil
		}
		return nil, fmt.Errorf("journalctl: %w", err)
	}
	return parseLines(out), nil
}

// CollectFiles sbírá logy ze souborů odpovídajících vzorům (glob).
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

// PushToLoki odešle záznamy do Loki HTTP API.
// Používá Loki push API: POST /loki/api/v1/push
func PushToLoki(ctx context.Context, lokiURL, agentID, orgID string, entries []LogEntry) error {
	if len(entries) == 0 {
		return nil
	}

	// Redakce PII před odesláním.
	values := make([][]string, 0, len(entries))
	for _, e := range entries {
		line := RedactPII(e.Line)
		values = append(values, []string{fmt.Sprintf("%d", e.Timestamp), line})
	}

	// Loki push formát.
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

// DefaultFilePatterns vrací výchozí vzory souborů pro sběr logů.
func DefaultFilePatterns() []string {
	return []string{
		"/var/log/syslog",
		"/var/log/messages",
		"/var/log/*.log",
	}
}

// RunShipper spouští smyčku odesílání logů — volat jako goroutinu.
// Vrátí se okamžitě pokud lokiURL je prázdné.
func RunShipper(ctx context.Context, lokiURL, agentID, orgID string, filePatterns []string) {
	if lokiURL == "" {
		return
	}
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	var lastRun time.Time
	for {
		journalEntries, err := CollectJournal(ctx, 5*time.Minute)
		if err != nil {
			log.Printf("log shipping: journal collect error: %v", err)
		}
		fileEntries, _ := CollectFiles(ctx, filePatterns, lastRun)
		lastRun = time.Now()

		entries := append(journalEntries, fileEntries...)
		if len(entries) > 0 {
			if err := PushToLoki(ctx, lokiURL, agentID, orgID, entries); err != nil {
				log.Printf("log shipping: loki push error: %v", err)
			} else {
				log.Printf("log shipping: pushed %d entries to loki", len(entries))
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
