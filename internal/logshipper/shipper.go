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

	"github.com/sencai/sencai-agent/internal/config"
)

// piiPatterns obsahuje regulární výrazy pro redakci citlivých dat.
var piiPatterns = []*regexp.Regexp{
	regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`), // email
	regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`),                          // IPv4
	regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b`),             // MAC address
	regexp.MustCompile(`(?i)(?:password|passwd|secret|token|key)[=: ]+\S+`),    // credentials
	regexp.MustCompile(`\b\d{16}\b`),                                           // credit card (16-digit)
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
	Timestamp int64 // Unix nanoseconds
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

// hasCapability vrátí true, pokud caps obsahuje item (přesná shoda).
// Malý lokální duplikát internal/ws's stejnojmenné funkce — log shipping
// nepotřebuje sdílet balíček s WS klientem jen kvůli jedné porovnávací
// funkci, viz shipOnce's doc comment níže pro důvod, proč tenhle balíček
// vůbec capabilities kontroluje.
func hasCapability(caps []string, item string) bool {
	for _, c := range caps {
		if c == item {
			return true
		}
	}
	return false
}

// shipOnce provede jeden cyklus sběru+odeslání logů. Vytčeno z RunShipper's
// smyčky (stejné zdůvodnění jako selectDueProbes v internal/ws/client.go) —
// aby šlo capability/enabled gating ověřit testy přímo, bez čekání na
// 5-minutový tiker RunShipper. Vrací nový lastRun timestamp, který volající
// smyčka předá do dalšího volání.
//
// Gating (F6.FLEET.01 — dřív capability.LogShippingEnabled i
// log_shipping:system/log_shipping:app ve whitelistu existovaly, ale nic je
// nekontrolovalo):
//   - cfg.LogShippingEnabled musí být true (AND s neprázdným LokiURL, které
//     RunShipper už kontroluje před vstupem do smyčky) — explicitní opt-in,
//     stejná deny-by-default disciplína jako zbytek agenta.
//   - "log_shipping:system" gatuje sběr z journald (CollectJournal).
//   - "log_shipping:app" gatuje sběr ze souborů (CollectFiles) —
//     nezávisle na system capabilitě, symetricky k tomu, jak
//     "quarantine:isolate"/"quarantine:release" negrantují jedna druhou.
func shipOnce(ctx context.Context, cfg *config.Config, lastRun time.Time) time.Time {
	if !cfg.LogShippingEnabled {
		log.Printf("log shipping: log_shipping_enabled is false — skipping this cycle")
		return lastRun
	}

	var entries []LogEntry
	if hasCapability(cfg.Capabilities, "log_shipping:system") {
		journalEntries, err := CollectJournal(ctx, 5*time.Minute)
		if err != nil {
			log.Printf("log shipping: journal collect error: %v", err)
		}
		entries = append(entries, journalEntries...)
	}
	if hasCapability(cfg.Capabilities, "log_shipping:app") {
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

// RunShipper spouští smyčku odesílání logů — volat jako goroutinu.
// Vrátí se okamžitě pokud cfg.LokiURL je prázdné — beze změny oproti
// dřívějšímu chování, LokiURL zůstává tou "je log shipping vůbec
// nakonfigurovaný" branou. cfg.LogShippingEnabled a
// log_shipping:system/log_shipping:app capabilities gatují KAŽDÝ cyklus
// zvlášť (viz shipOnce) — čteny znovu na každé iteraci, takže se
// capabilities_update doručený za běhu (internal/ws) projeví bez restartu
// agenta, protože cfg je sdílený ukazatel s ws.Client.
func RunShipper(ctx context.Context, cfg *config.Config) {
	if cfg == nil || cfg.LokiURL == "" {
		return
	}
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	var lastRun time.Time
	for {
		lastRun = shipOnce(ctx, cfg, lastRun)

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
