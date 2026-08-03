// Package cis implementuje Lynis CIS hardening scan.
// Lynis musí být nainstalován na hostiteli (obvykle: apt install lynis).
package cis

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// ScanResult obsahuje výsledky Lynis scanu.
type ScanResult struct {
	HardeningScore  int       `json:"hardening_score"` // 0-100 (z Lynis: "Hardening index : X")
	TotalTests      int       `json:"total_tests"`
	WarningCount    int       `json:"warning_count"`
	SuggestionCount int       `json:"suggestion_count"`
	Warnings        []Finding `json:"warnings,omitempty"`
	Suggestions     []Finding `json:"suggestions,omitempty"`
	Error           string    `json:"error,omitempty"`
}

// Finding je jedno Lynis varování nebo doporučení.
type Finding struct {
	ID      string `json:"id"` // Lynis test ID (např. SSH-7408)
	Message string `json:"message"`
}

// Run spustí Lynis audit a vrátí výsledky.
// Pokud Lynis není nainstalován, vrátí prázdný výsledek bez chyby.
func Run(ctx context.Context) ScanResult {
	// Ověř, jestli je Lynis dostupný.
	if _, err := exec.LookPath("lynis"); err != nil {
		return ScanResult{Error: "lynis not installed"}
	}

	cmd := exec.CommandContext(ctx,
		"lynis", "audit", "system",
		"--quiet",     // žádný interaktivní výstup
		"--no-log",    // záznamy jen na stdout
		"--no-colors", // bez ANSI kódů
		"--cronjob",   // neinteraktivní mód
	)

	out, err := cmd.CombinedOutput()
	if err != nil {
		// Lynis vrací nenulový exit kód při nalezení varování — to není chyba.
		// Skutečnou chybu poznáme podle prázdného výstupu.
		if len(out) == 0 {
			return ScanResult{Error: fmt.Sprintf("lynis failed: %v", err)}
		}
	}

	return parseLynisOutput(out)
}

func parseLynisOutput(data []byte) ScanResult {
	result := ScanResult{}
	// Sledujeme, jestli jsme vůbec narazili na souhrnné údaje — viz kontrola
	// na konci funkce (tichá nula je nebezpečnější než hlášená chyba).
	var sawScore, sawTests bool
	scanner := bufio.NewScanner(bytes.NewReader(data))

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		// Hardening score: "Hardening index : 68 [##############      ]"
		if strings.HasPrefix(line, "Hardening index") {
			parts := strings.Split(line, ":")
			if len(parts) >= 2 {
				score := strings.Fields(strings.TrimSpace(parts[1]))
				if len(score) > 0 {
					if n, err := strconv.Atoi(score[0]); err == nil {
						result.HardeningScore = n
						sawScore = true
					}
				}
			}
		}

		// Varování: "! Warning: [SSH-7408] Consider hardening SSH configuration"
		if strings.HasPrefix(line, "!") && strings.Contains(line, "Warning") {
			f := parseFindings(line)
			result.Warnings = append(result.Warnings, f)
			result.WarningCount++
		}

		// Doporučení: "* Suggestion: [SSH-7408] Consider allowing only specific users..."
		if strings.HasPrefix(line, "*") && strings.Contains(line, "Suggestion") {
			f := parseFindings(line)
			result.Suggestions = append(result.Suggestions, f)
			result.SuggestionCount++
		}

		// Počet testů: "Tests performed:  208"
		if strings.HasPrefix(line, "Tests performed") {
			parts := strings.Split(line, ":")
			if len(parts) >= 2 {
				if n, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil {
					result.TotalTests = n
					sawTests = true
				}
			}
		}
	}

	// Když Lynis vůbec nedoběhl, NESMÍME hlásit skóre 0 jako úspěšný scan.
	//
	// Konkrétní, živě reprodukovaný případ (2026-08-03): Lynis v `--cronjob`
	// režimu odmítne startovat, pokud po dřívějším přerušeném běhu zůstal PID
	// soubor ("Quitting, to prevent multiple cron jobs running at the same
	// time"). Vypíše varování, skončí s nulovým výstupem k parsování — a
	// parser bez téhle kontroly vrátil `hardening_score=0, tests=0` BEZ chyby.
	// Skóre 0 je přitom na dashboardu k nerozeznání od "tenhle stroj propadl
	// ve všech kontrolách", takže tichá nula je horší než hlášená chyba:
	// operátora navede k závěru, který je přesně opačný než realita.
	//
	// Stejná situace nastane po každém timeoutu/killu scanu (agent má vlastní
	// kontextový timeout), takže to není jednorázová anomálie z testování.
	if !sawScore && !sawTests {
		result.Error = "lynis nevrátil souhrn (hardening index ani počet testů) — scan neproběhl; " +
			"nejčastější příčina je zbylý PID soubor po přerušeném běhu (/var/run/lynis.pid)"
		result.HardeningScore = 0
		result.TotalTests = 0
	}

	return result
}

func parseFindings(line string) Finding {
	// Lynis test ID je v hranatých závorkách: [SSH-7408]
	f := Finding{Message: line}
	start := strings.Index(line, "[")
	end := strings.Index(line, "]")
	if start >= 0 && end > start {
		f.ID = line[start+1 : end]
		f.Message = strings.TrimSpace(line[end+1:])
	}
	return f
}
