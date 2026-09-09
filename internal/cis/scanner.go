// Package cis implements the Lynis CIS hardening scan.
// Lynis must be installed on the host (usually: apt install lynis).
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

// ScanResult contains the results of a Lynis scan.
type ScanResult struct {
	HardeningScore  int       `json:"hardening_score"` // 0-100 (from Lynis: "Hardening index : X")
	TotalTests      int       `json:"total_tests"`
	WarningCount    int       `json:"warning_count"`
	SuggestionCount int       `json:"suggestion_count"`
	Warnings        []Finding `json:"warnings,omitempty"`
	Suggestions     []Finding `json:"suggestions,omitempty"`
	Error           string    `json:"error,omitempty"`
}

// Finding is a single Lynis warning or suggestion.
type Finding struct {
	ID      string `json:"id"` // Lynis test ID (e.g. SSH-7408)
	Message string `json:"message"`
}

// Run runs a Lynis audit and returns the results.
// If Lynis is not installed, it returns an empty result without an error.
func Run(ctx context.Context) ScanResult {
	// Check whether Lynis is available.
	if _, err := exec.LookPath("lynis"); err != nil {
		return ScanResult{Error: "lynis not installed"}
	}

	cmd := exec.CommandContext(ctx,
		"lynis", "audit", "system",
		"--quiet",     // no interactive output
		"--no-log",    // records to stdout only
		"--no-colors", // no ANSI codes
		"--cronjob",   // non-interactive mode
	)

	out, err := cmd.CombinedOutput()
	if err != nil {
		// Lynis returns a non-zero exit code when it finds warnings — that is not an error.
		// We recognize a real error by an empty output.
		if len(out) == 0 {
			return ScanResult{Error: fmt.Sprintf("lynis failed: %v", err)}
		}
	}

	return parseLynisOutput(out)
}

func parseLynisOutput(data []byte) ScanResult {
	result := ScanResult{}
	// We track whether we ever encountered the summary data at all — see the check
	// at the end of the function (a silent zero is more dangerous than a reported error).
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

		// Warning: "! Warning: [SSH-7408] Consider hardening SSH configuration"
		if strings.HasPrefix(line, "!") && strings.Contains(line, "Warning") {
			f := parseFindings(line)
			result.Warnings = append(result.Warnings, f)
			result.WarningCount++
		}

		// Suggestion: "* Suggestion: [SSH-7408] Consider allowing only specific users..."
		if strings.HasPrefix(line, "*") && strings.Contains(line, "Suggestion") {
			f := parseFindings(line)
			result.Suggestions = append(result.Suggestions, f)
			result.SuggestionCount++
		}

		// Test count: "Tests performed:  208"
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

	// When Lynis did not actually complete, we MUST NOT report a score of 0 as a
	// successful scan.
	//
	// A concrete, live-reproduced case (2026-08-03): Lynis in `--cronjob`
	// mode refuses to start if a PID file was left behind by an earlier
	// interrupted run ("Quitting, to prevent multiple cron jobs running at the same
	// time"). It prints a warning and exits with an empty output to parse — and
	// the parser, without this check, returned `hardening_score=0, tests=0` WITHOUT
	// an error. A score of 0 on the dashboard is indistinguishable from "this host
	// failed every single check", so a silent zero is worse than a reported error:
	// it leads the operator to a conclusion that is the exact opposite of reality.
	//
	// The same situation occurs after every scan timeout/kill (the agent has its own
	// context timeout), so this is not a one-off testing anomaly.
	if !sawScore && !sawTests {
		result.Error = "lynis did not return a summary (neither hardening index nor test count) — the scan did not complete; " +
			"the most common cause is a leftover PID file from an interrupted run (/var/run/lynis.pid)"
		result.HardeningScore = 0
		result.TotalTests = 0
	}

	return result
}

func parseFindings(line string) Finding {
	// The Lynis test ID is in square brackets: [SSH-7408]
	f := Finding{Message: line}
	start := strings.Index(line, "[")
	end := strings.Index(line, "]")
	if start >= 0 && end > start {
		f.ID = line[start+1 : end]
		f.Message = strings.TrimSpace(line[end+1:])
	}
	return f
}
