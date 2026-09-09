package cis

import "testing"

// TestParseLynisOutputStalePidFileIsAnError captures the real output that Lynis
// prints when a PID file was left behind by an interrupted run (live-reproduced on
// the test VM on 2026-08-03). Without the check at the end of parseLynisOutput this
// input would pass as a "successful scan with a score of 0" — which is indistinguishable
// on the dashboard from a host that failed every single check.
func TestParseLynisOutputStalePidFileIsAnError(t *testing.T) {
	const stalePid = `Warning: PID file exists, probably another Lynis process is running.
------------------------------------------------------------------------------
If you are unsure if another Lynis process is running currently, you are advised
to stop the current process and check the process list first.

Note: Cancelling the program can leave temporary files behind
Quitting, to prevent multiple cron jobs running at the same time
`
	got := parseLynisOutput([]byte(stalePid))
	if got.Error == "" {
		t.Fatalf("stale PID output must return an error, not a silent zero; got %+v", got)
	}
	if got.HardeningScore != 0 || got.TotalTests != 0 {
		t.Errorf("on error both the score and the test count must be zero, got score=%d tests=%d", got.HardeningScore, got.TotalTests)
	}
}

// TestParseLynisOutputRealSummaryHasNoError is the counterpart above — a full
// summary must not be flagged as an error.
func TestParseLynisOutputRealSummaryHasNoError(t *testing.T) {
	const real = `  - Performing test ID SSH-7408
! Warning: [SSH-7408] Consider hardening SSH configuration
* Suggestion: [SSH-7408] Consider allowing only specific users
  Hardening index : 68 [############        ]
  Tests performed : 208
`
	got := parseLynisOutput([]byte(real))
	if got.Error != "" {
		t.Fatalf("a valid summary must not be an error: %q", got.Error)
	}
	if got.HardeningScore != 68 || got.TotalTests != 208 {
		t.Errorf("score=%d tests=%d, expected 68/208", got.HardeningScore, got.TotalTests)
	}
	if got.WarningCount != 1 || got.SuggestionCount != 1 {
		t.Errorf("warn=%d sugg=%d, expected 1/1", got.WarningCount, got.SuggestionCount)
	}
}
