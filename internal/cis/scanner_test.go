package cis

import "testing"

// TestParseLynisOutputStalePidFileIsAnError zachycuje reálný výstup, který Lynis
// vypíše, když po přerušeném běhu zůstal PID soubor (živě reprodukováno na
// testovací VM 2026-08-03). Bez kontroly na konci parseLynisOutput tenhle vstup
// projde jako "úspěšný scan se skóre 0" — což je na dashboardu k nerozeznání od
// stroje, který propadl ve všech kontrolách.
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
		t.Fatalf("stale PID výstup musí vrátit chybu, ne tichou nulu; dostal jsem %+v", got)
	}
	if got.HardeningScore != 0 || got.TotalTests != 0 {
		t.Errorf("při chybě musí být skóre i počet testů nulové, dostal jsem score=%d tests=%d", got.HardeningScore, got.TotalTests)
	}
}

// TestParseLynisOutputRealSummaryHasNoError je protipól výše — plný souhrn se
// nesmí označit za chybu.
func TestParseLynisOutputRealSummaryHasNoError(t *testing.T) {
	const real = `  - Performing test ID SSH-7408
! Warning: [SSH-7408] Consider hardening SSH configuration
* Suggestion: [SSH-7408] Consider allowing only specific users
  Hardening index : 68 [############        ]
  Tests performed : 208
`
	got := parseLynisOutput([]byte(real))
	if got.Error != "" {
		t.Fatalf("platný souhrn nesmí být chyba: %q", got.Error)
	}
	if got.HardeningScore != 68 || got.TotalTests != 208 {
		t.Errorf("score=%d tests=%d, čekal jsem 68/208", got.HardeningScore, got.TotalTests)
	}
	if got.WarningCount != 1 || got.SuggestionCount != 1 {
		t.Errorf("warn=%d sugg=%d, čekal jsem 1/1", got.WarningCount, got.SuggestionCount)
	}
}
