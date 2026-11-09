package window

import "testing"

func TestCheck(t *testing.T) {
	const start, end = int64(1_000_000), int64(1_000_000 + 7200)
	cases := []struct {
		name      string
		now       int64
		start     int64
		end       int64
		minRemain int64
		want      string
	}{
		{"inside", start + 100, start, end, 600, ""},
		{"exactly at the start", start, start, end, 600, ""},
		{"one second before the start", start - 1, start, end, 600, OutsideWindow},
		{"exactly at the end", end, start, end, 600, OutsideWindow},
		{"after the end", end + 5, start, end, 600, OutsideWindow},
		{"too little time left", end - 599, start, end, 600, WindowTooShort},
		{"exactly the minimum left", end - 600, start, end, 600, ""},
		{"span below 60 s", start, start, start + 59, 60, Invalid},
		{"span of one minute", start, start, start + 60, 60, ""},
		{"span above 24 h", start, start, start + 86401, 600, Invalid},
		{"span of exactly 24 h", start, start, start + 86400, 600, ""},
		{"end before start", start, end, start, 600, Invalid},
		{"min remaining below 60", start, start, end, 59, Invalid},
		{"min remaining above 3600", start, start, end, 3601, Invalid},
		{"min remaining longer than the span", start, start, start + 300, 600, Invalid},
		{"zero values", 0, 0, 0, 0, Invalid},
	}
	for _, c := range cases {
		if got := Check(c.now, c.start, c.end, c.minRemain); got != c.want {
			t.Errorf("%s: Check(%d,%d,%d,%d) = %q, want %q", c.name, c.now, c.start, c.end, c.minRemain, got, c.want)
		}
	}
}

// The agent passes max(wall clock, highest authenticated iat). A wall clock set back
// cannot reopen a closed window because the larger value wins; a clock set forward closes
// the window early. Check itself only compares, so the two properties are shown here with
// the same max the verifier applies.
func TestClockSkewDirections(t *testing.T) {
	const start, end = int64(2_000_000), int64(2_000_000 + 3600)
	maxIAT := end + 10 // the backend signed something after the window had closed
	wall := start + 5  // the attacker set the clock back into the window
	eff := wall
	if maxIAT > eff {
		eff = maxIAT
	}
	if got := Check(eff, start, end, 600); got != OutsideWindow {
		t.Fatalf("a clock set back must not reopen the window: %q", got)
	}
	// A clock set forward by an hour closes the window early (fail safe).
	if got := Check(start+3600, start, end, 600); got != OutsideWindow {
		t.Fatalf("a clock set forward must close the window: %q", got)
	}
}
