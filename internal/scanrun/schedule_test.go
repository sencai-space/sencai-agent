package scanrun

import (
	"context"
	"sync"
	"testing"
	"time"
)

// fakeClock is a clock the test drives: After registers a timer, Advance fires the
// timers that are due. No real time passes.
type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	waiters []*fakeWaiter
}

type fakeWaiter struct {
	at time.Time
	ch chan time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1790000000, 0)} }

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fakeClock) After(d time.Duration) <-chan time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := &fakeWaiter{at: f.now.Add(d), ch: make(chan time.Time, 1)}
	f.waiters = append(f.waiters, w)
	return w.ch
}

// Advance moves time forward and fires every timer that became due, in order.
func (f *fakeClock) Advance(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	now := f.now
	var due, keep []*fakeWaiter
	for _, w := range f.waiters {
		if !w.at.After(now) {
			due = append(due, w)
		} else {
			keep = append(keep, w)
		}
	}
	f.waiters = keep
	f.mu.Unlock()
	for _, w := range due {
		w.ch <- now
	}
}

// pending is how many timers are registered and not yet fired.
func (f *fakeClock) pending() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.waiters)
}

// waitPending blocks until the goroutine under test has registered n timers.
func (f *fakeClock) waitPending(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for f.pending() != n && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if f.pending() != n {
		t.Fatalf("%d timers pending, want %d", f.pending(), n)
	}
}

// requests counts how often the runner was asked, by counting job starts.
type scheduleRig struct {
	clk   *fakeClock
	up    chan struct{}
	r     *Runner
	runs  chan struct{}
	done  chan struct{}
	ctx   context.Context
	stop  context.CancelFunc
	sched Schedule
}

func newScheduleRig(t *testing.T, sched Schedule) *scheduleRig {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	g := &scheduleRig{clk: newFakeClock(), up: make(chan struct{}), runs: make(chan struct{}, 32), done: make(chan struct{}), ctx: ctx, stop: cancel, sched: sched}
	g.r = New(ctx, "inventory", func(context.Context) { g.runs <- struct{}{} })
	t.Cleanup(cancel)
	go func() { defer close(g.done); Periodic(ctx, g.clk, g.up, sched, g.r) }()
	return g
}

// expectRuns waits for exactly n job starts and then checks no more arrive.
func (g *scheduleRig) expectRuns(t *testing.T, n int, what string) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-g.runs:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: run %d of %d never started", what, i+1, n)
		}
	}
	select {
	case <-g.runs:
		t.Fatalf("%s: more than %d runs started", what, n)
	case <-time.After(60 * time.Millisecond):
	}
}

func testSchedule(first, jitter, fallback time.Duration) Schedule {
	return Schedule{First: first, Jitter: jitter, Fallback: fallback, Interval: 24 * time.Hour, jitterFn: func(max time.Duration) time.Duration { return max }}
}

// The jitter spreads the first scans of a fleet over [First, 2*First] after the first
// gateway connection and spreads each later scan over [24 h, 24 h + 5 %]: thousands of
// agents behind one gateway must not scan in the same second, and must not drift back
// into phase after a restart storm.
func TestNewScheduleJittersTheFirstScanOverAWholeFirstDelayAndTheIntervalByFivePercent(t *testing.T) {
	s := NewSchedule(60*time.Second, FallbackInventory)
	if s.First != 60*time.Second || s.Jitter != 60*time.Second {
		t.Fatalf("first %v jitter %v, want 60s and 60s: the first scan lands in [First, 2*First]", s.First, s.Jitter)
	}
	if s.Interval != DefaultInterval || s.IntervalJitter != DefaultInterval/20 {
		t.Fatalf("interval %v jitter %v, want 24h and 5%% of it (%v)", s.Interval, s.IntervalJitter, DefaultInterval/20)
	}
	if s.Fallback != FallbackInventory {
		t.Fatalf("fallback %v, want %v", s.Fallback, FallbackInventory)
	}
}

func TestTheDefaultFirstScansLandInTheDocumentedWindows(t *testing.T) {
	d, _ := ResolveFirstDelays(0, 0, 0, func(string) string { return "" })
	for name, tc := range map[string]struct {
		first    time.Duration
		min, max time.Duration
	}{
		"inventory": {d.Inventory, 60 * time.Second, 120 * time.Second},
		"patches":   {d.Patches, 120 * time.Second, 240 * time.Second},
		"cis":       {d.CIS, 180 * time.Second, 360 * time.Second},
	} {
		s := NewSchedule(tc.first, time.Hour).normalised()
		lo, hi := s.First, s.First+s.Jitter
		if lo != tc.min || hi != tc.max {
			t.Errorf("%s: window [%v, %v], want [%v, %v]", name, lo, hi, tc.min, tc.max)
		}
	}
}

// The real jitter source covers the whole range, not a few seconds of it and not one
// value: 4000 draws for a 60 s window must reach both thirds and never leave it.
func TestTheRandomJitterSpreadsOverTheWholeWindow(t *testing.T) {
	s := NewSchedule(60*time.Second, time.Hour).normalised()
	var lo, mid, hi int
	seen := map[time.Duration]struct{}{}
	for i := 0; i < 4000; i++ {
		j := s.jitterFn(s.Jitter)
		if j < 0 || j > 60*time.Second {
			t.Fatalf("jitter %v is outside [0, 60s]", j)
		}
		seen[j] = struct{}{}
		switch {
		case j < 20*time.Second:
			lo++
		case j < 40*time.Second:
			mid++
		default:
			hi++
		}
	}
	if lo < 600 || mid < 600 || hi < 600 {
		t.Fatalf("draws per third %d / %d / %d: the jitter does not cover the window", lo, mid, hi)
	}
	if len(seen) < 1000 {
		t.Fatalf("only %d distinct jitters in 4000 draws", len(seen))
	}
}

func TestTheFirstScanIsDueAtMostTwiceTheFirstDelayAfterTheConnection(t *testing.T) {
	s := testSchedule(60*time.Second, 60*time.Second, 10*time.Minute) // the fake jitter returns the maximum
	g := newScheduleRig(t, s)
	g.clk.waitPending(t, 1)
	close(g.up)
	g.clk.waitPending(t, 2)
	g.clk.Advance(119 * time.Second)
	g.expectRuns(t, 0, "a second before the end of the jitter window")
	g.clk.Advance(time.Second)
	g.expectRuns(t, 1, "first scan at First plus the whole jitter")
}

func TestTheFirstScanDrawsItsJitterFromTheFirstDelayAndTheIntervalFromItsFivePercent(t *testing.T) {
	var asked []time.Duration
	var mu sync.Mutex
	s := NewSchedule(120*time.Second, 30*time.Minute)
	s.jitterFn = func(max time.Duration) time.Duration {
		mu.Lock()
		asked = append(asked, max)
		mu.Unlock()
		return 0
	}
	g := newScheduleRig(t, s)
	g.clk.waitPending(t, 1)
	close(g.up)
	g.clk.waitPending(t, 2)
	g.clk.Advance(120 * time.Second)
	g.expectRuns(t, 1, "first scan with zero jitter")
	g.clk.waitPending(t, 2)
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 2 || asked[0] != 120*time.Second || asked[1] != 72*time.Minute {
		t.Fatalf("jitter maxima asked for %v, want [2m0s 1h12m0s]", asked)
	}
}

func TestLaterScansAreSpreadByUpToFivePercentOfTheInterval(t *testing.T) {
	s := NewSchedule(60*time.Second, 10*time.Minute)
	s.jitterFn = func(max time.Duration) time.Duration { return max } // the worst case: all of it
	g := newScheduleRig(t, s)
	g.clk.waitPending(t, 1)
	close(g.up)
	g.clk.waitPending(t, 2)
	g.clk.Advance(120 * time.Second)
	g.expectRuns(t, 1, "first scan")
	g.clk.waitPending(t, 2)
	g.clk.Advance(24 * time.Hour)
	g.expectRuns(t, 0, "24 h after the first scan is no longer enough: the interval carries its jitter")
	g.clk.Advance(71*time.Minute + 59*time.Second)
	g.expectRuns(t, 0, "a second before 24 h plus 5 %")
	g.clk.Advance(time.Second)
	g.expectRuns(t, 1, "second scan at 24 h plus the whole jitter")
}

func TestNothingRunsBeforeTheGatewayConnectionIsUp(t *testing.T) {
	g := newScheduleRig(t, testSchedule(60*time.Second, 5*time.Second, 10*time.Minute))
	g.clk.waitPending(t, 1) // only the fallback timer
	g.clk.Advance(9 * time.Minute)
	g.expectRuns(t, 0, "before the connection and before the fallback")
}

func TestTheFirstScanRunsFirstDelayPlusJitterAfterTheConnection(t *testing.T) {
	g := newScheduleRig(t, testSchedule(60*time.Second, 5*time.Second, 10*time.Minute))
	g.clk.waitPending(t, 1)
	g.clk.Advance(30 * time.Second) // the connection comes up 30 s after the start
	close(g.up)
	g.clk.waitPending(t, 2) // fallback + first-scan timer

	g.clk.Advance(64 * time.Second) // 1 s short of 60 s + 5 s jitter
	g.expectRuns(t, 0, "one second before the first scan is due")
	g.clk.Advance(time.Second)
	g.expectRuns(t, 1, "first scan")
}

func TestJitterOfZeroFiresAtExactlyTheFirstDelay(t *testing.T) {
	s := testSchedule(120*time.Second, 5*time.Second, 5*time.Minute)
	s.jitterFn = func(time.Duration) time.Duration { return 0 }
	g := newScheduleRig(t, s)
	g.clk.waitPending(t, 1)
	close(g.up)
	g.clk.waitPending(t, 2)
	g.clk.Advance(119 * time.Second)
	g.expectRuns(t, 0, "patch scan before its 2 minutes")
	g.clk.Advance(time.Second)
	g.expectRuns(t, 1, "patch scan at 2 minutes")
}

func TestLaterScansKeepTheDailyCadence(t *testing.T) {
	g := newScheduleRig(t, testSchedule(60*time.Second, 0, 10*time.Minute))
	g.clk.waitPending(t, 1)
	close(g.up)
	g.clk.waitPending(t, 2)
	g.clk.Advance(60 * time.Second)
	g.expectRuns(t, 1, "first")
	g.clk.waitPending(t, 2) // fallback (stale) + the 24 h timer
	g.clk.Advance(23*time.Hour + 59*time.Minute)
	g.expectRuns(t, 0, "a minute before the day is over")
	g.clk.Advance(time.Minute)
	g.expectRuns(t, 1, "second, 24 h after the first")
	g.clk.waitPending(t, 1)
	g.clk.Advance(24 * time.Hour)
	g.expectRuns(t, 1, "third")
}

// A gateway that is unreachable must not stop the host from being scanned: the old
// process-start timer still fires, and the result goes to the spool.
func TestWithoutAConnectionTheOldProcessStartDeadlineStillScans(t *testing.T) {
	g := newScheduleRig(t, testSchedule(60*time.Second, 5*time.Second, 10*time.Minute))
	g.clk.waitPending(t, 1)
	g.clk.Advance(10 * time.Minute)
	g.expectRuns(t, 1, "fallback")
}

func TestAConnectionThatComesUpAfterTheFallbackDoesNotScanTwice(t *testing.T) {
	g := newScheduleRig(t, testSchedule(60*time.Second, 0, 10*time.Minute))
	g.clk.waitPending(t, 1)
	g.clk.Advance(10 * time.Minute)
	g.expectRuns(t, 1, "fallback")
	close(g.up)
	g.clk.Advance(2 * time.Minute)
	g.expectRuns(t, 0, "after a late connection")
}

// An operator who configured a first delay longer than the fallback must get it: the
// fallback never shortens a configured delay.
func TestTheFallbackNeverShortensAConfiguredFirstDelay(t *testing.T) {
	s := testSchedule(20*time.Minute, 0, 10*time.Minute)
	got := s.normalised()
	if got.Fallback < 20*time.Minute {
		t.Fatalf("fallback %v is shorter than the configured first delay of 20m", got.Fallback)
	}
}

// The first scan falls due while an on-demand scan is still running: it is coalesced
// (one follow-up that starts after the due moment), never run side by side.
func TestAScanDueWhileAnotherRunsIsCoalescedNotRunInParallel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	clk := newFakeClock()
	up := make(chan struct{})
	hold := make(chan struct{})
	started := make(chan struct{}, 8)
	var mu sync.Mutex
	active, maxActive := 0, 0
	r := New(ctx, "inventory", func(context.Context) {
		mu.Lock()
		active++
		if active > maxActive {
			maxActive = active
		}
		mu.Unlock()
		started <- struct{}{}
		<-hold
		mu.Lock()
		active--
		mu.Unlock()
	})
	go Periodic(ctx, clk, up, testSchedule(60*time.Second, 0, 10*time.Minute), r)
	clk.waitPending(t, 1)

	if r.Request() != Started { // the on-demand scan
		t.Fatal("the on-demand request should have started a run")
	}
	<-started
	close(up)
	clk.waitPending(t, 2)
	clk.Advance(60 * time.Second) // the first scan falls due while the run is active
	deadline := time.Now().Add(2 * time.Second)
	for r.Runs() < 1 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	select {
	case <-started:
		t.Fatal("a second run started while the first was active")
	case <-time.After(80 * time.Millisecond):
	}
	hold <- struct{}{} // the first run ends: the queued follow-up starts
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("the coalesced follow-up never started")
	}
	hold <- struct{}{}
	deadline = time.Now().Add(2 * time.Second)
	for r.Running() && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if maxActive != 1 || r.Runs() != 2 {
		t.Fatalf("max %d active, %d runs; want 1 and 2", maxActive, r.Runs())
	}
}

func TestShuttingDownBeforeTheFirstScanStopsTheLoop(t *testing.T) {
	g := newScheduleRig(t, testSchedule(60*time.Second, 5*time.Second, 10*time.Minute))
	g.clk.waitPending(t, 1)
	g.stop()
	select {
	case <-g.done:
	case <-time.After(3 * time.Second):
		t.Fatal("Periodic did not return after the context ended")
	}
	g.expectRuns(t, 0, "after shutdown")
}

func TestDefaultsAreSixtySecondsTwoMinutesThreeMinutes(t *testing.T) {
	d, warns := ResolveFirstDelays(0, 0, 0, func(string) string { return "" })
	if len(warns) != 0 {
		t.Fatalf("warnings for defaults: %v", warns)
	}
	if d.Inventory != 60*time.Second || d.Patches != 2*time.Minute || d.CIS != 3*time.Minute {
		t.Fatalf("defaults %+v, want 60s / 2m / 3m", d)
	}
}

func TestConfigValuesReplaceTheDefaultsAndEnvReplacesConfig(t *testing.T) {
	env := map[string]string{EnvFirstScanPatchesSeconds: "45"}
	d, warns := ResolveFirstDelays(90, 300, 0, func(k string) string { return env[k] })
	if len(warns) != 0 {
		t.Fatalf("warnings: %v", warns)
	}
	if d.Inventory != 90*time.Second {
		t.Fatalf("inventory %v, want 90s from the config", d.Inventory)
	}
	if d.Patches != 45*time.Second {
		t.Fatalf("patches %v, want 45s: the environment wins over the config file", d.Patches)
	}
	if d.CIS != 3*time.Minute {
		t.Fatalf("cis %v, want the 3m default", d.CIS)
	}
}

func TestInvalidValuesFallBackToTheDefaultAndSayWhy(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg int
		env string
	}{
		"negative config":   {cfg: -5},
		"over a day config": {cfg: 86401},
		"env not a number":  {env: "soon"},
		"env negative":      {env: "-1"},
		"env over a day":    {env: "90000"},
	} {
		t.Run(name, func(t *testing.T) {
			d, warns := ResolveFirstDelays(tc.cfg, 0, 0, func(k string) string {
				if k == EnvFirstScanInventorySeconds {
					return tc.env
				}
				return ""
			})
			if d.Inventory != 60*time.Second {
				t.Fatalf("inventory %v, want the 60s default", d.Inventory)
			}
			if len(warns) != 1 {
				t.Fatalf("want one warning naming the bad value, got %v", warns)
			}
		})
	}
}
