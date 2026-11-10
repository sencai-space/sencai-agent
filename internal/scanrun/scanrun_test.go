package scanrun

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gatedJob is a job the test can hold open and release, and that records overlap.
type gatedJob struct {
	t       *testing.T
	started chan time.Time // one value per call, when the call began
	release chan struct{}  // one receive per call to let it finish
	active  atomic.Int32
	maxSeen atomic.Int32
	calls   atomic.Int32
}

func newGatedJob(t *testing.T) *gatedJob {
	return &gatedJob{t: t, started: make(chan time.Time, 16), release: make(chan struct{}, 16)}
}

func (g *gatedJob) run(ctx context.Context) {
	n := g.active.Add(1)
	for {
		m := g.maxSeen.Load()
		if n <= m || g.maxSeen.CompareAndSwap(m, n) {
			break
		}
	}
	g.calls.Add(1)
	g.started <- time.Now()
	select {
	case <-g.release:
	case <-ctx.Done():
	}
	g.active.Add(-1)
}

func (g *gatedJob) waitStart() time.Time {
	g.t.Helper()
	select {
	case at := <-g.started:
		return at
	case <-time.After(3 * time.Second):
		g.t.Fatal("the job did not start")
		return time.Time{}
	}
}

func (g *gatedJob) expectNoStart() {
	g.t.Helper()
	select {
	case <-g.started:
		g.t.Fatal("the job started when it must not")
	case <-time.After(150 * time.Millisecond):
	}
}

func waitIdle(t *testing.T, r *Runner) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for r.Running() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if r.Running() {
		t.Fatal("the runner never went idle")
	}
}

func TestAnIdleRunnerStartsARun(t *testing.T) {
	g := newGatedJob(t)
	r := New(context.Background(), "inventory", g.run)
	if got := r.Request(); got != Started {
		t.Fatalf("outcome %q, want started", got)
	}
	g.waitStart()
	g.release <- struct{}{}
	waitIdle(t, r)
	if r.Runs() != 1 {
		t.Fatalf("%d runs, want 1", r.Runs())
	}
}

// The request that arrives while a scan runs must be answered by a scan that BEGINS after
// the request, never by the one already in flight (it may have read the package database
// before the fix).
func TestARequestDuringARunQueuesOneFollowUpThatStartsAfterIt(t *testing.T) {
	g := newGatedJob(t)
	r := New(context.Background(), "inventory", g.run)
	r.Request()
	firstStart := g.waitStart()

	time.Sleep(20 * time.Millisecond)
	askedAt := time.Now()
	if got := r.Request(); got != Coalesced {
		t.Fatalf("outcome %q, want coalesced", got)
	}
	if !askedAt.After(firstStart) {
		t.Fatal("test setup: the request must come after the first run began")
	}

	g.release <- struct{}{} // the first run ends
	secondStart := g.waitStart()
	if !secondStart.After(askedAt) {
		t.Fatalf("the follow-up began at %v, before the request at %v: an old measurement would answer a new question", secondStart, askedAt)
	}
	g.release <- struct{}{}
	waitIdle(t, r)
	if r.Runs() != 2 {
		t.Fatalf("%d runs, want 2 (the running one and one follow-up)", r.Runs())
	}
}

func TestManyRequestsDuringOneRunShareOneFollowUp(t *testing.T) {
	g := newGatedJob(t)
	r := New(context.Background(), "inventory", g.run)
	r.Request()
	g.waitStart()
	for i := 0; i < 20; i++ {
		if got := r.Request(); got != Coalesced {
			t.Fatalf("request %d: outcome %q, want coalesced", i, got)
		}
	}
	g.release <- struct{}{}
	g.waitStart()
	g.release <- struct{}{}
	waitIdle(t, r)
	g.expectNoStart()
	if r.Runs() != 2 {
		t.Fatalf("%d runs for 21 requests, want 2", r.Runs())
	}
}

func TestTwoRunsNeverOverlap(t *testing.T) {
	g := newGatedJob(t)
	r := New(context.Background(), "inventory", g.run)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); r.Request() }()
	}
	wg.Wait()
	g.waitStart()
	// let whatever is queued drain
	for i := 0; i < 4; i++ {
		g.release <- struct{}{}
	}
	waitIdle(t, r)
	if g.maxSeen.Load() != 1 {
		t.Fatalf("%d runs were active at once, want 1", g.maxSeen.Load())
	}
}

func TestAfterTheRunEndsTheNextRequestStartsAgain(t *testing.T) {
	g := newGatedJob(t)
	r := New(context.Background(), "inventory", g.run)
	r.Request()
	g.waitStart()
	g.release <- struct{}{}
	waitIdle(t, r)
	if got := r.Request(); got != Started {
		t.Fatalf("outcome %q after the run ended, want started", got)
	}
	g.waitStart()
	g.release <- struct{}{}
	waitIdle(t, r)
}

func TestAPanickingScanDoesNotWedgeTheRunner(t *testing.T) {
	var calls atomic.Int32
	r := New(context.Background(), "patches", func(context.Context) {
		if calls.Add(1) == 1 {
			panic("boom")
		}
	})
	r.Request()
	waitIdle(t, r)
	if got := r.Request(); got != Started {
		t.Fatalf("outcome %q after a panic, want started (the runner must not stay marked running)", got)
	}
	waitIdle(t, r)
	if calls.Load() != 2 {
		t.Fatalf("%d calls, want 2", calls.Load())
	}
}

func TestShutdownDropsTheQueuedFollowUp(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	g := newGatedJob(t)
	r := New(ctx, "inventory", g.run)
	r.Request()
	g.waitStart()
	r.Request() // queues a follow-up
	cancel()    // the job returns because its context ended
	waitIdle(t, r)
	g.expectNoStart()
	if r.Runs() != 1 {
		t.Fatalf("%d runs after shutdown, want 1: a queued run must not start once the process is stopping", r.Runs())
	}
}

// RequestWait on an idle runner returns when the run it started has ended.
func TestRequestWaitReturnsWhenTheStartedRunEnds(t *testing.T) {
	g := newGatedJob(t)
	r := New(context.Background(), "inventory", g.run)
	res := make(chan bool, 1)
	go func() { _, done := r.RequestWait(context.Background()); res <- done }()
	g.waitStart()
	select {
	case <-res:
		t.Fatal("RequestWait returned while the run was still active")
	case <-time.After(50 * time.Millisecond):
	}
	g.release <- struct{}{}
	select {
	case done := <-res:
		if !done {
			t.Fatal("done = false for a run that ended")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RequestWait did not return after the run ended")
	}
}

// A request that arrives during a run is answered by the follow-up, not by the run
// that began before the request.
func TestRequestWaitDuringARunWaitsForTheFollowUp(t *testing.T) {
	g := newGatedJob(t)
	r := New(context.Background(), "inventory", g.run)
	r.Request()
	g.waitStart()
	res := make(chan bool, 1)
	go func() { _, done := r.RequestWait(context.Background()); res <- done }()
	time.Sleep(30 * time.Millisecond)
	g.release <- struct{}{} // the first run ends: the request is NOT answered yet
	g.waitStart()           // the follow-up started
	select {
	case <-res:
		t.Fatal("RequestWait returned when only the run that began before the request ended")
	case <-time.After(50 * time.Millisecond):
	}
	g.release <- struct{}{}
	select {
	case done := <-res:
		if !done {
			t.Fatal("done = false")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RequestWait did not return after the follow-up ended")
	}
}

func TestRequestWaitGivesUpWhenItsContextEnds(t *testing.T) {
	g := newGatedJob(t)
	r := New(context.Background(), "inventory", g.run)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, done := r.RequestWait(ctx); done {
		t.Fatal("done = true although the run never ended")
	}
	g.release <- struct{}{}
}
