package scanrun

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// callsRig runs fn in a goroutine and counts how often the offer closure was called.
type offerRig struct {
	clk   *fakeClock
	calls atomic.Int32
	done  chan struct{}
	att   atomic.Int32
	set   atomic.Bool
}

// startOffer runs Deliver (or RetryReport) with an offer closure that says "again" while
// the number of calls is <= againFor.
func startOffer(t *testing.T, ctx context.Context, againFor int32, deliver func(ctx context.Context, clk Clock, again func() bool) (int, bool)) *offerRig {
	t.Helper()
	r := &offerRig{clk: newFakeClock(), done: make(chan struct{})}
	again := func() bool { return r.calls.Add(1) <= againFor }
	go func() {
		defer close(r.done)
		a, s := deliver(ctx, r.clk, again)
		r.att.Store(int32(a))
		r.set.Store(s)
	}()
	return r
}

func retryDeliver(ctx context.Context, clk Clock, again func() bool) (int, bool) {
	return RetryReport(ctx, clk, ReportRetryEvery, ReportRetryMax, again)
}

func (r *offerRig) waitCalls(t *testing.T, n int32, what string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for r.calls.Load() != n && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if got := r.calls.Load(); got != n {
		t.Fatalf("%s: %d offers, want %d", what, got, n)
	}
}

func (r *offerRig) finished(t *testing.T) {
	t.Helper()
	select {
	case <-r.done:
	case <-time.After(3 * time.Second):
		t.Fatal("the retry loop did not return")
	}
}

// The lease arrives 70 s after the first offer: the result is offered at once, at 30 s,
// at 60 s and at 90 s, where it is accepted; nothing later.
func TestTheFirstResultIsOfferedAgainEveryThirtySecondsUntilTheLeaseArrives(t *testing.T) {
	r := startOffer(t, context.Background(), 3, retryDeliver) // refused 3 times, accepted on the 4th offer
	r.waitCalls(t, 1, "at once")
	r.clk.waitPending(t, 1)
	r.clk.Advance(29 * time.Second)
	r.waitCalls(t, 1, "29 s in")
	r.clk.Advance(time.Second)
	r.waitCalls(t, 2, "30 s in")
	r.clk.waitPending(t, 1)
	r.clk.Advance(30 * time.Second)
	r.waitCalls(t, 3, "60 s in")
	r.clk.waitPending(t, 1)
	r.clk.Advance(30 * time.Second)
	r.waitCalls(t, 4, "90 s in")
	r.finished(t)
	if r.att.Load() != 4 || !r.set.Load() {
		t.Fatalf("attempts %d settled %v, want 4 and true", r.att.Load(), r.set.Load())
	}
	if r.clk.pending() != 0 {
		t.Fatalf("%d timers left after the result was accepted", r.clk.pending())
	}
}

func TestAResultAcceptedAtOnceIsNotOfferedAgain(t *testing.T) {
	r := startOffer(t, context.Background(), 0, retryDeliver)
	r.finished(t)
	if r.calls.Load() != 1 || r.att.Load() != 1 || !r.set.Load() {
		t.Fatalf("offers %d attempts %d settled %v, want 1, 1, true", r.calls.Load(), r.att.Load(), r.set.Load())
	}
	if r.clk.pending() != 0 {
		t.Fatal("a timer was started for a result that needed no retry")
	}
}

// An agent that never gets the capability: one offer and ten retries over five
// minutes, then it gives up (the next daily scan offers a new result).
func TestTheFirstResultIsGivenUpAfterTenRetries(t *testing.T) {
	r := startOffer(t, context.Background(), 1000, retryDeliver)
	for i := int32(1); i <= int32(ReportRetryMax); i++ {
		r.waitCalls(t, i, "before advancing")
		r.clk.waitPending(t, 1)
		r.clk.Advance(ReportRetryEvery)
	}
	r.waitCalls(t, int32(ReportRetryMax)+1, "the last retry")
	r.finished(t)
	if r.att.Load() != int32(ReportRetryMax)+1 || r.set.Load() {
		t.Fatalf("attempts %d settled %v, want %d and false", r.att.Load(), r.set.Load(), ReportRetryMax+1)
	}
	if want := 11; r.calls.Load() != int32(want) {
		t.Fatalf("%d offers, want %d", r.calls.Load(), want)
	}
	r.clk.Advance(10 * time.Minute)
	time.Sleep(30 * time.Millisecond)
	if r.calls.Load() != 11 {
		t.Fatal("an offer was made after the retries were used up")
	}
}

func TestTheRetriesStopWhenTheAgentShutsDown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := startOffer(t, ctx, 1000, retryDeliver)
	r.waitCalls(t, 1, "first offer")
	r.clk.waitPending(t, 1)
	cancel()
	r.finished(t)
	if r.calls.Load() != 1 || r.set.Load() {
		t.Fatalf("offers %d settled %v after shutdown, want 1 and false", r.calls.Load(), r.set.Load())
	}
}

// Only the first result of a process is retried: a later one is offered exactly once,
// so an agent that deliberately holds no upload capability does not wait five minutes
// inside every daily scan.
func TestOnlyTheFirstResultOfAProcessIsOfferedAgain(t *testing.T) {
	p := NewReporter("inventory", newFakeClock())
	var second atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		// First result: accepted at once, which still uses up the retry allowance.
		if a, s := p.Deliver(context.Background(), func() bool { return false }); a != 1 || !s {
			t.Errorf("first result: attempts %d settled %v, want 1 and true", a, s)
		}
		// Second result: refused for want of the capability, and it must not be retried.
		a, s := p.Deliver(context.Background(), func() bool { second.Add(1); return true })
		if a != 1 || s {
			t.Errorf("second result: attempts %d settled %v, want 1 and false (offered once, not accepted)", a, s)
		}
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the second result waited for a retry timer that must not exist")
	}
	if second.Load() != 1 {
		t.Fatalf("the second result was offered %d times, want 1", second.Load())
	}
}

func TestTheReporterRetriesTheFirstResultUntilTheLeaseArrives(t *testing.T) {
	clk := newFakeClock()
	p := NewReporter("inventory", clk)
	var calls atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		a, s := p.Deliver(context.Background(), func() bool { return calls.Add(1) <= 2 })
		if a != 3 || !s {
			t.Errorf("attempts %d settled %v, want 3 and true", a, s)
		}
	}()
	clk.waitPending(t, 1)
	clk.Advance(ReportRetryEvery)
	clk.waitPending(t, 1)
	clk.Advance(ReportRetryEvery)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Deliver did not return after the lease arrived")
	}
	if calls.Load() != 3 {
		t.Fatalf("%d offers, want 3", calls.Load())
	}
}
