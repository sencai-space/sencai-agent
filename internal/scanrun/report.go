package scanrun

import (
	"context"
	"log"
	"sync/atomic"
	"time"
)

// Offering a scan result again while only the capability lease is missing.
//
// A scan result is uploaded only when the agent holds the capability that gates it
// (inventory:scan, patch_management:scan, cis:scan). Once the agent enforces signed
// commands, that set is the LEASED capability set the gateway pushes AFTER the
// connection is up. The quick first scans (60 s after the first connection) can be
// finished before the lease has arrived; the result was then dropped on the spot and
// the next scan was 24 hours away. So the FIRST result of a process is offered again
// every ReportRetryEvery, at most ReportRetryMax times, as long as the only reason it
// was not accepted is the missing capability.
//
// Why only the first result, and only for that reason: a later result finds the
// lease long since delivered; an agent that deliberately holds no such capability
// (scans locally, never uploads: the deny-by-default design) must not spend five
// minutes of every daily scan waiting for something that will not come; and any other
// reason a result is not delivered (too big, not encodable, no spool) is not cured by
// waiting. The same result is offered again, never a new scan run.

const (
	// ReportRetryEvery is the pause between two offers of the first result.
	ReportRetryEvery = 30 * time.Second
	// ReportRetryMax is how many times the first result is offered again after the
	// first offer (so at most 1+10 offers over five minutes).
	ReportRetryMax = 10
)

// RetryReport offers a result by calling again() once at once and then every `every`,
// up to `retries` more times, for as long as again() says the result was not accepted
// yet (true). It stops as soon as again() returns false (settled) or ctx ends. It
// returns how many offers were made and whether the result was settled.
func RetryReport(ctx context.Context, clk Clock, every time.Duration, retries int, again func() bool) (attempts int, settled bool) {
	attempts = 1
	if !again() {
		return attempts, true
	}
	for i := 0; i < retries; i++ {
		select {
		case <-ctx.Done():
			return attempts, false
		case <-clk.After(every):
		}
		attempts++
		if !again() {
			return attempts, true
		}
	}
	return attempts, false
}

// Reporter hands the results of one kind of scan to the upload. The first result it
// is given is offered with RetryReport; every later one is offered exactly once.
type Reporter struct {
	name string
	clk  Clock
	used atomic.Bool
}

// NewReporter returns a Reporter for the scan called name (a label for log lines).
func NewReporter(name string, clk Clock) *Reporter { return &Reporter{name: name, clk: clk} }

// Deliver offers one result. again must return true only when the result was not
// accepted because the capability that gates the upload is not held (yet); it is the
// closure that calls the Send*Result of the Client.
func (p *Reporter) Deliver(ctx context.Context, again func() bool) (attempts int, settled bool) {
	if p.used.Swap(true) {
		return 1, !again()
	}
	attempts, settled = RetryReport(ctx, p.clk, ReportRetryEvery, ReportRetryMax, again)
	switch {
	case settled && attempts > 1:
		log.Printf("scanrun: %s: the first result went out on offer %d, once the capability lease had arrived", p.name, attempts)
	case !settled && ctx.Err() == nil:
		log.Printf("scanrun: %s: the first result was not sent: the agent still lacks the capability that gates it after %d offers over %s; the next scan offers a new result",
			p.name, attempts, time.Duration(attempts-1)*ReportRetryEvery)
	}
	return attempts, settled
}
