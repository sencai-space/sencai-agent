// Package scanrun runs one kind of scan (inventory, patch scan) at most once at a
// time, whoever asks for it: the daily timer or a verified on-demand command (VM-204).
//
// WHY IT EXISTS. Until now each scan lived in its own goroutine in cmd/start.go and
// nothing but the 24 hour ticker could start it. An on-demand request adds a second
// starter, and two collections of the same kind must never run side by side: they
// would both read the package database and the second one would race the first one's
// result into the spool. So both starters go through a Runner, which keeps exactly
// one run in flight.
//
// WHAT "COALESCED" MEANS, AND WHY IT IS NOT "JOIN THE RUNNING SCAN". The reason to ask
// for a scan now is to see a fix: the caller compares the collected_at of the next
// inventory with the moment it asked. A scan that is already running began BEFORE
// that moment and may have read the package database before the fix was installed, so
// attaching the request to it would let an old measurement answer a new question. A
// request that arrives while a run is active therefore queues exactly ONE more run,
// which starts the moment the active one ends and so begins after the request. Any
// number of requests that arrive during one run share that one follow-up.
package scanrun

import (
	"context"
	"log"
	"sync"
)

// Outcome is what Request did with a request.
type Outcome string

const (
	// Started: nothing was running, a run was started now.
	Started Outcome = "started"
	// Coalesced: a run was already active. One follow-up run is queued (or was
	// already queued by an earlier request); this request shares it.
	Coalesced Outcome = "coalesced"
)

// Runner serialises runs of one job.
type Runner struct {
	name string
	ctx  context.Context
	job  func(ctx context.Context)

	mu      sync.Mutex
	running bool
	again   bool
	runs    int
}

// New returns a Runner that calls job with ctx. ctx is the process context: it ends
// the run loop on shutdown, and the job itself is expected to return when it ends.
func New(ctx context.Context, name string, job func(ctx context.Context)) *Runner {
	return &Runner{name: name, ctx: ctx, job: job}
}

// Name is the label used in log lines.
func (r *Runner) Name() string { return r.name }

// Request asks for a run. It never blocks on the job: the run happens on its own
// goroutine.
func (r *Runner) Request() Outcome {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running {
		r.again = true
		return Coalesced
	}
	r.running = true
	go r.loop()
	return Started
}

// Running reports whether a run is in flight.
func (r *Runner) Running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.running
}

// Runs is how many times the job has been called (finished or not).
func (r *Runner) Runs() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.runs
}

func (r *Runner) loop() {
	for {
		r.mu.Lock()
		r.runs++
		r.mu.Unlock()
		r.runOnce()

		r.mu.Lock()
		if r.again && r.ctx.Err() == nil {
			r.again = false
			r.mu.Unlock()
			continue
		}
		r.running, r.again = false, false
		r.mu.Unlock()
		return
	}
}

// runOnce calls the job and keeps a panic in it from taking the agent down or leaving
// the runner marked running forever.
func (r *Runner) runOnce() {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("scanrun: %s: the scan panicked and was abandoned: %v", r.name, p)
		}
	}()
	r.job(r.ctx)
}
