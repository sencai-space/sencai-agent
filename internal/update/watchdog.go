package update

// watchdog.go - VULN-23 C: a bad update must undo itself.
//
// An update replaces the binary and keeps the old one as <exec>.bak (AtomicReplace). The old binary exits, the service
// manager starts the new one, and from then on nobody checks that the new one works: a build that starts but cannot
// talk to the gateway leaves the host out of the fleet, with the working binary lying next to it unused.
//
// The NEW binary decides about itself, so the first rollout works with an old binary that writes no marker:
//
//   - update-state.json (next to config.yaml) holds the version this host last proved itself with
//     (confirmed_version) and, while an update is being tried, a pending record.
//   - At start, a running version that differs from confirmed_version while <exec>.bak exists is an update that has not
//     proved itself yet. Every start counts as an attempt (a crash loop gets MaxAttempts). The compiled-in signing self
//     test runs first; the deadline is ConfirmWindow after the FIRST attempt, so restarts do not extend it.
//   - The proof is the first connection to the gateway. It sets confirmed_version, clears the pending record and
//     removes the .bak (a stale backup must never be restored by a later, unrelated failure).
//   - A failure (self test, attempts, deadline) renames the .bak over the binary, writes update-rolled-back.json (what
//     was tried and why it was undone) and exits non-zero so the service manager starts the old binary; that one reports
//     the failure to the platform as an ordinary update_result "failed" (the wire shape is unchanged).
//
// A host with no .bak (a fresh install, a package upgrade) has nothing to go back to: it is stamped confirmed at start.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"
)

const (
	// StateFileName is the state file in the configuration directory.
	StateFileName = "update-state.json"
	// RolledBackFileName records a rollback until the restored agent has reported it.
	RolledBackFileName = "update-rolled-back.json"
	// DefaultConfirmWindow is how long a new binary has to reach the gateway.
	DefaultConfirmWindow = 5 * time.Minute
	// DefaultMaxAttempts is how many starts a new binary gets before it is undone.
	DefaultMaxAttempts = 3
	// ConfirmWindowEnv overrides the window, in seconds (tests and cautious operators).
	ConfirmWindowEnv = "SENCAI_AGENT_UPDATE_CONFIRM_SECONDS"
)

// State is update-state.json.
type State struct {
	ConfirmedVersion string   `json:"confirmed_version"`
	Pending          *Pending `json:"pending,omitempty"`
}

// Pending is an update that has not proved itself yet.
type Pending struct {
	To        string    `json:"to"`
	From      string    `json:"from"`
	StartedAt time.Time `json:"started_at"`
	Attempts  int       `json:"attempts"`
}

// RolledBack is update-rolled-back.json.
type RolledBack struct {
	Tried    string    `json:"tried"`
	Restored string    `json:"restored"`
	Reason   string    `json:"reason"`
	At       time.Time `json:"at"`
}

// Watchdog is the start-up decision. Every effect is injectable for the tests.
type Watchdog struct {
	Dir           string
	ExecPath      string
	Running       string
	ConfirmWindow time.Duration
	MaxAttempts   int

	Now      func() time.Time
	SelfTest func() error
	Rollback func(execPath string) error
	Exit     func(code int)
}

func (w *Watchdog) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *Watchdog) window() time.Duration {
	if w.ConfirmWindow > 0 {
		return w.ConfirmWindow
	}
	return DefaultConfirmWindow
}

func (w *Watchdog) maxAttempts() int {
	if w.MaxAttempts > 0 {
		return w.MaxAttempts
	}
	return DefaultMaxAttempts
}

func (w *Watchdog) statePath() string { return filepath.Join(w.Dir, StateFileName) }
func (w *Watchdog) bakPath() string   { return w.ExecPath + ".bak" }

func (w *Watchdog) hasBak() bool {
	st, err := os.Stat(w.bakPath())
	return err == nil && st.Mode().IsRegular()
}

func (w *Watchdog) load() State {
	var s State
	b, err := os.ReadFile(w.statePath())
	if err != nil {
		return s
	}
	if json.Unmarshal(b, &s) != nil {
		return State{}
	}
	return s
}

func (w *Watchdog) save(s State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := w.statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, w.statePath())
}

// Begin decides what this start is. armed is true while an update is on trial: the caller must call Wait (a goroutine)
// with the channel that closes at the first gateway connection. When Begin undoes the update it calls Exit and returns.
func (w *Watchdog) Begin() (armed bool, deadline time.Time) {
	s := w.load()
	if s.ConfirmedVersion == w.Running {
		if s.Pending != nil {
			s.Pending = nil
			_ = w.save(s)
		}
		return false, time.Time{}
	}
	if !w.hasBak() {
		// Nothing to go back to: a fresh install or a package upgrade. Stamp it.
		s.ConfirmedVersion, s.Pending = w.Running, nil
		if err := w.save(s); err != nil {
			log.Printf("update watchdog: could not write %s: %v", StateFileName, err)
		}
		return false, time.Time{}
	}
	p := s.Pending
	if p == nil || p.To != w.Running {
		p = &Pending{To: w.Running, From: s.ConfirmedVersion, StartedAt: w.now()}
	}
	p.Attempts++
	s.Pending = p
	if err := w.save(s); err != nil {
		// Without a record the guard cannot count; undoing would be a guess, so only log it.
		log.Printf("update watchdog: could not write %s: %v", StateFileName, err)
	}
	log.Printf("update watchdog: %s is on trial after an update from %q (attempt %d of %d, %s to reach the gateway)",
		w.Running, p.From, p.Attempts, w.maxAttempts(), w.window())
	if p.Attempts > w.maxAttempts() {
		w.undo(p, fmt.Sprintf("it was started %d times without reaching the gateway", p.Attempts-1))
		return false, time.Time{}
	}
	if w.SelfTest != nil {
		if err := w.SelfTest(); err != nil {
			w.undo(p, "the signing self test failed: "+err.Error())
			return false, time.Time{}
		}
	}
	return true, p.StartedAt.Add(w.window())
}

// Wait blocks until the first gateway connection (then Confirm) or the deadline (then undo). Run it in a goroutine.
func (w *Watchdog) Wait(connected <-chan struct{}, deadline time.Time) {
	// A connection that is already up wins over a deadline that has passed at the same moment.
	select {
	case <-connected:
		w.Confirm()
		return
	default:
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case <-connected:
		w.Confirm()
	case <-timer.C:
		s := w.load()
		p := s.Pending
		if p == nil {
			p = &Pending{To: w.Running}
		}
		w.undo(p, fmt.Sprintf("it did not reach the gateway within %s", w.window()))
	}
}

// Confirm records that this version works: confirmed_version is set, the pending record cleared and the .bak removed.
func (w *Watchdog) Confirm() {
	s := w.load()
	s.ConfirmedVersion, s.Pending = w.Running, nil
	if err := w.save(s); err != nil {
		log.Printf("update watchdog: could not write %s: %v", StateFileName, err)
		return
	}
	if err := os.Remove(w.bakPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("update watchdog: could not remove the old binary %s: %v", w.bakPath(), err)
	}
	log.Printf("update watchdog: %s reached the gateway and is confirmed", w.Running)
}

func (w *Watchdog) undo(p *Pending, reason string) {
	log.Printf("update watchdog: undoing the update to %s: %s", w.Running, reason)
	rb := RolledBack{Tried: w.Running, Restored: p.From, Reason: reason, At: w.now().UTC()}
	rollback := w.Rollback
	if rollback == nil {
		rollback = Rollback
	}
	if err := rollback(w.ExecPath); err != nil {
		// The binary could not be restored; leave the record so the next start counts on, and say so loudly.
		log.Printf("update watchdog: ROLLBACK FAILED, the host keeps the new binary: %v", err)
		return
	}
	if b, err := json.Marshal(rb); err == nil {
		_ = os.WriteFile(filepath.Join(w.Dir, RolledBackFileName), b, 0o600)
	}
	s := w.load()
	s.Pending = nil
	_ = w.save(s)
	if w.Exit != nil {
		w.Exit(75)
	} else {
		os.Exit(75)
	}
}

// ConsumeRolledBack returns the rollback record, if any, and removes it. The restored agent calls it after it
// connected and reports the failure to the platform.
func ConsumeRolledBack(dir string) (RolledBack, bool) {
	p := filepath.Join(dir, RolledBackFileName)
	b, err := os.ReadFile(p)
	if err != nil {
		return RolledBack{}, false
	}
	var rb RolledBack
	if json.Unmarshal(b, &rb) != nil {
		_ = os.Remove(p)
		return RolledBack{}, false
	}
	_ = os.Remove(p)
	return rb, true
}
