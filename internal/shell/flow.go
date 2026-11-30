package shell

import (
	"errors"
	"sync"
)

// Flow control (AGENT-SHELL-PROTOCOL.md section 9). Credit counts bytes of DATA payload, per
// direction. A sender starts with InitialCredit and never holds more; the receiver returns credit
// with WINDOW after it has consumed WindowStep bytes.

// ErrCreditOverflow is a WINDOW that would take the credit above InitialCredit.
var ErrCreditOverflow = errors.New("shell: credit above the limit")

// ErrCreditClosed is returned by Take after Close.
var ErrCreditClosed = errors.New("shell: credit closed")

// Credit is what the agent may still send to the relay. Take blocks at zero credit, which is the
// back pressure: the caller does not read the pty master while it waits, so the program in the
// shell blocks on its own write.
type Credit struct {
	mu     sync.Mutex
	cond   *sync.Cond
	n      int
	closed bool
}

// NewCredit returns a credit of InitialCredit.
func NewCredit() *Credit {
	c := &Credit{n: InitialCredit}
	c.cond = sync.NewCond(&c.mu)
	return c
}

// Take waits until there is credit and takes up to want bytes (at least 1).
func (c *Credit) Take(want int) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.n == 0 && !c.closed {
		c.cond.Wait()
	}
	if c.closed {
		return 0, ErrCreditClosed
	}
	g := want
	if g > c.n {
		g = c.n
	}
	c.n -= g
	return g, nil
}

// Add returns credit the peer granted with WINDOW. A grant of 0 or one that takes the credit above
// InitialCredit is an error (a violation of the protocol).
func (c *Credit) Add(n int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n <= 0 || n > InitialCredit || c.n+n > InitialCredit {
		return ErrCreditOverflow
	}
	c.n += n
	c.cond.Broadcast()
	return nil
}

// Available is the credit now (tests, status).
func (c *Credit) Available() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

// Close wakes every waiter with ErrCreditClosed.
func (c *Credit) Close() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.cond.Broadcast()
}

// Window is the receiving side: it counts what the peer sent and what was handed to the terminal,
// and says when to return credit.
type Window struct {
	mu          sync.Mutex
	outstanding int // received and not yet returned with WINDOW
	consumed    int // handed on and not yet returned
}

// Received records DATA of n bytes arriving. It returns false when the peer sent more than the credit it
// had (a violation).
func (w *Window) Received(n int) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.outstanding+n > InitialCredit {
		return false
	}
	w.outstanding += n
	return true
}

// Consumed records n bytes handed on to the terminal and returns the credit to send now (0 when it is not
// yet WindowStep).
func (w *Window) Consumed(n int) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.consumed += n
	if w.consumed < WindowStep {
		return 0
	}
	g := w.consumed
	w.consumed = 0
	w.outstanding -= g
	return g
}
