package k8s

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"mime"
	"strings"
	"sync"
	"time"
)

// This file holds what the agent needs to ride out a cold start of the
// platform (2026-10-26: 105+ restarts in 41 days of a pod that sat next to a
// backend that was still coming up).
//
// The failure it closes: after a VM start the ingress comes up before the
// route to sencai-backend does. For a while /api/v1/k8s-agents/* is answered
// by something that is NOT sencai-backend — the Traefik 404 page, or the
// frontend's catch-all, which answers 404 with an HTML page and 403 "Cross-origin
// request rejected (no Origin)" (its CSRF guard) with a JSON body of its own.
// The client read the 404 as "the backend forgot this agent", threw its
// identity away and re-registered, and read the 403 as "the registration token
// is rejected for good" — which is fatal — so the process exited 1.
//
// The rule that replaces it: only sencai-backend can say "this token is dead"
// or "this registration is refused". An answer that is not recognisably the
// backend's is a statement about the network path, never about the agent.

// ErrNotFromBackend is wrapped by every error that stands for a response that
// did not come from sencai-backend (see isBackendResponse). It is transient by
// definition: the agent logs it (rate-limited), backs off and tries again.
var ErrNotFromBackend = errors.New("k8s-agent: the Sencai API did not answer as expected")

// NotFromBackendError describes one such response. Op is "register" or
// "heartbeat".
type NotFromBackendError struct {
	Op          string
	StatusCode  int
	ContentType string
	Body        string
}

func (e *NotFromBackendError) Error() string {
	ct := e.ContentType
	if ct == "" {
		ct = "none"
	}
	// Deliberately says nothing about the cause: the same answer comes from
	// an ingress that does not route the API yet, from the frontend proxy
	// while the backend is down, and from a corporate proxy. The caller adds
	// when the next attempt happens.
	return fmt.Sprintf("%s: the Sencai API did not answer as expected (HTTP %d, content-type %q); treating it as temporary: %s",
		e.Op, e.StatusCode, ct, e.Body)
}

func (e *NotFromBackendError) Is(target error) bool { return target == ErrNotFromBackend }

// isBackendResponse reports whether an HTTP error response was written by
// sencai-backend. Its error writer (internal/problem) always sends RFC 7807
// `application/problem+json`; a plain `application/json` body is accepted only
// when it has the same RFC 7807 members (a numeric "status" equal to the HTTP
// status, and a "title"), which the frontend's own JSON errors — {url,
// statusCode, statusMessage, message} — never have. Anything else (HTML, plain
// text, an empty body, JSON of another shape) is somebody else's.
func isBackendResponse(contentType string, body []byte, status int) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	switch mt {
	case "application/problem+json":
		return true
	case "application/json":
		var p struct {
			Status *float64 `json:"status"`
			Title  string   `json:"title"`
		}
		if json.Unmarshal(body, &p) != nil || p.Status == nil || p.Title == "" {
			return false
		}
		return int(*p.Status) == status
	default:
		return false
	}
}

// looksLikeHTML is for a 2xx: the one thing a successful answer can still give
// away is being a web page. (A bare 200 with no body is a legal heartbeat
// answer, so absence of JSON proves nothing.)
func looksLikeHTML(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	return err == nil && (mt == "text/html" || mt == "application/xhtml+xml")
}

// shortBody renders a response body for a log line: one line, no more than
// 120 bytes. It exists so an HTML page does not turn one log line into a page.
func shortBody(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	const max = 120
	if len(s) > max {
		s = strings.ToValidUTF8(s[:max], "") + "…"
	}
	return s
}

// jittered spreads d by ±25% so that a fleet of agents that lost the backend
// at the same moment (a VM start, an ingress rollout) does not come back in the
// same second. A package var so tests can pin it.
var jittered = func(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	spread := int64(d) / 2
	return d - time.Duration(spread/2) + time.Duration(rand.Int63n(spread+1))
}

// Heartbeat failure pacing. A failed heartbeat is not retried faster than the
// tick; this makes a long outage retry slower than the tick (up to the max), so
// a backend that is struggling to start is not asked every 30 s by every
// cluster. Package vars, overridable in tests like the register backoff.
var (
	HeartbeatFailureInitialBackoff = 2 * time.Second
	HeartbeatFailureMaxBackoff     = 60 * time.Second
)

// failureBackoff is the exponential pacing of one repeating operation.
type failureBackoff struct {
	initial, max time.Duration
	failures     int
	notBefore    time.Time
}

func newFailureBackoff(initial, max time.Duration) *failureBackoff {
	return &failureBackoff{initial: initial, max: max}
}

// Failed records a failure at now and returns how long the operation is now
// held off.
func (b *failureBackoff) Failed(now time.Time) time.Duration {
	d := b.initial
	for i := 0; i < b.failures && d < b.max; i++ {
		d *= 2
	}
	if d > b.max {
		d = b.max
	}
	d = jittered(d)
	if d > b.max {
		d = b.max
	}
	b.failures++
	b.notBefore = now.Add(d)
	return d
}

// Held reports whether the operation is still being held off at now.
func (b *failureBackoff) Held(now time.Time) bool { return now.Before(b.notBefore) }

// Reset forgets all failures and reports how many there were.
func (b *failureBackoff) Reset() int {
	n := b.failures
	b.failures = 0
	b.notBefore = time.Time{}
	return n
}

// FailureLogInterval is how often a repeating failure is logged again after its
// first occurrence. Package var so tests can shorten it.
var FailureLogInterval = 5 * time.Minute

// logLimiter makes a repeating failure visible without letting it flood: the
// first occurrence of a kind is always logged, later ones at most once per
// interval (with the number that were held back), and the return to normal is
// logged once — a quiet log must mean "fine", not "failing quietly".
type logLimiter struct {
	mu       sync.Mutex
	interval time.Duration
	now      func() time.Time
	state    map[string]*limitState
}

type limitState struct {
	failures   int
	suppressed int
	lastLogged time.Time
}

func newLogLimiter(interval time.Duration) *logLimiter {
	return &logLimiter{interval: interval, now: time.Now, state: map[string]*limitState{}}
}

// Failure records one failure of the given kind and logs it when due.
func (l *logLimiter) Failure(logger *log.Logger, kind, format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	st := l.state[kind]
	if st == nil {
		st = &limitState{}
		l.state[kind] = st
	}
	st.failures++
	if !st.lastLogged.IsZero() && now.Sub(st.lastLogged) < l.interval {
		st.suppressed++
		return
	}
	msg := fmt.Sprintf(format, args...)
	if st.suppressed > 0 {
		msg += fmt.Sprintf(" (%d more since the last report)", st.suppressed)
	}
	st.suppressed = 0
	st.lastLogged = now
	logger.Print(msg)
}

// Recovered logs once, and only if kind had been failing, that it has stopped.
func (l *logLimiter) Recovered(logger *log.Logger, kind, what string) {
	l.mu.Lock()
	st := l.state[kind]
	delete(l.state, kind)
	l.mu.Unlock()
	if st != nil {
		logger.Printf("%s recovered after %d consecutive failed attempts", what, st.failures)
	}
}
