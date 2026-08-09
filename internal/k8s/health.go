package k8s

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"
)

// This file gives cmd/k8sagent the only HTTP surface it has: two probe
// endpoints, /healthz (liveness) and /readyz (readiness).
//
// # Why an HTTP listener and not an `exec` probe
//
// The image is `FROM scratch` (Dockerfile.k8sagent) — no shell, no
// coreutils, nothing to exec but this same static binary. A re-exec'd
// child process cannot see the parent's in-memory state (did the last
// heartbeat succeed? has registration completed?), so an exec probe could
// only answer that by way of a file the main process writes into /tmp —
// i.e. by hand-rolling an IPC channel to answer a question two HTTP
// handlers answer directly. The listener costs one goroutine and no
// dependencies (net/http is already linked in for the backend client).
//
// # Why the answer is never a static 200
//
// A probe that always returns 200 is worse than no probe at all: it turns
// "the agent is wedged / has never registered / every heartbeat is being
// rejected" into a green checkmark in `kubectl get pods`. This whole
// package exists because of exactly that failure class — a container that
// started, stayed Running, reported healthy, and did nothing (see the
// package doc comment). Both endpoints below therefore answer from real
// recorded state.
//
// # Liveness vs readiness — deliberately different questions
//
//   - /healthz (liveness) asks "is the register→heartbeat loop still
//     making progress at all?" and is deliberately INDEPENDENT of whether
//     the backend is reachable. Restarting this pod cannot fix someone
//     else's outage; a liveness probe wired to a remote dependency turns a
//     backend incident into a fleet-wide CrashLoopBackOff storm that
//     outlives the incident. It fails only when nothing in the loop has
//     advanced for livenessWindow — a genuinely wedged process (deadlock,
//     a hung syscall, a goroutine that stopped ticking), which a restart
//     really does fix.
//   - /readyz (readiness) asks the operationally interesting question:
//     "is this agent actually registered and getting its heartbeats
//     accepted?" Failing it marks the pod NotReady (visible, alertable)
//     without restarting anything. It also gates rollouts: with
//     maxUnavailable: 0 / maxSurge: 1 (see the deployment in k8s-agent),
//     a new pod that cannot register never becomes Ready, so the rollout
//     stalls with the working old pod still running instead of replacing
//     it with a broken one.
//
// Nothing here ever stores the connection token or the registration token.
// The probe response body is readable by anything that can reach the pod
// IP, so it carries only counters, timestamps and error text.

// maxHealthErrorLen bounds how much of a heartbeat error string is kept
// for the readiness response body. The text comes from client.go's own
// error wrapping (endpoint URL + a truncated backend response body); it
// never contains a credential, but an unbounded backend response should
// not be able to inflate a probe response either.
const maxHealthErrorLen = 256

// defaultHealthAddr is the listen address LoadConfig defaults
// SENCAI_HEALTH_ADDR to. Port 8081 rather than 8080 purely to avoid
// reading as "the backend port" in the deployment manifests, where
// sencai-backend's own 8080 already appears in SENCAI_API_URL for
// in-cluster installs.
const defaultHealthAddr = ":8081"

// Health records what the register→heartbeat loop has actually managed to
// do, and answers the two probe questions from it. The zero value is not
// usable — construct with NewHealth.
//
// All methods are safe on a nil receiver and safe for concurrent use: Run
// writes from its own goroutine while the probe handlers read from
// net/http's. A nil *Health makes every Mark* call a no-op, which is what
// lets existing tests (and any caller that does not want a listener)
// build a Deps without one.
type Health struct {
	mu       sync.Mutex
	interval time.Duration
	// now is the clock, injectable so tests can exercise the staleness
	// windows without sleeping. Production always uses time.Now.
	now func() time.Time

	startedAt      time.Time
	lastProgressAt time.Time
	// identityAt is when this process last established a usable identity
	// (a fresh registration, a re-registration, or a persisted identity
	// loaded at startup). Zero until that has happened at least once.
	identityAt        time.Time
	lastHeartbeatOKAt time.Time
	lastHeartbeatErr  string
	heartbeatsOK      int64
	heartbeatsFailed  int64
}

// NewHealth builds a Health for an agent heartbeating every interval.
func NewHealth(interval time.Duration) *Health {
	now := time.Now()
	return &Health{
		interval:       interval,
		now:            time.Now,
		startedAt:      now,
		lastProgressAt: now,
	}
}

// livenessWindow is how long the loop may go without any recorded
// progress before /healthz starts failing. Generous on purpose (see this
// file's header): every registration retry and every heartbeat attempt —
// successful or not — counts as progress, and registerWithBackoff's
// backoff is capped at RegisterMaxBackoff (60s), so even a total backend
// outage keeps marking progress well inside this window. Only a process
// that has genuinely stopped advancing trips it.
func (h *Health) livenessWindow() time.Duration {
	if w := 4 * h.interval; w > 2*time.Minute {
		return w
	}
	return 2 * time.Minute
}

// readinessWindow is how long the agent may go without a heartbeat the
// backend accepted before /readyz starts failing. Three intervals (floor
// 90s) means a single dropped/failed heartbeat does not flap the pod
// NotReady, while a persistent failure surfaces within about a minute and
// a half at the default 30s interval.
func (h *Health) readinessWindow() time.Duration {
	if w := 3 * h.interval; w > 90*time.Second {
		return w
	}
	return 90 * time.Second
}

// MarkProgress records that the loop advanced — called on every
// registration attempt, so a long backoff during a backend outage never
// looks like a wedged process.
func (h *Health) MarkProgress() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastProgressAt = h.now()
}

// MarkRegistered records that a usable identity now exists — whether
// freshly registered, re-registered, or loaded from the persisted
// identity Secret. It deliberately takes no agentId/token argument:
// nothing identifying belongs in a world-readable probe body.
func (h *Health) MarkRegistered() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	h.identityAt = now
	h.lastProgressAt = now
}

// MarkHeartbeat records the outcome of one heartbeat attempt. A nil err
// clears any previous error and restarts the readiness window; a non-nil
// err is kept (truncated) for the probe body so `kubectl describe pod`
// shows why the pod went NotReady.
func (h *Health) MarkHeartbeat(err error) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	h.lastProgressAt = now
	if err == nil {
		h.lastHeartbeatOKAt = now
		h.lastHeartbeatErr = ""
		h.heartbeatsOK++
		return
	}
	msg := err.Error()
	if len(msg) > maxHealthErrorLen {
		msg = msg[:maxHealthErrorLen] + "…"
	}
	h.lastHeartbeatErr = msg
	h.heartbeatsFailed++
}

// healthReport is the JSON body both endpoints return. Field values are
// counters, ages and error text only — never an agentId, connection
// token, or registration token.
type healthReport struct {
	Status string `json:"status"`
	Detail string `json:"detail"`
	// Registered is false until this process has an identity (fresh
	// registration or one loaded from the persisted Secret).
	Registered bool `json:"registered"`
	// SecondsSinceLastHeartbeatOk is omitted entirely when no heartbeat
	// has ever been accepted — never reported as 0, which would read as
	// "accepted just now" (same "measured zero vs. not measured"
	// discipline as collector.go's nil counts).
	SecondsSinceLastHeartbeatOk *int64 `json:"secondsSinceLastHeartbeatOk,omitempty"`
	LastHeartbeatError          string `json:"lastHeartbeatError,omitempty"`
	HeartbeatsOk                int64  `json:"heartbeatsOk"`
	HeartbeatsFailed            int64  `json:"heartbeatsFailed"`
	UptimeSeconds               int64  `json:"uptimeSeconds"`
}

// report builds the shared body. Caller must hold h.mu.
func (h *Health) report(now time.Time) healthReport {
	r := healthReport{
		Registered:         !h.identityAt.IsZero(),
		LastHeartbeatError: h.lastHeartbeatErr,
		HeartbeatsOk:       h.heartbeatsOK,
		HeartbeatsFailed:   h.heartbeatsFailed,
		UptimeSeconds:      int64(now.Sub(h.startedAt).Seconds()),
	}
	if !h.lastHeartbeatOKAt.IsZero() {
		secs := int64(now.Sub(h.lastHeartbeatOKAt).Seconds())
		r.SecondsSinceLastHeartbeatOk = &secs
	}
	return r
}

// Live answers the liveness question: has the register→heartbeat loop
// advanced at all within livenessWindow. See this file's header for why
// it is not allowed to depend on backend reachability.
func (h *Health) Live() (bool, healthReport) {
	if h == nil {
		return true, healthReport{Status: "ok", Detail: "health tracking disabled"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	r := h.report(now)
	if stalled := now.Sub(h.lastProgressAt); stalled > h.livenessWindow() {
		r.Status = "unhealthy"
		r.Detail = "agent loop has made no progress for " + stalled.Round(time.Second).String() +
			" (limit " + h.livenessWindow().String() + ") — the process appears wedged"
		return false, r
	}
	r.Status = "ok"
	r.Detail = "agent loop is advancing"
	return true, r
}

// Ready answers the readiness question: is this agent registered AND
// getting its heartbeats accepted. Between registration and the first
// heartbeat tick (one full interval later) the registration timestamp
// itself starts the window, so a freshly started pod is Ready as soon as
// it has an identity rather than spending an interval falsely NotReady.
func (h *Health) Ready() (bool, healthReport) {
	if h == nil {
		return true, healthReport{Status: "ok", Detail: "health tracking disabled"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	r := h.report(now)

	if h.identityAt.IsZero() {
		r.Status = "unready"
		r.Detail = "not registered yet"
		return false, r
	}

	last := h.identityAt
	if h.lastHeartbeatOKAt.After(last) {
		last = h.lastHeartbeatOKAt
	}
	if age := now.Sub(last); age > h.readinessWindow() {
		r.Status = "unready"
		r.Detail = "no heartbeat accepted by the backend for " + age.Round(time.Second).String() +
			" (limit " + h.readinessWindow().String() + ")"
		return false, r
	}
	r.Status = "ok"
	r.Detail = "registered, heartbeats accepted"
	return true, r
}

// Handler serves /healthz (liveness) and /readyz (readiness). Both return
// 200 when passing and 503 Service Unavailable when not — the two status
// classes kubelet distinguishes; anything else it treats as a failure
// too, but 503 is what makes `kubectl describe pod` read sensibly.
func (h *Health) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		ok, report := h.Live()
		writeHealth(w, ok, report)
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		ok, report := h.Ready()
		writeHealth(w, ok, report)
	})
	return mux
}

func writeHealth(w http.ResponseWriter, ok bool, report healthReport) {
	w.Header().Set("Content-Type", "application/json")
	if ok {
		w.WriteHeader(http.StatusOK)
	} else {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	_ = json.NewEncoder(w).Encode(report)
}

// Server wraps Handler in an *http.Server bound to addr. ReadHeaderTimeout
// is set because this listener, unlike the rest of this binary, accepts
// inbound connections — an unbounded header read is a trivial way to pin
// a goroutine (gosec G112).
func (h *Health) Server(addr string) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
}
