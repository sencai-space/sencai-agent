package k8s

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
)

// The cold start of the platform, as the agent sees it: for a while
// /api/v1/k8s-agents/* is answered by the ingress or the frontend instead of
// sencai-backend. The agent has to survive that without exiting, without
// throwing its identity away and without flooding the log, and has to pick up
// as soon as the backend answers.

// coldStartBackend answers every request with a foreign response until
// `ready` flips, then behaves like the backend (register 201, heartbeat 200).
type coldStartBackend struct {
	ready          atomic.Bool
	foreign        func(w http.ResponseWriter, r *http.Request)
	registerCalls  atomic.Int32
	heartbeatCalls atomic.Int32
	okHeartbeats   atomic.Int32
}

func (b *coldStartBackend) handler(w http.ResponseWriter, r *http.Request) {
	isRegister := strings.HasSuffix(r.URL.Path, "/register")
	isHeartbeat := strings.HasSuffix(r.URL.Path, "/heartbeat")
	if isRegister {
		b.registerCalls.Add(1)
	}
	if isHeartbeat {
		b.heartbeatCalls.Add(1)
	}
	if !b.ready.Load() {
		b.foreign(w, r)
		return
	}
	switch {
	case isRegister:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"data":{"agentId":"agent-1","connectionToken":"conn-tok-new","clusterName":"c"}}`))
	case isHeartbeat:
		b.okHeartbeats.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"status":"ok"}}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func foreignCSRF(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`{"statusCode":403,"message":"Cross-origin request rejected (no Origin)"}`))
}

func foreignHTML404(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("<!DOCTYPE html><html><body>" + strings.Repeat("not found ", 500) + "</body></html>"))
}

func untilTrue(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// safeBuf lets the test read the log while Run is still writing it.
type safeBuf struct {
	mu chan struct{}
	b  bytes.Buffer
}

func newSafeBuf() *safeBuf { return &safeBuf{mu: make(chan struct{}, 1)} }
func (s *safeBuf) Write(p []byte) (int, error) {
	s.mu <- struct{}{}
	defer func() { <-s.mu }()
	return s.b.Write(p)
}
func (s *safeBuf) String() string {
	s.mu <- struct{}{}
	defer func() { <-s.mu }()
	return s.b.String()
}

func withColdStartTiming(t *testing.T) {
	t.Helper()
	withFastBackoff(t)
	orig := FailureLogInterval
	FailureLogInterval = time.Hour // one report per kind unless the test says otherwise
	t.Cleanup(func() { FailureLogInterval = orig })
}

// Initial registration while the frontend's CSRF guard answers 403 for the
// API route: that used to be "permanent" and exited the process.
func TestColdStart_RegistrationSurvivesForeign403AndSucceedsWhenBackendIsUp(t *testing.T) {
	withColdStartTiming(t)
	b := &coldStartBackend{foreign: foreignCSRF}
	srv := httptest.NewServer(http.HandlerFunc(b.handler))
	defer srv.Close()

	buf := newSafeBuf()
	health := NewHealth(5 * time.Millisecond)
	done, cancel := func() (chan error, context.CancelFunc) {
		cfg := &Config{APIURL: srv.URL, ClusterName: "my-cluster", RegistrationToken: "reg-tok",
			IdentitySecretName: testIdentitySecretName, HeartbeatInterval: 5 * time.Millisecond}
		ctx, c := context.WithCancel(context.Background())
		d := make(chan error, 1)
		go func() {
			d <- Run(ctx, Deps{Config: cfg, Backend: NewBackendClient(srv.URL, nil, "t"), Clientset: fake.NewSimpleClientset(),
				AgentVersion: "t", Logger: log.New(buf, "", 0), Health: health})
		}()
		return d, c
	}()
	defer cancel()

	untilTrue(t, 3*time.Second, "several registration attempts against the foreign 403", func() bool { return b.registerCalls.Load() >= 4 })
	select {
	case err := <-done:
		t.Fatalf("Run returned %v while the backend was merely not routed yet; the process must not exit", err)
	default:
	}
	if live, _ := health.Live(); !live {
		t.Errorf("liveness failed while only the backend was unreachable")
	}

	b.ready.Store(true)
	untilTrue(t, 3*time.Second, "an accepted heartbeat after the backend came up", func() bool { return b.okHeartbeats.Load() >= 1 })
	if ready, _ := health.Ready(); !ready {
		t.Errorf("readiness still false after accepted heartbeats")
	}

	out := buf.String()
	if got := strings.Count(out, "registration attempt failed"); got != 1 {
		t.Errorf("registration failure logged %d times, want exactly 1 (first occurrence only, interval is an hour):\n%s", got, out)
	}
	if !strings.Contains(out, "registration recovered after") {
		t.Errorf("no recovery line in the log:\n%s", out)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run() = %v after a clean shutdown", err)
	}
}

// A stored identity must survive a stretch of foreign 404/403 answers to the
// heartbeat: no /register call at all, and the very same identity heartbeats
// again when the backend is back.
func TestColdStart_HeartbeatForeignAnswersKeepIdentityAndNeverReRegister(t *testing.T) {
	for name, foreign := range map[string]func(http.ResponseWriter, *http.Request){
		"html 404":     foreignHTML404,
		"frontend 403": foreignCSRF,
		"empty 404":    func(w http.ResponseWriter, _ *http.Request) { w.Header()["Content-Type"] = nil; w.WriteHeader(404) },
		"traefik 404":  func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "404 page not found", 404) },
		"proxy 502 html": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(502)
		},
	} {
		t.Run(name, func(t *testing.T) {
			withColdStartTiming(t)
			b := &coldStartBackend{foreign: foreign}
			var tokens atomic.Value
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/heartbeat") && b.ready.Load() {
					tokens.Store(r.Header.Get("X-K8s-Agent-Token"))
				}
				b.handler(w, r)
			}))
			defer srv.Close()

			clientset := fake.NewSimpleClientset()
			if err := SaveIdentity(context.Background(), clientset, namespaceOrDefault(""), testIdentitySecretName, Identity{AgentID: "agent-1", ConnectionToken: "stored-token"}); err != nil {
				t.Fatal(err)
			}
			buf := newSafeBuf()
			health := NewHealth(5 * time.Millisecond)
			cfg := &Config{APIURL: srv.URL, ClusterName: "c", RegistrationToken: "reg-tok",
				IdentitySecretName: testIdentitySecretName, HeartbeatInterval: 5 * time.Millisecond}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- Run(ctx, Deps{Config: cfg, Backend: NewBackendClient(srv.URL, nil, "t"), Clientset: clientset,
					AgentVersion: "t", Logger: log.New(buf, "", 0), Health: health})
			}()

			untilTrue(t, 3*time.Second, "several failed heartbeats", func() bool { return b.heartbeatCalls.Load() >= 5 })
			if got := b.registerCalls.Load(); got != 0 {
				t.Fatalf("agent re-registered %d times because of an answer that was not the backend's", got)
			}
			select {
			case err := <-done:
				t.Fatalf("Run returned %v", err)
			default:
			}
			if live, _ := health.Live(); !live {
				t.Errorf("liveness failed while only heartbeats were failing")
			}

			b.ready.Store(true)
			untilTrue(t, 3*time.Second, "an accepted heartbeat", func() bool { return b.okHeartbeats.Load() >= 1 })
			if got, _ := tokens.Load().(string); got != "stored-token" {
				t.Errorf("heartbeat after recovery used token %q, want the stored one", got)
			}
			if got := b.registerCalls.Load(); got != 0 {
				t.Errorf("register calls = %d after recovery, want 0", got)
			}
			// The backend counts the accepted heartbeat before the agent has read the answer and logged the recovery, so on a
			// slow runner the log line trails okHeartbeats: wait for it instead of reading the log at once.
			untilTrue(t, 3*time.Second, "the recovery line in the log", func() bool { return strings.Contains(buf.String(), "heartbeat recovered after") })
			out := buf.String()
			if got := strings.Count(out, "heartbeat failed (identity kept"); got != 1 {
				t.Errorf("heartbeat failure logged %d times, want 1 (rate limited):\n%s", got, out)
			}
			if !strings.Contains(out, "heartbeat recovered after") {
				t.Errorf("no recovery line:\n%s", out)
			}
			if len(out) > 1000 {
				t.Errorf("log carries a web page (%d bytes)", len(out))
			}
		})
	}
}

// Re-registration (after the backend really said the token is dead) must not
// end the process when the first attempts hit the frontend's CSRF 403.
func TestColdStart_ReRegistrationSurvivesForeign403(t *testing.T) {
	withColdStartTiming(t)
	withFastReRegistrationCooldown(t, time.Millisecond)

	var registerCalls, heartbeatCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			if registerCalls.Add(1) <= 3 {
				foreignCSRF(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"agentId":"agent-2","connectionToken":"fresh","clusterName":"c"}}`))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			if heartbeatCalls.Add(1) == 1 {
				writeBackendError(w, http.StatusUnauthorized) // the backend itself: token dead
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"status":"ok"}}`))
		}
	}))
	defer srv.Close()

	clientset := fake.NewSimpleClientset()
	if err := SaveIdentity(context.Background(), clientset, namespaceOrDefault(""), testIdentitySecretName, Identity{AgentID: "agent-1", ConnectionToken: "dead"}); err != nil {
		t.Fatal(err)
	}
	buf := newSafeBuf()
	cfg := &Config{APIURL: srv.URL, ClusterName: "c", RegistrationToken: "reg-tok",
		IdentitySecretName: testIdentitySecretName, HeartbeatInterval: 5 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Deps{Config: cfg, Backend: NewBackendClient(srv.URL, nil, "t"), Clientset: clientset,
			AgentVersion: "t", Logger: log.New(buf, "", 0)})
	}()

	untilTrue(t, 3*time.Second, "heartbeats with the new identity", func() bool { return heartbeatCalls.Load() >= 3 })
	if got := registerCalls.Load(); got != 4 {
		t.Errorf("register calls = %d, want 4 (3 foreign 403 then success)", got)
	}
	select {
	case err := <-done:
		t.Fatalf("Run returned %v", err)
	default:
	}
	id, err := LoadIdentity(context.Background(), clientset, namespaceOrDefault(""), testIdentitySecretName)
	if err != nil || id == nil || id.AgentID != "agent-2" || id.ConnectionToken != "fresh" {
		t.Errorf("persisted identity = %+v (err %v), want the re-registered one", id, err)
	}
}

// A real, backend-pronounced rejection of the registration token stays fatal:
// that is invalid configuration, and the visible crash is the signal.
func TestColdStart_BackendPronouncedRejectionIsStillFatal(t *testing.T) {
	withColdStartTiming(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeBackendError(w, http.StatusForbidden)
	}))
	defer srv.Close()

	cfg := &Config{APIURL: srv.URL, ClusterName: "c", RegistrationToken: "bad",
		IdentitySecretName: testIdentitySecretName, HeartbeatInterval: 5 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := Run(ctx, Deps{Config: cfg, Backend: NewBackendClient(srv.URL, nil, "t"), Clientset: fake.NewSimpleClientset(),
		AgentVersion: "t", Logger: discardLogger()})
	if err == nil || !strings.Contains(err.Error(), "initial registration failed") {
		t.Fatalf("Run() = %v, want the initial registration failure", err)
	}
}

func TestFailureBackoff_ExponentialCappedAndResets(t *testing.T) {
	orig := jittered
	jittered = func(d time.Duration) time.Duration { return d }
	t.Cleanup(func() { jittered = orig })

	b := newFailureBackoff(2*time.Second, 60*time.Second)
	now := time.Unix(1000, 0)
	var got []time.Duration
	for i := 0; i < 8; i++ {
		got = append(got, b.Failed(now))
	}
	want := []time.Duration{2, 4, 8, 16, 32, 60, 60, 60}
	for i := range want {
		if got[i] != want[i]*time.Second {
			t.Fatalf("backoff sequence = %v, want %v seconds", got, want)
		}
	}
	if !b.Held(now.Add(59 * time.Second)) {
		t.Error("held at 59 s of a 60 s backoff, want true")
	}
	if b.Held(now.Add(61 * time.Second)) {
		t.Error("still held after the backoff elapsed")
	}
	if n := b.Reset(); n != 8 {
		t.Errorf("Reset() = %d, want 8", n)
	}
	if b.Held(now) {
		t.Error("held after Reset")
	}
	if d := b.Failed(now); d != 2*time.Second {
		t.Errorf("first backoff after Reset = %s, want 2s", d)
	}
}

func TestJittered_StaysWithinQuarter(t *testing.T) {
	for i := 0; i < 2000; i++ {
		d := jittered(40 * time.Second)
		if d < 30*time.Second || d > 50*time.Second {
			t.Fatalf("jittered(40s) = %s, outside [30s, 50s]", d)
		}
	}
	if jittered(0) != 0 {
		t.Error("jittered(0) != 0")
	}
}

func TestLogLimiter_FirstAlwaysThenIntervalThenRecovery(t *testing.T) {
	var out bytes.Buffer
	logger := log.New(&out, "", 0)
	now := time.Unix(0, 0)
	l := newLogLimiter(5 * time.Minute)
	l.now = func() time.Time { return now }

	l.Failure(logger, "k", "failure %d", 1)
	for i := 0; i < 10; i++ {
		now = now.Add(10 * time.Second)
		l.Failure(logger, "k", "failure %d", i+2)
	}
	if got := strings.Count(out.String(), "failure"); got != 1 {
		t.Fatalf("logged %d times inside the interval, want 1:\n%s", got, out.String())
	}
	now = now.Add(5 * time.Minute)
	l.Failure(logger, "k", "failure again")
	if !strings.Contains(out.String(), "failure again (10 more since the last report)") {
		t.Errorf("second report does not say how many were held back:\n%s", out.String())
	}
	l.Failure(logger, "other", "different kind")
	if !strings.Contains(out.String(), "different kind") {
		t.Error("a different kind must be logged on its first occurrence")
	}
	l.Recovered(logger, "k", "thing")
	if !strings.Contains(out.String(), "thing recovered after 12 consecutive failed attempts") {
		t.Errorf("no recovery line with the count:\n%s", out.String())
	}
	before := out.Len()
	l.Recovered(logger, "k", "thing")
	l.Recovered(logger, "never-failed", "thing")
	if out.Len() != before {
		t.Error("Recovered logged for something that was not failing")
	}
}

// A foreign answer is logged without a claim about its cause: the same 403 comes
// from an ingress that does not route the API yet, and from the frontend proxy
// while the backend is down (the ingress is fine then), so the text must state
// what was observed and that it is treated as temporary, nothing more.
func TestNotFromBackendErrorMessageStatesObservationNotCause(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"heartbeat", &NotFromBackendError{Op: "heartbeat", StatusCode: 403, ContentType: "application/json", Body: "Cross-origin request rejected"}},
		{"register", &RegisterError{StatusCode: 403, Foreign: true, ContentType: "application/json", Body: "Cross-origin request rejected"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := tc.err.Error()
			for _, want := range []string{"the Sencai API did not answer as expected", "HTTP 403", `content-type "application/json"`, "treating it as temporary"} {
				if !strings.Contains(msg, want) {
					t.Errorf("message %q lacks %q", msg, want)
				}
			}
			for _, bad := range []string{"ingress", "routing", "probably"} {
				if strings.Contains(msg, bad) {
					t.Errorf("message %q makes a claim about the cause (%q)", msg, bad)
				}
			}
		})
	}
}
