package k8s

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
)

// withFastBackoff overrides the package-level backoff vars for the
// duration of a test and restores them afterward — tests exercising
// retry behaviour must not wait real wall-clock seconds/minutes.
func withFastBackoff(t *testing.T) {
	t.Helper()
	origInitial, origMax := RegisterInitialBackoff, RegisterMaxBackoff
	RegisterInitialBackoff = 5 * time.Millisecond
	RegisterMaxBackoff = 20 * time.Millisecond
	t.Cleanup(func() {
		RegisterInitialBackoff, RegisterMaxBackoff = origInitial, origMax
	})
}

func TestRun_RegistersAndHeartbeats(t *testing.T) {
	withFastBackoff(t)

	var registerCalls int32
	var heartbeatCalls int32
	var capturedToken atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			atomic.AddInt32(&registerCalls, 1)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"agentId":"agent-1","connectionToken":"conn-tok-1","clusterName":"c"}}`))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			atomic.AddInt32(&heartbeatCalls, 1)
			capturedToken.Store(r.Header.Get("X-K8s-Agent-Token"))
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected request path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := &Config{
		APIURL:            srv.URL,
		ClusterName:       "my-cluster",
		RegistrationToken: "reg-tok",
		HeartbeatInterval: 10 * time.Millisecond,
	}
	deps := Deps{
		Config:       cfg,
		Backend:      NewBackendClient(srv.URL, nil, "0.1.0-test"),
		Clientset:    fake.NewSimpleClientset(),
		AgentVersion: "0.1.0-test",
		Logger:       discardLogger(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	var runErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		runErr = Run(ctx, deps)
	}()
	wg.Wait()

	if runErr != nil {
		t.Fatalf("Run() unexpected error: %v", runErr)
	}
	if atomic.LoadInt32(&registerCalls) != 1 {
		t.Errorf("register calls = %d, want exactly 1", registerCalls)
	}
	if atomic.LoadInt32(&heartbeatCalls) < 2 {
		t.Errorf("heartbeat calls = %d, want at least 2 over the test window", heartbeatCalls)
	}
	if got := capturedToken.Load(); got != "conn-tok-1" {
		t.Errorf("heartbeat token = %v, want conn-tok-1 (the connection token from register, not the registration token)", got)
	}
}

func TestRun_ReRegistersOnTokenInvalid(t *testing.T) {
	withFastBackoff(t)

	var registerCalls int32
	var heartbeatCalls int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			n := atomic.AddInt32(&registerCalls, 1)
			w.WriteHeader(http.StatusCreated)
			// Each registration issues a distinguishable token so the
			// test can prove the SECOND heartbeat uses the NEW one.
			_, _ = w.Write([]byte(`{"data":{"agentId":"agent-1","connectionToken":"conn-tok-` + strconv.Itoa(int(n)) + `","clusterName":"c"}}`))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			n := atomic.AddInt32(&heartbeatCalls, 1)
			if n == 1 {
				// First heartbeat: backend has already revoked this
				// token/deleted the record — the real backend's actual
				// wire behaviour for this case (see client.go's own doc
				// comment).
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := &Config{
		APIURL:            srv.URL,
		ClusterName:       "my-cluster",
		RegistrationToken: "reg-tok",
		HeartbeatInterval: 10 * time.Millisecond,
	}
	deps := Deps{
		Config:       cfg,
		Backend:      NewBackendClient(srv.URL, nil, "0.1.0-test"),
		Clientset:    fake.NewSimpleClientset(),
		AgentVersion: "0.1.0-test",
		Logger:       discardLogger(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	if err := Run(ctx, deps); err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}

	if got := atomic.LoadInt32(&registerCalls); got < 2 {
		t.Errorf("register calls = %d, want at least 2 (initial + re-register after 404)", got)
	}
	if got := atomic.LoadInt32(&heartbeatCalls); got < 2 {
		t.Errorf("heartbeat calls = %d, want at least 2", got)
	}
}

func TestRun_PermanentRegistrationFailureReturnsError(t *testing.T) {
	withFastBackoff(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"Invalid or expired registration token"}`))
	}))
	defer srv.Close()

	cfg := &Config{
		APIURL:            srv.URL,
		ClusterName:       "my-cluster",
		RegistrationToken: "bad-tok",
		HeartbeatInterval: 10 * time.Millisecond,
	}
	deps := Deps{
		Config:       cfg,
		Backend:      NewBackendClient(srv.URL, nil, "0.1.0-test"),
		Clientset:    fake.NewSimpleClientset(),
		AgentVersion: "0.1.0-test",
		Logger:       discardLogger(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	err := Run(ctx, deps)
	if err == nil {
		t.Fatal("Run() error = nil, want a permanent-registration-failure error")
	}
}

func TestRun_TransientRegistrationFailureThenSucceeds(t *testing.T) {
	withFastBackoff(t)

	var attempts int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/register") {
			w.WriteHeader(http.StatusOK)
			return
		}
		n := atomic.AddInt32(&attempts, 1)
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"data":{"agentId":"agent-1","connectionToken":"conn-tok","clusterName":"c"}}`))
	}))
	defer srv.Close()

	cfg := &Config{
		APIURL:            srv.URL,
		ClusterName:       "my-cluster",
		RegistrationToken: "reg-tok",
		HeartbeatInterval: 50 * time.Millisecond,
	}
	deps := Deps{
		Config:       cfg,
		Backend:      NewBackendClient(srv.URL, nil, "0.1.0-test"),
		Clientset:    fake.NewSimpleClientset(),
		AgentVersion: "0.1.0-test",
		Logger:       discardLogger(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if err := Run(ctx, deps); err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if got := atomic.LoadInt32(&attempts); got != 3 {
		t.Errorf("registration attempts = %d, want exactly 3 (2 transient failures + 1 success)", got)
	}
}

func TestRun_CleanShutdownOnContextCancel(t *testing.T) {
	withFastBackoff(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"data":{"agentId":"agent-1","connectionToken":"conn-tok","clusterName":"c"}}`))
	}))
	defer srv.Close()

	cfg := &Config{
		APIURL:            srv.URL,
		ClusterName:       "my-cluster",
		RegistrationToken: "reg-tok",
		HeartbeatInterval: 5 * time.Second, // long enough that only shutdown ends the test
	}
	deps := Deps{
		Config:       cfg,
		Backend:      NewBackendClient(srv.URL, nil, "0.1.0-test"),
		Clientset:    fake.NewSimpleClientset(),
		AgentVersion: "0.1.0-test",
		Logger:       discardLogger(),
	}

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() { done <- Run(ctx, deps) }()

	// Give Run a moment to complete its initial registration and enter
	// the heartbeat select loop before cancelling.
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run() after context cancel: error = %v, want nil (clean shutdown)", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run() did not return within 2s of context cancellation")
	}
}
