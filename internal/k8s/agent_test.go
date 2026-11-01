package k8s

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// withFastBackoff overrides the package-level backoff vars for the
// duration of a test and restores them afterward — tests exercising
// retry behaviour must not wait real wall-clock seconds/minutes.
func withFastBackoff(t *testing.T) {
	t.Helper()
	origInitial, origMax := RegisterInitialBackoff, RegisterMaxBackoff
	origHbInitial, origHbMax := HeartbeatFailureInitialBackoff, HeartbeatFailureMaxBackoff
	RegisterInitialBackoff = 5 * time.Millisecond
	RegisterMaxBackoff = 20 * time.Millisecond
	HeartbeatFailureInitialBackoff = time.Millisecond
	HeartbeatFailureMaxBackoff = 5 * time.Millisecond
	t.Cleanup(func() {
		RegisterInitialBackoff, RegisterMaxBackoff = origInitial, origMax
		HeartbeatFailureInitialBackoff, HeartbeatFailureMaxBackoff = origHbInitial, origHbMax
	})
}

// writeBackendError answers the way sencai-backend's error writer does
// (internal/problem: RFC 7807, application/problem+json). The client only
// believes a 404/401/403 that is recognisably the backend's, so a test that
// stands in for "the backend says this token is dead" must say it like this.
func writeBackendError(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(fmt.Sprintf(`{"type":"about:blank","title":%q,"status":%d,"detail":"x"}`, http.StatusText(status), status)))
}

// withFastReRegistrationCooldown overrides ReRegistrationCooldown for the
// duration of a test — same rationale as withFastBackoff above, needed by
// any test that drives Run() through more than one heartbeat-triggered
// re-registration.
func withFastReRegistrationCooldown(t *testing.T, d time.Duration) {
	t.Helper()
	orig := ReRegistrationCooldown
	ReRegistrationCooldown = d
	t.Cleanup(func() {
		ReRegistrationCooldown = orig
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
		APIURL:             srv.URL,
		ClusterName:        "my-cluster",
		RegistrationToken:  "reg-tok",
		IdentitySecretName: testIdentitySecretName,
		HeartbeatInterval:  10 * time.Millisecond,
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
				writeBackendError(w, http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := &Config{
		APIURL:             srv.URL,
		ClusterName:        "my-cluster",
		RegistrationToken:  "reg-tok",
		IdentitySecretName: testIdentitySecretName,
		HeartbeatInterval:  10 * time.Millisecond,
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

// A heartbeat-triggered re-registration replaces the agent id and the connection token. The inventory runner reads
// them from the shared holder for every request, so Run must publish the NEW pair there as well — otherwise the runner
// keeps sending the dead token and every upload is refused until the pod restarts (design 4.7, section 8 row
// "credentials rotated (re-registration)").
func TestRun_ReRegistrationPublishesCredentialsToInventory(t *testing.T) {
	withFastBackoff(t)
	withFastReRegistrationCooldown(t, time.Millisecond)

	var registerCalls int32
	var heartbeatCalls int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			n := atomic.AddInt32(&registerCalls, 1)
			w.WriteHeader(http.StatusCreated)
			// Every registration issues a distinguishable id and token, so the holder can only match the second one
			// when Run published the second registration.
			_, _ = w.Write([]byte(`{"data":{"agentId":"agent-` + strconv.Itoa(int(n)) + `","connectionToken":"conn-tok-` + strconv.Itoa(int(n)) + `","clusterName":"c"}}`))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			if atomic.AddInt32(&heartbeatCalls, 1) == 1 {
				// The backend deleted or rotated the record: the first heartbeat is told its token is dead.
				writeBackendError(w, http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	creds := &credentialHolder{}
	cfg := &Config{
		APIURL:             srv.URL,
		ClusterName:        "my-cluster",
		RegistrationToken:  "reg-tok",
		IdentitySecretName: testIdentitySecretName,
		HeartbeatInterval:  10 * time.Millisecond,
	}
	deps := Deps{
		Config:       cfg,
		Backend:      NewBackendClient(srv.URL, nil, "0.1.0-test"),
		Clientset:    fake.NewSimpleClientset(),
		AgentVersion: "0.1.0-test",
		Logger:       discardLogger(),
		creds:        creds,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	if err := Run(ctx, deps); err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}

	if got := atomic.LoadInt32(&registerCalls); got != 2 {
		t.Fatalf("register calls = %d, want exactly 2 (initial + re-register after the 404)", got)
	}
	id, token, ok := creds.Get()
	if !ok || id != "agent-2" || token != "conn-tok-2" {
		t.Errorf("credential holder = (%q, %q, ok=%v) after the re-registration, want (agent-2, conn-tok-2, true): the inventory runner would keep the dead credentials", id, token, ok)
	}
}

func TestRun_PermanentRegistrationFailureReturnsError(t *testing.T) {
	withFastBackoff(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeBackendError(w, http.StatusForbidden)
	}))
	defer srv.Close()

	cfg := &Config{
		APIURL:             srv.URL,
		ClusterName:        "my-cluster",
		RegistrationToken:  "bad-tok",
		IdentitySecretName: testIdentitySecretName,
		HeartbeatInterval:  10 * time.Millisecond,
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
		APIURL:             srv.URL,
		ClusterName:        "my-cluster",
		RegistrationToken:  "reg-tok",
		IdentitySecretName: testIdentitySecretName,
		HeartbeatInterval:  50 * time.Millisecond,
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
		APIURL:             srv.URL,
		ClusterName:        "my-cluster",
		RegistrationToken:  "reg-tok",
		IdentitySecretName: testIdentitySecretName,
		HeartbeatInterval:  5 * time.Second, // long enough that only shutdown ends the test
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

// --- Identity persistence ---------------------------------------------

func TestRun_PersistedIdentitySkipsRegistration(t *testing.T) {
	withFastBackoff(t)

	var registerCalls int32
	var heartbeatCalls int32
	var capturedToken atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			// Must never be hit — a valid persisted identity means Run
			// skips registration entirely (see CLAUDE.md's note on what "done" means).
			atomic.AddInt32(&registerCalls, 1)
			t.Errorf("unexpected call to /register — a valid persisted identity was available and should have been reused")
			w.WriteHeader(http.StatusInternalServerError)
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			atomic.AddInt32(&heartbeatCalls, 1)
			capturedToken.Store(r.Header.Get("X-K8s-Agent-Token"))
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: testIdentitySecretName, Namespace: "sencai-system"},
		Data: map[string][]byte{
			secretKeyAgentID:         []byte("persisted-agent-id"),
			secretKeyConnectionToken: []byte("persisted-conn-tok"),
		},
	})

	cfg := &Config{
		APIURL:             srv.URL,
		ClusterName:        "my-cluster",
		RegistrationToken:  "reg-tok",
		Namespace:          "sencai-system",
		IdentitySecretName: testIdentitySecretName,
		HeartbeatInterval:  10 * time.Millisecond,
	}
	deps := Deps{
		Config:       cfg,
		Backend:      NewBackendClient(srv.URL, nil, "0.1.0-test"),
		Clientset:    cs,
		AgentVersion: "0.1.0-test",
		Logger:       discardLogger(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	if err := Run(ctx, deps); err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}

	if got := atomic.LoadInt32(&registerCalls); got != 0 {
		t.Errorf("register calls = %d, want exactly 0 (persisted identity must be reused, never re-registered)", got)
	}
	if got := atomic.LoadInt32(&heartbeatCalls); got < 1 {
		t.Errorf("heartbeat calls = %d, want at least 1", got)
	}
	if got := capturedToken.Load(); got != "persisted-conn-tok" {
		t.Errorf("heartbeat token = %v, want the persisted connection token", got)
	}
}

func TestRun_NoPersistedIdentityRegistersAndWritesSecret(t *testing.T) {
	withFastBackoff(t)

	var registerCalls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			atomic.AddInt32(&registerCalls, 1)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"agentId":"fresh-agent-id","connectionToken":"fresh-conn-tok","clusterName":"c"}}`))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cs := fake.NewSimpleClientset() // no identity secret present

	cfg := &Config{
		APIURL:             srv.URL,
		ClusterName:        "my-cluster",
		RegistrationToken:  "reg-tok",
		Namespace:          "sencai-system",
		IdentitySecretName: testIdentitySecretName,
		HeartbeatInterval:  10 * time.Millisecond,
	}
	deps := Deps{
		Config:       cfg,
		Backend:      NewBackendClient(srv.URL, nil, "0.1.0-test"),
		Clientset:    cs,
		AgentVersion: "0.1.0-test",
		Logger:       discardLogger(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	if err := Run(ctx, deps); err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}

	if got := atomic.LoadInt32(&registerCalls); got != 1 {
		t.Errorf("register calls = %d, want exactly 1", got)
	}

	secret, err := cs.CoreV1().Secrets("sencai-system").Get(context.Background(), testIdentitySecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected identity secret to have been written, Get() failed: %v", err)
	}
	if got := string(secret.Data[secretKeyAgentID]); got != "fresh-agent-id" {
		t.Errorf("secret agentId = %q, want fresh-agent-id", got)
	}
	if got := string(secret.Data[secretKeyConnectionToken]); got != "fresh-conn-tok" {
		t.Errorf("secret connectionToken = %q, want fresh-conn-tok", got)
	}
}

func TestRun_HeartbeatTokenInvalidDiscardsIdentityAndReRegisters(t *testing.T) {
	withFastBackoff(t)
	withFastReRegistrationCooldown(t, time.Millisecond)

	var registerCalls int32
	var heartbeatCalls int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			n := atomic.AddInt32(&registerCalls, 1)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"agentId":"agent-1","connectionToken":"conn-tok-` + strconv.Itoa(int(n)) + `","clusterName":"c"}}`))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			n := atomic.AddInt32(&heartbeatCalls, 1)
			if n == 1 {
				// The persisted identity is stale — the server no longer
				// recognizes it (record deleted / DB restored / etc).
				writeBackendError(w, http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: testIdentitySecretName, Namespace: "sencai-system"},
		Data: map[string][]byte{
			secretKeyAgentID:         []byte("stale-agent-id"),
			secretKeyConnectionToken: []byte("stale-conn-tok"),
		},
	})

	cfg := &Config{
		APIURL:             srv.URL,
		ClusterName:        "my-cluster",
		RegistrationToken:  "reg-tok",
		Namespace:          "sencai-system",
		IdentitySecretName: testIdentitySecretName,
		HeartbeatInterval:  10 * time.Millisecond,
	}
	deps := Deps{
		Config:       cfg,
		Backend:      NewBackendClient(srv.URL, nil, "0.1.0-test"),
		Clientset:    cs,
		AgentVersion: "0.1.0-test",
		Logger:       discardLogger(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	if err := Run(ctx, deps); err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}

	if got := atomic.LoadInt32(&registerCalls); got != 1 {
		t.Errorf("register calls = %d, want exactly 1 (one re-registration after the stale identity was rejected)", got)
	}

	secret, err := cs.CoreV1().Secrets("sencai-system").Get(context.Background(), testIdentitySecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get() identity secret after re-registration: unexpected error: %v", err)
	}
	if got := string(secret.Data[secretKeyAgentID]); got != "agent-1" {
		t.Errorf("secret agentId after re-registration = %q, want agent-1 (the fresh identity, not the stale one)", got)
	}
	if got := string(secret.Data[secretKeyConnectionToken]); got != "conn-tok-1" {
		t.Errorf("secret connectionToken after re-registration = %q, want conn-tok-1 (the stale identity must have been discarded)", got)
	}
}

func TestRun_RepeatedHeartbeatRejectionDoesNotLoopForever(t *testing.T) {
	withFastBackoff(t)
	// A very short cooldown so this test doesn't need to wait real
	// wall-clock minutes, but still non-zero so the cooldown-skip branch
	// genuinely executes at least once (proving it is not silently a
	// no-op) rather than every attempt racing straight past it.
	withFastReRegistrationCooldown(t, 5*time.Millisecond)

	var registerCalls int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			atomic.AddInt32(&registerCalls, 1)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"agentId":"agent-1","connectionToken":"conn-tok","clusterName":"c"}}`))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			// The backend NEVER accepts a heartbeat, no matter how many
			// times this agent re-registers — the pathological case
			// maxReRegistrationAttempts/ReRegistrationCooldown exist to
			// bound.
			writeBackendError(w, http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := &Config{
		APIURL:             srv.URL,
		ClusterName:        "my-cluster",
		RegistrationToken:  "reg-tok",
		Namespace:          "sencai-system",
		IdentitySecretName: testIdentitySecretName,
		HeartbeatInterval:  time.Millisecond, // deliberately faster than the cooldown
	}
	deps := Deps{
		Config:       cfg,
		Backend:      NewBackendClient(srv.URL, nil, "0.1.0-test"),
		Clientset:    fake.NewSimpleClientset(),
		AgentVersion: "0.1.0-test",
		Logger:       discardLogger(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var runErr error
	done := make(chan struct{})
	go func() {
		runErr = Run(ctx, deps)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("Run() did not give up and return within 4s — repeated heartbeat rejection must eventually stop retrying, not loop forever")
	}

	if runErr == nil {
		t.Fatal("Run() error = nil, want a give-up error after repeated re-registration attempts")
	}

	// The whole point: with a 1ms heartbeat interval racing against this
	// bound, an unbounded implementation would call /register hundreds or
	// thousands of times before the 4s test deadline. A bounded one calls
	// it once for the initial registration plus at most
	// maxReRegistrationAttempts re-registrations.
	got := atomic.LoadInt32(&registerCalls)
	want := int32(1 + maxReRegistrationAttempts)
	if got != want {
		t.Errorf("register calls = %d, want exactly %d (1 initial + %d bounded re-registration attempts) — got a runaway or under-firing loop instead",
			got, want, maxReRegistrationAttempts)
	}
}

func TestRun_ConnectionTokenNeverLogged(t *testing.T) {
	withFastBackoff(t)
	withFastReRegistrationCooldown(t, time.Millisecond)

	const initialToken = "super-secret-initial-connection-token"
	const reRegisteredToken = "super-secret-rotated-connection-token"

	var heartbeatCalls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"agentId":"agent-1","connectionToken":"` + reRegisteredToken + `","clusterName":"c"}}`))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			n := atomic.AddInt32(&heartbeatCalls, 1)
			if n == 1 {
				writeBackendError(w, http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Start from a persisted identity (exercises the "reusing persisted
	// identity" log line) whose token then gets rejected and replaced via
	// re-registration (exercises the "re-registered" log line) — between
	// the two, every log call site in Run() that touches a connection
	// token is exercised at least once.
	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: testIdentitySecretName, Namespace: "sencai-system"},
		Data: map[string][]byte{
			secretKeyAgentID:         []byte("agent-1"),
			secretKeyConnectionToken: []byte(initialToken),
		},
	})

	var logBuf bytes.Buffer
	logger := log.New(&logBuf, "", 0)

	cfg := &Config{
		APIURL:             srv.URL,
		ClusterName:        "my-cluster",
		RegistrationToken:  "reg-tok",
		Namespace:          "sencai-system",
		IdentitySecretName: testIdentitySecretName,
		HeartbeatInterval:  10 * time.Millisecond,
	}
	deps := Deps{
		Config:       cfg,
		Backend:      NewBackendClient(srv.URL, nil, "0.1.0-test"),
		Clientset:    cs,
		AgentVersion: "0.1.0-test",
		Logger:       logger,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	if err := Run(ctx, deps); err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if atomic.LoadInt32(&heartbeatCalls) < 2 {
		t.Fatalf("heartbeat calls = %d, want at least 2 (need both the rejection and a follow-up)", heartbeatCalls)
	}

	logged := logBuf.String()
	if strings.Contains(logged, initialToken) {
		t.Errorf("log output contains the persisted connection token — it must never be logged:\n%s", logged)
	}
	if strings.Contains(logged, reRegisteredToken) {
		t.Errorf("log output contains the freshly re-registered connection token — it must never be logged:\n%s", logged)
	}
}

// TestRun_HealthTracksRegistrationAndHeartbeat asserts the probe state is
// driven by what actually happened on the wire, not merely by Run having
// been entered: readiness is false until a registration completes, and the
// recorded heartbeat outcome matches the response the backend really sent.
func TestRun_HealthTracksRegistrationAndHeartbeat(t *testing.T) {
	withFastBackoff(t)

	// The first register attempt fails transiently, so there is a real
	// window in which Run is running but has no identity — precisely the
	// state a static 200 probe would misreport as healthy.
	var registerCalls, heartbeatCalls int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			if atomic.AddInt32(&registerCalls, 1) == 1 {
				<-release // hold the first attempt open until the test has probed
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"agentId":"agent-1","connectionToken":"conn-tok-1","clusterName":"c"}}`))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			atomic.AddInt32(&heartbeatCalls, 1)
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected request path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	health := NewHealth(30 * time.Second)
	cfg := &Config{
		APIURL:             srv.URL,
		ClusterName:        "my-cluster",
		RegistrationToken:  "reg-tok",
		IdentitySecretName: testIdentitySecretName,
		HeartbeatInterval:  10 * time.Millisecond,
	}
	deps := Deps{
		Config:       cfg,
		Backend:      NewBackendClient(srv.URL, nil, "0.1.0-test"),
		Clientset:    fake.NewSimpleClientset(),
		AgentVersion: "0.1.0-test",
		Logger:       discardLogger(),
		Health:       health,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, deps) }()

	// Wait until Run is provably inside its first /register call, then
	// assert the pod is NotReady while it has no identity.
	waitFor(t, time.Second, func() bool { return atomic.LoadInt32(&registerCalls) >= 1 })
	if ready, report := health.Ready(); ready {
		t.Errorf("Ready() true while still registering: %+v", report)
	}
	if alive, report := health.Live(); !alive {
		t.Errorf("Live() false while a registration attempt is in flight: %+v", report)
	}
	close(release)

	// ...and Ready once a heartbeat has actually been accepted.
	waitFor(t, time.Second, func() bool { return atomic.LoadInt32(&heartbeatCalls) >= 1 })
	waitFor(t, time.Second, func() bool { ready, _ := health.Ready(); return ready })

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}

	_, report := health.Ready()
	if !report.Registered {
		t.Error("registered = false after a successful registration")
	}
	if report.HeartbeatsOk < 1 {
		t.Errorf("heartbeatsOk = %d, want at least 1", report.HeartbeatsOk)
	}
	if report.LastHeartbeatError != "" {
		t.Errorf("lastHeartbeatError = %q after the backend returned 200", report.LastHeartbeatError)
	}
}

// TestRun_HealthRecordsRejectedHeartbeat proves the recorded state follows
// the backend's real answer: a 404 (this backend's "token invalid or agent
// record gone" — see client.go) must land in the probe body as an error,
// never be swallowed because Run "handled" it by re-registering.
func TestRun_HealthRecordsRejectedHeartbeat(t *testing.T) {
	withFastBackoff(t)
	withFastReRegistrationCooldown(t, time.Hour) // one re-registration only

	var heartbeatCalls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"agentId":"agent-1","connectionToken":"conn-tok-1","clusterName":"c"}}`))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			atomic.AddInt32(&heartbeatCalls, 1)
			writeBackendError(w, http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	health := NewHealth(30 * time.Second)
	deps := Deps{
		Config: &Config{
			APIURL:             srv.URL,
			ClusterName:        "my-cluster",
			RegistrationToken:  "reg-tok",
			IdentitySecretName: testIdentitySecretName,
			HeartbeatInterval:  10 * time.Millisecond,
		},
		Backend:      NewBackendClient(srv.URL, nil, "0.1.0-test"),
		Clientset:    fake.NewSimpleClientset(),
		AgentVersion: "0.1.0-test",
		Logger:       discardLogger(),
		Health:       health,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := Run(ctx, deps); err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if atomic.LoadInt32(&heartbeatCalls) < 1 {
		t.Fatal("no heartbeat was ever attempted")
	}

	_, report := health.Ready()
	if report.HeartbeatsOk != 0 {
		t.Errorf("heartbeatsOk = %d, want 0 — every heartbeat was rejected with 404", report.HeartbeatsOk)
	}
	if report.HeartbeatsFailed < 1 {
		t.Errorf("heartbeatsFailed = %d, want at least 1", report.HeartbeatsFailed)
	}
	if report.LastHeartbeatError == "" {
		t.Error("lastHeartbeatError empty even though every heartbeat was rejected")
	}
	if report.SecondsSinceLastHeartbeatOk != nil {
		t.Error("secondsSinceLastHeartbeatOk reported even though no heartbeat was ever accepted")
	}
}

// waitFor polls cond until it holds or the deadline passes. Used instead
// of a fixed sleep so these tests neither flake on a loaded machine nor
// pad the suite with wall-clock waits.
func waitFor(t *testing.T, limit time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("condition not met within %s", limit)
}
