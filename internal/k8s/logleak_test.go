package k8s

// Deliberately its own file rather than more cases in agent_test.go: these
// assert on the CONTENT of Run's captured log output, which is a security
// property of the whole loop (client.go's error construction plus agent.go's
// logging of it), not a behaviour of either file alone.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
)

// TestRun_ReflectedTokenNeverReachesLog drives the real Run loop against a
// backend that echoes the X-K8s-Agent-Token it received straight back into
// its own error body, and asserts on what actually landed in the log
// buffer.
//
// The failure this guards is not "the code has a Printf with the token in
// it" — it never did (see TestRun_ConnectionTokenNeverLogged). It is the
// indirect path: server-controlled response body → error string → log
// line. A proxy, WAF or error page that quotes the offending request
// header is enough to write this cluster's live credential into the pod
// log, forever, at one line per heartbeat interval.
func TestRun_ReflectedTokenNeverReachesLog(t *testing.T) {
	const mintedToken = "minted-connection-token-deadbeefcafe"

	var heartbeats int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"data":{"agentId":"agent-1","connectionToken":%q,"clusterName":"c"}}`, mintedToken)
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			atomic.AddInt32(&heartbeats, 1)
			// 502, deliberately NOT 404: this must land in Run's default
			// "heartbeat failed" branch (which logs the error verbatim),
			// not the re-registration branch, which discards the body.
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprintf(w, `<html>upstream rejected header X-K8s-Agent-Token: %s</html>`, r.Header.Get("X-K8s-Agent-Token"))
		default:
			t.Errorf("unexpected request path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var logBuf bytes.Buffer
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
		Clientset:    fake.NewSimpleClientset(),
		AgentVersion: "0.1.0-test",
		Logger:       log.New(&logBuf, "", 0),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	if err := Run(ctx, deps); err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}

	// Run returned, so nothing else is writing to logBuf any more.
	logged := logBuf.String()

	if got := atomic.LoadInt32(&heartbeats); got < 1 {
		t.Fatalf("heartbeat calls = %d, want at least 1 — no heartbeat was attempted, so every assertion below would pass vacuously", got)
	}
	if !strings.Contains(logged, "heartbeat failed") {
		t.Fatalf("log does not contain a 'heartbeat failed' line, so the logging path under test never ran:\n%s", logged)
	}
	if !strings.Contains(logged, "[redacted]") {
		t.Errorf("log does not contain a [redacted] marker — the reflected token was not redacted, or the body stopped being logged at all:\n%s", logged)
	}
	if strings.Contains(logged, mintedToken) {
		t.Errorf("log contains the live connection token, reflected back by the server:\n%s", logged)
	}
}

// TestRun_ReflectedRegistrationTokenNeverReachesLog is the same guard for
// the register call, whose failures registerWithBackoff logs verbatim on
// every retry.
func TestRun_ReflectedRegistrationTokenNeverReachesLog(t *testing.T) {
	const registrationToken = "one-time-registration-token-9988aa"

	origInitial, origMax := RegisterInitialBackoff, RegisterMaxBackoff
	RegisterInitialBackoff, RegisterMaxBackoff = 5*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { RegisterInitialBackoff, RegisterMaxBackoff = origInitial, origMax })

	var registerCalls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/register") {
			w.WriteHeader(http.StatusOK)
			return
		}
		atomic.AddInt32(&registerCalls, 1)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		// 503, not 4xx: a transient status keeps registerWithBackoff
		// retrying and logging, which is the path being asserted on. A 4xx
		// would return immediately and end Run before any retry line.
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintf(w, `{"error":"cannot verify registrationToken %v right now"}`, body["registrationToken"])
	}))
	defer srv.Close()

	var logBuf bytes.Buffer
	cfg := &Config{
		APIURL:             srv.URL,
		ClusterName:        "my-cluster",
		RegistrationToken:  registrationToken,
		Namespace:          "sencai-system",
		IdentitySecretName: testIdentitySecretName,
		HeartbeatInterval:  10 * time.Millisecond,
	}
	deps := Deps{
		Config:       cfg,
		Backend:      NewBackendClient(srv.URL, nil, "0.1.0-test"),
		Clientset:    fake.NewSimpleClientset(),
		AgentVersion: "0.1.0-test",
		Logger:       log.New(&logBuf, "", 0),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	// Run returns ctx.Err()-derived failure here (registration never
	// succeeded before the deadline); the log content is what matters.
	_ = Run(ctx, deps)
	logged := logBuf.String()

	if got := atomic.LoadInt32(&registerCalls); got < 2 {
		t.Fatalf("register calls = %d, want at least 2 (one failure plus a retry) — the retry-logging path never ran", got)
	}
	if !strings.Contains(logged, "registration attempt failed") {
		t.Fatalf("log does not contain a 'registration attempt failed' line, so the logging path under test never ran:\n%s", logged)
	}
	if !strings.Contains(logged, "[redacted]") {
		t.Errorf("log does not contain a [redacted] marker — the reflected registration token was not redacted:\n%s", logged)
	}
	if strings.Contains(logged, registrationToken) {
		t.Errorf("log contains the registration token, reflected back by the server:\n%s", logged)
	}
}
