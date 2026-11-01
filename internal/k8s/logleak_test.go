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

// TestAPIURLPasswordNeverReachesLog drives a SENCAI_API_URL carrying
// basic-auth userinfo through every path that renders it for a human, and
// asserts on the bytes that actually landed in the log buffer.
//
// The three paths are not variations on one theme — they are three
// different functions that each independently had a way to print the
// password, and the two that came after the first fix were only reachable
// with a URL malformed enough that url.Parse either failed or produced an
// opaque URL with no userinfo section to strip:
//
//	start            Config.StartupLogLine — the first line of every pod log
//	malformed value  LoadConfig's rejection, which main() hands to Fatalf
//	parse failure    the register/heartbeat error path (redactedEndpoint,
//	                 plus the *url.Error net/http hands back, whose own URL
//	                 field is unredacted when the URL was never parseable)
//
// Every subtest writes into one shared buffer, and the final check is over
// the whole of it: the guarantee is "this password appears nowhere in the
// captured log", not "each line was individually fine".
func TestAPIURLPasswordNeverReachesLog(t *testing.T) {
	const password = "hunter2-must-never-be-logged"

	// Three shapes, deliberately: one well-formed (the ordinary
	// authenticating-proxy case), one that url.Parse accepts only as an
	// OPAQUE URL — u.User is nil there, so a "parse it and check u.User"
	// redactor waves it through — and one url.Parse rejects outright.
	const (
		wellFormed  = "http://svc:" + password + "@backend.internal"
		opaque      = "svc:" + password + "@backend.internal"
		unparseable = "http://svc:" + password + "@backend.internal:notaport"
	)

	var logBuf bytes.Buffer
	logger := log.New(&logBuf, "k8s-agent: ", 0)

	// Each subtest calls this on the slice of log it just produced, so a
	// regression names the path that leaked rather than only tripping the
	// whole-buffer check at the end.
	assertClean := func(t *testing.T, what, apiURL, logged string) {
		t.Helper()
		if strings.Contains(logged, password) {
			t.Errorf("%s leaked SENCAI_API_URL=%q's password into the log: %q", what, apiURL, logged)
		}
	}

	t.Run("startup line", func(t *testing.T) {
		for _, apiURL := range []string{wellFormed, opaque, unparseable} {
			before := logBuf.Len()
			cfg := &Config{APIURL: apiURL, ClusterName: "my-cluster", HeartbeatInterval: 30 * time.Second}
			logger.Print(cfg.StartupLogLine("0.1.0-test"))

			line := logBuf.String()[before:]
			if !strings.Contains(line, "starting: ") || !strings.Contains(line, "cluster=my-cluster") {
				t.Fatalf("startup line for %q did not render, so the assertion below would pass vacuously: %q", apiURL, line)
			}
			if !strings.Contains(line, "backend.internal") {
				t.Errorf("startup line for %q dropped the hostname — redaction must hide the credential, not the endpoint: %q", apiURL, line)
			}
			assertClean(t, "Config.StartupLogLine", apiURL, line)
		}
	})

	t.Run("malformed SENCAI_API_URL rejected by LoadConfig", func(t *testing.T) {
		// Only the two malformed shapes reach this branch; wellFormed is a
		// valid absolute URL and LoadConfig accepts it.
		for _, apiURL := range []string{opaque, unparseable} {
			t.Setenv("SENCAI_API_URL", apiURL)
			t.Setenv("SENCAI_CLUSTER_NAME", "my-cluster")
			t.Setenv("SENCAI_REGISTRATION_TOKEN", "reg-tok")

			before := logBuf.Len()
			cfg, err := LoadConfig()
			if err == nil {
				t.Fatalf("LoadConfig() with SENCAI_API_URL=%q returned config %+v, want a rejection", apiURL, cfg)
			}
			// Exactly what cmd/k8sagent does with it (log.Fatalf's format).
			logger.Printf("fatal: %v", err)

			line := logBuf.String()[before:]
			if !strings.Contains(line, "is not a valid absolute URL") {
				t.Fatalf("LoadConfig rejection for %q did not reach the log: %q", apiURL, line)
			}
			assertClean(t, "LoadConfig's rejection", apiURL, line)
		}
	})

	t.Run("unparseable URL through the register path", func(t *testing.T) {
		// url.Parse rejects this, so http.NewRequestWithContext fails
		// before any request is built — the error carries the raw URL
		// unless this package rewrites it.
		before := logBuf.Len()
		c := NewBackendClient(unparseable, &http.Client{Timeout: time.Second}, "0.1.0-test")
		if _, err := c.Register(context.Background(), RegisterParams{RegistrationToken: "reg-tok", ClusterName: "my-cluster"}); err != nil {
			logger.Printf("registration attempt failed: %v", err)
		} else {
			t.Fatal("Register() error = nil, want a request-build failure")
		}
		if _, err := c.Heartbeat(context.Background(), "agent-1", "conn-tok", Metrics{}, "0.1.0-test", nil, nil); err != nil {
			logger.Printf("heartbeat failed: %v", err)
		} else {
			t.Fatal("Heartbeat() error = nil, want a request-build failure")
		}

		lines := logBuf.String()[before:]
		if !strings.Contains(lines, "registration attempt failed") || !strings.Contains(lines, "heartbeat failed") {
			t.Fatalf("neither error reached the log, so the assertions would pass vacuously: %q", lines)
		}
		if !strings.Contains(lines, redactedUserinfo) {
			t.Errorf("no %s marker — the userinfo was dropped silently or not redacted at all: %q", redactedUserinfo, lines)
		}
		assertClean(t, "Register/Heartbeat request-build failure", unparseable, lines)
	})

	t.Run("dial failure against a well-formed URL", func(t *testing.T) {
		// Port 1 is never listening, so this fails in Client.Do — the
		// branch that formats redactedEndpoint into the message.
		before := logBuf.Len()
		c := NewBackendClient("http://svc:"+password+"@127.0.0.1:1", &http.Client{Timeout: 5 * time.Second}, "0.1.0-test")
		if _, err := c.Register(context.Background(), RegisterParams{RegistrationToken: "reg-tok", ClusterName: "my-cluster"}); err != nil {
			logger.Printf("registration attempt failed: %v", err)
		} else {
			t.Fatal("Register() error = nil, want a dial failure")
		}

		line := logBuf.String()[before:]
		if !strings.Contains(line, "svc:xxxxx@") {
			t.Errorf("want url.Redacted()'s marker for a well-formed URL (username kept, password masked): %q", line)
		}
		assertClean(t, "Register dial failure", "http://svc:"+password+"@127.0.0.1:1", line)
	})

	// The whole point, stated once over everything captured above.
	if logged := logBuf.String(); strings.Contains(logged, password) {
		t.Fatalf("SENCAI_API_URL's password reached the log:\n%s", logged)
	}
}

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
