package k8s

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------------------------------------------------
// A capturing, scriptable stand-in for sencai-backend's inventory route
// ---------------------------------------------------------------------------------------------------------------------

type invReq struct {
	N     int
	Phase string
	Path  string
	Token string
	Body  []byte
}

type invBackend struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []invReq
	// script decides the answer for request number n (1-based); nil means the happy path.
	script func(r invReq) (status int, contentType, body string)
}

func newInvBackend(t testing.TB, script func(r invReq) (int, string, string)) *invBackend {
	t.Helper()
	b := &invBackend{script: script}
	b.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var head struct {
			Phase string `json:"phase"`
		}
		_ = json.Unmarshal(body, &head)
		b.mu.Lock()
		req := invReq{N: len(b.reqs) + 1, Phase: head.Phase, Path: r.URL.Path, Token: r.Header.Get("X-K8s-Agent-Token"), Body: body}
		b.reqs = append(b.reqs, req)
		b.mu.Unlock()
		if !strings.HasSuffix(r.URL.Path, "/inventory") {
			t.Errorf("the inventory runner called %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		status, ct, resp := 0, "", ""
		if b.script != nil {
			status, ct, resp = b.script(req)
		}
		if status == 0 { // happy path
			status, ct = 200, "application/json"
			switch req.Phase {
			case "begin":
				var begin wireBegin
				_ = json.Unmarshal(body, &begin)
				resp = fmt.Sprintf(`{"data":{"action":"send","chunks":%d}}`, begin.Chunks)
			case "chunk":
				resp = `{"data":{"accepted":1,"rejected":0}}`
			case "commit":
				resp = `{"data":{"action":"committed","sections":{},"removed":{}}}`
			}
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, resp)
	}))
	t.Cleanup(b.Close)
	return b
}

func (b *invBackend) requests() []invReq {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]invReq(nil), b.reqs...)
}

func (b *invBackend) phases() string {
	var ps []string
	for _, r := range b.requests() {
		ps = append(ps, r.Phase)
	}
	return strings.Join(ps, ",")
}

// invProblem answers the way sencai-backend's error writer does (RFC 7807 with a `code` extension member).
func invProblem(status int, code string) func(invReq) (int, string, string) {
	return func(invReq) (int, string, string) {
		return status, "application/problem+json", fmt.Sprintf(`{"type":"about:blank","title":%q,"status":%d,"code":%q}`, http.StatusText(status), status, code)
	}
}

// invRunner builds a runner over the given kube reader, with the five default sections, test timings and a log buffer.
func invRunner(t testing.TB, backendURL string, kr kubeReader, mod func(*InventoryConfig)) (*inventoryRunner, *credentialHolder, *bytes.Buffer) {
	t.Helper()
	cfg := InventoryConfig{
		Enabled: true, Interval: 900 * time.Second, DryRun: dryRunOff,
		Sections: append([]string(nil), defaultInventorySections...),
	}
	if mod != nil {
		mod(&cfg)
	}
	oldDelays := inventoryRetryDelays
	inventoryRetryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { inventoryRetryDelays = oldDelays })
	creds := &credentialHolder{}
	creds.Set("agent-1", "tok-1")
	var logs bytes.Buffer
	r := newInventoryRunner(inventoryDeps{
		Config: cfg, APIURL: backendURL, AgentVersion: "0.2.0-test", Creds: creds, Kube: kr,
		KubeVersion: func(context.Context) string { return "v1.30.4+k3s1" }, Logger: log.New(&logs, "", 0),
	})
	return r, creds, &logs
}

// invFixtureKube is a fakeKube holding the fixture lists (no canary filtering: that is the runner's job). The
// network policy and ingress lists are there because those sections are collected by default; rbac and argo are
// opt-in and their paths are only served where a test asks for them (invFixtureKubeRBAC).
func invFixtureKube(t testing.TB) *fakeKube {
	return newFakeKube().
		raw("/api/v1/nodes", invFixture(t, "nodes.json")).
		raw("/api/v1/namespaces", invFixture(t, "namespaces.json")).
		raw("/api/v1/pods", invFixture(t, "pods.json")).
		raw("/api/v1/namespaces/kube-system", invFixture(t, "namespace-kube-system.json")).
		raw("/apis/networking.k8s.io/v1/networkpolicies", invFixture(t, "networkpolicies.json")).
		raw("/apis/networking.k8s.io/v1/ingresses", invFixture(t, "ingresses.json"))
}

// ---------------------------------------------------------------------------------------------------------------------
// The happy path and the unchanged shortcut
// ---------------------------------------------------------------------------------------------------------------------

func TestRunnerSendsBeginChunksCommit(t *testing.T) {
	be := newInvBackend(t, nil)
	r, _, logs := invRunner(t, be.URL, invFixtureKube(t), nil)
	out := r.runCycle(context.Background())
	if out.Result != "sent" || out.Err != "" {
		t.Fatalf("%+v\n%s", out, logs)
	}
	reqs := be.requests()
	if len(reqs) < 3 || reqs[0].Phase != "begin" || reqs[len(reqs)-1].Phase != "commit" {
		t.Fatalf("phases: %s", be.phases())
	}
	var begin wireBegin
	if err := json.Unmarshal(reqs[0].Body, &begin); err != nil {
		t.Fatal(err)
	}
	if begin.Chunks != len(reqs)-2 || out.Chunks != begin.Chunks {
		t.Errorf("begin declares %d chunks, %d were sent (outcome %d)", begin.Chunks, len(reqs)-2, out.Chunks)
	}
	if begin.Protocol != 1 || len(begin.SnapshotID) != 32 || !lowerHexOnly(begin.SnapshotID) || len(begin.ContentHash) != 64 {
		t.Errorf("begin header: %+v", begin)
	}
	if begin.Cluster.UID != "11111111-2222-3333-4444-555555555555" || begin.Cluster.KubernetesVersion != "v1.30.4+k3s1" || begin.Agent.Version != "0.2.0-test" {
		t.Errorf("cluster/agent: %+v %+v", begin.Cluster, begin.Agent)
	}
	if begin.Sections.Netpol().Status != invOK || begin.Sections.Ingresses.Status != invOK ||
		begin.Sections.RBAC.Status != invDisabled || begin.Sections.Argo.Status != invDisabled {
		t.Errorf("netpol and ingresses are collected by default, rbac and argo are opt-in: %+v", begin.Sections)
	}
	for i, req := range reqs {
		if req.Token != "tok-1" || !strings.Contains(req.Path, "/agent-1/inventory") {
			t.Errorf("request %d: token %q path %q", i, req.Token, req.Path)
		}
		var head struct {
			SnapshotID string `json:"snapshotId"`
			Index      *int   `json:"index"`
		}
		_ = json.Unmarshal(req.Body, &head)
		if head.SnapshotID != begin.SnapshotID {
			t.Errorf("request %d carries another snapshot id", i)
		}
		if req.Phase == "chunk" && (head.Index == nil || *head.Index != i-1) {
			t.Errorf("chunk %d has index %v", i, head.Index)
		}
		if len(req.Body) > chunkBudgetBytes && req.Phase == "chunk" {
			t.Errorf("chunk %d is %d bytes", i, len(req.Body))
		}
	}
	// What the backend received is exactly what the report says the agent sent.
	if got := r.Report().Last; got.Result != "sent" || got.Chunks != begin.Chunks || got.Records != out.Records || got.Bytes != out.Bytes || got.At == "" {
		t.Errorf("last = %+v", got)
	}
	if !strings.Contains(logs.String(), "inventory: snapshot "+begin.SnapshotID[:8]+" result=sent") {
		t.Errorf("one log line per cycle expected:\n%s", logs)
	}
}

// Netpol() is a tiny test-only accessor so the assertion above reads by section name.
func (s wireSections) Netpol() wireSectionState { return s.NetworkPolicies }

func TestRunnerUnchangedShortcut(t *testing.T) {
	for _, action := range []string{"unchanged", "already_committed"} {
		t.Run(action, func(t *testing.T) {
			be := newInvBackend(t, func(r invReq) (int, string, string) {
				return 200, "application/json", `{"data":{"action":"` + action + `"}}`
			})
			r, _, _ := invRunner(t, be.URL, invFixtureKube(t), nil)
			for cycle := 1; cycle <= 2; cycle++ {
				out := r.runCycle(context.Background())
				if out.Result != "unchanged" || out.Wait != 0 {
					t.Fatalf("cycle %d: %+v", cycle, out)
				}
				if got := be.phases(); got != strings.TrimSuffix(strings.Repeat("begin,", cycle), ",") {
					t.Fatalf("cycle %d sent %s: an unchanged cluster costs one small POST", cycle, got)
				}
			}
			if last := r.Report().Last; last.Result != "unchanged" || last.Chunks != 0 || last.Bytes == 0 {
				t.Errorf("last = %+v", last)
			}
		})
	}
}

func TestRunnerAlreadyCommittedMidUpload(t *testing.T) {
	be := newInvBackend(t, func(r invReq) (int, string, string) {
		if r.Phase == "chunk" {
			return 200, "application/json", `{"data":{"action":"already_committed"}}`
		}
		return 0, "", ""
	})
	r, _, _ := invRunner(t, be.URL, invFixtureKube(t), nil)
	out := r.runCycle(context.Background())
	if out.Result != "sent" || strings.Contains(be.phases(), "commit") {
		t.Fatalf("a late retry that hits a committed snapshot ends the upload: %+v phases=%s", out, be.phases())
	}
}

func TestRunnerReportsAForbiddenSectionAndStillSends(t *testing.T) {
	kr := invFixtureKube(t).fail("/api/v1/pods", &kubeError{Class: kubeForbidden, Status: 403})
	be := newInvBackend(t, nil)
	r, _, _ := invRunner(t, be.URL, kr, nil)
	out := r.runCycle(context.Background())
	if out.Result != "sent" || out.Err != "workloads:forbidden:pods" {
		t.Fatalf("%+v", out)
	}
	var begin wireBegin
	_ = json.Unmarshal(be.requests()[0].Body, &begin)
	w := begin.Sections.Workloads
	if w.Status != invForbidden || w.Records != 0 || w.Reason != "forbidden:pods" {
		t.Errorf("a missing permission must show as forbidden and never as clean: %+v", w)
	}
	for _, req := range be.requests() {
		if req.Phase == "chunk" && strings.Contains(string(req.Body), `"workloads"`) {
			t.Error("records of a forbidden section were sent")
		}
	}
	if last := r.Report().Last; last.Error != "workloads:forbidden:pods" {
		t.Errorf("last.error = %q", last.Error)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// §4.7: how the runner reacts to every class of answer
// ---------------------------------------------------------------------------------------------------------------------

func withRunnerTimings(t *testing.T) {
	t.Helper()
	oldForeign, oldToken, oldClient := foreignInitialWait, tokenSuspectInitialWait, clientErrorInitialWait
	foreignInitialWait = 10 * time.Millisecond
	t.Cleanup(func() {
		foreignInitialWait, tokenSuspectInitialWait, clientErrorInitialWait = oldForeign, oldToken, oldClient
	})
}

func TestRunnerReactsToEveryResponseClass(t *testing.T) {
	withRunnerTimings(t)
	retryAfter := func(status int, secs string) func(invReq) (int, string, string) {
		return invProblem(status, "rate_limited")
	}
	_ = retryAfter

	type tc struct {
		name     string
		answer   func(invReq) (int, string, string)
		result   string
		errCode  string
		wait     time.Duration // exact; 0 = the regular interval
		waitMin  time.Duration // for jittered waits
		requests int           // begin attempts made
	}
	html := func(status int) func(invReq) (int, string, string) {
		return func(invReq) (int, string, string) { return status, "text/html", "<html>nope</html>" }
	}
	cases := []tc{
		{"404 from sencai-backend: the token is suspect", invProblem(404, ""), "failed", "backend_404", 60 * time.Second, 0, 1},
		{"404 that is not the backend's (route not up)", html(404), "failed", "foreign_response", 0, 7 * time.Millisecond, 1},
		{"405", invProblem(405, ""), "failed", "foreign_response", 0, 7 * time.Millisecond, 1},
		{"403 frontend CSRF json", func(invReq) (int, string, string) {
			return 403, "application/json", `{"url":"/api/v1/k8s-agents/a/inventory","statusCode":403,"statusMessage":"Cross-origin request rejected"}`
		}, "failed", "foreign_response", 0, 7 * time.Millisecond, 1},
		{"200 html (an SPA fallback)", html(200), "failed", "foreign_response", 0, 7 * time.Millisecond, 1},
		{"501 inventory_disabled", invProblem(501, "inventory_disabled"), "failed", "backend_disabled", backendDisabledSleep, 0, 1},
		{"400 unsupported_protocol", invProblem(400, "unsupported_protocol"), "failed", "unsupported_protocol", unsupportedProtoSleep, 0, 1},
		{"429", func(invReq) (int, string, string) {
			return 429, "application/problem+json", `{"title":"Too Many Requests","status":429,"code":"rate_limited"}`
		}, "failed", "rate_limited", rateLimitedDefaultWait, 0, 1},
		{"409 inventory_busy", invProblem(409, "inventory_busy"), "failed", "inventory_busy", 0, 0, 1},
		{"409 snapshot_superseded", invProblem(409, "snapshot_superseded"), "failed", "snapshot_superseded", 0, 0, 1},
		{"503 schema_unavailable", invProblem(503, "schema_unavailable"), "failed", "schema_unavailable", schemaUnavailableSleep, 0, 1},
		{"413", invProblem(413, "body_too_large"), "failed", "rejected_413", 60 * time.Second, 0, 1},
		{"422", invProblem(422, "invalid_begin"), "failed", "rejected_422", 60 * time.Second, 0, 1},
		{"400 other", invProblem(400, "something_else"), "failed", "rejected_400", 60 * time.Second, 0, 1},
		{"500 is retried three times, then the cycle is aborted", invProblem(500, ""), "failed", "backend_500", 0, 0, 4},
		{"503 (not schema) is retried too", invProblem(503, "overloaded"), "failed", "backend_503", 0, 0, 4},
		{"200 that does not decode", func(invReq) (int, string, string) { return 200, "application/json", `not json` }, "failed", "bad_response", 0, 0, 1},
		{"200 with an unknown action", func(invReq) (int, string, string) { return 200, "application/json", `{"data":{"action":"dance"}}` }, "failed", "bad_response", 0, 0, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			be := newInvBackend(t, c.answer)
			// The test's own 60 s waits are the production defaults; the interval caps them.
			r, _, _ := invRunner(t, be.URL, invFixtureKube(t), nil)
			out := r.runCycle(context.Background())
			if out.Result != c.result || out.Err != c.errCode {
				t.Fatalf("result=%s err=%s, want %s/%s", out.Result, out.Err, c.result, c.errCode)
			}
			if c.waitMin > 0 {
				if out.Wait < c.waitMin || out.Wait > 40*time.Millisecond {
					t.Errorf("wait = %s, want about %s (jittered)", out.Wait, foreignInitialWait)
				}
			} else if out.Wait != c.wait {
				t.Errorf("wait = %s, want %s", out.Wait, c.wait)
			}
			if got := len(be.requests()); got != c.requests {
				t.Errorf("%d requests, want %d (%s)", got, c.requests, be.phases())
			}
			if last := r.Report().Last; last.Result != "failed" || last.Error != c.errCode {
				t.Errorf("last = %+v", last)
			}
		})
	}
}

func TestRunnerRateLimitedHonoursRetryAfterWithACap(t *testing.T) {
	for header, want := range map[string]time.Duration{"90": 90 * time.Second, "99999": 15 * time.Minute, "": rateLimitedDefaultWait, "soon": rateLimitedDefaultWait} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/problem+json")
			if header != "" {
				w.Header().Set("Retry-After", header)
			}
			w.WriteHeader(429)
			_, _ = io.WriteString(w, `{"title":"Too Many Requests","status":429,"code":"rate_limited"}`)
		}))
		r, _, _ := invRunner(t, srv.URL, invFixtureKube(t), nil)
		out := r.runCycle(context.Background())
		srv.Close()
		if out.Wait != want {
			t.Errorf("Retry-After %q => %s, want %s", header, out.Wait, want)
		}
	}
}

func TestRunnerBackoffGrowsAndResets(t *testing.T) {
	withRunnerTimings(t)
	var mode atomicString
	mode.Store("404")
	be := newInvBackend(t, func(r invReq) (int, string, string) {
		switch mode.Load() {
		case "404":
			return invProblem(404, "")(r)
		case "422":
			return invProblem(422, "invalid_begin")(r)
		case "html":
			return 404, "text/html", "x"
		}
		return 0, "", ""
	})
	r, _, logs := invRunner(t, be.URL, invFixtureKube(t), func(c *InventoryConfig) { c.Interval = 5 * time.Minute })

	// Token suspect: 60 s, doubling, capped at the interval.
	var waits []time.Duration
	for i := 0; i < 5; i++ {
		waits = append(waits, r.runCycle(context.Background()).Wait)
	}
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute}
	if !reflect.DeepEqual(waits, want) {
		t.Errorf("token-suspect waits %v, want %v", waits, want)
	}
	// 4xx: the same shape, from its own counter.
	mode.Store("422")
	waits = nil
	for i := 0; i < 3; i++ {
		waits = append(waits, r.runCycle(context.Background()).Wait)
	}
	if want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute}; !reflect.DeepEqual(waits, want) {
		t.Errorf("4xx waits %v, want %v", waits, want)
	}
	// Foreign answers: five in a row put the runner to sleep for 30 minutes.
	mode.Store("html")
	r2, _, logs2 := invRunner(t, be.URL, invFixtureKube(t), nil)
	for i := 1; i <= 6; i++ {
		out := r2.runCycle(context.Background())
		if i < foreignGiveUpAfter && out.Wait > time.Second {
			t.Errorf("foreign #%d waited %s", i, out.Wait)
		}
		if i >= foreignGiveUpAfter && out.Wait != foreignLongSleep {
			t.Errorf("foreign #%d waited %s, want %s", i, out.Wait, foreignLongSleep)
		}
	}
	if n := strings.Count(logs2.String(), "has not answered the inventory route as expected"); n != 1 {
		t.Errorf("the 30 minute sleep is logged once, got %d:\n%s", n, logs2)
	}
	// ...and a success resets that counter too: the next foreign answer is a short wait again, not another 30 minutes.
	mode.Store("ok")
	if out := r2.runCycle(context.Background()); out.Result != "sent" {
		t.Fatalf("%+v", out)
	}
	mode.Store("html")
	if out := r2.runCycle(context.Background()); out.Wait > time.Second {
		t.Errorf("after a success the foreign counter starts over, got a wait of %s", out.Wait)
	}
	// Success resets everything.
	mode.Store("ok")
	if out := r.runCycle(context.Background()); out.Result != "sent" {
		t.Fatalf("%+v\n%s", out, logs)
	}
	mode.Store("404")
	if w := r.runCycle(context.Background()).Wait; w != time.Minute {
		t.Errorf("after a success the token-suspect wait starts over, got %s", w)
	}
	if !strings.Contains(logs.String(), "recovered after") {
		t.Errorf("the return to normal must be logged:\n%s", logs)
	}
}

type atomicString struct {
	mu sync.Mutex
	v  string
}

func (a *atomicString) Store(s string) { a.mu.Lock(); a.v = s; a.mu.Unlock() }
func (a *atomicString) Load() string   { a.mu.Lock(); defer a.mu.Unlock(); return a.v }

func TestRunnerRetriesAChunkAfterAServerError(t *testing.T) {
	var chunkTries int
	be := newInvBackend(t, func(r invReq) (int, string, string) {
		if r.Phase == "chunk" {
			chunkTries++
			if chunkTries == 1 {
				return invProblem(502, "")(r)
			}
		}
		return 0, "", ""
	})
	r, _, _ := invRunner(t, be.URL, invFixtureKube(t), nil)
	out := r.runCycle(context.Background())
	if out.Result != "sent" {
		t.Fatalf("%+v", out)
	}
	var chunks []invReq
	for _, q := range be.requests() {
		if q.Phase == "chunk" {
			chunks = append(chunks, q)
		}
	}
	if len(chunks) < 2 || !bytes.Equal(chunks[0].Body, chunks[1].Body) {
		t.Fatalf("the retry must resend the identical chunk (it is idempotent on the backend)")
	}
}

func TestRunnerRetriesOnNetworkErrors(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if hj, ok := w.(http.Hijacker); ok {
			c, _, _ := hj.Hijack()
			c.Close() // a connection reset
		}
	}))
	defer srv.Close()
	r, _, _ := invRunner(t, srv.URL, invFixtureKube(t), nil)
	out := r.runCycle(context.Background())
	if out.Result != "failed" || out.Err != "network" || hits != 4 || out.Wait != 0 {
		t.Fatalf("%+v hits=%d", out, hits)
	}
}

// A rotated token is used at once, and a 404 never makes the runner register anything.
func TestRunnerUsesRotatedToken(t *testing.T) {
	var creds *credentialHolder
	be := newInvBackend(t, func(r invReq) (int, string, string) {
		if r.N == 1 { // the heartbeat loop re-registered meanwhile: rotate right after the first answer
			defer creds.Set("agent-1", "tok-2")
		}
		return 0, "", ""
	})
	r, c, _ := invRunner(t, be.URL, invFixtureKube(t), nil)
	creds = c
	if out := r.runCycle(context.Background()); out.Result != "sent" {
		t.Fatalf("%+v", out)
	}
	reqs := be.requests()
	if reqs[0].Token != "tok-1" {
		t.Errorf("begin used %q", reqs[0].Token)
	}
	for _, q := range reqs[1:] {
		if q.Token != "tok-2" {
			t.Errorf("%s (request %d) still used %q after the rotation", q.Phase, q.N, q.Token)
		}
	}

	// After a 404, the next cycle uses the credentials published meanwhile.
	be2 := newInvBackend(t, func(r invReq) (int, string, string) {
		if r.Token == "tok-1" {
			return invProblem(404, "")(r)
		}
		return 0, "", ""
	})
	r2, c2, _ := invRunner(t, be2.URL, invFixtureKube(t), nil)
	if out := r2.runCycle(context.Background()); out.Err != "backend_404" {
		t.Fatalf("%+v", out)
	}
	c2.Set("agent-2", "tok-3")
	if out := r2.runCycle(context.Background()); out.Result != "sent" {
		t.Fatalf("%+v", out)
	}
	if last := be2.requests()[len(be2.requests())-1]; last.Token != "tok-3" || !strings.Contains(last.Path, "/agent-2/") {
		t.Errorf("%+v", last)
	}
}

func TestRunnerWithoutCredentialsDoesNotSend(t *testing.T) {
	be := newInvBackend(t, nil)
	r, creds, _ := invRunner(t, be.URL, invFixtureKube(t), nil)
	creds.Set("", "")
	out := r.runCycle(context.Background())
	if out.Result != "failed" || len(be.requests()) != 0 {
		t.Fatalf("%+v requests=%d", out, len(be.requests()))
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Panic containment, health independence, switched off, dry run
// ---------------------------------------------------------------------------------------------------------------------

type panickyCollector struct{}

func (panickyCollector) Name() string { return secNodes }
func (panickyCollector) Collect(context.Context, kubeReader, nsFilter, *cycleFacts, *log.Logger) sectionResult {
	panic("CANARY-PANIC-VALUE")
}

func TestRunnerRecoversFromPanic(t *testing.T) {
	be := newInvBackend(t, nil)
	r, _, logs := invRunner(t, be.URL, invFixtureKube(t), nil)

	// 1. A panic inside a collector is that section's failure; the cycle goes on.
	r.collectors = append([]sectionCollector{panickyCollector{}}, r.collectors[1:]...)
	out := r.runCycle(context.Background())
	if out.Result != "sent" || !strings.Contains(out.Sections, "nodes:error") || out.Err != "nodes:internal_error" {
		t.Fatalf("%+v", out)
	}

	// 2. A panic anywhere else in the cycle is contained by runCycle: logged without its payload, reported as failed.
	r.collectors = inventoryCollectors()
	boom := true
	r.kubeVersion = func(context.Context) string {
		if boom {
			panic("CANARY-PANIC-VALUE-2")
		}
		return ""
	}
	out = r.runCycle(context.Background())
	if out.Result != "failed" || out.Err != "panic" {
		t.Fatalf("%+v", out)
	}
	if last := r.Report().Last; last.Result != "failed" || last.Error != "panic" {
		t.Errorf("last = %+v", last)
	}
	boom = false
	if out := r.runCycle(context.Background()); out.Result != "sent" {
		t.Fatalf("the runner must survive a panic: %+v", out)
	}
	if strings.Contains(logs.String(), "CANARY-PANIC") {
		t.Errorf("a panic value (it may quote object content) reached the log:\n%s", logs)
	}
	if !strings.Contains(logs.String(), "inventory: recovered panic") {
		t.Errorf("the recovery is logged:\n%s", logs)
	}
}

func TestRunnerNeverTouchesHealth(t *testing.T) {
	// Structurally: neither the runner nor its deps can hold a Health.
	healthType := reflect.TypeOf(&Health{})
	for _, v := range []any{inventoryRunner{}, inventoryDeps{}} {
		typ := reflect.TypeOf(v)
		for i := 0; i < typ.NumField(); i++ {
			if typ.Field(i).Type == healthType {
				t.Errorf("%s.%s is a *Health", typ.Name(), typ.Field(i).Name)
			}
		}
	}
	// Behaviourally: a runner whose every cycle fails leaves a Health exactly as it found it.
	h := NewHealth(30 * time.Second)
	be := newInvBackend(t, invProblem(500, ""))
	r, _, _ := invRunner(t, be.URL, invFixtureKube(t), nil)
	for i := 0; i < 3; i++ {
		r.runCycle(context.Background())
	}
	okReady, rep := h.Ready()
	if okReady || rep.HeartbeatsFailed != 0 || rep.HeartbeatsOk != 0 {
		t.Errorf("health moved: %+v", rep)
	}
}

func TestDisabledMeansNoGoroutineAndNoRequest(t *testing.T) {
	be := newInvBackend(t, nil)
	kube := invFixtureKube(t)
	r, _, logs := invRunner(t, be.URL, kube, func(c *InventoryConfig) { c.Enabled = false })
	before := runtime.NumGoroutine()
	r.Start(context.Background())
	select {
	case <-r.Done():
	default:
		t.Fatal("a disabled runner is done at once")
	}
	time.Sleep(50 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before {
		t.Errorf("goroutines %d -> %d: a disabled runner starts none", before, after)
	}
	if len(be.requests()) != 0 || len(kube.calls) != 0 {
		t.Errorf("a disabled runner made requests: backend %d, kube %d", len(be.requests()), len(kube.calls))
	}
	if r.State() != stateDisabled {
		t.Errorf("state %s", r.State())
	}
	if logs.Len() != 0 {
		t.Errorf("a plain 'off' is silent:\n%s", logs)
	}
	rep := r.Report()
	if rep.Enabled || rep.Protocol != 1 || rep.Last.Result != "none" || rep.ConfigError != "" {
		t.Errorf("report of a switched-off agent: %+v", rep)
	}
	// With a configuration error the reason is logged once and reported.
	r2, _, logs2 := invRunner(t, be.URL, kube, func(c *InventoryConfig) {
		c.Enabled = false
		c.ConfigError = "SENCAI_INVENTORY_INTERVAL=\"x\" must be an integer"
	})
	r2.Start(context.Background())
	if !strings.Contains(logs2.String(), "disabled by a configuration error") || r2.Report().ConfigError == "" {
		t.Errorf("config error not surfaced:\n%s", logs2)
	}
}

func TestDryRunSendsNothing(t *testing.T) {
	for _, mode := range []string{dryRunSummary, dryRunPrint} {
		t.Run(mode, func(t *testing.T) {
			be := newInvBackend(t, nil)
			r, _, logs := invRunner(t, be.URL, invFixtureKube(t), func(c *InventoryConfig) { c.DryRun = mode })
			out := r.runCycle(context.Background())
			if out.Result != "none" || len(be.requests()) != 0 {
				t.Fatalf("%+v requests=%d: a dry run sends nothing", out, len(be.requests()))
			}
			text := logs.String()
			if !strings.Contains(text, "dry-run section=workloads status=ok") || !strings.Contains(text, "nothing was sent") {
				t.Errorf("summary missing:\n%s", text)
			}
			printed := strings.Contains(text, `"phase":"chunk"`)
			if mode == dryRunPrint && !printed {
				t.Errorf("print mode must log every chunk exactly as it would be sent:\n%s", text)
			}
			if mode == dryRunSummary && (printed || strings.Contains(text, `"name":"api"`)) {
				t.Errorf("summary mode logs counts only:\n%s", text)
			}
			if last := r.Report().Last; last.Result != "none" || last.Records == 0 || last.Chunks == 0 {
				t.Errorf("last = %+v", last)
			}
			if rep := r.Report(); rep.DryRun != mode {
				t.Errorf("the report must say dryRun=%s: %s", mode, rep.DryRun)
			}
		})
	}
}

func TestRunnerWithoutAKubernetesClientReportsFailure(t *testing.T) {
	be := newInvBackend(t, nil)
	r, _, logs := invRunner(t, be.URL, nil, nil)
	r.Start(context.Background())
	select {
	case <-r.Done():
	case <-time.After(time.Second):
		t.Fatal("a runner with nothing to read from must not run")
	}
	if last := r.Report().Last; last.Result != "failed" || last.Error != "no_kube_client" {
		t.Errorf("last = %+v", last)
	}
	if len(be.requests()) != 0 || !strings.Contains(logs.String(), "no REST transport") {
		t.Errorf("%d requests\n%s", len(be.requests()), logs)
	}
}

// The loop itself: it waits for credentials, runs its first cycle after the (shortened) start delay, stops on cancel.
func TestRunnerLoopWaitsForCredentialsThenRuns(t *testing.T) {
	oldPoll, oldFirst := inventoryCredentialPoll, inventoryFirstRunDelay
	inventoryCredentialPoll = 2 * time.Millisecond
	inventoryFirstRunDelay = func() time.Duration { return 5 * time.Millisecond }
	defer func() { inventoryCredentialPoll, inventoryFirstRunDelay = oldPoll, oldFirst }()

	be := newInvBackend(t, nil)
	r, creds, _ := invRunner(t, be.URL, invFixtureKube(t), func(c *InventoryConfig) { c.Interval = time.Hour })
	creds.Set("", "") // not registered yet
	ctx, cancel := context.WithCancel(context.Background())
	r.Start(ctx)
	time.Sleep(60 * time.Millisecond)
	if len(be.requests()) != 0 {
		t.Fatal("the runner sent a request before it had credentials")
	}
	if r.State() != stateWaitingCredentials {
		t.Errorf("state %s", r.State())
	}
	creds.Set("agent-9", "tok-9")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(be.phases(), "commit") {
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.HasPrefix(be.phases(), "begin") || !strings.Contains(be.phases(), "commit") {
		t.Fatalf("phases %s", be.phases())
	}
	if first := be.requests()[0]; first.Token != "tok-9" || !strings.Contains(first.Path, "/agent-9/") {
		t.Errorf("%+v", first)
	}
	cancel()
	select {
	case <-r.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the runner did not stop on cancel")
	}
	if r.State() != stateStopped {
		t.Errorf("state %s", r.State())
	}
}

func TestCredentialHolder(t *testing.T) {
	var h credentialHolder
	if _, _, ok := h.Get(); ok {
		t.Fatal("empty holder reports credentials")
	}
	h.Set("a", "")
	if _, _, ok := h.Get(); ok {
		t.Fatal("an agent id without a token is not usable")
	}
	h.Set("a", "t")
	if id, tok, ok := h.Get(); !ok || id != "a" || tok != "t" {
		t.Fatal("not stored")
	}
}

// lowerHexOnly reports whether s is non-empty lower-case hex (snapshot ids).
func lowerHexOnly(s string) bool {
	return s != "" && strings.Trim(s, "0123456789abcdef") == ""
}
