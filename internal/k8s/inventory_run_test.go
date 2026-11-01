package k8s

// Run-level tests: the heartbeat capability report, the credential holder fed by registration, and the whole thing
// end to end against a fake backend and a real client-go REST client.

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
)

func TestHeartbeatCarriesInventoryReport(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer srv.Close()
	c := NewBackendClient(srv.URL, nil, "0.2.0")

	filter, _ := parseNsFilter("", "private-data")
	rep := &InventoryReport{
		Protocol: 1, Enabled: true, IntervalSeconds: 900,
		Sections:        InventorySectionStates{Nodes: "enabled", Namespaces: "enabled", NetworkPolicies: "enabled", Workloads: "enabled", Ingresses: "enabled", RBAC: "disabled", Argo: "disabled"},
		NamespaceFilter: InventoryFilterReport{Mode: filter.Mode(), AllowCount: 0, DenyCount: 1}, DryRun: "off", ConfigError: "",
		Last: InventoryLast{Result: "sent", At: "2026-11-01T10:15:00Z", DurationMs: 1840, Records: 214, Bytes: 183422, Chunks: 1},
	}
	if _, err := c.Heartbeat(context.Background(), "a", "t", Metrics{}, "0.2.0", nil, rep); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Heartbeat(context.Background(), "a", "t", Metrics{}, "0.2.0", nil, nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	// The exact shape of design section 4.8.
	const want = `"inventory":{"protocol":1,"enabled":true,"intervalSeconds":900,` +
		`"sections":{"nodes":"enabled","namespaces":"enabled","networkPolicies":"enabled","workloads":"enabled","ingresses":"enabled","rbac":"disabled","argo":"disabled"},` +
		`"namespaceFilter":{"mode":"deny","allowCount":0,"denyCount":1},"dryRun":"off","configError":"",` +
		`"last":{"result":"sent","at":"2026-11-01T10:15:00Z","durationMs":1840,"records":214,"bytes":183422,"chunks":1,"error":""}}`
	if !strings.Contains(bodies[0], want) {
		t.Errorf("heartbeat body\n%s\ndoes not contain\n%s", bodies[0], want)
	}
	if strings.Contains(bodies[1], "inventory") {
		t.Errorf("an agent without a report must omit the member (the backend reads that as 'predates the feature'): %s", bodies[1])
	}
	// The report never carries the namespace names or their hash.
	if strings.Contains(bodies[0], "private-data") || strings.Contains(bodies[0], filter.Hash()) {
		t.Error("the report leaked the filter")
	}
}

func TestReportOfASwitchedOffAgent(t *testing.T) {
	r := newInventoryRunner(inventoryDeps{Config: parseInventoryConfig(invEnv(nil)), APIURL: "http://x", AgentVersion: "t"})
	b, _ := json.Marshal(r.Report())
	for _, want := range []string{`"enabled":false`, `"intervalSeconds":900`, `"rbac":"disabled"`, `"nodes":"enabled"`, `"mode":"all"`, `"dryRun":"off"`, `"result":"none"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("report %s lacks %s", b, want)
		}
	}
}

// runAgent runs Run against a backend double until stop returns true or the limit passes.
type invHeartbeats struct {
	mu     sync.Mutex
	bodies []json.RawMessage
}

func (h *invHeartbeats) add(b []byte) { h.mu.Lock(); h.bodies = append(h.bodies, b); h.mu.Unlock() }
func (h *invHeartbeats) last() json.RawMessage {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.bodies) == 0 {
		return nil
	}
	return h.bodies[len(h.bodies)-1]
}
func (h *invHeartbeats) count() int { h.mu.Lock(); defer h.mu.Unlock(); return len(h.bodies) }

func TestRun_HeartbeatAlwaysCarriesTheInventoryReport(t *testing.T) {
	withFastBackoff(t)
	hb := &invHeartbeats{}
	var invCalls int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"data":{"agentId":"agent-1","connectionToken":"tok","clusterName":"c"}}`))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			hb.add(b)
			w.WriteHeader(200)
		default:
			mu.Lock()
			invCalls++
			mu.Unlock()
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()

	cfg := &Config{APIURL: srv.URL, ClusterName: "c", RegistrationToken: "r", IdentitySecretName: testIdentitySecretName, HeartbeatInterval: 10 * time.Millisecond,
		Inventory: parseInventoryConfig(invEnv(map[string]string{"SENCAI_INVENTORY_INTERVAL": "nonsense"}))}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Deps{Config: cfg, Backend: NewBackendClient(srv.URL, nil, "t"), Clientset: fake.NewSimpleClientset(), AgentVersion: "t", Logger: discardLogger()})
	}()
	waitFor(t, 5*time.Second, func() bool { return hb.count() >= 2 })
	cancel()
	<-done

	var body struct {
		Inventory *InventoryReport `json:"inventory"`
	}
	if err := json.Unmarshal(hb.last(), &body); err != nil || body.Inventory == nil {
		t.Fatalf("heartbeat %s", hb.last())
	}
	if body.Inventory.Enabled || body.Inventory.ConfigError == "" || body.Inventory.Protocol != 1 {
		t.Errorf("a config error switches the feature off and is reported: %+v", body.Inventory)
	}
	mu.Lock()
	defer mu.Unlock()
	if invCalls != 0 {
		t.Errorf("a switched-off agent made %d inventory requests", invCalls)
	}
}

// The whole thing: Run registers, publishes the credentials, the runner collects through a real client-go REST client
// and uploads begin/chunks/commit with the token the registration produced, and the next heartbeat reports the result.
func TestRun_InventoryEndToEnd(t *testing.T) {
	withFastBackoff(t)
	oldPoll, oldFirst := inventoryCredentialPoll, inventoryFirstRunDelay
	inventoryCredentialPoll = 2 * time.Millisecond
	inventoryFirstRunDelay = func() time.Duration { return 5 * time.Millisecond }
	defer func() { inventoryCredentialPoll, inventoryFirstRunDelay = oldPoll, oldFirst }()

	kube := newInvKubeAPI(t)
	hb := &invHeartbeats{}
	be := newInvBackend(t, nil)
	var registered sync.WaitGroup
	registered.Add(1)
	var once sync.Once
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			once.Do(registered.Done)
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"data":{"agentId":"agent-77","connectionToken":"conn-tok-77","clusterName":"c"}}`))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			b, _ := io.ReadAll(r.Body)
			hb.add(b)
			w.WriteHeader(200)
		case strings.HasSuffix(r.URL.Path, "/inventory"):
			// Hand the request to the capturing backend double.
			b, _ := io.ReadAll(r.Body)
			req, _ := http.NewRequest(http.MethodPost, be.URL+r.URL.Path, strings.NewReader(string(b)))
			req.Header = r.Header.Clone()
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				w.WriteHeader(502)
				return
			}
			defer resp.Body.Close()
			w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
		default:
			w.WriteHeader(404)
		}
	}))
	defer front.Close()

	filter, _ := parseNsFilter("", "canary-denied-ns")
	cfg := &Config{APIURL: front.URL, ClusterName: "c", RegistrationToken: "reg", IdentitySecretName: testIdentitySecretName, HeartbeatInterval: 15 * time.Millisecond,
		Inventory: InventoryConfig{Enabled: true, Interval: time.Hour, DryRun: dryRunOff, Filter: filter, Sections: append([]string(nil), defaultInventorySections...)}}
	logs := newSafeBuf()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Deps{Config: cfg, Backend: NewBackendClient(front.URL, nil, "t"), Clientset: invClientset(t, kube.URL), AgentVersion: "0.2.0-e2e", Logger: log.New(logs, "", 0)})
	}()
	waitFor(t, 10*time.Second, func() bool { return strings.Contains(be.phases(), "commit") })

	reqs := be.requests()
	if reqs[0].Phase != "begin" || reqs[0].Token != "conn-tok-77" || !strings.Contains(reqs[0].Path, "/agent-77/inventory") {
		t.Errorf("the runner must use the identity registration produced: %+v", reqs[0])
	}
	// The next heartbeat tells the platform what happened.
	waitFor(t, 5*time.Second, func() bool {
		var body struct {
			Inventory *InventoryReport `json:"inventory"`
		}
		_ = json.Unmarshal(hb.last(), &body)
		return body.Inventory != nil && body.Inventory.Last.Result == "sent"
	})
	var body struct {
		Inventory *InventoryReport `json:"inventory"`
	}
	_ = json.Unmarshal(hb.last(), &body)
	if !body.Inventory.Enabled || body.Inventory.Last.Records == 0 || body.Inventory.Last.Chunks == 0 || body.Inventory.NamespaceFilter.Mode != "deny" {
		t.Errorf("report: %+v", body.Inventory)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, p := range be.requests() {
		if strings.Contains(string(p.Body), "CANARY") {
			t.Fatalf("canary in a request body: %s", p.Body)
		}
	}
	if strings.Contains(logs.String(), "conn-tok-77") {
		t.Error("the connection token reached the log")
	}
}
