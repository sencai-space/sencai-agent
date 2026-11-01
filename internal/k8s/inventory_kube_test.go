package k8s

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
)

func invCountPods(t testing.TB, kr kubeReader, pageSize int, reset func()) (pages, pods int, err error) {
	t.Helper()
	err = listAll(context.Background(), kr, "/api/v1/pods", nil, pageSize, func() {
		pages, pods = 0, 0
		if reset != nil {
			reset()
		}
	}, func(page []byte) error {
		var l podList
		if err := json.Unmarshal(page, &l); err != nil {
			return err
		}
		pages++
		pods += len(l.Items)
		return nil
	})
	return pages, pods, err
}

// The real client-go REST client, against an API that pages with limit/continue: this is also the proof of the
// premise the design flags as UNVERIFIED 2 (Discovery().RESTClient() + Stream + an explicit JSON Accept on v0.31).
func TestPagerFollowsContinue(t *testing.T) {
	api := newInvKubeAPI(t)
	kr := invRESTReader(t, api.URL)
	pages, pods, err := invCountPods(t, kr, 4, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pods != 9 || pages != 3 {
		t.Fatalf("pages=%d pods=%d, want 3 pages / 9 pods", pages, pods)
	}
	reqs := api.requestLog()
	if len(reqs) != 3 {
		t.Fatalf("requests: %v", reqs)
	}
	if !strings.Contains(reqs[0], "limit=4") || strings.Contains(reqs[0], "continue") {
		t.Errorf("first request %q", reqs[0])
	}
	for _, r := range reqs[1:] {
		if !strings.Contains(r, "limit=4") || !strings.Contains(r, "continue=") {
			t.Errorf("continuation request %q", r)
		}
	}
	for _, r := range reqs {
		if strings.Contains(r, "resourceVersion") {
			t.Errorf("a resourceVersion makes the API ignore limit and return the whole list: %q", r)
		}
	}
}

func TestRESTReaderSendsJSONAcceptAndQuery(t *testing.T) {
	var accept, selector, ua atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accept.Store(r.Header.Get("Accept"))
		selector.Store(r.URL.Query().Get("fieldSelector"))
		ua.Store(r.URL.Path)
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer srv.Close()
	kr := invRESTReader(t, srv.URL)
	if err := kr.ListPages(context.Background(), "/api/v1/pods", url.Values{"fieldSelector": {"status.phase!=Failed"}}, 10, func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if accept.Load() != "application/json" {
		t.Errorf("Accept = %v", accept.Load())
	}
	if selector.Load() != "status.phase!=Failed" || ua.Load() != "/api/v1/pods" {
		t.Errorf("query not passed through: %v %v", selector.Load(), ua.Load())
	}
}

func TestPagerRestartsOn410ThenFails(t *testing.T) {
	// One expired continue token: the section restarts from the beginning and the abandoned pass leaves nothing behind.
	api := newInvKubeAPI(t)
	api.gone["/api/v1/pods"] = 1
	kr := invRESTReader(t, api.URL)
	resets := 0
	pages, pods, err := invCountPods(t, kr, 4, func() { resets++ })
	if err != nil {
		t.Fatal(err)
	}
	if resets != 1 || pods != 9 || pages != 3 {
		t.Fatalf("resets=%d pages=%d pods=%d: after a restart the result must be exactly one full pass", resets, pages, pods)
	}

	// A token that expires every time: restarted twice, then the section is an error (gone_exhausted).
	api2 := newInvKubeAPI(t)
	api2.gone["/api/v1/pods"] = 100
	resets = 0
	_, _, err = invCountPods(t, invRESTReader(t, api2.URL), 4, func() { resets++ })
	if classOf(err) != kubeGoneExhausted {
		t.Fatalf("err = %v (%s), want gone_exhausted", err, classOf(err))
	}
	if resets != 2 {
		t.Errorf("restarted %d times, want exactly 2", resets)
	}
	res := kubeErrorResult("pods", err)
	if res.Status != invError || res.Reason != "gone_exhausted" {
		t.Errorf("%+v", res)
	}
}

func TestPagerCapsPageBytes(t *testing.T) {
	api := newInvKubeAPI(t)
	old := maxPageBytes
	maxPageBytes = 2048
	defer func() { maxPageBytes = old }()
	_, _, err := invCountPods(t, invRESTReader(t, api.URL), 100, nil)
	if classOf(err) != kubePageTooLarge {
		t.Fatalf("err = %v (%s), want page_too_large", err, classOf(err))
	}
	// A larger cap lets the same page through.
	maxPageBytes = 1 << 20
	if _, _, err := invCountPods(t, invRESTReader(t, api.URL), 100, nil); err != nil {
		t.Fatalf("a page under the cap failed: %v", err)
	}
}

func TestPagerClassifiesErrors(t *testing.T) {
	cases := map[int]kubeErrorClass{401: kubeForbidden, 403: kubeForbidden, 404: kubeNotFound, 410: kubeGone, 500: kubeOther, 503: kubeOther}
	for code, want := range cases {
		api := newInvKubeAPI(t)
		api.status["/api/v1/pods"] = code
		err := invRESTReader(t, api.URL).ListPages(context.Background(), "/api/v1/pods", nil, 10, func([]byte) error { return nil })
		if classOf(err) != want {
			t.Errorf("HTTP %d => %s, want %s (%v)", code, classOf(err), want, err)
		}
		if err != nil && strings.Contains(err.Error(), "Failure") {
			t.Errorf("the API server's status text must not travel in the error: %v", err)
		}
	}
}

func TestPagerTimesOutPerPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer srv.Close()
	old := inventoryPageTimeout
	inventoryPageTimeout = 150 * time.Millisecond
	defer func() { inventoryPageTimeout = old }()
	start := time.Now()
	err := invRESTReader(t, srv.URL).ListPages(context.Background(), "/api/v1/pods", nil, 10, func([]byte) error { return nil })
	if classOf(err) != kubeTimeout {
		t.Fatalf("err = %v (%s), want timeout", err, classOf(err))
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("the page timeout did not apply: %s", time.Since(start))
	}
	// A cancelled cycle is a timeout too.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := invRESTReader(t, srv.URL).ListPages(ctx, "/api/v1/pods", nil, 10, func([]byte) error { return nil }); classOf(err) != kubeTimeout {
		t.Errorf("cancelled context => %s", classOf(err))
	}
}

func TestNewRESTKubeReaderRefusesAClientsetWithoutTransport(t *testing.T) {
	if _, err := newRESTKubeReader(fake.NewSimpleClientset()); err == nil {
		t.Fatal("the fake clientset has no REST transport; a reader must not pretend otherwise")
	}
	if _, err := newRESTKubeReader(nil); err == nil {
		t.Fatal("nil clientset accepted")
	}
}

// Collectors go through the same code on a real clientset: the node platform read and the cluster uid GET.
func TestRealReaderServesNodesAndUID(t *testing.T) {
	api := newInvKubeAPI(t)
	kr := invRESTReader(t, api.URL)
	if got := readClusterUID(context.Background(), kr); got != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("uid %q", got)
	}
	if got := readNodePlatforms(context.Background(), kr); got["node-w-1"] != "linux/amd64" {
		t.Errorf("platforms %v", got)
	}
	// The single object GET carries no limit.
	for _, r := range api.requestLog() {
		if strings.HasPrefix(r, "/api/v1/namespaces/kube-system?") && strings.Contains(r, "limit") {
			t.Errorf("uid GET sent a limit: %s", r)
		}
	}
}
