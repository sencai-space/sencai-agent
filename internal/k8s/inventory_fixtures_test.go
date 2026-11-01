package k8s

// Shared test helpers of the inventory: an in-memory kubeReader, pod builders, and the fixtures under
// testdata/kubeapi (API-shaped JSON with CANARY- strings planted everywhere the allowlist must not reach).

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func invQuiet() *log.Logger { return log.New(io.Discard, "", 0) }

func invJSON(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeKube is an in-memory kubeReader: a list per path, returned as the pages it was given.
type fakeKube struct {
	mu    sync.Mutex
	pages map[string][][]byte
	errs  map[string]error
	calls []fakeKubeCall
}

type fakeKubeCall struct {
	Path     string
	Query    url.Values
	PageSize int
}

func newFakeKube() *fakeKube {
	return &fakeKube{pages: map[string][][]byte{}, errs: map[string]error{}}
}

// list registers a list response (one page) for path.
func (f *fakeKube) list(t testing.TB, path string, items ...any) *fakeKube {
	f.pages[path] = [][]byte{invJSON(t, map[string]any{"items": items})}
	return f
}

func (f *fakeKube) raw(path string, pages ...[]byte) *fakeKube { f.pages[path] = pages; return f }

func (f *fakeKube) fail(path string, err error) *fakeKube { f.errs[path] = err; return f }

func (f *fakeKube) ListPages(ctx context.Context, path string, q url.Values, pageSize int, fn func([]byte) error) error {
	f.mu.Lock()
	f.calls = append(f.calls, fakeKubeCall{Path: path, Query: q, PageSize: pageSize})
	err, ok := f.errs[path]
	pages := f.pages[path]
	f.mu.Unlock()
	if ok {
		return err
	}
	if pages == nil {
		return &kubeError{Class: kubeNotFound, Status: 404}
	}
	for _, p := range pages {
		if err := fn(p); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeKube) callsTo(path string) []fakeKubeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []fakeKubeCall
	for _, c := range f.calls {
		if c.Path == path {
			out = append(out, c)
		}
	}
	return out
}

// ---------------------------------------------------------------------------------------------------------------------
// Pod builders
// ---------------------------------------------------------------------------------------------------------------------

type invCtr struct {
	Name         string
	Image        string
	Pull         string
	Privileged   *bool
	RunAsNonRoot *bool
	ReadOnly     *bool
	Caps         []string
	CPU, Memory  bool
}

type invPod struct {
	NS, Name       string
	OwnerKind      string
	OwnerName      string
	Controller     *bool
	Hash           string
	Node           string
	Phase          string
	SA             string
	Automount      *bool
	HostNet, HostP bool
	PodNonRoot     *bool
	Containers     []invCtr
	Inits          []invCtr
	ImageIDs       map[string]string // container name -> imageID
	InitImageIDs   map[string]string
}

func bptr(b bool) *bool { return &b }

func (c invCtr) json() map[string]any {
	m := map[string]any{"name": c.Name, "image": c.Image}
	if c.Pull != "" {
		m["imagePullPolicy"] = c.Pull
	}
	sc := map[string]any{}
	if c.Privileged != nil {
		sc["privileged"] = *c.Privileged
	}
	if c.RunAsNonRoot != nil {
		sc["runAsNonRoot"] = *c.RunAsNonRoot
	}
	if c.ReadOnly != nil {
		sc["readOnlyRootFilesystem"] = *c.ReadOnly
	}
	if len(c.Caps) > 0 {
		sc["capabilities"] = map[string]any{"add": c.Caps}
	}
	if len(sc) > 0 {
		m["securityContext"] = sc
	}
	req := map[string]any{}
	if c.CPU {
		req["cpu"] = "100m"
	}
	if c.Memory {
		req["memory"] = "64Mi"
	}
	if len(req) > 0 {
		m["resources"] = map[string]any{"requests": req}
	}
	return m
}

func (p invPod) json() map[string]any {
	meta := map[string]any{"name": p.Name, "namespace": p.NS}
	if p.Hash != "" {
		meta["labels"] = map[string]any{"pod-template-hash": p.Hash}
	}
	if p.OwnerKind != "" {
		ref := map[string]any{"kind": p.OwnerKind, "name": p.OwnerName}
		if p.Controller != nil {
			ref["controller"] = *p.Controller
		}
		meta["ownerReferences"] = []any{ref}
	}
	spec := map[string]any{}
	if p.SA != "" {
		spec["serviceAccountName"] = p.SA
	}
	if p.Automount != nil {
		spec["automountServiceAccountToken"] = *p.Automount
	}
	if p.HostNet {
		spec["hostNetwork"] = true
	}
	if p.HostP {
		spec["hostPID"] = true
	}
	if p.Node != "" {
		spec["nodeName"] = p.Node
	}
	if p.PodNonRoot != nil {
		spec["securityContext"] = map[string]any{"runAsNonRoot": *p.PodNonRoot}
	}
	var cs, ics []any
	for _, c := range p.Containers {
		cs = append(cs, c.json())
	}
	for _, c := range p.Inits {
		ics = append(ics, c.json())
	}
	spec["containers"] = cs
	if len(ics) > 0 {
		spec["initContainers"] = ics
	}
	phase := p.Phase
	if phase == "" {
		phase = "Running"
	}
	status := map[string]any{"phase": phase}
	statuses := func(m map[string]string) []any {
		var out []any
		names := make([]string, 0, len(m))
		for n := range m {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			out = append(out, map[string]any{"name": n, "imageID": m[n]})
		}
		return out
	}
	if len(p.ImageIDs) > 0 {
		status["containerStatuses"] = statuses(p.ImageIDs)
	}
	if len(p.InitImageIDs) > 0 {
		status["initContainerStatuses"] = statuses(p.InitImageIDs)
	}
	return map[string]any{"metadata": meta, "spec": spec, "status": status}
}

// invDecodePod runs a pod through JSON like the API would deliver it.
func invDecodePod(t testing.TB, p invPod) *podProj {
	t.Helper()
	var out podProj
	if err := json.Unmarshal(invJSON(t, p.json()), &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

// invCollectWorkloads runs the real collector over the given pods.
func invCollectWorkloads(t testing.TB, f nsFilter, facts *cycleFacts, pods ...invPod) sectionResult {
	t.Helper()
	items := make([]any, 0, len(pods))
	for _, p := range pods {
		items = append(items, p.json())
	}
	kr := newFakeKube()
	kr.list(t, "/api/v1/pods", items...)
	res := collectWorkloads{}.Collect(context.Background(), kr, f, facts, invQuiet())
	res.applyLimits(secWorkloads)
	return res
}

// ---------------------------------------------------------------------------------------------------------------------
// Fixture files and the API server that serves them
// ---------------------------------------------------------------------------------------------------------------------

func invFixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "kubeapi", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var canaryRe = regexp.MustCompile(`CANARY-[A-Za-z0-9_-]+`)

// invFixtureCanaries returns every distinct CANARY- string of the fixtures, so the leak tests need no hand-kept list.
func invFixtureCanaries(t testing.TB) []string {
	t.Helper()
	seen := map[string]bool{}
	for _, f := range append([]string{"pods.json", "nodes.json", "namespaces.json", "namespace-kube-system.json"}, invExtraListFiles()...) {
		for _, m := range canaryRe.FindAll(invFixture(t, f), -1) {
			seen[string(m)] = true
		}
	}
	out := make([]string, 0, len(seen))
	for c := range seen {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// invKubeAPI is a minimal Kubernetes API server: it serves the fixtures with real limit/continue paging and, like a
// careless API server would, IGNORES field selectors (so the client-side filter is what is under test).
type invKubeAPI struct {
	*httptest.Server
	mu       sync.Mutex
	requests []string
	gone     map[string]int // path -> number of remaining 410 answers for a continue request
	status   map[string]int // path -> forced status
	// lists are the cluster-wide lists of the namespaced and RBAC kinds, by collection path. A request below
	// /namespaces/<ns>/ is answered from the same list narrowed to that namespace, like a real API server does.
	lists map[string][]json.RawMessage
}

// invExtraLists maps the collection path of every kind beyond pods/nodes/namespaces to its fixture file.
var invExtraLists = map[string]string{
	"/apis/networking.k8s.io/v1/networkpolicies":             "networkpolicies.json",
	"/apis/networking.k8s.io/v1/ingresses":                   "ingresses.json",
	"/apis/rbac.authorization.k8s.io/v1/clusterroles":        "clusterroles.json",
	"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings": "clusterrolebindings.json",
	"/apis/rbac.authorization.k8s.io/v1/roles":               "roles.json",
	"/apis/rbac.authorization.k8s.io/v1/rolebindings":        "rolebindings.json",
	"/apis/argoproj.io/v1alpha1/applications":                "argo-applications.json",
}

func invExtraListPaths() []string {
	out := make([]string, 0, len(invExtraLists))
	for p := range invExtraLists {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func invExtraListFiles() []string {
	out := make([]string, 0, len(invExtraLists))
	for _, f := range invExtraLists {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// invExtraItems loads the fixture lists of invExtraLists.
func invExtraItems(t testing.TB) map[string][]json.RawMessage {
	t.Helper()
	out := map[string][]json.RawMessage{}
	for path, file := range invExtraLists {
		out[path] = invListItems(t, file)
	}
	return out
}

// invNamespacedPath splits /apis/<g>/<v>/namespaces/<ns>/<resource> into its cluster-wide collection path and the
// namespace; ok is false for any other path.
func invNamespacedPath(p string) (collection, ns string, ok bool) {
	i := strings.Index(p, "/namespaces/")
	if i < 0 || !strings.HasPrefix(p, "/apis/") {
		return "", "", false
	}
	rest := strings.SplitN(p[i+len("/namespaces/"):], "/", 2)
	if len(rest) != 2 || rest[0] == "" || rest[1] == "" {
		return "", "", false
	}
	return p[:i] + "/" + rest[1], rest[0], true
}

func invListItems(t testing.TB, file string) []json.RawMessage {
	t.Helper()
	var l struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(invFixture(t, file), &l); err != nil {
		t.Fatal(err)
	}
	return l.Items
}

func newInvKubeAPI(t testing.TB) *invKubeAPI {
	t.Helper()
	return newInvKubeAPIFrom(t, invListItems(t, "pods.json"), invListItems(t, "nodes.json"), invListItems(t, "namespaces.json"), invFixture(t, "namespace-kube-system.json"))
}

// newInvKubeAPIFrom serves the given lists (the property test serves a copy with injected keys).
func newInvKubeAPIFrom(t testing.TB, pods, nodes, nss []json.RawMessage, kubeSystem []byte) *invKubeAPI {
	t.Helper()
	api := &invKubeAPI{gone: map[string]int{}, status: map[string]int{}, lists: invExtraItems(t)}
	api.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.mu.Lock()
		api.requests = append(api.requests, r.URL.Path+"?"+r.URL.RawQuery)
		forced := api.status[r.URL.Path]
		goneLeft := api.gone[r.URL.Path]
		if goneLeft > 0 && r.URL.Query().Get("continue") != "" {
			api.gone[r.URL.Path]--
			api.mu.Unlock()
			invStatus(w, 410, "Expired")
			return
		}
		api.mu.Unlock()
		if forced != 0 {
			invStatus(w, forced, http.StatusText(forced))
			return
		}
		var items []json.RawMessage
		switch {
		case r.URL.Path == "/version":
			_, _ = w.Write([]byte(`{"major":"1","minor":"30","gitVersion":"v1.30.4+k3s1"}`))
			return
		case r.URL.Path == "/api/v1/namespaces/kube-system":
			_, _ = w.Write(kubeSystem)
			return
		case r.URL.Path == "/api/v1/nodes":
			items = nodes
		case r.URL.Path == "/api/v1/namespaces":
			items = nss
		case r.URL.Path == "/api/v1/pods":
			items = pods
		case strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/") && strings.HasSuffix(r.URL.Path, "/pods"):
			ns := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/"), "/pods")
			for _, p := range pods {
				var m struct {
					Metadata struct {
						Namespace string `json:"namespace"`
					} `json:"metadata"`
				}
				_ = json.Unmarshal(p, &m)
				if m.Metadata.Namespace == ns {
					items = append(items, p)
				}
			}
		default:
			api.mu.Lock()
			list, ok := api.lists[r.URL.Path]
			if coll, ns, nsd := invNamespacedPath(r.URL.Path); !ok && nsd {
				if all, found := api.lists[coll]; found {
					for _, it := range all {
						var m struct {
							Metadata struct {
								Namespace string `json:"namespace"`
							} `json:"metadata"`
						}
						_ = json.Unmarshal(it, &m)
						if m.Metadata.Namespace == ns {
							list = append(list, it)
						}
					}
					ok = true
				}
			}
			api.mu.Unlock()
			if !ok {
				invStatus(w, 404, "NotFound")
				return
			}
			items = list
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		start, _ := strconv.Atoi(r.URL.Query().Get("continue"))
		end := len(items)
		cont := ""
		if limit > 0 && start+limit < end {
			end = start + limit
			cont = strconv.Itoa(end)
		}
		page := map[string]any{"kind": "List", "metadata": map[string]any{"continue": cont}, "items": items[start:end]}
		b, _ := json.Marshal(page)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	t.Cleanup(api.Close)
	return api
}

func invStatus(w http.ResponseWriter, code int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","message":"x","reason":"` + reason + `","code":` + strconv.Itoa(code) + `}`))
}

func (a *invKubeAPI) requestLog() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.requests...)
}

// invClientset is a REAL clientset aimed at a test server, without client-side rate limiting.
func invClientset(t testing.TB, host string) kubernetes.Interface {
	t.Helper()
	cs, err := kubernetes.NewForConfig(&rest.Config{Host: host, QPS: -1})
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

func invRESTReader(t testing.TB, host string) kubeReader {
	t.Helper()
	kr, err := newRESTKubeReader(invClientset(t, host))
	if err != nil {
		t.Fatal(err)
	}
	return kr
}
