package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// newFakeDockerDaemon starts an httptest.Server bound to a Unix socket
// (rather than the usual TCP loopback) so CollectDocker's real
// DialContext-over-unix-socket code path is exercised end to end, not
// mocked around. Returns the socket path.
func newFakeDockerDaemon(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()

	sockPath := filepath.Join(t.TempDir(), "docker.sock")
	l, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %q: %v", sockPath, err)
	}

	srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: handler}}
	srv.Start()
	t.Cleanup(srv.Close)

	return sockPath
}

func TestCollectDocker_NoSocketFileIsNotAnError(t *testing.T) {
	// A path that deliberately does not exist — the common "this host has
	// no Docker at all" case.
	missing := filepath.Join(t.TempDir(), "does-not-exist.sock")

	info, err := CollectDocker(context.Background(), missing)
	if err != nil {
		t.Fatalf("CollectDocker() error = %v, want nil (missing socket is not an error)", err)
	}
	if info != nil {
		t.Fatalf("CollectDocker() = %+v, want nil (must be distinguishable from a real, empty DockerInfo)", info)
	}
}

func TestCollectDocker_UnreachableSocketIsNotAnError(t *testing.T) {
	// A socket FILE that exists but nothing is listening on it anymore
	// (stale socket left behind by a stopped daemon) — create and close a
	// listener so the file exists but connections are refused.
	sockPath := filepath.Join(t.TempDir(), "stale.sock")
	l, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	l.Close() // leaves the socket file behind but nothing accepting on it

	info, err := CollectDocker(context.Background(), sockPath)
	if err != nil {
		t.Fatalf("CollectDocker() error = %v, want nil (unreachable socket must degrade quietly, not error)", err)
	}
	if info != nil {
		t.Fatalf("CollectDocker() = %+v, want nil", info)
	}
}

func TestCollectDocker_LiveDaemonWithContainers(t *testing.T) {
	sockPath := newFakeDockerDaemon(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			_ = json.NewEncoder(w).Encode(map[string]string{"Version": "24.0.7"})
		case "/containers/json":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"Names":   []string{"/keycloak"},
					"Image":   "quay.io/keycloak/keycloak:24.0",
					"ImageID": "sha256:abc123",
					"Status":  "Up 3 days",
				},
			})
		default:
			http.NotFound(w, r)
		}
	})

	info, err := CollectDocker(context.Background(), sockPath)
	if err != nil {
		t.Fatalf("CollectDocker() error = %v, want nil", err)
	}
	if info == nil {
		t.Fatal("CollectDocker() = nil, want a populated DockerInfo (daemon IS reachable)")
	}
	if info.Version != "24.0.7" {
		t.Errorf("Version = %q, want 24.0.7", info.Version)
	}
	if len(info.Containers) != 1 {
		t.Fatalf("Containers = %v, want exactly 1 entry", info.Containers)
	}
	c := info.Containers[0]
	if c.Name != "keycloak" {
		t.Errorf("Name = %q, want keycloak (leading slash must be trimmed)", c.Name)
	}
	if c.Image != "quay.io/keycloak/keycloak:24.0" {
		t.Errorf("Image = %q, want quay.io/keycloak/keycloak:24.0", c.Image)
	}
	if c.Digest != "sha256:abc123" || c.ImageID != "sha256:abc123" {
		t.Errorf("Digest = %q, ImageID = %q, want both sha256:abc123 (digest stays for v1 consumers)", c.Digest, c.ImageID)
	}
	if c.RepoDigests == nil || len(c.RepoDigests) != 0 {
		t.Errorf("RepoDigests = %#v, want an empty non-nil list (the image cannot be inspected)", c.RepoDigests)
	}
	if c.Status != "Up 3 days" {
		t.Errorf("Status = %q, want %q", c.Status, "Up 3 days")
	}
}

// TestCollectDocker_LiveDaemonWithZeroContainers proves a Docker host that
// really does have zero containers is reported as a non-nil DockerInfo with
// an empty slice — distinguishable in the resulting JSON ("docker":
// {"docker_version":"...","containers":[]} vs "docker":null) from the "no
// Docker at all" case above, which is the whole point of this task's
// honest-degradation requirement.
func TestCollectDocker_LiveDaemonWithZeroContainers(t *testing.T) {
	sockPath := newFakeDockerDaemon(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			_ = json.NewEncoder(w).Encode(map[string]string{"Version": "24.0.7"})
		case "/containers/json":
			_ = json.NewEncoder(w).Encode([]map[string]any{})
		default:
			http.NotFound(w, r)
		}
	})

	info, err := CollectDocker(context.Background(), sockPath)
	if err != nil {
		t.Fatalf("CollectDocker() error = %v, want nil", err)
	}
	if info == nil {
		t.Fatal("CollectDocker() = nil, want non-nil DockerInfo (daemon IS reachable, just has no containers)")
	}
	if len(info.Containers) != 0 {
		t.Errorf("Containers = %v, want empty", info.Containers)
	}
}

// TestCollectDocker_VersionOKButContainersFailsIsAGenuineError proves the
// "we know Docker is present and responding, but a subsequent call still
// failed" case is surfaced as a real error — unlike the "Docker isn't
// there at all" cases above, this is a genuine anomaly worth alarming on.
func TestCollectDocker_VersionOKButContainersFailsIsAGenuineError(t *testing.T) {
	sockPath := newFakeDockerDaemon(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			_ = json.NewEncoder(w).Encode(map[string]string{"Version": "24.0.7"})
		case "/containers/json":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	})

	info, err := CollectDocker(context.Background(), sockPath)
	if err == nil {
		t.Fatal("CollectDocker() error = nil, want an error (daemon responded to /version but /containers/json failed)")
	}
	if info != nil {
		t.Errorf("CollectDocker() = %+v, want nil alongside the error", info)
	}
}

func TestResolveDockerSocketPath_EmptyFallsBackToDefault(t *testing.T) {
	// Pure path-resolution logic only -- CollectDocker(ctx, "") itself can't
	// be asserted against a fixed outcome here, because whether the real
	// DefaultDockerSocketPath exists/answers depends on the host running the
	// test (it does on a GitHub Actions runner, may not on a bare-metal dev
	// box), which used to make this test flip results by environment.
	if got := resolveDockerSocketPath(""); got != DefaultDockerSocketPath {
		t.Fatalf("resolveDockerSocketPath(\"\") = %q, want %q", got, DefaultDockerSocketPath)
	}
}

func TestResolveDockerSocketPath_NonEmptyPassesThrough(t *testing.T) {
	const custom = "/tmp/custom-docker.sock"
	if got := resolveDockerSocketPath(custom); got != custom {
		t.Fatalf("resolveDockerSocketPath(%q) = %q, want %q", custom, got, custom)
	}
}

const (
	imgA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	imgB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	imgC = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

// imageDaemon answers /version, /containers/json (one container per entry of
// containers, each {name, imageID}) and /images/{id}/json from images
// (id -> RepoDigests; a missing id answers 404). hits counts image lookups
// per id.
func imageDaemon(t *testing.T, containers [][2]string, images map[string][]string, hits map[string]int) string {
	t.Helper()
	var mu sync.Mutex
	return newFakeDockerDaemon(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/version":
			_ = json.NewEncoder(w).Encode(map[string]string{"Version": "29.9.1"})
		case r.URL.Path == "/containers/json":
			var out []map[string]any
			for _, c := range containers {
				out = append(out, map[string]any{"Names": []string{"/" + c[0]}, "Image": "img", "ImageID": c[1], "Status": "Up"})
			}
			_ = json.NewEncoder(w).Encode(out)
		case strings.HasPrefix(r.URL.Path, "/images/") && strings.HasSuffix(r.URL.Path, "/json"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/images/"), "/json")
			mu.Lock()
			hits[id]++
			mu.Unlock()
			digests, ok := images[id]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"RepoDigests": digests})
		default:
			http.NotFound(w, r)
		}
	})
}

func TestCollectDocker_RepoDigestsPerImageDeduplicated(t *testing.T) {
	hits := map[string]int{}
	sock := imageDaemon(t,
		[][2]string{{"web1", imgA}, {"web2", imgA}, {"local", imgB}, {"gone", imgC}},
		map[string][]string{
			imgA: {"traefik@sha256:2222222222222222222222222222222222222222222222222222222222222222"},
			imgB: nil, // locally built image: RepoDigests is null
			// imgC: inspect answers 404
		}, hits)

	info, err := CollectDocker(context.Background(), sock)
	if err != nil || info == nil {
		t.Fatalf("CollectDocker() = %v, %v", info, err)
	}
	byName := map[string]ContainerInfo{}
	for _, c := range info.Containers {
		byName[c.Name] = c
	}
	wantA := []string{"traefik@sha256:2222222222222222222222222222222222222222222222222222222222222222"}
	for _, n := range []string{"web1", "web2"} {
		c := byName[n]
		if !reflect.DeepEqual(c.RepoDigests, wantA) || c.ImageID != imgA || c.Digest != imgA {
			t.Errorf("%s: %+v", n, c)
		}
	}
	// A local image and a failed lookup both give an empty list, never null.
	for _, n := range []string{"local", "gone"} {
		if c := byName[n]; c.RepoDigests == nil || len(c.RepoDigests) != 0 {
			t.Errorf("%s: RepoDigests = %#v, want an empty non-nil list", n, c.RepoDigests)
		}
	}
	if hits[imgA] != 1 {
		t.Errorf("image A inspected %d times, want once (de-duplicated)", hits[imgA])
	}
}

func TestCollectDocker_ImageInspectionIsBounded(t *testing.T) {
	hits := map[string]int{}
	var containers [][2]string
	images := map[string][]string{}
	for i := 0; i < maxImageInspects+30; i++ {
		id := fmt.Sprintf("sha256:%064x", i+1)
		containers = append(containers, [2]string{fmt.Sprintf("c%d", i), id})
		images[id] = []string{fmt.Sprintf("repo@sha256:%064x", i+1)}
	}
	sock := imageDaemon(t, containers, images, hits)

	info, err := CollectDocker(context.Background(), sock)
	if err != nil || info == nil {
		t.Fatalf("CollectDocker() = %v, %v", info, err)
	}
	total := 0
	for _, n := range hits {
		total += n
	}
	if total != maxImageInspects {
		t.Fatalf("image inspections = %d, want exactly %d", total, maxImageInspects)
	}
	if len(info.Containers) != maxImageInspects+30 {
		t.Fatalf("containers = %d: the bound must not drop containers", len(info.Containers))
	}
	empty := 0
	for _, c := range info.Containers {
		if c.RepoDigests == nil {
			t.Fatalf("%s has null repo_digests", c.Name)
		}
		if len(c.RepoDigests) == 0 {
			empty++
		}
	}
	if empty != 30 {
		t.Errorf("containers without digests = %d, want 30", empty)
	}
}

func TestCollectDocker_UnexpectedImageIDNeverReachesTheURL(t *testing.T) {
	hits := map[string]int{}
	sock := imageDaemon(t, [][2]string{{"odd", "../../containers/json"}, {"empty", ""}}, map[string][]string{}, hits)
	info, err := CollectDocker(context.Background(), sock)
	if err != nil || info == nil {
		t.Fatalf("CollectDocker() = %v, %v", info, err)
	}
	if len(hits) != 0 {
		t.Errorf("image lookups = %v, want none for non-sha256 ids", hits)
	}
	for _, c := range info.Containers {
		if c.RepoDigests == nil || len(c.RepoDigests) != 0 {
			t.Errorf("%s: %#v", c.Name, c.RepoDigests)
		}
	}
}

// VM-202: only a socket that exists and does not answer is reported as unreachable; no socket at all is a host without Docker.
func TestCollectDocker_ReasonDistinguishesNoDockerFromUnreachableDocker(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.sock")
	info, reason, err := collectDocker(context.Background(), missing)
	if err != nil || info != nil || reason != "" {
		t.Fatalf("no socket: info=%v reason=%q err=%v, want nil, empty reason, nil", info, reason, err)
	}

	sockPath := filepath.Join(t.TempDir(), "stale.sock")
	l, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	// Go removes the socket file when a listener closes; keep it, as a stopped daemon leaves it behind.
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	info, reason, err = collectDocker(context.Background(), sockPath)
	if err != nil || info != nil || reason != DockerUnreachable {
		t.Fatalf("stale socket: info=%v reason=%q err=%v, want nil, %q, nil", info, reason, err, DockerUnreachable)
	}
}

func TestScanResult_DockerUnavailableIsOmittedWhenEmpty(t *testing.T) {
	b, err := json.Marshal(ScanResult{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "docker_unavailable") {
		t.Fatalf("an empty reason must not be serialised (the golden inventory frame stays byte-identical): %s", b)
	}
	b, _ = json.Marshal(ScanResult{DockerUnavailable: DockerUnreachable})
	if !strings.Contains(string(b), `"docker_unavailable":"unreachable"`) {
		t.Fatalf("the reason is missing from %s", b)
	}
}
