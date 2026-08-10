package inventory

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
	if c.Digest != "sha256:abc123" {
		t.Errorf("Digest = %q, want sha256:abc123", c.Digest)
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
