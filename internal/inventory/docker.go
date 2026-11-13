package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

// DefaultDockerSocketPath is the well-known location of the Docker Engine
// API's Unix socket. Configurable (internal/config's DockerSocketPath) so a
// host with a non-default Docker installation can still be scanned.
const DefaultDockerSocketPath = "/var/run/docker.sock"

// resolveDockerSocketPath applies the "" -> DefaultDockerSocketPath fallback.
// Split out from CollectDocker so it can be unit-tested as pure path logic,
// without depending on whether this machine actually has a Docker daemon
// listening at that path (CollectDocker's own tests need a real or absent
// socket to be meaningful; this one doesn't touch the filesystem at all).
func resolveDockerSocketPath(socketPath string) string {
	if socketPath == "" {
		return DefaultDockerSocketPath
	}
	return socketPath
}

// dockerHTTPTimeout bounds each individual Docker Engine API call — this is
// a local Unix-socket round trip, never a network call, so a generous
// value is still "fast" while guarding against a wedged daemon hanging the
// whole inventory cycle.
const dockerHTTPTimeout = 10 * time.Second

// DockerInfo holds the Docker Engine version and the containers observed on
// this host (running and stopped — all=true — so the BOM reflects what's
// installed, not just what happens to be up at scan time).
type DockerInfo struct {
	Version    string          `json:"docker_version"`
	Containers []ContainerInfo `json:"containers"`
}

// ContainerInfo describes one container as reported by the Docker Engine
// API's GET /containers/json.
type ContainerInfo struct {
	Name   string `json:"name"`
	Image  string `json:"image"`  // Docker API "Image" field, contains repo:tag
	Digest string `json:"digest"` // Docker API "ImageID" (sha256:...); same value as ImageID, kept for v1 consumers
	Status string `json:"status"`

	// ImageID is the Docker API "ImageID" (sha256:...).
	ImageID string `json:"image_id"`
	// RepoDigests are the registry digests of the container's image
	// (GET /images/{id}/json), the value to compare with a registry. Empty
	// (never null) for a locally built image and whenever the lookup failed
	// or was skipped by the bounds below.
	RepoDigests []string `json:"repo_digests"`
}

const (
	// maxImageInspects bounds how many distinct images are inspected per scan.
	maxImageInspects = 200
	// imageInspectBudget bounds the time spent on all image inspections of a
	// scan together; the rest keep an empty repo_digests list.
	imageInspectBudget = 30 * time.Second
)

// imageIDPattern is the only image reference put into a request path. The ID
// comes from the daemon, but it is still validated: nothing else is allowed
// to reach the URL.
var imageIDPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// dockerVersionResponse is the subset of GET /version this package needs.
type dockerVersionResponse struct {
	Version string `json:"Version"`
}

// dockerContainerResponse is the subset of one GET /containers/json entry
// this package needs.
type dockerContainerResponse struct {
	Names   []string `json:"Names"`
	Image   string   `json:"Image"`
	ImageID string   `json:"ImageID"`
	Status  string   `json:"Status"`
	State   string   `json:"State"`
}

// CollectDocker connects directly to the Docker Engine API over a Unix
// socket (never shells out to the "docker" CLI — the host may not have it
// installed at all, and shelling out would be unnecessary attack surface)
// and returns the engine version plus the container list.
//
// Returns (nil, nil) — deliberately NOT an error — when Docker is simply
// not present or not reachable on this host: no socket file, or a socket
// that exists but nothing is listening/answering on it (including
// permission errors connecting to it). A host with no Docker is a normal,
// expected state for this agent (bare-metal / non-containerized hosts are
// the common case, not the exception), and callers must be able to tell
// "Docker isn't installed" (nil) apart from "Docker is installed and has
// zero containers" (non-nil DockerInfo with an empty Containers slice) —
// collapsing both into "zero containers" would repeat the exact silent-zero
// failure mode internal/cis/scanner.go's end-of-function guard exists to
// avoid for the CIS scanner (a scan that never ran must not look identical
// to a scan that ran and found nothing).
//
// A non-nil error is returned only once we know Docker IS present and
// responding (a successful GET /version) but a subsequent call still
// fails — that is a genuine, unexpected anomaly worth surfacing, not a
// "no Docker" case.
func CollectDocker(ctx context.Context, socketPath string) (*DockerInfo, error) {
	info, _, err := collectDocker(ctx, socketPath)
	return info, err
}

// DockerUnreachable is the value of ScanResult.DockerUnavailable when a Docker socket file EXISTS on the host but nothing
// usable answers on it (a permission error, a stale socket of a stopped daemon). It is NOT set when there is no socket at all:
// that is a host without Docker, a normal state. The difference matters downstream: a host with an unreachable engine may be
// running containers whose images are therefore not scanned (VM-202).
const DockerUnreachable = "unreachable"

// collectDocker is CollectDocker plus the reason the Docker block is absent: "" when there is no socket (no Docker) or the
// block was collected, DockerUnreachable when the socket exists but did not answer.
func collectDocker(ctx context.Context, socketPath string) (*DockerInfo, string, error) {
	socketPath = resolveDockerSocketPath(socketPath)

	if _, err := os.Stat(socketPath); err != nil {
		log.Printf("inventory: docker socket %q not found, skipping Docker BOM collection: %v", socketPath, err)
		return nil, "", nil
	}

	client := &http.Client{
		Timeout: dockerHTTPTimeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
	}

	version, err := dockerVersion(ctx, client)
	if err != nil {
		// Socket exists but nothing usable answers on it — most commonly a
		// permission error (agent not running as root/docker group) or a
		// stale socket file left behind by a stopped daemon. Either way,
		// this is the "Docker isn't actually available" case, not a
		// mid-scan anomaly, so it degrades the same as a missing socket.
		log.Printf("inventory: docker socket %q present but unreachable, skipping Docker BOM collection: %v", socketPath, err)
		return nil, DockerUnreachable, nil
	}

	containers, err := dockerContainers(ctx, client)
	if err != nil {
		return nil, "", fmt.Errorf("docker: list containers: %w", err)
	}

	return &DockerInfo{Version: version, Containers: containers}, "", nil
}

func dockerVersion(ctx context.Context, client *http.Client) (string, error) {
	var payload dockerVersionResponse
	if err := dockerGetJSON(ctx, client, "http://unix/version", &payload); err != nil {
		return "", err
	}
	return payload.Version, nil
}

func dockerContainers(ctx context.Context, client *http.Client) ([]ContainerInfo, error) {
	var raw []dockerContainerResponse
	if err := dockerGetJSON(ctx, client, "http://unix/containers/json?all=true", &raw); err != nil {
		return nil, err
	}

	containers := make([]ContainerInfo, 0, len(raw))
	for _, rc := range raw {
		name := rc.Image
		if len(rc.Names) > 0 {
			// Docker prefixes container names with "/" in this API.
			name = strings.TrimPrefix(rc.Names[0], "/")
		}
		status := rc.Status
		if status == "" {
			status = rc.State
		}
		containers = append(containers, ContainerInfo{
			Name:        name,
			Image:       rc.Image,
			Digest:      rc.ImageID,
			Status:      status,
			ImageID:     rc.ImageID,
			RepoDigests: []string{},
		})
	}
	fillRepoDigests(ctx, client, containers)
	return containers, nil
}

// dockerImageResponse is the subset of GET /images/{id}/json this package needs.
type dockerImageResponse struct {
	RepoDigests []string `json:"RepoDigests"`
}

// fillRepoDigests sets RepoDigests on every container from the image
// inspection of its image, once per distinct image, at most maxImageInspects
// images and imageInspectBudget in total. A failed or skipped lookup leaves
// the empty list and never fails the scan; it is reported in one log line.
func fillRepoDigests(ctx context.Context, client *http.Client, containers []ContainerInfo) {
	ctx, cancel := context.WithTimeout(ctx, imageInspectBudget)
	defer cancel()

	byImage := make(map[string][]string)
	inspected, failed, skipped := 0, 0, 0
	for i := range containers {
		id := containers[i].ImageID
		if digests, seen := byImage[id]; seen {
			containers[i].RepoDigests = digests
			continue
		}
		digests := []string{}
		switch {
		case !imageIDPattern.MatchString(id):
			skipped++
		case inspected >= maxImageInspects || ctx.Err() != nil:
			skipped++
		default:
			inspected++
			var img dockerImageResponse
			if err := dockerGetJSON(ctx, client, "http://unix/images/"+id+"/json", &img); err != nil {
				failed++
			} else if img.RepoDigests != nil {
				digests = img.RepoDigests
			}
		}
		byImage[id] = digests
		containers[i].RepoDigests = digests
	}
	if failed > 0 || skipped > 0 {
		log.Printf("inventory: docker image digests: %d inspected, %d failed, %d skipped (limit %d images / %s)",
			inspected, failed, skipped, maxImageInspects, imageInspectBudget)
	}
}

// dockerGetJSON issues a GET request over the (already Unix-socket-dialing)
// client and decodes a JSON response body into out. The host/URL scheme is
// a placeholder — DialContext ignores it and always dials the configured
// Unix socket instead.
func dockerGetJSON(ctx context.Context, client *http.Client, url string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d from %s", resp.StatusCode, url)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
