// Package inventory collects the list of installed software and detects EOL.
package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// FormatVersion is the inventory wire format this agent produces
// (contract inventory-v2). A message without the key comes from a v1 agent.
const FormatVersion = 2

// Package represents an installed software package.
//
// Source is the package MANAGER (dpkg/rpm), never the source package; that is
// SrcName/SrcVersion. Distributions track vulnerabilities by source package
// (Debian: openssl, not libssl3t64), so a scanner given only the binary
// package name finds nothing and must not read that as "clean".
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source"` // dpkg/rpm/pip/npm/manual

	Arch       string `json:"arch"`            // dpkg Architecture / rpm ARCH ("" when the manager reports none)
	SrcName    string `json:"src_name"`        // dpkg ${source:Package} / name parsed from rpm SOURCERPM
	SrcVersion string `json:"src_version"`     // dpkg ${source:Version} / version-release parsed from rpm SOURCERPM
	Epoch      string `json:"epoch,omitempty"` // rpm only; dpkg versions already carry the epoch
}

// EOLInfo holds end-of-life status from endoflife.date.
type EOLInfo struct {
	EOLDate   string `json:"eol_date,omitempty"` // "2024-04-01" or "true"/"false"
	EOL       bool   `json:"eol"`
	LTS       bool   `json:"lts,omitempty"`
	Latest    string `json:"latest,omitempty"`
	DaysUntil int    `json:"days_until_eol,omitempty"` // negative = already EOL
}

// ScanResult is the full inventory snapshot.
type ScanResult struct {
	// FormatVersion is 2 for this agent; absent (0) means a v1 agent.
	FormatVersion int `json:"format_version,omitempty"`

	CollectedAt time.Time `json:"collected_at"`

	// Host carries the facts a vulnerability match needs besides the package
	// list (OS release, architecture, running kernel, reboot state, k3s and
	// containerd versions). See HostFacts.
	Host *HostFacts `json:"host,omitempty"`

	Packages    []Package    `json:"packages"`
	EOLFindings []EOLFinding `json:"eol_findings"`

	// Docker is nil when this host has no reachable Docker Engine (a
	// normal, common state — most hosts this agent runs on are not
	// containerized) — a non-nil *DockerInfo, even with an empty
	// Containers slice, means Docker WAS reached and genuinely reported
	// zero containers. Callers (and anything downstream) must not treat
	// these two states as interchangeable; see CollectDocker's doc comment.
	Docker *DockerInfo `json:"docker,omitempty"`

	// DockerUnavailable is "unreachable" when a Docker socket exists on the host but did not answer (permission error, stale
	// socket), so the Docker block is missing although containers may be running. Empty for a host without Docker and for a
	// host whose Docker was collected. Without it the backend cannot tell this host from one without containers (VM-202).
	DockerUnavailable string `json:"docker_unavailable,omitempty"`

	// KubernetesVersion is empty when this host does not run a kubelet
	// node agent (also the common case) — see CollectKubernetesNodeVersion.
	// Node-level, not cluster-level: unrelated to k8s-agent's own separate
	// cluster-wide workload/image inventory.
	KubernetesVersion string `json:"kubernetes_version,omitempty"`

	Error string `json:"error,omitempty"`
}

// EOLFinding links a package to its EOL status.
type EOLFinding struct {
	Package Package `json:"package"`
	EOL     EOLInfo `json:"eol"`
	Urgency string  `json:"urgency"` // critical/warning/info
}

// Collect gathers installed packages plus the host facts and the
// container/Kubernetes BOM (Docker Engine version + containers, kubelet node
// version).
// dockerSocketPath is normally cfg.DockerSocketPath ("" falls back to
// DefaultDockerSocketPath).
func Collect(ctx context.Context, dockerSocketPath string) ScanResult {
	return collect(ctx, hostSys, dockerSocketPath)
}

func collect(ctx context.Context, s sys, dockerSocketPath string) ScanResult {
	res := ScanResult{FormatVersion: FormatVersion, CollectedAt: time.Now()}

	var pkgs []Package
	// Try dpkg (Debian/Ubuntu)
	dpkgPkgs, dpkgErr := collectDpkg(ctx, s)
	if dpkgErr == nil {
		pkgs = append(pkgs, dpkgPkgs...)
	}
	// Try rpm (RHEL/CentOS/Fedora/SUSE)
	rpmPkgs, rpmErr := collectRpm(ctx, s)
	if rpmErr == nil {
		pkgs = append(pkgs, rpmPkgs...)
	}

	res.Packages = pkgs
	if len(pkgs) == 0 {
		res.Error = "no package manager found (dpkg/rpm)"
	}

	// The host architecture is the one of the package manager that actually
	// produced packages, so a Debian host with an empty rpm database does not
	// report an rpm architecture.
	manager := ""
	switch {
	case dpkgErr == nil && len(dpkgPkgs) > 0:
		manager = "dpkg"
	case rpmErr == nil && len(rpmPkgs) > 0:
		manager = "rpm"
	}
	res.Host = collectHost(ctx, s, manager)

	// Docker/Kubernetes BOM. A missing/unreachable Docker or absent kubelet
	// is a normal state (nil / "", no error) — only a genuine mid-scan
	// failure against a Docker daemon we know IS present gets surfaced.
	if dockerInfo, unavailable, err := collectDocker(ctx, dockerSocketPath); err != nil {
		log.Printf("inventory: docker BOM collection failed: %v", err)
		res.Error = appendError(res.Error, fmt.Sprintf("docker: %v", err))
	} else {
		res.Docker = dockerInfo
		res.DockerUnavailable = unavailable
	}

	if kv, err := CollectKubernetesNodeVersion(ctx); err != nil {
		log.Printf("inventory: kubernetes node version detection failed: %v", err)
		res.Error = appendError(res.Error, fmt.Sprintf("kubernetes: %v", err))
	} else {
		res.KubernetesVersion = kv
	}

	return res
}

// appendError joins additional inventory-collection error context onto an
// existing (possibly empty) ScanResult.Error, without ever overwriting a
// prior, unrelated error (e.g. "no package manager found" must survive a
// later Docker collection error, and vice versa).
func appendError(existing, addition string) string {
	if existing == "" {
		return addition
	}
	return existing + "; " + addition
}

// eolAPIBaseURL is the endoflife.date API base.
const eolAPIBaseURL = "https://endoflife.date/api"

// EOLMap contains known product slugs for endoflife.date mapping.
// Key = common package name prefix, Value = endoflife.date slug.
var EOLMap = map[string]string{
	"nodejs":     "nodejs",
	"python3":    "python",
	"python":     "python",
	"openjdk":    "java",
	"nginx":      "nginx",
	"mysql":      "mysql",
	"postgresql": "postgresql",
	"redis":      "redis",
	"mongodb":    "mongodb",
	"php":        "php",
	"ruby":       "ruby",
	"golang":     "go",
	"openssl":    "openssl",
	"linux":      "linux",
	"ubuntu":     "ubuntu",
	"debian":     "debian",
	"centos":     "centos",
}

// CheckEOL queries endoflife.date for packages that match known slugs.
// Limited to first match per slug to avoid hammering the API.
func CheckEOL(ctx context.Context, pkgs []Package) []EOLFinding {
	client := &http.Client{Timeout: 10 * time.Second}
	seen := map[string]bool{}
	var findings []EOLFinding

	for _, pkg := range pkgs {
		slug := ""
		for prefix, s := range EOLMap {
			if strings.HasPrefix(strings.ToLower(pkg.Name), prefix) {
				slug = s
				break
			}
		}
		if slug == "" || seen[slug] {
			continue
		}
		seen[slug] = true

		// Extract major.minor version
		ver := extractMajorMinor(pkg.Version)
		if ver == "" {
			continue
		}

		url := fmt.Sprintf("%s/%s/%s.json", eolAPIBaseURL, slug, ver)
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil || resp.StatusCode != 200 {
			if resp != nil {
				resp.Body.Close()
			}
			continue
		}

		var info EOLInfo
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err := json.Unmarshal(body, &info); err != nil {
			continue
		}

		// Determine urgency
		urgency := "info"
		if info.EOL {
			urgency = "critical"
		} else if info.EOLDate != "" {
			if t, err := time.Parse("2006-01-02", info.EOLDate); err == nil {
				days := int(time.Until(t).Hours() / 24)
				info.DaysUntil = days
				if days < 90 {
					urgency = "warning"
				}
			}
		}

		findings = append(findings, EOLFinding{Package: pkg, EOL: info, Urgency: urgency})
	}

	log.Printf("inventory: EOL check complete — %d findings", len(findings))
	return findings
}

func extractMajorMinor(version string) string {
	// Extract X.Y from version strings like "1.2.3", "1:1.2.3-4ubuntu1", "1.2.3+dfsg-1"
	parts := strings.Split(version, ":")
	v := parts[len(parts)-1]
	v = strings.Split(v, "+")[0]
	v = strings.Split(v, "-")[0]
	segs := strings.Split(v, ".")
	if len(segs) >= 2 {
		return segs[0] + "." + segs[1]
	}
	if len(segs) == 1 && segs[0] != "" {
		return segs[0]
	}
	return ""
}
