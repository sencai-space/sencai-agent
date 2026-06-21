// Package inventory sbírá seznam nainstalovaného softwaru a detekuje EOL.
package inventory

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

// Package represents an installed software package.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source"` // dpkg/rpm/pip/npm/manual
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
	CollectedAt time.Time    `json:"collected_at"`
	Packages    []Package    `json:"packages"`
	EOLFindings []EOLFinding `json:"eol_findings,omitempty"`
	Error       string       `json:"error,omitempty"`
}

// EOLFinding links a package to its EOL status.
type EOLFinding struct {
	Package Package `json:"package"`
	EOL     EOLInfo `json:"eol"`
	Urgency string  `json:"urgency"` // critical/warning/info
}

// Collect gathers installed packages.
func Collect(ctx context.Context) ScanResult {
	res := ScanResult{CollectedAt: time.Now()}

	var pkgs []Package
	// Try dpkg (Debian/Ubuntu)
	if p, err := collectDpkg(ctx); err == nil {
		pkgs = append(pkgs, p...)
	}
	// Try rpm (RHEL/CentOS/Fedora/SUSE)
	if p, err := collectRpm(ctx); err == nil {
		pkgs = append(pkgs, p...)
	}

	res.Packages = pkgs
	if len(pkgs) == 0 {
		res.Error = "no package manager found (dpkg/rpm)"
	}
	return res
}

func collectDpkg(ctx context.Context) ([]Package, error) {
	out, err := exec.CommandContext(ctx, "dpkg-query", "-W", "-f=${Package}\t${Version}\n").Output()
	if err != nil {
		return nil, err
	}
	var pkgs []Package
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		parts := strings.SplitN(scanner.Text(), "\t", 2)
		if len(parts) == 2 {
			pkgs = append(pkgs, Package{Name: parts[0], Version: strings.TrimSpace(parts[1]), Source: "dpkg"})
		}
	}
	return pkgs, nil
}

func collectRpm(ctx context.Context) ([]Package, error) {
	out, err := exec.CommandContext(ctx, "rpm", "-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\n").Output()
	if err != nil {
		return nil, err
	}
	var pkgs []Package
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		parts := strings.SplitN(scanner.Text(), "\t", 2)
		if len(parts) == 2 {
			pkgs = append(pkgs, Package{Name: parts[0], Version: strings.TrimSpace(parts[1]), Source: "rpm"})
		}
	}
	return pkgs, nil
}

// eolAPIBaseURL is the endoflife.date API base.
const eolAPIBaseURL = "https://endoflife.date/api"

// EOLMap contains known product slugs for endoflife.date mapping.
// Key = common package name prefix, Value = endoflife.date slug.
var EOLMap = map[string]string{
	"nodejs":      "nodejs",
	"python3":     "python",
	"python":      "python",
	"openjdk":     "java",
	"nginx":       "nginx",
	"mysql":       "mysql",
	"postgresql":  "postgresql",
	"redis":       "redis",
	"mongodb":     "mongodb",
	"php":         "php",
	"ruby":        "ruby",
	"golang":      "go",
	"openssl":     "openssl",
	"linux":       "linux",
	"ubuntu":      "ubuntu",
	"debian":      "debian",
	"centos":      "centos",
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
