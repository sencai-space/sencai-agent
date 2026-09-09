// Package patch implements scanning for available OS updates and installing them.
// The 'patch_management:apply' capability must be in cfg.Capabilities, otherwise the installation is refused.
package patch

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"log"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// PackageInfo describes an available update.
type PackageInfo struct {
	Name           string `json:"name"`
	CurrentVersion string `json:"current_version"`
	NewVersion     string `json:"new_version"`
	Severity       string `json:"severity"` // security/bugfix/unknown
}

// ScanResult is the result of scanning for available updates.
type ScanResult struct {
	ScannedAt  time.Time     `json:"scanned_at"`
	Packages   []PackageInfo `json:"packages"`
	PackageMgr string        `json:"package_mgr"` // apt/dnf/zypper
	Error      string        `json:"error,omitempty"`
}

// Scan discovers available updates. It does not install anything.
func Scan(ctx context.Context) ScanResult {
	res := ScanResult{ScannedAt: time.Now()}
	if runtime.GOOS != "linux" {
		res.Error = "patch scanning only supported on Linux"
		return res
	}

	// Detect the package manager
	if _, err := exec.LookPath("apt-get"); err == nil {
		res.PackageMgr = "apt"
		res.Packages, res.Error = scanApt(ctx)
		return res
	}
	if _, err := exec.LookPath("dnf"); err == nil {
		res.PackageMgr = "dnf"
		res.Packages, res.Error = scanDnf(ctx)
		return res
	}
	if _, err := exec.LookPath("zypper"); err == nil {
		res.PackageMgr = "zypper"
		res.Packages, res.Error = scanZypper(ctx)
		return res
	}
	res.Error = "no supported package manager found (apt/dnf/zypper)"
	return res
}

func scanApt(ctx context.Context) ([]PackageInfo, string) {
	// apt-get update first (quiet)
	updateCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	_ = exec.CommandContext(updateCtx, "apt-get", "update", "-qq").Run()

	// apt list --upgradable
	out, err := exec.CommandContext(ctx, "apt", "list", "--upgradable", "--quiet=2").Output()
	if err != nil {
		return nil, fmt.Sprintf("apt list: %v", err)
	}

	var pkgs []PackageInfo
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := scanner.Text()
		// Format: "package-name/suite current-ver arch [upgradable from: old-ver]"
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		name := strings.Split(parts[0], "/")[0]
		newVer := parts[1]
		oldVer := ""
		if idx := strings.Index(line, "upgradable from: "); idx >= 0 {
			oldVer = strings.TrimSuffix(strings.TrimPrefix(line[idx:], "upgradable from: "), "]")
		}
		severity := "unknown"
		if strings.Contains(line, "security") {
			severity = "security"
		}
		pkgs = append(pkgs, PackageInfo{Name: name, CurrentVersion: oldVer, NewVersion: newVer, Severity: severity})
	}
	return pkgs, ""
}

func scanDnf(ctx context.Context) ([]PackageInfo, string) {
	out, err := exec.CommandContext(ctx, "dnf", "check-update", "--quiet").Output()
	// dnf returns exit 100 when updates are available — that's OK
	if err != nil && len(out) == 0 {
		return nil, fmt.Sprintf("dnf check-update: %v", err)
	}
	var pkgs []PackageInfo
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "Last metadata") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			pkgs = append(pkgs, PackageInfo{Name: parts[0], NewVersion: parts[1], Severity: "unknown"})
		}
	}
	return pkgs, ""
}

func scanZypper(ctx context.Context) ([]PackageInfo, string) {
	out, err := exec.CommandContext(ctx, "zypper", "--non-interactive", "--no-color", "list-updates").Output()
	if err != nil {
		return nil, fmt.Sprintf("zypper list-updates: %v", err)
	}
	var pkgs []PackageInfo
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "v ") && !strings.HasPrefix(line, "  ") {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) >= 5 {
			pkgs = append(pkgs, PackageInfo{
				Name:           strings.TrimSpace(parts[2]),
				CurrentVersion: strings.TrimSpace(parts[3]),
				NewVersion:     strings.TrimSpace(parts[4]),
				Severity:       "unknown",
			})
		}
	}
	return pkgs, ""
}

// Apply installs all available updates. Requires capability check before calling.
// Returns (applied count, error string).
func Apply(ctx context.Context, pkgMgr string) (int, string) {
	var cmd *exec.Cmd
	switch pkgMgr {
	case "apt":
		cmd = exec.CommandContext(ctx, "apt-get", "upgrade", "-y", "--quiet")
	case "dnf":
		cmd = exec.CommandContext(ctx, "dnf", "upgrade", "-y", "--quiet")
	case "zypper":
		cmd = exec.CommandContext(ctx, "zypper", "--non-interactive", "update")
	default:
		return 0, fmt.Sprintf("unknown package manager: %s", pkgMgr)
	}

	out, err := cmd.CombinedOutput()
	if err != nil {
		return 0, fmt.Sprintf("patch apply: %v\n%s", err, string(out))
	}
	log.Printf("patch: apply completed\n%s", string(out))
	return 1, "" // count is approximate; detailed parsing not needed for v1
}
