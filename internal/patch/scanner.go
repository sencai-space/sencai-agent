// Package patch scans for available OS updates. It installs nothing: the blanket
// `apt-get upgrade` that used to live here, and the hour-and-weekday window matcher that
// guarded it, were retired with apply v2 (internal/patchv2, internal/window; fix-design 8.9).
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

// UpdateLock, when set, is taken (without waiting) around the `apt-get update` of a scan. It is
// the lock of an apply and of a preview, so the package lists are never refreshed under a
// running apply: that would change the transaction between the helper's simulation and its
// install. acquired false means somebody holds it; the scan then skips the refresh and reads
// the lists as they are. An error means the lock could not be used at all; the refresh then
// runs without it (a scan must not stop because of that).
var UpdateLock func() (release func(), acquired bool, err error)

func scanApt(ctx context.Context) ([]PackageInfo, string) {
	// apt-get update first (quiet), serialised with an apply
	refresh := true
	release := func() {}
	if UpdateLock != nil {
		rel, acquired, err := UpdateLock()
		switch {
		case err != nil:
			log.Printf("patch scan: patch lock unavailable (%v); refreshing the package lists without it", err)
		case !acquired:
			log.Printf("patch scan: an apply or a preview holds the patch lock; the package lists are not refreshed this time")
			refresh = false
		default:
			release = rel
		}
	}
	if refresh {
		updateCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		_ = exec.CommandContext(updateCtx, "apt-get", "update", "-qq").Run()
		cancel()
	}
	release()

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
		pkgs = append(pkgs, PackageInfo{Name: name, CurrentVersion: oldVer, NewVersion: newVer, Severity: aptSeverity(parts[0])})
	}
	return pkgs, ""
}

// aptSeverity classifies one package of `apt list --upgradable` by the suites its candidate version is published in
// (the part after the slash of the first field, comma separated: "libpam0g/oldstable-security", "krb5-locales/
// oldstable,oldstable-security"). A suite of the security pocket - Debian "<release>-security" and the old
// "<release>/updates", Ubuntu "<release>-security" and ESM "<release>-infra-security" / "<release>-apps-security" -
// makes it "security"; anything else stays "unknown". The package NAME is never searched: a package called
// libsecurity0 is not a security update. "unknown" means "apt does not say", not "not a security fix": once a point
// release has taken a fix into the main suite (curl 7.88.1-10+deb12u15 shows only "oldstable"), the backend decides
// from the CVE findings of the host.
func aptSeverity(field string) string {
	i := strings.Index(field, "/")
	if i < 0 {
		return "unknown"
	}
	for _, suite := range strings.Split(field[i+1:], ",") {
		suite = strings.TrimSpace(suite)
		if strings.HasSuffix(suite, "-security") || strings.HasSuffix(suite, "/updates") || suite == "security" {
			return "security"
		}
	}
	return "unknown"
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
