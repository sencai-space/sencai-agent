//go:build integration && linux

// Package itest holds the helpers of the integration suites of patch apply v2 that need a
// throwaway Debian 13 container (scripts/integration-debian13.sh). It exists only under the
// `integration` build tag and refuses to do anything outside such a container: its helpers
// install, downgrade and break packages.
package itest

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Throwaway skips the test unless it runs as root inside a container that the integration
// script started (SENCAI_ITEST_THROWAWAY=yes and /.dockerenv).
func Throwaway(t *testing.T) {
	t.Helper()
	if os.Getenv("SENCAI_ITEST_THROWAWAY") != "yes" {
		t.Skip("integration suite: SENCAI_ITEST_THROWAWAY=yes is required (throwaway Debian 13 container only)")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Skip("integration suite: not inside a container")
	}
	if os.Geteuid() != 0 {
		t.Skip("integration suite: needs root")
	}
}

// AgentBin is the path of the real sencai-agent binary the tests start as the helper.
func AgentBin(t *testing.T) string {
	t.Helper()
	p := os.Getenv("SENCAI_AGENT_BIN")
	if p == "" {
		t.Skip("SENCAI_AGENT_BIN is not set")
	}
	return p
}

func hostEnv() []string {
	return append(os.Environ(), "DEBIAN_FRONTEND=noninteractive", "LC_ALL=C")
}

// RunErr runs a command with a non-interactive environment and returns its combined output.
func RunErr(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = hostEnv()
	b, err := cmd.CombinedOutput()
	return string(b), err
}

// Run is RunErr that fails the test on an error.
func Run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := RunErr(name, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

// TestPackages are the packages scripts/test-apt-repo/build-repo.sh builds, at 1.0 after setup.
var TestPackages = []string{"sencai-test-a", "sencai-test-b", "sencai-test-lib", "sencai-test-user", "sencai-test-dep-user", "sencai-test-slow",
	"sencai-test-reboot", "sencai-test-docker", "docker-test-shim", "sencai-test-old", "sencai-test-conflict", "sencai-test-held",
	"sencai-test-svc", "sencai-test-nosec"}

// ResetHost puts every test package back to 1.0, removes what earlier tests left behind and
// restores the marks the repository setup made.
func ResetHost(t *testing.T) {
	t.Helper()
	_, _ = RunErr("dpkg", "--remove", "--force-all", "sencai-test-fail")
	_, _ = RunErr("apt-get", "-y", "-qq", "remove", "sencai-test-newdep")
	_, _ = RunErr("apt-mark", "unhold", "sencai-test-held")
	args := []string{"install", "-y", "-qq", "--allow-downgrades", "--no-install-recommends"}
	for _, p := range TestPackages {
		args = append(args, p+"=1.0")
	}
	args = append(args, "sencai-test-fail=1.0")
	Run(t, "apt-get", args...)
	Run(t, "apt-mark", "hold", "sencai-test-held")
	Run(t, "apt-mark", "auto", "sencai-test-lib")
	for _, f := range []string{"/var/run/reboot-required", "/var/run/reboot-required.pkgs", "/tmp/sencai-svc-restarted", "/tmp/sencai-svc-rc",
		"/var/lib/sencai-test-slow-done", "/usr/sbin/policy-rc.d", "/tmp/sencai-test-slow-seconds"} {
		_ = os.Remove(f)
	}
}

// SlowSeconds sets how long the postinst of sencai-test-slow 1.1 sleeps.
func SlowSeconds(t *testing.T, n string) {
	t.Helper()
	if err := os.WriteFile("/tmp/sencai-test-slow-seconds", []byte(n), 0o644); err != nil {
		t.Fatal(err)
	}
}

// InstalledVersion is the installed version of pkg, "" when it is not installed.
func InstalledVersion(pkg string) string {
	out, err := RunErr("dpkg-query", "-W", "-f", "${Version}", pkg)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// Manual reports whether apt marks pkg as manually installed.
func Manual(t *testing.T, pkg string) bool {
	t.Helper()
	for _, l := range strings.Split(Run(t, "apt-mark", "showmanual"), "\n") {
		if strings.TrimSpace(l) == pkg {
			return true
		}
	}
	return false
}

// NewCID returns a random command id of the shape the helper accepts.
func NewCID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// WaitFor polls cond until it holds or d passes.
func WaitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", d, what)
}

// WaitNoPackageManager waits until no apt-get or dpkg process is left (an orphan can outlive
// a helper that was killed on purpose).
func WaitNoPackageManager(t *testing.T) {
	t.Helper()
	WaitFor(t, 120*time.Second, "apt and dpkg to finish", func() bool {
		entries, _ := os.ReadDir("/proc")
		for _, e := range entries {
			b, err := os.ReadFile("/proc/" + e.Name() + "/comm")
			if err != nil {
				continue
			}
			switch strings.TrimSpace(string(b)) {
			case "apt-get", "dpkg", "apt":
				return false
			}
		}
		return true
	})
}
