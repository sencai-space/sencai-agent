package update_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sencai/sencai-agent/internal/update"
)

func pinnedSetup(t *testing.T, running, target string, content []byte) (execPath string, u *update.Updater) {
	t.Helper()
	dir := t.TempDir()
	execPath = filepath.Join(dir, "sencai-agent")
	writeExecutable(t, execPath, fakeBinaryScript(running))
	withFakeExecPath(t, execPath)
	orig := update.DownloadBaseURL
	srv := releaseServer(t, target, runtime.GOARCH, content, false)
	update.DownloadBaseURL = srv.URL
	t.Cleanup(func() { update.DownloadBaseURL = orig })
	return execPath, update.New(running, "agent-1")
}

func hexSum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func TestCheckAndApplyPinned_AppliesWhenTheBytesMatchThePinnedHash(t *testing.T) {
	content := fakeBinaryScript("v0.2.0")
	execPath, u := pinnedSetup(t, "0.1.0", "v0.2.0", content)
	updated, v, err := u.CheckAndApplyPinned(context.Background(), "v0.2.0", 10,
		update.PinnedRelease{SHA256: hexSum(content), MinVersion: "0.1.0"})
	if err != nil || !updated || v != "v0.2.0" {
		t.Fatalf("updated=%v v=%q err=%v", updated, v, err)
	}
	if got, _ := os.ReadFile(execPath); string(got) != string(content) {
		t.Fatal("the binary was not replaced")
	}
}

// A compromised bucket serves a validly released binary under the right name whose
// bytes are not the ones the operator confirmed: nothing may be replaced or run.
func TestCheckAndApplyPinned_RefusesAFileThatIsNotThePinnedOne(t *testing.T) {
	served := fakeBinaryScript("v0.2.0")
	execPath, u := pinnedSetup(t, "0.1.0", "v0.2.0", served)
	other := hexSum([]byte("some other build"))
	updated, _, err := u.CheckAndApplyPinned(context.Background(), "v0.2.0", 10, update.PinnedRelease{SHA256: other})
	if updated || !errors.Is(err, update.ErrHashMismatch) {
		t.Fatalf("updated=%v err=%v, want ErrHashMismatch", updated, err)
	}
	if got, _ := os.ReadFile(execPath); string(got) != string(fakeBinaryScript("0.1.0")) {
		t.Fatal("the running binary was touched")
	}
	if _, err := os.Stat(execPath + ".bak"); err == nil {
		t.Fatal("no replacement may have started")
	}
}

func TestCheckAndApplyPinned_RequiresAHash(t *testing.T) {
	content := fakeBinaryScript("v0.2.0")
	_, u := pinnedSetup(t, "0.1.0", "v0.2.0", content)
	if _, _, err := u.CheckAndApplyPinned(context.Background(), "v0.2.0", 10, update.PinnedRelease{}); !errors.Is(err, update.ErrHashMismatch) {
		t.Fatalf("a commanded update without a pinned hash must fail, got %v", err)
	}
}

func TestCheckAndApplyPinned_RefusesAtOrBelowTheMinimumVersion(t *testing.T) {
	content := fakeBinaryScript("v0.2.0")
	_, u := pinnedSetup(t, "0.1.0", "v0.2.0", content)
	for _, floor := range []string{"v0.2.0", "0.3.0"} {
		updated, _, err := u.CheckAndApplyPinned(context.Background(), "v0.2.0", 10,
			update.PinnedRelease{SHA256: hexSum(content), MinVersion: floor})
		if updated || !errors.Is(err, update.ErrDowngrade) {
			t.Fatalf("floor %s: updated=%v err=%v, want ErrDowngrade", floor, updated, err)
		}
	}
}

func TestCheckAndApplyPinned_LocalDowngradeSwitchStillApplies(t *testing.T) {
	content := fakeBinaryScript("v0.2.0")
	_, u := pinnedSetup(t, "0.3.0", "v0.2.0", content)
	u.AllowDowngrade = true // SENCAI_AGENT_ALLOW_DOWNGRADE / --allow-downgrade: a local, deliberate act
	updated, _, err := u.CheckAndApplyPinned(context.Background(), "v0.2.0", 10,
		update.PinnedRelease{SHA256: hexSum(content), MinVersion: "0.3.0"})
	if err != nil || !updated {
		t.Fatalf("updated=%v err=%v", updated, err)
	}
}

// "1.2.30" contains "1.2.3": a substring healthcheck would accept the wrong build.
func TestHealthcheckIsExact(t *testing.T) {
	content := fakeBinaryScript("v0.2.30")
	_, u := pinnedSetup(t, "0.1.0", "v0.2.3", content)
	updated, _, err := u.CheckAndApplyPinned(context.Background(), "v0.2.3", 10,
		update.PinnedRelease{SHA256: hexSum(content)})
	if updated || err == nil || !strings.Contains(err.Error(), "version mismatch") {
		t.Fatalf("a binary reporting v0.2.30 must not pass as v0.2.3: updated=%v err=%v", updated, err)
	}
}

func TestCheckBinaryDirWritable(t *testing.T) {
	dir := t.TempDir()
	withFakeExecPath(t, filepath.Join(dir, "sencai-agent"))
	if err := update.CheckBinaryDirWritable(); err != nil {
		t.Fatalf("a writable directory must pass: %v", err)
	}
	if matches, _ := filepath.Glob(filepath.Join(dir, ".sencai-agent-writable-*")); len(matches) != 0 {
		t.Fatal("the probe file must be removed")
	}
	if os.Geteuid() != 0 {
		_ = os.Chmod(dir, 0o500)
		defer os.Chmod(dir, 0o700)
		if err := update.CheckBinaryDirWritable(); !errors.Is(err, update.ErrBinaryDirReadOnly) {
			t.Fatalf("a read-only directory must fail with ErrBinaryDirReadOnly, got %v", err)
		}
	}
	withFakeExecPath(t, filepath.Join(dir, "no-such-dir", "sencai-agent"))
	if err := update.CheckBinaryDirWritable(); !errors.Is(err, update.ErrBinaryDirReadOnly) {
		t.Fatalf("an unwritable location must fail, got %v", err)
	}
}

func TestCompareVersionsExported(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
		ok   bool
	}{{"v1.2.3", "1.2.3", 0, true}, {"1.2.3", "1.2.4", -1, true}, {"1.10.0", "1.9.0", 1, true}, {"1.0.0-rc1", "1.0.0", -1, true}, {"x", "1.0.0", 0, false}} {
		got, ok := update.CompareVersionsForTest(tc.a, tc.b)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("%s vs %s = %d,%v want %d,%v", tc.a, tc.b, got, ok, tc.want, tc.ok)
		}
		g2, ok2 := update.CompareVersions(tc.a, tc.b)
		if g2 != got || ok2 != ok {
			t.Errorf("CompareVersions disagrees with the test hook for %s vs %s", tc.a, tc.b)
		}
	}
}
