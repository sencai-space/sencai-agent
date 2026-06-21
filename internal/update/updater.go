// Package update implements self-update for the sencai-agent binary.
// Update flow: download new binary → verify SHA256 checksum → atomic replace → restart.
// Rollback: if healthcheck fails after restart, restore previous binary.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	// DefaultReleasesURL is the GitHub releases API URL for sencai-agent.
	DefaultReleasesURL = "https://api.github.com/repos/sencai/sencai-agent/releases/latest"
	// DownloadBaseURL is the base URL for downloading release artifacts.
	DownloadBaseURL = "https://github.com/sencai/sencai-agent/releases/download"
)

// ReleaseInfo holds information about a release.
type ReleaseInfo struct {
	TagName     string `json:"tag_name"`
	BinaryURL   string
	ChecksumURL string
}

// RingAssignment determines which update ring this agent belongs to.
// 10% ring gets updates first, then 50%, then 100%.
// Ring is determined by the first byte of agent_id.
func RingAssignment(agentID string) int {
	if len(agentID) == 0 {
		return 100
	}
	b := agentID[0]
	if b < 26 {
		return 10 // ~10% (bytes 0x00–0x19)
	}
	if b < 128 {
		return 50 // ~50% (bytes 0x00–0x7F)
	}
	return 100
}

// Updater manages the self-update lifecycle.
type Updater struct {
	currentVersion string
	agentID        string
	httpClient     *http.Client
}

// New creates a new Updater.
func New(currentVersion, agentID string) *Updater {
	return &Updater{
		currentVersion: currentVersion,
		agentID:        agentID,
		httpClient:     &http.Client{Timeout: 30 * time.Second},
	}
}

// CheckAndApply checks for a new release and applies the update if available.
// Returns (updated bool, newVersion string, error).
func (u *Updater) CheckAndApply(ctx context.Context, ringTarget int) (bool, string, error) {
	// Determine current binary path.
	execPath, err := os.Executable()
	if err != nil {
		return false, "", fmt.Errorf("get executable path: %w", err)
	}
	execPath, err = filepath.EvalSymlinks(execPath)
	if err != nil {
		return false, "", fmt.Errorf("eval symlinks: %w", err)
	}

	// Determine platform suffix.
	arch := runtime.GOARCH
	binaryName := fmt.Sprintf("sencai-agent-linux-%s", arch)

	// Agent gateway should push the release tag via server-push message.
	// Full download + verify implementation is deferred to WAVE-10 when the
	// gateway server-push carries a signed release manifest.
	log.Printf("update: current version %s, ring %d%%, platform %s", u.currentVersion, ringTarget, binaryName)
	_ = execPath
	return false, u.currentVersion, nil
}

// VerifyChecksum verifies that the file at path matches the expected SHA256 hex.
func VerifyChecksum(path, expectedHex string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hash: %w", err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != strings.ToLower(expectedHex) {
		return fmt.Errorf("checksum mismatch: got %s, expected %s", got, expectedHex)
	}
	return nil
}

// AtomicReplace replaces the running binary with a new one atomically.
// Backs up the current binary as <path>.bak for rollback.
func AtomicReplace(execPath, newBinaryPath string) error {
	bakPath := execPath + ".bak"

	// Backup current binary.
	if err := copyFile(execPath, bakPath); err != nil {
		return fmt.Errorf("backup current binary: %w", err)
	}

	// Make new binary executable.
	if err := os.Chmod(newBinaryPath, 0o755); err != nil {
		return fmt.Errorf("chmod new binary: %w", err)
	}

	// Atomic rename.
	if err := os.Rename(newBinaryPath, execPath); err != nil {
		// Try to restore backup.
		_ = os.Rename(bakPath, execPath)
		return fmt.Errorf("atomic replace: %w", err)
	}

	log.Printf("update: binary replaced (backup at %s)", bakPath)
	return nil
}

// Rollback restores the backup binary.
func Rollback(execPath string) error {
	bakPath := execPath + ".bak"
	return os.Rename(bakPath, execPath)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}
