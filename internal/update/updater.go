// Package update implements self-update for the sencai-agent binary.
// Update flow: download new binary → verify SHA256 checksum (mandatory,
// fail-closed) → optional cosign signature verification → healthcheck the
// downloaded binary → atomic replace → healthcheck the replaced binary →
// rollback if that second healthcheck fails.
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
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// DownloadBaseURL is the base URL release artifacts are downloaded from —
// the same public GCS mirror install.sh and .github/workflows/release.yml
// already use (gs://sencai-agent-downloads, mirrored to
// https://storage.googleapis.com/sencai-agent-downloads). The sencai-agent
// GitHub repo stays private on purpose (see install.sh's own comment), so
// it cannot serve anonymous/unauthenticated downloads — this mirror is the
// only fetchable source. Layout: <DownloadBaseURL>/<version>/<artifact>,
// exactly matching release.yml's `gcloud storage cp dist/*
// "gs://${GCS_BUCKET}/${VERSION}/"` step.
//
// var, not const, so tests can point it at an httptest.Server instead of
// making real network calls.
var DownloadBaseURL = "https://storage.googleapis.com/sencai-agent-downloads"

// resolveExecPath returns the path of the currently running binary,
// resolved through symlinks — the file CheckAndApply will atomically
// replace. var, not a plain function call, so tests can point CheckAndApply
// at a disposable temp file instead of the real `go test` binary that would
// otherwise be resolved here.
var resolveExecPath = func() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// maxDownloadBytes bounds a single downloaded artifact (binary or
// checksums manifest) — sencai-agent binaries are tens of MB; this is
// generous headroom while still defending against a misbehaving/malicious
// server streaming an unbounded response body.
const maxDownloadBytes = 300 << 20 // 300 MiB

// healthcheckTimeout bounds how long a single `<binary> --version`
// healthcheck invocation (pre- and post-replace) may run.
const healthcheckTimeout = 10 * time.Second

// downloadTimeout bounds a single artifact download (binary, checksums
// manifest, signature, public key).
const downloadTimeout = 2 * time.Minute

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
		httpClient:     &http.Client{Timeout: downloadTimeout},
	}
}

// CheckAndApply downloads, verifies, and applies targetVersion if it is
// non-empty and different from the currently running version.
//
// targetVersion is supplied by the caller — normally the "version" field of
// a gateway-pushed "update_available" WS message (internal/ws's
// handleUpdateAvailable), or the CLI's --version flag for manual/offline
// use (cmd/update.go). This function deliberately does NOT try to discover
// "the latest version" on its own — the fleet control plane
// (agent-gateway's /bulk-action force_update, driven by an operator picking
// a cohort in the admin UI) is the single source of truth for which
// version a given agent should move to and already targets this exact
// agent by connection before this ever runs; a second, independent
// "what's latest" lookup here would just be a second place staged-rollout
// logic could drift from the first. ring is informational only (logged for
// audit/traceability) — it is NOT re-enforced as a gate here, because the
// caller already decided this specific agent belongs in the cohort
// receiving targetVersion (see handleUpdateAvailable's doc comment for the
// full reasoning).
//
// Fail-closed at every step: a missing/unparseable checksum entry, a
// checksum mismatch, or a present-but-failing cosign signature all abort
// BEFORE any replacement of the running binary. AtomicReplace only runs
// after the downloaded binary has both a verified checksum and a passing
// `--version` healthcheck; if the POST-replace healthcheck then fails,
// Rollback restores the previous binary and CheckAndApply returns an error
// (not a partial/ambiguous success).
func (u *Updater) CheckAndApply(ctx context.Context, targetVersion string, ring int) (bool, string, error) {
	if targetVersion == "" {
		log.Printf("update: no target version supplied (ring %d%%) — nothing to check", ring)
		return false, u.currentVersion, nil
	}
	if targetVersion == u.currentVersion {
		log.Printf("update: already at requested version %s (ring %d%%)", targetVersion, ring)
		return false, u.currentVersion, nil
	}

	execPath, err := resolveExecPath()
	if err != nil {
		return false, u.currentVersion, fmt.Errorf("get executable path: %w", err)
	}

	arch := runtime.GOARCH
	binaryName := fmt.Sprintf("sencai-agent-linux-%s", arch)
	versionBaseURL := strings.TrimRight(DownloadBaseURL, "/") + "/" + targetVersion

	tmpDir, err := os.MkdirTemp(filepath.Dir(execPath), ".sencai-agent-update-*")
	if err != nil {
		return false, u.currentVersion, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	log.Printf("update: checking %s -> %s (ring %d%%, platform %s)", u.currentVersion, targetVersion, ring, binaryName)

	tmpBinaryPath := filepath.Join(tmpDir, binaryName)
	if err := u.downloadFile(ctx, versionBaseURL+"/"+binaryName, tmpBinaryPath); err != nil {
		return false, u.currentVersion, fmt.Errorf("download binary: %w", err)
	}

	checksumsPath := filepath.Join(tmpDir, "checksums.txt")
	if err := u.downloadFile(ctx, versionBaseURL+"/checksums.txt", checksumsPath); err != nil {
		return false, u.currentVersion, fmt.Errorf("download checksums manifest: %w", err)
	}

	expectedHex, err := findChecksum(checksumsPath, binaryName)
	if err != nil {
		// Fail-closed: no verified checksum, no replace.
		return false, u.currentVersion, fmt.Errorf("resolve checksum: %w", err)
	}

	if err := VerifyChecksum(tmpBinaryPath, expectedHex); err != nil {
		return false, u.currentVersion, fmt.Errorf("checksum verification failed: %w", err)
	}
	log.Printf("update: checksum verified for %s (%s)", binaryName, expectedHex)

	if err := u.verifyCosignIfAvailable(ctx, versionBaseURL, binaryName, tmpBinaryPath, tmpDir); err != nil {
		return false, u.currentVersion, fmt.Errorf("cosign verification failed: %w", err)
	}

	if err := os.Chmod(tmpBinaryPath, 0o755); err != nil {
		return false, u.currentVersion, fmt.Errorf("chmod downloaded binary: %w", err)
	}

	if err := healthcheckBinary(ctx, tmpBinaryPath, targetVersion); err != nil {
		return false, u.currentVersion, fmt.Errorf("downloaded binary failed healthcheck: %w", err)
	}

	if err := AtomicReplace(execPath, tmpBinaryPath); err != nil {
		return false, u.currentVersion, fmt.Errorf("apply update: %w", err)
	}

	if err := healthcheckBinary(ctx, execPath, targetVersion); err != nil {
		log.Printf("update: post-replace healthcheck failed, rolling back: %v", err)
		if rerr := Rollback(execPath); rerr != nil {
			return false, u.currentVersion, fmt.Errorf("healthcheck failed AND rollback failed: healthcheck=%v rollback=%v", err, rerr)
		}
		return false, u.currentVersion, fmt.Errorf("healthcheck failed after replace, rolled back to %s: %w", u.currentVersion, err)
	}

	log.Printf("update: applied %s -> %s (ring %d%%)", u.currentVersion, targetVersion, ring)
	return true, targetVersion, nil
}

// downloadFile GETs url and writes the (size-bounded) response body to
// dest, failing on any non-200 status.
func (u *Updater) downloadFile(ctx context.Context, url, dest string) error {
	dctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(dctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("build request for %s: %w", url, err)
	}

	resp, err := u.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d for %s", resp.StatusCode, url)
	}

	f, err := os.Create(dest)
	if err != nil {
		return fmt.Errorf("create %s: %w", dest, err)
	}
	defer f.Close()

	if _, err := io.Copy(f, io.LimitReader(resp.Body, maxDownloadBytes)); err != nil {
		return fmt.Errorf("write %s: %w", dest, err)
	}
	return f.Sync()
}

// findChecksum parses a `sha256sum`-style checksums manifest (lines of
// "<hex>␠␠<filename>", optionally binary-mode "*<filename>") and returns
// the hex digest for binaryName, or an error if no matching entry exists.
func findChecksum(checksumsPath, binaryName string) (string, error) {
	data, err := os.ReadFile(checksumsPath)
	if err != nil {
		return "", fmt.Errorf("read checksums manifest: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[len(fields)-1], "*")
		if name == binaryName {
			return fields[0], nil
		}
	}
	return "", fmt.Errorf("no checksum entry for %q in manifest", binaryName)
}

// verifyCosignIfAvailable performs the SAME optional, best-effort cosign
// key-based verification install.sh already does — mandatory sha256
// (VerifyChecksum, already run before this is called) is the baseline;
// cosign is additional provenance on top of it. Mirrors install.sh's own
// framing exactly:
//   - cosign binary not on PATH → skip verification, log why, proceed
//     (sha256 checksum already verified is the mandatory floor).
//   - signature or public key not fetchable → treat as "not available for
//     this artifact yet", skip, proceed (does not fail the whole update
//     over release-mirror lag).
//   - cosign present AND signature/key fetched AND verification fails →
//     fail closed, refuse the update (matches install.sh's own refusal).
func (u *Updater) verifyCosignIfAvailable(ctx context.Context, versionBaseURL, binaryName, binaryPath, tmpDir string) error {
	cosignPath, err := exec.LookPath("cosign")
	if err != nil {
		log.Printf("update: cosign not installed — skipping optional signature verification (sha256 checksum above is the mandatory baseline)")
		return nil
	}

	sigPath := filepath.Join(tmpDir, binaryName+".sig")
	pubKeyPath := filepath.Join(tmpDir, "cosign.pub")

	if err := u.downloadFile(ctx, versionBaseURL+"/"+binaryName+".sig", sigPath); err != nil {
		log.Printf("update: cosign signature not available (%v) — skipping optional verification", err)
		return nil
	}
	if err := u.downloadFile(ctx, versionBaseURL+"/cosign.pub", pubKeyPath); err != nil {
		log.Printf("update: cosign public key not available (%v) — skipping optional verification", err)
		return nil
	}

	cctx, cancel := context.WithTimeout(ctx, healthcheckTimeout)
	defer cancel()
	// #nosec G204 -- cosignPath comes from exec.LookPath, args are our own
	// downloaded artifact paths (temp dir we created), not user input.
	cmd := exec.CommandContext(cctx, cosignPath, "verify-blob",
		"--key", pubKeyPath,
		"--signature", sigPath,
		binaryPath,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("cosign verify-blob: %w: %s", err, strings.TrimSpace(string(out)))
	}
	log.Printf("update: cosign signature verified for %s", binaryName)
	return nil
}

// healthcheckBinary runs `<binPath> --version` and confirms it exits 0 and
// reports expectedVersion in its output — cheap proof the binary actually
// starts and self-identifies as the version we think we just
// downloaded/replaced, before (pre-replace) or after (post-replace,
// triggering Rollback on failure) trusting it. Cobra's built-in --version
// flag (wired via rootCmd.Version = AgentVersion, cmd/root.go) prints
// "<name> version <version>\n" by default — expectedVersion is checked as a
// substring so this does not depend on cobra's exact template wording.
func healthcheckBinary(ctx context.Context, binPath, expectedVersion string) error {
	hctx, cancel := context.WithTimeout(ctx, healthcheckTimeout)
	defer cancel()
	// #nosec G204 -- binPath is either our own freshly-downloaded, checksum
	// (and possibly cosign) verified temp file, or the agent's own already-
	// running executable path — never user-supplied.
	cmd := exec.CommandContext(hctx, binPath, "--version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("run %s --version: %w: %s", binPath, err, strings.TrimSpace(string(out)))
	}
	if !strings.Contains(string(out), expectedVersion) {
		return fmt.Errorf("version mismatch: expected output to contain %q, got %q", expectedVersion, strings.TrimSpace(string(out)))
	}
	return nil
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
