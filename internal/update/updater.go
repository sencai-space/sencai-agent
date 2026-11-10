// Package update implements self-update for the sencai-agent binary.
//
// Update flow: validate the target version (path-safe, not a downgrade) →
// download the new binary → verify its SHA256 checksum → verify its release
// signature against the public key compiled into THIS binary (mandatory,
// fail-closed, see signature.go) → only then run it for a `--version`
// healthcheck → atomic replace → healthcheck the replaced binary → rollback
// if that second healthcheck fails.
//
// The agent runs as root on customer hosts, so "run the downloaded file"
// (the healthcheck is an exec) must never happen before the file is proven to
// come from the release signing key.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

// Environment switches. Both default to off, both are read by the agent
// process itself (a systemd drop-in on the host, not something the gateway
// can send), and both are logged loudly when used.
const (
	// AllowUnsignedEnv=true lets an update proceed when the release carries no
	// signature (or the build carries no key to check it with). It never
	// accepts a signature that is present and does not verify. Meant for
	// development hosts running unsigned local builds; a production host must
	// not set it.
	AllowUnsignedEnv = "SENCAI_AGENT_ALLOW_UNSIGNED_UPDATE"
	// AllowDowngradeEnv=true lets the updater move to a LOWER version than the
	// running one (an operator-driven rollback). Without it a downgrade is
	// refused, so a replayed old (signed, but vulnerable) release cannot be
	// forced onto the fleet.
	AllowDowngradeEnv = "SENCAI_AGENT_ALLOW_DOWNGRADE"
)

// ErrDowngrade is returned when the target version is lower than the running
// one and downgrades were not explicitly allowed.
var ErrDowngrade = errors.New("refusing to downgrade")

// DownloadBaseURL is the base URL release artifacts are downloaded from —
// the same public GCS mirror install.sh and .github/workflows/release.yml
// already use (gs://sencai-agent-downloads, mirrored to
// https://sencai-agent-downloads.hel1.your-objectstorage.com). The sencai-agent
// GitHub repo stays private on purpose (see install.sh's own comment), so
// it cannot serve anonymous/unauthenticated downloads — this mirror is the
// only fetchable source. Layout: <DownloadBaseURL>/<version>/<artifact>,
// exactly matching release.yml's `gcloud storage cp dist/*
// "gs://${GCS_BUCKET}/${VERSION}/"` step.
//
// var, not const, so tests can point it at an httptest.Server instead of
// making real network calls.
var DownloadBaseURL = "https://sencai-agent-downloads.hel1.your-objectstorage.com"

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

	// AllowDowngrade permits a target version lower than the running one.
	// New seeds it from SENCAI_AGENT_ALLOW_DOWNGRADE; the CLI's
	// --allow-downgrade sets it for a single manual run.
	AllowDowngrade bool
}

// New creates a new Updater.
func New(currentVersion, agentID string) *Updater {
	return &Updater{
		currentVersion: currentVersion,
		agentID:        agentID,
		httpClient:     &http.Client{Timeout: downloadTimeout},
		AllowDowngrade: os.Getenv(AllowDowngradeEnv) == "true",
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
// Fail-closed at every step: an invalid or lower target version, a
// missing/unparseable checksum entry, a checksum mismatch, a missing or
// non-verifying release signature all abort BEFORE the downloaded file is
// executed and before any replacement of the running binary. The `--version`
// healthcheck (an exec of downloaded code) runs only after the signature
// verified; AtomicReplace only runs after that healthcheck passed; if the
// POST-replace healthcheck then fails, Rollback restores the previous binary
// and CheckAndApply returns an error (not a partial/ambiguous success).
func (u *Updater) CheckAndApply(ctx context.Context, targetVersion string, ring int) (bool, string, error) {
	return u.checkAndApply(ctx, targetVersion, ring, nil)
}

// PinnedRelease is what a signed `update` command pins about the release it orders.
type PinnedRelease struct {
	// SHA256 is the expected SHA-256 (hex) of the binary for THIS architecture. The
	// downloaded file must match it exactly; checksums.txt alone, which comes from
	// the same bucket as the binary, is not enough for a commanded update.
	SHA256 string
	// MinVersion is the agent's persisted anti-downgrade floor. A target at or
	// below it is refused (unless the local operator allowed a downgrade).
	MinVersion string
}

// ErrHashMismatch is returned when the downloaded binary is not the one the
// signed update command pinned.
var ErrHashMismatch = errors.New("the downloaded binary does not match the SHA-256 pinned by the signed update command")

// ErrDevReferenceBuild is returned by every update of a DEV REFERENCE BUILD (scripts/build-dev-reference.sh).
var ErrDevReferenceBuild = errors.New("this is a DEV REFERENCE BUILD (dev fleet key compiled in): it does not self-update; rebuild it with scripts/build-dev-reference.sh")

// ErrBinaryDirReadOnly is returned when the directory of the running binary
// cannot be written, so a self-update cannot possibly work (typically a systemd
// unit with ProtectSystem=full and no ReadWritePaths for the binary directory).
var ErrBinaryDirReadOnly = errors.New("the directory of the agent binary is read-only")

// CheckAndApplyPinned is CheckAndApply for a COMMANDED update: the target SHA-256
// comes from the signed envelope, and the persisted minimum version is enforced.
// Every other check of CheckAndApply still applies (path-safe version, semver
// order, checksums.txt, mandatory release signature, healthchecks, rollback).
func (u *Updater) CheckAndApplyPinned(ctx context.Context, targetVersion string, ring int, pin PinnedRelease) (bool, string, error) {
	return u.checkAndApply(ctx, targetVersion, ring, &pin)
}

// CheckBinaryDirWritable verifies, before a drain starts, that an update has any
// chance of replacing the binary.
func CheckBinaryDirWritable() error {
	execPath, err := resolveExecPath()
	if err != nil {
		return fmt.Errorf("get executable path: %w", err)
	}
	dir := filepath.Dir(execPath)
	f, err := os.CreateTemp(dir, ".sencai-agent-writable-*")
	if err != nil {
		return fmt.Errorf("%w (%s): %v", ErrBinaryDirReadOnly, dir, err)
	}
	name := f.Name()
	_ = f.Close()
	return os.Remove(name)
}

func (u *Updater) checkAndApply(ctx context.Context, targetVersion string, ring int, pin *PinnedRelease) (bool, string, error) {
	// A DEV REFERENCE BUILD carries the dev fleet key and must never turn into (or be
	// replaced by) a released binary by itself: it is rebuilt and copied by hand.
	if fleetsig.DevReference {
		return false, u.currentVersion, ErrDevReferenceBuild
	}
	if targetVersion == "" {
		log.Printf("update: no target version supplied (ring %d%%) — nothing to check", ring)
		return false, u.currentVersion, nil
	}
	// First thing, before any I/O: targetVersion goes into the download URL.
	if err := ValidateTargetVersion(targetVersion); err != nil {
		return false, u.currentVersion, err
	}
	target, _ := parseSemver(targetVersion)
	if current, ok := parseSemver(u.currentVersion); ok {
		switch c := compareSemver(target, current); {
		case c == 0:
			log.Printf("update: already at requested version %s (ring %d%%)", targetVersion, ring)
			return false, u.currentVersion, nil
		case c < 0:
			if !u.AllowDowngrade {
				return false, u.currentVersion, fmt.Errorf("%w from %s to %s (set %s=true or pass --allow-downgrade to roll back deliberately)",
					ErrDowngrade, u.currentVersion, targetVersion, AllowDowngradeEnv)
			}
			log.Printf("update: WARNING: downgrading %s -> %s (downgrade explicitly allowed)", u.currentVersion, targetVersion)
		}
	} else {
		log.Printf("update: running version %q is not a release version, so the update order cannot be checked — continuing to %s", u.currentVersion, targetVersion)
	}

	// Anti-downgrade floor persisted by the agent (raised once a build proved itself
	// by verifying a signed envelope). Not movable by any message.
	if pin != nil && pin.MinVersion != "" && !u.AllowDowngrade {
		if floor, ok := parseSemver(pin.MinVersion); ok {
			if c := compareSemver(target, floor); c <= 0 {
				return false, u.currentVersion, fmt.Errorf("%w: %s is not above the minimum version %s",
					ErrDowngrade, targetVersion, pin.MinVersion)
			}
		}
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

	// A commanded update pins the exact bytes: this runs first, on the file as
	// downloaded, before anything else is looked at or executed.
	if pin != nil {
		if len(pin.SHA256) != 64 {
			return false, u.currentVersion, fmt.Errorf("%w: the command carries no SHA-256 for %s", ErrHashMismatch, binaryName)
		}
		if err := VerifyChecksum(tmpBinaryPath, pin.SHA256); err != nil {
			return false, u.currentVersion, fmt.Errorf("%w: %v", ErrHashMismatch, err)
		}
		log.Printf("update: the binary matches the SHA-256 pinned by the signed command")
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

	// Mandatory release signature, checked against the key compiled into this
	// binary. Nothing downloaded has been executed up to this point.
	if err := u.verifyReleaseSignature(ctx, versionBaseURL, binaryName, tmpBinaryPath, tmpDir); err != nil {
		return false, u.currentVersion, fmt.Errorf("signature verification failed: %w", err)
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

// signatureUnavailableError marks a failure to OBTAIN something needed to
// check the release signature (no .sig published, no key in this build) as
// opposed to a signature that is present and wrong. Only the former can be
// waived by SENCAI_AGENT_ALLOW_UNSIGNED_UPDATE.
type signatureUnavailableError struct{ reason error }

func (e *signatureUnavailableError) Error() string { return e.reason.Error() }
func (e *signatureUnavailableError) Unwrap() error { return e.reason }

// verifyReleaseSignature requires binaryPath to carry a valid signature by the
// release signing key pinned in this binary (see signature.go).
//
// There is no "skip" path:
//   - no .sig published for the artifact → the update fails;
//   - this build carries no usable key → the update fails;
//   - a signature that does not verify → the update fails, always.
//
// The first two can be waived, on a development host only, with
// SENCAI_AGENT_ALLOW_UNSIGNED_UPDATE=true, which is logged as a warning on every
// use. The public key is NEVER fetched from the mirror: a key served next to the
// binary proves nothing about who produced the binary.
func (u *Updater) verifyReleaseSignature(ctx context.Context, versionBaseURL, binaryName, binaryPath, tmpDir string) error {
	err := u.checkReleaseSignature(ctx, versionBaseURL, binaryName, binaryPath, tmpDir)
	if err == nil {
		log.Printf("update: release signature verified for %s", binaryName)
		return nil
	}
	var unavailable *signatureUnavailableError
	if errors.As(err, &unavailable) && os.Getenv(AllowUnsignedEnv) == "true" {
		log.Printf("update: WARNING: installing %s WITHOUT a verified release signature (%v) because %s=true — never use this on a production host", binaryName, err, AllowUnsignedEnv)
		return nil
	}
	if errors.As(err, &unavailable) {
		return fmt.Errorf("%w (updates must be signed; %s=true waives this on a development host only)", err, AllowUnsignedEnv)
	}
	return err
}

func (u *Updater) checkReleaseSignature(ctx context.Context, versionBaseURL, binaryName, binaryPath, tmpDir string) error {
	keys, err := pinnedKeys()
	if err != nil {
		return &signatureUnavailableError{reason: err}
	}
	sigPath := filepath.Join(tmpDir, binaryName+".sig")
	if err := u.downloadFile(ctx, versionBaseURL+"/"+binaryName+".sig", sigPath); err != nil {
		return &signatureUnavailableError{reason: fmt.Errorf("release signature not available: %w", err)}
	}
	return verifyBlobSignature(binaryPath, sigPath, keys)
}

// healthcheckBinary runs `<binPath> --version` and confirms it exits 0 and
// reports EXACTLY expectedVersion — cheap proof the binary actually starts and
// self-identifies as the version we think we just downloaded/replaced, before
// (pre-replace) or after (post-replace, triggering Rollback on failure) trusting
// it. Cobra's built-in --version flag (rootCmd.Version = AgentVersion, cmd/root.go)
// prints "<name> version <version>"; the token after the word "version" must equal
// the expected version (a leading "v" is not significant). A substring match would
// accept "1.2.30" for "1.2.3".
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
	if got, ok := reportedVersion(string(out)); !ok || strings.TrimPrefix(got, "v") != strings.TrimPrefix(expectedVersion, "v") {
		return fmt.Errorf("version mismatch: expected %q, got %q", expectedVersion, strings.TrimSpace(string(out)))
	}
	return nil
}

// reportedVersion extracts the token that follows the word "version" in the
// output of `<binary> --version`.
func reportedVersion(out string) (string, bool) {
	f := strings.Fields(out)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "version" {
			return f[i+1], true
		}
	}
	return "", false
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
// Backs up the current binary as <path>.bak for rollback; the backup keeps
// the executable bit, otherwise a rollback would restore a file systemd can
// no longer start.
func AtomicReplace(execPath, newBinaryPath string) error {
	bakPath := execPath + ".bak"

	// Backup current binary.
	if err := copyFile(execPath, bakPath, 0o755); err != nil {
		return fmt.Errorf("backup current binary: %w", err)
	}

	// Make new binary executable.
	if err := os.Chmod(newBinaryPath, 0o755); err != nil {
		return fmt.Errorf("chmod new binary: %w", err)
	}

	// Atomic rename.
	if err := os.Rename(newBinaryPath, execPath); err != nil {
		// execPath is untouched when the rename fails, so there is nothing to
		// restore — and renaming the backup over it would only replace the
		// working binary with a copy. Drop the now pointless backup.
		_ = os.Remove(bakPath)
		return fmt.Errorf("atomic replace: %w", err)
	}

	log.Printf("update: binary replaced (backup at %s)", bakPath)
	return nil
}

// Rollback restores the backup binary and makes sure it is executable (a
// .bak written by an older agent release has mode 0644).
func Rollback(execPath string) error {
	bakPath := execPath + ".bak"
	if err := os.Chmod(bakPath, 0o755); err != nil {
		return fmt.Errorf("chmod backup: %w", err)
	}
	return os.Rename(bakPath, execPath)
}

// copyFile copies src to dst with exactly the given permission bits
// (os.Create would apply 0666 &^ umask, i.e. 0644 for a binary).
func copyFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	defer out.Close()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	// OpenFile's perm is filtered by umask, and does not apply at all when dst
	// already existed.
	if err := out.Chmod(perm); err != nil {
		return err
	}
	return out.Sync()
}
