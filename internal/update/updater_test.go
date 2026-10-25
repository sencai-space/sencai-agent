package update_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/sencai/sencai-agent/internal/update"
)

// testSigner is a throwaway P-256 key standing in for the KMS release signing
// key: its public half is what the tests "compile into" the updater, its
// private half signs the fake releases served by releaseServer.
type testSigner struct {
	key    *ecdsa.PrivateKey
	pubPEM []byte
}

func newTestSigner() *testSigner {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		panic(err)
	}
	return &testSigner{key: key, pubPEM: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}
}

// sign returns what `cosign sign-blob --output-signature` writes: the base64
// of the DER ECDSA signature over SHA-256 of the blob.
func (s *testSigner) sign(blob []byte) string {
	digest := sha256.Sum256(blob)
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// defaultSigner is pinned for the whole package (TestMain) so the existing
// success-path tests keep working with signature verification mandatory;
// tests that exercise key handling override it with SetPinnedKeysForTest.
var defaultSigner *testSigner

func TestMain(m *testing.M) {
	defaultSigner = newTestSigner()
	restore := update.SetPinnedKeysForTest(defaultSigner.pubPEM)
	code := m.Run()
	restore()
	os.Exit(code)
}

func TestVerifyChecksum(t *testing.T) {
	tmp := t.TempDir()
	content := []byte("sencai-agent-binary-content")
	path := filepath.Join(tmp, "agent")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(content)
	expected := hex.EncodeToString(h[:])

	if err := update.VerifyChecksum(path, expected); err != nil {
		t.Fatalf("VerifyChecksum failed: %v", err)
	}
	if err := update.VerifyChecksum(path, "deadbeef"); err == nil {
		t.Fatal("expected checksum mismatch error")
	}
}

func TestRingAssignment(t *testing.T) {
	cases := []struct {
		agentID   string
		wantOneOf []int
	}{
		{"", []int{100}},
		// First byte is '0' (0x30 = 48), which is >= 26 and < 128 → ring 50.
		{"00000000-0000-0000-0000-000000000000", []int{10, 50, 100}},
	}
	for _, tc := range cases {
		got := update.RingAssignment(tc.agentID)
		found := false
		for _, want := range tc.wantOneOf {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("RingAssignment(%q) = %d, not in expected set %v", tc.agentID, got, tc.wantOneOf)
		}
	}
}

// fakeBinaryScript is a tiny POSIX shell script standing in for a real
// sencai-agent binary in AtomicReplace/CheckAndApply tests — it needs to be
// directly executable (os.Chmod 0o755) and answer `--version` the same way
// cobra's built-in --version flag does ("<name> version <version>\n"),
// which is exactly what healthcheckBinary greps for.
func fakeBinaryScript(version string) []byte {
	return []byte(fmt.Sprintf("#!/bin/sh\necho 'sencai-agent version %s'\n", version))
}

func writeExecutable(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o755); err != nil {
		t.Fatalf("write executable %s: %v", path, err)
	}
}

func TestAtomicReplace_SwapsBinaryAndKeepsBackup(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "sencai-agent")
	newPath := filepath.Join(dir, "sencai-agent.new")

	writeExecutable(t, execPath, fakeBinaryScript("0.1.0"))
	writeExecutable(t, newPath, fakeBinaryScript("0.2.0"))

	if err := update.AtomicReplace(execPath, newPath); err != nil {
		t.Fatalf("AtomicReplace failed: %v", err)
	}

	got, err := os.ReadFile(execPath)
	if err != nil {
		t.Fatalf("read replaced binary: %v", err)
	}
	if string(got) != string(fakeBinaryScript("0.2.0")) {
		t.Fatalf("execPath does not contain the new binary content: %q", got)
	}

	bak, err := os.ReadFile(execPath + ".bak")
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if string(bak) != string(fakeBinaryScript("0.1.0")) {
		t.Fatalf("backup does not contain the original binary content: %q", bak)
	}
}

func TestRollback_RestoresBackup(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "sencai-agent")
	newPath := filepath.Join(dir, "sencai-agent.new")

	writeExecutable(t, execPath, fakeBinaryScript("0.1.0"))
	writeExecutable(t, newPath, fakeBinaryScript("0.2.0"))

	if err := update.AtomicReplace(execPath, newPath); err != nil {
		t.Fatalf("AtomicReplace failed: %v", err)
	}
	if err := update.Rollback(execPath); err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}

	got, err := os.ReadFile(execPath)
	if err != nil {
		t.Fatalf("read rolled-back binary: %v", err)
	}
	if string(got) != string(fakeBinaryScript("0.1.0")) {
		t.Fatalf("execPath does not contain the original binary content after rollback: %q", got)
	}
	if _, err := os.Stat(execPath + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("expected .bak to be consumed by Rollback (renamed away), stat err = %v", err)
	}
}

// releaseOpts shapes a fake GCS-mirror release for releaseServerWith.
type releaseOpts struct {
	version, arch string
	content       []byte
	badChecksum   bool
	// signer signs the release (defaultSigner when nil).
	signer *testSigner
	// signedContent is what the signature is computed over (content when nil)
	// — set it to something else to model a signature of a different file.
	signedContent []byte
	// omitSig serves no .sig at all (404).
	omitSig bool
	// rawSig, when non-empty, is served verbatim as the .sig.
	rawSig string
	// hits counts every request the server receives.
	hits *int32
}

// releaseServer builds an httptest.Server serving a fake GCS-mirror layout
// (<base>/<version>/sencai-agent-linux-<arch>, .sig, checksums.txt) for the
// given version/content, mirroring install.sh's real bucket layout closely
// enough for CheckAndApply's own HTTP client to exercise for real (no
// network call is mocked below the http.Client level). The release is
// validly signed by defaultSigner.
func releaseServer(t *testing.T, version, arch string, content []byte, badChecksum bool) *httptest.Server {
	t.Helper()
	return releaseServerWith(t, releaseOpts{version: version, arch: arch, content: content, badChecksum: badChecksum})
}

func releaseServerWith(t *testing.T, o releaseOpts) *httptest.Server {
	t.Helper()
	binaryName := fmt.Sprintf("sencai-agent-linux-%s", o.arch)
	sum := sha256.Sum256(o.content)
	checksumHex := hex.EncodeToString(sum[:])
	if o.badChecksum {
		checksumHex = "0000000000000000000000000000000000000000000000000000000000000000"
	}
	signer := o.signer
	if signer == nil {
		signer = defaultSigner
	}
	signed := o.signedContent
	if signed == nil {
		signed = o.content
	}

	mux := http.NewServeMux()
	prefix := "/" + o.version + "/"
	mux.HandleFunc(prefix+binaryName, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(o.content)
	})
	mux.HandleFunc(prefix+"checksums.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s  %s\n", checksumHex, binaryName)
	})
	// Deliberately NO cosign.pub on the mirror: the updater must not ask for it.
	if !o.omitSig {
		mux.HandleFunc(prefix+binaryName+".sig", func(w http.ResponseWriter, r *http.Request) {
			if o.rawSig != "" {
				_, _ = w.Write([]byte(o.rawSig))
				return
			}
			_, _ = w.Write([]byte(signer.sign(signed)))
		})
	}
	var handler http.Handler = mux
	if o.hits != nil {
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(o.hits, 1)
			mux.ServeHTTP(w, r)
		})
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func withFakeExecPath(t *testing.T, path string) {
	t.Helper()
	restore := update.SetExecPathResolverForTest(func() (string, error) { return path, nil })
	t.Cleanup(restore)
}

func TestCheckAndApply_NoVersionIsNoop(t *testing.T) {
	u := update.New("0.1.0", "agent-1")
	updated, version, err := u.CheckAndApply(context.Background(), "", 100)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if updated {
		t.Fatal("expected updated=false when no target version is supplied")
	}
	if version != "0.1.0" {
		t.Fatalf("version = %q, want 0.1.0 (unchanged)", version)
	}
}

func TestCheckAndApply_AlreadyAtTargetIsNoop(t *testing.T) {
	u := update.New("0.2.0", "agent-1")
	updated, version, err := u.CheckAndApply(context.Background(), "0.2.0", 100)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if updated {
		t.Fatal("expected updated=false when already at the target version")
	}
	if version != "0.2.0" {
		t.Fatalf("version = %q, want 0.2.0", version)
	}
}

func TestCheckAndApply_ChecksumMismatchRefusesToReplace(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "sencai-agent")
	writeExecutable(t, execPath, fakeBinaryScript("0.1.0"))
	withFakeExecPath(t, execPath)

	orig := update.DownloadBaseURL
	srv := releaseServer(t, "v0.2.0", runtime.GOARCH, fakeBinaryScript("v0.2.0"), true /* badChecksum */)
	update.DownloadBaseURL = srv.URL
	t.Cleanup(func() { update.DownloadBaseURL = orig })

	u := update.New("0.1.0", "agent-1")
	updated, version, err := u.CheckAndApply(context.Background(), "v0.2.0", 100)
	if err == nil {
		t.Fatal("expected a checksum verification error")
	}
	if updated {
		t.Fatal("expected updated=false on checksum failure")
	}
	if version != "0.1.0" {
		t.Fatalf("version = %q, want 0.1.0 (unchanged)", version)
	}

	// Fail-closed: the original binary must be untouched, no .bak created.
	got, rerr := os.ReadFile(execPath)
	if rerr != nil {
		t.Fatalf("read execPath after failed update: %v", rerr)
	}
	if string(got) != string(fakeBinaryScript("0.1.0")) {
		t.Fatal("execPath was modified despite a checksum mismatch — fail-closed violated")
	}
	if _, serr := os.Stat(execPath + ".bak"); !os.IsNotExist(serr) {
		t.Fatal("a .bak file was created despite the update never reaching AtomicReplace")
	}
}

func TestCheckAndApply_NoChecksumEntryRefusesToReplace(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "sencai-agent")
	writeExecutable(t, execPath, fakeBinaryScript("0.1.0"))
	withFakeExecPath(t, execPath)

	mux := http.NewServeMux()
	binaryName := fmt.Sprintf("sencai-agent-linux-%s", runtime.GOARCH)
	content := fakeBinaryScript("v0.2.0")
	mux.HandleFunc("/v0.2.0/"+binaryName, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(content)
	})
	mux.HandleFunc("/v0.2.0/checksums.txt", func(w http.ResponseWriter, r *http.Request) {
		// Manifest present but with no entry for our binary (deliberately a
		// name that can never equal binaryName above) — must be treated the
		// same as "no checksum available", never silently skipped.
		fmt.Fprintf(w, "deadbeef  sencai-agent-linux-unknown-arch\n")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	orig := update.DownloadBaseURL
	update.DownloadBaseURL = srv.URL
	t.Cleanup(func() { update.DownloadBaseURL = orig })

	u := update.New("0.1.0", "agent-1")
	updated, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100)
	if err == nil {
		t.Fatal("expected an error when no checksum entry matches the binary name")
	}
	if updated {
		t.Fatal("expected updated=false")
	}
}

func TestCheckAndApply_SuccessReplacesBinary(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "sencai-agent")
	writeExecutable(t, execPath, fakeBinaryScript("0.1.0"))
	withFakeExecPath(t, execPath)

	orig := update.DownloadBaseURL
	// healthcheckBinary greps `--version` output for the target version —
	// the fake script must echo the SAME string CheckAndApply passes as
	// targetVersion for both the pre- and post-replace healthchecks to pass.
	srv := releaseServer(t, "v0.2.0", runtime.GOARCH, fakeBinaryScript("v0.2.0"), false)
	update.DownloadBaseURL = srv.URL
	t.Cleanup(func() { update.DownloadBaseURL = orig })

	u := update.New("0.1.0", "agent-1")
	updated, version, err := u.CheckAndApply(context.Background(), "v0.2.0", 100)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !updated {
		t.Fatal("expected updated=true")
	}
	if version != "v0.2.0" {
		t.Fatalf("version = %q, want v0.2.0", version)
	}

	got, rerr := os.ReadFile(execPath)
	if rerr != nil {
		t.Fatalf("read execPath after successful update: %v", rerr)
	}
	if string(got) != string(fakeBinaryScript("v0.2.0")) {
		t.Fatalf("execPath content = %q, want the new binary's content", got)
	}
	if _, serr := os.Stat(execPath + ".bak"); serr != nil {
		t.Fatalf("expected a .bak backup to exist after a successful replace: %v", serr)
	}
}

// TestCheckAndApply_PreReplaceHealthcheckFailureNeverReplaces covers a
// downloaded binary that passes checksum verification (the checksum is
// computed over its real, on-disk bytes) but fails the `--version`
// healthcheck BEFORE AtomicReplace ever runs, because it reports a
// different version than targetVersion. CheckAndApply must refuse before
// touching execPath at all — there is nothing to roll back from because
// nothing was ever replaced.
func TestCheckAndApply_PreReplaceHealthcheckFailureNeverReplaces(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "sencai-agent")
	writeExecutable(t, execPath, fakeBinaryScript("0.1.0"))
	withFakeExecPath(t, execPath)

	orig := update.DownloadBaseURL
	badContent := fakeBinaryScript("v9.9.9-wrong")
	srv := releaseServer(t, "v0.2.0", runtime.GOARCH, badContent, false)
	update.DownloadBaseURL = srv.URL
	t.Cleanup(func() { update.DownloadBaseURL = orig })

	u := update.New("0.1.0", "agent-1")
	updated, version, err := u.CheckAndApply(context.Background(), "v0.2.0", 100)
	if err == nil {
		t.Fatal("expected a pre-replace healthcheck error")
	}
	if updated {
		t.Fatal("expected updated=false")
	}
	if version != "0.1.0" {
		t.Fatalf("version = %q, want 0.1.0 (unchanged)", version)
	}

	got, rerr := os.ReadFile(execPath)
	if rerr != nil {
		t.Fatalf("read execPath: %v", rerr)
	}
	if string(got) != string(fakeBinaryScript("0.1.0")) {
		t.Fatal("execPath was replaced despite a failing pre-replace healthcheck")
	}
	if _, serr := os.Stat(execPath + ".bak"); !os.IsNotExist(serr) {
		t.Fatal("a .bak file was created despite AtomicReplace never running")
	}
}

// flappingBinaryScript returns a shell script that reports the CORRECT
// version on its first invocation (the pre-replace healthcheck, still
// running from the temp download directory) and an INCORRECT version on
// every subsequent invocation (the post-replace healthcheck, now running
// from execPath) — modeling a binary that looks fine before being put in
// place but fails once actually promoted (e.g. a corrupted second stage,
// a missing runtime dependency only present relative to the old path,
// etc.). counterFile is a path OUTSIDE both the temp download dir and
// execPath, so its own identity survives AtomicReplace's os.Rename.
func flappingBinaryScript(counterFile, goodVersion string) []byte {
	return []byte(fmt.Sprintf(
		"#!/bin/sh\nN=$(cat %q 2>/dev/null || echo 0)\nN=$((N+1))\necho \"$N\" > %q\nif [ \"$N\" = \"1\" ]; then\n  echo 'sencai-agent version %s'\nelse\n  echo 'sencai-agent version CORRUPTED'\nfi\n",
		counterFile, counterFile, goodVersion,
	))
}

func TestCheckAndApply_PostReplaceHealthcheckFailureRollsBack(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "sencai-agent")
	writeExecutable(t, execPath, fakeBinaryScript("0.1.0"))
	withFakeExecPath(t, execPath)

	counterFile := filepath.Join(t.TempDir(), "invocation-count")
	flapping := flappingBinaryScript(counterFile, "v0.2.0")

	orig := update.DownloadBaseURL
	srv := releaseServer(t, "v0.2.0", runtime.GOARCH, flapping, false)
	update.DownloadBaseURL = srv.URL
	t.Cleanup(func() { update.DownloadBaseURL = orig })

	u := update.New("0.1.0", "agent-1")
	updated, version, err := u.CheckAndApply(context.Background(), "v0.2.0", 100)
	if err == nil {
		t.Fatal("expected a post-replace healthcheck error")
	}
	if updated {
		t.Fatal("expected updated=false — the post-replace healthcheck failed, so this must not report success")
	}
	if version != "0.1.0" {
		t.Fatalf("version = %q, want 0.1.0 (rolled back)", version)
	}

	got, rerr := os.ReadFile(execPath)
	if rerr != nil {
		t.Fatalf("read execPath after rollback: %v", rerr)
	}
	if string(got) != string(fakeBinaryScript("0.1.0")) {
		t.Fatal("execPath was not restored to the original binary after a failed post-replace healthcheck")
	}
	// Rollback consumes the .bak file (renames it back to execPath).
	if _, serr := os.Stat(execPath + ".bak"); !os.IsNotExist(serr) {
		t.Fatal("expected .bak to be consumed by the rollback")
	}
}
