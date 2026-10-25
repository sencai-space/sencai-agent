package update_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sencai/sencai-agent/internal/update"
)

// --- target version validation -------------------------------------------

func TestValidateTargetVersion(t *testing.T) {
	valid := []string{"v0.2.0", "0.2.0", "v10.20.30", "v1.2.3-rc1", "v1.2.3-rc.1", "1.0.0-beta.2.x"}
	for _, v := range valid {
		if err := update.ValidateTargetVersion(v); err != nil {
			t.Errorf("ValidateTargetVersion(%q) = %v, want nil", v, err)
		}
	}
	invalid := []string{
		"",
		"latest",
		"..",
		"../v0.2.0",
		"v0.2.0/../v0.1.0",
		"v0.2.0/../../x",
		"v1.2.3?x=1",
		"v1.2.3#frag",
		"v1.2.3/",
		"/v1.2.3",
		"v1.2",
		"v1.2.3.4",
		"v1.2.3-",
		"v1.2.3-rc/1",
		"v1.2.3-rc..1", // empty prerelease identifier
		"v1.2.3 ",
		" v1.2.3",
		"v1.2.3\n",
		"v1.2.3+build5",
		"v99999999999999999999999.0.0", // overflows uint64
		"https://evil.example/v1.2.3",
		"V1.2.3",
		strings.Repeat("1", 70) + ".0.0",
	}
	for _, v := range invalid {
		if err := update.ValidateTargetVersion(v); err == nil {
			t.Errorf("ValidateTargetVersion(%q) = nil, want an error", v)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v1.2.3", "v1.2.3", 0},
		{"v1.2.3", "1.2.3", 0}, // the leading v is optional
		{"v1.2.4", "v1.2.3", 1},
		{"v1.3.0", "v1.2.9", 1},
		{"v2.0.0", "v1.99.99", 1},
		{"v0.2.0", "v0.10.0", -1}, // numeric, not lexical
		{"v1.2.3-rc1", "v1.2.3", -1},
		{"v1.2.3", "v1.2.3-rc1", 1},
		{"v1.2.3-rc.1", "v1.2.3-rc.2", -1},
		{"v1.2.3-rc.2", "v1.2.3-rc.10", -1}, // numeric identifiers compare as numbers
		{"v1.2.3-alpha", "v1.2.3-beta", -1},
		{"v1.2.3-1", "v1.2.3-alpha", -1}, // numeric < alphanumeric
		{"v1.2.3-rc", "v1.2.3-rc.1", -1}, // shorter prerelease is lower
		{"0.1.0-dev", "v0.2.0", -1},
		{"v0.2.0", "0.1.0-dev", 1},
	}
	for _, tc := range cases {
		got, ok := update.CompareVersionsForTest(tc.a, tc.b)
		if !ok || got != tc.want {
			t.Errorf("compare(%q, %q) = %d (ok=%v), want %d", tc.a, tc.b, got, ok, tc.want)
		}
		if tc.want != 0 {
			rev, _ := update.CompareVersionsForTest(tc.b, tc.a)
			if rev != -tc.want {
				t.Errorf("compare(%q, %q) = %d, want the exact opposite of compare(%q, %q)", tc.b, tc.a, rev, tc.a, tc.b)
			}
		}
	}
}

// A hostile version must be refused BEFORE any request: it would otherwise
// be concatenated into the download URL.
func TestCheckAndApply_InvalidVersionMakesNoRequest(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "sencai-agent")
	writeExecutable(t, execPath, fakeBinaryScript("0.1.0"))
	withFakeExecPath(t, execPath)

	var hits int32
	srv := releaseServerWith(t, releaseOpts{version: "v0.2.0", arch: runtime.GOARCH, content: fakeBinaryScript("v0.2.0"), hits: &hits})
	orig := update.DownloadBaseURL
	update.DownloadBaseURL = srv.URL
	t.Cleanup(func() { update.DownloadBaseURL = orig })

	u := update.New("0.1.0", "agent-1")
	for _, v := range []string{"../v0.2.0", "v0.2.0/../v0.2.0", "v0.2.0?x=1", "latest", "v1.2"} {
		updated, version, err := u.CheckAndApply(context.Background(), v, 100)
		if err == nil || updated {
			t.Errorf("version %q: err=%v updated=%v, want an error and no update", v, err, updated)
		}
		if version != "0.1.0" {
			t.Errorf("version %q: reported version = %q, want 0.1.0", v, version)
		}
	}
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Fatalf("%d request(s) reached the mirror for invalid versions, want 0", n)
	}
	got, _ := os.ReadFile(execPath)
	if string(got) != string(fakeBinaryScript("0.1.0")) {
		t.Fatal("execPath was modified")
	}
}

// --- anti-downgrade -------------------------------------------------------

func TestCheckAndApply_RefusesDowngradeWithoutFlag(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "sencai-agent")
	writeExecutable(t, execPath, fakeBinaryScript("v0.3.0"))
	withFakeExecPath(t, execPath)

	var hits int32
	srv := releaseServerWith(t, releaseOpts{version: "v0.2.0", arch: runtime.GOARCH, content: fakeBinaryScript("v0.2.0"), hits: &hits})
	orig := update.DownloadBaseURL
	update.DownloadBaseURL = srv.URL
	t.Cleanup(func() { update.DownloadBaseURL = orig })
	t.Setenv(update.AllowDowngradeEnv, "")

	u := update.New("v0.3.0", "agent-1")
	updated, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100)
	if !errors.Is(err, update.ErrDowngrade) || updated {
		t.Fatalf("err=%v updated=%v, want ErrDowngrade and no update", err, updated)
	}
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Fatalf("a refused downgrade still made %d request(s)", n)
	}
	got, _ := os.ReadFile(execPath)
	if string(got) != string(fakeBinaryScript("v0.3.0")) {
		t.Fatal("execPath was modified by a refused downgrade")
	}
}

func TestCheckAndApply_PrereleaseOfLowerVersionIsADowngrade(t *testing.T) {
	t.Setenv(update.AllowDowngradeEnv, "")
	u := update.New("v0.3.0", "agent-1")
	if _, _, err := u.CheckAndApply(context.Background(), "v0.3.0-rc1", 100); !errors.Is(err, update.ErrDowngrade) {
		t.Fatalf("err = %v, want ErrDowngrade (v0.3.0-rc1 < v0.3.0)", err)
	}
}

func TestCheckAndApply_DowngradeAllowedByFlagField(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "sencai-agent")
	writeExecutable(t, execPath, fakeBinaryScript("v0.3.0"))
	withFakeExecPath(t, execPath)

	srv := releaseServer(t, "v0.2.0", runtime.GOARCH, fakeBinaryScript("v0.2.0"), false)
	orig := update.DownloadBaseURL
	update.DownloadBaseURL = srv.URL
	t.Cleanup(func() { update.DownloadBaseURL = orig })
	t.Setenv(update.AllowDowngradeEnv, "")

	u := update.New("v0.3.0", "agent-1")
	u.AllowDowngrade = true
	updated, version, err := u.CheckAndApply(context.Background(), "v0.2.0", 100)
	if err != nil || !updated || version != "v0.2.0" {
		t.Fatalf("updated=%v version=%q err=%v, want a successful explicit downgrade", updated, version, err)
	}
}

func TestNew_AllowDowngradeFromEnv(t *testing.T) {
	t.Setenv(update.AllowDowngradeEnv, "true")
	if !update.New("v1.0.0", "a").AllowDowngrade {
		t.Fatal("SENCAI_AGENT_ALLOW_DOWNGRADE=true must enable downgrades")
	}
	t.Setenv(update.AllowDowngradeEnv, "1")
	if update.New("v1.0.0", "a").AllowDowngrade {
		t.Fatal("only the exact value \"true\" enables downgrades")
	}
}

func TestCheckAndApply_SameVersionDifferentSpellingIsNoop(t *testing.T) {
	var hits int32
	srv := releaseServerWith(t, releaseOpts{version: "v0.2.0", arch: runtime.GOARCH, content: fakeBinaryScript("v0.2.0"), hits: &hits})
	orig := update.DownloadBaseURL
	update.DownloadBaseURL = srv.URL
	t.Cleanup(func() { update.DownloadBaseURL = orig })

	u := update.New("0.2.0", "agent-1")
	updated, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100)
	if err != nil || updated {
		t.Fatalf("updated=%v err=%v, want a no-op", updated, err)
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatal("a no-op update must not download anything")
	}
}

// --- mandatory release signature -------------------------------------------

// signedFixture prepares a host with an old binary and a mirror serving a
// release built from o, and returns the exec path.
func signedFixture(t *testing.T, o releaseOpts) (execPath string) {
	t.Helper()
	dir := t.TempDir()
	execPath = filepath.Join(dir, "sencai-agent")
	writeExecutable(t, execPath, fakeBinaryScript("0.1.0"))
	withFakeExecPath(t, execPath)
	o.version, o.arch = "v0.2.0", runtime.GOARCH
	if o.content == nil {
		o.content = fakeBinaryScript("v0.2.0")
	}
	srv := releaseServerWith(t, o)
	orig := update.DownloadBaseURL
	update.DownloadBaseURL = srv.URL
	t.Cleanup(func() { update.DownloadBaseURL = orig })
	t.Setenv(update.AllowUnsignedEnv, "")
	t.Setenv(update.AllowDowngradeEnv, "")
	return execPath
}

func assertNotReplaced(t *testing.T, execPath string) {
	t.Helper()
	got, err := os.ReadFile(execPath)
	if err != nil {
		t.Fatalf("read execPath: %v", err)
	}
	if string(got) != string(fakeBinaryScript("0.1.0")) {
		t.Fatal("execPath was replaced although verification failed")
	}
	if _, err := os.Stat(execPath + ".bak"); !os.IsNotExist(err) {
		t.Fatal("a .bak exists although AtomicReplace never ran")
	}
}

func TestCheckAndApply_ValidSignatureSucceeds(t *testing.T) {
	execPath := signedFixture(t, releaseOpts{})
	u := update.New("0.1.0", "agent-1")
	updated, version, err := u.CheckAndApply(context.Background(), "v0.2.0", 100)
	if err != nil || !updated || version != "v0.2.0" {
		t.Fatalf("updated=%v version=%q err=%v", updated, version, err)
	}
	got, _ := os.ReadFile(execPath)
	if string(got) != string(fakeBinaryScript("v0.2.0")) {
		t.Fatal("execPath does not hold the new binary")
	}
}

func TestCheckAndApply_MissingSignatureFails(t *testing.T) {
	execPath := signedFixture(t, releaseOpts{omitSig: true})
	u := update.New("0.1.0", "agent-1")
	updated, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100)
	if err == nil || updated {
		t.Fatalf("err=%v updated=%v, want a loud failure when the release has no signature", err, updated)
	}
	if !strings.Contains(err.Error(), update.AllowUnsignedEnv) {
		t.Errorf("error %q should tell the operator which switch waives it on a development host", err)
	}
	assertNotReplaced(t, execPath)
}

func TestCheckAndApply_SignatureByAnotherKeyFails(t *testing.T) {
	execPath := signedFixture(t, releaseOpts{signer: newTestSigner()})
	u := update.New("0.1.0", "agent-1")
	updated, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100)
	if err == nil || updated {
		t.Fatalf("err=%v updated=%v, want failure: signed by a key that is not pinned", err, updated)
	}
	assertNotReplaced(t, execPath)
}

func TestCheckAndApply_SignatureOfADifferentFileFails(t *testing.T) {
	execPath := signedFixture(t, releaseOpts{signedContent: fakeBinaryScript("v0.2.0-other")})
	u := update.New("0.1.0", "agent-1")
	updated, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100)
	if err == nil || updated {
		t.Fatalf("err=%v updated=%v, want failure: valid signature of other bytes", err, updated)
	}
	assertNotReplaced(t, execPath)
}

func TestCheckAndApply_GarbageSignatureFails(t *testing.T) {
	for _, raw := range []string{"not base64 !!!", "AAAA", "<html>404</html>"} {
		execPath := signedFixture(t, releaseOpts{rawSig: raw})
		u := update.New("0.1.0", "agent-1")
		updated, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100)
		if err == nil || updated {
			t.Fatalf("raw signature %q: err=%v updated=%v, want failure", raw, err, updated)
		}
		assertNotReplaced(t, execPath)
	}
}

func TestCheckAndApply_OversizedSignatureFails(t *testing.T) {
	execPath := signedFixture(t, releaseOpts{rawSig: strings.Repeat("A", 64<<10)})
	u := update.New("0.1.0", "agent-1")
	if updated, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100); err == nil || updated {
		t.Fatalf("err=%v updated=%v, want failure", err, updated)
	}
	assertNotReplaced(t, execPath)
}

// A build without a usable key must not install anything: no key means no way
// to check the signature, and "no way to check" is a failure, not a pass.
func TestCheckAndApply_NoPinnedKeyFails(t *testing.T) {
	restore := update.SetPinnedKeysForTest(nil)
	t.Cleanup(restore)
	execPath := signedFixture(t, releaseOpts{})
	u := update.New("0.1.0", "agent-1")
	updated, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100)
	if err == nil || updated {
		t.Fatalf("err=%v updated=%v, want failure without a pinned key", err, updated)
	}
	assertNotReplaced(t, execPath)
}

func TestCheckAndApply_PlaceholderKeyFileFails(t *testing.T) {
	restore := update.SetPinnedKeysForTest([]byte("-----BEGIN PUBLIC KEY-----\nREPLACE-ME\n-----END PUBLIC KEY-----\n"))
	t.Cleanup(restore)
	execPath := signedFixture(t, releaseOpts{})
	u := update.New("0.1.0", "agent-1")
	if updated, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100); err == nil || updated {
		t.Fatalf("err=%v updated=%v, want failure with a placeholder key", err, updated)
	}
	assertNotReplaced(t, execPath)
}

// Key rotation: a build pinning old+new key accepts artifacts signed by either.
func TestCheckAndApply_AcceptsAnyOfSeveralPinnedKeys(t *testing.T) {
	newKey := newTestSigner()
	restore := update.SetPinnedKeysForTest(append(append([]byte{}, defaultSigner.pubPEM...), newKey.pubPEM...))
	t.Cleanup(restore)
	for name, signer := range map[string]*testSigner{"old key": defaultSigner, "new key": newKey} {
		execPath := signedFixture(t, releaseOpts{signer: signer})
		u := update.New("0.1.0", "agent-1")
		if updated, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100); err != nil || !updated {
			t.Fatalf("%s: updated=%v err=%v, want success", name, updated, err)
		}
		_ = execPath
	}
}

// The waiver: only for a MISSING signature, never for a wrong one.
func TestCheckAndApply_AllowUnsignedWaivesOnlyAMissingSignature(t *testing.T) {
	execPath := signedFixture(t, releaseOpts{omitSig: true})
	t.Setenv(update.AllowUnsignedEnv, "true")
	u := update.New("0.1.0", "agent-1")
	updated, version, err := u.CheckAndApply(context.Background(), "v0.2.0", 100)
	if err != nil || !updated || version != "v0.2.0" {
		t.Fatalf("updated=%v version=%q err=%v, want the unsigned update to proceed with the switch on", updated, version, err)
	}
	got, _ := os.ReadFile(execPath)
	if string(got) != string(fakeBinaryScript("v0.2.0")) {
		t.Fatal("execPath does not hold the new binary")
	}
}

func TestCheckAndApply_AllowUnsignedNeverAcceptsAWrongSignature(t *testing.T) {
	for name, o := range map[string]releaseOpts{
		"other key":       {signer: newTestSigner()},
		"other file":      {signedContent: fakeBinaryScript("v0.2.0-other")},
		"garbage in .sig": {rawSig: "not base64 !!!"},
	} {
		execPath := signedFixture(t, o)
		t.Setenv(update.AllowUnsignedEnv, "true")
		u := update.New("0.1.0", "agent-1")
		if updated, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100); err == nil || updated {
			t.Fatalf("%s: err=%v updated=%v — a present-but-wrong signature must stay fatal", name, err, updated)
		}
		assertNotReplaced(t, execPath)
	}
}

func TestCheckAndApply_AllowUnsignedOnlyForExactTrue(t *testing.T) {
	for _, v := range []string{"1", "yes", "TRUE", " true"} {
		execPath := signedFixture(t, releaseOpts{omitSig: true})
		t.Setenv(update.AllowUnsignedEnv, v)
		u := update.New("0.1.0", "agent-1")
		if updated, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100); err == nil || updated {
			t.Fatalf("%s=%q: err=%v updated=%v, want failure", update.AllowUnsignedEnv, v, err, updated)
		}
		assertNotReplaced(t, execPath)
	}
}

// The downloaded file is code that runs as root. Its --version healthcheck
// must only execute after the signature has been verified.
func TestCheckAndApply_DownloadedBinaryNeverRunsBeforeItIsVerified(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "executed")
	// A "binary" that records that it ran, then answers --version correctly.
	content := []byte(fmt.Sprintf("#!/bin/sh\necho ran >> %q\necho 'sencai-agent version v0.2.0'\n", marker))

	t.Run("bad signature: never executed", func(t *testing.T) {
		execPath := signedFixture(t, releaseOpts{content: content, signer: newTestSigner()})
		u := update.New("0.1.0", "agent-1")
		if updated, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100); err == nil || updated {
			t.Fatalf("err=%v updated=%v, want failure", err, updated)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatal("the downloaded binary was executed although its signature did not verify")
		}
		assertNotReplaced(t, execPath)
	})
	t.Run("missing signature: never executed", func(t *testing.T) {
		execPath := signedFixture(t, releaseOpts{content: content, omitSig: true})
		u := update.New("0.1.0", "agent-1")
		if updated, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100); err == nil || updated {
			t.Fatalf("err=%v updated=%v, want failure", err, updated)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatal("the downloaded binary was executed although it carries no signature")
		}
		assertNotReplaced(t, execPath)
	})
	t.Run("bad checksum: never executed", func(t *testing.T) {
		execPath := signedFixture(t, releaseOpts{content: content, badChecksum: true})
		u := update.New("0.1.0", "agent-1")
		if updated, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100); err == nil || updated {
			t.Fatalf("err=%v updated=%v, want failure", err, updated)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatal("the downloaded binary was executed although its checksum did not match")
		}
		assertNotReplaced(t, execPath)
	})
	t.Run("valid signature: executed for the healthcheck", func(t *testing.T) {
		signedFixture(t, releaseOpts{content: content})
		u := update.New("0.1.0", "agent-1")
		if updated, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100); err != nil || !updated {
			t.Fatalf("updated=%v err=%v, want success", updated, err)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatal("the healthcheck should run the verified binary")
		}
	})
}

// The updater must never go and fetch the verification key from the mirror.
func TestCheckAndApply_DoesNotFetchTheKeyFromTheMirror(t *testing.T) {
	var requests int32
	dir := t.TempDir()
	execPath := filepath.Join(dir, "sencai-agent")
	writeExecutable(t, execPath, fakeBinaryScript("0.1.0"))
	withFakeExecPath(t, execPath)
	srv := releaseServerWith(t, releaseOpts{version: "v0.2.0", arch: runtime.GOARCH, content: fakeBinaryScript("v0.2.0"), hits: &requests})
	orig := update.DownloadBaseURL
	update.DownloadBaseURL = srv.URL
	t.Cleanup(func() { update.DownloadBaseURL = orig })
	t.Setenv(update.AllowUnsignedEnv, "")

	u := update.New("0.1.0", "agent-1")
	if _, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// binary + checksums + .sig = exactly 3 requests; a 4th would be a key fetch.
	if n := atomic.LoadInt32(&requests); n != 3 {
		t.Fatalf("the mirror saw %d requests, want exactly 3 (binary, checksums.txt, .sig)", n)
	}
}

// --- the key compiled into the real binary ----------------------------------

func TestEmbeddedKeyIsUsable(t *testing.T) {
	n, err := update.EmbeddedKeyCountForTest()
	if err != nil || n < 1 {
		t.Fatalf("internal/update/cosign.pub is not a usable pinned key (keys=%d, err=%v) — a release built from this would refuse every update", n, err)
	}
}

// Interoperability with the real tool: testdata/blob.bin.sig was produced by
// `cosign sign-blob --key ... --output-signature` (cosign v2.6.5, key
// generated with `cosign generate-key-pair`), and cosign itself verified it.
func TestVerifyBlobSignature_RealCosignFixture(t *testing.T) {
	pub, err := os.ReadFile("testdata/cosign-test.pub")
	if err != nil {
		t.Fatal(err)
	}
	if err := update.VerifyBlobSignatureForTest("testdata/blob.bin", "testdata/blob.bin.sig", pub); err != nil {
		t.Fatalf("a signature produced by real cosign does not verify: %v", err)
	}

	// The same signature must not verify a different file ...
	other := filepath.Join(t.TempDir(), "other.bin")
	if err := os.WriteFile(other, []byte("tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := update.VerifyBlobSignatureForTest(other, "testdata/blob.bin.sig", pub); err == nil {
		t.Fatal("signature verified a different file")
	}
	// ... nor verify under a different key.
	if err := update.VerifyBlobSignatureForTest("testdata/blob.bin", "testdata/blob.bin.sig", defaultSigner.pubPEM); err == nil {
		t.Fatal("signature verified under an unrelated key")
	}
}
