package update

import "crypto/ecdsa"

// SetExecPathResolverForTest overrides resolveExecPath for the duration of
// a test and returns a func that restores the original. export_test.go
// files are only compiled by `go test` (never a normal build) — this is
// the idiomatic way to give the external update_test package a hook into
// an unexported var without widening the real public API.
//
// Without this, CheckAndApply's tests would have no way to avoid
// resolveExecPath's default os.Executable() call resolving to the actual
// `go test` binary — AtomicReplace-ing that mid-test-run would be a
// needlessly fragile thing to depend on.
func SetExecPathResolverForTest(f func() (string, error)) (restore func()) {
	orig := resolveExecPath
	resolveExecPath = f
	return func() { resolveExecPath = orig }
}

// SetPinnedKeysForTest replaces the signing keys compiled into the binary
// with the ones in pemData (a PEM public key file) for the duration of a
// test. pemData == nil installs "no key at all". Returns the restore func.
func SetPinnedKeysForTest(pemData []byte) (restore func()) {
	orig := pinnedKeys
	pinnedKeys = func() ([]*ecdsa.PublicKey, error) { return parsePinnedKeys(pemData) }
	return func() { pinnedKeys = orig }
}

// EmbeddedKeyCountForTest reports how many valid P-256 keys the REAL
// compiled-in cosign.pub holds (or why it is unusable).
func EmbeddedKeyCountForTest() (int, error) {
	keys, err := parsePinnedKeys(pinnedKeysPEM)
	return len(keys), err
}

// VerifyBlobSignatureForTest runs the production signature check of blobPath
// against sigFile with the keys in pemData.
func VerifyBlobSignatureForTest(blobPath, sigFile string, pemData []byte) error {
	keys, err := parsePinnedKeys(pemData)
	if err != nil {
		return err
	}
	return verifyBlobSignature(blobPath, sigFile, keys)
}

// CompareVersionsForTest orders two version strings; ok is false when either
// is not a valid release version.
func CompareVersionsForTest(a, b string) (cmp int, ok bool) {
	sa, oka := parseSemver(a)
	sb, okb := parseSemver(b)
	if !oka || !okb {
		return 0, false
	}
	return compareSemver(sa, sb), true
}
