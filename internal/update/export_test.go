package update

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
