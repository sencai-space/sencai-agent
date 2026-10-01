package secretdelivery

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Test fixtures for the Linux writers. Every test runs against a temporary
// directory standing in for "/" (hostFS.root) and a separate temporary
// directory standing in for /etc/sencai-agent. The trusted uid/gid are the
// test process's own, so the ownership checks are real checks; subtests that
// need to create files owned by someone else skip unless the tests run as
// root (they do in the golang container ./scripts/go-docker.sh uses).

const (
	hsdInjA     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hsdInjB     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	hsdInjC     = "cccccccccccccccccccccccccccccccc"
	hsdInjD     = "dddddddddddddddddddddddddddddddd"
	hsdInjE     = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	hsdInjF     = "ffffffffffffffffffffffffffffffff"
	hsdInjG     = "gggggggggggggggggggggggggggggggg"
	hsdFilePath = "/run/sencai-secrets/app/db-password"
	hsdUnit     = "app.service"
)

// fakeSystemctl records every systemctl invocation (full argv and env).
type fakeSystemctl struct {
	mu     sync.Mutex
	argvs  [][]string
	envs   [][]string
	fail   map[string]error
	onCall func(args []string)
}

func (f *fakeSystemctl) run(_ context.Context, argv []string, env []string) ([]byte, error) {
	f.mu.Lock()
	f.argvs = append(f.argvs, slices.Clone(argv))
	f.envs = append(f.envs, slices.Clone(env))
	hook := f.onCall
	err := f.fail[argv[1]]
	f.mu.Unlock()
	if hook != nil {
		hook(argv[1:])
	}
	if err != nil {
		return []byte("Failed to " + argv[1] + ": Access denied\nsecond line"), err
	}
	return nil, nil
}

// verbs returns each call's arguments after the binary, space-joined.
func (f *fakeSystemctl) verbs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []string{}
	for _, argv := range f.argvs {
		out = append(out, strings.Join(argv[1:], " "))
	}
	return out
}

func (f *fakeSystemctl) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.argvs, f.envs = nil, nil
}

type testHost struct {
	*Host
	root  string
	etc   string
	sys   *fakeSystemctl
	clock time.Time
	snap  PolicySnapshot

	logMu sync.Mutex
	logs  bytes.Buffer
}

func newTestHost(t *testing.T) *testHost {
	t.Helper()
	th := &testHost{
		root:  t.TempDir(),
		etc:   t.TempDir(),
		sys:   &fakeSystemctl{fail: map[string]error{}},
		clock: time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC),
	}
	for _, d := range []string{"/run", "/run/systemd", "/run/systemd/system"} {
		mkdirT(t, th.p(d), 0o755)
	}
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	clock := func() time.Time { return th.clock }
	th.Host = &Host{
		fs:        hostFS{root: th.root, trustedUID: uid, trustedGID: gid, lookupUser: user.Lookup, lookupGroup: user.LookupGroup},
		manifest:  &manifestStore{path: filepath.Join(th.etc, "secret-deliveries.json"), trustedUID: uid, trustedGID: gid, now: clock},
		systemctl: th.sys.run,
		lookPath:  func(string) (string, error) { return "/usr/bin/systemctl", nil },
		now:       clock,
		logf: func(format string, args ...any) {
			th.logMu.Lock()
			defer th.logMu.Unlock()
			fmt.Fprintf(&th.logs, format+"\n", args...)
		},
	}
	th.snap = PolicySnapshot{Policy: testPolicy()}
	return th
}

func (th *testHost) logText() string {
	th.logMu.Lock()
	defer th.logMu.Unlock()
	return th.logs.String()
}

func testPolicy() Policy {
	return Policy{
		Enabled:          true,
		FilePathPrefixes: []string{DefaultFilePathPrefix},
		EnvUnits:         []string{hsdUnit, "worker@.service"},
		TryRestartUnits:  []string{hsdUnit},
		CleanupOnRevoke:  true,
	}
}

// p maps a contract path to the test root.
func (th *testHost) p(contractPath string) string { return filepath.Join(th.root, contractPath) }

// deliver runs an apply the way the frame handler will: PrepareApply, and
// Apply with the value only when material would have been fetched.
func (th *testHost) deliver(t *testing.T, p HostApplyPayload, value string) Outcome {
	t.Helper()
	if out, done := th.PrepareApply(th.snap, p); done {
		return out
	}
	return th.Apply(context.Background(), th.snap, p, []byte(value))
}

func (th *testHost) remove(t *testing.T, p HostDeletePayload) Outcome {
	t.Helper()
	return th.Delete(context.Background(), th.snap, p)
}

func (th *testHost) entry(t *testing.T, id string) *ManifestEntry {
	t.Helper()
	m, err := th.manifest.read()
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	return m.Entries[id]
}

func testOwner() string {
	if os.Getuid() == 0 {
		return "root"
	}
	return strconv.Itoa(os.Getuid())
}

func testGroup() string {
	if os.Getgid() == 0 {
		return "root"
	}
	return strconv.Itoa(os.Getgid())
}

func fileApply(id, path string, vv, gen uint32) HostApplyPayload {
	return HostApplyPayload{V: 1, SecretInjectionID: id, Method: MethodFile, Path: path, Mode: "0600", Owner: testOwner(), Group: testGroup(), ValueVersion: vv, Generation: gen}
}

func envApply(id, unit, name, restart string, vv, gen uint32) HostApplyPayload {
	return HostApplyPayload{V: 1, SecretInjectionID: id, Method: MethodEnvVar, Unit: unit, Name: name, Restart: restart, ValueVersion: vv, Generation: gen}
}

func fileDelete(id, path string, gen uint32) HostDeletePayload {
	return HostDeletePayload{V: 1, SecretInjectionID: id, Method: MethodFile, Path: path, Generation: gen}
}

func envDelete(id, unit, name, restart string, gen uint32) HostDeletePayload {
	return HostDeletePayload{V: 1, SecretInjectionID: id, Method: MethodEnvVar, Unit: unit, Name: name, Restart: restart, Generation: gen}
}

func wantCode(t *testing.T, out Outcome, code Code) {
	t.Helper()
	if out.Code != code {
		t.Fatalf("code = %q (message %q), want %s", out.Code, out.Message, code)
	}
	if !strings.HasPrefix(out.Message, string(code)+": ") {
		t.Fatalf("message %q does not start with its code", out.Message)
	}
	if _, ok := code.Status(); !ok {
		t.Fatalf("%s is not a code the agent may emit", code)
	}
}

// requireRootEnv, when set to any non-empty value, turns "not running as root"
// from a skip into a failure. CI sets it on the step that runs this package
// under sudo: these are the negative tests for the ROOT secret-delivery agent
// (foreign-owned files, symlink and permission refusals), and a CI job that
// silently skipped all of them as the unprivileged runner user proved nothing
// about the code that runs as root on customer hosts.
const requireRootEnv = "SENCAI_REQUIRE_ROOT_TESTS"

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Getuid() != 0 {
		if os.Getenv(requireRootEnv) != "" {
			t.Fatalf("%s is set but this test is not running as root (uid %d) — run the package with sudo or through ./scripts/go-docker.sh; a skip here would hide the root-only negative tests", requireRootEnv, os.Getuid())
		}
		t.Skip("needs root to create files owned by another uid (run through ./scripts/go-docker.sh, or set " + requireRootEnv + "=1 under sudo to make this a failure)")
	}
}

func lstatT(t *testing.T, p string) unix.Stat_t {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		t.Fatalf("lstat %s: %v", p, err)
	}
	return st
}

func mkdirT(t *testing.T, p string, mode uint32) {
	t.Helper()
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func writeFileT(t *testing.T, p, content string, mode uint32) {
	t.Helper()
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func symlinkT(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func readFileT(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return string(b)
}

func mustNotExist(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Errorf("%s exists (lstat error %v)", p, err)
	}
}

func mustExist(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); err != nil {
		t.Errorf("%s: %v", p, err)
	}
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func noTempFiles(t *testing.T, dir string) {
	t.Helper()
	for _, n := range dirNames(t, dir) {
		if strings.HasPrefix(n, ".sencai-tmp-") {
			t.Errorf("temporary file %s left in %s", n, dir)
		}
	}
}

// replaceWithNewInode swaps p for a new file with the given content, the way
// an editor or an operator's `mv` would.
func replaceWithNewInode(t *testing.T, p, content string) {
	t.Helper()
	tmp := p + ".local-replacement"
	writeFileT(t, tmp, content, 0o600)
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
}

func appendInPlace(t *testing.T, p, text string) {
	t.Helper()
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// changeCtime runs chmod to the current mode until the inode's ctime moves
// past old (ctime uses a coarse kernel clock, so one call may not change it).
func changeCtime(t *testing.T, p string, old int64) {
	t.Helper()
	for i := 0; i < 200; i++ {
		st := lstatT(t, p)
		if err := unix.Chmod(p, st.Mode&0o7777); err != nil {
			t.Fatal(err)
		}
		if now := lstatT(t, p); now.Ctim.Nano() != old {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("ctime of %s never changed", p)
}
