package secretdelivery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type testLoader struct {
	*PolicyLoader
	clock   time.Time
	roCalls int
}

func newTestLoader(t *testing.T) *testLoader {
	t.Helper()
	tl := &testLoader{clock: time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)}
	tl.PolicyLoader = &PolicyLoader{
		path:       filepath.Join(t.TempDir(), "secret-delivery.yaml"),
		trustedUID: uint32(os.Getuid()),
		now:        func() time.Time { return tl.clock },
		readOnly: func(string) (bool, error) {
			tl.roCalls++
			return false, nil
		},
	}
	return tl
}

func TestPolicyLoaderAbsentFileIsNotAnError(t *testing.T) {
	tl := newTestLoader(t)
	snap := tl.Current()
	if snap.Usable() || snap.ConfigError != "" {
		t.Errorf("absent policy = %+v, want disabled with no config_error", snap)
	}
}

func TestPolicyLoaderReadsAValidPolicy(t *testing.T) {
	tl := newTestLoader(t)
	writeFileT(t, tl.path, "enabled: true\nenv_units: [app.service]\n", 0o600)
	snap := tl.Current()
	if !snap.Usable() || snap.Policy.EnvUnits[0] != "app.service" || !snap.Policy.CleanupOnRevoke {
		t.Errorf("snapshot = %+v", snap)
	}
}

func TestPolicyLoaderRefusesUnsafeFiles(t *testing.T) {
	cases := []struct {
		name  string
		root  bool
		setup func(t *testing.T, path string)
		want  string
	}{
		{"a symlink", false, func(t *testing.T, path string) {
			real := filepath.Join(t.TempDir(), "real.yaml")
			writeFileT(t, real, "enabled: true\n", 0o600)
			symlinkT(t, real, path)
		}, "policy file must not be a symbolic link"},
		{"group-writable", false, func(t *testing.T, path string) { writeFileT(t, path, "enabled: true\n", 0o620) }, "policy file must not be writable by group or others"},
		{"world-writable", false, func(t *testing.T, path string) { writeFileT(t, path, "enabled: true\n", 0o602) }, "policy file must not be writable by group or others"},
		{"larger than 16 KiB", false, func(t *testing.T, path string) {
			writeFileT(t, path, "enabled: true\n"+strings.Repeat("# padding\n", 1700), 0o600)
		}, "policy file is larger than 16 KiB"},
		{"an unknown key", false, func(t *testing.T, path string) { writeFileT(t, path, "enabled: true\nsurprise: 1\n", 0o600) }, "field surprise not found"},
		{"a fifo", false, func(t *testing.T, path string) {
			if err := unix.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "policy file must be a regular file"},
		{"a directory", false, func(t *testing.T, path string) { mkdirT(t, path, 0o700) }, "policy file must be a regular file"},
		{"owned by someone else", true, func(t *testing.T, path string) {
			writeFileT(t, path, "enabled: true\n", 0o600)
			if err := os.Chown(path, 1234, 1234); err != nil {
				t.Fatal(err)
			}
		}, "policy file must be owned by root"},
		{"garbage bytes", false, func(t *testing.T, path string) { writeFileT(t, path, "\x00\xff: [", 0o600) }, "policy file is not valid"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.root {
				requireRoot(t)
			}
			tl := newTestLoader(t)
			c.setup(t, tl.path)
			snap := tl.Current()
			if snap.Usable() {
				t.Error("an unsafe policy file enabled delivery")
			}
			if !strings.Contains(snap.ConfigError, c.want) || len(snap.ConfigError) > MaxConfigErrorBytes {
				t.Errorf("config_error = %q, want it to contain %q", snap.ConfigError, c.want)
			}
		})
	}
}

func TestPolicyLoaderPicksUpAnEditWithoutRestart(t *testing.T) {
	tl := newTestLoader(t)
	writeFileT(t, tl.path, "enabled: true\n", 0o600)
	if !tl.Current().Usable() {
		t.Fatal("not enabled")
	}
	if err := os.WriteFile(tl.path, []byte("enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tl.clock = tl.clock.Add(9 * time.Second)
	if !tl.Current().Usable() {
		t.Error("the file was re-read before 10 s passed")
	}
	tl.clock = tl.clock.Add(time.Second)
	if snap := tl.Current(); snap.Usable() || snap.ConfigError != "" {
		t.Errorf("after the kill switch: %+v", snap)
	}
}

func TestPolicyLoaderNoticesAPermissionChange(t *testing.T) {
	tl := newTestLoader(t)
	writeFileT(t, tl.path, "enabled: true\n", 0o600)
	if !tl.Current().Usable() {
		t.Fatal("not enabled")
	}
	// chmod changes neither inode, size nor mtime.
	if err := unix.Chmod(tl.path, 0o666); err != nil {
		t.Fatal(err)
	}
	tl.clock = tl.clock.Add(10 * time.Second)
	if snap := tl.Current(); snap.Usable() || !strings.Contains(snap.ConfigError, "writable by group or others") {
		t.Errorf("after chmod 0666: %+v", snap)
	}
}

func TestPolicyLoaderDoesNotRereadAnUnchangedFile(t *testing.T) {
	tl := newTestLoader(t)
	writeFileT(t, tl.path, "enabled: true\n", 0o600)
	tl.Current()
	if tl.roCalls != 1 {
		t.Fatalf("%d mount checks for the first load", tl.roCalls)
	}
	for i := 0; i < 3; i++ {
		tl.clock = tl.clock.Add(11 * time.Second)
		if !tl.Current().Usable() {
			t.Fatal("lost the policy")
		}
	}
	if tl.roCalls != 1 {
		t.Errorf("an unchanged file was parsed again (%d mount checks)", tl.roCalls)
	}
}

func TestStatfsReadOnly(t *testing.T) {
	ro, err := statfsReadOnly(filepath.Join(t.TempDir(), "missing", "deeper"))
	if err != nil || ro {
		t.Errorf("a missing path below a writable temp dir: ro=%v err=%v", ro, err)
	}

	// A read-only mount found from the kernel's own mount table, not assumed.
	mp := readOnlyMountPoint(t)
	if mp == "" {
		t.Skip("no read-only directory mount is visible in this environment")
	}
	ro, err = statfsReadOnly(filepath.Join(mp, "sencai-no-such-dir", "x"))
	if err != nil || !ro {
		t.Errorf("below the read-only mount %s: ro=%v err=%v", mp, ro, err)
	}
}

func readOnlyMountPoint(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("/proc/self/mounts")
	if err != nil {
		return ""
	}
	last := map[string]bool{}
	var order []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || strings.Contains(fields[1], `\`) {
			continue
		}
		if _, seen := last[fields[1]]; !seen {
			order = append(order, fields[1])
		}
		ro := false
		for _, opt := range strings.Split(fields[3], ",") {
			if opt == "ro" {
				ro = true
			}
		}
		last[fields[1]] = ro // the last mount on a path is the visible one
	}
	for _, mp := range order {
		if !last[mp] {
			continue
		}
		if st, err := os.Stat(mp); err == nil && st.IsDir() {
			if _, err := os.Stat(filepath.Join(mp, "sencai-no-such-dir")); os.IsNotExist(err) {
				return mp
			}
		}
	}
	return ""
}
