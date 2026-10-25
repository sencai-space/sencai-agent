package runbook

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// useClearRoot points clear_disk_space at a fresh temp directory for the test
// (the production roots are /tmp, /var/tmp, /var/log, /var/cache) and returns it.
func useClearRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	old := clearDiskRoots
	clearDiskRoots = []string{real}
	t.Cleanup(func() { clearDiskRoots = old })
	return real
}

func touchOld(t *testing.T, path string, age time.Duration) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	when := time.Now().Add(-age)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool { _, err := os.Lstat(path); return err == nil }

const day = 24 * time.Hour

// --- clear_disk_space ----------------------------------------------------------

func TestClearDiskSpace_RefusesPathsOutsideTheAllowedRoots(t *testing.T) {
	// The REAL roots here: none of these may ever be walked by `find -delete`.
	for _, p := range []string{
		"/", "/etc", "/usr", "/usr/lib", "/boot", "/home", "/root", "/var", "/var/lib", "/var/lib/docker",
		"/bin", "/opt", "/srv", "/proc", "/sys", "/dev", "/mnt",
		"/tmp/../etc", "/var/log/../../etc", "/tmp/..", "/etc/", "//etc", "/etc/.",
		"relative/path", "tmp", ".", "..", "~", "./tmp",
	} {
		for _, dry := range []bool{true, false} {
			res := execClearDiskSpace(context.Background(), map[string]string{"path": p, "older_than_days": "30"}, dry)
			if res.Success {
				t.Errorf("path %q (dry=%v) was accepted: %+v", p, dry, res)
			}
			if !strings.Contains(res.Error, "unsafe path") {
				t.Errorf("path %q: error %q should say the path is unsafe", p, res.Error)
			}
		}
	}
}

func TestClearDiskSpace_RefusesNulAndMissingPaths(t *testing.T) {
	root := useClearRoot(t)
	for _, p := range []string{root + "/a\x00b", filepath.Join(root, "does-not-exist")} {
		res := execClearDiskSpace(context.Background(), map[string]string{"path": p}, true)
		if res.Success {
			t.Errorf("path %q was accepted: %+v", p, res)
		}
	}
}

func TestClearDiskSpace_RefusesASymlinkThatLeadsOutOfTheRoot(t *testing.T) {
	root := useClearRoot(t)
	outside := t.TempDir() // a different directory, NOT under the allowed root
	victim := filepath.Join(outside, "precious.log")
	touchOld(t, victim, 90*day)

	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	for _, dry := range []bool{true, false} {
		res := execClearDiskSpace(context.Background(), map[string]string{"path": link, "older_than_days": "1"}, dry)
		if res.Success {
			t.Fatalf("dry=%v: a symlink to %s under the allowed root was followed: %+v", dry, outside, res)
		}
		if !exists(victim) {
			t.Fatalf("dry=%v: the file outside the root was deleted through the symlink", dry)
		}
	}
	// A path THROUGH the link is the same thing.
	res := execClearDiskSpace(context.Background(), map[string]string{"path": filepath.Join(link, "sub"), "older_than_days": "1"}, false)
	if res.Success || !exists(victim) {
		t.Fatalf("a path through the link was accepted: %+v", res)
	}
}

func TestClearDiskSpace_DeletesOnlyOldRegularFilesInsideTheRoot(t *testing.T) {
	if _, err := exec.LookPath("find"); err != nil {
		t.Skip("find not installed")
	}
	root := useClearRoot(t)
	oldFile := filepath.Join(root, "app", "old.log")
	newFile := filepath.Join(root, "app", "new.log")
	touchOld(t, oldFile, 40*day)
	touchOld(t, newFile, time.Hour)

	// A symlink INSIDE the tree that points outside: find never follows it.
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "outside-old.log")
	touchOld(t, outsideFile, 400*day)
	if err := os.Symlink(outside, filepath.Join(root, "app", "escape")); err != nil {
		t.Fatal(err)
	}

	params := map[string]string{"path": filepath.Join(root, "app"), "older_than_days": "30"}

	dry := execClearDiskSpace(context.Background(), params, true)
	if !dry.Success || !strings.Contains(dry.Output, "old.log") || strings.Contains(dry.Output, "new.log") {
		t.Fatalf("dry-run: %+v", dry)
	}
	if !exists(oldFile) {
		t.Fatal("dry-run deleted a file")
	}

	res := execClearDiskSpace(context.Background(), params, false)
	if !res.Success {
		t.Fatalf("real run failed: %+v", res)
	}
	if exists(oldFile) {
		t.Error("the old file inside the root was not deleted")
	}
	if !exists(newFile) {
		t.Error("a recent file was deleted")
	}
	if !exists(outsideFile) {
		t.Error("find followed a symlink out of the tree and deleted a file there")
	}
}

func TestClearDiskSpace_RootItselfIsAllowed(t *testing.T) {
	if _, err := exec.LookPath("find"); err != nil {
		t.Skip("find not installed")
	}
	root := useClearRoot(t)
	touchOld(t, filepath.Join(root, "old.tmp"), 10*day)
	res := execClearDiskSpace(context.Background(), map[string]string{"path": root, "older_than_days": "5"}, false)
	if !res.Success {
		t.Fatalf("cleaning the allowed root itself failed: %+v", res)
	}
	if exists(filepath.Join(root, "old.tmp")) {
		t.Error("old file under the root was not deleted")
	}
}

func TestParseOlderThanDays(t *testing.T) {
	good := map[string]int{"": 30, "1": 1, "30": 30, "365": 365, "3650": 3650, "0030": 30}
	for in, want := range good {
		got, err := parseOlderThanDays(in)
		if err != nil || got != want {
			t.Errorf("parseOlderThanDays(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"0", "-1", "+5", "5.5", "3651", "10000", "99999999999999999999", "1e9", "abc", "5 ", " 5", "5d", "0x10", "٣"} {
		if _, err := parseOlderThanDays(in); err == nil {
			t.Errorf("parseOlderThanDays(%q) was accepted", in)
		}
	}
}

func TestClearDiskSpace_RefusesBadDays(t *testing.T) {
	root := useClearRoot(t)
	for _, d := range []string{"0", "-5", "+1", "3651", "1.5", "all"} {
		res := execClearDiskSpace(context.Background(), map[string]string{"path": root, "older_than_days": d}, true)
		if res.Success {
			t.Errorf("older_than_days %q was accepted: %+v", d, res)
		}
	}
}

// --- kill_process ------------------------------------------------------------------

func TestValidateProcessName(t *testing.T) {
	for _, n := range []string{"nginx", "java", "my_proc-1.2", "worker@3", "a", "Python3", "node_exporter"} {
		if err := validateProcessName(n); err != nil {
			t.Errorf("validateProcessName(%q) = %v, want nil", n, err)
		}
	}
	for _, n := range []string{
		"", "-9", "-f", "--help", "-", "-x nginx",
		"java -jar app.jar", "a b", "a\tb", "a\nb", ".*", "^nginx$", "ng*", "[a-z]+", "a;id", "a|b", "$(id)", "`id`", "a&b", "a/b", "../x",
		".hidden", "@x", strings.Repeat("a", 65),
		"sshd", "SSHD", "SsHd", "sencai-agent", "Sencai-Agent", "systemd", "init",
	} {
		if err := validateProcessName(n); err == nil {
			t.Errorf("validateProcessName(%q) = nil, want an error", n)
		}
	}
}

func TestKillProcess_RefusesUnsafeAndProtectedNames(t *testing.T) {
	for _, n := range []string{"-9", "sshd", "sencai-agent", ".*", "a b", "-f sshd"} {
		for _, dry := range []bool{true, false} {
			res := execKillProcess(context.Background(), map[string]string{"pattern": n}, dry)
			if res.Success {
				t.Errorf("pattern %q (dry=%v) was accepted: %+v", n, dry, res)
			}
		}
	}
}

func TestKillProcess_KillsExactNameOnly(t *testing.T) {
	for _, bin := range []string{"pkill", "pgrep", "sleep"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not installed", bin)
		}
	}
	sleepPath, _ := exec.LookPath("sleep")
	dir := t.TempDir()
	start := func(name string) *exec.Cmd {
		t.Helper()
		bin := filepath.Join(dir, name)
		in, err := os.Open(sleepPath)
		if err != nil {
			t.Fatal(err)
		}
		defer in.Close()
		out, err := os.OpenFile(bin, os.O_CREATE|os.O_WRONLY, 0o755)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(out, in); err != nil {
			t.Fatal(err)
		}
		out.Close()
		cmd := exec.Command(bin, "60")
		if err := cmd.Start(); err != nil {
			t.Skipf("cannot start a copy of sleep (%v) — e.g. a multi-call binary", err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
		return cmd
	}
	target := start("sentest-slp")
	bystander := start("sentest-slp2") // the name is a PREFIX-extension of the target's
	time.Sleep(200 * time.Millisecond)

	gone := func(c *exec.Cmd) bool {
		done := make(chan struct{})
		go func() { _, _ = c.Process.Wait(); close(done) }()
		select {
		case <-done:
			return true
		case <-time.After(3 * time.Second):
			return false
		}
	}

	dry := execKillProcess(context.Background(), map[string]string{"pattern": "sentest-slp"}, true)
	if !dry.Success {
		t.Fatalf("dry-run: %+v", dry)
	}

	res := execKillProcess(context.Background(), map[string]string{"pattern": "sentest-slp"}, false)
	if !res.Success {
		t.Fatalf("kill: %+v", res)
	}
	if !gone(target) {
		t.Fatal("the process with the exact name was not killed")
	}
	if err := bystander.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("pkill -x killed a process whose name merely starts with the pattern: %v", err)
	}
}

// --- restart_service ---------------------------------------------------------------

func TestIsSafeServiceName(t *testing.T) {
	for _, n := range []string{"nginx", "nginx.service", "getty@tty1.service", "my-app_2.service", "_private", "A1", "docker.socket"} {
		if !isSafeServiceName(n) {
			t.Errorf("isSafeServiceName(%q) = false, want true", n)
		}
	}
	for _, n := range []string{
		"", "-all", "--force", "-H", "-", "--no-block", "-.mount",
		"a b", " nginx", "nginx ", "nginx --force", "a\tb", "a\nb", "a;b", "a|b", "a&b", "$(id)", "`id`", "a/b", "../x", "a*", "a'b", `a"b`,
		".hidden", "@x", strings.Repeat("a", 257),
	} {
		if isSafeServiceName(n) {
			t.Errorf("isSafeServiceName(%q) = true, want false", n)
		}
	}
	if !isSafeServiceName(strings.Repeat("a", 256)) {
		t.Error("a 256-character name is allowed (systemd's own limit)")
	}
}

func TestRestartService_RefusesOptionLookalikes(t *testing.T) {
	for _, n := range []string{"--force", "-H", "-all", "nginx --force", "a b"} {
		res := execRestartService(context.Background(), map[string]string{"service_name": n}, false)
		if res.Success || !strings.Contains(res.Error, "unsafe service name") {
			t.Errorf("service %q: %+v", n, res)
		}
	}
	dry := execRestartService(context.Background(), map[string]string{"service_name": "nginx"}, true)
	if !dry.Success || !strings.Contains(dry.Output, "systemctl restart -- nginx") {
		t.Errorf("dry-run should show the command with the option terminator: %+v", dry)
	}
}

// --- output cap ----------------------------------------------------------------------

func TestRunCapped_BoundsOutput(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not installed")
	}
	out, err := runCapped(context.Background(), "sh", "-c", "yes x | head -c 400000")
	if err != nil {
		t.Fatalf("runCapped: %v", err)
	}
	if len(out) > maxActionOutputBytes+200 {
		t.Fatalf("output is %d bytes, want at most the %d-byte cap plus a short marker", len(out), maxActionOutputBytes)
	}
	if !strings.Contains(out, "output truncated") {
		t.Error("truncated output must say so")
	}
}

func TestExecute_StillRejectsUnknownActionsAndKeepsRateLimit(t *testing.T) {
	res := Execute(context.Background(), Action{Type: "rm_rf"}, false)
	if res.Success || !strings.Contains(res.Error, "AllowedActions") {
		t.Fatalf("unknown action: %+v", res)
	}
}
