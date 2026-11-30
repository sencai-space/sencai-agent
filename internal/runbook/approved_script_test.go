package runbook

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// VULN-72: run_approved_script follows symlinks and checks owner and permissions of what really runs.
// A test cannot chown to root, so "root" is the user running the test (scriptOwnerOK replaced); everything else is the real code.

func withScriptDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(real, 0o700); err != nil {
		t.Fatal(err)
	}
	savedDir, savedOwner := scriptDirPath, scriptOwnerOK
	scriptDirPath = real
	me := uint32(os.Getuid())
	scriptOwnerOK = func(fi os.FileInfo) bool {
		st, ok := fi.Sys().(*syscall.Stat_t)
		return ok && (st.Uid == 0 || st.Uid == me)
	}
	t.Cleanup(func() { scriptDirPath, scriptOwnerOK = savedDir, savedOwner })
	return real
}

func writeScript(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho ran-ok\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func runApproved(t *testing.T, script string, dry bool) Result {
	t.Helper()
	return execApprovedScript(context.Background(), map[string]string{"script": script}, dry)
}

func TestApprovedScriptRunsAnOrdinaryRootOwnedScript(t *testing.T) {
	dir := withScriptDir(t)
	p := filepath.Join(dir, "ok.sh")
	writeScript(t, p, 0o700)
	r := runApproved(t, p, false)
	if !r.Success || !strings.Contains(r.Output, "ran-ok") {
		t.Fatalf("expected the script to run, got %+v", r)
	}
}

func TestApprovedScriptSymlinkLeavingTheDirectoryIsRefused(t *testing.T) {
	dir := withScriptDir(t)
	outside := t.TempDir()
	target := filepath.Join(outside, "evil.sh")
	writeScript(t, target, 0o700)
	link := filepath.Join(dir, "link.sh")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, dry := range []bool{false, true} {
		r := runApproved(t, link, dry)
		if r.Success || !strings.Contains(r.Error, "script_path_not_allowed") {
			t.Fatalf("dry=%v: a symlink to a file outside the directory must be refused, got %+v", dry, r)
		}
		if strings.Contains(r.Output, "ran-ok") {
			t.Fatal("the outside script ran")
		}
	}
}

func TestApprovedScriptSymlinkedSubdirectoryLeavingTheDirectoryIsRefused(t *testing.T) {
	dir := withScriptDir(t)
	outside := t.TempDir()
	writeScript(t, filepath.Join(outside, "evil.sh"), 0o700)
	if err := os.Symlink(outside, filepath.Join(dir, "sub")); err != nil {
		t.Fatal(err)
	}
	r := runApproved(t, filepath.Join(dir, "sub", "evil.sh"), false)
	if r.Success || !strings.Contains(r.Error, "script_path_not_allowed") {
		t.Fatalf("got %+v", r)
	}
}

func TestApprovedScriptSymlinkInsideTheDirectoryIsFollowedAndStillChecked(t *testing.T) {
	dir := withScriptDir(t)
	real := filepath.Join(dir, "real.sh")
	writeScript(t, real, 0o700)
	if err := os.Symlink(real, filepath.Join(dir, "alias.sh")); err != nil {
		t.Fatal(err)
	}
	if r := runApproved(t, filepath.Join(dir, "alias.sh"), false); !r.Success {
		t.Fatalf("an alias inside the directory is fine: %+v", r)
	}
	// ... but the file it points to is judged by its own mode
	if err := os.Chmod(real, 0o770); err != nil {
		t.Fatal(err)
	}
	if r := runApproved(t, filepath.Join(dir, "alias.sh"), false); r.Success || !strings.Contains(r.Error, "script_writable_by_others") {
		t.Fatalf("got %+v", r)
	}
}

func TestApprovedScriptWritableByGroupOrOthersIsRefused(t *testing.T) {
	dir := withScriptDir(t)
	for _, mode := range []os.FileMode{0o770, 0o707, 0o777, 0o720, 0o702} {
		p := filepath.Join(dir, "w.sh")
		_ = os.Remove(p)
		writeScript(t, p, mode)
		r := runApproved(t, p, false)
		if r.Success || !strings.Contains(r.Error, "script_writable_by_others") {
			t.Fatalf("mode %o must be refused, got %+v", mode, r)
		}
	}
	// group/world READABLE and executable is fine
	p := filepath.Join(dir, "r.sh")
	writeScript(t, p, 0o755)
	if r := runApproved(t, p, false); !r.Success {
		t.Fatalf("0755 is fine: %+v", r)
	}
}

func TestApprovedScriptNotOwnedByRootIsRefused(t *testing.T) {
	dir := withScriptDir(t)
	p := filepath.Join(dir, "o.sh")
	writeScript(t, p, 0o700)
	scriptOwnerOK = func(fi os.FileInfo) bool { return fi.IsDir() } // directories pass, the file's owner is "somebody else"
	if r := runApproved(t, p, false); r.Success || !strings.Contains(r.Error, "script_not_owned_by_root") {
		t.Fatalf("got %+v", r)
	}
}

func TestApprovedScriptInAWorldWritableDirectoryIsRefused(t *testing.T) {
	dir := withScriptDir(t)
	p := filepath.Join(dir, "d.sh")
	writeScript(t, p, 0o700)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if r := runApproved(t, p, false); r.Success || !strings.Contains(r.Error, "script_dir_not_root_only") {
		t.Fatalf("got %+v", r)
	}
}

func TestApprovedScriptWithASecondNameAndNonRegularAndNonExecutableAreRefused(t *testing.T) {
	dir := withScriptDir(t)
	p := filepath.Join(dir, "h.sh")
	writeScript(t, p, 0o700)
	if err := os.Link(p, filepath.Join(dir, "h2.sh")); err != nil {
		t.Fatal(err)
	}
	if r := runApproved(t, p, false); r.Success || !strings.Contains(r.Error, "script_hard_linked") {
		t.Fatalf("hard link: %+v", r)
	}
	n := filepath.Join(dir, "n.sh")
	writeScript(t, n, 0o600)
	if r := runApproved(t, n, false); r.Success || !strings.Contains(r.Error, "script_not_executable") {
		t.Fatalf("not executable: %+v", r)
	}
	sub := filepath.Join(dir, "adir")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if r := runApproved(t, sub, false); r.Success {
		t.Fatalf("a directory must not run: %+v", r)
	}
}

func TestApprovedScriptNameChecksStillHold(t *testing.T) {
	dir := withScriptDir(t)
	for _, name := range []string{"/etc/passwd", dir + "/../x.sh", dir + "/./x.sh", dir + "//x.sh", dir + "x.sh"} {
		if r := runApproved(t, name, false); r.Success {
			t.Fatalf("%q must be refused", name)
		}
	}
	if r := runApproved(t, filepath.Join(dir, "missing.sh"), false); r.Success || !strings.Contains(r.Error, "script_missing") {
		t.Fatalf("a missing script says so: %+v", r)
	}
}
