package trustedbin

import (
	"os"
	"path/filepath"
	"testing"
)

func mk(t *testing.T, dir, name string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

// The test process stands in for root: ownership is judged by a function, the rest is the real file system.
func anyOwner(os.FileInfo) bool { return true }
func noOwner(os.FileInfo) bool  { return false }

func TestAFileInAFixedDirectoryIsFoundAndTheFirstDirectoryWins(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	pa := mk(t, a, "docker", 0o755)
	mk(t, b, "docker", 0o755)
	got, err := lookup("docker", []string{a, b}, anyOwner)
	if err != nil || got != pa {
		t.Fatalf("lookup = %q, %v, want %q", got, err, pa)
	}
}

func TestWhatRootDoesNotOwnOrOthersCanWriteIsNotAccepted(t *testing.T) {
	d := t.TempDir()
	mk(t, d, "writable", 0o777) // group and others may write: refused
	mk(t, d, "groupw", 0o775)
	mk(t, d, "plain", 0o644) // not executable
	mk(t, d, "ok", 0o755)
	for _, n := range []string{"writable", "groupw", "plain"} {
		if _, err := lookup(n, []string{d}, anyOwner); err == nil {
			t.Fatalf("%s was accepted", n)
		}
	}
	if _, err := lookup("ok", []string{d}, noOwner); err == nil {
		t.Fatal("a file root does not own was accepted")
	}
	if _, err := lookup("ok", []string{d}, anyOwner); err != nil {
		t.Fatalf("the plain good file: %v", err)
	}
	// a directory others can write is refused although the file is fine
	w := t.TempDir()
	mk(t, w, "docker", 0o755)
	if err := os.Chmod(w, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := lookup("docker", []string{w}, anyOwner); err == nil {
		t.Fatal("a world-writable directory was trusted")
	}
}

func TestASymlinkIsFollowedAndTheTargetIsJudged(t *testing.T) {
	good, bad, links := t.TempDir(), t.TempDir(), t.TempDir()
	real := mk(t, good, "cli", 0o755)
	if err := os.Symlink(real, filepath.Join(links, "docker")); err != nil {
		t.Fatal(err)
	}
	got, err := lookup("docker", []string{links}, anyOwner)
	if err != nil || got != real {
		t.Fatalf("symlink to a good file: %q, %v", got, err)
	}
	evil := mk(t, bad, "cli", 0o777)
	if err := os.Symlink(evil, filepath.Join(links, "kubectl")); err != nil {
		t.Fatal(err)
	}
	if _, err := lookup("kubectl", []string{links}, anyOwner); err == nil {
		t.Fatal("a symlink to a writable file was accepted")
	}
}

func TestOnlyABareNameIsLookedUp(t *testing.T) {
	d := t.TempDir()
	mk(t, d, "docker", 0o755)
	for _, n := range []string{"", ".", "..", "../docker", "/bin/sh", "a/b"} {
		if _, err := lookup(n, []string{d}, anyOwner); err == nil {
			t.Fatalf("%q was looked up", n)
		}
	}
	if _, err := lookup("docker", []string{"relative/dir"}, anyOwner); err == nil {
		t.Fatal("a relative directory was searched")
	}
}
