package update_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/sencai/sencai-agent/internal/update"
)

func TestAtomicReplace_BackupKeepsExecutableBit(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "sencai-agent")
	newPath := filepath.Join(dir, "sencai-agent.new")
	writeExecutable(t, execPath, fakeBinaryScript("0.1.0"))
	writeExecutable(t, newPath, fakeBinaryScript("0.2.0"))

	// A restrictive umask is what made the old os.Create-based backup 0644 (or
	// worse); the backup must come out 0755 regardless.
	if err := update.AtomicReplace(execPath, newPath); err != nil {
		t.Fatalf("AtomicReplace: %v", err)
	}
	st, err := os.Stat(execPath + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o755 {
		t.Fatalf(".bak mode = %v, want 0755", st.Mode().Perm())
	}
}

func TestRollback_RestoresExecutableBitEvenFromAnOldNonExecutableBackup(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "sencai-agent")
	writeExecutable(t, execPath, fakeBinaryScript("0.2.0"))
	// A .bak left by an older agent release: contents right, mode 0644.
	if err := os.WriteFile(execPath+".bak", fakeBinaryScript("0.1.0"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := update.Rollback(execPath); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	st, err := os.Stat(execPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm()&0o111 == 0 {
		t.Fatalf("rolled-back binary mode = %v, want executable — systemd could not start it", st.Mode().Perm())
	}
	got, _ := os.ReadFile(execPath)
	if string(got) != string(fakeBinaryScript("0.1.0")) {
		t.Fatal("rollback did not restore the previous content")
	}
}

func TestRollback_AfterFailedHealthcheckLeavesAnExecutableBinary(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "sencai-agent")
	writeExecutable(t, execPath, fakeBinaryScript("0.1.0"))
	withFakeExecPath(t, execPath)

	counterFile := filepath.Join(t.TempDir(), "invocation-count")
	srv := releaseServer(t, "v0.2.0", runtime.GOARCH, flappingBinaryScript(counterFile, "v0.2.0"), false)
	orig := update.DownloadBaseURL
	update.DownloadBaseURL = srv.URL
	t.Cleanup(func() { update.DownloadBaseURL = orig })

	u := update.New("0.1.0", "agent-1")
	if _, _, err := u.CheckAndApply(context.Background(), "v0.2.0", 100); err == nil {
		t.Fatal("expected the post-replace healthcheck to fail")
	}
	st, err := os.Stat(execPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm()&0o111 == 0 {
		t.Fatalf("after rollback the agent binary mode is %v — not executable", st.Mode().Perm())
	}
}

func TestAtomicReplace_FailedRenameLeavesTheRunningBinaryAlone(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "sencai-agent")
	writeExecutable(t, execPath, fakeBinaryScript("0.1.0"))
	// The "new binary" does not exist, so chmod fails first; use a directory as
	// the source to make the rename fail after the backup was written.
	newPath := filepath.Join(dir, "newdir")
	if err := os.Mkdir(newPath, 0o755); err != nil {
		t.Fatal(err)
	}
	subfile := filepath.Join(newPath, "x")
	_ = subfile
	// Renaming a directory over a regular file fails (ENOTDIR).
	if err := update.AtomicReplace(execPath, newPath); err == nil {
		t.Fatal("expected AtomicReplace to fail")
	}
	got, err := os.ReadFile(execPath)
	if err != nil || string(got) != string(fakeBinaryScript("0.1.0")) {
		t.Fatalf("the running binary was disturbed by a failed replace: %q %v", got, err)
	}
	st, _ := os.Stat(execPath)
	if st.Mode().Perm()&0o111 == 0 {
		t.Fatal("the running binary lost its executable bit")
	}
	if _, err := os.Stat(execPath + ".bak"); !os.IsNotExist(err) {
		t.Fatal("a stale .bak remains after a failed replace")
	}
}
