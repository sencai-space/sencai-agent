package quarantine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeFakeIptables writes a tiny shell script standing in for the real
// `iptables` binary and points iptablesBin at it for the duration of the
// test. Restores the original value on cleanup.
func writeFakeIptables(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "fake-iptables")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake iptables script: %v", err)
	}
	orig := iptablesBin
	iptablesBin = path
	t.Cleanup(func() { iptablesBin = orig })
}

func setGOOS(t *testing.T, value string) {
	t.Helper()
	orig := goos
	goos = value
	t.Cleanup(func() { goos = orig })
}

const scriptHeader = "#!/bin/sh\n"

func TestSetQuarantine_NonLinux(t *testing.T) {
	setGOOS(t, "windows")
	err := SetQuarantine("agent-1")
	if err == nil {
		t.Fatal("expected error on non-Linux platform")
	}
	if !strings.Contains(err.Error(), "Linux") || !strings.Contains(err.Error(), "windows") {
		t.Errorf("error %q does not explain the platform mismatch", err.Error())
	}
}

func TestReleaseQuarantine_NonLinux(t *testing.T) {
	setGOOS(t, "darwin")
	err := ReleaseQuarantine("agent-1")
	if err == nil {
		t.Fatal("expected error on non-Linux platform")
	}
	if !strings.Contains(err.Error(), "Linux") {
		t.Errorf("error %q does not mention Linux", err.Error())
	}
}

func TestSetQuarantine_EmptyAgentID(t *testing.T) {
	setGOOS(t, "linux")
	if err := SetQuarantine(""); err == nil {
		t.Fatal("expected error for empty agentID")
	}
}

func TestReleaseQuarantine_EmptyAgentID(t *testing.T) {
	setGOOS(t, "linux")
	if err := ReleaseQuarantine(""); err == nil {
		t.Fatal("expected error for empty agentID")
	}
}

func TestSetQuarantine_InsertsRuleWhenAbsent(t *testing.T) {
	setGOOS(t, "linux")
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S) echo '-P OUTPUT ACCEPT'; exit 0 ;;
  -I) exit 0 ;;
esac
exit 1
`)
	if err := SetQuarantine("agent-42"); err != nil {
		t.Fatalf("SetQuarantine: unexpected error: %v", err)
	}
}

func TestSetQuarantine_IdempotentWhenAlreadyPresent(t *testing.T) {
	setGOOS(t, "linux")
	// -I is made to fail loudly if invoked at all, proving SetQuarantine
	// took the idempotent no-op path instead of trying to insert again.
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S) echo '-A OUTPUT -m comment --comment "sencai-quarantine-agent-42" -j DROP'; exit 0 ;;
  -I) echo "should not be called" >&2; exit 9 ;;
esac
exit 1
`)
	if err := SetQuarantine("agent-42"); err != nil {
		t.Fatalf("SetQuarantine: expected idempotent no-op, got error: %v", err)
	}
}

func TestReleaseQuarantine_RemovesRuleWhenPresent(t *testing.T) {
	setGOOS(t, "linux")
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S) echo '-A OUTPUT -m comment --comment "sencai-quarantine-agent-7" -j DROP'; exit 0 ;;
  -D) exit 0 ;;
esac
exit 1
`)
	if err := ReleaseQuarantine("agent-7"); err != nil {
		t.Fatalf("ReleaseQuarantine: unexpected error: %v", err)
	}
}

// TestReleaseQuarantine_IdempotentWhenAbsent is the key idempotency
// requirement: releasing an agent that was never (or is no longer)
// quarantined must succeed, not error — and must not even attempt -D.
func TestReleaseQuarantine_IdempotentWhenAbsent(t *testing.T) {
	setGOOS(t, "linux")
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S) echo '-P OUTPUT ACCEPT'; exit 0 ;;
  -D) echo "should not be called" >&2; exit 9 ;;
esac
exit 1
`)
	if err := ReleaseQuarantine("agent-7"); err != nil {
		t.Fatalf("ReleaseQuarantine: expected idempotent no-op, got error: %v", err)
	}
}

func TestReleaseQuarantine_DoubleReleaseIsIdempotent(t *testing.T) {
	setGOOS(t, "linux")
	// A stateful fake: first -S reports the rule present, -D removes it,
	// second -S reports it gone. Simulated via a state file since each
	// invocation is a fresh process.
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state")
	if err := os.WriteFile(stateFile, []byte("present"), 0o644); err != nil {
		t.Fatalf("write state file: %v", err)
	}
	writeFakeIptables(t, scriptHeader+`
STATE_FILE="`+stateFile+`"
case "$1" in
  -S)
    if [ -f "$STATE_FILE" ]; then
      echo '-A OUTPUT -m comment --comment "sencai-quarantine-agent-9" -j DROP'
    else
      echo '-P OUTPUT ACCEPT'
    fi
    exit 0 ;;
  -D)
    rm -f "$STATE_FILE"
    exit 0 ;;
esac
exit 1
`)
	if err := ReleaseQuarantine("agent-9"); err != nil {
		t.Fatalf("first ReleaseQuarantine: unexpected error: %v", err)
	}
	if _, err := os.Stat(stateFile); !os.IsNotExist(err) {
		t.Fatalf("expected state file removed after first release")
	}
	// Second release: rule is now absent — must still succeed (idempotent).
	if err := ReleaseQuarantine("agent-9"); err != nil {
		t.Fatalf("second ReleaseQuarantine: expected idempotent success, got error: %v", err)
	}
}

func TestSetQuarantine_IptablesNotFound(t *testing.T) {
	setGOOS(t, "linux")
	orig := iptablesBin
	iptablesBin = filepath.Join(t.TempDir(), "does-not-exist-iptables")
	t.Cleanup(func() { iptablesBin = orig })

	err := SetQuarantine("agent-1")
	if err == nil {
		t.Fatal("expected error when iptables binary is missing")
	}
}

func TestSetQuarantine_PermissionDeniedIsReportedNotSwallowed(t *testing.T) {
	setGOOS(t, "linux")
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S) echo "iptables: Permission denied (you must be root)" >&2; exit 4 ;;
esac
exit 1
`)
	err := SetQuarantine("agent-1")
	if err == nil {
		t.Fatal("expected error to be surfaced, not silently treated as success")
	}
	if !strings.Contains(err.Error(), "Permission denied") {
		t.Errorf("error %q does not surface the underlying permission failure", err.Error())
	}
}

func TestReleaseQuarantine_PermissionDeniedIsReportedNotSwallowed(t *testing.T) {
	setGOOS(t, "linux")
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S) echo "iptables: Permission denied (you must be root)" >&2; exit 4 ;;
esac
exit 1
`)
	err := ReleaseQuarantine("agent-1")
	if err == nil {
		t.Fatal("expected error to be surfaced, not silently treated as idempotent success")
	}
	if !strings.Contains(err.Error(), "Permission denied") {
		t.Errorf("error %q does not surface the underlying permission failure", err.Error())
	}
}

func TestSetQuarantine_InsertFailureIsReported(t *testing.T) {
	setGOOS(t, "linux")
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S) echo '-P OUTPUT ACCEPT'; exit 0 ;;
  -I) echo "iptables: some insert failure" >&2; exit 1 ;;
esac
exit 1
`)
	err := SetQuarantine("agent-1")
	if err == nil {
		t.Fatal("expected insert failure to be surfaced")
	}
	if !strings.Contains(err.Error(), "INSERT failed") {
		t.Errorf("error %q does not describe an insert failure", err.Error())
	}
}

func TestReleaseQuarantine_DeleteFailureIsReported(t *testing.T) {
	setGOOS(t, "linux")
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S) echo '-A OUTPUT -m comment --comment "sencai-quarantine-agent-1" -j DROP'; exit 0 ;;
  -D) echo "iptables: some delete failure" >&2; exit 1 ;;
esac
exit 1
`)
	err := ReleaseQuarantine("agent-1")
	if err == nil {
		t.Fatal("expected delete failure to be surfaced")
	}
	if !strings.Contains(err.Error(), "DELETE failed") {
		t.Errorf("error %q does not describe a delete failure", err.Error())
	}
}
