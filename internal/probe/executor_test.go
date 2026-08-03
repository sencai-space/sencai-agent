package probe

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestExecute_RunsAllowedBinary(t *testing.T) {
	def := ProbeDefinition{ID: t.Name(), Binary: "cat", Args: []string{"/etc/os-release"}, TimeoutSeconds: 5}

	result, err := Execute(context.Background(), def)
	if err != nil {
		t.Fatalf("Execute() error = %v, want nil", err)
	}
	if result.ExitCode != 0 {
		t.Errorf("ExitCode = %d, want 0 (stderr/output: %q)", result.ExitCode, result.Output)
	}
	if result.Error != "" {
		t.Errorf("Error = %q, want empty", result.Error)
	}
	if result.Output == "" {
		t.Error("Output = \"\", want the contents of /etc/os-release")
	}
	if result.Truncated {
		t.Error("Truncated = true, want false for a small file")
	}
}

// TestExecute_NeverSpawnsDisallowedBinary asserts a Binary outside
// AllowedBinaries is refused before exec.CommandContext is ever invoked.
// "false" is used deliberately: if it were ever (incorrectly) executed, it
// exits 1 — so a zero-value Result together with a non-nil error is only
// possible if the subprocess never ran at all.
func TestExecute_NeverSpawnsDisallowedBinary(t *testing.T) {
	def := ProbeDefinition{ID: t.Name(), Binary: "false"}

	result, err := Execute(context.Background(), def)
	if err == nil {
		t.Fatal("Execute() error = nil, want a validation error")
	}
	if !strings.Contains(err.Error(), "allowlist") {
		t.Errorf("error = %q, want it to mention the allowlist", err.Error())
	}
	if result != (Result{}) {
		t.Errorf("Result = %+v, want zero value (proves the process never ran)", result)
	}
}

func TestExecute_RejectsCatPathOutsideAllowlist(t *testing.T) {
	def := ProbeDefinition{ID: t.Name(), Binary: "cat", Args: []string{"/etc/shadow"}}

	result, err := Execute(context.Background(), def)
	if err == nil {
		t.Fatal("Execute() error = nil, want a validation error")
	}
	if result != (Result{}) {
		t.Errorf("Result = %+v, want zero value (proves cat never ran)", result)
	}
}

// TestExecute_RateLimitsPerProbeID exercises AC4 from the Modul B plan: the
// 7th execution of the same probe ID within an hour must be rejected.
func TestExecute_RateLimitsPerProbeID(t *testing.T) {
	id := t.Name()
	def := ProbeDefinition{ID: id, Binary: "cat", Args: []string{"/etc/os-release"}, TimeoutSeconds: 5}

	for i := 1; i <= rateLimitMaxPerHr; i++ {
		if _, err := Execute(context.Background(), def); err != nil {
			t.Fatalf("run %d: Execute() error = %v, want nil (within rate limit)", i, err)
		}
	}

	_, err := Execute(context.Background(), def)
	if err == nil {
		t.Fatalf("run %d: Execute() error = nil, want rate limit error", rateLimitMaxPerHr+1)
	}
	if !strings.Contains(err.Error(), "rate limit") {
		t.Errorf("error = %q, want it to mention the rate limit", err.Error())
	}
}

// TestExecute_TruncatesOutputExceedingCap exercises AC3: output beyond
// maxOutputBytes is truncated to exactly that length, never more.
//
// The hardcoded AllowedCatPaths only lists /etc/os-release in production —
// this test temporarily adds its own large temp file to the map (a package
// var, restored via t.Cleanup) purely to drive Execute's real, unmodified
// code path without needing a production allowlist change.
func TestExecute_TruncatesOutputExceedingCap(t *testing.T) {
	bigFile := filepath.Join(t.TempDir(), "big.txt")
	data := strings.Repeat("x", maxOutputBytes+10_000)
	if err := os.WriteFile(bigFile, []byte(data), 0o600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}

	AllowedCatPaths[bigFile] = true
	t.Cleanup(func() { delete(AllowedCatPaths, bigFile) })

	def := ProbeDefinition{ID: t.Name(), Binary: "cat", Args: []string{bigFile}, TimeoutSeconds: 10}
	result, err := Execute(context.Background(), def)
	if err != nil {
		t.Fatalf("Execute() error = %v, want nil", err)
	}
	if !result.Truncated {
		t.Error("Truncated = false, want true")
	}
	if len(result.Output) != maxOutputBytes {
		t.Errorf("len(Output) = %d, want exactly %d", len(result.Output), maxOutputBytes)
	}
}

// TestExecute_TimesOut exercises the timeout path against a real subprocess
// that blocks forever (cat reading from a FIFO nobody writes to), rather
// than asserting on a mocked/theoretical case.
func TestExecute_TimesOut(t *testing.T) {
	fifoPath := filepath.Join(t.TempDir(), "block.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	AllowedCatPaths[fifoPath] = true
	t.Cleanup(func() { delete(AllowedCatPaths, fifoPath) })

	def := ProbeDefinition{ID: t.Name(), Binary: "cat", Args: []string{fifoPath}, TimeoutSeconds: 1}

	start := time.Now()
	result, err := Execute(context.Background(), def)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("Execute() error = %v, want nil (timeout is reported via Result, not error)", err)
	}
	if result.ExitCode != -1 {
		t.Errorf("ExitCode = %d, want -1", result.ExitCode)
	}
	if !strings.Contains(result.Error, "timed out") {
		t.Errorf("Error = %q, want it to mention timing out", result.Error)
	}
	if elapsed > 5*time.Second {
		t.Errorf("Execute() took %s, want it bounded close to the 1s TimeoutSeconds", elapsed)
	}
}

func TestExecute_TimeoutIsCappedAtMaxTimeout(t *testing.T) {
	def := ProbeDefinition{ID: t.Name(), Binary: "cat", Args: []string{"/etc/os-release"}, TimeoutSeconds: 999999}
	// Just exercises that a huge requested timeout doesn't panic/misbehave;
	// the command completes near-instantly regardless, so this mostly
	// documents the intended clamping behavior (see maxTimeout).
	if _, err := Execute(context.Background(), def); err != nil {
		t.Fatalf("Execute() error = %v, want nil", err)
	}
}
