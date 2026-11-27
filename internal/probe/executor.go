package probe

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"time"

	"github.com/sencai/sencai-agent/internal/trustedbin"
)

// trustedDirs are the only places a probe binary is looked for (SEC-89 N4). /usr/local and /snap/bin carry kubectl and docker on
// many hosts; a file there counts only when root owns it and nobody else can write to it or its directory.
var trustedDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/snap/bin"}

const (
	// maxOutputBytes caps the combined stdout+stderr captured per probe run.
	// There was no such cap anywhere in this repo before custom probes
	// (grepped) — this is a new limit, sized generously for a diagnostic
	// command's output while still bounding memory/WS-frame size.
	maxOutputBytes = 64 * 1024

	// defaultTimeout applies when a probe definition doesn't specify one
	// (or specifies a non-positive value).
	defaultTimeout = 30 * time.Second

	// maxTimeout hard-caps any probe's TimeoutSeconds, regardless of what
	// the definition requests. Deliberately much shorter than "exec"'s
	// 15-minute cap (internal/ws/client.go maxExecTimeout) — a probe is a
	// short, read-only diagnostic check, not an arbitrary long-running job.
	maxTimeout = 5 * time.Minute

	// rateLimitMaxPerHr is the maximum number of executions permitted per
	// probe (keyed by ProbeDefinition.ID) within a rolling one-hour window.
	// Mirrors internal/runbook/executor.go's per-action-type rate limiter,
	// just keyed per probe ID instead.
	rateLimitMaxPerHr = 6
)

var (
	rateMu     sync.Mutex
	rateLimits = make(map[string][]time.Time)
)

// checkRateLimit returns an error if probe id has already run
// rateLimitMaxPerHr times within the trailing hour, and otherwise records
// this attempt. In-memory only — resets on agent restart, same as
// internal/runbook's rate limiter.
func checkRateLimit(id string) error {
	rateMu.Lock()
	defer rateMu.Unlock()

	now := time.Now()
	windowStart := now.Add(-time.Hour)

	kept := rateLimits[id][:0]
	for _, t := range rateLimits[id] {
		if t.After(windowStart) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= rateLimitMaxPerHr {
		rateLimits[id] = kept
		return fmt.Errorf("probe %q: rate limit exceeded (max %d/hour)", id, rateLimitMaxPerHr)
	}
	rateLimits[id] = append(kept, now)
	return nil
}

// cappingWriter is an io.Writer that discards bytes beyond limit while
// still reporting success to the writer (a subprocess whose stdout pipe
// errors out mid-write behaves badly) and records whether truncation
// occurred. Combines stdout+stderr into a single ordered buffer, matching
// Result.Output's contract.
type cappingWriter struct {
	limit     int
	buf       []byte
	truncated bool
}

func (w *cappingWriter) Write(p []byte) (int, error) {
	if len(w.buf) >= w.limit {
		if len(p) > 0 {
			w.truncated = true
		}
		return len(p), nil
	}
	remaining := w.limit - len(w.buf)
	if len(p) > remaining {
		w.buf = append(w.buf, p[:remaining]...)
		w.truncated = true
		return len(p), nil
	}
	w.buf = append(w.buf, p...)
	return len(p), nil
}

// Execute runs a single probe: validates def against the allowlist,
// enforces the per-probe rate limit, then spawns def.Binary with def.Args
// as argv via exec.CommandContext — never through a shell, no shell
// interpolation of any kind. Combined stdout+stderr is captured up to
// maxOutputBytes; Result.Truncated is set if the real output was longer.
//
// Returns a non-nil error only when the probe was refused before ever
// spawning a subprocess (allowlist rejection or rate limit) — in every
// case where a subprocess was actually started, the outcome (including
// "failed to start" / "timed out" / non-zero exit) is reported via Result,
// mirroring how internal/ws's handleExec distinguishes "blocked" from
// "completed"/"failed".
func Execute(ctx context.Context, def ProbeDefinition) (Result, error) {
	if err := ValidateDefinition(def); err != nil {
		return Result{}, err
	}
	if err := checkRateLimit(def.ID); err != nil {
		return Result{}, err
	}

	timeout := time.Duration(def.TimeoutSeconds) * time.Second
	switch {
	case def.TimeoutSeconds <= 0:
		timeout = defaultTimeout
	case timeout > maxTimeout:
		timeout = maxTimeout
	}

	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// #nosec G204 -- def.Binary/def.Args are validated above against the
	// hardcoded AllowedBinaries/AllowedCatPaths allowlist; never shell-
	// interpreted (exec.CommandContext, not "sh -c").
	// SEC-89 N4: the binary is the root-owned file found in the fixed directories, not what the PATH of the agent's own process
	// happens to name first.
	path, lerr := trustedbin.Lookup(def.Binary, trustedDirs)
	if lerr != nil {
		return Result{}, fmt.Errorf("probe: binary %q not found in the fixed directories", def.Binary)
	}
	cmd := exec.CommandContext(execCtx, path, def.Args...)
	cmd.Args[0] = def.Binary
	cw := &cappingWriter{limit: maxOutputBytes}
	cmd.Stdout = cw
	cmd.Stderr = cw

	runErr := cmd.Run()

	result := Result{
		Output:    string(cw.buf),
		Truncated: cw.truncated,
	}

	if runErr != nil {
		// Order matters here: a process killed because the timeout fired
		// still shows up as a *exec.ExitError (it "exited" via signal, just
		// not cleanly) — checking execCtx.Err() first is what actually
		// distinguishes "timed out" from "ran and exited non-zero", not the
		// error type. Checking exec.ExitError first would silently mislabel
		// every timeout as a plain non-zero exit with no explanation.
		var exitErr *exec.ExitError
		switch {
		case errors.Is(execCtx.Err(), context.DeadlineExceeded):
			result.ExitCode = -1
			result.Error = fmt.Sprintf("probe timed out after %s", timeout)
		case errors.As(runErr, &exitErr):
			// Process started and ran to completion, just with a non-zero
			// exit — a normal probe outcome, not an agent-side failure.
			result.ExitCode = exitErr.ExitCode()
		default:
			// Failed to even start (binary not found, permission denied, ...).
			result.ExitCode = -1
			result.Error = runErr.Error()
		}
	}

	return result, nil
}
