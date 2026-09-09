// Package runbook implements the executor for the agent's runbook actions (F2.AGT.07).
//
// Every action must be in the AllowedActions whitelist — rejected actions are not
// executed and the result carries an error message. For dryRun=true, only a
// description of what WOULD have been executed is returned, without actual execution.
//
// Rate limiter: max 5 executions per hour per action type (in-memory, reset on
// process restart).
package runbook

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// AllowedActions is the immutable whitelist of allowed runbook action types.
// Extending the whitelist requires a security review.
var AllowedActions = map[string]bool{
	"restart_service":     true,
	"clear_disk_space":    true,
	"kill_process":        true,
	"run_approved_script": true,
}

// approvedScriptDir is the directory where scripts for run_approved_script must live.
// Scripts outside this directory are not allowed.
const approvedScriptDir = "/etc/sencai-agent/scripts/"

// rateLimitMax is the maximum number of executions of a given action per hour.
const rateLimitMax = 5

// actionTimeout is the maximum run time of a single runbook action (subprocess).
// Prevents a hung subprocess (e.g. systemctl on a unit with a blocking
// ExecStop, find on a stuck network mount, or a run_approved_script
// script that itself hangs) from blocking the goroutine spawned for the
// execute_runbook message forever.
const actionTimeout = 5 * time.Minute

// Action is a single action in a runbook.
type Action struct {
	Type   string            `json:"type"`
	Params map[string]string `json:"params"`
}

// Result is the result of executing a single action.
type Result struct {
	ActionType string `json:"action_type"`
	Success    bool   `json:"success"`
	Output     string `json:"output"`
	Error      string `json:"error,omitempty"`
	DryRun     bool   `json:"dry_run"`
}

// rateLimitEntry tracks the number of executions in the current window.
type rateLimitEntry struct {
	count    int
	windowAt time.Time
}

var (
	rateMu     sync.Mutex
	rateLimits = make(map[string]*rateLimitEntry)
)

// checkRateLimit returns an error if the limit has been exceeded.
func checkRateLimit(actionType string) error {
	rateMu.Lock()
	defer rateMu.Unlock()

	now := time.Now()
	entry, ok := rateLimits[actionType]
	if !ok || now.Sub(entry.windowAt) >= time.Hour {
		rateLimits[actionType] = &rateLimitEntry{count: 1, windowAt: now}
		return nil
	}
	entry.count++
	if entry.count > rateLimitMax {
		remaining := time.Hour - now.Sub(entry.windowAt)
		return fmt.Errorf("rate limit exceeded for action %q: max %d/hour, reset in %s",
			actionType, rateLimitMax, remaining.Round(time.Second))
	}
	return nil
}

// Execute runs a single runbook action. ctx bounds the overall run time
// (e.g. cancellation when the ws session disconnects) and is additionally bound to
// actionTimeout for every spawned subprocess, so a hung subprocess never blocks the
// calling goroutine forever.
// Never panics — all errors are captured in Result.
func Execute(ctx context.Context, action Action, dryRun bool) (res Result) {
	res.ActionType = action.Type
	res.DryRun = dryRun

	defer func() {
		if r := recover(); r != nil {
			res.Success = false
			res.Error = fmt.Sprintf("panic: %v", r)
		}
	}()

	// Whitelist check
	if !AllowedActions[action.Type] {
		res.Success = false
		res.Error = fmt.Sprintf("action type %q is not in AllowedActions whitelist", action.Type)
		return
	}

	// Rate limit check (dry-run doesn't count against the limit)
	if !dryRun {
		if err := checkRateLimit(action.Type); err != nil {
			res.Success = false
			res.Error = err.Error()
			return
		}
	}

	switch action.Type {
	case "restart_service":
		res = execRestartService(ctx, action.Params, dryRun)
	case "clear_disk_space":
		res = execClearDiskSpace(ctx, action.Params, dryRun)
	case "kill_process":
		res = execKillProcess(ctx, action.Params, dryRun)
	case "run_approved_script":
		res = execApprovedScript(ctx, action.Params, dryRun)
	default:
		res.Success = false
		res.Error = fmt.Sprintf("unhandled action type: %q", action.Type)
	}

	res.ActionType = action.Type
	res.DryRun = dryRun
	return
}

// execRestartService runs `systemctl restart <service_name>`.
func execRestartService(ctx context.Context, params map[string]string, dryRun bool) Result {
	svc := strings.TrimSpace(params["service_name"])
	if svc == "" {
		return Result{Success: false, Error: "params.service_name is required"}
	}
	// Only alphanumeric characters, hyphens, and dots are safe in a service name.
	if !isSafeServiceName(svc) {
		return Result{Success: false, Error: fmt.Sprintf("unsafe service name: %q", svc)}
	}

	cmd := fmt.Sprintf("systemctl restart %s", svc)
	if dryRun {
		return Result{Success: true, Output: fmt.Sprintf("[dry-run] would execute: %s", cmd)}
	}

	actionCtx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()

	log.Printf("runbook: restart_service: %s", svc)
	out, err := exec.CommandContext(actionCtx, "systemctl", "restart", svc).CombinedOutput()
	if err != nil {
		return Result{Success: false, Output: string(out), Error: err.Error()}
	}
	return Result{Success: true, Output: string(out)}
}

// execClearDiskSpace runs `find <path> -type f -mtime +<days> -delete`.
func execClearDiskSpace(ctx context.Context, params map[string]string, dryRun bool) Result {
	path := strings.TrimSpace(params["path"])
	if path == "" {
		return Result{Success: false, Error: "params.path is required"}
	}
	days := strings.TrimSpace(params["older_than_days"])
	if days == "" {
		days = "30"
	}
	// Protection: path must start with / and must not contain dots combined with slashes (path traversal)
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "..") {
		return Result{Success: false, Error: fmt.Sprintf("unsafe path: %q", path)}
	}

	args := []string{path, "-type", "f", "-mtime", "+" + days, "-delete"}
	cmd := fmt.Sprintf("find %s", strings.Join(args, " "))

	actionCtx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()

	if dryRun {
		// In dry-run, use find without -delete and return what would have been deleted.
		dryArgs := []string{path, "-type", "f", "-mtime", "+" + days}
		out, err := exec.CommandContext(actionCtx, "find", dryArgs...).CombinedOutput()
		if err != nil {
			return Result{Success: false, Output: string(out), Error: fmt.Sprintf("[dry-run] find failed: %s", err)}
		}
		return Result{Success: true, Output: fmt.Sprintf("[dry-run] would delete:\n%s\ncommand: %s", strings.TrimSpace(string(out)), cmd)}
	}

	log.Printf("runbook: clear_disk_space: path=%s older_than_days=%s", path, days)
	out, err := exec.CommandContext(actionCtx, "find", args...).CombinedOutput()
	if err != nil {
		return Result{Success: false, Output: string(out), Error: err.Error()}
	}
	return Result{Success: true, Output: string(out)}
}

// execKillProcess runs `pkill -f <pattern>`.
func execKillProcess(ctx context.Context, params map[string]string, dryRun bool) Result {
	pattern := strings.TrimSpace(params["pattern"])
	if pattern == "" {
		return Result{Success: false, Error: "params.pattern is required"}
	}

	actionCtx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()

	if dryRun {
		// pgrep in dry-run shows what would have been killed
		out, err := exec.CommandContext(actionCtx, "pgrep", "-f", "-l", pattern).CombinedOutput()
		if err != nil {
			// exit 1 from pgrep = no processes — that's not an error in dry-run
			return Result{Success: true, Output: fmt.Sprintf("[dry-run] no matching processes for %q: %s", pattern, strings.TrimSpace(string(out)))}
		}
		return Result{Success: true, Output: fmt.Sprintf("[dry-run] would kill processes matching %q:\n%s", pattern, strings.TrimSpace(string(out)))}
	}

	log.Printf("runbook: kill_process: pattern=%q", pattern)
	out, err := exec.CommandContext(actionCtx, "pkill", "-f", pattern).CombinedOutput()
	if err != nil {
		// pkill exit 1 = no processes found (not a startup error)
		exitErr, ok := err.(*exec.ExitError)
		if ok && exitErr.ExitCode() == 1 {
			return Result{Success: true, Output: fmt.Sprintf("no processes matching %q found", pattern)}
		}
		return Result{Success: false, Output: string(out), Error: err.Error()}
	}
	return Result{Success: true, Output: string(out)}
}

// execApprovedScript runs a script from /etc/sencai-agent/scripts/.
// The script must exist as an absolute path within approvedScriptDir.
func execApprovedScript(ctx context.Context, params map[string]string, dryRun bool) Result {
	script := strings.TrimSpace(params["script"])
	if script == "" {
		return Result{Success: false, Error: "params.script is required"}
	}
	// The script must be an absolute path within approvedScriptDir.
	if !strings.HasPrefix(script, approvedScriptDir) {
		return Result{
			Success: false,
			Error:   fmt.Sprintf("script %q is not in approved directory %s", script, approvedScriptDir),
		}
	}
	// Protection against path traversal.
	if strings.Contains(script, "..") {
		return Result{Success: false, Error: fmt.Sprintf("unsafe script path: %q", script)}
	}

	if dryRun {
		return Result{Success: true, Output: fmt.Sprintf("[dry-run] would execute: %s", script)}
	}

	actionCtx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()

	log.Printf("runbook: run_approved_script: %s", script)
	out, err := exec.CommandContext(actionCtx, script).CombinedOutput()
	if err != nil {
		return Result{Success: false, Output: string(out), Error: err.Error()}
	}
	return Result{Success: true, Output: string(out)}
}

// isSafeServiceName returns true if the service name contains only safe characters.
// Allowed: [a-zA-Z0-9._@-] (per systemd naming convention).
func isSafeServiceName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' || r == '@' {
			continue
		}
		return false
	}
	return true
}
