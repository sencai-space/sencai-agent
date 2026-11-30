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
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sencai/sencai-agent/internal/outcap"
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

// maxActionOutputBytes bounds the output kept per action. A runbook result is
// one WebSocket frame holding every action's output; agent-gateway drops the
// connection of an agent that sends a frame over its read limit (4 MiB by
// default), so an action printing megabytes (a dry-run `find` over a big tree)
// must not be able to do that. 64 KiB per action leaves room for dozens of
// actions in one runbook.
const maxActionOutputBytes = 64 << 10

// runCapped runs name with args and returns the combined stdout+stderr,
// truncated at maxActionOutputBytes.
func runCapped(ctx context.Context, name string, args ...string) (string, error) {
	out := &outcap.Buffer{Limit: maxActionOutputBytes}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = out
	cmd.Stderr = out
	err := cmd.Run()
	return out.String(), err
}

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
	// A unit name is a plain token: it must not be mistakable for a systemctl
	// option (no leading "-"), carry whitespace or exceed systemd's name limit.
	if !isSafeServiceName(svc) {
		return Result{Success: false, Error: fmt.Sprintf("unsafe service name: %q", svc)}
	}

	cmd := fmt.Sprintf("systemctl restart -- %s", svc)
	if dryRun {
		return Result{Success: true, Output: fmt.Sprintf("[dry-run] would execute: %s", cmd)}
	}

	actionCtx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()

	log.Printf("runbook: restart_service: %s", svc)
	// "--" ends option parsing: even a name that slipped past isSafeServiceName
	// could not be read as a flag.
	out, err := runCapped(actionCtx, "systemctl", "restart", "--", svc)
	if err != nil {
		return Result{Success: false, Output: out, Error: err.Error()}
	}
	return Result{Success: true, Output: out}
}

// clearDiskRoots are the only places clear_disk_space may delete from: scratch
// and log/cache areas that are expected to be pruned by age. Anything else —
// "/", /etc, /usr, /boot, /home, /root, application data — is refused, however
// the path is spelled or whatever symlink leads to it. var, not const, so
// tests can point it at a temp dir.
var clearDiskRoots = []string{"/tmp", "/var/tmp", "/var/log", "/var/cache"}

const (
	minOlderThanDays     = 1
	maxOlderThanDays     = 3650 // ten years; "delete everything" is not a clean-up
	defaultOlderThanDays = 30
)

var olderThanDaysRe = regexp.MustCompile(`^[0-9]{1,4}$`)

// resolveClearPath validates params.path for clear_disk_space and returns the
// fully resolved (symlink-free) directory find should walk. The check is made on
// the RESOLVED path: /tmp/link -> /etc must not pass because it starts with /tmp.
func resolveClearPath(raw string) (string, error) {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("path must be an absolute path")
	}
	for _, el := range strings.Split(raw, "/") {
		if el == ".." {
			return "", fmt.Errorf("path must not contain \"..\"")
		}
	}
	resolved, err := filepath.EvalSymlinks(filepath.Clean(raw))
	if err != nil {
		return "", fmt.Errorf("cannot resolve path: %v", err)
	}
	for _, root := range clearDiskRoots {
		realRoot, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue // this root does not exist on this host
		}
		if resolved == realRoot || strings.HasPrefix(resolved, realRoot+string(filepath.Separator)) {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("path resolves to %q, which is outside the directories clear_disk_space may clean (%s)", resolved, strings.Join(clearDiskRoots, ", "))
}

// parseOlderThanDays validates params.older_than_days: a whole number of days
// in [1, 3650]; empty means 30. Not "+5", " 5", "5.5", "-1", "0" or "1e9".
func parseOlderThanDays(raw string) (int, error) {
	if raw == "" {
		return defaultOlderThanDays, nil
	}
	if !olderThanDaysRe.MatchString(raw) {
		return 0, fmt.Errorf("older_than_days must be a whole number of days")
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < minOlderThanDays || n > maxOlderThanDays {
		return 0, fmt.Errorf("older_than_days must be between %d and %d", minOlderThanDays, maxOlderThanDays)
	}
	return n, nil
}

// execClearDiskSpace runs `find <path> -xdev -type f -mtime +<days> -delete`
// under a fixed set of roots (see clearDiskRoots).
//
// -xdev keeps find on the filesystem it started on, so a mount point under
// /var/log (a network share, a bind mount) is never descended into. find
// itself does not follow symlinks (default -P) and -type f only matches
// regular files, so a symlink planted inside the tree is not a way out. What
// remains is a race on a component of the path itself in a directory writable
// by other users (/tmp/<dir> replaced by a symlink between the check and the
// find); pointing the action at a root-owned directory (/var/log/<app>,
// /var/cache/<app>) closes that.
func execClearDiskSpace(ctx context.Context, params map[string]string, dryRun bool) Result {
	rawPath := strings.TrimSpace(params["path"])
	if rawPath == "" {
		return Result{Success: false, Error: "params.path is required"}
	}
	days, err := parseOlderThanDays(strings.TrimSpace(params["older_than_days"]))
	if err != nil {
		return Result{Success: false, Error: err.Error()}
	}
	path, err := resolveClearPath(rawPath)
	if err != nil {
		return Result{Success: false, Error: fmt.Sprintf("unsafe path %q: %v", rawPath, err)}
	}

	mtime := "+" + strconv.Itoa(days)
	args := []string{path, "-xdev", "-type", "f", "-mtime", mtime, "-delete"}
	cmd := fmt.Sprintf("find %s", strings.Join(args, " "))

	actionCtx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()

	if dryRun {
		// In dry-run, use find without -delete and return what would have been deleted.
		dryArgs := []string{path, "-xdev", "-type", "f", "-mtime", mtime}
		out, err := runCapped(actionCtx, "find", dryArgs...)
		if err != nil {
			return Result{Success: false, Output: out, Error: fmt.Sprintf("[dry-run] find failed: %s", err)}
		}
		return Result{Success: true, Output: fmt.Sprintf("[dry-run] would delete:\n%s\ncommand: %s", strings.TrimSpace(out), cmd)}
	}

	log.Printf("runbook: clear_disk_space: path=%s older_than_days=%d", path, days)
	out, err := runCapped(actionCtx, "find", args...)
	if err != nil {
		return Result{Success: false, Output: out, Error: err.Error()}
	}
	return Result{Success: true, Output: out}
}

// processNameRe is the shape of a process name kill_process accepts: a plain
// token that starts with a letter, digit or underscore (so it can never be read
// as a pkill option) and contains no whitespace or pattern characters.
var processNameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+@-]{0,63}$`)

// protectedProcessNames can never be killed by this action: the SSH daemon (the
// way back into the host), the agent itself (it would cut off its own result and
// the whole control channel) and PID 1.
var protectedProcessNames = map[string]bool{
	"sshd":         true,
	"sencai-agent": true,
	"systemd":      true,
	"init":         true,
}

// validateProcessName checks params.pattern. The action takes an exact process
// NAME (`pkill -x`), not a pattern: the previous `pkill -f <pattern>` matched
// against whole command lines, so `-f java` or `-f .` (any character) killed
// whatever the operator did not intend — sshd and this agent included — and a
// value starting with "-" was parsed by pkill as an option.
func validateProcessName(name string) error {
	if !processNameRe.MatchString(name) {
		return fmt.Errorf("process name %q is not a plain process name (letters, digits, . _ + @ -; at most 64 characters, no leading '-')", name)
	}
	if protectedProcessNames[strings.ToLower(name)] {
		return fmt.Errorf("process %q is protected and cannot be killed by a runbook", name)
	}
	if self, err := os.Executable(); err == nil && strings.EqualFold(filepath.Base(self), name) {
		return fmt.Errorf("process %q is the agent itself and cannot be killed by a runbook", name)
	}
	return nil
}

// execKillProcess runs `pkill -x <name>`.
func execKillProcess(ctx context.Context, params map[string]string, dryRun bool) Result {
	name := strings.TrimSpace(params["pattern"])
	if name == "" {
		return Result{Success: false, Error: "params.pattern is required"}
	}
	if err := validateProcessName(name); err != nil {
		return Result{Success: false, Error: err.Error()}
	}

	actionCtx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()

	if dryRun {
		// pgrep in dry-run shows what would have been killed
		out, err := runCapped(actionCtx, "pgrep", "-x", "-l", name)
		if err != nil {
			// exit 1 from pgrep = no processes — that's not an error in dry-run
			return Result{Success: true, Output: fmt.Sprintf("[dry-run] no process named %q: %s", name, strings.TrimSpace(out))}
		}
		return Result{Success: true, Output: fmt.Sprintf("[dry-run] would kill processes named %q:\n%s", name, strings.TrimSpace(out))}
	}

	log.Printf("runbook: kill_process: name=%q", name)
	out, err := runCapped(actionCtx, "pkill", "-x", name)
	if err != nil {
		// pkill exit 1 = no processes found (not a startup error)
		exitErr, ok := err.(*exec.ExitError)
		if ok && exitErr.ExitCode() == 1 {
			return Result{Success: true, Output: fmt.Sprintf("no process named %q found", name)}
		}
		return Result{Success: false, Output: out, Error: err.Error()}
	}
	return Result{Success: true, Output: out}
}

// execApprovedScript runs a script from /etc/sencai-agent/scripts/.
// The script must exist as an absolute path within approvedScriptDir.
func execApprovedScript(ctx context.Context, params map[string]string, dryRun bool) Result {
	script := strings.TrimSpace(params["script"])
	if script == "" {
		return Result{Success: false, Error: "params.script is required"}
	}
	// The script must be an absolute path within approvedScriptDir.
	if !strings.HasPrefix(script, scriptDirPath+"/") {
		return Result{
			Success: false,
			Error:   fmt.Sprintf("script %q is not in approved directory %s", script, approvedScriptDir),
		}
	}
	// Protection against path traversal.
	if strings.Contains(script, "..") {
		return Result{Success: false, Error: fmt.Sprintf("unsafe script path: %q", script)}
	}

	// VULN-72: follow symlinks and check the file that would really run (owner root, not writable by group/others, root-only
	// directory chain), both for the dry run and for the real one: a dry run must not say "would execute" for what a real run refuses.
	f, resolved, err := openApprovedScript(script)
	if err != nil {
		return Result{Success: false, Error: fmt.Sprintf("script %q refused: %s", script, err.Error())}
	}
	defer f.Close()

	if dryRun {
		return Result{Success: true, Output: fmt.Sprintf("[dry-run] would execute: %s", resolved)}
	}

	actionCtx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()

	log.Printf("runbook: run_approved_script: %s", resolved)
	out, err := runScriptFile(actionCtx, f, resolved)
	if err != nil {
		return Result{Success: false, Output: out, Error: err.Error()}
	}
	return Result{Success: true, Output: out}
}

// maxServiceNameLength is systemd's own limit for a unit name.
const maxServiceNameLength = 256

// isSafeServiceName returns true if the service name is a plain systemd unit
// token: [a-zA-Z0-9._@-] (per systemd naming), at most 256 characters, and
// NOT starting with "-" (it would be parsed by systemctl as an option, e.g.
// "--force" or "-H"), "." or "@".
func isSafeServiceName(name string) bool {
	if name == "" || len(name) > maxServiceNameLength {
		return false
	}
	for i, r := range name {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_':
		case r == '.' || r == '-' || r == '@':
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}
