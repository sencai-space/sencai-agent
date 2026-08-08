// Package runbook implementuje executor pro runbook akce agenta (F2.AGT.07).
//
// Každá akce musí být v AllowedActions whitelist — odmítnuté akce nejsou
// spuštěny a výsledek nese chybovou zprávu. Pro dryRun=true se pouze
// vrátí popis co BY bylo spuštěno, bez reálného provedení.
//
// Rate limiter: max 5 spuštění za hodinu na typ akce (in-memory, reset při
// restartu procesu).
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

// AllowedActions je neměnný whitelist povolených typů runbook akcí.
// Rozšíření whitelist vyžaduje security review.
var AllowedActions = map[string]bool{
	"restart_service":     true,
	"clear_disk_space":    true,
	"kill_process":        true,
	"run_approved_script": true,
}

// approvedScriptDir je adresář, kde musí být skripty pro run_approved_script.
// Skripty mimo tento adresář nejsou povoleny.
const approvedScriptDir = "/etc/sencai-agent/scripts/"

// rateLimitMax je maximální počet spuštění dané akce za hodinu.
const rateLimitMax = 5

// actionTimeout je maximální doba běhu jedné runbook akce (subprocess).
// Zabraňuje hung subprocesu (např. systemctl na jednotce s blokujícím
// ExecStop, find na zaseknutém síťovém mountu, nebo run_approved_script
// skriptu, který sám visí) navěky blokovat goroutinu spuštěnou pro
// execute_runbook zprávu.
const actionTimeout = 5 * time.Minute

// Action je jedna akce v runbooku.
type Action struct {
	Type   string            `json:"type"`
	Params map[string]string `json:"params"`
}

// Result je výsledek provedení jedné akce.
type Result struct {
	ActionType string `json:"action_type"`
	Success    bool   `json:"success"`
	Output     string `json:"output"`
	Error      string `json:"error,omitempty"`
	DryRun     bool   `json:"dry_run"`
}

// rateLimitEntry sleduje počet spuštění v aktuálním okně.
type rateLimitEntry struct {
	count    int
	windowAt time.Time
}

var (
	rateMu     sync.Mutex
	rateLimits = make(map[string]*rateLimitEntry)
)

// checkRateLimit vrátí chybu pokud byl limit překročen.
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

// Execute spustí jednu runbook akci. ctx ohraničuje celkovou dobu běhu
// (např. zrušení při odpojení ws relace) a je navíc svázán s actionTimeout
// pro každý spuštěný subprocess, aby hung subprocess nezablokoval volající
// goroutinu navěky.
// Nikdy nepaniká — všechny chyby jsou zachyceny v Result.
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

	// Rate limit check (dry-run se nepočítá do limitu)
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

// execRestartService provede `systemctl restart <service_name>`.
func execRestartService(ctx context.Context, params map[string]string, dryRun bool) Result {
	svc := strings.TrimSpace(params["service_name"])
	if svc == "" {
		return Result{Success: false, Error: "params.service_name is required"}
	}
	// Pouze alfanumerické znaky, pomlčky a tečky jsou bezpečné v názvu služby.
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

// execClearDiskSpace provede `find <path> -type f -mtime +<days> -delete`.
func execClearDiskSpace(ctx context.Context, params map[string]string, dryRun bool) Result {
	path := strings.TrimSpace(params["path"])
	if path == "" {
		return Result{Success: false, Error: "params.path is required"}
	}
	days := strings.TrimSpace(params["older_than_days"])
	if days == "" {
		days = "30"
	}
	// Ochrana: path musí začínat / a nesmí obsahovat tečky v kombinaci s lomítky (path traversal)
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "..") {
		return Result{Success: false, Error: fmt.Sprintf("unsafe path: %q", path)}
	}

	args := []string{path, "-type", "f", "-mtime", "+" + days, "-delete"}
	cmd := fmt.Sprintf("find %s", strings.Join(args, " "))

	actionCtx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()

	if dryRun {
		// V dry-run použij find bez -delete a vrať co by bylo smazáno.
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

// execKillProcess provede `pkill -f <pattern>`.
func execKillProcess(ctx context.Context, params map[string]string, dryRun bool) Result {
	pattern := strings.TrimSpace(params["pattern"])
	if pattern == "" {
		return Result{Success: false, Error: "params.pattern is required"}
	}

	actionCtx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()

	if dryRun {
		// pgrep v dry-run ukáže co by bylo zabito
		out, err := exec.CommandContext(actionCtx, "pgrep", "-f", "-l", pattern).CombinedOutput()
		if err != nil {
			// exit 1 z pgrep = žádné procesy — to není chyba v dry-run
			return Result{Success: true, Output: fmt.Sprintf("[dry-run] no matching processes for %q: %s", pattern, strings.TrimSpace(string(out)))}
		}
		return Result{Success: true, Output: fmt.Sprintf("[dry-run] would kill processes matching %q:\n%s", pattern, strings.TrimSpace(string(out)))}
	}

	log.Printf("runbook: kill_process: pattern=%q", pattern)
	out, err := exec.CommandContext(actionCtx, "pkill", "-f", pattern).CombinedOutput()
	if err != nil {
		// pkill exit 1 = žádné procesy nenalezeny (ne chyba spuštění)
		exitErr, ok := err.(*exec.ExitError)
		if ok && exitErr.ExitCode() == 1 {
			return Result{Success: true, Output: fmt.Sprintf("no processes matching %q found", pattern)}
		}
		return Result{Success: false, Output: string(out), Error: err.Error()}
	}
	return Result{Success: true, Output: string(out)}
}

// execApprovedScript spustí skript z /etc/sencai-agent/scripts/.
// Skript musí existovat jako absolutní cesta v approvedScriptDir.
func execApprovedScript(ctx context.Context, params map[string]string, dryRun bool) Result {
	script := strings.TrimSpace(params["script"])
	if script == "" {
		return Result{Success: false, Error: "params.script is required"}
	}
	// Skript musí být absolutní cesta v approvedScriptDir.
	if !strings.HasPrefix(script, approvedScriptDir) {
		return Result{
			Success: false,
			Error:   fmt.Sprintf("script %q is not in approved directory %s", script, approvedScriptDir),
		}
	}
	// Ochrana proti path traversal.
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

// isSafeServiceName vrátí true pokud název služby obsahuje pouze bezpečné znaky.
// Povoleno: [a-zA-Z0-9._@-] (dle systemd naming convention).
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
