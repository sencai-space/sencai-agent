package cmd

import (
	"fmt"
	"log"
	"time"

	"github.com/spf13/cobra"

	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/update"
)

var updateCmd = &cobra.Command{
	Use:   "update",
	Short: "Checks for and applies a signed binary update",
	Long: "Applies a signed sencai-agent release. Normally the target version " +
		"is pushed by agent-gateway over the live WS connection " +
		"({\"type\":\"update_available\",...}, handled by 'sencai-agent start' " +
		"without needing this CLI at all) — this subcommand exists for " +
		"manual/offline use (--version) and requires the agent:update " +
		"capability to be granted, same as the WS-pushed path. The release " +
		"signature is always verified against the key built into this binary; " +
		"a version lower than the running one is refused unless " +
		"--allow-downgrade is given.",
	RunE: runUpdate,
}

// updateVersion is the CLI-only entry point for manually specifying a
// target version (e.g. an offline host that never receives the gateway's
// "update_available" push, or an operator forcing a specific version for
// testing). CheckAndApply does not discover "the latest version" on its
// own — see its own doc comment for why.
var updateVersion string

// updateAllowDowngrade lets this one manual run move to a LOWER version than
// the running one (a deliberate rollback). The WS-pushed path has no such flag;
// there the only switch is SENCAI_AGENT_ALLOW_DOWNGRADE in the service's
// environment.
var updateAllowDowngrade bool

func init() {
	updateCmd.Flags().StringVar(&updateVersion, "version", "", "explicit target version to install (e.g. v1.2.3); required for manual use since this command has no independent way to discover \"latest\"")
	updateCmd.Flags().BoolVar(&updateAllowDowngrade, "allow-downgrade", false, "allow installing a version lower than the running one (deliberate rollback); refused without this flag")
	rootCmd.AddCommand(updateCmd)
}

func runUpdate(cmd *cobra.Command, args []string) error {
	if cfg == nil {
		return fmt.Errorf("not enrolled; run 'sencai-agent enroll' first")
	}

	// Self-management capability gate (F6.FLEET.01) — mirrors the
	// deny-by-default discipline internal/ws applies to every other
	// server-push action (runbook:execute, exec, quarantine:*): an agent
	// without "agent:update" granted must not replace its own binary, even
	// when explicitly asked to via --version on the local CLI.
	if !hasLocalCapability(localCapabilities(), "agent:update") {
		return fmt.Errorf("agent lacks 'agent:update' capability — grant it before running 'sencai-agent update'")
	}

	if updateVersion == "" {
		return fmt.Errorf("--version is required (this command does not auto-discover the latest release; normal operation is the gateway's own \"update_available\" push over the WS connection kept open by 'sencai-agent start')")
	}

	ring := update.RingAssignment(cfg.AgentID)
	log.Printf("update: agent ring assignment = %d%%", ring)

	updater := update.New(AgentVersion, cfg.AgentID)
	if updateAllowDowngrade {
		updater.AllowDowngrade = true
	}
	updated, newVersion, err := updater.CheckAndApply(cmd.Context(), updateVersion, ring)
	if err != nil {
		return fmt.Errorf("update check failed: %w", err)
	}

	if updated {
		fmt.Printf("Updated to %s — restart the service to run the new binary (systemctl restart sencai-agent)\n", newVersion)
	} else {
		fmt.Printf("Already at latest version (%s)\n", newVersion)
	}
	return nil
}

// localCapabilities is the capability set the agent obeys: the verified, leased one
// once signed commands are enforced, the legacy config.yaml one before that. Read
// from the state file without touching it.
func localCapabilities() []string {
	if in := fleetsig.Inspect(stateDir(), cfg.CommandSigning, time.Now()); in.Enforce {
		return in.EffectiveCaps
	}
	return cfg.Capabilities
}

// hasLocalCapability mirrors internal/ws's unexported hasCapability — a
// small, deliberate duplicate (see internal/logshipper's identical
// duplicate) rather than exporting internal/ws's helper just for this one
// call site.
func hasLocalCapability(caps []string, item string) bool {
	for _, c := range caps {
		if c == item {
			return true
		}
	}
	return false
}
