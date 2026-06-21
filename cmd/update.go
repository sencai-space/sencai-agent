package cmd

import (
	"fmt"
	"log"

	"github.com/spf13/cobra"

	"github.com/sencai/sencai-agent/internal/update"
)

var updateCmd = &cobra.Command{
	Use:   "update",
	Short: "Checks for and applies a signed binary update",
	RunE:  runUpdate,
}

func init() {
	rootCmd.AddCommand(updateCmd)
}

func runUpdate(cmd *cobra.Command, args []string) error {
	if cfg == nil {
		return fmt.Errorf("not enrolled; run 'sencai-agent enroll' first")
	}

	ring := update.RingAssignment(cfg.AgentID)
	log.Printf("update: agent ring assignment = %d%%", ring)

	updater := update.New(AgentVersion, cfg.AgentID)
	updated, newVersion, err := updater.CheckAndApply(cmd.Context(), ring)
	if err != nil {
		return fmt.Errorf("update check failed: %w", err)
	}

	if updated {
		fmt.Printf("Updated to %s — restarting\n", newVersion)
	} else {
		fmt.Printf("Already at latest version (%s)\n", newVersion)
	}
	return nil
}
