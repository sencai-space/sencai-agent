package cmd

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/sencai/sencai-agent/internal/inventory"
	"github.com/sencai/sencai-agent/internal/ws"
)

// inventoryTimeout bounds one manual collection.
const inventoryTimeout = 5 * time.Minute

// collectInventory is a variable so that tests can replace the host scan.
var collectInventory = inventory.Collect

var inventoryCmd = &cobra.Command{
	Use:   "inventory",
	Short: "Prints the software inventory message this host would send, as one line of JSON",
	Long: "Collects the software inventory exactly as the running agent does (packages with source package, host facts, " +
		"Docker images) and prints the inventory_result message on stdout as a single JSON line. Read-only: it opens no " +
		"network connection, checks no capability and needs no enrolment (agent_id is empty on a host that is not " +
		"enrolled). The end-of-life findings are left empty because computing them needs the network. Meant for " +
		"support and for producing real samples. Exits non-zero when no package manager (dpkg/rpm) is found; the " +
		"message is printed anyway.",
	Args: cobra.NoArgs,
	RunE: runInventory,
}

func init() {
	rootCmd.AddCommand(inventoryCmd)
}

func runInventory(cmd *cobra.Command, args []string) error {
	agentID, dockerSocket := "", ""
	if cfg != nil {
		agentID, dockerSocket = cfg.AgentID, cfg.DockerSocketPath
	}

	ctx, cancel := context.WithTimeout(context.Background(), inventoryTimeout)
	defer cancel()
	result := collectInventory(ctx, dockerSocket)

	frame, err := ws.EncodeInventoryResult(agentID, result)
	if err != nil {
		return err
	}
	fmt.Fprintln(cmd.OutOrStdout(), string(frame))

	if len(result.Packages) == 0 {
		return errors.New("no package manager found (dpkg/rpm)")
	}
	return nil
}
