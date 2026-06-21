package cmd

import (
	"context"
	"errors"
	"log"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/sencai/sencai-agent/internal/ws"
)

var startCmd = &cobra.Command{
	Use:   "start",
	Short: "Spustí agenta — připojí se ke gateway, odesílá heartbeaty a obsluhuje příkazy",
	Long:  "Naváže perzistentní WSS+mTLS spojení s agent-gateway. Heartbeat každých 30s; při výpadku reconnect s exponenciálním backoffem.",
	RunE:  runStart,
}

func runStart(cmd *cobra.Command, args []string) error {
	if cfg == nil {
		return errors.New("not enrolled; run 'sencai-agent enroll' first")
	}

	// Signál SIGINT/SIGTERM zruší kontext → čisté ukončení smyčky
	// (Ctrl-C nebo systemctl stop).
	ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Printf("sencai-agent %s starting (agent_id=%s, gateway=%s)", AgentVersion, cfg.AgentID, cfg.GatewayURL)

	client := ws.New(cfg)
	if err := client.Run(ctx); err != nil {
		// context.Canceled je čisté ukončení; Run ho převádí na nil, takže
		// sem se dostane jen skutečná chyba.
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}

	log.Println("sencai-agent stopped")
	return nil
}
