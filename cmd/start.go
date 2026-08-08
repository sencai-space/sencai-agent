package cmd

import (
	"context"
	"errors"
	"log"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/sencai/sencai-agent/internal/cis"
	"github.com/sencai/sencai-agent/internal/inventory"
	"github.com/sencai/sencai-agent/internal/logshipper"
	"github.com/sencai/sencai-agent/internal/patch"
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

	client := ws.New(cfg, AgentVersion)

	// Patch-scan goroutina: skenuje dostupné aktualizace jednou za 24 h.
	go func() {
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		// Initial scan after 5 min (startup grace period)
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Minute):
		}
		for {
			result := patch.Scan(ctx)
			if result.Error != "" {
				log.Printf("patch scan error: %s", result.Error)
			} else {
				log.Printf("patch scan: %d updates available (mgr=%s)", len(result.Packages), result.PackageMgr)
			}
			client.SendPatchScanResult(result)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()

	// Inventory goroutina: sbírá seznam SW jednou za 24 h.
	go func() {
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		// Initial scan after 10 min (give patch scan a head start)
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Minute):
		}
		for {
			result := inventory.Collect(ctx, cfg.DockerSocketPath)
			if result.Error != "" {
				log.Printf("inventory scan error: %s", result.Error)
			} else {
				log.Printf("inventory: %d packages collected", len(result.Packages))
			}
			// EOL check (non-blocking, uses external API)
			if len(result.Packages) > 0 {
				result.EOLFindings = inventory.CheckEOL(ctx, result.Packages)
			}
			client.SendInventoryResult(result)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()

	// Log shipping goroutina: odesílá logy do Loki každých 5 minut.
	// Spustí se pouze pokud je nakonfigurováno LokiURL; cfg.LogShippingEnabled
	// a log_shipping:system/log_shipping:app capabilities gatují každý
	// jednotlivý cyklus (viz internal/logshipper.shipOnce) — cfg se předává
	// jako sdílený ukazatel, takže capabilities_update doručený za běhu
	// (internal/ws) se projeví na dalším cyklu bez restartu agenta.
	go logshipper.RunShipper(ctx, cfg)

	// CIS scan goroutina: Lynis hardening audit jednou za 24 h.
	go func() {
		if _, err := exec.LookPath("lynis"); err != nil {
			log.Println("cis: lynis not installed, skipping CIS scans")
			return
		}
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		// Initial scan after 15 min (dáme prostor patch+inventory scanům)
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Minute):
		}
		for {
			result := cis.Run(ctx)
			if result.Error != "" {
				log.Printf("cis scan error: %s", result.Error)
			} else {
				log.Printf("cis scan: hardening score=%d tests=%d warnings=%d suggestions=%d",
					result.HardeningScore, result.TotalTests, result.WarningCount, result.SuggestionCount)
			}
			client.SendCISScanResult(result)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()

	// Custom-probe goroutina: spouští operátorem definované probe (Modul B,
	// FLEET.B.06) na jejich vlastních, per-probe intervalech. Na rozdíl od
	// patch/inventory/CIS scanů výše, které mají vlastní 24h tikery a
	// odesílání gatují až na konci, tady RunDueProbes samo rozhoduje CO
	// spustit (podle capability "probe" a per-probe interval_minutes) —
	// tenhle tiker jen říká "zkontroluj, jestli je něco splatné" v hrubším
	// společném kroku (1 min), viz RunDueProbes/selectDueProbes doc comment
	// v internal/ws/client.go pro přesné odůvodnění.
	go func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			client.RunDueProbes(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()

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
