package cmd

import (
	"context"
	"errors"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/sencai/sencai-agent/internal/cis"
	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/inventory"
	"github.com/sencai/sencai-agent/internal/logshipper"
	"github.com/sencai/sencai-agent/internal/patch"
	"github.com/sencai/sencai-agent/internal/scanrun"
	"github.com/sencai/sencai-agent/internal/ws"
)

var startCmd = &cobra.Command{
	Use:   "start",
	Short: "Starts the agent — connects to the gateway, sends heartbeats, and handles commands",
	Long:  "Establishes a persistent WSS+mTLS connection to agent-gateway. Heartbeat every 30s; reconnects with exponential backoff on outage.",
	RunE:  runStart,
}

func runStart(cmd *cobra.Command, args []string) error {
	if cfg == nil {
		return errors.New("not enrolled; run 'sencai-agent enroll' first")
	}

	// SIGINT/SIGTERM cancels the context → clean shutdown of the loop
	// (Ctrl-C or systemctl stop).
	ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Printf("sencai-agent %s starting (agent_id=%s, gateway=%s)", AgentVersion, cfg.AgentID, cfg.GatewayURL)

	// One agent process per command state: a second one (a manual start next to the
	// service) would race the replay memory. Taken before the client is built, which
	// loads that state.
	releaseState, err := ws.LockCommandState(configPath)
	if err != nil {
		return err
	}
	defer releaseState()

	client := ws.NewAt(cfg, AgentVersion, configPath)

	// Scans. Each kind has a scanrun.Runner (one run at a time, whoever asks) and a
	// scanrun.Periodic driver. The first scan runs a short while after the gateway
	// connection first comes up (inventory ~60 s, patch scan ~2 min, CIS ~3 min, each
	// plus a few seconds of jitter), so a freshly enrolled or restarted host shows data
	// within minutes, not after ten. The old process-start deadlines (5/10/15 min) stay
	// as a fallback for a gateway that is unreachable. After the first scan the cadence
	// is 24 h, as before. See internal/scanrun/schedule.go.
	delays, delayWarnings := scanrun.ResolveFirstDelays(cfg.FirstScanInventorySeconds, cfg.FirstScanPatchesSeconds,
		cfg.FirstScanCISSeconds, os.Getenv)
	for _, w := range delayWarnings {
		log.Printf("scan schedule: %s", w)
	}
	log.Printf("scan schedule: first scans %s (inventory), %s (patch scan), %s (CIS) after the gateway connection, then every %s",
		delays.Inventory, delays.Patches, delays.CIS, scanrun.DefaultInterval)
	gatewayUp := client.FirstConnected()
	clock := scanrun.RealClock()

	// Patch scan.
	patchRunner := scanrun.New(ctx, "patches", func(ctx context.Context) {
		result := patch.Scan(ctx)
		if result.Error != "" {
			log.Printf("patch scan error: %s", result.Error)
		} else {
			log.Printf("patch scan: %d updates available (mgr=%s)", len(result.Packages), result.PackageMgr)
		}
		client.SendPatchScanResult(result)
	})
	go scanrun.Periodic(ctx, clock, gatewayUp, scanrun.Schedule{
		First: delays.Patches, Jitter: scanrun.DefaultJitter, Fallback: scanrun.FallbackPatches, Interval: scanrun.DefaultInterval,
	}, patchRunner)
	// The same runner serves an on-demand scan (a verified "scan" command), which is
	// what keeps a requested scan from running beside the scheduled one.
	client.SetScanRunner(fleetsig.ScanPatches, patchRunner)

	// Software inventory.
	inventoryRunner := scanrun.New(ctx, "inventory", func(ctx context.Context) {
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
	})
	go scanrun.Periodic(ctx, clock, gatewayUp, scanrun.Schedule{
		First: delays.Inventory, Jitter: scanrun.DefaultJitter, Fallback: scanrun.FallbackInventory, Interval: scanrun.DefaultInterval,
	}, inventoryRunner)
	client.SetScanRunner(fleetsig.ScanInventory, inventoryRunner)

	// Log shipping goroutine: ships logs to Loki every 5 minutes.
	// Runs only if LokiURL is configured; cfg.LogShippingEnabled
	// and the log_shipping:system/log_shipping:app capabilities gate every
	// single cycle (see internal/logshipper.shipOnce) — cfg is passed as a
	// shared pointer, so a capabilities_update delivered at runtime
	// (internal/ws) takes effect on the next cycle without restarting the agent.
	go logshipper.RunShipperWithCaps(ctx, cfg, client.EffectiveCaps)

	// CIS scan: Lynis hardening audit once every 24h (only when lynis is installed).
	if _, err := exec.LookPath("lynis"); err != nil {
		log.Println("cis: lynis not installed, skipping CIS scans")
	} else {
		cisRunner := scanrun.New(ctx, "cis", func(ctx context.Context) {
			result := cis.Run(ctx)
			if result.Error != "" {
				log.Printf("cis scan error: %s", result.Error)
			} else {
				log.Printf("cis scan: hardening score=%d tests=%d warnings=%d suggestions=%d",
					result.HardeningScore, result.TotalTests, result.WarningCount, result.SuggestionCount)
			}
			client.SendCISScanResult(result)
		})
		go scanrun.Periodic(ctx, clock, gatewayUp, scanrun.Schedule{
			First: delays.CIS, Jitter: scanrun.DefaultJitter, Fallback: scanrun.FallbackCIS, Interval: scanrun.DefaultInterval,
		}, cisRunner)
	}

	// Custom-probe goroutine: runs operator-defined probes (Module B,
	// FLEET.B.06) on their own, per-probe intervals. Unlike the
	// patch/inventory/CIS scans above, which have their own 24h tickers and
	// gate only the sending at the end, here RunDueProbes itself decides WHAT
	// to run (based on the "probe" capability and the per-probe interval_minutes) —
	// this ticker just says "check whether anything is due" on a coarser
	// shared step (1 min); see the RunDueProbes/selectDueProbes doc comment
	// in internal/ws/client.go for the exact rationale.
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
		// context.Canceled is a clean shutdown; Run converts it to nil, so
		// only a real error reaches here.
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}

	log.Println("sencai-agent stopped")
	return nil
}
