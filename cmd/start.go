package cmd

import (
	"context"
	"errors"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/sencai/sencai-agent/internal/cis"
	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/inventory"
	"github.com/sencai/sencai-agent/internal/logshipper"
	"github.com/sencai/sencai-agent/internal/patch"
	"github.com/sencai/sencai-agent/internal/patchjournal"
	"github.com/sencai/sencai-agent/internal/scanrun"
	"github.com/sencai/sencai-agent/internal/update"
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

	// VULN-23 C: a version that was just installed by an update is on trial until it reaches the gateway; if it cannot
	// (self test, crash loop, deadline) the old binary is put back. See internal/update/watchdog.go.
	startUpdateWatchdog(client)

	// Scans. Each kind has a scanrun.Runner (one run at a time, whoever asks) and a
	// scanrun.Periodic driver. The first scan runs a short while after the gateway
	// connection first comes up (inventory 60 to 120 s, patch scan 2 to 4 min, CIS 3 to
	// 6 min: the base delay plus a random share of it, so a fleet that restarts together
	// does not scan together), so a freshly enrolled or restarted host shows data within
	// minutes, not after ten. The old process-start deadlines (5/10/15 min) stay as a
	// fallback for a gateway that is unreachable. After the first scan the cadence is
	// 24 h plus up to 5 %. See internal/scanrun/schedule.go.
	delays, delayWarnings := scanrun.ResolveFirstDelays(cfg.FirstScanInventorySeconds, cfg.FirstScanPatchesSeconds,
		cfg.FirstScanCISSeconds, os.Getenv)
	for _, w := range delayWarnings {
		log.Printf("scan schedule: %s", w)
	}
	log.Printf("scan schedule: first scans %s (inventory), %s (patch scan), %s (CIS) after the gateway connection, each plus up to the same again at random, then every %s plus up to 5 %%",
		delays.Inventory, delays.Patches, delays.CIS, scanrun.DefaultInterval)
	gatewayUp := client.FirstConnected()
	clock := scanrun.RealClock()

	// The first RESULT of each kind in this process is offered again every 30 s, at most
	// 10 times, while the upload is refused only for want of the capability lease (the
	// gateway pushes it after the connection; a quick first scan can finish before it
	// arrives). Later results are offered once. See internal/scanrun/report.go.
	patchReports := scanrun.NewReporter("patches", clock)
	inventoryReports := scanrun.NewReporter("inventory", clock)
	cisReports := scanrun.NewReporter("cis", clock)

	// A patch scan refreshes the package lists; not under a running apply or preview. The lock
	// is the one in the patch directory (root only), the helper's.
	scanLockDir := patchjournal.NewDir(filepath.Join(filepath.Dir(configPath), patchjournal.DirName), uint32(os.Geteuid()), nil)
	patch.UpdateLock = func() (func(), bool, error) {
		rel, err := scanLockDir.TryLock()
		switch {
		case err == nil:
			return rel, true, nil
		case errors.Is(err, patchjournal.ErrLockBusy):
			return nil, false, nil
		}
		return nil, false, err
	}

	// Patch scan.
	patchRunner := scanrun.New(ctx, "patches", func(ctx context.Context) {
		defer client.TrackWork()() // an update waits for a running scan (VM-204)
		result := patch.Scan(ctx)
		if result.Error != "" {
			log.Printf("patch scan error: %s", result.Error)
		} else {
			log.Printf("patch scan: %d updates available (mgr=%s)", len(result.Packages), result.PackageMgr)
		}
		patchReports.Deliver(ctx, func() bool { return client.SendPatchScanResult(result) == ws.ReportCapabilityMissing })
	})
	go scanrun.Periodic(ctx, clock, gatewayUp, scanrun.NewSchedule(delays.Patches, scanrun.FallbackPatches), patchRunner)
	// The same runner serves an on-demand scan (a verified "scan" command), which is
	// what keeps a requested scan from running beside the scheduled one.
	client.SetScanRunner(fleetsig.ScanPatches, patchRunner)

	// Software inventory.
	inventoryRunner := scanrun.New(ctx, "inventory", func(ctx context.Context) {
		defer client.TrackWork()() // an update waits for a running scan (VM-204)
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
		inventoryReports.Deliver(ctx, func() bool { return client.SendInventoryResult(result) == ws.ReportCapabilityMissing })
	})
	go scanrun.Periodic(ctx, clock, gatewayUp, scanrun.NewSchedule(delays.Inventory, scanrun.FallbackInventory), inventoryRunner)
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
			defer client.TrackWork()() // an update waits for a running scan (VM-204)
			result := cis.Run(ctx)
			if result.Error != "" {
				log.Printf("cis scan error: %s", result.Error)
			} else {
				log.Printf("cis scan: hardening score=%d tests=%d warnings=%d suggestions=%d",
					result.HardeningScore, result.TotalTests, result.WarningCount, result.SuggestionCount)
			}
			cisReports.Deliver(ctx, func() bool { return client.SendCISScanResult(result) == ws.ReportCapabilityMissing })
		})
		go scanrun.Periodic(ctx, clock, gatewayUp, scanrun.NewSchedule(delays.CIS, scanrun.FallbackCIS), cisRunner)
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

// startUpdateWatchdog arms the post-update trial and, on a host whose last start was undone, reports that to the
// platform once the connection is up.
func startUpdateWatchdog(client *ws.Client) {
	dir := filepath.Dir(configPath)
	if rb, ok := update.ConsumeRolledBack(dir); ok {
		go func() {
			<-client.FirstConnected()
			client.ReportRolledBack(rb.Tried, rb.Restored, rb.Reason)
		}()
	}
	execPath, err := os.Executable()
	if err != nil {
		log.Printf("update watchdog: cannot find the executable, no trial: %v", err)
		return
	}
	if resolved, rerr := filepath.EvalSymlinks(execPath); rerr == nil {
		execPath = resolved
	}
	wd := &update.Watchdog{
		Dir:      dir,
		ExecPath: execPath,
		Running:  AgentVersion,
		SelfTest: func() error { _, err := fleetsig.SelfTest(stateDir()); return err },
	}
	if v := os.Getenv(update.ConfirmWindowEnv); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			wd.ConfirmWindow = time.Duration(n) * time.Second
		}
	}
	if armed, deadline := wd.Begin(); armed {
		go wd.Wait(client.FirstConnected(), deadline)
	}
}
