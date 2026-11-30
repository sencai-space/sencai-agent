package ws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/sencai/sencai-agent/internal/config"
	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/probe"
	"github.com/sencai/sencai-agent/internal/runbook"
	"github.com/sencai/sencai-agent/internal/secretdelivery"
	"github.com/sencai/sencai-agent/internal/shell"
	"github.com/sencai/sencai-agent/internal/update"
	"github.com/sencai/sencai-agent/internal/whitelist"
)

// Signed command integration. The verification itself lives in internal/fleetsig;
// this file only (1) builds the verifier for a Client, (2) turns a verified
// envelope back into the serverMsg the existing handlers take, and (3) keeps the
// small pieces of local state the design needs: the update drain, the work counter
// and the command_status reports.
//
// Every privileged handler keeps its own local capability gate. After this change
// the capability set it asks is effectiveCaps(): the verified, leased set once the
// agent enforces signed commands, the legacy config.yaml set before that.

const (
	// drainMax caps how long an update may keep refusing new work.
	drainMax = 10 * time.Minute
	// drainWait is how long an update waits for running work before it proceeds.
	drainWait = 60 * time.Second

	statusInterval        = 10 * time.Minute
	statusUnhealthyEvery  = time.Minute
	statusMaxPerMinute    = 10
	statusLoopTick        = 15 * time.Second
	maxLoggedEnvelopeText = 64
)

// initFleet builds the verifier over the state directory next to the config file.
func (c *Client) initFleet() {
	dir := filepath.Dir(c.persistPath())
	keys, err := fleetsig.EmbeddedKeySet()
	if err != nil {
		log.Printf("ERROR fleetsig: this build carries no usable fleet keys (%v); signed commands cannot be verified", err)
		keys = fleetsig.EmptyKeySet()
	}
	if os.Getenv(fleetsig.AllowExtraKeysEnv) == "true" {
		extra, err := keys.WithExtra(filepath.Join(dir, "extra-roots.pub"), filepath.Join(dir, "extra-command-keys.pub"))
		if err != nil {
			log.Printf("ERROR fleetsig: extra key files refused: %v", err)
		} else {
			keys = extra
			log.Printf("WARNING fleetsig: %s=true, extra key files from %s are trusted — never use this on a production host", fleetsig.AllowExtraKeysEnv, dir)
		}
	}
	if fleetsig.DevReference {
		log.Printf("WARNING fleetsig: DEV REFERENCE BUILD, the dev fleet key %.16s is compiled in; never install this on a production host", fleetsig.DevReferenceKID())
	}
	if keys != nil && fleetsigHasTestKeys(keys) {
		log.Printf("WARNING fleetsig: this build embeds the published TEST fleet keys; it is not a production build")
	}
	c.fleetStore = fleetsig.NewFileStore(dir)
	mode := ""
	if c.cfg != nil {
		mode = c.cfg.CommandSigning
	}
	c.fleet = fleetsig.New(fleetsig.Options{
		AgentID:           c.cfg.AgentID,
		Mode:              mode,
		Keys:              keys,
		Store:             c.fleetStore,
		AutoSunsetUnix:    fleetsig.AutoSunsetUnix(),
		KindGate:          c.drainGate,
		RunningVersion:    c.agentVersion,
		VersionCmp:        update.CompareVersions,
		CurrentGatewayCAs: c.currentGatewayCAs,
		Logf:              log.Printf,
	})
	log.Printf("fleetsig: command_signing=%s enforce=%v latched=%v", c.fleet.Mode(), c.fleet.Enforce(), c.fleet.Latched())
}

func fleetsigHasTestKeys(ks *fleetsig.KeySet) bool { return fleetsig.KeySetHasTestKeys(ks) }

// LockCommandState takes the process-wide lock on the command state of the agent
// whose config file is configPath; a second agent process over the same state would
// race its replay memory. cmd/start calls it BEFORE building the Client (building it
// loads the state) and exits on error. The returned func releases the lock.
func LockCommandState(configPath string) (func(), error) {
	if configPath == "" {
		configPath = config.DefaultConfigPath
	}
	return fleetsig.NewFileStore(filepath.Dir(configPath)).LockProcess()
}

// EffectiveCaps is the capability set the agent obeys right now (verified once signed
// commands are enforced, legacy before). Background loops such as log shipping read it.
func (c *Client) EffectiveCaps() []string { return c.effectiveCaps() }

// FleetVerifier exposes the verifier (command_status, CLI, tests).
func (c *Client) FleetVerifier() *fleetsig.Verifier { return c.fleet }

// persistPath is the config file path the client persists to.
func (c *Client) persistPath() string {
	if c.configPath == "" {
		return config.DefaultConfigPath
	}
	return c.configPath
}

// ---- capability and probe access: the ONLY readers of config.Capabilities/Probes --

// effectiveCaps returns the capability set in force. Once the agent enforces signed
// commands it is the verified, leased set (always including "monitor"), filtered
// through the capability whitelist; before that it is the legacy set from config.yaml.
func (c *Client) effectiveCaps() []string {
	if c.fleet != nil && c.fleet.Enforce() {
		var out []string
		for _, name := range c.fleet.EffectiveCaps() {
			if err := whitelist.CheckCapability(name); err != nil {
				// effectiveCaps runs on every gate check: say it once per name.
				if _, seen := c.warnedCaps.LoadOrStore(name, struct{}{}); !seen {
					log.Printf("ws: capability rejected by whitelist: %q", trimLog(name))
				}
				continue
			}
			out = append(out, name)
		}
		return out
	}
	c.capsMu.RLock()
	defer c.capsMu.RUnlock()
	return append([]string(nil), c.cfg.Capabilities...)
}

// effectiveProbes returns the probe definitions in force. The caller of the legacy
// branch holds probesMu (it guards cfg.Probes).
func (c *Client) effectiveProbes() []probe.ProbeDefinition {
	if c.fleet != nil && c.fleet.Enforce() {
		raw := c.fleet.EffectiveProbes()
		if len(raw) == 0 {
			return nil
		}
		var defs []probe.ProbeDefinition
		if err := json.Unmarshal(raw, &defs); err != nil {
			log.Printf("ws: verified probe set could not be decoded: %v", err)
			return nil
		}
		var allowed []probe.ProbeDefinition
		for _, d := range defs {
			if err := probe.ValidateDefinition(d); err != nil {
				log.Printf("ws: probe definition rejected by allowlist: id=%q binary=%q: %v", trimLog(d.ID), trimLog(d.Binary), err)
				continue
			}
			allowed = append(allowed, d)
		}
		return allowed
	}
	return append([]probe.ProbeDefinition(nil), c.cfg.Probes...)
}

func trimLog(s string) string { return trimLogN(s, maxLoggedEnvelopeText) }

func trimLogN(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---- drain and work counter ----------------------------------------------------

// workStart marks one unit of privileged work (exec, runbook, patches) as running;
// call the returned func when it ends. An update waits for this to reach zero.
func (c *Client) workStart() func() {
	c.workN.Add(1)
	return func() { c.workN.Add(-1) }
}

// TrackWork marks one unit of work that is not a command (a scan job started by the
// daily timer or an on-demand request) as running, exactly like workStart does for
// exec, runbooks and patches, so a commanded update waits for it (VM-204 debt). Call
// the returned func when the job ends; it is safe on a nil Client and returns a no-op.
func (c *Client) TrackWork() func() {
	if c == nil {
		return func() {}
	}
	return c.workStart()
}

func (c *Client) busy() bool {
	if c.workN.Load() > 0 {
		return true
	}
	return c.secretDelivery != nil && c.secretDelivery.InFlight() > 0
}

// drainGate is the verifier's hook: while an update drains, new privileged work is
// refused (agent_updating). The verifier never consults it for revoke, quarantine,
// quarantine_release, caps, probes or trust_update.
func (c *Client) drainGate(kind string) fleetsig.Reason {
	if until := c.drainUntil.Load(); until > 0 && time.Now().UnixNano() < until {
		return fleetsig.AgentUpdating
	}
	return ""
}

// beginDrain starts refusing new work for at most drainMax; the returned func ends
// it and MUST be deferred, so a failed update never leaves the agent refusing work.
func (c *Client) beginDrain() (end func()) {
	c.drainUntil.Store(time.Now().Add(drainMax).UnixNano())
	return func() { c.drainUntil.Store(0) }
}

// waitIdle waits until no privileged work runs, at most max.
func (c *Client) waitIdle(max time.Duration) {
	deadline := time.Now().Add(max)
	for c.busy() && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
}

// ---- receiving -------------------------------------------------------------------

// gateLegacy decides about a frame that is not a signed_command. A Client without a
// verifier (only tests build one) refuses every privileged frame: no verifier, no trust.
func (c *Client) gateLegacy(msgType string) fleetsig.GateAction {
	if c.fleet == nil {
		switch msgType {
		case "secret_material_refused":
			return fleetsig.GateLegacy
		case "capabilities_update", "probes_update", "revoke", "execute_runbook", "exec", "quarantine",
			"quarantine_release", "update_available", "apply_patches", "secret_delivery", "secret_material":
			return fleetsig.GateRefuse
		}
		return fleetsig.GateIgnore
	}
	return c.fleet.Gate(msgType)
}

// handleSignedFrame verifies one signed_command frame and, only if the decision is
// on disk, runs the command through the existing handler. It returns errRevoked
// for an accepted revoke.
func (c *Client) handleSignedFrame(ctx context.Context, data []byte) error {
	if c.fleet == nil {
		log.Printf("fleetsig rejected reason=%s: this client has no verifier", fleetsig.StateUnavailable)
		return nil
	}
	hadSecretDeliver := hasCapability(c.effectiveCaps(), secretdelivery.CapabilitySecretDeliver)
	res := c.fleet.Process(data)
	if !res.Accepted {
		c.kickStatus()
		return nil
	}
	if res.Trust {
		log.Printf("fleetsig accepted kind=trust_update applied=%v kid=%q", res.Applied, trimLog(res.KID))
		c.kickStatus()
		return nil
	}
	if res.GatewayCA != nil {
		log.Printf("fleetsig accepted kind=gateway_ca applied=%v epoch=%d kid=%q", res.GatewayCA.Applied, res.GatewayCA.Epoch, trimLog(res.KID))
		c.applyGatewayCA(res.GatewayCA)
		c.kickStatus()
		return nil
	}
	cmd := res.Cmd
	// The result of this command will name the envelope it answers (VULN-38).
	if cmd.Kind == fleetsig.KindUpdate {
		c.jtis.record(jtiKeyUpdate, cmd.JTI)
	}
	c.jtis.record(cmd.CID, cmd.JTI)
	log.Printf("fleetsig accepted kind=%s cid=%q jti=%q kid=%q by=%q exp=%d applied=%v",
		cmd.Kind, trimLog(cmd.CID), trimLog(cmd.JTI), trimLogN(cmd.KID, 16), trimLog(cmd.By.Act+":"+cmd.By.Sub), cmd.EXP, res.Applied)

	switch cmd.Kind {
	case fleetsig.KindCaps:
		// Stored and leased by the verifier; nothing is written to config.yaml.
		if c.secretDelivery != nil && hadSecretDeliver != hasCapability(c.effectiveCaps(), secretdelivery.CapabilitySecretDeliver) {
			c.secretDelivery.KickReport()
		}
		c.shellCapabilityChanged()
		c.kickStatus()
	case fleetsig.KindProbes:
		c.kickStatus()
	case fleetsig.KindRevoke:
		var a struct {
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal(cmd.Args, &a)
		c.handleRevoke(a.Reason)
		return errRevoked
	default:
		if err := c.dispatchSigned(ctx, cmd); err != nil {
			log.Printf("ws: verified %s could not be dispatched: %v", cmd.Kind, err)
		}
	}
	return nil
}

// dispatchSigned rebuilds the serverMsg the legacy decoder would have produced from
// the VERIFIED args and calls the existing handler. Nothing outside the signed
// bytes is ever used.
func (c *Client) dispatchSigned(ctx context.Context, cmd *fleetsig.Command) error {
	switch cmd.Kind {
	case fleetsig.KindExec:
		var a struct {
			Command        string `json:"command"`
			TimeoutSeconds int    `json:"timeout_seconds"`
		}
		if err := json.Unmarshal(cmd.Args, &a); err != nil {
			return err
		}
		c.handleExec(ctx, serverMsg{Type: "exec", Command: a.Command, TimeoutSeconds: a.TimeoutSeconds, ResultID: cmd.CID})
	case fleetsig.KindRunbook:
		var a struct {
			Actions []runbook.Action `json:"actions"`
			DryRun  bool             `json:"dry_run"`
		}
		if err := json.Unmarshal(cmd.Args, &a); err != nil {
			return err
		}
		c.handleExecuteRunbook(ctx, serverMsg{Type: "execute_runbook", ExecutionID: cmd.CID, Actions: a.Actions, DryRun: a.DryRun})
	case fleetsig.KindPatches:
		var a struct {
			MaintenanceWindows []string `json:"maintenance_windows"`
		}
		if err := json.Unmarshal(cmd.Args, &a); err != nil {
			return err
		}
		c.handleApplyPatches(ctx, serverMsg{Type: "apply_patches", ResultID: cmd.CID, MaintenanceWindows: a.MaintenanceWindows})
	case fleetsig.KindScan:
		var a struct {
			Scans []string `json:"scans"`
		}
		if err := json.Unmarshal(cmd.Args, &a); err != nil {
			return err
		}
		c.handleScanRequest(cmd.CID, a.Scans)
	case fleetsig.KindPatchPreview:
		a, err := fleetsig.DecodePatchPreviewArgs(cmd.Args)
		if err != nil {
			return err
		}
		c.handlePatchPreview(cmd, a)
	case fleetsig.KindPatchApply:
		a, err := fleetsig.DecodePatchApplyArgs(cmd.Args)
		if err != nil {
			return err
		}
		c.handlePatchApply(cmd, a)
	case fleetsig.KindGateCheck:
		a, err := fleetsig.DecodeGateCheckArgs(cmd.Args)
		if err != nil {
			return err
		}
		c.handleGateCheck(cmd, a)
	case fleetsig.KindShellOpen:
		a, err := fleetsig.DecodeShellOpenArgs(cmd.Args)
		if err != nil {
			return err
		}
		c.handleShellOpen(cmd, a)
	case fleetsig.KindShellClose:
		a, err := fleetsig.DecodeShellCloseArgs(cmd.Args)
		if err != nil {
			return err
		}
		c.handleShellClose(a)
	case fleetsig.KindQuarantine, fleetsig.KindQuarantineRelease:
		var a struct {
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(cmd.Args, &a); err != nil {
			return err
		}
		if cmd.Kind == fleetsig.KindQuarantine {
			c.handleQuarantine(a.Reason)
		} else {
			c.handleQuarantineRelease(a.Reason)
		}
	case fleetsig.KindUpdate:
		var a struct {
			Version string            `json:"version"`
			Ring    int               `json:"ring"`
			SHA256  map[string]string `json:"sha256"`
		}
		if err := json.Unmarshal(cmd.Args, &a); err != nil {
			return err
		}
		c.handleUpdateSigned(a.Version, a.Ring, a.SHA256)
	case fleetsig.KindSecretDelivery:
		var a struct {
			CommandType string          `json:"command_type"`
			Payload     json.RawMessage `json:"payload"`
		}
		if err := json.Unmarshal(cmd.Args, &a); err != nil {
			return err
		}
		c.handleSecretDelivery(serverMsg{Type: secretdelivery.FrameSecretDelivery, CommandID: cmd.CID, CommandType: a.CommandType, Payload: a.Payload})
	case fleetsig.KindSecretMaterial:
		var a struct {
			Alg          string `json:"alg"`
			Epk          string `json:"epk"`
			Nonce        string `json:"nonce"`
			Ct           string `json:"ct"`
			ValueVersion int64  `json:"value_version"`
			RPKSHA256    string `json:"rpk_sha256"`
		}
		if err := json.Unmarshal(cmd.Args, &a); err != nil {
			return err
		}
		if a.ValueVersion < 0 || a.ValueVersion > 1<<32-1 {
			return errors.New("value_version does not fit the delivery frame")
		}
		c.handleSecretMaterialSigned(serverMsg{
			Type: secretdelivery.FrameSecretMaterial, CommandID: cmd.CID, Alg: a.Alg, Epk: a.Epk, Nonce: a.Nonce,
			Ct: a.Ct, ValueVersion: uint32(a.ValueVersion),
		}, a.RPKSHA256)
	default:
		return fmt.Errorf("no handler for kind %q", cmd.Kind)
	}
	return nil
}

// handleSecretMaterialSigned routes a verified secret_material, bound to the
// recipient key hash the envelope carries.
func (c *Client) handleSecretMaterialSigned(msg serverMsg, rpkSHA256 string) {
	if c.secretDelivery == nil {
		log.Printf("ws: %s ignored: host secret delivery is not initialised", msg.Type)
		return
	}
	c.secretDelivery.DeliverMaterial(secretdelivery.MaterialAnswer{
		CommandID: msg.CommandID,
		Material: secretdelivery.SealedMaterial{
			Alg: msg.Alg, Epk: msg.Epk, Nonce: msg.Nonce, Ct: msg.Ct, ValueVersion: msg.ValueVersion,
		},
		RecipientKeySHA256: rpkSHA256,
	})
}

// handleUpdateSigned runs a commanded self-update: the SHA-256 of the binary and
// the persisted minimum version come from the verified state, not from the bucket.
func (c *Client) handleUpdateSigned(version string, ring int, sha map[string]string) {
	if !hasCapability(c.effectiveCaps(), "agent:update") {
		log.Printf("ws: update: version=%q denied — agent lacks agent:update capability", trimLog(version))
		c.sendUpdateResult("blocked", c.agentVersion, version, "denied: agent lacks agent:update capability grant")
		return
	}
	go func() {
		// An update that cannot replace the binary must not even start draining
		// (typically a unit with ProtectSystem=full and no write path for it).
		if err := update.CheckBinaryDirWritable(); err != nil {
			log.Printf("ws: update: version=%q failed: binary_dir_read_only: %v", trimLog(version), err)
			c.sendUpdateResult("failed", c.agentVersion, version, "binary_dir_read_only")
			return
		}
		end := c.beginDrain()
		defer end() // on EVERY return path
		// Interactive terminal sessions get a CLOSE(agent_updating) and their units stopped BEFORE the binary is replaced.
		c.shellCloseAll(shell.CodeAgentUpdating, false)
		c.waitIdle(drainWait)

		pin := update.PinnedRelease{SHA256: sha["linux-"+runtime.GOARCH]}
		if c.fleet != nil {
			pin.MinVersion = c.fleet.MinVersion()
		}
		updater := update.New(c.agentVersion, c.cfg.AgentID)
		updated, newVersion, err := updater.CheckAndApplyPinned(context.Background(), version, ring, pin)
		switch {
		case errors.Is(err, update.ErrDowngrade):
			log.Printf("ws: update: version=%q failed: %s: %v", trimLog(version), fleetsig.DowngradeRefused, err)
			c.sendUpdateResult("failed", c.agentVersion, version, string(fleetsig.DowngradeRefused))
			return
		case errors.Is(err, update.ErrHashMismatch):
			log.Printf("ws: update: version=%q failed: %s: %v", trimLog(version), fleetsig.UpdateHashMismatch, err)
			c.sendUpdateResult("failed", c.agentVersion, version, string(fleetsig.UpdateHashMismatch))
			return
		case err != nil:
			log.Printf("ws: update: version=%q failed: %v", trimLog(version), err)
			c.sendUpdateResult("failed", c.agentVersion, version, err.Error())
			return
		case !updated:
			log.Printf("ws: update: version=%q no-op (already at %s)", trimLog(version), newVersion)
			c.sendUpdateResult("skipped", c.agentVersion, newVersion, "")
			return
		}
		log.Printf("ws: update: applied %s -> %s", c.agentVersion, newVersion)
		c.sendUpdateResult("applied", c.agentVersion, newVersion, "")
		select {
		case c.restartRequested <- struct{}{}:
		default:
		}
	}()
}

// ---- command_status --------------------------------------------------------------

func (c *Client) kickStatus() {
	select {
	case c.statusKick <- struct{}{}:
	default:
	}
}

// sendStatus writes one command_status frame.
func (c *Client) sendStatus() {
	if c.fleet == nil {
		return
	}
	if err := c.writeFrame(c.statusFrame()); err != nil && !errors.Is(err, errNotConnected) {
		log.Printf("ws: command_status: send failed: %v", err)
	}
}

// runStatusLoop reports the agent's command state to the backend (through the
// gateway, which only relays it): right after connecting, every ten minutes, every
// minute while the state needs attention (a refused trust/caps/probes frame, an
// expired lease, a reset or degraded state) and right after a refusal (at most ten
// per minute, the rest is folded into the next report). The report is a hint, never
// proof: the backend must not derive anything privileged from it.
func (c *Client) runStatusLoop(ctx context.Context) {
	if c.fleet == nil {
		return
	}
	c.sendStatus()
	last := time.Now()
	var burst []time.Time
	tick := time.NewTicker(statusLoopTick)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.statusKick:
			now := time.Now()
			keep := burst[:0]
			for _, t := range burst {
				if now.Sub(t) < time.Minute {
					keep = append(keep, t)
				}
			}
			burst = keep
			if len(burst) >= statusMaxPerMinute {
				continue // folded into the next periodic report
			}
			burst = append(burst, now)
			c.sendStatus()
			last = now
		case <-tick.C:
			every := statusInterval
			if !c.fleet.Healthy() {
				every = statusUnhealthyEvery
			}
			if time.Since(last) >= every {
				c.sendStatus()
				last = time.Now()
			}
		}
	}
}
