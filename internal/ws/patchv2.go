package ws

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sencai/sencai-agent/internal/config"
	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/patchjournal"
	"github.com/sencai/sencai-agent/internal/patchv2"
	"github.com/sencai/sencai-agent/internal/restartneeded"
	"github.com/sencai/sencai-agent/internal/window"
)

// Patch v2 handlers (controlled fix, fix-design 8.4, 8.5, 8.9). The verified command reaches
// them only through dispatchSigned: the three kinds have no unsigned form. They run on
// c.rootContext(), never on the connection context, so a reconnect does not cancel anything.
//
// patch_preview simulates a transaction and installs nothing. patch_apply does NOT run apt in
// this process: it writes a journal and a spec, starts a detached helper
// (`sencai-agent patch-run`, internal/patchv2) and returns; the reporter in patchreport.go
// then reports whatever the journal says, across websocket drops and agent restarts. The
// handlers enforce the capability and the signed window themselves; the signature does not
// replace either check.

// Capabilities the three kinds need locally (checked against the effective set, so a lapsed
// lease or a revoked grant stops them).
const (
	capPatchPreview = "patch_management:scan"
	capPatchApply   = "patch_management:apply"
	capGateCheck    = "patch_management:gate"
)

// Stable refusal reasons (fix-design 8.2).
const (
	reasonCapabilityMissing   = "capability_missing"
	reasonNotImplemented      = "not_implemented"
	reasonUnsupportedMgr      = "unsupported_package_manager"
	reasonSpecInvalid         = "spec_invalid"
	reasonRateLimited         = "rate_limited"
	reasonHelperStartFailed   = "helper_start_failed"
	reasonBlanketUpgradeRetir = "blanket_upgrade_retired"
	reasonAnotherApply        = "another_apply_running"

	previewInterval = 10 * time.Minute
)

// fixRefusalMsg is the final message of a refused patch_apply, gate_check or legacy command
// (flat JSON; the gateway replaces agent_id with the id of the mTLS certificate).
type fixRefusalMsg struct {
	Type      string `json:"type"`
	AgentID   string `json:"agent_id"`
	CID       string `json:"cid"`
	ResultSeq int    `json:"result_seq"`
	Final     bool   `json:"final"`
	Phase     string `json:"phase,omitempty"` // gate_check_result only
	Status    string `json:"status"`
	Reason    string `json:"reason"`
}

// refuseFix reports a final refusal for the named result type: capability_missing when the
// local capability is not held, else not_implemented (the gate_check stub of VM-A07).
func (c *Client) refuseFix(msgType, cid, phase, capNeeded string) {
	reason := reasonNotImplemented
	if !hasCapability(c.effectiveCaps(), capNeeded) {
		reason = reasonCapabilityMissing
	}
	log.Printf("ws: %s: cid=%s refused: %s", msgType, trimLog(cid), reason)
	c.sendResult(msgType, fixRefusalMsg{
		Type: msgType, AgentID: c.cfg.AgentID, CID: cid, ResultSeq: 1, Final: true, Phase: phase,
		Status: "refused", Reason: reason,
	})
}

// patchState is the state of the patch v2 handlers and of the result reporter.
type patchState struct {
	mu sync.Mutex

	// seams for tests
	driverOverride func() *patchv2.Driver
	starter        *patchjournal.Starter
	probe          patchjournal.Probe
	haveApt        func() bool
	detector       *restartneeded.Detector
	policyPath     string
	logDir         string
	interval       time.Duration
	deadAfter      time.Duration
	resendEvery    time.Duration

	lastPreview time.Time

	kickOnce  sync.Once
	kickCh    chan struct{}
	resendAll chan struct{}

	dir     *patchjournal.Dir
	dirOnce sync.Once

	tracks map[string]*patchTrack

	// connGen counts the connections the client has made (patchOnConnect). The post-apply
	// rescan uses it to tell "the reports stayed on one live connection" from "the connection
	// changed while they were written" (patchreport.go, postApplyRescan).
	connGen atomic.Uint64
	// rescanConfirm is how long a connection must outlive the rescan reports before they
	// count as delivered; a seam for tests.
	rescanConfirm time.Duration
	// rescanBackoff is the pause after a rescan try that did not settle; a seam for tests.
	rescanBackoff time.Duration

	// connChanged is closed (and replaced) whenever the connection is established or lost, so a
	// waiter can stop waiting at once instead of at its timeout. Guarded by mu.
	connChanged chan struct{}
}

// patchTrack is the in-memory side of one journal.
type patchTrack struct {
	release    func() // ends the workStart of the apply (once)
	deadline   time.Time
	lastResend time.Time
	deadSince  time.Time
	synth      bool
	// starting is true while the agent is still starting the helper: the journal exists
	// before the helper does, so "no helper yet" must not read as "helper dead".
	starting bool
	// rescanning is true while a post-apply rescan of this command is in flight, so the
	// next tick does not start a second one.
	rescanning bool
	// rescanRetryAt: no new rescan try of this command before this moment.
	rescanRetryAt time.Time
}

func (c *Client) patchDir() *patchjournal.Dir {
	c.patch.dirOnce.Do(func() {
		c.patch.dir = patchjournal.NewDir(filepath.Join(filepath.Dir(c.persistPath()), patchjournal.DirName), uint32(os.Geteuid()), log.Printf)
	})
	return c.patch.dir
}

func (c *Client) patchDriver() *patchv2.Driver {
	if c.patch.driverOverride != nil {
		return c.patch.driverOverride()
	}
	return &patchv2.Driver{Run: patchv2.OSRunner{}}
}

func (c *Client) patchStarter() patchjournal.Starter {
	if c.patch.starter != nil {
		return *c.patch.starter
	}
	s := patchjournal.Starter{}
	if p := c.persistPath(); p != config.DefaultConfigPath {
		s.ConfigPath = p
	}
	return s
}

func (c *Client) aptPresent() bool {
	if c.patch.haveApt != nil {
		return c.patch.haveApt()
	}
	_, err := patchv2.LookTool("apt-get")
	return err == nil
}

func (c *Client) patchKick() chan struct{} {
	c.patch.kickOnce.Do(func() {
		c.patch.kickCh = make(chan struct{}, 1)
		c.patch.resendAll = make(chan struct{}, 1)
	})
	return c.patch.kickCh
}

// kickPatchReporter asks the reporter to run now (a new journal, a new final).
func (c *Client) kickPatchReporter() {
	select {
	case c.patchKick() <- struct{}{}:
	default:
	}
}

// patchOnConnect is called after every (re)connect: the reporter sends the current state of
// every journal that is not final and acknowledged.
func (c *Client) patchOnConnect() {
	c.patch.connGen.Add(1)
	c.patchConnChanged()
	c.patchKick()
	select {
	case c.patch.resendAll <- struct{}{}:
	default:
	}
	c.kickPatchReporter()
}

// patchConnChanged wakes everything that waits for the connection to change (connection made or lost).
func (c *Client) patchConnChanged() {
	c.patch.mu.Lock()
	if c.patch.connChanged != nil {
		close(c.patch.connChanged)
	}
	c.patch.connChanged = make(chan struct{})
	c.patch.mu.Unlock()
}

// connWatch returns the connection generation and a channel that is closed at the next change of it.
func (c *Client) connWatch() (uint64, <-chan struct{}) {
	c.patch.mu.Lock()
	defer c.patch.mu.Unlock()
	if c.patch.connChanged == nil {
		c.patch.connChanged = make(chan struct{})
	}
	return c.patch.connGen.Load(), c.patch.connChanged
}

func (c *Client) isConnected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn != nil
}

// ---- patch_preview ------------------------------------------------------------------

// previewMsg is a patch_preview_result.
type previewMsg struct {
	Type      string `json:"type"`
	AgentID   string `json:"agent_id"`
	CID       string `json:"cid"`
	ResultSeq int    `json:"result_seq"`
	Final     bool   `json:"final"`
	patchv2.PreviewResult
}

func (c *Client) sendPreview(cid string, res patchv2.PreviewResult) {
	if res.Items == nil {
		res.Items = []patchv2.ItemOutcome{}
	}
	if res.Deps == nil {
		res.Deps = []patchv2.Dep{}
	}
	if res.Held == nil {
		res.Held = []string{}
	}
	if res.ExcludedHits == nil {
		res.ExcludedHits = []string{}
	}
	log.Printf("ws: patch_preview_result: cid=%s status=%s reason=%s", trimLog(cid), res.Status, res.Reason)
	c.sendResult("patch_preview_result", previewMsg{
		Type: "patch_preview_result", AgentID: c.cfg.AgentID, CID: cid, ResultSeq: 1, Final: true, PreviewResult: res,
	})
}

func (c *Client) refusePreview(cid, reason string) {
	c.sendPreview(cid, patchv2.PreviewResult{
		Status: patchv2.StatusRefused, Reason: reason, PkgMgr: fleetsig.PkgMgrApt, GeneratedAt: time.Now().UTC().Format(time.RFC3339),
	})
}

func (c *Client) handlePatchPreview(cmd *fleetsig.Command, a fleetsig.PatchPreviewArgs) {
	done := c.workStart()
	go func() {
		defer done()
		c.runPatchPreview(c.rootContext(), cmd.CID, a)
	}()
}

func (c *Client) runPatchPreview(ctx context.Context, cid string, a fleetsig.PatchPreviewArgs) {
	if !hasCapability(c.effectiveCaps(), capPatchPreview) {
		c.refusePreview(cid, reasonCapabilityMissing)
		return
	}
	if a.PkgMgr != fleetsig.PkgMgrApt {
		c.refusePreview(cid, reasonUnsupportedMgr)
		return
	}
	if !c.aptPresent() {
		c.refusePreview(cid, reasonUnsupportedMgr)
		return
	}
	c.patch.mu.Lock()
	if !c.patch.lastPreview.IsZero() && time.Since(c.patch.lastPreview) < previewInterval {
		c.patch.mu.Unlock()
		c.refusePreview(cid, reasonRateLimited)
		return
	}
	c.patch.lastPreview = time.Now()
	c.patch.mu.Unlock()

	// A preview refreshes the package lists; it must not do that under a running apply. The
	// lock is the one in the patch directory (root only), the helper's.
	release, err := c.patchDir().TryLock()
	if err != nil {
		if errors.Is(err, patchjournal.ErrLockBusy) {
			// Refused because of an apply, not because of a preview: do not use up the allowance.
			c.patch.mu.Lock()
			c.patch.lastPreview = time.Time{}
			c.patch.mu.Unlock()
		} else {
			log.Printf("ws: patch_preview: lock file: %v", err)
		}
		c.refusePreview(cid, reasonAnotherApply)
		return
	}
	defer release()
	c.sendPreview(cid, c.patchDriver().Preview(ctx, a, time.Now))
}

// ---- patch_apply --------------------------------------------------------------------

func (c *Client) handlePatchApply(cmd *fleetsig.Command, a fleetsig.PatchApplyArgs) {
	done := c.workStart()
	go func() {
		released := false
		release := func() {
			if !released {
				released = true
				done()
			}
		}
		if !c.startPatchApply(cmd, a, release) {
			release()
		}
	}()
}

// startPatchApply runs steps 1 to 8 of fix-design 8.5.1. It returns true when the helper is
// running and the reporter owns the attempt (the reporter then calls release).
func (c *Client) startPatchApply(cmd *fleetsig.Command, a fleetsig.PatchApplyArgs, release func()) bool {
	cid := cmd.CID
	refuse := func(reason string) bool {
		c.refuseApply(cid, a, reason)
		return false
	}
	// 1. the local capability
	if !hasCapability(c.effectiveCaps(), capPatchApply) {
		return refuse(reasonCapabilityMissing)
	}
	// 2. apt only
	if a.PkgMgr != fleetsig.PkgMgrApt {
		return refuse(reasonUnsupportedMgr)
	}
	if !c.aptPresent() {
		return refuse(reasonUnsupportedMgr)
	}
	// 3. semantic validation (the decoder checked the shapes; the cid becomes a file name)
	if !patchjournal.ValidCID(cid) || len(a.Items) == 0 || a.PostScan != true || a.WindowEnd <= a.WindowStart {
		return refuse(reasonSpecInvalid)
	}
	// 4. the signed window, against the authenticated clock: a clock set back cannot reopen
	// a closed window, a clock set forward closes it early.
	if reason := window.Check(c.authenticatedNow(), a.WindowStart, a.WindowEnd, a.MinRemainingS); reason != "" {
		return refuse(reason)
	}
	// 5. the journal (the receipt) and 6. the spec
	dir := c.patchDir()
	if err := dir.Ensure(); err != nil {
		log.Printf("ws: patch_apply: cid=%s: journal directory: %v", trimLog(cid), err)
		return refuse(reasonHelperStartFailed)
	}
	if _, err := dir.ReadJournal(cid); err == nil {
		log.Printf("ws: patch_apply: cid=%s: a journal for this command exists already; ignoring the repeat", trimLog(cid))
		return false
	}
	starter := c.patchStarter()
	mode := starter.Mode()
	if mode == patchjournal.ModeUnavailable {
		log.Printf("ws: patch_apply: cid=%s: systemd runs but systemd-run is missing; refusing", trimLog(cid))
		return refuse(reasonHelperStartFailed)
	}
	helper := patchjournal.Helper{Mode: mode}
	specHelper := patchjournal.SpecHelper{Mode: mode}
	if mode == patchjournal.ModeSystemd {
		helper.Unit = patchjournal.UnitName(cid)
		specHelper.Unit = helper.Unit
	}
	now := time.Now().UTC().Format(time.RFC3339)
	j := &patchjournal.Journal{V: 1, CID: cid, Kind: "apply", CreatedAt: now, UpdatedAt: now, Helper: helper, ResultSeq: 1,
		Progress: patchjournal.Progress{Phase: patchjournal.PhaseAccepted}}
	if err := dir.WriteJournal(j); err != nil {
		log.Printf("ws: patch_apply: cid=%s: journal: %v", trimLog(cid), err)
		return refuse(reasonHelperStartFailed)
	}
	args, _ := json.Marshal(a)
	spec := &patchjournal.Spec{V: 1, CID: cid, Args: args, CreatedAt: now,
		Window: patchjournal.WindowBounds{Start: a.WindowStart, End: a.WindowEnd}, Helper: specHelper}
	if err := dir.WriteSpec(spec); err != nil {
		log.Printf("ws: patch_apply: cid=%s: spec: %v", trimLog(cid), err)
		c.finishJournal(cid, a, patchjournal.StatusRefused, reasonHelperStartFailed)
		return false
	}
	c.trackApply(cid, release, time.Now().Add(time.Duration(a.MaxRunS)*time.Second+10*time.Minute))
	c.kickPatchReporter() // the receipt goes out now
	// 7/8. the helper
	h, err := starter.Start(patchjournal.Request{CID: cid, SpecPath: filepath.Join(dir.Path(), cid+".spec.json"), StopTimeoutS: patchjournal.StopTimeoutFor(a.MaxRunS)})
	c.patch.mu.Lock()
	if t := c.patch.tracks[cid]; t != nil {
		t.starting = false
	}
	c.patch.mu.Unlock()
	if err != nil {
		log.Printf("ws: patch_apply: cid=%s: helper: %v", trimLog(cid), err)
		c.finishJournal(cid, a, patchjournal.StatusRefused, reasonHelperStartFailed)
		_ = dir.RemoveSpec(cid)
		return true // the final is journalled; the reporter releases the work counter
	}
	log.Printf("ws: patch_apply: cid=%s helper started (mode=%s unit=%s pid=%d)", trimLog(cid), h.Mode, h.Unit, h.PID)
	return true
}

func (c *Client) authenticatedNow() int64 {
	if c.fleet != nil {
		return c.fleet.AuthenticatedNow()
	}
	return time.Now().Unix()
}

// refuseApply reports a refusal. With a usable command id it is journalled as a final (so it is
// resent until acknowledged, like every result); otherwise it is sent once.
func (c *Client) refuseApply(cid string, a fleetsig.PatchApplyArgs, reason string) {
	log.Printf("ws: patch_apply: cid=%s refused: %s", trimLog(cid), reason)
	if patchjournal.ValidCID(cid) && c.patchDir().Ensure() == nil {
		if _, err := c.patchDir().ReadJournal(cid); err != nil {
			now := time.Now().UTC().Format(time.RFC3339)
			j := &patchjournal.Journal{V: 1, CID: cid, Kind: "apply", CreatedAt: now, UpdatedAt: now,
				Helper: patchjournal.Helper{Mode: helperModeNone}, ResultSeq: 1, Progress: patchjournal.Progress{Phase: patchjournal.PhaseAccepted}}
			if c.patchDir().WriteJournal(j) == nil {
				c.finishJournal(cid, a, patchjournal.StatusRefused, reason)
				return
			}
		}
	}
	c.sendResult("patch_apply_result", fixRefusalMsg{
		Type: "patch_apply_result", AgentID: c.cfg.AgentID, CID: cid, ResultSeq: 1, Final: true, Status: patchjournal.StatusRefused, Reason: reason,
	})
}

// finishJournal turns the (not yet final) journal of cid into a final result that changed
// nothing. Used before a helper exists (or when it could not be started).
func (c *Client) finishJournal(cid string, a fleetsig.PatchApplyArgs, status, reason string) {
	dir := c.patchDir()
	j, err := dir.ReadJournal(cid)
	if err != nil || j.Final {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	items := make([]patchjournal.ApplyItem, 0, len(a.Items))
	for _, it := range a.Items {
		items = append(items, patchjournal.ApplyItem{Name: it.Name, Arch: it.Arch, Status: patchjournal.ItemNotAttempted, Reason: reason})
	}
	j.Final, j.ResultSeq, j.UpdatedAt = true, j.ResultSeq+1, now
	j.Result = &patchjournal.ApplyResult{
		Status: status, Reason: reason, StartedAt: now, FinishedAt: now,
		Window: patchjournal.WindowBounds{Start: a.WindowStart, End: a.WindowEnd}, PkgMgr: fleetsig.PkgMgrApt,
		ServiceRestarts: a.ServiceRestarts, Helper: wireHelperMode(j.Helper.Mode), Items: items, DepsChanged: []patchjournal.DepChange{},
		Restart: restartneeded.Result{RebootRequiredPackages: []string{}, Units: []restartneeded.Unit{}, Unreadable: []string{"not_checked"}},
	}
	if err := dir.WriteJournal(j); err != nil {
		log.Printf("ws: patch_apply: cid=%s: final journal: %v", trimLog(cid), err)
		return
	}
	c.kickPatchReporter()
}

// helperModeNone marks, inside the journal only, a journal that never had a helper (a refusal
// of the agent main process). It is not a value of the wire vocabulary: the backend accepts
// helper "", "systemd" or "setsid" and answers 400 to anything else, so the final would never be
// acknowledged and would be resent for seven days.
const helperModeNone = "none"

// wireHelperMode is the helper member of a result on the wire.
func wireHelperMode(mode string) string {
	if mode == patchjournal.ModeSystemd || mode == patchjournal.ModeSetsid {
		return mode
	}
	return ""
}

func (c *Client) trackApply(cid string, release func(), deadline time.Time) {
	c.patch.mu.Lock()
	defer c.patch.mu.Unlock()
	if c.patch.tracks == nil {
		c.patch.tracks = map[string]*patchTrack{}
	}
	c.patch.tracks[cid] = &patchTrack{release: release, deadline: deadline, starting: true}
}

// ---- legacy retirement (fix-design 8.9) -----------------------------------------------

// handleApplyPatches answers the legacy apply_patches frame, signed (kind "patches") or
// not, with a refusal and does nothing else. The old handler ran `apt-get upgrade -y` for
// every package with no list, no window beyond an hour-and-weekday UTC match and no
// restart policy; that path is gone for good. The result_id (the signed cid) is returned as
// the cid of the refusal.
func (c *Client) handleApplyPatches(_ context.Context, msg serverMsg) {
	if msg.ResultID == "" {
		log.Printf("ws: apply_patches: missing result_id, ignoring")
		return
	}
	log.Printf("ws: apply_patches: result_id=%s refused: %s (use patch_preview and patch_apply)", trimLog(msg.ResultID), reasonBlanketUpgradeRetir)
	c.sendResult("patch_apply_result", fixRefusalMsg{
		Type: "patch_apply_result", AgentID: c.cfg.AgentID, CID: msg.ResultID, ResultSeq: 1, Final: true,
		Status: patchjournal.StatusRefused, Reason: reasonBlanketUpgradeRetir,
	})
}
