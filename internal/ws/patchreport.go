package ws

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/patchjournal"
	"github.com/sencai/sencai-agent/internal/patchv2"
	"github.com/sencai/sencai-agent/internal/restartneeded"
)

// The apply result reporter (fix-design 8.5.4, decision D16).
//
// One goroutine, started with the process, reports every journal in the patch directory to
// the gateway. It does not depend on the websocket session: when the connection is down it
// waits, and after a (re)connect it sends the current state of every journal that is not yet
// final and acknowledged. The gateway answers a final result with `result_ack`; until it does
// the final is resent every 60 s (the gateway relays results fire-and-forget otherwise, and
// nothing else tells the agent a result was lost).
//
// Because the apt run is a detached helper that writes the journal, this is all that has to
// survive a dropped websocket or an agent restart: the install never depended on either.

const (
	reportInterval   = 2 * time.Second
	finalResendEach  = 60 * time.Second
	maxJournals      = 20
	deadAfterDefault = 15 * time.Second
	unknownPIDGrace  = 60 * time.Second
	ackedRetention   = 24 * time.Hour
	unackedKeep      = 7 * 24 * time.Hour

	// A post-apply rescan counts as delivered when its reports were written on a connection
	// that is still the current one rescanConfirmAfter later; if the connection changed in
	// between, the reports may have gone into a dead socket and the rescan is repeated, at
	// most rescanMaxTries times for one command.
	rescanConfirmAfter = 90 * time.Second
	rescanMaxTries     = 5
	// rescanBackoff is the rest after a try that did not settle.
	rescanBackoff = 30 * time.Second
)

// applyProgressMsg is a non-final patch_apply_progress.
type applyProgressMsg struct {
	Type      string `json:"type"`
	AgentID   string `json:"agent_id"`
	CID       string `json:"cid"`
	ResultSeq int    `json:"result_seq"`
	Phase     string `json:"phase"`
	Done      int    `json:"done"`
	Total     int    `json:"total"`
	TS        string `json:"ts"`
	Overrun   bool   `json:"overrun,omitempty"`
}

// applyFinalMsg is the final patch_apply_result: the journal's result plus the envelope and
// post_scan, which only the agent main process can decide.
type applyFinalMsg struct {
	Type      string `json:"type"`
	AgentID   string `json:"agent_id"`
	CID       string `json:"cid"`
	ResultSeq int    `json:"result_seq"`
	Final     bool   `json:"final"`
	patchjournal.ApplyResult
	PostScan string `json:"post_scan"`
}

func (c *Client) patchInterval() time.Duration {
	if c.patch.interval > 0 {
		return c.patch.interval
	}
	return reportInterval
}

// runPatchReporter runs until ctx ends. A tick failure is logged and never ends it.
func (c *Client) runPatchReporter(ctx context.Context) {
	c.patchKick()
	c.patchRecoverOnStart()
	t := time.NewTicker(c.patchInterval())
	defer t.Stop()
	for {
		c.patchTick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-c.patch.kickCh:
		}
	}
}

// patchRecoverOnStart removes a policy-rc.d a dead helper left behind: a power loss or a
// SIGKILL must not leave the host with service restarts disabled for good.
func (c *Client) patchRecoverOnStart() {
	path := c.patch.policyPath
	if path == "" {
		path = patchjournal.PolicyRCPath
	}
	removed, err := patchjournal.CleanStalePolicyRC(path, func(cid string) bool {
		j, jerr := c.patchDir().ReadJournal(cid)
		if jerr != nil || j.Final {
			return false
		}
		return c.patchProbe().Alive(j.Helper) != patchjournal.Dead
	})
	switch {
	case err != nil:
		log.Printf("ws: patch: cannot clean a stale %s: %v", path, err)
	case removed:
		log.Printf("ws: patch: removed a stale %s left by a helper that is gone", path)
	}
}

func (c *Client) patchProbe() patchjournal.Probe { return c.patch.probe }

func (c *Client) finalResendEvery() time.Duration {
	if c.patch.resendEvery > 0 {
		return c.patch.resendEvery
	}
	return finalResendEach
}

func (c *Client) patchDeadAfter() time.Duration {
	if c.patch.deadAfter > 0 {
		return c.patch.deadAfter
	}
	return deadAfterDefault
}

// patchTick looks at every journal once. It first prunes what is delivered or expired and
// releases the work counter of every final, whatever the number of journals; then it reports at
// most maxJournals of what still needs reporting, in this order: journals that are not final
// first, then finals the gateway has not acknowledged, each newest first. The order is what
// keeps a new apply from waiting behind old journals (a directory listing is sorted by random
// command id, so "the first 20" would be arbitrary).
func (c *Client) patchTick(ctx context.Context) {
	dir := c.patchDir()
	cids, err := dir.List()
	if err != nil {
		if !strings.Contains(err.Error(), "no such file") {
			log.Printf("ws: patch: cannot list %s: %v", dir.Path(), err)
		}
		return
	}
	resendAll := false
	if c.isConnected() {
		select {
		case <-c.patch.resendAll:
			resendAll = true
		default:
		}
	}
	type cand struct {
		cid     string
		pending int // 0 = not final, 1 = final not acknowledged
		updated time.Time
	}
	var cands []cand
	now := time.Now()
	for _, cid := range cids {
		if ctx.Err() != nil {
			return
		}
		j, err := dir.ReadJournal(cid)
		if err != nil {
			continue
		}
		c.patch.mu.Lock()
		ack, aerr := dir.ReadAck(cid)
		c.patch.mu.Unlock()
		if aerr != nil {
			log.Printf("ws: patch: cid=%s: ack file: %v", trimLog(cid), aerr)
			continue
		}
		if j.Final {
			c.releaseTrack(cid)
			if c.retireJournal(cid, j, ack, now) {
				continue
			}
			if ack.AckedSeq >= j.ResultSeq && !rescanOwed(ack) {
				continue // delivered: nothing to report, kept for the log until retired
			}
		}
		k := cand{cid: cid, updated: parseTime(j.UpdatedAt)}
		if j.Final {
			k.pending = 1
		}
		cands = append(cands, k)
	}
	sort.SliceStable(cands, func(a, b int) bool {
		if cands[a].pending != cands[b].pending {
			return cands[a].pending < cands[b].pending
		}
		return cands[a].updated.After(cands[b].updated)
	})
	for i, k := range cands {
		if i >= maxJournals || ctx.Err() != nil {
			break
		}
		c.reportOne(ctx, k.cid, resendAll)
	}
}

// retireJournal removes a final journal that was delivered more than ackedRetention ago, or that
// nobody acknowledged for unackedKeep. It reports whether the journal is gone.
func (c *Client) retireJournal(cid string, j *patchjournal.Journal, ack patchjournal.Ack, now time.Time) bool {
	dir := c.patchDir()
	if ack.AckedSeq >= j.ResultSeq {
		// delivered: kept 24 h for the log, then forgotten
		if at := parseTime(ack.AckedAt); !at.IsZero() && now.Sub(at) > ackedRetention {
			_ = dir.Remove(cid)
			c.forgetTrack(cid)
			return true
		}
		return false
	}
	if upd := parseTime(j.UpdatedAt); !upd.IsZero() && now.Sub(upd) > unackedKeep {
		log.Printf("ws: patch: cid=%s: final result never acknowledged in %s, forgetting it", trimLog(cid), unackedKeep)
		_ = dir.Remove(cid)
		c.forgetTrack(cid)
		return true
	}
	return false
}

func (c *Client) trackOf(cid string) *patchTrack {
	c.patch.mu.Lock()
	defer c.patch.mu.Unlock()
	if c.patch.tracks == nil {
		c.patch.tracks = map[string]*patchTrack{}
	}
	t := c.patch.tracks[cid]
	if t == nil {
		t = &patchTrack{}
		c.patch.tracks[cid] = t
	}
	return t
}

func (c *Client) releaseTrack(cid string) {
	c.patch.mu.Lock()
	t := c.patch.tracks[cid]
	c.patch.mu.Unlock()
	if t != nil && t.release != nil {
		t.release()
		t.release = nil
	}
}

func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

func (c *Client) reportOne(ctx context.Context, cid string, resendAll bool) {
	dir := c.patchDir()
	j, err := dir.ReadJournal(cid)
	if err != nil {
		return
	}
	c.patch.mu.Lock()
	ack, err := dir.ReadAck(cid)
	c.patch.mu.Unlock()
	if err != nil {
		log.Printf("ws: patch: cid=%s: ack file: %v", trimLog(cid), err)
		return
	}
	tr := c.trackOf(cid)
	now := time.Now()

	if !j.Final {
		// The work counter of an apply is released after max_run_s + 10 minutes even if the
		// helper still runs, so a hung install cannot hold a self-update off for ever.
		if tr.release != nil && !tr.deadline.IsZero() && now.After(tr.deadline) {
			c.releaseTrack(cid)
		}
		if c.checkLiveness(ctx, j, tr, now) {
			return // an interrupted final is being written; the next tick reports it
		}
	} else {
		c.releaseTrack(cid)
		if c.retireJournal(cid, j, ack, now) {
			return
		}
		if ack.AckedSeq >= j.ResultSeq {
			// The gateway has the final, which proves the connection works: only now is the
			// rescan worth running (a rescan sent before the ack went into a socket nobody
			// had confirmed).
			c.startRescan(ctx, cid, ack)
			return
		}
	}

	if !c.isConnected() {
		return
	}
	due := resendAll || j.ResultSeq > ack.LastSentSeq ||
		(j.Final && ack.AckedSeq < j.ResultSeq && now.Sub(tr.lastResend) >= c.finalResendEvery())
	if !due {
		return
	}

	if j.Final && ack.PostScan == "" {
		// Decided once, when the final is first sent, and reused by every resend.
		ack.PostScan = "skipped"
		if c.postScanPossible() {
			ack.PostScan = "scheduled"
		}
	}
	var msg any
	if j.Final && j.Result != nil {
		msg = applyFinalMsg{Type: "patch_apply_result", AgentID: c.cfg.AgentID, CID: cid, ResultSeq: j.ResultSeq, Final: true,
			ApplyResult: *normaliseResult(j.Result), PostScan: ack.PostScan}
	} else {
		msg = applyProgressMsg{Type: "patch_apply_progress", AgentID: c.cfg.AgentID, CID: cid, ResultSeq: j.ResultSeq,
			Phase: j.Progress.Phase, Done: j.Progress.Done, Total: j.Progress.Total, TS: j.UpdatedAt, Overrun: j.Progress.Overrun}
	}
	if err := c.writeFrame(msg); err != nil {
		return // not connected or the write failed: nothing is recorded as sent
	}
	tr.lastResend = now
	c.patch.mu.Lock()
	cur, _ := dir.ReadAck(cid) // an ack that arrived meanwhile must not be lost
	cur.LastSentSeq = j.ResultSeq
	cur.PostScan = ack.PostScan
	werr := dir.WriteAck(cid, cur)
	c.patch.mu.Unlock()
	if werr != nil {
		log.Printf("ws: patch: cid=%s: ack file: %v", trimLog(cid), werr)
	}
}

func (c *Client) forgetTrack(cid string) {
	c.patch.mu.Lock()
	delete(c.patch.tracks, cid)
	c.patch.mu.Unlock()
}

// normaliseResult makes sure no array of the wire message is null.
func normaliseResult(r *patchjournal.ApplyResult) *patchjournal.ApplyResult {
	out := *r
	out.Helper = wireHelperMode(out.Helper) // journals written before this fix may say "none"
	if out.Items == nil {
		out.Items = []patchjournal.ApplyItem{}
	}
	if out.DepsChanged == nil {
		out.DepsChanged = []patchjournal.DepChange{}
	}
	if out.Restart.RebootRequiredPackages == nil {
		out.Restart.RebootRequiredPackages = []string{}
	}
	if out.Restart.Units == nil {
		out.Restart.Units = []restartneeded.Unit{}
	}
	return &out
}

// handleResultAck records an acknowledgement. It is unsigned: whoever controls the gateway
// can forge one, which at worst stops a resend; it grants and changes nothing else.
func (c *Client) handleResultAck(data []byte) {
	var a struct {
		Kind string `json:"kind"`
		CID  string `json:"cid"`
		Seq  int    `json:"seq"`
	}
	if json.Unmarshal(data, &a) != nil || a.Kind != "patch_apply_result" || !patchjournal.ValidCID(a.CID) || a.Seq < 1 {
		return
	}
	dir := c.patchDir()
	j, err := dir.ReadJournal(a.CID)
	if err != nil || a.Seq > j.ResultSeq {
		return // unknown command, or an ack for a result this agent never produced
	}
	c.patch.mu.Lock()
	defer c.patch.mu.Unlock()
	ack, err := dir.ReadAck(a.CID)
	if err != nil || a.Seq <= ack.AckedSeq {
		return
	}
	ack.AckedSeq = a.Seq
	if j.Final && a.Seq >= j.ResultSeq {
		ack.AckedAt = time.Now().UTC().Format(time.RFC3339)
		log.Printf("ws: patch: cid=%s: final result seq=%d acknowledged by the gateway", trimLog(a.CID), a.Seq)
	}
	if err := dir.WriteAck(a.CID, ack); err != nil {
		log.Printf("ws: patch: cid=%s: ack file: %v", trimLog(a.CID), err)
	}
}

// ---- rescan ---------------------------------------------------------------------------

// postScanPossible: both scans can be requested, i.e. the agent holds inventory:scan and
// patch_management:scan and cmd/start registered the runners.
func (c *Client) postScanPossible() bool {
	caps := c.effectiveCaps()
	for name, need := range scanCapability {
		if !hasCapability(caps, need) || c.scans.get(name) == nil {
			return false
		}
	}
	return true
}

// rescanOwed: the final is acknowledged but the rescan it announced has not been confirmed.
func rescanOwed(ack patchjournal.Ack) bool { return ack.PostScan == "scheduled" && !ack.Scanned }

func (c *Client) rescanConfirmDelay() time.Duration {
	if c.patch.rescanConfirm > 0 {
		return c.patch.rescanConfirm
	}
	return rescanConfirmAfter
}

// startRescan starts the post-apply rescan of an acknowledged final, once, in its own goroutine
// (a patch scan can take minutes and the reporter loop must keep serving the other journals).
//
// Why the rescan waits for the acknowledgement and is verified afterwards (a live test on
// 2026-11-10): when the websocket silently died during an apply, the final was written into the
// dead socket, the rescan was requested right after it, and the two scan reports went the same
// way. After the reconnect the final was resent and acknowledged, but the rescan was already
// marked done, so the host waited in post_scan until the agent was restarted. Scan reports have
// no acknowledgement of their own, so "delivered" means: written on a connection that is still
// the current one rescanConfirmDelay later. If the connection changed meanwhile, the rescan is
// repeated, at most rescanMaxTries times; after that the daily scan is the fallback.
func (c *Client) startRescan(ctx context.Context, cid string, ack patchjournal.Ack) {
	if !rescanOwed(ack) || !c.isConnected() {
		return
	}
	// Without both scan capabilities (the leased set arrives after the connection, so right after an
	// agent restart it may not be there yet) and both runners nothing can be requested: wait, and do
	// not use up a try on it.
	if !c.postScanPossible() {
		return
	}
	t := c.trackOf(cid)
	c.patch.mu.Lock()
	if t.rescanning || time.Now().Before(t.rescanRetryAt) {
		c.patch.mu.Unlock()
		return
	}
	t.rescanning = true
	c.patch.mu.Unlock()
	go func() {
		defer func() {
			c.patch.mu.Lock()
			t.rescanning = false
			c.patch.mu.Unlock()
		}()
		if delay := c.runRescan(ctx, cid); delay > 0 {
			c.patch.mu.Lock()
			t.rescanRetryAt = time.Now().Add(delay)
			c.patch.mu.Unlock()
		}
	}()
}

func (c *Client) rescanBackoffDelay() time.Duration {
	if c.patch.rescanBackoff > 0 {
		return c.patch.rescanBackoff
	}
	return rescanBackoff
}

// countRescanTry records one finished try; false when the ack file could not be written.
func (c *Client) countRescanTry(cid string, closeIt bool) (tries int, ok bool) {
	dir := c.patchDir()
	c.patch.mu.Lock()
	defer c.patch.mu.Unlock()
	if _, err := dir.ReadJournal(cid); err != nil {
		return 0, true // retired meanwhile: do not leave an ack file behind
	}
	ack, err := dir.ReadAck(cid)
	if err != nil {
		log.Printf("ws: patch: cid=%s: ack file: %v", trimLog(cid), err)
		return 0, false
	}
	ack.ScanTries++
	if closeIt {
		ack.Scanned = true
	}
	if err := dir.WriteAck(cid, ack); err != nil {
		log.Printf("ws: patch: cid=%s: ack file: %v", trimLog(cid), err)
		return 0, false
	}
	return ack.ScanTries, true
}

// runRescan makes one try and returns how long the command should rest before the next one (0: no
// rest needed). A try is counted (ScanTries) only when a scan was really requested, ran to its end
// and the connection was up afterwards; a try that was cut short by the shutdown, by a lost
// connection or by missing capabilities costs nothing.
func (c *Client) runRescan(ctx context.Context, cid string) time.Duration {
	dir := c.patchDir()
	c.patch.mu.Lock()
	ack, err := dir.ReadAck(cid)
	if err != nil || !rescanOwed(ack) {
		c.patch.mu.Unlock()
		return 0
	}
	if ack.ScanTries >= rescanMaxTries {
		// Real tries are used up. The close must reach the disk, otherwise this branch would run again
		// on every tick: when it cannot be written, rest instead.
		ack.Scanned = true
		werr := dir.WriteAck(cid, ack)
		c.patch.mu.Unlock()
		if werr != nil {
			log.Printf("ws: patch: cid=%s: ack file: %v (retrying in %s)", trimLog(cid), werr, c.rescanBackoffDelay())
			return c.rescanBackoffDelay()
		}
		log.Printf("ws: patch: cid=%s: the post-apply rescan could not be confirmed on a stable connection in %d tries, leaving it to the next scheduled scan", trimLog(cid), rescanMaxTries)
		return 0
	}
	tries := ack.ScanTries + 1
	c.patch.mu.Unlock()

	gen, changed := c.connWatch()
	stable := func() bool { return c.isConnected() && c.patch.connGen.Load() == gen }
	requested, done := c.PostApplyRescan(ctx)
	switch {
	case ctx.Err() != nil:
		return 0
	case !requested || !done:
		return c.rescanBackoffDelay() // capabilities went away, or a run did not finish: not a try
	case !c.isConnected():
		return c.rescanBackoffDelay() // the reports were spooled; the next connection decides, no try is used
	}
	if stable() {
		// A drop of the connection ends the wait at once; the delay is only the upper bound.
		select {
		case <-ctx.Done():
			return 0
		case <-changed:
		case <-time.After(c.rescanConfirmDelay()):
		}
	}
	if !stable() {
		if !c.isConnected() {
			return c.rescanBackoffDelay() // down now: the next connection starts a fresh try, none is used
		}
		if _, ok := c.countRescanTry(cid, false); !ok {
			return c.rescanBackoffDelay()
		}
		log.Printf("ws: patch: cid=%s: the connection changed while the post-apply rescan was reported (try %d of %d), it will be repeated", trimLog(cid), tries, rescanMaxTries)
		return c.rescanBackoffDelay()
	}
	if _, ok := c.countRescanTry(cid, true); !ok {
		return c.rescanBackoffDelay()
	}
	log.Printf("ws: patch: cid=%s: post-apply rescan reported on a stable connection (try %d)", trimLog(cid), tries)
	return 0
}

// PostApplyRescan asks for a fresh inventory and a fresh patch scan after an apply and waits
// until both runs that answer the request have ended and handed their reports to the upload.
// It goes through the scanrun.Runner objects cmd/start registered (the daily timer and the
// on-demand scan command use the same ones), never through the collectors directly: two scans
// of one kind must not run side by side, and a request that arrives while one runs queues
// exactly one follow-up that starts after the request (internal/scanrun), which is the scan
// whose collected_at can be later than the apply. requested is false unless both scans could be asked
// for (a capability or runner is missing); done is true when every run that was asked for ended
// before ctx did.
func (c *Client) PostApplyRescan(ctx context.Context) (requested, done bool) {
	caps := c.effectiveCaps()
	var wg sync.WaitGroup
	var nreq, incomplete atomic.Int32
	for _, name := range []string{fleetsig.ScanInventory, fleetsig.ScanPatches} {
		need := scanCapability[name]
		r := c.scans.get(name)
		switch {
		case !hasCapability(caps, need):
			log.Printf("ws: patch: post-apply %s scan not requested: agent lacks %s", name, need)
		case r == nil:
			log.Printf("ws: patch: post-apply %s scan not requested: no runner registered", name)
		default:
			nreq.Add(1)
			wg.Add(1)
			go func(name string) {
				defer wg.Done()
				out, done := r.RequestWait(ctx)
				log.Printf("ws: patch: post-apply %s scan requested (%s), finished=%v", name, out, done)
				if !done {
					incomplete.Add(1)
				}
			}(name)
		}
	}
	wg.Wait()
	return nreq.Load() == 2, incomplete.Load() == 0
}

// ---- liveness and synthesis ------------------------------------------------------------

// checkLiveness decides whether the helper of a non-final journal is dead. It returns true
// when it started writing an `interrupted` final.
func (c *Client) checkLiveness(ctx context.Context, j *patchjournal.Journal, tr *patchTrack, now time.Time) bool {
	c.patch.mu.Lock()
	starting, synth := tr.starting, tr.synth
	c.patch.mu.Unlock()
	if starting {
		return false
	}
	live := c.patchProbe().Alive(j.Helper)
	if live == patchjournal.Unknown && j.Helper.Mode == patchjournal.ModeSetsid && j.Helper.PID == 0 {
		// The helper has not recorded its pid. Give it a minute from the last journal write.
		if upd := parseTime(j.UpdatedAt); !upd.IsZero() && now.Sub(upd) > unknownPIDGrace {
			live = patchjournal.Dead
		}
	}
	if j.Helper.Mode == helperModeNone {
		return false
	}
	if live != patchjournal.Dead {
		tr.deadSince = time.Time{}
		return false
	}
	if tr.deadSince.IsZero() {
		tr.deadSince = now
		return false
	}
	if now.Sub(tr.deadSince) < c.patchDeadAfter() || synth {
		return false
	}
	c.patch.mu.Lock()
	tr.synth = true
	c.patch.mu.Unlock()
	go c.synthesiseInterrupted(ctx, j.CID)
	return true
}

// synthesiseInterrupted writes the final result of a helper that is proven dead: it exited
// without writing one (power loss, OOM kill, SIGKILL). The host may be mid-install, so the
// result carries `dpkg --audit` and the restart facts, and no automatic repair is attempted.
func (c *Client) synthesiseInterrupted(ctx context.Context, cid string) {
	defer func() {
		c.patch.mu.Lock()
		if t := c.patch.tracks[cid]; t != nil {
			t.synth = false
		}
		c.patch.mu.Unlock()
	}()
	dir := c.patchDir()
	j, err := dir.ReadJournal(cid)
	if err != nil || j.Final {
		return
	}
	audit := ""
	if o, err := (patchv2.OSRunner{}).Run(ctx, patchv2.Cmd{Name: "dpkg", Args: []string{"--audit"}}); err != nil {
		audit = "dpkg --audit could not be run: " + err.Error()
	} else {
		audit = strings.TrimSpace(o.Stdout + o.Stderr)
		if len(audit) > 4096 {
			audit = audit[:4096]
		}
	}
	det := c.patch.detector
	if det == nil {
		d := restartneeded.NewHost(patchv2.CompareVersions)
		det = &d
	}
	restart := det.Detect(ctx)

	res := &patchjournal.ApplyResult{
		Status: patchjournal.StatusInterrupted, Reason: "helper_exited", PkgMgr: fleetsig.PkgMgrApt, Helper: wireHelperMode(j.Helper.Mode),
		StartedAt: j.CreatedAt, FinishedAt: time.Now().UTC().Format(time.RFC3339), Items: []patchjournal.ApplyItem{},
		DepsChanged: []patchjournal.DepChange{}, DpkgAudit: audit, Restart: restart,
	}
	if spec, err := dir.ReadSpec(cid); err == nil {
		res.Window = spec.Window
		if a, err := fleetsig.DecodePatchApplyArgs(spec.Args); err == nil {
			res.ServiceRestarts = a.ServiceRestarts
			for _, it := range a.Items {
				res.Items = append(res.Items, patchjournal.ApplyItem{Name: it.Name, Arch: it.Arch, Status: patchjournal.ItemNotAttempted, Reason: "helper_exited"})
			}
			res.FinishedAfterWindow = time.Now().Unix() > a.WindowEnd
		}
	}
	res.OutputExcerpt = c.helperLogTail(cid)

	// Re-read: the helper may have finished in the meantime (it is only presumed dead
	// until the final is written).
	if cur, err := dir.ReadJournal(cid); err != nil || cur.Final {
		return
	} else {
		j = cur
	}
	j.Final, j.Result, j.ResultSeq, j.UpdatedAt = true, res, j.ResultSeq+1, time.Now().UTC().Format(time.RFC3339)
	if err := dir.WriteJournal(j); err != nil {
		log.Printf("ws: patch: cid=%s: cannot write the interrupted result: %v", trimLog(cid), err)
		return
	}
	log.Printf("ws: patch: cid=%s: the helper is gone without a result; reported as interrupted", trimLog(cid))
	_ = dir.RemoveSpec(cid)
	c.patchRecoverOnStart()
	c.kickPatchReporter()
}

// helperLogTail returns the last 8 KiB of the helper's log file, if there is one.
func (c *Client) helperLogTail(cid string) string {
	dir := c.patch.logDir
	if dir == "" {
		dir = "/var/log"
	}
	f, err := os.OpenFile(filepath.Join(dir, "sencai-patch-"+cid[:8]+".log"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return ""
	}
	const keep = 8 << 10
	if st.Size() > keep {
		if _, err := f.Seek(st.Size()-keep, io.SeekStart); err != nil {
			return ""
		}
	}
	b, _ := io.ReadAll(io.LimitReader(f, keep))
	return strings.ToValidUTF8(strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' && r != '\t' {
			return ' '
		}
		return r
	}, string(b)), "?")
}
