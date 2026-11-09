package patchv2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/patchjournal"
	"github.com/sencai/sencai-agent/internal/restartneeded"
	"github.com/sencai/sencai-agent/internal/window"
)

// Reasons only the helper produces (fix-design 8.2).
const (
	ReasonAnotherApply = "another_apply_running"
	ReasonSpecInvalid  = "spec_invalid"
	ReasonHelperStart  = "helper_start_failed"
	// ReasonTransactionChanged: the transaction apt would run right before the install is not the
	// one that was simulated and approved (a repository or the installed set moved in between).
	ReasonTransactionChanged = "transaction_changed"
	// ReasonTransactionExceeded: after the install, a package outside the simulated transaction
	// had changed (installed, removed or another version). Reported as failed, not refused: the
	// install ran.
	ReasonTransactionExceeded = "transaction_exceeded"
	// ReasonStopped: the helper was asked to stop (SIGTERM, SIGINT, SIGHUP) before the install
	// began, so it did not begin.
	ReasonStopped = "helper_stopped"
)

// MaxReportedDeps is the most dependency changes a result carries; the backend keeps 400 and
// counts the rest as dropped, so the agent cuts there itself (the approval allows 400 names).
const MaxReportedDeps = 400

// Limits and defaults of the helper.
const (
	outputTail      = 64 << 10
	specMaxAge      = 300 * time.Second
	updateBudget    = 300 * time.Second
	minFreeBytes    = 200 << 20
	logRetention    = 14 * 24 * time.Hour
	dpkgAuditMax    = 4 << 10
	defaultProgress = 3 * time.Second
	// DefaultLockWait is how long a real helper waits for the patch lock (a scan's apt-get update
	// can take up to two minutes); lockPoll is the interval of the attempts.
	DefaultLockWait = 150 * time.Second
	lockPoll        = 2 * time.Second
	// overrunEvery is how often the overrun progress is written again once max_run_s is
	// exceeded (it is written at once when the overrun is first seen).
	overrunEvery = 60 * time.Second
)

// Helper is the detached process `sencai-agent patch-run --spec <path>` (fix-design 8.5.3):
// it takes the signed args from the spec, simulates the transaction again, installs exactly
// the packages it simulated and writes its progress and its final result to the journal.
// Nothing here talks to the gateway: the agent reports whatever is in the journal.
//
// The package manager is never signalled. max_run_s is a detection ceiling: past it the
// helper only records overrun, because a killed dpkg leaves half-configured packages and the
// graceful behaviour of apt on SIGTERM is not verified (decision D11).
//
// A stop request (SIGTERM, SIGINT, SIGHUP) is recorded. Before the install begins it ends the
// run with a refusal that changed nothing (helper_stopped); once apt runs it is only noted in the
// output: the helper finishes the transaction, verifies it, writes the result and exits.
type Helper struct {
	Dir *patchjournal.Dir
	Run Runner
	// The patch lock is Dir's own lock file (patchjournal.LockName), not a file in a world
	// writable directory.
	PolicyRCPath string // /usr/sbin/policy-rc.d
	LogDir       string // /var/log
	Now          func() time.Time
	FreeBytes    func(path string) (uint64, error)
	Detector     restartneeded.Detector
	// Install runs the install command to completion, writing its combined output to out. It
	// must outlive every context. The default execs apt-get in the fixed PATH and environment.
	Install     func(argv []string, env []string, out io.Writer) (int, error)
	RequireRoot bool
	// LockWait is how long the helper waits for the patch lock before it refuses with
	// another_apply_running. A patch scan or a preview holds the same lock for a while; an apply that
	// merely coincides with one must not be refused. 0 = do not wait. The wait ends early on a stop
	// request or when the signed window no longer allows the start.
	LockWait time.Duration
	// Sleep waits between lock attempts (default time.Sleep; tests replace it).
	Sleep func(time.Duration)
	// ProgressTick is how often progress and the overrun check are written (default 3 s).
	ProgressTick time.Duration
	Logf         func(format string, args ...any)
}

// NewHelper returns the Helper for the real host over the journal directory dir.
func NewHelper(dir *patchjournal.Dir) *Helper {
	return &Helper{
		Dir: dir, Run: OSRunner{}, PolicyRCPath: patchjournal.PolicyRCPath,
		LogDir: "/var/log", Now: time.Now, FreeBytes: statfsFree, Detector: restartneeded.NewHost(CompareVersions),
		Install: runInstall, RequireRoot: true, Logf: log.Printf, LockWait: DefaultLockWait,
	}
}

func statfsFree(path string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// runInstall execs apt-get install. exec.Command, not CommandContext: nothing may cancel it.
func runInstall(argv []string, env []string, out io.Writer) (int, error) {
	path, err := LookTool("apt-get")
	if err != nil {
		return -1, err
	}
	cmd := exec.Command(path, argv...)
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = out, out
	err = cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &ee):
		return ee.ExitCode(), nil
	}
	return -1, err
}

func (h *Helper) logf(format string, args ...any) {
	if h.Logf != nil {
		h.Logf(format, args...)
	}
}

var reSpecFile = regexp.MustCompile(`^([a-z0-9]{24,32})\.spec\.json$`)

// run is the state of one helper execution.
type run struct {
	h       *Helper
	cid     string
	spec    *patchjournal.Spec
	args    fleetsig.PatchApplyArgs
	w       *jwriter
	started time.Time
	drv     *Driver

	verdict *Verdict
	tail    *tailBuffer
	restart restartneeded.Result
	// effective service restart policy
	svcEffective string
	overran      bool
	// exceeded names the packages outside the simulated transaction that the install changed.
	exceeded []string
	// stop is the first stop signal received ("" = none).
	stop atomic.Value
}

func sigName(s os.Signal) string {
	switch s {
	case syscall.SIGTERM:
		return "SIGTERM"
	case syscall.SIGINT:
		return "SIGINT"
	case syscall.SIGHUP:
		return "SIGHUP"
	}
	return s.String()
}

func (r *run) stopSignal() string {
	s, _ := r.stop.Load().(string)
	return s
}

// Main runs the helper for the spec at specPath and returns the process exit code: 0 when a
// final result is in the journal, non-zero when nothing could be reported (the agent then
// synthesises "interrupted" once it has proved the helper dead).
func (h *Helper) Main(specPath string) int {
	if h.RequireRoot && os.Geteuid() != 0 {
		h.logf("patch-run: refusing to run: not root")
		return 2
	}
	r, done, code, err := h.load(specPath)
	if err != nil {
		h.logf("patch-run: %v", err)
		return 1
	}
	if done {
		return code
	}
	// Termination signals never reach apt or dpkg (they are not forwarded; the install is a
	// separate process the helper only waits for). They are recorded and honoured at the one
	// point where nothing has been changed yet; after that the helper finishes and exits.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	quit := make(chan struct{})
	go func() {
		for {
			select {
			case sg := <-sigs:
				if r.stop.CompareAndSwap(nil, sigName(sg)) {
					h.logf("patch-run: %s received; apt and dpkg are never signalled", sigName(sg))
				}
			case <-quit:
				return
			}
		}
	}()
	defer func() { signal.Stop(sigs); close(quit) }()
	return r.execute()
}

// load validates the spec and opens the journal. done is true when there is nothing left to
// run: the journal already holds a final result, or the spec was refused with a final result
// of its own (code is then the exit code).
func (h *Helper) load(specPath string) (r *run, done bool, code int, err error) {
	clean := filepath.Clean(specPath)
	if !filepath.IsAbs(clean) || clean != specPath {
		return nil, false, 0, fmt.Errorf("spec path %q is not a clean absolute path", specPath)
	}
	if filepath.Dir(clean) != filepath.Clean(h.Dir.Path()) {
		return nil, false, 0, fmt.Errorf("spec %q is not in the patch directory", specPath)
	}
	m := reSpecFile.FindStringSubmatch(filepath.Base(clean))
	if m == nil {
		return nil, false, 0, fmt.Errorf("spec file name %q is not <cid>.spec.json", filepath.Base(clean))
	}
	cid := m[1]
	spec, err := h.Dir.ReadSpec(cid) // regular file, our owner, mode 0600, one link, no symlink
	if err != nil {
		return nil, false, 0, fmt.Errorf("spec: %w", err)
	}
	created, err := time.Parse(time.RFC3339, spec.CreatedAt)
	if err != nil {
		return nil, false, 0, fmt.Errorf("spec created_at: %w", err)
	}
	if d := h.Now().Sub(created); d > specMaxAge || d < -specMaxAge {
		return nil, false, 0, fmt.Errorf("spec is %s away from the wall clock (limit %s)", d.Round(time.Second), specMaxAge)
	}
	j, err := h.Dir.ReadJournal(cid)
	if err != nil {
		return nil, false, 0, fmt.Errorf("journal: %w", err)
	}
	if j.Final {
		return nil, true, 0, nil
	}
	r = &run{h: h, cid: cid, spec: spec, drv: &Driver{Run: h.Run}, tail: newTail(outputTail), started: h.Now()}
	r.w = &jwriter{dir: h.Dir, j: j, now: h.Now}
	a, err := fleetsig.DecodePatchApplyArgs(spec.Args)
	if err != nil || spec.Window.Start != a.WindowStart || spec.Window.End != a.WindowEnd {
		r.args = fleetsig.PatchApplyArgs{}
		return nil, true, r.refuse(ReasonSpecInvalid), nil
	}
	r.args = a
	return r, false, 0, nil
}

// jwriter is the single writer of a journal while the helper runs.
type jwriter struct {
	mu  sync.Mutex
	dir *patchjournal.Dir
	j   *patchjournal.Journal
	now func() time.Time
}

func (w *jwriter) update(f func(j *patchjournal.Journal)) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.j.Final {
		return nil
	}
	// A final written by the agent (after it proved this process dead) is terminal: never
	// write a progress record over it.
	if cur, err := w.dir.ReadJournal(w.j.CID); err == nil && cur.Final {
		w.j = cur
		return nil
	}
	f(w.j)
	w.j.ResultSeq++
	w.j.UpdatedAt = w.now().UTC().Format(time.RFC3339)
	return w.dir.WriteJournal(w.j)
}

func (w *jwriter) progress(phase string, done, total int, overrun bool) {
	_ = w.update(func(j *patchjournal.Journal) {
		j.Progress = patchjournal.Progress{Phase: phase, Done: done, Total: total, Overrun: overrun || j.Progress.Overrun}
	})
}

// final writes the terminal state unless the journal is final already (the agent writes a
// final only after it proved this process dead, and a final is never overwritten).
func (w *jwriter) final(res *patchjournal.ApplyResult) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if cur, err := w.dir.ReadJournal(w.j.CID); err == nil && cur.Final {
		w.j = cur
		return nil
	}
	w.j.Final = true
	w.j.Result = res
	w.j.ResultSeq++
	w.j.UpdatedAt = w.now().UTC().Format(time.RFC3339)
	return w.dir.WriteJournal(w.j)
}

func (r *run) execute() int {
	h := r.h
	// Record who we are, so the agent can tell a live helper from a dead one.
	pid := os.Getpid()
	start, _ := patchjournal.ProcessStart("/proc", pid)
	_ = r.w.update(func(j *patchjournal.Journal) {
		j.Helper.Mode = r.spec.Helper.Mode
		j.Helper.Unit = r.spec.Helper.Unit
		j.Helper.PID, j.Helper.PIDStart = pid, start
		j.Helper.StartedAt = h.Now().UTC().Format(time.RFC3339)
		j.Progress = patchjournal.Progress{Phase: patchjournal.PhaseHelperStarted}
	})
	defer func() { _ = h.Dir.RemoveSpec(r.cid) }()

	// One apply per host: the lock is held until this process ends.
	release, code, ok := r.acquireLock()
	if !ok {
		return code
	}
	defer release()

	// The window is a start constraint: checked once, against the wall clock.
	if reason := window.Check(h.Now().Unix(), r.args.WindowStart, r.args.WindowEnd, r.args.MinRemainingS); reason != "" {
		return r.refuse(reason)
	}

	ctx := context.Background()
	r.w.progress(patchjournal.PhaseRefreshing, 0, 0, false)
	uctx, cancel := context.WithTimeout(ctx, updateBudget)
	out, err := h.Run.Run(uctx, Cmd{Name: "apt-get", Args: []string{"update", "-qq"}})
	cancel()
	if err != nil || out.ExitCode != 0 {
		r.h.logf("patch-run: apt-get update failed (exit %d, err %v): %s", out.ExitCode, err, truncate(out.Stderr, 300))
		r.appendOutput("apt-get update: " + truncate(strings.TrimSpace(out.Stderr), 2000) + "\n")
		return r.refuse(ReasonUpdateFailed)
	}

	r.w.progress(patchjournal.PhaseSimulating, 0, len(r.args.Items), false)
	pl, v, err := r.plan(ctx)
	r.verdict = v
	if err != nil {
		r.h.logf("patch-run: simulation: %v", err)
		r.appendOutput("simulation: " + truncate(err.Error(), 500) + "\n")
		return r.refuse(ReasonSimulationFailed)
	}
	if !v.OK() {
		if v.Detail != "" {
			r.appendOutput("simulation: " + v.Detail + "\n")
		}
		return r.refuse(v.Refusal)
	}
	if len(pl.pending) == 0 {
		// Every item is already at or above its minimum: nothing to install.
		return r.verify(0, nil, false)
	}

	// Disk space.
	need := uint64(0)
	if d := v.InstallDeltaBytes; d > 0 {
		need = uint64(d)
	}
	need = (need+uint64(maxInt64(v.DownloadBytes, 0)))*115/100 + minFreeBytes
	for _, p := range []string{"/usr", "/var"} {
		free, err := h.FreeBytes(p)
		if err != nil {
			r.h.logf("patch-run: free space of %s unknown: %v", p, err)
			r.appendOutput(fmt.Sprintf("free space of %s could not be read: %v\n", p, err))
			return r.refuse(ReasonDiskSpace)
		}
		if free < need {
			r.appendOutput(fmt.Sprintf("%s has %d bytes free, %d are needed\n", p, free, need))
			return r.refuse(ReasonDiskSpace)
		}
	}

	return r.install(ctx, pl)
}

// acquireLock takes the patch lock, waiting up to LockWait for another holder (a scan, a preview)
// to let go. When it cannot, the final is already written and ok is false with the exit code.
func (r *run) acquireLock() (release func(), code int, ok bool) {
	h := r.h
	begin := h.Now()
	sleep := h.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	for {
		rel, err := h.Dir.TryLock()
		switch {
		case err == nil:
			return rel, 0, true
		case !errors.Is(err, patchjournal.ErrLockBusy):
			r.h.logf("patch-run: lock file: %v", err)
			return nil, r.refuse(ReasonHelperStart), false
		}
		if h.LockWait <= 0 || h.Now().Sub(begin) >= h.LockWait {
			// still held after the wait: another apply (or a long scan) really is running
			return nil, r.refuse(ReasonAnotherApply), false
		}
		if sg := r.stopSignal(); sg != "" {
			r.appendOutput("stop requested (" + sg + ") while waiting for the patch lock; nothing was changed\n")
			return nil, r.refuse(ReasonStopped), false
		}
		if reason := window.Check(h.Now().Unix(), r.args.WindowStart, r.args.WindowEnd, r.args.MinRemainingS); reason != "" {
			return nil, r.refuse(reason), false
		}
		sleep(lockPoll)
	}
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// installPlan is what the install is bound to: the simulated transaction, line by line.
type installPlan struct {
	// pending are the items that have a change.
	pending []fleetsig.PatchItem
	// argv is the whole apt-get command line, every package of the simulated transaction named
	// as name[:arch]=<simulated version>.
	argv []string
	// named are the apt-mark names (name, or name:arch for a foreign architecture) of every
	// package in argv.
	named []string
	// names are the package NAMES of the simulated transaction, for the check after the install.
	// By name and not name|arch: an upgrade can change the architecture (amd64 to all).
	names map[string]bool
}

// installArgs is the command line of the real install up to and including "install --". It is
// also what the last simulation before the install runs, with -s in front.
func installArgs() []string {
	return []string{"-y", "-q", "--only-upgrade", "--no-install-recommends",
		"-o", "Dpkg::Options::=--force-confold", "-o", "Dpkg::Options::=--force-confdef",
		"-o", "DPkg::Lock::Timeout=300", "-o", "Acquire::Retries=2",
		"-o", "APT::Get::Remove=false", "install", "--"}
}

// aptName is the name apt-mark and apt-get print and accept for a package of the transaction:
// the plain name for the native and arch-independent packages, name:arch for a foreign one.
func aptName(name, arch, native string) string {
	if arch == "" || arch == native || arch == "all" {
		return name
	}
	return name + ":" + arch
}

// plan simulates twice: first with the signed names and pins to learn the candidates, then
// with the exact versions found, which is the transaction apt will be asked for. The second
// verdict is the one that counts, and the install command line is built from ALL its Inst
// lines (items and dependencies), so apt can resolve nothing else.
func (r *run) plan(ctx context.Context) (pl *installPlan, v *Verdict, err error) {
	in := Input{Items: r.args.Items, Origin: r.args.Origin, Exclude: r.args.Exclude, AllowDeps: r.args.AllowDeps, Applying: true}
	sctx, cancel := context.WithTimeout(ctx, simulateTimeout)
	defer cancel()
	v, err = r.drv.Evaluate(sctx, in)
	if err != nil || !v.OK() {
		return nil, v, err
	}
	exact := map[string]string{}
	havePending := false
	for i, it := range r.args.Items {
		if v.Items[i].Pending {
			exact[itemKey(it)] = v.Items[i].Candidate
			havePending = true
		}
	}
	if !havePending {
		return &installPlan{}, v, nil
	}
	in.Exact = exact
	v2, err := r.drv.Evaluate(sctx, in)
	if err != nil || !v2.OK() {
		return nil, v2, err
	}
	if v2.TxnHash != v.TxnHash {
		r.h.logf("patch-run: the transaction changed between the two simulations (%s -> %s); the second one is used", v.TxnHash[:12], v2.TxnHash[:12])
	}
	pl = &installPlan{argv: installArgs(), names: map[string]bool{}}
	for i, it := range r.args.Items {
		if v2.Items[i].Pending {
			pl.pending = append(pl.pending, it)
		}
	}
	if len(pl.pending) == 0 {
		return &installPlan{}, v2, nil
	}
	native := r.drv.nativeArch(ctx)
	for _, l := range v2.Lines {
		pl.argv = append(pl.argv, aptName(l.Name, l.Arch, native)+"="+l.New)
		pl.named = append(pl.named, aptName(l.Name, l.Arch, native))
		pl.names[l.Name] = true
	}
	return pl, v2, nil
}

func (r *run) appendOutput(s string) { _, _ = r.tail.Write([]byte(s)) }

// policyGuard is the temporary policy-rc.d of one run. remove is idempotent: the install path
// calls it as soon as apt is done, and a defer is the safety net for a panic.
type policyGuard struct {
	h      *Helper
	cid    string
	active bool
}

func (g *policyGuard) remove() {
	if g.active {
		g.active = false
		_, _ = patchjournal.RemovePolicyRC(g.h.PolicyRCPath, g.cid)
	}
}

func (r *run) install(ctx context.Context, pl *installPlan) int {
	h := r.h
	total := len(r.verdict.Lines)

	// Output goes to the tail buffer and to a log file that is kept 14 days.
	var out io.Writer = r.tail
	if lf := r.openLog(); lf != nil {
		defer lf.Close()
		out = io.MultiWriter(r.tail, lf)
	}

	// 1. Everything that can still refuse, with nothing changed on the host.
	before, err := r.drv.snapshot(ctx)
	if err != nil {
		r.appendOutput("installed packages could not be read: " + truncate(err.Error(), 300) + "\n")
		return r.refuse(ReasonSimulationFailed)
	}
	// The transaction apt would run now must be the one that was approved. A repository that
	// moved since the simulation (apt-get update by cron, unattended-upgrades, a scan) shows up
	// here, a few seconds before the install and not minutes ago.
	if reason, detail := r.recheckTransaction(ctx, pl); reason != "" {
		r.appendOutput(detail + "\n")
		return r.refuse(reason)
	}
	// `apt-get install name=version` marks the package manually installed. Remember which of
	// the named ones were automatic so they can be put back.
	auto := r.autoMarked(ctx, pl.named)
	// The window is a start constraint, checked again right before the install: the update and
	// the simulations can take minutes.
	if reason := window.Check(h.Now().Unix(), r.args.WindowStart, r.args.WindowEnd, r.args.MinRemainingS); reason != "" {
		r.appendOutput("the signed window no longer allows the install\n")
		return r.refuse(reason)
	}
	if sg := r.stopSignal(); sg != "" {
		r.appendOutput("stop requested (" + sg + ") before the install began; nothing was installed\n")
		return r.refuse(ReasonStopped)
	}

	// 2. Restart policy.
	guard := &policyGuard{h: h, cid: r.cid}
	r.svcEffective = r.args.ServiceRestarts
	if r.args.ServiceRestarts == fleetsig.ServiceRestartsDefer {
		if err := patchjournal.WritePolicyRC(h.PolicyRCPath, r.cid); err != nil {
			r.svcEffective = "as_configured"
			r.h.logf("patch-run: not deferring service restarts: %v", err)
			fmt.Fprintf(out, "[sencai] service restarts are as the host configured them: %v\n", err)
		} else {
			guard.active = true
			defer guard.remove()
		}
	}

	r.w.progress(patchjournal.PhaseInstalling, 0, total, false)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go r.progressLoop(stop, &wg, total)

	code, err := h.Install(pl.argv, Env(), out)
	close(stop)
	wg.Wait()
	if h.Now().Sub(r.started) > time.Duration(r.args.MaxRunS)*time.Second {
		r.overran = true
	}
	// apt is done: the deferral ends here, before the verification, the audit and the final.
	guard.remove()
	if err != nil {
		r.h.logf("patch-run: install could not run: %v", err)
		fmt.Fprintf(out, "[sencai] apt-get could not be run: %v\n", err)
		code = -1
	}
	if sg := r.stopSignal(); sg != "" {
		fmt.Fprintf(out, "[sencai] %s was received during the install; the transaction was finished, not interrupted\n", sg)
	}
	if len(auto) > 0 {
		args := append([]string{"auto", "--"}, auto...)
		if o, err := h.Run.Run(ctx, Cmd{Name: "apt-mark", Args: args}); err != nil || o.ExitCode != 0 {
			fmt.Fprintf(out, "[sencai] could not restore the automatic-install mark of %s\n", strings.Join(auto, " "))
		}
	}
	r.checkNothingElseChanged(ctx, pl, before)
	return r.verify(code, pl.pending, true)
}

// progressLoop writes the install progress (and, past max_run_s, the overrun marker): at once
// when the overrun is first seen and then at most every overrunEvery.
func (r *run) progressLoop(stop chan struct{}, wg *sync.WaitGroup, total int) {
	defer wg.Done()
	h := r.h
	tick := h.ProgressTick
	if tick <= 0 {
		tick = defaultProgress
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	lastDone := -1
	var overWrittenAt time.Time
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			done := r.tail.Setups()
			now := h.Now()
			over := now.Sub(r.started) > time.Duration(r.args.MaxRunS)*time.Second
			if over {
				r.overran = true
				if overWrittenAt.IsZero() || now.Sub(overWrittenAt) >= overrunEvery {
					r.w.progress(patchjournal.PhaseInstalling, done, total, true)
					overWrittenAt, lastDone = now, done
				}
				continue
			}
			if done != lastDone {
				r.w.progress(patchjournal.PhaseInstalling, done, total, false)
				lastDone = done
			}
		}
	}
}

// recheckTransaction simulates the exact install command once more (-s in front of it) and
// compares the transaction with the approved one. A reason is returned when it differs or
// cannot be simulated.
func (r *run) recheckTransaction(ctx context.Context, pl *installPlan) (reason, detail string) {
	sctx, cancel := context.WithTimeout(ctx, simulateTimeout)
	defer cancel()
	o, err := r.h.Run.Run(sctx, Cmd{Name: "apt-get", Args: append([]string{"-s"}, pl.argv...)})
	if err != nil {
		return ReasonTransactionChanged, "the last simulation before the install could not be run: " + truncate(err.Error(), 300)
	}
	sim := ParseSimulation(o.Stdout + "\n" + o.Stderr)
	if o.ExitCode != 0 || sim.Unparsed > 0 || len(sim.Remv) > 0 || len(sim.RemoveListed) > 0 {
		return ReasonTransactionChanged, "the last simulation before the install no longer succeeds: " + firstError(sim, o)
	}
	if h := computeHash(sim.Inst); h != r.verdict.TxnHash {
		return ReasonTransactionChanged, fmt.Sprintf("the transaction changed after it was approved (%s, now %s)", r.verdict.TxnHash[:12], h[:12])
	}
	return "", ""
}

// checkNothingElseChanged compares the installed set before and after: a package outside the
// simulated transaction that is new, gone or at another version is recorded for the final.
func (r *run) checkNothingElseChanged(ctx context.Context, pl *installPlan, before map[string]string) {
	after, err := r.drv.snapshot(ctx)
	if err != nil {
		r.appendOutput("[sencai] the installed packages could not be read after the install, so changes outside the transaction were not checked: " + truncate(err.Error(), 200) + "\n")
		return
	}
	inTxn := func(key string) bool { return pl.names[key[:strings.IndexByte(key, '|')]] }
	var odd []string
	seen := map[string]bool{}
	for k, v := range after {
		if !inTxn(k) && before[k] != v {
			odd = append(odd, k)
		}
		seen[k] = true
	}
	for k := range before {
		if !seen[k] && !inTxn(k) {
			odd = append(odd, k)
		}
	}
	if len(odd) == 0 {
		return
	}
	sort.Strings(odd)
	r.exceeded = odd
	if len(odd) > 20 {
		odd = odd[:20]
	}
	r.appendOutput("[sencai] packages outside the simulated transaction changed: " + strings.Join(odd, " ") + "\n")
}

// autoMarked returns those of the named packages (apt-mark spelling) that apt currently marks
// as automatically installed.
func (r *run) autoMarked(ctx context.Context, named []string) []string {
	o, err := r.h.Run.Run(ctx, Cmd{Name: "apt-mark", Args: []string{"showauto"}})
	if err != nil || o.ExitCode != 0 {
		return nil
	}
	auto := map[string]bool{}
	for _, l := range strings.Split(o.Stdout, "\n") {
		auto[strings.TrimSpace(l)] = true
	}
	var names []string
	seen := map[string]bool{}
	for _, n := range named {
		if auto[n] && !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names
}

func (r *run) openLog() *os.File {
	h := r.h
	if h.LogDir == "" {
		return nil
	}
	h.sweepLogs()
	p := filepath.Join(h.LogDir, "sencai-patch-"+r.cid[:8]+".log")
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		h.logf("patch-run: log file %s: %v", p, err)
		return nil
	}
	return f
}

var reLogName = regexp.MustCompile(`^sencai-patch-[a-z0-9]{8}\.log$`)

// sweepLogs removes helper logs older than the retention.
func (h *Helper) sweepLogs() {
	entries, err := os.ReadDir(h.LogDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !reLogName.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if h.Now().Sub(info.ModTime()) > logRetention {
			_ = os.Remove(filepath.Join(h.LogDir, e.Name()))
		}
	}
}

// verify reads what is installed now, detects what is left to do and writes the final result
// for a run in which the install was attempted (ran) or was not needed.
func (r *run) verify(code int, pending []fleetsig.PatchItem, ran bool) int {
	h := r.h
	ctx := context.Background()
	r.w.progress(patchjournal.PhaseVerifying, 0, 0, false)

	names := []string{}
	seen := map[string]bool{}
	add := func(n string) {
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	for _, it := range r.args.Items {
		add(it.Name)
	}
	for _, d := range r.verdict.Deps {
		if d.Change != "remove" {
			add(d.Name)
		}
	}
	rows, rowsErr := r.drv.installed(ctx, names)

	pendingKey := map[string]bool{}
	for _, it := range pending {
		pendingKey[itemKey(it)] = true
	}
	res := r.baseResult()
	res.ExitCode = code
	changedAny := false
	failedItem := false
	native := r.drv.nativeArch(ctx)
	for i, it := range r.args.Items {
		o := r.verdict.Items[i]
		ai := patchjournal.ApplyItem{Name: it.Name, Arch: o.Arch, Before: o.Before}
		row, ok := pickRow(rows, it, native)
		if ok {
			ai.After = row.Version
		}
		switch {
		case !pendingKey[itemKey(it)]:
			ai.Status = patchjournal.ItemAlreadyCurrent
			ai.After = ai.Before
		case rowsErr != nil:
			ai.Status, ai.Reason = patchjournal.ItemFailed, ReasonInstallFailed
			failedItem = true
		case ok && ai.After == o.Candidate:
			ai.Status = patchjournal.ItemInstalled
			changedAny = true
			res.AppliedCount++
		default:
			ai.Status, ai.Reason = patchjournal.ItemFailed, ReasonInstallFailed
			failedItem = true
			if ok && ai.After != ai.Before {
				changedAny = true
			}
		}
		res.Items = append(res.Items, ai)
	}
	for _, d := range r.verdict.Deps {
		if d.Change == "remove" {
			continue
		}
		var after string
		for _, row := range rows {
			if row.Name == d.Name {
				after = row.Version
				break
			}
		}
		if after != "" && after != d.Before {
			if len(res.DepsChanged) < MaxReportedDeps {
				res.DepsChanged = append(res.DepsChanged, patchjournal.DepChange{Name: d.Name, Before: d.Before, After: after, Change: d.Change})
			}
			changedAny = true
		}
	}

	audit := r.dpkgAudit(ctx)
	res.DpkgAudit = audit
	if ran {
		res.Restart = h.Detector.Detect(ctx)
	} else {
		res.Restart = notChecked()
	}
	switch {
	case audit != "":
		res.Status, res.Reason = patchjournal.StatusFailed, ReasonDpkgInconsistent
	case len(r.exceeded) > 0:
		res.Status, res.Reason = patchjournal.StatusFailed, ReasonTransactionExceeded
	case code != 0 && !changedAny && strings.Contains(r.outputText(), "Could not get lock"):
		// apt gave up waiting for the dpkg lock before it did anything.
		res.Status, res.Reason = patchjournal.StatusRefused, ReasonLockTimeout
		for i := range res.Items {
			if res.Items[i].Status == patchjournal.ItemFailed {
				res.Items[i].Status, res.Items[i].Reason = patchjournal.ItemNotAttempted, ReasonLockTimeout
			}
		}
	case code != 0 || failedItem:
		res.Status, res.Reason = patchjournal.StatusFailed, ReasonInstallFailed
	default:
		res.Status = patchjournal.StatusSucceeded
	}
	return r.write(res)
}

func (r *run) outputText() string { s, _ := r.tail.Excerpt(); return s }

func (r *run) dpkgAudit(ctx context.Context) string {
	o, err := r.h.Run.Run(ctx, Cmd{Name: "dpkg", Args: []string{"--audit"}})
	if err != nil {
		return "dpkg --audit could not be run: " + truncate(err.Error(), 200)
	}
	s := strings.TrimSpace(sanitize(o.Stdout + o.Stderr))
	if len(s) > dpkgAuditMax {
		s = s[:dpkgAuditMax]
	}
	return s
}

// baseResult fills the fields every final has.
func (r *run) baseResult() *patchjournal.ApplyResult {
	now := r.h.Now()
	excerpt, truncated := r.tail.Excerpt()
	res := &patchjournal.ApplyResult{
		StartedAt:           r.started.UTC().Format(time.RFC3339),
		FinishedAt:          now.UTC().Format(time.RFC3339),
		FinishedAfterWindow: now.Unix() > r.args.WindowEnd,
		OverranMaxRun:       r.overran,
		Window:              patchjournal.WindowBounds{Start: r.args.WindowStart, End: r.args.WindowEnd},
		PkgMgr:              fleetsig.PkgMgrApt,
		ServiceRestarts:     r.args.ServiceRestarts,
		Helper:              r.spec.Helper.Mode,
		Items:               []patchjournal.ApplyItem{},
		DepsChanged:         []patchjournal.DepChange{},
		OutputExcerpt:       excerpt,
		OutputTruncated:     truncated,
	}
	res.ServiceRestartsEffective = r.svcEffective
	return res
}

func notChecked() restartneeded.Result {
	return restartneeded.Result{RebootRequiredPackages: []string{}, Units: []restartneeded.Unit{}, Unreadable: []string{"not_checked"}}
}

func (r *run) write(res *patchjournal.ApplyResult) int {
	if err := r.w.final(res); err != nil {
		r.h.logf("patch-run: cannot write the final result: %v", err)
		return 1
	}
	return 0
}

// refuse writes a final "refused" result for a run that changed nothing.
func (r *run) refuse(reason string) int {
	res := r.baseResult()
	res.Status, res.Reason = patchjournal.StatusRefused, reason
	res.Restart = notChecked()
	if r.verdict != nil {
		for _, o := range r.verdict.Items {
			res.Items = append(res.Items, patchjournal.ApplyItem{
				Name: o.Name, Arch: o.Arch, Before: o.Before, After: o.Before, Status: patchjournal.ItemNotAttempted, Reason: o.Reason,
			})
		}
	} else {
		for _, it := range r.args.Items {
			res.Items = append(res.Items, patchjournal.ApplyItem{Name: it.Name, Arch: it.Arch, Status: patchjournal.ItemNotAttempted})
		}
	}
	return r.write(res)
}
