//go:build linux

package secretdelivery

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os/exec"
	"os/user"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

// Host runs secret delivery commands against this host's filesystem and
// systemd. It holds no secret between calls.
//
// The frame handler (a later stage) calls, per command:
//
//	apply:  PrepareApply → (material request) → Apply
//	delete: Delete
//
// and ReportTargets / SystemdAvailable / ManifestError when it builds the
// capability report, and RevokeCleanup before a revoke wipes /etc/sencai-agent.
// Commands for the same serial key (§3.4) must be serialised by the caller;
// commands for different targets may run concurrently.
type Host struct {
	fs        hostFS
	manifest  *manifestStore
	systemctl SystemctlRunner
	lookPath  func(file string) (string, error)
	now       func() time.Time
	logf      func(format string, args ...any)
}

// SystemctlRunner runs systemctl. argv[0] is the resolved systemctl path; env
// is the complete environment of the child. A value never appears in either:
// the agent never passes a value on a command line or through
// `systemctl set-environment`, so neither systemd nor the journal receives it.
type SystemctlRunner func(ctx context.Context, argv []string, env []string) ([]byte, error)

const (
	daemonReloadTimeout = 30 * time.Second
	tryRestartTimeout   = 60 * time.Second
	// RevokeCleanupBudget bounds RevokeCleanup (§5.3).
	RevokeCleanupBudget = 30 * time.Second
)

// systemctlEnv is the whole environment systemctl runs with.
var systemctlEnv = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}

// NewHost returns the production Host: filesystem root "/", root-owned
// targets, the manifest at ManifestPath, the real systemctl.
func NewHost() *Host {
	return &Host{
		fs:        hostFS{root: "/", lookupUser: user.Lookup, lookupGroup: user.LookupGroup},
		manifest:  &manifestStore{path: ManifestPath, now: time.Now},
		systemctl: execSystemctl,
		lookPath:  exec.LookPath,
		now:       time.Now,
		logf:      log.Printf,
	}
}

func execSystemctl(ctx context.Context, argv []string, env []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = env
	cmd.WaitDelay = 5 * time.Second
	return cmd.CombinedOutput()
}

// runSystemctl runs one systemctl verb and returns an error whose text is safe
// for a result message: exit status or timeout plus systemctl's first output
// line, bounded.
func (h *Host) runSystemctl(ctx context.Context, timeout time.Duration, args ...string) error {
	bin, err := h.lookPath("systemctl")
	if err != nil {
		return errors.New("systemctl was not found")
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	argv := append([]string{bin}, args...)
	out, err := h.systemctl(cctx, argv, slices.Clone(systemctlEnv))
	if err == nil {
		return nil
	}
	var summary string
	var exitErr *exec.ExitError
	switch {
	case errors.Is(cctx.Err(), context.DeadlineExceeded):
		summary = "timed out after " + timeout.String()
	case errors.As(err, &exitErr):
		summary = exitErr.ProcessState.String()
	default:
		summary = sanitizeResultText(err.Error(), 120)
	}
	if line := firstOutputLine(out); line != "" {
		summary += ": " + line
	}
	return errors.New(summary)
}

func firstOutputLine(out []byte) string {
	for i, c := range out {
		if c == '\n' {
			out = out[:i]
			break
		}
	}
	return sanitizeResultText(string(out), 160)
}

// systemdCheck is the §5.8 availability pre-check.
func (h *Host) systemdCheck() *opError {
	fd, err := h.fs.openDirs(dirWalk{components: splitAbs(SystemdRuntimeUnitDir), createFrom: noIndex, checkFrom: 2, beneathFrom: noIndex}, false)
	if err != nil {
		var oe *opError
		if errors.As(err, &oe) && oe.code != CodeFSError {
			return oe
		}
		return refusal(CodeRefusedSystemdUnavailable, SystemdRuntimeUnitDir+" is not a directory, so systemd is not managing this host")
	}
	unix.Close(fd)
	if _, err := h.lookPath("systemctl"); err != nil {
		return refusal(CodeRefusedSystemdUnavailable, "systemctl was not found on this host")
	}
	return nil
}

// SystemdAvailable reports the capability report's systemd field.
func (h *Host) SystemdAvailable() bool { return h.systemdCheck() == nil }

// ManifestError is ManifestUnreadableError when the manifest cannot be used,
// otherwise "". A non-empty result disables delivery (§5.11).
func (h *Host) ManifestError() string {
	if _, err := h.manifest.read(); err != nil {
		return ManifestUnreadableError
	}
	return ""
}

func (h *Host) stamp() string { return h.now().UTC().Format(manifestTimestamp) }

// PrepareApply runs everything of an apply that needs no value (§5.4 steps 2
// and 3): the policy, the payload's shape, the local gates of §5.7/§5.8
// (including a non-creating walk to the target), and the manifest decision.
// done is true when the command is finished without fetching material —
// refused, superseded_noop or already_current — and the Outcome is its
// result. It never creates, writes or removes anything on the host except
// raising a manifest generation for already_current.
func (h *Host) PrepareApply(snap PolicySnapshot, p HostApplyPayload) (Outcome, bool) {
	return h.prepareApply(snap, p)
}

func (h *Host) prepareApply(snap PolicySnapshot, p HostApplyPayload, held ...[]byte) (Outcome, bool) {
	if !snap.Usable() {
		return disabledOutcome(snap, held...), true
	}
	if err := p.Validate(); err != nil {
		return outcome(CodeRefusedInvalidPayload, err.Error(), held...), true
	}
	m, err := h.manifest.read()
	if err != nil {
		return outcome(CodeRefusedDisabled, ManifestUnreadableError, held...), true
	}
	var oerr *opError
	if p.Method == MethodFile {
		oerr = h.fileGates(snap.Policy, m, p)
	} else {
		oerr = h.envGates(snap.Policy, m, p)
	}
	if oerr != nil {
		return outcome(oerr.code, oerr.text, held...), true
	}
	e := m.Entries[p.SecretInjectionID]
	switch decideApply(e, p) {
	case applySuperseded:
		return outcome(CodeSupersededNoop, fmt.Sprintf("this host already handled a newer command for this injection (generation %d, this command %d); nothing was changed", e.Generation, p.Generation), held...), true
	case applyTargetMismatch:
		return outcome(CodeRefusedNotOwned, "this injection is recorded on this host for a different target, which was left untouched", held...), true
	case applyMaybeCurrent:
		if h.entryState(e) == TargetPresent {
			return h.markAlreadyCurrent(p, held...)
		}
	}
	return Outcome{}, false
}

var errManifestChanged = errors.New("manifest entry changed")

// markAlreadyCurrent raises the recorded generation (§5.11) and reports
// already_current. If the entry changed in the meantime the apply proceeds.
func (h *Host) markAlreadyCurrent(p HostApplyPayload, held ...[]byte) (Outcome, bool) {
	err := h.manifest.update(func(m *Manifest) error {
		e := m.Entries[p.SecretInjectionID]
		if decideApply(e, p) != applyMaybeCurrent {
			return errManifestChanged
		}
		// decideApply required the recorded restart policy, so it is not
		// rewritten here: only a delivery that fetched material sets it.
		e.Generation = p.Generation
		e.UpdatedAt = h.stamp()
		return nil
	})
	if errors.Is(err, errManifestChanged) {
		return Outcome{}, false
	}
	if err != nil {
		return outcome(CodeFSError, manifestFailureText(err), held...), true
	}
	return outcome(CodeAlreadyCurrent, fmt.Sprintf("%s already holds value version %d on this host; nothing was fetched or written", targetLabel(p.Target()), p.ValueVersion), held...), true
}

// Apply writes a value that the handler fetched and opened. It repeats
// PrepareApply's checks first (the host may have changed while the material
// was on its way). Apply takes ownership of value and zeroes it before it
// returns; the returned message was already redacted against it.
func (h *Host) Apply(ctx context.Context, snap PolicySnapshot, p HostApplyPayload, value []byte) Outcome {
	defer clear(value)
	if out, done := h.prepareApply(snap, p, value); done {
		return out
	}
	if ctx.Err() != nil {
		return outcome(CodeTimeout, "the delivery ran out of time before anything was written", value)
	}
	if p.Method == MethodFile {
		return h.applyFile(ctx, snap.Policy, p, value)
	}
	return h.applyEnv(ctx, snap.Policy, p, value)
}

// Delete runs a secret_delivery.delete command. Nothing proves the command
// came from the platform (see "Commands nobody confirmed" in manifest.go), so
// a delete far ahead of the recorded generation is refused, and the restart
// step uses the restart policy the delivery recorded, not the command's.
func (h *Host) Delete(ctx context.Context, snap PolicySnapshot, p HostDeletePayload) Outcome {
	if !snap.Usable() {
		return disabledOutcome(snap)
	}
	if err := p.Validate(); err != nil {
		return outcome(CodeRefusedInvalidPayload, err.Error())
	}
	m, err := h.manifest.read()
	if err != nil {
		return outcome(CodeRefusedDisabled, ManifestUnreadableError)
	}
	e := m.Entries[p.SecretInjectionID]
	label := targetLabel(p.Target())
	switch decideDelete(e, p) {
	case deleteSuperseded:
		return outcome(CodeSupersededNoop, fmt.Sprintf("this host already handled a newer command for this injection (generation %d, this command %d); nothing was changed", e.Generation, p.Generation))
	case deleteAlreadyAbsent:
		return h.finishRemoval(p.Method, []envRemoval{{id: p.SecretInjectionID, generation: p.Generation}},
			CodeAlreadyAbsent, "nothing is delivered to "+label+" for this injection on this host")
	case deleteTargetMismatch:
		return outcome(CodeAlreadyAbsent, "this injection is recorded on this host for a different target; nothing was removed from "+label)
	case deleteGenerationTooFar:
		return outcome(CodeRefusedInvalidPayload, fmt.Sprintf("generation %d is more than %d ahead of generation %d, the newest this host recorded for this injection; the host does not remove a value for a command that far out of sequence, so nothing was changed", p.Generation, maxGenerationStep, e.Generation))
	}
	if ctx.Err() != nil {
		return outcome(CodeTimeout, "the removal ran out of time before anything was changed")
	}
	if p.Method == MethodFile {
		return h.deleteFile(ctx, snap.Policy, p, e)
	}
	if oerr := h.systemdCheck(); oerr != nil {
		return outcome(oerr.code, oerr.text)
	}
	return h.removeEnvVars(ctx, snap.Policy, p.Unit, []envRemoval{{id: p.SecretInjectionID, name: p.Name, restart: e.Restart, generation: p.Generation}})
}

// finishRemoval records a tombstone for every removal and returns the
// outcome; a manifest failure turns it into fs_error.
func (h *Host) finishRemoval(method string, removals []envRemoval, code Code, text string, held ...[]byte) Outcome {
	err := h.manifest.update(func(m *Manifest) error {
		for _, r := range removals {
			m.tombstone(r.id, method, r.generation, h.now())
		}
		return nil
	})
	if err != nil {
		return outcome(CodeFSError, text+"; but "+manifestFailureText(err), held...)
	}
	return outcome(code, text, held...)
}

// ReportTargets lists the applied manifest entries with their current state
// for the capability report (§5.9): at most 500, sorted by injection id, no
// sizes, no hashes.
func (h *Host) ReportTargets() ([]ReportTarget, error) {
	m, err := h.manifest.read()
	if err != nil {
		return nil, err
	}
	out := []ReportTarget{}
	for _, id := range m.sortedEntryIDs() {
		e := m.Entries[id]
		if e.State != EntryApplied {
			continue
		}
		out = append(out, ReportTarget{SecretInjectionID: id, Generation: e.Generation, State: h.entryState(e)})
		if len(out) == maxReportTargets {
			break
		}
	}
	return out, nil
}

func (h *Host) entryState(e *ManifestEntry) string {
	if e.Method == MethodFile {
		return h.fileState(e)
	}
	return h.envState(e)
}
