//go:build linux

package secretdelivery

import (
	"context"
	"errors"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// The environment writer (contract §5.8).
//
// A variable is delivered by writing the unit's Sencai-owned EnvironmentFile
// (/run/sencai-agent/env/<unit>.env, 0600 root:root, in a 0700 directory) and
// a runtime drop-in that points the unit at it
// (/run/systemd/system/<unit>.d/50-sencai-agent-secrets.conf, 0644), then
// `systemctl daemon-reload`, and `systemctl try-restart <unit>` only when the
// command asks for it AND the unit is in the host's try_restart_units.
//
// Every variable of one unit shares one env file, so the manifest's
// env_file_ino and dropin_ino describe the UNIT: whenever the env file or the
// drop-in is rewritten, every entry of that unit gets the new inode, or the
// other injections of the unit would stop being "present".
//
// # Order of writes, and what a failure leaves behind
//
//  1. env file written and recorded (this injection "incomplete");
//  2. drop-in written if missing or different, and recorded;
//  3. daemon-reload — a failure is systemd_error, the files stay and the
//     entry stays incomplete, so the next delivery repeats every step;
//  4. optional try-restart — a failure is applied_restart_failed (completed);
//  5. entry marked applied.
//
// If the manifest itself cannot be written right after a NEW file was created,
// that file is removed again. A manifest failure after an EXISTING env file was
// replaced cannot be undone (the old content is gone and its values were
// zeroed): the unit's env file then carries an inode no entry records, later
// deliveries to that unit are refused_not_owned, and an operator has to remove
// the env file and the drop-in by hand. That needs the root filesystem to fail
// a write in /etc/sencai-agent; it is stated here so nobody assumes otherwise.

func envDirWalk() dirWalk {
	return dirWalk{components: splitAbs(EnvDir), createFrom: 1, checkFrom: 1, beneathFrom: 1, mode: 0o700}
}

func dropInDirWalk(unit string) dirWalk {
	comps := append(splitAbs(SystemdRuntimeUnitDir), dropInDirName(unit))
	return dirWalk{components: comps, createFrom: len(comps) - 1, checkFrom: len(comps) - 2, beneathFrom: len(comps) - 1, mode: 0o755}
}

// envRemoval is one injection whose variable is being removed. name and
// restart are empty for a file removal (only id and generation are used).
type envRemoval struct {
	id         string
	name       string
	restart    string
	generation uint32
}

func inoRecorded(m *Manifest, ids []string, ino uint64, field func(*ManifestEntry) uint64) bool {
	if ino == 0 {
		return false
	}
	for _, id := range ids {
		if field(m.Entries[id]) == ino {
			return true
		}
	}
	return false
}

func envFileIno(e *ManifestEntry) uint64 { return e.EnvFileIno }
func dropinIno(e *ManifestEntry) uint64  { return e.DropinIno }

// inspectEnvFile checks an existing env file before it is read or replaced.
// nil info means it does not exist.
func (h *Host) inspectEnvFile(envfd int, unit string, m *Manifest, ids []string) (*fileInfo, *opError) {
	label := envFilePath(unit)
	info, err := statAt(envfd, envFileName(unit))
	if errors.Is(err, errNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fsFailure("inspecting "+label, err)
	}
	switch {
	case info.isSymlink():
		return nil, refusal(CodeRefusedSymlink, label+" is a symbolic link")
	case !info.isRegular():
		return nil, refusal(CodeRefusedNotRegularFile, label+" exists and is not a regular file")
	case info.nlink > 1:
		return nil, refusal(CodeRefusedHardlink, label+" has more than one hard link")
	}
	if !inoRecorded(m, ids, info.ino, envFileIno) || info.uid != h.fs.trustedUID || info.mode&0o7777 != 0o600 {
		return nil, refusal(CodeRefusedNotOwned, label+" was not written by this agent; it was left untouched")
	}
	return &info, nil
}

// inspectDropIn checks an existing drop-in. nil info means it does not exist.
func inspectDropIn(dropfd int, unit string, m *Manifest, ids []string) (*fileInfo, *opError) {
	label := dropInPath(unit)
	info, err := statAt(dropfd, DropInName)
	if errors.Is(err, errNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fsFailure("inspecting "+label, err)
	}
	switch {
	case info.isSymlink():
		return nil, refusal(CodeRefusedSymlink, label+" is a symbolic link")
	case !info.isRegular():
		return nil, refusal(CodeRefusedNotRegularFile, label+" exists and is not a regular file")
	case info.nlink > 1:
		return nil, refusal(CodeRefusedHardlink, label+" has more than one hard link")
	}
	if !inoRecorded(m, ids, info.ino, dropinIno) {
		return nil, refusal(CodeRefusedNotOwned, label+" was not written by this agent; it was left untouched")
	}
	return &info, nil
}

// readEnvFile reads and parses the unit's env file. The values are the
// caller's to zero.
func readEnvFile(envfd int, unit string, info fileInfo) ([]envVar, *opError) {
	label := envFilePath(unit)
	data, err := readSmallFile(envfd, envFileName(unit), info, maxEnvFileBytes)
	if err != nil {
		return nil, fsFailure("reading "+label, err)
	}
	defer clear(data)
	vars, perr := parseEnvFile(unit, data)
	if perr != nil {
		return nil, refusal(CodeFSError, label+" has a line this agent did not write, so it was left untouched")
	}
	return vars, nil
}

// envGates is the value-free part of an env apply (§5.8 pre-checks), in the
// contract's order, plus the existing-file checks that need no value.
func (h *Host) envGates(pol Policy, m *Manifest, p HostApplyPayload) *opError {
	if !UnitListContains(pol.EnvUnits, p.Unit) {
		return refusal(CodeRefusedUnitNotAllowed, p.Unit+" is not listed in env_units in "+PolicyPath)
	}
	if UnitDenied(p.Unit) {
		return refusal(CodeRefusedUnitNotAllowed, p.Unit+" is a unit Sencai never delivers to")
	}
	if EnvNameDenied(p.Name) {
		return refusal(CodeRefusedEnvNameDenied, p.Name+" is a variable name Sencai never delivers, because programs read it as code, a command or a configuration path")
	}
	if p.Restart == RestartTryRestart && !UnitListContains(pol.TryRestartUnits, p.Unit) {
		return refusal(CodeRefusedRestartNotAllowed, p.Unit+" is not listed in try_restart_units in "+PolicyPath+", so a delivery may not restart it")
	}
	if oerr := h.systemdCheck(); oerr != nil {
		return oerr
	}
	ids := m.unitEntries(p.Unit)
	for _, id := range ids {
		if id != p.SecretInjectionID && m.Entries[id].Name == p.Name {
			return refusal(CodeRefusedNotOwned, p.Name+" for "+p.Unit+" is delivered by another injection on this host; it was left untouched")
		}
	}
	envWalk := envDirWalk()
	envfd, err := h.fs.openDirs(envWalk, false)
	if err != nil {
		if oerr := valueFreeWalkError(envWalk, err); oerr != nil {
			return oerr
		}
	} else {
		_, oerr := h.inspectEnvFile(envfd, p.Unit, m, ids)
		unix.Close(envfd)
		if oerr != nil {
			return oerr
		}
	}
	dropWalk := dropInDirWalk(p.Unit)
	dropfd, err := h.fs.openDirs(dropWalk, false)
	if err != nil {
		if oerr := valueFreeWalkError(dropWalk, err); oerr != nil {
			return oerr
		}
	} else {
		_, oerr := inspectDropIn(dropfd, p.Unit, m, ids)
		unix.Close(dropfd)
		if oerr != nil {
			return oerr
		}
	}
	return nil
}

// dropInCurrent reports whether an existing, recorded drop-in already has the
// exact bytes and mode.
func (h *Host) dropInCurrent(dropfd int, unit string, info fileInfo) bool {
	want := dropInBytes(unit)
	if info.uid != h.fs.trustedUID || info.mode&0o7777 != 0o644 || info.size != int64(len(want)) {
		return false
	}
	data, err := readSmallFile(dropfd, DropInName, info, maxDropInBytes)
	return err == nil && string(data) == string(want)
}

func (h *Host) applyEnv(ctx context.Context, pol Policy, p HostApplyPayload, value []byte) Outcome {
	held := [][]byte{value}
	fail := func(oe *opError) Outcome { return outcome(oe.code, oe.text, held...) }
	if !EnvValueSafe(value) {
		return fail(refusal(CodeRefusedValueNotEnvSafe, "an environment variable value must be UTF-8 text of at most 65536 bytes without NUL, CR or LF; deliver a binary or multi-line value as a file"))
	}
	m, err := h.manifest.read()
	if err != nil {
		return fail(refusal(CodeRefusedDisabled, ManifestUnreadableError))
	}
	ids := m.unitEntries(p.Unit)
	uid, gid := int(h.fs.trustedUID), int(h.fs.trustedGID)

	// Existing env file.
	envfd, err := h.fs.openDirs(envDirWalk(), true)
	if err != nil {
		return fail(asOpError(err))
	}
	defer unix.Close(envfd)
	envInfo, oerr := h.inspectEnvFile(envfd, p.Unit, m, ids)
	if oerr != nil {
		return fail(oerr)
	}
	var existing []envVar
	if envInfo != nil {
		existing, oerr = readEnvFile(envfd, p.Unit, *envInfo)
		if oerr != nil {
			return fail(oerr)
		}
	}
	defer zeroEnvVars(existing)
	for _, v := range existing {
		held = append(held, v.value)
	}

	// Existing drop-in.
	dropfd, err := h.fs.openDirs(dropInDirWalk(p.Unit), true)
	if err != nil {
		return fail(asOpError(err))
	}
	defer unix.Close(dropfd)
	dropInfo, oerr := inspectDropIn(dropfd, p.Unit, m, ids)
	if oerr != nil {
		return fail(oerr)
	}
	recordedDropIno := uint64(0)
	dropCurrent := dropInfo != nil && h.dropInCurrent(dropfd, p.Unit, *dropInfo)
	if dropCurrent {
		recordedDropIno = dropInfo.ino
	}

	// Compose: variables recorded for the unit's other injections, and ours.
	// A variable no entry records is dropped — the header says the file is
	// managed.
	others := map[string]bool{}
	for _, id := range ids {
		if id != p.SecretInjectionID {
			others[m.Entries[id].Name] = true
		}
	}
	created := true
	vars := make([]envVar, 0, len(existing)+1)
	for _, v := range existing {
		if v.name == p.Name {
			created = false
			continue
		}
		if others[v.name] {
			vars = append(vars, v)
		}
	}
	vars = append(vars, envVar{name: p.Name, value: value})
	content := buildEnvFile(p.Unit, vars)
	defer clear(content)

	if ctx.Err() != nil {
		return fail(refusal(CodeTimeout, "the delivery ran out of time before "+envFilePath(p.Unit)+" was written"))
	}

	// 1. Env file, recorded at once.
	envRes, renamed, werr := writeFileAt(envfd, envFileName(p.Unit), content, uid, gid, 0o600, envInfo != nil, envFilePath(p.Unit), h.fs.beforeRename)
	if !renamed {
		return fail(asOpError(werr))
	}
	ours := &ManifestEntry{
		Method: MethodEnvVar, State: entryIncomplete, Generation: p.Generation, ValueVersion: p.ValueVersion,
		Unit: p.Unit, Name: p.Name, Restart: p.Restart, EnvFileIno: envRes.ino, DropinIno: recordedDropIno, UpdatedAt: h.stamp(),
	}
	if merr := h.manifest.update(func(m *Manifest) error {
		for _, id := range m.unitEntries(p.Unit) {
			m.Entries[id].EnvFileIno = envRes.ino
		}
		m.Entries[p.SecretInjectionID] = ours
		return nil
	}); merr != nil {
		text := envFilePath(p.Unit) + " was written, but " + manifestFailureText(merr)
		if envInfo == nil && removeIfSame(envfd, envFileName(p.Unit), envRes) {
			text += "; the new file was removed again"
		}
		return fail(refusal(CodeFSError, text))
	}
	if werr != nil {
		oe := asOpError(werr)
		return fail(refusal(oe.code, oe.text+"; the next delivery writes it again"))
	}

	// 2. Drop-in, when missing or not exactly ours.
	if !dropCurrent {
		dropRes, renamed, derr := writeFileAt(dropfd, DropInName, dropInBytes(p.Unit), uid, gid, 0o644, dropInfo != nil, dropInPath(p.Unit), h.fs.beforeRename)
		if !renamed {
			return fail(asOpError(derr))
		}
		if merr := h.manifest.update(func(m *Manifest) error {
			for _, id := range m.unitEntries(p.Unit) {
				m.Entries[id].DropinIno = dropRes.ino
			}
			return nil
		}); merr != nil {
			text := dropInPath(p.Unit) + " was written, but " + manifestFailureText(merr)
			if dropInfo == nil && removeIfSame(dropfd, DropInName, dropRes) {
				text += "; the new file was removed again"
			}
			return fail(refusal(CodeFSError, text))
		}
		if derr != nil {
			oe := asOpError(derr)
			return fail(refusal(oe.code, oe.text+"; the next delivery writes it again"))
		}
	}

	// 3. daemon-reload.
	if err := h.runSystemctl(ctx, daemonReloadTimeout, "daemon-reload"); err != nil {
		return fail(refusal(CodeSystemdError, "systemctl daemon-reload failed ("+err.Error()+"); the files stay in place and the next delivery retries"))
	}

	// 4. Restart, only as asked and allowed (the gate already checked it).
	code := CodeAppliedUpdated
	if created {
		code = CodeAppliedCreated
	}
	text := "set " + p.Name + " for " + p.Unit
	if p.Restart == RestartTryRestart {
		if err := h.runSystemctl(ctx, tryRestartTimeout, "try-restart", p.Unit); err != nil {
			code = CodeAppliedRestartFailed
			text += "; try-restart of " + p.Unit + " failed (" + err.Error() + ")"
		} else {
			text += "; " + p.Unit + " restarted if it was running"
		}
	} else {
		text += "; takes effect the next time " + p.Unit + " starts"
	}

	// 5. Applied.
	if merr := h.manifest.update(func(m *Manifest) error {
		if e := m.Entries[p.SecretInjectionID]; e != nil && e.State == entryIncomplete && e.Generation == p.Generation {
			e.State = EntryApplied
			e.UpdatedAt = h.stamp()
		}
		return nil
	}); merr != nil {
		return fail(refusal(CodeFSError, text+"; but "+manifestFailureText(merr)))
	}
	return outcome(code, text, held...)
}

// restartAfterRemoval is the removal restart step of §5.8 (also used by
// revoke cleanup): try-restart only if a removed entry asked for it AND the
// unit is still in the CURRENT try_restart_units. A removal is never refused
// because of the restart policy.
func (h *Host) restartAfterRemoval(ctx context.Context, pol Policy, unit string, wanted bool) string {
	if !wanted {
		return ""
	}
	if !UnitListContains(pol.TryRestartUnits, unit) {
		return "; restart skipped: " + unit + " is no longer in try_restart_units"
	}
	if err := h.runSystemctl(ctx, tryRestartTimeout, "try-restart", unit); err != nil {
		return "; try-restart of " + unit + " failed (" + err.Error() + ")"
	}
	return "; " + unit + " restarted if it was running"
}

// removeEnvVars removes the variables of one or more injections of one unit
// (§5.8 Delete; §5.10 groups a unit's entries into one call). Each removal's
// entry must be applied or incomplete for exactly its unit and name.
//
//   - Other injections keep variables in the unit: rewrite the env file,
//     daemon-reload, restart step → key_removed.
//   - None remain: remove the drop-in, daemon-reload, remove the env file,
//     restart step → deleted. The drop-in goes first because its
//     EnvironmentFile= line has no "-" prefix: a unit whose drop-in points at
//     a missing file fails to start.
//   - The variable is not in the file → already_absent.
//   - The env file was replaced by one this agent did not write (another
//     inode, or not a regular file): that file is never read, rewritten or
//     removed. While other injections keep variables in the unit nothing
//     changes. For the unit's last removal the drop-in, when it is ours, is
//     still removed and systemd reloaded (plus the restart step), so the unit
//     stops loading that file. Either way the result is refused_not_owned — a
//     failed code, because the file may still hold the value — and nothing is
//     tombstoned, so a repeated removal is not confirmed either while the file
//     is there. A replaced FILE target is different (§5.7:
//     not_owned_left_untouched, completed): no Sencai drop-in points anything
//     at it.
func (h *Host) removeEnvVars(ctx context.Context, pol Policy, unit string, removals []envRemoval) Outcome {
	var held [][]byte
	m, err := h.manifest.read()
	if err != nil {
		return outcome(CodeRefusedDisabled, ManifestUnreadableError)
	}
	removing := map[string]bool{}
	var names []string
	restartWanted := false
	for _, r := range removals {
		removing[r.id] = true
		names = append(names, r.name)
		if r.restart == RestartTryRestart {
			restartWanted = true
		}
	}
	sort.Strings(names)
	nameList := strings.Join(names, ", ")
	allIDs := m.unitEntries(unit)
	remainingNames := map[string]bool{}
	remaining := 0
	for _, id := range allIDs {
		if !removing[id] {
			remaining++
			remainingNames[m.Entries[id].Name] = true
		}
	}
	envLabel := envFilePath(unit)
	uid, gid := int(h.fs.trustedUID), int(h.fs.trustedGID)

	// Env file.
	envfd, err := h.fs.openDirs(envDirWalk(), false)
	envDirMissing := errors.Is(err, errNotExist)
	if err != nil && !envDirMissing {
		oe := asOpError(err)
		return outcome(oe.code, oe.text)
	}
	if !envDirMissing {
		defer unix.Close(envfd)
	}
	var envInfo *fileInfo
	envForeign := false
	var vars []envVar
	defer func() { zeroEnvVars(vars) }()
	if !envDirMissing {
		info, serr := statAt(envfd, envFileName(unit))
		switch {
		case errors.Is(serr, errNotExist):
		case serr != nil:
			oe := fsFailure("inspecting "+envLabel, serr)
			return outcome(oe.code, oe.text)
		case !info.isRegular() || !inoRecorded(m, allIDs, info.ino, envFileIno):
			envForeign = true
		default:
			var oerr *opError
			vars, oerr = readEnvFile(envfd, unit, info)
			if oerr != nil {
				return outcome(oerr.code, oerr.text)
			}
			envInfo = &info
		}
	}
	present := false
	for _, v := range vars {
		held = append(held, v.value)
		if slicesContains(names, v.name) && !remainingNames[v.name] {
			present = true
		}
	}

	if ctx.Err() != nil {
		return outcome(CodeTimeout, "the removal ran out of time before anything was changed", held...)
	}

	foreignText := envLabel + " was replaced by a file this agent did not write, so "
	if remaining > 0 {
		if envForeign {
			return outcome(CodeRefusedNotOwned, foreignText+nameList+" could not be removed from it; nothing was changed and the value may still be in that file", held...)
		}
		if !present {
			return h.finishRemoval(MethodEnvVar, removals, CodeAlreadyAbsent, nameList+" is not set in "+envLabel+"; nothing was removed", held...)
		}
		keep := make([]envVar, 0, len(vars))
		for _, v := range vars {
			if remainingNames[v.name] {
				keep = append(keep, v)
			}
		}
		content := buildEnvFile(unit, keep)
		defer clear(content)
		res, renamed, werr := writeFileAt(envfd, envFileName(unit), content, uid, gid, 0o600, true, envLabel, h.fs.beforeRename)
		if !renamed {
			oe := asOpError(werr)
			return outcome(oe.code, oe.text, held...)
		}
		if merr := h.manifest.update(func(m *Manifest) error {
			for _, id := range m.unitEntries(unit) {
				if !removing[id] {
					m.Entries[id].EnvFileIno = res.ino
				}
			}
			for _, r := range removals {
				m.tombstone(r.id, MethodEnvVar, r.generation, h.now())
			}
			return nil
		}); merr != nil {
			return outcome(CodeFSError, "removed "+nameList+" from "+envLabel+", but "+manifestFailureText(merr), held...)
		}
		if werr != nil {
			oe := asOpError(werr)
			return outcome(oe.code, "removed "+nameList+" from "+envLabel+", but "+oe.text, held...)
		}
		if err := h.runSystemctl(ctx, daemonReloadTimeout, "daemon-reload"); err != nil {
			return outcome(CodeSystemdError, "removed "+nameList+" from "+envLabel+", but systemctl daemon-reload failed ("+err.Error()+")", held...)
		}
		text := "removed " + nameList + " from " + envLabel + h.restartAfterRemoval(ctx, pol, unit, restartWanted)
		return outcome(CodeKeyRemoved, text, held...)
	}

	// No variable of the unit remains: drop-in, reload, env file.
	dropRemoved, dropForeign := false, false
	dropfd, err := h.fs.openDirs(dropInDirWalk(unit), false)
	switch {
	case err == nil:
		defer unix.Close(dropfd)
		dinfo, serr := statAt(dropfd, DropInName)
		switch {
		case errors.Is(serr, errNotExist):
		case serr != nil:
			oe := fsFailure("inspecting "+dropInPath(unit), serr)
			return outcome(oe.code, oe.text, held...)
		case !dinfo.isRegular() || !inoRecorded(m, allIDs, dinfo.ino, dropinIno):
			dropForeign = true
		default:
			if uerr := unix.Unlinkat(dropfd, DropInName, 0); uerr != nil {
				oe := fsFailure("removing "+dropInPath(unit), uerr)
				return outcome(oe.code, oe.text, held...)
			}
			_ = unix.Fsync(dropfd)
			dropRemoved = true
			if merr := h.manifest.update(func(m *Manifest) error {
				for _, r := range removals {
					if e := m.Entries[r.id]; e.holdsTarget() {
						e.DropinIno = 0
					}
				}
				return nil
			}); merr != nil {
				return outcome(CodeFSError, "removed "+dropInPath(unit)+", but "+manifestFailureText(merr), held...)
			}
		}
	case !errors.Is(err, errNotExist):
		oe := asOpError(err)
		return outcome(oe.code, oe.text, held...)
	}
	if dropRemoved || present {
		if err := h.runSystemctl(ctx, daemonReloadTimeout, "daemon-reload"); err != nil {
			return outcome(CodeSystemdError, "systemctl daemon-reload failed ("+err.Error()+"); "+envLabel+" stays in place and the next removal retries", held...)
		}
	}
	if envInfo != nil {
		if uerr := unix.Unlinkat(envfd, envFileName(unit), 0); uerr != nil && !errors.Is(uerr, unix.ENOENT) {
			oe := fsFailure("removing "+envLabel, uerr)
			return outcome(oe.code, oe.text, held...)
		}
		_ = unix.Fsync(envfd)
	}
	if envForeign {
		text := foreignText + "it was left in place and may still hold " + nameList
		if dropRemoved {
			text = "removed " + dropInPath(unit) + " so " + unit + " no longer loads " + envLabel +
				h.restartAfterRemoval(ctx, pol, unit, restartWanted) + "; but " + text
		}
		if dropForeign {
			text += "; left " + dropInPath(unit) + " in place because this agent did not write it"
		}
		return outcome(CodeRefusedNotOwned, text, held...)
	}
	code, text := CodeAlreadyAbsent, nameList+" is not set for "+unit+"; nothing was removed"
	if present {
		code = CodeDeleted
		text = "removed " + nameList + " for " + unit + h.restartAfterRemoval(ctx, pol, unit, restartWanted)
	}
	if dropForeign {
		text += "; left " + dropInPath(unit) + " in place because this agent did not write it"
	}
	return h.finishRemoval(MethodEnvVar, removals, code, text, held...)
}

func slicesContains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// envState is the report state of an env entry (§5.9): present when the env
// file and the drop-in exist with the recorded inodes and the file holds the
// variable, missing when either file is absent, modified otherwise.
func (h *Host) envState(e *ManifestEntry) string {
	envfd, err := h.fs.openDirs(envDirWalk(), false)
	if errors.Is(err, errNotExist) {
		return TargetMissing
	}
	if err != nil {
		return TargetModified
	}
	defer unix.Close(envfd)
	info, err := statAt(envfd, envFileName(e.Unit))
	if errors.Is(err, errNotExist) {
		return TargetMissing
	}
	if err != nil {
		return TargetModified
	}
	dropfd, err := h.fs.openDirs(dropInDirWalk(e.Unit), false)
	if errors.Is(err, errNotExist) {
		return TargetMissing
	}
	if err != nil {
		return TargetModified
	}
	defer unix.Close(dropfd)
	dinfo, err := statAt(dropfd, DropInName)
	if errors.Is(err, errNotExist) {
		return TargetMissing
	}
	if err != nil || !info.isRegular() || !dinfo.isRegular() || info.ino != e.EnvFileIno || dinfo.ino != e.DropinIno {
		return TargetModified
	}
	data, err := readSmallFile(envfd, envFileName(e.Unit), info, maxEnvFileBytes)
	if err != nil {
		return TargetModified
	}
	defer clear(data)
	vars, perr := parseEnvFile(e.Unit, data)
	defer zeroEnvVars(vars)
	if perr != nil {
		return TargetModified
	}
	for _, v := range vars {
		if v.name == e.Name {
			return TargetPresent
		}
	}
	return TargetModified
}
