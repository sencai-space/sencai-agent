//go:build linux

package secretdelivery

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// The file writer (contract §5.7).
//
// A file is written only strictly below a prefix the host's own policy
// allows, never on the compiled-in denylist, through the symlink-free walk of
// fs_linux.go. The prefix itself and every directory below it must be owned
// by root and not writable by group or others; the prefix's last component is
// created when missing (0711 root:root), and so is every directory below it.
// Directories this agent created are never removed.
//
// A name that already exists is overwritten only when the manifest records it
// for THIS injection. A symlink, a non-regular file or a file with more than
// one hard link is refused. A recorded file whose dev/ino/ctime changed is
// still ours by path and record, and is replaced ("replaced a locally
// modified file").

type filePlan struct {
	prefix string
	uid    int
	gid    int
	mode   uint32
}

// planFile resolves the prefix, the reserved-path check, the mode and the
// owner (§5.7 steps 1 and 5).
func (h *Host) planFile(pol Policy, p HostApplyPayload) (filePlan, *opError) {
	prefix := longestPrefix(pol.FilePathPrefixes, p.Path)
	if prefix == "" {
		return filePlan{}, refusal(CodeRefusedPathNotAllowed, p.Path+" is not below any file_path_prefixes entry in "+PolicyPath)
	}
	if entry, denied := FilePathDenied(p.Path); denied {
		return filePlan{}, refusal(CodeRefusedPathReserved, reservedPathText(p.Path, entry))
	}
	mode, ok := FileModeBits(p.Mode)
	if !ok {
		return filePlan{}, refusal(CodeRefusedInvalidPayload, "mode must be 0400, 0440, 0600 or 0640")
	}
	uid, ok := h.fs.resolveUser(p.Owner)
	if !ok {
		return filePlan{}, refusal(CodeRefusedOwnerUnknown, "owner "+p.Owner+" does not exist on this host")
	}
	gid, ok := h.fs.resolveGroup(p.Group)
	if !ok {
		return filePlan{}, refusal(CodeRefusedOwnerUnknown, "group "+p.Group+" does not exist on this host")
	}
	return filePlan{prefix: prefix, uid: uid, gid: gid, mode: mode}, nil
}

// reservedPathText names the denylist entry a path hit.
func reservedPathText(p, entry string) string {
	if p == entry {
		return p + " is a location Sencai never writes to"
	}
	return p + " is inside " + entry + ", a location Sencai never writes to"
}

// fileWalkFor is the walk to the directory of target below prefix, and the
// target's final name.
func fileWalkFor(prefix, target string) (dirWalk, string) {
	pc := splitAbs(prefix)
	tc := splitAbs(target)
	return dirWalk{
		components:  tc[:len(tc)-1],
		createFrom:  len(pc) - 1,
		checkFrom:   len(pc) - 1,
		beneathFrom: len(pc),
		mode:        0o711,
	}, tc[len(tc)-1]
}

// inspectTargetFile applies §5.7 step 4 to the final name. exists reports
// whether the name exists; modified whether it is recorded for this
// injection but no longer has the recorded dev/ino/ctime.
func inspectTargetFile(dirfd int, name, targetPath string, e *ManifestEntry) (exists, modified bool, oerr *opError) {
	info, err := statAt(dirfd, name)
	if errors.Is(err, errNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fsFailure("inspecting "+targetPath, err)
	}
	switch {
	case info.isSymlink():
		return true, false, refusal(CodeRefusedSymlink, targetPath+" is a symbolic link")
	case !info.isRegular():
		return true, false, refusal(CodeRefusedNotRegularFile, targetPath+" exists and is not a regular file")
	case info.nlink > 1:
		return true, false, refusal(CodeRefusedHardlink, targetPath+" has more than one hard link")
	}
	if !e.holdsTarget() || !e.sameTarget(Target{Method: MethodFile, Path: targetPath}) {
		return true, false, refusal(CodeRefusedNotOwned, targetPath+" already exists and was not delivered by this agent for this injection; it was left untouched")
	}
	modified = info.dev != e.Dev || info.ino != e.Ino || info.ctimeNs != e.CtimeNs
	return true, modified, nil
}

// fileGates is the value-free part of a file apply: plan, then a walk that
// creates nothing. A missing directory the apply creates (the prefix's last
// component or anything below it) is not a refusal; a missing directory above
// the prefix is, because the apply would fail on it only after the value had
// been released.
func (h *Host) fileGates(pol Policy, m *Manifest, p HostApplyPayload) *opError {
	plan, oerr := h.planFile(pol, p)
	if oerr != nil {
		return oerr
	}
	w, name := fileWalkFor(plan.prefix, p.Path)
	dirfd, err := h.fs.openDirs(w, false)
	if err != nil {
		return valueFreeWalkError(w, err)
	}
	defer unix.Close(dirfd)
	_, _, oerr = inspectTargetFile(dirfd, name, p.Path, m.Entries[p.SecretInjectionID])
	return oerr
}

func (h *Host) applyFile(ctx context.Context, pol Policy, p HostApplyPayload, value []byte) Outcome {
	fail := func(oe *opError) Outcome { return outcome(oe.code, oe.text, value) }
	plan, oerr := h.planFile(pol, p)
	if oerr != nil {
		return fail(oerr)
	}
	m, err := h.manifest.read()
	if err != nil {
		return fail(refusal(CodeRefusedDisabled, ManifestUnreadableError))
	}
	w, name := fileWalkFor(plan.prefix, p.Path)
	dirfd, err := h.fs.openDirs(w, true)
	if err != nil {
		return fail(asOpError(err))
	}
	defer unix.Close(dirfd)
	exists, modified, oerr := inspectTargetFile(dirfd, name, p.Path, m.Entries[p.SecretInjectionID])
	if oerr != nil {
		return fail(oerr)
	}
	if ctx.Err() != nil {
		return fail(refusal(CodeTimeout, "the delivery ran out of time before "+p.Path+" was written"))
	}
	res, renamed, werr := writeFileAt(dirfd, name, value, plan.uid, plan.gid, plan.mode, exists, p.Path, h.fs.beforeRename)
	if !renamed {
		return fail(asOpError(werr))
	}
	state := EntryApplied
	if werr != nil {
		state = entryIncomplete
	}
	entry := &ManifestEntry{
		Method: MethodFile, State: state, Generation: p.Generation, ValueVersion: p.ValueVersion,
		Path: p.Path, Dev: res.dev, Ino: res.ino, CtimeNs: res.ctimeNs, UpdatedAt: h.stamp(),
	}
	if merr := h.manifest.update(func(m *Manifest) error {
		m.Entries[p.SecretInjectionID] = entry
		return nil
	}); merr != nil {
		text := p.Path + " was written, but " + manifestFailureText(merr)
		if !exists && removeIfSame(dirfd, name, res) {
			text += "; the new file was removed again"
		}
		return fail(refusal(CodeFSError, text))
	}
	if werr != nil {
		oe := asOpError(werr)
		return fail(refusal(oe.code, oe.text+"; the next delivery writes "+p.Path+" again"))
	}
	code := CodeAppliedUpdated
	if !exists {
		code = CodeAppliedCreated
	}
	text := fmt.Sprintf("wrote %s (mode %s, owner %s:%s)", p.Path, p.Mode, p.Owner, p.Group)
	if exists && modified {
		text += "; replaced a locally modified file"
	}
	return outcome(code, text, value)
}

// deleteFile removes a file this agent recorded for the injection (§5.7,
// Delete). e is the injection's applied or incomplete entry for exactly this
// target (the caller decided that).
func (h *Host) deleteFile(ctx context.Context, pol Policy, p HostDeletePayload, e *ManifestEntry) Outcome {
	done := func(code Code, text string) Outcome {
		return h.finishRemoval(MethodFile, []envRemoval{{id: p.SecretInjectionID, generation: p.Generation}}, code, text)
	}
	prefix := longestPrefix(pol.FilePathPrefixes, p.Path)
	if prefix == "" {
		return outcome(CodeRefusedPathNotAllowed, p.Path+" is not below any file_path_prefixes entry in "+PolicyPath+", so it was not removed")
	}
	if entry, denied := FilePathDenied(p.Path); denied {
		return outcome(CodeRefusedPathReserved, reservedPathText(p.Path, entry))
	}
	w, name := fileWalkFor(prefix, p.Path)
	dirfd, err := h.fs.openDirs(w, false)
	if errors.Is(err, errNotExist) {
		return done(CodeAlreadyAbsent, "the directory of "+p.Path+" no longer exists; nothing was removed")
	}
	if err != nil {
		oe := asOpError(err)
		return outcome(oe.code, oe.text)
	}
	defer unix.Close(dirfd)
	info, err := statAt(dirfd, name)
	if errors.Is(err, errNotExist) {
		return done(CodeAlreadyAbsent, p.Path+" no longer exists; nothing was removed")
	}
	if err != nil {
		oe := fsFailure("inspecting "+p.Path, err)
		return outcome(oe.code, oe.text)
	}
	if info.dev != e.Dev || info.ino != e.Ino {
		return done(CodeNotOwnedLeftUntouched, p.Path+" is no longer the file this agent wrote; it was left untouched")
	}
	if ctx.Err() != nil {
		return outcome(CodeTimeout, "the removal ran out of time before "+p.Path+" was removed")
	}
	if uerr := unix.Unlinkat(dirfd, name, 0); uerr != nil {
		oe := fsFailure("removing "+p.Path, uerr)
		return outcome(oe.code, oe.text)
	}
	if serr := unix.Fsync(dirfd); serr != nil {
		return done(CodeFSError, "removed "+p.Path+", but syncing its directory failed ("+errnoName(serr)+")")
	}
	return done(CodeDeleted, "removed "+p.Path)
}

// fileState is the report state of a file entry (§5.9): present when the
// path still has the recorded dev/ino/ctime, missing when it (or a directory
// on the way) is gone, modified otherwise.
func (h *Host) fileState(e *ManifestEntry) string {
	comps := splitAbs(e.Path)
	w := dirWalk{components: comps[:len(comps)-1], createFrom: noIndex, checkFrom: noIndex, beneathFrom: 0}
	dirfd, err := h.fs.openDirs(w, false)
	if errors.Is(err, errNotExist) {
		return TargetMissing
	}
	if err != nil {
		return TargetModified
	}
	defer unix.Close(dirfd)
	info, err := statAt(dirfd, comps[len(comps)-1])
	if errors.Is(err, errNotExist) {
		return TargetMissing
	}
	if err != nil || !info.isRegular() || info.dev != e.Dev || info.ino != e.Ino || info.ctimeNs != e.CtimeNs {
		return TargetModified
	}
	return TargetPresent
}
