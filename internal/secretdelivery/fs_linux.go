//go:build linux

package secretdelivery

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os/user"
	"strconv"
	"strings"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// Filesystem primitives for the writers (contract §5.7): a directory walk that
// never follows a symbolic link, and an atomic write relative to a directory
// file descriptor.
//
// # Why every step goes through a directory fd
//
// A path is resolved one component at a time, each component opened relative
// to the fd of its parent with openat2(RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)
// — or, on a kernel without openat2, openat(O_NOFOLLOW|O_DIRECTORY), which is
// equivalent for a single component. Everything after the walk (the final
// stat, the temporary file, the rename, the unlink) is relative to the fd of
// the directory the walk ended in. Swapping a directory for a symlink after
// it was opened therefore changes nothing for this agent: it keeps writing
// into the directory it opened and checked, never into wherever the symlink
// points. Swapping one that was not yet opened is seen and refused.
//
// Directories are opened O_RDONLY, not O_PATH as the contract's walk text
// says: fsync(2) on an O_PATH descriptor fails with EBADF (measured on Linux
// in golang:1.25-alpine), and §5.7 step 6 syncs the directory. The agent runs
// as root, so read permission on a directory is never the obstacle O_PATH
// would avoid.

var (
	errNotExist  = errors.New("does not exist")
	errIsSymlink = errors.New("is a symbolic link")
	errNotDir    = errors.New("is not a directory")
)

// openat2Unavailable is set once the kernel has answered ENOSYS.
var openat2Unavailable atomic.Bool

// noIndex marks "no component" in a dirWalk.
const noIndex = int(^uint(0) >> 1)

// hostFS is the filesystem the writers act on. root is "/" in production and a
// temporary directory in tests; every contract path is taken relative to it.
type hostFS struct {
	root string
	// trustedUID/trustedGID are root's ids (0/0) in production. A directory
	// on the way to a target must be owned by trustedUID; directories and
	// Sencai-owned files the agent creates get trustedUID:trustedGID.
	trustedUID uint32
	trustedGID uint32

	lookupUser  func(name string) (*user.User, error)
	lookupGroup func(name string) (*user.Group, error)

	// Test knobs. forceOpenatFallback exercises the pre-openat2 path;
	// afterDirOpen runs after each directory component was opened (rel is
	// its path below root); beforeRename runs once a temporary file is
	// complete, just before it is renamed into place.
	forceOpenatFallback bool
	afterDirOpen        func(rel string)
	beforeRename        func()
}

// dirWalk describes a directory path below the root.
type dirWalk struct {
	components []string
	// createFrom is the first component that may be created when missing.
	createFrom int
	// checkFrom is the first component that must be owned by trustedUID and
	// not writable by group or others.
	checkFrom int
	// beneathFrom is the first component opened with RESOLVE_BENEATH.
	beneathFrom int
	// mode is the mode of directories this walk creates.
	mode uint32
}

func splitAbs(p string) []string { return strings.Split(strings.Trim(p, "/"), "/") }

// fileInfo is the part of stat(2) the writers use.
type fileInfo struct {
	mode    uint32
	uid     uint32
	nlink   uint64
	dev     uint64
	ino     uint64
	ctimeNs int64
	size    int64
}

func infoFromStat(st *unix.Stat_t) fileInfo {
	return fileInfo{
		mode:    st.Mode,
		uid:     st.Uid,
		nlink:   uint64(st.Nlink),
		dev:     uint64(st.Dev),
		ino:     st.Ino,
		ctimeNs: st.Ctim.Nano(),
		size:    st.Size,
	}
}

func (i fileInfo) isRegular() bool { return i.mode&unix.S_IFMT == unix.S_IFREG }
func (i fileInfo) isSymlink() bool { return i.mode&unix.S_IFMT == unix.S_IFLNK }

// statAt is fstatat(AT_SYMLINK_NOFOLLOW); a missing name is errNotExist.
func statAt(dirfd int, name string) (fileInfo, error) {
	var st unix.Stat_t
	for {
		err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.ENOENT) {
			return fileInfo{}, errNotExist
		}
		if err != nil {
			return fileInfo{}, err
		}
		return infoFromStat(&st), nil
	}
}

// errnoName renders an error as its errno name only ("ENOENT").
func errnoName(err error) string {
	var errno unix.Errno
	if errors.As(err, &errno) {
		if n := unix.ErrnoName(errno); n != "" {
			return n
		}
		return "errno " + strconv.Itoa(int(errno))
	}
	return "unexpected error"
}

// fsFailure is fs_error for a failed step, naming the errno only.
func fsFailure(step string, err error) *opError {
	return refusal(CodeFSError, step+" failed ("+errnoName(err)+")")
}

// asOpError turns any writer error into an opError.
func asOpError(err error) *opError {
	var oe *opError
	if errors.As(err, &oe) {
		return oe
	}
	if errors.Is(err, errNotExist) {
		return refusal(CodeFSError, "a directory on the way does not exist (ENOENT)")
	}
	return refusal(CodeFSError, "unexpected filesystem error ("+errnoName(err)+")")
}

// missingDirError is what a walk without creating returns for a missing
// component: errors.Is matches it as errNotExist, and it says which component
// was missing.
type missingDirError struct {
	index int
	rel   string
}

func (e *missingDirError) Error() string { return e.rel + " " + errNotExist.Error() }
func (e *missingDirError) Unwrap() error { return errNotExist }

// valueFreeWalkError classifies the error of a walk that a value-free gate ran
// without creating anything, before an apply that will create: nil when the
// walk stopped at a directory the apply itself creates (w.createFrom or
// below), otherwise the refusal the apply would end with — so that it is
// answered before any material is requested, not after the value was released.
func valueFreeWalkError(w dirWalk, err error) *opError {
	var missing *missingDirError
	if errors.As(err, &missing) {
		if missing.index >= w.createFrom {
			return nil
		}
		return refusal(CodeFSError, missing.rel+" does not exist (ENOENT)")
	}
	if errors.Is(err, errNotExist) {
		return nil
	}
	return asOpError(err)
}

func (f *hostFS) openRoot() (int, error) {
	fd, err := unix.Open(f.root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fsFailure("opening the filesystem root", err)
	}
	return fd, nil
}

// openDirAt opens one directory component without following a symlink.
func (f *hostFS) openDirAt(dirfd int, name string, beneath bool) (int, error) {
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if !f.forceOpenatFallback && !openat2Unavailable.Load() {
		how := unix.OpenHow{Flags: uint64(flags), Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS}
		if beneath {
			how.Resolve |= unix.RESOLVE_BENEATH
		}
		for attempt := 0; ; attempt++ {
			fd, err := unix.Openat2(dirfd, name, &how)
			if err == nil {
				return fd, nil
			}
			if (errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR)) && attempt < 8 {
				continue
			}
			if errors.Is(err, unix.ENOSYS) {
				openat2Unavailable.Store(true)
				break
			}
			return -1, classifyOpenError(dirfd, name, err)
		}
	}
	for {
		fd, err := unix.Openat(dirfd, name, flags, 0)
		if err == nil {
			return fd, nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return -1, classifyOpenError(dirfd, name, err)
	}
}

// classifyOpenError tells a symlink from a missing name from a non-directory.
// It is needed because the two open paths report a symlink differently:
// openat2 with RESOLVE_NO_SYMLINKS says ELOOP, but openat with
// O_NOFOLLOW|O_DIRECTORY says ENOTDIR (measured), which alone cannot be told
// apart from a regular file.
func classifyOpenError(dirfd int, name string, openErr error) error {
	info, err := statAt(dirfd, name)
	if errors.Is(err, errNotExist) {
		return errNotExist
	}
	if err != nil {
		return openErr
	}
	switch {
	case info.isSymlink():
		return errIsSymlink
	case info.mode&unix.S_IFMT == unix.S_IFDIR:
		return openErr
	default:
		return errNotDir
	}
}

// openDirs walks w and returns an fd of its last directory; the caller closes
// it. With create false a missing component is a *missingDirError (which
// errors.Is matches as errNotExist); with
// create true components from createFrom on are created with w.mode and
// trustedUID:trustedGID, and an earlier missing component is fs_error.
func (f *hostFS) openDirs(w dirWalk, create bool) (int, error) {
	fd, err := f.openRoot()
	if err != nil {
		return -1, err
	}
	rel := ""
	for i, comp := range w.components {
		rel += "/" + comp
		beneath := i >= w.beneathFrom
		nfd, err := f.openDirAt(fd, comp, beneath)
		created := false
		if errors.Is(err, errNotExist) && create && i >= w.createFrom {
			merr := unix.Mkdirat(fd, comp, w.mode)
			switch {
			case merr == nil:
				created = true
			case errors.Is(merr, unix.EEXIST):
			default:
				unix.Close(fd)
				return -1, fsFailure("creating "+rel, merr)
			}
			nfd, err = f.openDirAt(fd, comp, beneath)
		}
		unix.Close(fd)
		if err != nil {
			switch {
			case errors.Is(err, errIsSymlink):
				return -1, refusal(CodeRefusedSymlink, rel+" is a symbolic link")
			case errors.Is(err, errNotDir):
				return -1, refusal(CodeFSError, rel+" is not a directory (ENOTDIR)")
			case errors.Is(err, errNotExist):
				if create {
					return -1, refusal(CodeFSError, rel+" does not exist (ENOENT)")
				}
				return -1, &missingDirError{index: i, rel: rel}
			default:
				return -1, fsFailure("opening "+rel, err)
			}
		}
		fd = nfd
		if created {
			// mkdirat's mode is narrowed by the umask and the owner is
			// whoever runs the process; set both explicitly.
			if err := unix.Fchown(fd, int(f.trustedUID), int(f.trustedGID)); err != nil {
				unix.Close(fd)
				return -1, fsFailure("setting the owner of "+rel, err)
			}
			if err := unix.Fchmod(fd, w.mode); err != nil {
				unix.Close(fd)
				return -1, fsFailure("setting the mode of "+rel, err)
			}
		}
		if f.afterDirOpen != nil {
			f.afterDirOpen(rel)
		}
		if i >= w.checkFrom {
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err != nil {
				unix.Close(fd)
				return -1, fsFailure("inspecting "+rel, err)
			}
			if st.Uid != f.trustedUID || st.Mode&0o022 != 0 {
				unix.Close(fd)
				return -1, refusal(CodeRefusedParentInsecure, rel+" must be owned by root and not writable by group or others")
			}
		}
	}
	return fd, nil
}

// writeResult identifies the file a write left in place.
type writeResult struct {
	dev     uint64
	ino     uint64
	ctimeNs int64
}

// writeFileAt writes data to dirfd/name atomically (§5.7 step 6): a new
// temporary file created O_EXCL|O_NOFOLLOW, written, chowned, chmodded and
// synced, then renamed into place — with RENAME_NOREPLACE when replace is
// false, so a name that appeared meanwhile is refused and left untouched —
// and finally the directory synced.
//
// renamed reports whether the target now holds the new content. When renamed
// is true and err is not nil, only a step after the rename failed (inspecting
// the file or syncing the directory). Before a successful rename every error
// removes the temporary file again.
func writeFileAt(dirfd int, name string, data []byte, uid, gid int, mode uint32, replace bool, label string, beforeRename func()) (res writeResult, renamed bool, err error) {
	tmp, err := tempFileName()
	if err != nil {
		return res, false, refusal(CodeFSError, "choosing a temporary name next to "+label+" failed")
	}
	var tfd int
	for {
		tfd, err = unix.Openat(dirfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		return res, false, fsFailure("creating a temporary file next to "+label, err)
	}
	defer func() {
		unix.Close(tfd)
		if !renamed {
			_ = unix.Unlinkat(dirfd, tmp, 0)
		}
	}()
	if werr := writeAll(tfd, data); werr != nil {
		return res, false, fsFailure("writing "+label, werr)
	}
	if e := unix.Fchown(tfd, uid, gid); e != nil {
		return res, false, fsFailure("setting the owner of "+label, e)
	}
	if e := unix.Fchmod(tfd, mode); e != nil {
		return res, false, fsFailure("setting the mode of "+label, e)
	}
	if e := unix.Fsync(tfd); e != nil {
		return res, false, fsFailure("syncing "+label, e)
	}
	if beforeRename != nil {
		beforeRename()
	}
	var rerr error
	if replace {
		rerr = unix.Renameat(dirfd, tmp, dirfd, name)
	} else {
		rerr = renameNoReplace(dirfd, tmp, name)
		if errors.Is(rerr, unix.EEXIST) {
			return res, false, refusal(CodeRefusedNotOwned, label+" appeared while it was being written and was left untouched")
		}
	}
	if rerr != nil {
		return res, false, fsFailure("moving "+label+" into place", rerr)
	}
	renamed = true
	var st unix.Stat_t
	if e := unix.Fstat(tfd, &st); e != nil {
		return res, true, fsFailure("inspecting "+label, e)
	}
	res = writeResult{dev: uint64(st.Dev), ino: st.Ino, ctimeNs: st.Ctim.Nano()}
	if e := unix.Fsync(dirfd); e != nil {
		return res, true, fsFailure("syncing the directory of "+label, e)
	}
	return res, true, nil
}

// renameNoReplace is renameat2(RENAME_NOREPLACE), falling back to link(2) +
// unlink(2) — which fails with EEXIST just as atomically — on a filesystem
// that does not support the flag.
func renameNoReplace(dirfd int, from, to string) error {
	err := unix.Renameat2(dirfd, from, dirfd, to, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) {
		if lerr := unix.Linkat(dirfd, from, dirfd, to, 0); lerr != nil {
			return lerr
		}
		_ = unix.Unlinkat(dirfd, from, 0)
		return nil
	}
	return err
}

// removeIfSame unlinks dirfd/name only if it is still the file res
// identifies. It is used to take back a file this agent just created when the
// manifest could not record it.
func removeIfSame(dirfd int, name string, res writeResult) bool {
	info, err := statAt(dirfd, name)
	if err != nil || info.dev != res.dev || info.ino != res.ino {
		return false
	}
	if unix.Unlinkat(dirfd, name, 0) != nil {
		return false
	}
	_ = unix.Fsync(dirfd)
	return true
}

func writeAll(fd int, data []byte) error {
	for len(data) > 0 {
		n, err := unix.Write(fd, data)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func tempFileName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return ".sencai-tmp-" + hex.EncodeToString(b[:]), nil
}

// readSmallFile reads dirfd/name, which must still be the regular file info
// describes and at most max bytes. The caller zeroes the result when it can
// hold a value.
func readSmallFile(dirfd int, name string, info fileInfo, max int64) ([]byte, error) {
	if info.size > max {
		return nil, unix.EFBIG
	}
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if cur := infoFromStat(&st); !cur.isRegular() || cur.ino != info.ino || cur.dev != info.dev || cur.size != info.size {
		return nil, unix.ESTALE
	}
	data := make([]byte, info.size)
	off := 0
	for off < len(data) {
		n, err := unix.Read(fd, data[off:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			clear(data)
			return nil, err
		}
		if n == 0 {
			clear(data)
			return nil, unix.ESTALE
		}
		off += n
	}
	var extra [1]byte
	if n, _ := unix.Read(fd, extra[:]); n != 0 {
		clear(data)
		return nil, unix.ESTALE
	}
	return data, nil
}

// resolveUser maps an owner to a uid (§3.3, §5.7 step 5): a numeric id as is,
// the literal "root" to 0 WITHOUT any lookup (the agent image is FROM scratch
// and has no /etc/passwd, where user.Lookup("root") fails), anything else
// through the host's account database.
func (f *hostFS) resolveUser(name string) (int, bool) {
	// An all-digit owner is an id, never an account name: one out of range
	// is refused here instead of being looked up as a name.
	if allDigits(name) {
		return numericID(name)
	}
	if name == "root" {
		return 0, true
	}
	if f.lookupUser == nil {
		return 0, false
	}
	u, err := f.lookupUser(name)
	if err != nil {
		return 0, false
	}
	return numericID(u.Uid)
}

// resolveGroup is resolveUser for groups.
func (f *hostFS) resolveGroup(name string) (int, bool) {
	if allDigits(name) {
		return numericID(name)
	}
	if name == "root" {
		return 0, true
	}
	if f.lookupGroup == nil {
		return 0, false
	}
	g, err := f.lookupGroup(name)
	if err != nil {
		return 0, false
	}
	return numericID(g.Gid)
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func numericID(s string) (int, bool) {
	if !allDigits(s) || len(s) > 10 {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n > maxNumericOwnerID {
		return 0, false
	}
	return int(n), true
}
