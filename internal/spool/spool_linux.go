//go:build linux

package spool

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// openDir opens the spool directory and proves it is safe to use. Every later
// operation works relative to the returned descriptor, so nothing that happens to
// the path after this check (a symlink swapped in, a rename) changes where a file
// is read or written. With create, a missing directory is made (mode 0700); the
// parent must already exist. A missing directory without create is fs.ErrNotExist.
func (s *Spool) openDir(create bool) (*os.File, error) {
	if err := s.checkParent(); err != nil {
		return nil, err
	}
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	made := false
	fd, err := unix.Open(s.dir, flags, 0)
	if errors.Is(err, unix.ENOENT) && create {
		if mkErr := unix.Mkdir(s.dir, 0o700); mkErr == nil {
			made = true
		} else if !errors.Is(mkErr, unix.EEXIST) {
			return nil, fmt.Errorf("spool: create %s: %w", s.dir, mkErr)
		}
		fd, err = unix.Open(s.dir, flags, 0)
	}
	switch {
	case err == nil:
	case errors.Is(err, unix.ENOENT):
		return nil, fmt.Errorf("spool: %s: %w", s.dir, fs.ErrNotExist)
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR):
		// O_NOFOLLOW|O_DIRECTORY reports a symbolic link as either, depending on the kernel.
		return nil, fmt.Errorf("%w: %s is not a plain directory (symbolic link or other file type)", ErrUnsafe, s.dir)
	default:
		return nil, fmt.Errorf("spool: open %s: %w", s.dir, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("spool: stat %s: %w", s.dir, err)
	}
	if made {
		// The mode a new directory gets is subject to the umask; this one is ours, so set it.
		if err := unix.Fchmod(fd, 0o700); err != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("spool: chmod %s: %w", s.dir, err)
		}
		st.Mode = st.Mode&^0o7777 | 0o700
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: %s is not a directory", ErrUnsafe, s.dir)
	case st.Uid != s.owner:
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: %s is owned by uid %d, expected %d", ErrUnsafe, s.dir, st.Uid, s.owner)
	case st.Mode&0o7777&^0o700 != 0:
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: %s has mode %04o, expected 0700", ErrUnsafe, s.dir, st.Mode&0o7777)
	}
	return os.NewFile(uintptr(fd), s.dir), nil
}

// checkParent refuses a spool whose parent directory somebody else could change.
// The parent is resolved normally (the operator may have linked the state directory
// elsewhere); what counts is the directory it ends up in: owned by the agent's user
// and not writable by group or others, otherwise another user could swap the spool
// directory for one of their own.
func (s *Spool) checkParent() error {
	parent := filepath.Dir(s.dir)
	var st unix.Stat_t
	if err := unix.Stat(parent, &st); err != nil {
		return fmt.Errorf("spool: stat %s: %w", parent, err)
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		return fmt.Errorf("%w: %s is not a directory", ErrUnsafe, parent)
	case st.Uid != s.owner:
		return fmt.Errorf("%w: %s is owned by uid %d, expected %d", ErrUnsafe, parent, st.Uid, s.owner)
	case st.Mode&0o022 != 0:
		return fmt.Errorf("%w: %s is writable by group or others (mode %04o)", ErrUnsafe, parent, st.Mode&0o7777)
	}
	return nil
}

// Put stores payload as the newest result of kind, replacing an older one. The
// file is complete and durable (written, synced, renamed over the old name, directory
// synced) or absent: a reader never sees half a result.
func (s *Spool) Put(kind Kind, payload []byte) error {
	if !validKind(kind) {
		return ErrInvalidKind
	}
	if len(payload) == 0 || len(payload) > MaxFileBytes {
		return ErrTooLarge
	}
	if err := checkContent(kind, payload); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.openDir(true)
	if err != nil {
		return err
	}
	defer d.Close()
	dfd := int(d.Fd())
	s.sweepTemps(d)

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("spool: random name: %w", err)
	}
	tmp := tmpPrefix + string(kind) + "-" + hex.EncodeToString(rnd[:])
	fd, err := unix.Openat(dfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("spool: create temporary file: %w", err)
	}
	f := os.NewFile(uintptr(fd), tmp)
	fail := func(step string, err error) error {
		_ = f.Close()
		_ = unix.Unlinkat(dfd, tmp, 0)
		return fmt.Errorf("spool: %s %s: %w", step, kind, err)
	}
	// Create applies the umask, which can only remove bits; this makes the mode exact.
	if err := f.Chmod(0o600); err != nil {
		return fail("chmod", err)
	}
	if _, err := f.Write(payload); err != nil {
		return fail("write", err)
	}
	if err := f.Sync(); err != nil {
		return fail("sync", err)
	}
	if err := f.Close(); err != nil {
		_ = unix.Unlinkat(dfd, tmp, 0)
		return fmt.Errorf("spool: close %s: %w", kind, err)
	}
	if err := unix.Renameat(dfd, tmp, dfd, fileName(kind)); err != nil {
		_ = unix.Unlinkat(dfd, tmp, 0)
		return fmt.Errorf("spool: rename %s: %w", kind, err)
	}
	if err := unix.Fsync(dfd); err != nil {
		// The result is in place; only its durability across a power cut is uncertain.
		s.logf("spool: directory sync after storing %s failed (result is stored): %v", kind, err)
	}
	return nil
}

// Get returns the spooled result of kind. ok is false when there is none, and also
// when the file was unusable and has been discarded (symbolic link, wrong owner or
// mode, hard-linked or special file, over the size limit, not the JSON that was
// written): that is logged, never returned as data and never an error. A non-nil
// error means the spool itself cannot be used (unsafe directory, I/O error).
func (s *Spool) Get(kind Kind) (payload []byte, ok bool, err error) {
	if !validKind(kind) {
		return nil, false, ErrInvalidKind
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.openDir(false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer d.Close()
	dfd := int(d.Fd())
	name := fileName(kind)

	fd, err := unix.Openat(dfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	switch {
	case err == nil:
	case errors.Is(err, unix.ENOENT):
		return nil, false, nil
	case errors.Is(err, unix.ELOOP):
		s.discard(dfd, name, "is a symbolic link")
		return nil, false, nil
	default:
		return nil, false, fmt.Errorf("spool: open %s: %w", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, false, fmt.Errorf("spool: stat %s: %w", name, err)
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		s.discard(dfd, name, "is not a regular file")
		return nil, false, nil
	case st.Uid != s.owner:
		s.discard(dfd, name, fmt.Sprintf("is owned by uid %d, expected %d", st.Uid, s.owner))
		return nil, false, nil
	case st.Mode&0o7777&^0o600 != 0:
		s.discard(dfd, name, fmt.Sprintf("has mode %04o, expected 0600", st.Mode&0o7777))
		return nil, false, nil
	case uint64(st.Nlink) != 1:
		s.discard(dfd, name, "has more than one hard link")
		return nil, false, nil
	case st.Size > MaxFileBytes:
		s.discard(dfd, name, fmt.Sprintf("is %d bytes, over the %d byte limit", st.Size, MaxFileBytes))
		return nil, false, nil
	}
	// The size was checked on the open descriptor, but read at most one byte more than
	// the limit anyway: the file may still grow while it is read.
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, false, fmt.Errorf("spool: read %s: %w", name, err)
	}
	if len(data) > MaxFileBytes {
		s.discard(dfd, name, fmt.Sprintf("grew over the %d byte limit while being read", MaxFileBytes))
		return nil, false, nil
	}
	if err := checkContent(kind, data); err != nil {
		s.discard(dfd, name, "is corrupt: "+err.Error())
		return nil, false, nil
	}
	return data, true, nil
}

// Remove deletes the spooled result of kind (none is not an error). The caller does
// it after the result was handed to the gateway.
func (s *Spool) Remove(kind Kind) error {
	if !validKind(kind) {
		return ErrInvalidKind
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.openDir(false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer d.Close()
	dfd := int(d.Fd())
	if err := unix.Unlinkat(dfd, fileName(kind), 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("spool: remove %s: %w", kind, err)
	}
	if err := unix.Fsync(dfd); err != nil {
		s.logf("spool: directory sync after removing %s failed: %v", kind, err)
	}
	return nil
}

// Pending lists the kinds that have a spool file, oldest first (by modification
// time, which is when the result was stored; ties keep the order of Kinds). It
// looks at names only: whether a file is usable is decided by Get.
func (s *Spool) Pending() ([]Kind, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.openDir(false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer d.Close()
	dfd := int(d.Fd())

	type entry struct {
		kind Kind
		mt   int64
	}
	var found []entry
	for _, k := range Kinds {
		var st unix.Stat_t
		err := unix.Fstatat(dfd, fileName(k), &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("spool: stat %s: %w", fileName(k), err)
		}
		sec, nsec := st.Mtim.Unix()
		found = append(found, entry{kind: k, mt: sec*1e9 + nsec})
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].mt < found[j].mt })
	out := make([]Kind, 0, len(found))
	for _, e := range found {
		out = append(out, e.kind)
	}
	return out, nil
}

// discard removes an unusable file (the link itself, never what a link points to)
// and says why. It never fails the caller: a file that cannot even be removed is
// reported and left, and the next Put replaces it by rename.
func (s *Spool) discard(dfd int, name, reason string) {
	err := unix.Unlinkat(dfd, name, 0)
	if errors.Is(err, unix.EISDIR) {
		err = unix.Unlinkat(dfd, name, unix.AT_REMOVEDIR)
	}
	if err != nil && !errors.Is(err, unix.ENOENT) {
		s.logf("spool: %s %s; could not remove it: %v", name, reason, err)
		return
	}
	s.logf("spool: discarded %s: it %s", name, reason)
}

// sweepTemps removes temporary files a crashed Put left behind. Only one agent
// process uses the spool (the command-state lock keeps a second one out) and Put
// holds s.mu, so no temporary file of a live write can be among them.
func (s *Spool) sweepTemps(d *os.File) {
	names, err := d.Readdirnames(-1)
	if err != nil {
		return
	}
	dfd := int(d.Fd())
	for _, n := range names {
		if strings.HasPrefix(n, tmpPrefix) {
			_ = unix.Unlinkat(dfd, n, 0)
		}
	}
}
