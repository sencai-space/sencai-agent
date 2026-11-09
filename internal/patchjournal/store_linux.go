//go:build linux

package patchjournal

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Dir is the journal directory. It is safe for concurrent use inside one process; the
// agent holds the process-wide command-state lock, so there is one agent per directory.
type Dir struct {
	path  string
	owner uint32
	logf  func(format string, args ...any)
	mu    sync.Mutex
}

// NewDir returns the Dir for path. owner is the uid that must own the directory and every
// file in it (os.Geteuid() in production: root). logf may be nil.
func NewDir(path string, owner uint32, logf func(format string, args ...any)) *Dir {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Dir{path: path, owner: owner, logf: logf}
}

// Path is the directory path.
func (d *Dir) Path() string { return d.path }

const (
	tmpPrefix  = ".tmp-"
	tmpMaxAge  = 5 * time.Minute
	journalExt = ".json"
	specExt    = ".spec.json"
	ackExt     = ".ack"
)

var reJournalFile = regexp.MustCompile(`^([a-z0-9]{24,32})\.json$`)

// Ensure creates the directory (one level, mode 0700; the parent must exist and be safe)
// and proves it is safe to use.
func (d *Dir) Ensure() error {
	f, err := d.openDir(true)
	if err != nil {
		return err
	}
	return f.Close()
}

// openDir opens the directory and proves it is safe; later operations work relative to the
// returned descriptor, so nothing that happens to the path afterwards changes where a file
// is read or written. A missing directory without create is ErrNotExist.
func (d *Dir) openDir(create bool) (*os.File, error) {
	if err := d.checkParent(); err != nil {
		return nil, err
	}
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	made := false
	fd, err := unix.Open(d.path, flags, 0)
	if errors.Is(err, unix.ENOENT) && create {
		if mkErr := unix.Mkdir(d.path, 0o700); mkErr == nil {
			made = true
		} else if !errors.Is(mkErr, unix.EEXIST) {
			return nil, fmt.Errorf("patchjournal: create %s: %w", d.path, mkErr)
		}
		fd, err = unix.Open(d.path, flags, 0)
	}
	switch {
	case err == nil:
	case errors.Is(err, unix.ENOENT):
		return nil, fmt.Errorf("%w: %s", ErrNotExist, d.path)
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR):
		return nil, fmt.Errorf("%w: %s is not a plain directory (symbolic link or other file type)", ErrUnsafe, d.path)
	default:
		return nil, fmt.Errorf("patchjournal: open %s: %w", d.path, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("patchjournal: stat %s: %w", d.path, err)
	}
	if made {
		if err := unix.Fchmod(fd, 0o700); err != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("patchjournal: chmod %s: %w", d.path, err)
		}
		st.Mode = st.Mode&^0o7777 | 0o700
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: %s is not a directory", ErrUnsafe, d.path)
	case st.Uid != d.owner:
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: %s is owned by uid %d, expected %d", ErrUnsafe, d.path, st.Uid, d.owner)
	case st.Mode&0o7777&^0o700 != 0:
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: %s has mode %04o, expected 0700", ErrUnsafe, d.path, st.Mode&0o7777)
	}
	return os.NewFile(uintptr(fd), d.path), nil
}

// checkParent refuses a directory whose parent somebody else could change.
func (d *Dir) checkParent() error {
	parent := filepath.Dir(d.path)
	var st unix.Stat_t
	if err := unix.Stat(parent, &st); err != nil {
		return fmt.Errorf("patchjournal: stat %s: %w", parent, err)
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		return fmt.Errorf("%w: %s is not a directory", ErrUnsafe, parent)
	case st.Uid != d.owner:
		return fmt.Errorf("%w: %s is owned by uid %d, expected %d", ErrUnsafe, parent, st.Uid, d.owner)
	case st.Mode&0o022 != 0:
		return fmt.Errorf("%w: %s is writable by group or others (mode %04o)", ErrUnsafe, parent, st.Mode&0o7777)
	}
	return nil
}

// readFile reads name from the directory descriptor. A file that violates the rules is
// removed (when it is not a directory) and reported as ErrNotExist wrapping the reason.
func (d *Dir) readFile(dfd int, name string, max int64) ([]byte, error) {
	fd, err := unix.Openat(dfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	switch {
	case err == nil:
	case errors.Is(err, unix.ENOENT):
		return nil, ErrNotExist
	case errors.Is(err, unix.ELOOP):
		return nil, d.discard(dfd, name, "it is a symbolic link")
	default:
		return nil, fmt.Errorf("patchjournal: open %s: %w", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("patchjournal: stat %s: %w", name, err)
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return nil, d.discard(dfd, name, "it is not a regular file")
	case st.Uid != d.owner:
		return nil, d.discard(dfd, name, fmt.Sprintf("it is owned by uid %d, expected %d", st.Uid, d.owner))
	case st.Mode&0o7777 != 0o600:
		return nil, d.discard(dfd, name, fmt.Sprintf("it has mode %04o, expected 0600", st.Mode&0o7777))
	case st.Nlink != 1:
		return nil, d.discard(dfd, name, "it is hard-linked")
	case st.Size <= 0 || st.Size > max:
		return nil, d.discard(dfd, name, fmt.Sprintf("its size %d is outside 1..%d", st.Size, max))
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fmt.Errorf("patchjournal: read %s: %w", name, err)
	}
	if int64(len(b)) > max {
		return nil, d.discard(dfd, name, "it grew past the size limit while it was read")
	}
	return b, nil
}

func (d *Dir) discard(dfd int, name, why string) error {
	d.logf("patchjournal: discarding %s/%s: %s", d.path, name, why)
	_ = unix.Unlinkat(dfd, name, 0) // fails on a directory, which is then left alone
	return fmt.Errorf("%w (discarded: %s)", ErrNotExist, why)
}

// writeFile writes data atomically: complete and durable, or absent.
func (d *Dir) writeFile(name string, data []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	dir, err := d.openDir(true)
	if err != nil {
		return err
	}
	defer dir.Close()
	dfd := int(dir.Fd())
	d.sweepTemps(dir)

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("patchjournal: random name: %w", err)
	}
	tmp := tmpPrefix + hex.EncodeToString(rnd[:])
	fd, err := unix.Openat(dfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("patchjournal: create temporary file: %w", err)
	}
	f := os.NewFile(uintptr(fd), tmp)
	fail := func(step string, err error) error {
		_ = f.Close()
		_ = unix.Unlinkat(dfd, tmp, 0)
		return fmt.Errorf("patchjournal: %s %s: %w", step, name, err)
	}
	if err := f.Chmod(0o600); err != nil {
		return fail("chmod", err)
	}
	if _, err := f.Write(data); err != nil {
		return fail("write", err)
	}
	if err := f.Sync(); err != nil {
		return fail("sync", err)
	}
	if err := f.Close(); err != nil {
		_ = unix.Unlinkat(dfd, tmp, 0)
		return fmt.Errorf("patchjournal: close %s: %w", name, err)
	}
	if err := unix.Renameat(dfd, tmp, dfd, name); err != nil {
		_ = unix.Unlinkat(dfd, tmp, 0)
		return fmt.Errorf("patchjournal: rename %s: %w", name, err)
	}
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("patchjournal: sync directory: %w", err)
	}
	return nil
}

// sweepTemps removes temporary files a crashed writer left behind.
func (d *Dir) sweepTemps(dir *os.File) {
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return
	}
	dfd := int(dir.Fd())
	for _, n := range names {
		if !strings.HasPrefix(n, tmpPrefix) {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(dfd, n, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		if time.Since(time.Unix(st.Mtim.Sec, st.Mtim.Nsec)) > tmpMaxAge {
			_ = unix.Unlinkat(dfd, n, 0)
		}
	}
	_, _ = dir.Seek(0, io.SeekStart)
}

func (d *Dir) read(name string, max int64) ([]byte, error) {
	dir, err := d.openDir(false)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return d.readFile(int(dir.Fd()), name, max)
}

func checkCID(cid string) error {
	if !ValidCID(cid) {
		return ErrBadCID
	}
	return nil
}

// WriteJournal stores j under its cid.
func (d *Dir) WriteJournal(j *Journal) error {
	if err := checkCID(j.CID); err != nil {
		return err
	}
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	if len(b) > MaxJournalBytes {
		return fmt.Errorf("patchjournal: journal %d bytes exceeds %d", len(b), MaxJournalBytes)
	}
	return d.writeFile(j.CID+journalExt, b)
}

// ReadJournal reads the journal of cid; ErrNotExist when there is none (or it was discarded).
func (d *Dir) ReadJournal(cid string) (*Journal, error) {
	if err := checkCID(cid); err != nil {
		return nil, err
	}
	b, err := d.read(cid+journalExt, MaxJournalBytes)
	if err != nil {
		return nil, err
	}
	var j Journal
	if err := json.Unmarshal(b, &j); err != nil || j.CID != cid || j.V != 1 {
		d.discardNamed(cid+journalExt, "it is not a journal of this command")
		return nil, fmt.Errorf("%w (discarded: not a journal of this command)", ErrNotExist)
	}
	return &j, nil
}

func (d *Dir) discardNamed(name, why string) {
	dir, err := d.openDir(false)
	if err != nil {
		return
	}
	defer dir.Close()
	_ = d.discard(int(dir.Fd()), name, why)
}

// WriteSpec stores the helper input.
func (d *Dir) WriteSpec(s *Spec) error {
	if err := checkCID(s.CID); err != nil {
		return err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if len(b) > MaxSpecBytes {
		return fmt.Errorf("patchjournal: spec %d bytes exceeds %d", len(b), MaxSpecBytes)
	}
	return d.writeFile(s.CID+specExt, b)
}

// ReadSpec reads the helper input of cid.
func (d *Dir) ReadSpec(cid string) (*Spec, error) {
	if err := checkCID(cid); err != nil {
		return nil, err
	}
	b, err := d.read(cid+specExt, MaxSpecBytes)
	if err != nil {
		return nil, err
	}
	var s Spec
	if err := json.Unmarshal(b, &s); err != nil || s.CID != cid || s.V != 1 {
		d.discardNamed(cid+specExt, "it is not a spec of this command")
		return nil, fmt.Errorf("%w (discarded: not a spec of this command)", ErrNotExist)
	}
	return &s, nil
}

// WriteAck stores the delivery bookkeeping of cid.
func (d *Dir) WriteAck(cid string, a Ack) error {
	if err := checkCID(cid); err != nil {
		return err
	}
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return d.writeFile(cid+ackExt, b)
}

// ReadAck reads the delivery bookkeeping; a missing file reads as the zero Ack.
func (d *Dir) ReadAck(cid string) (Ack, error) {
	var a Ack
	if err := checkCID(cid); err != nil {
		return a, err
	}
	b, err := d.read(cid+ackExt, MaxAckBytes)
	if errors.Is(err, ErrNotExist) {
		return a, nil
	}
	if err != nil {
		return a, err
	}
	if err := json.Unmarshal(b, &a); err != nil {
		d.discardNamed(cid+ackExt, "it is not an ack file")
		return Ack{}, nil
	}
	return a, nil
}

// List returns the command ids that have a journal, sorted. A missing directory is empty.
func (d *Dir) List() ([]string, error) {
	dir, err := d.openDir(false)
	if errors.Is(err, ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, fmt.Errorf("patchjournal: list %s: %w", d.path, err)
	}
	var cids []string
	for _, n := range names {
		if m := reJournalFile.FindStringSubmatch(n); m != nil {
			cids = append(cids, m[1])
		}
	}
	sort.Strings(cids)
	return cids, nil
}

// RemoveSpec deletes the helper input of cid (a missing file is not an error).
func (d *Dir) RemoveSpec(cid string) error { return d.removeFiles(cid, specExt) }

// Remove deletes the spec, the journal and the ack of cid.
func (d *Dir) Remove(cid string) error { return d.removeFiles(cid, specExt, journalExt, ackExt) }

func (d *Dir) removeFiles(cid string, exts ...string) error {
	if err := checkCID(cid); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	dir, err := d.openDir(false)
	if errors.Is(err, ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	for _, e := range exts {
		if err := unix.Unlinkat(int(dir.Fd()), cid+e, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("patchjournal: remove %s: %w", cid+e, err)
		}
	}
	return nil
}

// LockName is the file inside the patch directory that serialises the package manager work of
// the agent: one apply per host, no preview or package-list refresh under it.
//
// It lives HERE and not in /run/lock (where it was): that directory is sticky and world
// writable, so any local user could create the file first and keep every apply refused. The
// patch directory is 0700 and owned by the agent's user, and the file is held to the same rules
// as a journal.
const LockName = "patch.lock"

// OpenLock opens (creating it) the lock file of the patch directory and proves it is ours: a
// regular file, owned by the agent's user, mode 0600, one link, never reached through a
// symbolic link. The caller takes the flock; closing the file releases it.
func (d *Dir) OpenLock() (*os.File, error) {
	dir, err := d.openDir(true)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	fd, err := unix.Openat(int(dir.Fd()), LockName, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("patchjournal: open %s: %w", LockName, err)
	}
	f := os.NewFile(uintptr(fd), LockName)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("patchjournal: stat %s: %w", LockName, err)
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		err = fmt.Errorf("%w: %s is not a regular file", ErrUnsafe, LockName)
	case st.Uid != d.owner:
		err = fmt.Errorf("%w: %s is owned by uid %d, expected %d", ErrUnsafe, LockName, st.Uid, d.owner)
	case st.Nlink != 1:
		err = fmt.Errorf("%w: %s is hard-linked", ErrUnsafe, LockName)
	case st.Mode&0o7777 != 0o600:
		// Ours (the directory is root only, so nobody else could have made it) and only the mode
		// is off, e.g. created under an unusual umask: put it right instead of refusing for ever.
		// The file holds nothing, so there is nothing to protect by refusing.
		if cerr := unix.Fchmod(fd, 0o600); cerr != nil {
			err = fmt.Errorf("%w: %s has mode %04o and cannot be corrected: %v", ErrUnsafe, LockName, st.Mode&0o7777, cerr)
		} else {
			d.logf("patchjournal: %s had mode %04o, set to 0600", LockName, st.Mode&0o7777)
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// TryLock takes the patch lock without waiting. release gives it up (closing the file does the
// same, so a crash releases it). ErrLockBusy means another holder has it.
func (d *Dir) TryLock() (release func(), err error) {
	f, err := d.OpenLock()
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrLockBusy
		}
		return nil, fmt.Errorf("patchjournal: flock %s: %w", LockName, err)
	}
	return func() { _ = f.Close() }, nil
}
