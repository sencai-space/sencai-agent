//go:build linux

package fleetsig

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Files kept in the agent's config directory.
const (
	StateFileName = "command-state.json"
	LockFileName  = "command-signing.lock"
	FlockFileName = "command-state.flock"
)

// The state file has a FIXED size and is written IN PLACE (F6/OPS-03):
//
//	[ slot A: 256 KiB ][ slot B: 256 KiB ]
//
// Every slot is  magic "SFS1" | seq u64 | len u32 | crc32(payload) u32 | JSON payload.
// A write goes to the slot that is not the newest valid one (pwrite + fdatasync);
// a read takes the valid slot with the higher seq. So:
//   - a write needs no new inode and no new block: an unprivileged user filling the
//     disk or exhausting inodes cannot switch the command channel off;
//   - an interrupted write leaves the other slot intact: after a restart the state
//     is either the old or the new one, never a broken one.
const (
	slotSize     = 256 * 1024
	stateSize    = 2 * slotSize
	slotHeader   = 20
	maxStateJSON = 240 * 1024
)

var slotMagic = [4]byte{'S', 'F', 'S', '1'}

// FileStore is the production Store: a preallocated two-slot state file and a
// separate latch file in one directory.
type FileStore struct {
	dir string

	mu     sync.Mutex
	f      *os.File
	seq    uint64
	active int // slot index (0 or 1) of the newest valid slot, -1 = none

	// writeAt is the pwrite used by Save; tests replace it to simulate ENOSPC.
	writeAt func(f *os.File, p []byte, off int64) (int, error)
	// syncData is fdatasync; replaced in tests.
	syncData func(f *os.File) error
	// ownerUID is the uid a state file must belong to (root in production).
	ownerUID uint32
}

// NewFileStore returns a store for dir (normally /etc/sencai-agent).
func NewFileStore(dir string) *FileStore {
	return &FileStore{
		dir: dir, active: -1, ownerUID: uint32(os.Geteuid()),
		writeAt:  func(f *os.File, p []byte, off int64) (int, error) { return f.WriteAt(p, off) },
		syncData: func(f *os.File) error { return unix.Fdatasync(int(f.Fd())) },
	}
}

func (s *FileStore) statePath() string { return filepath.Join(s.dir, StateFileName) }
func (s *FileStore) lockPath() string  { return filepath.Join(s.dir, LockFileName) }

// Dir returns the directory of the store.
func (s *FileStore) Dir() string { return s.dir }

// LockProcess takes an exclusive, non-blocking flock for the lifetime of the
// process; a second agent process over the same state would race it. The returned
// func releases the lock.
func (s *FileStore) LockProcess() (release func(), err error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, fmt.Errorf("fleetsig: create %s: %w", s.dir, err)
	}
	f, err := os.OpenFile(filepath.Join(s.dir, FlockFileName), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("fleetsig: open state lock: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errors.New("fleetsig: another sencai-agent process already holds the command state")
		}
		return nil, fmt.Errorf("fleetsig: lock the command state: %w", err)
	}
	return func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN); _ = f.Close() }, nil
}

func encodeSlot(seq uint64, payload []byte) []byte {
	b := make([]byte, slotHeader+len(payload))
	copy(b[0:4], slotMagic[:])
	binary.BigEndian.PutUint64(b[4:12], seq)
	binary.BigEndian.PutUint32(b[12:16], uint32(len(payload)))
	binary.BigEndian.PutUint32(b[16:20], crc32.ChecksumIEEE(payload))
	copy(b[slotHeader:], payload)
	return b
}

// decodeSlot returns the payload of a valid slot.
func decodeSlot(b []byte) (seq uint64, payload []byte, ok bool) {
	if len(b) < slotHeader || [4]byte(b[0:4]) != slotMagic {
		return 0, nil, false
	}
	seq = binary.BigEndian.Uint64(b[4:12])
	n := binary.BigEndian.Uint32(b[12:16])
	if seq == 0 || n == 0 || n > maxStateJSON || int(n) > len(b)-slotHeader {
		return 0, nil, false
	}
	payload = b[slotHeader : slotHeader+int(n)]
	if crc32.ChecksumIEEE(payload) != binary.BigEndian.Uint32(b[16:20]) {
		return 0, nil, false
	}
	return seq, payload, true
}

// Load implements Store. A damaged, foreign-owned, wrongly sized or symlinked file
// is set aside (command-state.json.corrupt-<unix>) and replaced by a fresh one,
// reported through LoadInfo.Reset.
func (s *FileStore) Load() (*State, LoadInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, LoadInfo{}, fmt.Errorf("create %s: %w", s.dir, err)
	}
	if s.f != nil {
		_ = s.f.Close()
		s.f, s.active, s.seq = nil, -1, 0
	}
	f, err := os.OpenFile(s.statePath(), os.O_RDWR|syscall.O_NOFOLLOW, 0)
	switch {
	case err == nil:
		st, perr := s.readState(f)
		if perr == nil {
			return st, LoadInfo{Existed: true}, nil
		}
		_ = f.Close()
		return s.setAsideAndCreate(perr)
	case errors.Is(err, os.ErrNotExist):
		st, cerr := s.create(newState(""))
		if cerr != nil {
			return nil, LoadInfo{}, cerr
		}
		return st, LoadInfo{Existed: false}, nil
	default:
		// ELOOP (a symlink), EACCES, EISDIR...: not a file we can trust.
		return s.setAsideAndCreate(err)
	}
}

func (s *FileStore) setAsideAndCreate(cause error) (*State, LoadInfo, error) {
	aside := s.statePath() + ".corrupt-" + strconv.FormatInt(time.Now().Unix(), 10)
	if err := os.Rename(s.statePath(), aside); err != nil {
		return nil, LoadInfo{}, fmt.Errorf("command state unusable (%v) and cannot be set aside: %w", cause, err)
	}
	st, err := s.create(newState(""))
	if err != nil {
		return nil, LoadInfo{}, fmt.Errorf("command state unusable (%v) and a new one cannot be created: %w", cause, err)
	}
	return st, LoadInfo{Existed: true, Reset: true}, nil
}

// readState validates the file (owner, mode, size) and picks the newest valid slot.
// On success it keeps f open as the write handle.
func (s *FileStore) readState(f *os.File) (*State, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	sys, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular():
		return nil, errors.New("not a regular file")
	case !ok || sys.Uid != s.ownerUID:
		return nil, errors.New("not owned by the agent user")
	case fi.Mode().Perm()&0o077 != 0:
		return nil, errors.New("accessible to group or others")
	case fi.Size() != stateSize:
		return nil, fmt.Errorf("size %d, want %d", fi.Size(), stateSize)
	}
	buf := make([]byte, stateSize)
	if _, err := f.ReadAt(buf, 0); err != nil {
		return nil, err
	}
	var bestSeq uint64
	best := -1
	var payload []byte
	for i := 0; i < 2; i++ {
		seq, p, ok := decodeSlot(buf[i*slotSize : (i+1)*slotSize])
		if ok && seq > bestSeq {
			bestSeq, best, payload = seq, i, p
		}
	}
	if best < 0 {
		return nil, errors.New("no valid slot")
	}
	var st State
	if err := json.Unmarshal(payload, &st); err != nil {
		return nil, fmt.Errorf("decode state: %w", err)
	}
	st.normalise()
	s.f, s.seq, s.active = f, bestSeq, best
	return &st, nil
}

// create makes a fresh preallocated file holding st in slot A, via a temporary
// file, fsync and rename.
func (s *FileStore) create(st *State) (*State, error) {
	payload, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	tmp := s.statePath() + ".tmp-" + strconv.Itoa(os.Getpid())
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create state file: %w", err)
	}
	cleanup := func() { _ = f.Close(); _ = os.Remove(tmp) }
	if err := unix.Fallocate(int(f.Fd()), 0, 0, stateSize); err != nil {
		// A filesystem without fallocate: write zeros so the blocks exist anyway.
		if err := f.Truncate(0); err != nil {
			cleanup()
			return nil, fmt.Errorf("preallocate state file: %w", err)
		}
		if _, err := f.WriteAt(make([]byte, stateSize), 0); err != nil {
			cleanup()
			return nil, fmt.Errorf("preallocate state file: %w", err)
		}
	}
	if _, err := f.WriteAt(encodeSlot(1, payload), 0); err != nil {
		cleanup()
		return nil, fmt.Errorf("write state file: %w", err)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return nil, err
	}
	if err := os.Rename(tmp, s.statePath()); err != nil {
		cleanup()
		return nil, fmt.Errorf("install state file: %w", err)
	}
	if err := syncDir(s.dir); err != nil {
		_ = f.Close()
		return nil, err
	}
	s.f, s.seq, s.active = f, 1, 0
	return st, nil
}

// Save implements Store: an in-place write of the inactive slot.
func (s *FileStore) Save(st *State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return errors.New("the command state file is not open")
	}
	payload, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if len(payload) > maxStateJSON {
		return fmt.Errorf("command state is %d bytes, more than the %d a slot holds", len(payload), maxStateJSON)
	}
	next := 1 - s.active
	if s.active < 0 {
		next = 0
	}
	seq := s.seq + 1
	buf := encodeSlot(seq, payload)
	n, err := s.writeAt(s.f, buf, int64(next)*slotSize)
	if err != nil {
		return fmt.Errorf("write command state: %w", err)
	}
	if n != len(buf) {
		return fmt.Errorf("write command state: short write (%d of %d)", n, len(buf))
	}
	if err := s.syncData(s.f); err != nil {
		return fmt.Errorf("sync command state: %w", err)
	}
	s.seq, s.active = seq, next
	return nil
}

// LockExists implements Store. Any error but "does not exist" is returned: the
// verifier then treats the latch as set (never as clear).
func (s *FileStore) LockExists() (bool, error) {
	_, err := os.Lstat(s.lockPath())
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	default:
		return false, err
	}
}

// CreateLock implements Store: tmp file, fsync, rename, fsync of the directory.
func (s *FileStore) CreateLock() error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	tmp := s.lockPath() + ".tmp-" + strconv.Itoa(os.Getpid())
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString("signed commands are required; remove with: sencai-agent signing reset --unlock\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, s.lockPath()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(s.dir)
}

// RemoveLock deletes the latch. Only the local "signing reset --unlock" command
// calls it; no remote message ever can.
func (s *FileStore) RemoveLock() error {
	if err := os.Remove(s.lockPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(s.dir)
}

// Close releases the state file handle.
func (s *FileStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// peekState reads the state file without touching it: no create, no rename, no
// write handle. A missing file is (nil, nil).
func peekState(dir string) (*State, error) {
	f, err := os.OpenFile(filepath.Join(dir, StateFileName), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s := &FileStore{dir: dir, ownerUID: uint32(os.Geteuid())}
	// readState keeps the handle in s.f; use a throwaway store and drop it.
	st, err := s.readState(f)
	s.f = nil
	return st, err
}
