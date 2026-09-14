//go:build linux

package secretdelivery

import (
	"errors"
	"path"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// manifestStore reads and writes the manifest file. Every update re-reads the
// file under one mutex and writes it back atomically (temporary file + rename
// + directory sync), so two deliveries to different targets running at the
// same time never lose each other's entry.
type manifestStore struct {
	path       string
	trustedUID uint32
	trustedGID uint32
	now        func() time.Time
	mu         sync.Mutex
}

func (s *manifestStore) read() (*Manifest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

// load returns an empty manifest when the file does not exist, and
// ErrManifestUnreadable for anything this agent could not have written: a
// symlink, not a regular file, not owned by root, writable by group or
// others, larger than the cap, or content that does not parse.
func (s *manifestStore) load() (*Manifest, error) {
	fd, err := unix.Open(s.path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return newManifest(), nil
	}
	if err != nil {
		return nil, ErrManifestUnreadable
	}
	var st unix.Stat_t
	ferr := unix.Fstat(fd, &st)
	unix.Close(fd)
	if ferr != nil {
		return nil, ErrManifestUnreadable
	}
	info := infoFromStat(&st)
	if !info.isRegular() || info.uid != s.trustedUID || info.mode&0o022 != 0 || info.size > maxManifestBytes {
		return nil, ErrManifestUnreadable
	}
	dir, name := path.Split(s.path)
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrManifestUnreadable
	}
	defer unix.Close(dfd)
	data, err := readSmallFile(dfd, name, info, maxManifestBytes)
	if err != nil {
		return nil, ErrManifestUnreadable
	}
	return parseManifest(data)
}

// update applies fn to the current manifest and saves it. fn's error aborts
// without writing. Tombstones are pruned on every write.
func (s *manifestStore) update(fn func(m *Manifest) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.load()
	if err != nil {
		return err
	}
	if err := fn(m); err != nil {
		return err
	}
	m.pruneTombstones(s.now())
	return s.save(m)
}

func (s *manifestStore) save(m *Manifest) error {
	data, err := marshalManifest(m)
	if err != nil {
		return refusal(CodeFSError, "encoding the delivery manifest failed")
	}
	dir, name := path.Split(s.path)
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fsFailure("opening the directory of the delivery manifest", err)
	}
	defer unix.Close(dfd)
	_, _, err = writeFileAt(dfd, name, data, int(s.trustedUID), int(s.trustedGID), 0o600, true, "the delivery manifest", nil)
	return err
}

// manifestFailureText renders a manifest read/write error for a result text.
func manifestFailureText(err error) string {
	if errors.Is(err, ErrManifestUnreadable) {
		return ManifestUnreadableError
	}
	var oe *opError
	if errors.As(err, &oe) {
		return oe.text
	}
	return "writing the delivery manifest failed (" + errnoName(err) + ")"
}
