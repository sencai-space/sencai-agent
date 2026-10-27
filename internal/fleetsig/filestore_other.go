//go:build !linux

package fleetsig

import "errors"

// Names of the files in the config directory (see filestore_linux.go).
const (
	StateFileName = "command-state.json"
	LockFileName  = "command-signing.lock"
	FlockFileName = "command-state.flock"
)

var errUnsupported = errors.New("fleetsig: the command state file is only supported on linux")

// FileStore is not available off linux; every method fails, so a verifier built on
// it runs fail-closed.
type FileStore struct{ dir string }

// NewFileStore returns a store that fails every call.
func NewFileStore(dir string) *FileStore { return &FileStore{dir: dir} }

func (s *FileStore) Dir() string                     { return s.dir }
func (s *FileStore) LockProcess() (func(), error)    { return nil, errUnsupported }
func (s *FileStore) Load() (*State, LoadInfo, error) { return nil, LoadInfo{}, errUnsupported }
func (s *FileStore) Save(*State) error               { return errUnsupported }
func (s *FileStore) LockExists() (bool, error)       { return false, errUnsupported }
func (s *FileStore) CreateLock() error               { return errUnsupported }
func (s *FileStore) RemoveLock() error               { return errUnsupported }
func (s *FileStore) Close() error                    { return nil }

func peekState(dir string) (*State, error) { return nil, errUnsupported }
