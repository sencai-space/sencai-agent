package fleetsig

import (
	"encoding/json"
	"sync"
)

// LoadInfo describes how a state was obtained.
type LoadInfo struct {
	// Existed is false when there was no state file at all (first start).
	Existed bool
	// Reset is true when the file was unreadable or damaged: it was set aside and
	// an empty state created. The verifier then sets a fence so nothing issued
	// before the loss can be replayed.
	Reset bool
}

// Store persists the verifier state and the one-way latch ("lock").
//
// Save must be durable when it returns (the decision is written BEFORE a
// command runs) and must never leave a half-written state visible to Load.
type Store interface {
	Load() (*State, LoadInfo, error)
	Save(*State) error
	// LockExists reports whether the latch exists. An error other than "does not
	// exist" must be returned as an error: the verifier then treats the latch as set.
	LockExists() (bool, error)
	// CreateLock creates the latch durably (idempotent).
	CreateLock() error
}

// MemStore is a Store in memory, for tests and for hosts that cannot persist.
type MemStore struct {
	mu       sync.Mutex
	state    *State
	locked   bool
	SaveErr  error // returned by Save while non-nil (tests simulate a full disk)
	LockErr  error // returned by CreateLock while non-nil
	Saves    int
	LoadInfo LoadInfo
}

// Load implements Store.
func (m *MemStore) Load() (*State, LoadInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state == nil {
		return nil, m.LoadInfo, nil
	}
	// A JSON round trip, exactly like the file store: a field that is not
	// serialised would be lost here too, and the tests would show it.
	b, err := json.Marshal(m.state)
	if err != nil {
		return nil, LoadInfo{}, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, LoadInfo{}, err
	}
	st.normalise()
	return &st, LoadInfo{Existed: true}, nil
}

// Save implements Store.
func (m *MemStore) Save(s *State) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.SaveErr != nil {
		return m.SaveErr
	}
	m.state = s.clone()
	m.Saves++
	return nil
}

// LockExists implements Store.
func (m *MemStore) LockExists() (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.locked, nil
}

// CreateLock implements Store.
func (m *MemStore) CreateLock() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.LockErr != nil {
		return m.LockErr
	}
	m.locked = true
	return nil
}

// SetLocked sets the latch directly (tests).
func (m *MemStore) SetLocked(v bool) {
	m.mu.Lock()
	m.locked = v
	m.mu.Unlock()
}
