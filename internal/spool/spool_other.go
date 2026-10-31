//go:build !linux

package spool

// The spool relies on openat-style calls (O_NOFOLLOW relative to a directory
// descriptor, renameat, unlinkat). On any other GOOS the package still compiles so
// the agent binary builds, but nothing is stored: the agent behaves as it did
// before the spool existed (a result produced offline is dropped).

// Put refuses.
func (s *Spool) Put(Kind, []byte) error { return ErrUnsupported }

// Get finds nothing.
func (s *Spool) Get(Kind) ([]byte, bool, error) { return nil, false, nil }

// Remove does nothing.
func (s *Spool) Remove(Kind) error { return nil }

// Pending lists nothing.
func (s *Spool) Pending() ([]Kind, error) { return nil, nil }
