//go:build linux

package fleetsig

import (
	"fmt"
	"os"
	"syscall"
)

// readRootOwned reads a key file that must be owned by root and writable by no
// one else (precedent: the secret delivery manifest store). A key file anyone
// can edit would let an unprivileged user make the agent trust their key.
func readRootOwned(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("fleetsig: %s is not a regular file", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return nil, fmt.Errorf("fleetsig: %s must be owned by root", path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("fleetsig: %s must not be writable by group or others", path)
	}
	return os.ReadFile(path)
}
