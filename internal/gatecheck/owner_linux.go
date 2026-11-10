package gatecheck

import (
	"os"
	"syscall"
)

// ownedByRoot reports whether the file or directory belongs to uid 0.
func ownedByRoot(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}
