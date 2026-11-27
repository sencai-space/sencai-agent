// Package trustedbin finds the binary of a command the agent runs as root by a bare name (docker, systemctl, ...) in a FIXED list
// of directories and only accepts a file that root alone can change (SEC-89 N4).
//
// os/exec resolves a bare name through the PATH of the agent's own process, whatever environment the child is given, so the
// "safe PATH" a caller put into the child's environment never decided which file was started. The PATH of the agent is whatever
// the service manager hands it; a directory in it that somebody other than root can write to would let that person run their
// file as root the next time a gate check or a probe asks for `docker`. Here the directories are the caller's own constant, and
// a candidate counts only when the file and its directory are owned by root and not writable by group or others (a symlink
// such as /usr/bin/docker -> /usr/libexec/docker/cli is followed, and the FINAL file and ITS directory are judged too).
package trustedbin

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ErrNotFound is returned when no acceptable file of that name exists in the directories.
var ErrNotFound = errors.New("trustedbin: no root-owned executable of that name in the fixed directories")

// Lookup returns the absolute path of the first acceptable file called name in dirs. name must be a bare name.
func Lookup(name string, dirs []string) (string, error) {
	return lookup(name, dirs, rootOwned)
}

func rootOwned(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

func lookup(name string, dirs []string, owner func(os.FileInfo) bool) (string, error) {
	if name == "" || strings.ContainsRune(name, '/') || name == "." || name == ".." {
		return "", ErrNotFound
	}
	for _, d := range dirs {
		if !filepath.IsAbs(d) {
			continue
		}
		if p, ok := acceptable(filepath.Join(d, name), owner); ok {
			return p, nil
		}
	}
	return "", ErrNotFound
}

func acceptable(candidate string, owner func(os.FileInfo) bool) (string, bool) {
	real, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", false
	}
	fi, err := os.Stat(real)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return "", false
	}
	if fi.Mode().Perm()&0o022 != 0 || !owner(fi) {
		return "", false
	}
	di, err := os.Stat(filepath.Dir(real))
	if err != nil || !di.IsDir() || di.Mode().Perm()&0o022 != 0 || !owner(di) {
		return "", false
	}
	return real, true
}
