//go:build linux

package shell

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// PolicyPath is where the host's administrator puts the policy.
const PolicyPath = "/etc/sencai-agent/shell.yaml"

// PolicyLoader reads the host's policy file. Every Load reads the file again: the agent calls it at
// every shell_open and every 60 seconds while a session runs, so a change that forbids a running
// session takes effect within a minute without a restart.
type PolicyLoader struct {
	Path       string
	TrustedUID uint32 // the owner the file must have (0 = root)
}

// NewPolicyLoader returns the loader of PolicyPath.
func NewPolicyLoader() *PolicyLoader { return &PolicyLoader{Path: PolicyPath} }

// Load reads and validates the file. A missing file is "not configured": a disabled policy with no
// error. A file that is not a regular file, is a symbolic link, is not owned by root, is writable by
// group or others, is too large or does not parse strictly is DISABLED with a short error.
func (l *PolicyLoader) Load() Snapshot {
	path := l.Path
	var lst unix.Stat_t
	if err := unix.Lstat(path, &lst); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return Snapshot{}
		}
		return Snapshot{Err: "policy file could not be inspected (" + errnoText(err) + ")"}
	}
	switch lst.Mode & unix.S_IFMT {
	case unix.S_IFREG:
	case unix.S_IFLNK:
		return Snapshot{Err: "policy file must not be a symbolic link"}
	default:
		return Snapshot{Err: "policy file must be a regular file"}
	}
	// O_NONBLOCK and O_NOCTTY: never block on or be affected by an odd file type that appeared after Lstat.
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return Snapshot{}
		}
		return Snapshot{Err: "policy file could not be opened (" + errnoText(err) + ")"}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return Snapshot{Err: "policy file could not be inspected (" + errnoText(err) + ")"}
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return Snapshot{Err: "policy file must be a regular file"}
	case st.Uid != l.TrustedUID:
		return Snapshot{Err: "policy file must be owned by root"}
	case st.Mode&0o022 != 0:
		return Snapshot{Err: "policy file must not be writable by group or others"}
	case st.Size > MaxPolicyFileBytes:
		return Snapshot{Err: "policy file is larger than 16 KiB"}
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxPolicyFileBytes+1))
	if err != nil {
		return Snapshot{Err: "policy file could not be read (" + errnoText(err) + ")"}
	}
	pol, perr := ParsePolicy(data)
	if perr != nil {
		return Snapshot{Err: perr.Error()}
	}
	return Snapshot{Policy: pol}
}

func errnoText(err error) string {
	var e unix.Errno
	if errors.As(err, &e) {
		return e.Error()
	}
	return "error"
}
