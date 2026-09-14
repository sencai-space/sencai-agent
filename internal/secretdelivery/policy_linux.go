//go:build linux

package secretdelivery

import (
	"errors"
	"path"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// policyRecheckInterval is how often at most the policy file is looked at
// again (§5.2).
const policyRecheckInterval = 10 * time.Second

// PolicyLoader reads the host's policy file and keeps the last result. It is
// safe for concurrent use.
type PolicyLoader struct {
	path       string
	trustedUID uint32
	now        func() time.Time
	readOnly   ReadOnlyMountFunc

	mu        sync.Mutex
	loaded    bool
	checkedAt time.Time
	fp        policyFingerprint
	snap      PolicySnapshot
}

// policyFingerprint decides whether the file changed. The contract names
// (inode, size, mtime); ctime, mode and owner are added because chmod and
// chown change none of those three, and a policy file that became
// group-writable must stop being trusted without waiting for an edit.
type policyFingerprint struct {
	absent  bool
	errno   unix.Errno
	dev     uint64
	ino     uint64
	size    int64
	mtimeNs int64
	ctimeNs int64
	mode    uint32
	uid     uint32
}

// NewPolicyLoader returns the loader for PolicyPath.
func NewPolicyLoader() *PolicyLoader {
	return &PolicyLoader{path: PolicyPath, now: time.Now, readOnly: statfsReadOnly}
}

// Current returns the policy snapshot, re-reading the file at most once per
// 10 s and only when its fingerprint changed. The frame handler calls it
// before each secret_delivery frame and before each report, so enabled: false
// stops the next command without a restart.
func (l *PolicyLoader) Current() PolicySnapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if l.loaded {
		if since := now.Sub(l.checkedAt); since >= 0 && since < policyRecheckInterval {
			return l.snap
		}
	}
	l.checkedAt = now
	fp := fingerprintPolicy(l.path)
	if l.loaded && fp == l.fp {
		return l.snap
	}
	l.fp = fp
	l.snap = l.load()
	l.loaded = true
	return l.snap
}

func fingerprintPolicy(p string) policyFingerprint {
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		var errno unix.Errno
		if errors.As(err, &errno) {
			if errno == unix.ENOENT {
				return policyFingerprint{absent: true}
			}
			return policyFingerprint{errno: errno}
		}
		return policyFingerprint{errno: unix.EIO}
	}
	return policyFingerprint{
		dev: uint64(st.Dev), ino: st.Ino, size: st.Size,
		mtimeNs: st.Mtim.Nano(), ctimeNs: st.Ctim.Nano(), mode: st.Mode, uid: st.Uid,
	}
}

// load reads and validates the file (§5.2). A missing file is "not
// configured": disabled with no config_error.
func (l *PolicyLoader) load() PolicySnapshot {
	var lst unix.Stat_t
	if err := unix.Lstat(l.path, &lst); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return PolicySnapshot{}
		}
		return policyErrorSnapshot("policy file could not be inspected (" + errnoName(err) + ")")
	}
	// Refuse anything but a regular file before opening it: opening a FIFO
	// or a device can block or have side effects.
	switch lst.Mode & unix.S_IFMT {
	case unix.S_IFREG:
	case unix.S_IFLNK:
		return policyErrorSnapshot("policy file must not be a symbolic link")
	default:
		return policyErrorSnapshot("policy file must be a regular file")
	}
	fd, err := unix.Open(l.path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		switch {
		case errors.Is(err, unix.ENOENT):
			return PolicySnapshot{}
		case errors.Is(err, unix.ELOOP):
			return policyErrorSnapshot("policy file must not be a symbolic link")
		default:
			return policyErrorSnapshot("policy file could not be opened (" + errnoName(err) + ")")
		}
	}
	var st unix.Stat_t
	ferr := unix.Fstat(fd, &st)
	unix.Close(fd)
	if ferr != nil {
		return policyErrorSnapshot("policy file could not be inspected (" + errnoName(ferr) + ")")
	}
	info := infoFromStat(&st)
	switch {
	case !info.isRegular():
		return policyErrorSnapshot("policy file must be a regular file")
	case info.uid != l.trustedUID:
		return policyErrorSnapshot("policy file must be owned by root")
	case info.mode&0o022 != 0:
		return policyErrorSnapshot("policy file must not be writable by group or others")
	case info.size > maxPolicyFileBytes:
		return policyErrorSnapshot("policy file is larger than 16 KiB")
	}
	dir, name := path.Split(l.path)
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return policyErrorSnapshot("policy file could not be read (" + errnoName(err) + ")")
	}
	defer unix.Close(dfd)
	data, err := readSmallFile(dfd, name, info, maxPolicyFileBytes)
	if err != nil {
		return policyErrorSnapshot("policy file could not be read (" + errnoName(err) + ")")
	}
	pol, perr := ParseConfig(data, l.readOnly)
	if perr != nil {
		return PolicySnapshot{ConfigError: configErrorText(perr)}
	}
	return PolicySnapshot{Policy: pol}
}

// statfsReadOnly reports whether the deepest existing ancestor of dir is on a
// read-only mount (§5.2). Nothing is created to test writability. Under the
// shipped unit's ProtectSystem=full, /etc, /usr and /boot are read-only bind
// mounts in the agent's mount namespace, and statfs(2) reports ST_RDONLY for
// them there.
func statfsReadOnly(dir string) (bool, error) {
	p := dir
	for {
		var st unix.Statfs_t
		err := unix.Statfs(p, &st)
		if err == nil {
			return st.Flags&unix.ST_RDONLY != 0, nil
		}
		if !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOTDIR) {
			return false, err
		}
		if p == "/" || p == "." || p == "" {
			return false, err
		}
		p = path.Dir(p)
	}
}
