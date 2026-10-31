// Package spool keeps the newest scan result of each kind on disk while the
// agent has no working connection to agent-gateway, so a scan that finishes
// offline is delivered after the next successful connect instead of being lost.
//
// Contract (inventory v2, "Agent delivery"):
//
//   - One file per kind (inventory_result, patch_scan_result, cis_scan_result).
//     A newer result REPLACES the older spooled one: only the newest is kept.
//   - Files are written atomically (temporary file + rename), mode 0600, inside a
//     directory that is created 0700. Each file is at most MaxFileBytes.
//   - The agent runs as root, so the directory is not trusted just because it has
//     the right name: it must be a real directory (not a symbolic link), owned by
//     the agent's user (root in production) and not accessible to group or others,
//     and its parent must not be writable by group or others. Files are opened
//     relative to the directory with O_NOFOLLOW. A file that is a symbolic link,
//     has the wrong owner or mode, is a hard-linked or special file, is too large
//     or is not the JSON the agent wrote is DISCARDED with a log line; nothing
//     here ever panics or returns the content of such a file.
//   - There is no end-to-end acknowledgement: the caller decides what "delivered"
//     means (internal/ws counts a successful WebSocket write), then calls Remove.
//
// The directory lives in the agent's existing state directory (next to
// config.yaml), so revoke, which removes that directory, removes the spool too.
// Plain Mkdir, never MkdirAll: a revoked agent must not recreate /etc/sencai-agent.
package spool

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
)

// Kind names a spooled message. The value is the wire "type" of the message,
// so the file name and the content must agree.
type Kind string

const (
	KindInventory Kind = "inventory_result"
	KindPatchScan Kind = "patch_scan_result"
	KindCISScan   Kind = "cis_scan_result"
)

// Kinds lists every spoolable kind. The order is the tie-break when two files have
// the same modification time.
var Kinds = []Kind{KindInventory, KindPatchScan, KindCISScan}

const (
	// DirName is the name of the spool directory inside the agent state directory.
	DirName = "spool"
	// MaxFileBytes bounds one spool file. Larger results are neither written nor read.
	MaxFileBytes = 8 << 20

	fileSuffix = ".json"
	tmpPrefix  = ".tmp-"
)

var (
	// ErrTooLarge is returned by Put for a result above MaxFileBytes (or an empty one).
	ErrTooLarge = errors.New("spool: result is empty or larger than the file limit")
	// ErrInvalidKind is returned for a Kind that is not one of Kinds.
	ErrInvalidKind = errors.New("spool: unknown result kind")
	// ErrInvalidContent is returned by Put for a payload that is not a JSON object
	// whose "type" equals the kind.
	ErrInvalidContent = errors.New("spool: payload is not a JSON object of the given kind")
	// ErrUnsafe is wrapped by every refusal to use a spool directory: not a plain
	// directory, wrong owner, mode wider than 0700, writable parent.
	ErrUnsafe = errors.New("spool: unsafe spool directory")
	// ErrUnsupported is returned on a platform without the needed system calls.
	ErrUnsupported = errors.New("spool: not supported on this platform")
)

// Spool is the on-disk store. It is safe for concurrent use.
type Spool struct {
	dir   string
	owner uint32 // uid that must own the directory and every file (root in production)
	logf  func(format string, args ...any)

	mu sync.Mutex
}

// New returns a spool in dir (the directory itself is created on the first Put).
// The owner required of the directory and its files is the effective uid of this
// process: root for the agent, so "owned by the agent" and "owned by root" are one
// and the same in production. logf may be nil (log.Printf is used).
func New(dir string, logf func(format string, args ...any)) *Spool {
	if logf == nil {
		logf = log.Printf
	}
	return &Spool{dir: dir, owner: uint32(os.Geteuid()), logf: logf}
}

// Dir returns the spool directory.
func (s *Spool) Dir() string { return s.dir }

func validKind(k Kind) bool {
	for _, v := range Kinds {
		if v == k {
			return true
		}
	}
	return false
}

func fileName(k Kind) string { return string(k) + fileSuffix }

// checkContent reports whether data is a JSON object whose "type" equals kind.
// json.Unmarshal validates the whole input first, so a truncated or corrupt file
// is rejected here and never reaches the caller.
func checkContent(kind Kind, data []byte) error {
	var head struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidContent, err)
	}
	if head.Type != string(kind) {
		return fmt.Errorf("%w: type %q", ErrInvalidContent, head.Type)
	}
	return nil
}
