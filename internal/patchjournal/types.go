// Package patchjournal is the durable record of one patch_apply on a host: the signed
// input the helper reads (the spec), the journal the helper writes while it works, and the
// acknowledgement file the agent keeps for the result delivery (fix-design 8.5.4, D16).
//
// WHY ON DISK. The websocket to the gateway can be cut at any moment, and the agent itself
// can restart (a self-update, systemd, an OOM kill) in the middle of an install. The apt
// run is therefore NOT a child of the connection or of the agent: it runs in a detached
// helper (`sencai-agent patch-run`), which writes its progress and its final result here.
// The agent only reports what is in these files and keeps reporting after a reconnect or a
// restart until the gateway acknowledges the final result.
//
// SINGLE WRITER. After the helper has been started, only the helper writes a journal. The
// agent writes it twice at most: when it creates it (before the helper exists) and when it
// has PROVEN the helper dead and synthesises an `interrupted` final. The ack file belongs to
// the agent alone.
//
// SAFETY. The agent runs as root and the directory is under /etc, but it is still not trusted
// by name: it must be a real directory (not a symbolic link) owned by the agent's user, mode
// 0700, with a parent nobody else can write; files are opened relative to the directory with
// O_NOFOLLOW and must be regular, owned by the agent's user, mode 0600, not hard-linked and
// not oversized. A file that violates this is discarded with a log line, never read.
package patchjournal

import (
	"encoding/json"
	"errors"
	"regexp"

	"github.com/sencai/sencai-agent/internal/restartneeded"
)

// DirName is the name of the journal directory inside the agent state directory.
const DirName = "patch"

// CIDPattern is the shape of a command id the helper and the journal accept. The verifier
// accepts a wider alphabet (`^[A-Za-z0-9._:-]{1,64}$`); anything that becomes a file name
// is held to this stricter one (fix-design 8.5.2).
var CIDPattern = regexp.MustCompile(`^[a-z0-9]{24,32}$`)

// ValidCID reports whether cid may be used as a file name here.
func ValidCID(cid string) bool { return CIDPattern.MatchString(cid) }

// Helper start modes.
const (
	ModeSystemd = "systemd"
	ModeSetsid  = "setsid"
)

// Progress phases (fix-design 7.5).
const (
	PhaseAccepted      = "accepted"
	PhaseHelperStarted = "helper_started"
	PhaseRefreshing    = "refreshing"
	PhaseSimulating    = "simulating"
	PhaseInstalling    = "installing"
	PhaseVerifying     = "verifying"
)

// Final statuses (fix-design 7.5) and item statuses.
const (
	StatusSucceeded   = "succeeded"
	StatusFailed      = "failed"
	StatusRefused     = "refused"
	StatusInterrupted = "interrupted"

	ItemInstalled      = "installed"
	ItemAlreadyCurrent = "already_current"
	ItemFailed         = "failed"
	ItemNotAttempted   = "not_attempted"
)

// Size limits for files read back from disk.
const (
	MaxJournalBytes = 1 << 20
	MaxSpecBytes    = 256 << 10
	MaxAckBytes     = 4 << 10
)

// Helper describes how the helper process was started and, once it runs, which process it
// is. Unit is the transient systemd unit (mode systemd). PID and PIDStart (the start time
// field of /proc/<pid>/stat) are written by the helper itself at its start.
type Helper struct {
	Mode      string `json:"mode"`
	Unit      string `json:"unit,omitempty"`
	PID       int    `json:"pid,omitempty"`
	PIDStart  uint64 `json:"pid_start,omitempty"`
	StartedAt string `json:"started_at,omitempty"`
}

// Progress is the latest progress report of a non-final journal.
type Progress struct {
	Phase   string `json:"phase"`
	Done    int    `json:"done"`
	Total   int    `json:"total"`
	Overrun bool   `json:"overrun,omitempty"`
}

// WindowBounds are the signed window instants echoed in the result.
type WindowBounds struct {
	Start int64 `json:"start"`
	End   int64 `json:"end"`
}

// ApplyItem is the per-package outcome of an apply.
type ApplyItem struct {
	Name   string `json:"name"`
	Arch   string `json:"arch"`
	Before string `json:"before"`
	After  string `json:"after"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

// DepChange is a dependency the transaction changed.
type DepChange struct {
	Name   string `json:"name"`
	Before string `json:"before"`
	After  string `json:"after"`
	Change string `json:"change"`
}

// ApplyResult is the body of a patch_apply_result without the message envelope (type,
// agent_id, cid, result_seq, final) and without post_scan, which the agent main process adds
// when it sends the message (it alone knows its effective capabilities, fix-design 8.5.5).
type ApplyResult struct {
	Status              string       `json:"status"`
	Reason              string       `json:"reason"`
	StartedAt           string       `json:"started_at"`
	FinishedAt          string       `json:"finished_at"`
	FinishedAfterWindow bool         `json:"finished_after_window"`
	OverranMaxRun       bool         `json:"overran_max_run"`
	Window              WindowBounds `json:"window"`
	PkgMgr              string       `json:"pkg_mgr"`
	AppliedCount        int          `json:"applied_count"`
	ServiceRestarts     string       `json:"service_restarts"`
	// ServiceRestartsEffective is what the helper could actually do: "defer" (our policy-rc.d
	// was in place), "allow", or "as_configured" (the host already had a policy-rc.d of its
	// own, which was left alone). An addition of this implementation.
	ServiceRestartsEffective string               `json:"service_restarts_effective,omitempty"`
	Helper                   string               `json:"helper"`
	Items                    []ApplyItem          `json:"items"`
	DepsChanged              []DepChange          `json:"deps_changed"`
	Restart                  restartneeded.Result `json:"restart"`
	DpkgAudit                string               `json:"dpkg_audit"`
	OutputExcerpt            string               `json:"output_excerpt"`
	OutputTruncated          bool                 `json:"output_truncated"`
	ExitCode                 int                  `json:"exit_code"`
}

// Journal is the on-disk record `<cid>.json`.
type Journal struct {
	V         int          `json:"v"`
	CID       string       `json:"cid"`
	Kind      string       `json:"kind"`
	CreatedAt string       `json:"created_at"`
	UpdatedAt string       `json:"updated_at"`
	Helper    Helper       `json:"helper"`
	ResultSeq int          `json:"result_seq"`
	Progress  Progress     `json:"progress"`
	Final     bool         `json:"final"`
	Result    *ApplyResult `json:"result"`
}

// Spec is the helper's input `<cid>.spec.json`: the verified args bytes exactly as signed,
// plus what the helper needs to record. It is written by the agent main process after the
// verifier accepted the command and before the helper starts.
type Spec struct {
	V         int             `json:"v"`
	CID       string          `json:"cid"`
	Args      json.RawMessage `json:"args"`
	CreatedAt string          `json:"created_at"`
	Window    WindowBounds    `json:"window"`
	Helper    SpecHelper      `json:"helper"`
}

// SpecHelper is how the agent starts the helper: written into the spec so the helper can
// record it in the journal without having to guess.
type SpecHelper struct {
	Mode string `json:"mode"`
	Unit string `json:"unit,omitempty"`
}

// Ack is the agent's delivery bookkeeping `<cid>.ack`.
type Ack struct {
	AckedSeq    int    `json:"acked_seq"`
	LastSentSeq int    `json:"last_sent_seq"`
	PostScan    string `json:"post_scan,omitempty"`  // "scheduled" | "skipped", decided once at the first send of the final
	Scanned     bool   `json:"scanned,omitempty"`    // the post-apply rescan ran after the final was acknowledged, and its reports stayed on a live connection (or the attempts ran out)
	ScanTries   int    `json:"scan_tries,omitempty"` // how many rescans were started for this command (bounded, so a flapping link cannot rescan for ever)
	AckedAt     string `json:"acked_at,omitempty"`
}

var (
	// ErrUnsafe is returned for a directory that is not safe to use.
	ErrUnsafe = errors.New("patchjournal: unsafe journal directory")
	// ErrNotExist is returned for a file that does not exist (or was discarded as unsafe).
	ErrNotExist = errors.New("patchjournal: no such file")
	// ErrLockBusy is returned by TryLock while another holder has the patch lock.
	ErrLockBusy = errors.New("patchjournal: the patch lock is held by another process")
	// ErrBadCID is returned for a command id that cannot be a file name here.
	ErrBadCID = errors.New("patchjournal: invalid command id")
	// ErrUnsupported is returned on a platform without the needed system calls.
	ErrUnsupported = errors.New("patchjournal: not supported on this platform")
)
