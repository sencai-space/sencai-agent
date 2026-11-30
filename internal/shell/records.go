package shell

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// RecordDir is where a running agent keeps one small file per session, so that `sencai-agent shell
// status|kill` (a separate process) can list them. /run is a tmpfs: a reboot clears it, and the agent
// clears it at start (every session of a previous process is gone with its pty).
const RecordDir = "/run/sencai-agent/shell"

// Modes of HostSpawner.
const (
	ModeSystemd = "systemd"
	ModeSetsid  = "setsid"
	// ModeUnavailable: systemd runs but systemd-run cannot be found. A child of the agent would run inside the
	// agent unit's sandbox (ProtectSystem=full, NoNewPrivileges), so the session is refused instead.
	ModeUnavailable = ""
)

// UnitName is the transient unit of a session.
func UnitName(sid string) string { return "sencai-shell-" + sid }

// Record describes one running session. It carries the person (for the operator's `status`), never a
// key and never terminal data.
type Record struct {
	SID       string    `json:"sid"`
	Unit      string    `json:"unit,omitempty"` // transient unit (systemd mode)
	Mode      string    `json:"mode"`
	User      string    `json:"user"`
	By        string    `json:"by"`
	Email     string    `json:"email"`
	StartedAt time.Time `json:"started_at"`
	MaxUntil  time.Time `json:"max_until"`
}

// Records reads and writes the session files and the kill markers.
type Records struct{ Dir string }

func (r Records) path(sid, ext string) string { return filepath.Join(r.Dir, sid+ext) }

// Write stores the record of a session (0600 in a 0700 directory, atomically).
func (r Records) Write(rec Record) error {
	if r.Dir == "" || !reDocID.MatchString(rec.SID) {
		return nil
	}
	if err := os.MkdirAll(r.Dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(r.Dir, ".rec-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), r.path(rec.SID, ".json"))
}

// Remove deletes the record and the kill marker of a session.
func (r Records) Remove(sid string) {
	if r.Dir == "" || !reDocID.MatchString(sid) {
		return
	}
	_ = os.Remove(r.path(sid, ".json"))
	_ = os.Remove(r.path(sid, ".kill"))
}

// List returns the records in the directory (unreadable or malformed files are skipped).
func (r Records) List() []Record {
	if r.Dir == "" {
		return nil
	}
	ents, err := os.ReadDir(r.Dir)
	if err != nil {
		return nil
	}
	var out []Record
	for _, e := range ents {
		n := e.Name()
		if filepath.Ext(n) != ".json" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(r.Dir, n))
		if err != nil {
			continue
		}
		var rec Record
		if json.Unmarshal(b, &rec) != nil || !reDocID.MatchString(rec.SID) || rec.SID+".json" != n {
			continue
		}
		out = append(out, rec)
	}
	return out
}

// MarkKill asks the agent that owns the session to end it (the agent looks every second).
func (r Records) MarkKill(sid string) error {
	if !reDocID.MatchString(sid) {
		return errors.New("shell: not a session id")
	}
	if err := os.MkdirAll(r.Dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(r.path(sid, ".kill"), nil, 0o600)
}

// Killed reports (and consumes) the kill marker of a session.
func (r Records) Killed(sid string) bool {
	if r.Dir == "" {
		return false
	}
	if _, err := os.Stat(r.path(sid, ".kill")); err != nil {
		return false
	}
	_ = os.Remove(r.path(sid, ".kill"))
	return true
}

// Clear removes every file of a previous agent process.
func (r Records) Clear() {
	if r.Dir == "" {
		return
	}
	ents, err := os.ReadDir(r.Dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		_ = os.Remove(filepath.Join(r.Dir, e.Name()))
	}
}
