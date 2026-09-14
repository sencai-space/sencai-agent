package secretdelivery

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"
)

// The delivery manifest (contract §5.11): the agent's own record of what it
// wrote, so that it can prove a file or a variable is its own before it
// overwrites or removes it, and so that a repeated or stale command is a
// no-op.
//
//	/etc/sencai-agent/secret-deliveries.json, 0600 root:root, written atomically
//	{"version":1,"entries":{
//	  "<injection_id>":{"method":"file","state":"applied","generation":7,"value_version":3,
//	     "path":"/run/sencai-secrets/app/db-password","dev":2049,"ino":1234,
//	     "ctime_ns":1789000000123456789,"updated_at":"RFC3339"},
//	  "<injection_id2>":{"method":"env_var","state":"applied","generation":2,"value_version":1,
//	     "unit":"app.service","name":"DB_PASSWORD","restart":"none",
//	     "env_file_ino":555,"dropin_ino":556,"updated_at":"RFC3339"},
//	  "<injection_id3>":{"method":"file","state":"deleted","generation":9,"updated_at":"RFC3339"}}}
//
// Never a value, a length or a hash of a value. A corrupt or unreadable
// manifest disables delivery with config_error ManifestUnreadableError; it is
// never silently reset, because a reset would turn every file this agent
// wrote into a "foreign" file it may no longer remove — or, worse, forget
// which generation it last applied.
//
// # The incomplete state
//
// Besides the contract's applied and deleted, an entry can be "incomplete":
// the agent changed the target but a later step of the same command failed
// (systemctl daemon-reload, or syncing the directory after the rename). The
// entry keeps ownership of what was written, so a retry may overwrite it, but
// it is never "already current" and never listed in the capability report —
// the next delivery therefore fetches the value again and repeats every step.
// The state is local to this file; no other repository sees it.

const (
	// ManifestPath is where the manifest lives.
	ManifestPath = "/etc/sencai-agent/secret-deliveries.json"
	// ManifestUnreadableError is config_error for a manifest that cannot be
	// read or does not parse.
	ManifestUnreadableError = "secret delivery manifest is unreadable"

	manifestVersion   = 1
	maxManifestBytes  = 4 << 20
	tombstoneTTL      = 30 * 24 * time.Hour
	maxTombstones     = 1000
	maxReportTargets  = 500
	manifestTimestamp = time.RFC3339
)

// Manifest entry states.
const (
	EntryApplied    = "applied"
	EntryDeleted    = "deleted"
	entryIncomplete = "incomplete"
)

// Target states in the capability report (§5.9).
const (
	TargetPresent  = "present"
	TargetMissing  = "missing"
	TargetModified = "modified"
)

// ErrManifestUnreadable is returned for a manifest that cannot be used.
var ErrManifestUnreadable = errors.New(ManifestUnreadableError)

// Manifest is the decoded manifest file.
type Manifest struct {
	Version int                       `json:"version"`
	Entries map[string]*ManifestEntry `json:"entries"`
}

// ManifestEntry records one injection on this host.
type ManifestEntry struct {
	Method       string `json:"method"`
	State        string `json:"state"`
	Generation   uint32 `json:"generation"`
	ValueVersion uint32 `json:"value_version,omitempty"`
	Path         string `json:"path,omitempty"`
	Dev          uint64 `json:"dev,omitempty"`
	Ino          uint64 `json:"ino,omitempty"`
	CtimeNs      int64  `json:"ctime_ns,omitempty"`
	Unit         string `json:"unit,omitempty"`
	Name         string `json:"name,omitempty"`
	Restart      string `json:"restart,omitempty"`
	EnvFileIno   uint64 `json:"env_file_ino,omitempty"`
	DropinIno    uint64 `json:"dropin_ino,omitempty"`
	UpdatedAt    string `json:"updated_at"`
}

// ReportTarget is one entry of the capability report's targets list.
type ReportTarget struct {
	SecretInjectionID string `json:"secret_injection_id"`
	Generation        uint32 `json:"generation"`
	State             string `json:"state"`
}

func newManifest() *Manifest {
	return &Manifest{Version: manifestVersion, Entries: map[string]*ManifestEntry{}}
}

// holdsTarget reports whether an entry still owns what it wrote.
func (e *ManifestEntry) holdsTarget() bool {
	return e != nil && (e.State == EntryApplied || e.State == entryIncomplete)
}

// sameTarget reports whether the entry records exactly this target.
func (e *ManifestEntry) sameTarget(t Target) bool {
	if e == nil || e.Method != t.Method {
		return false
	}
	if t.Method == MethodFile {
		return e.Path == t.Path
	}
	return e.Unit == t.Unit && e.Name == t.Name
}

// targetLabel names an entry's target for a result text.
func targetLabel(t Target) string {
	if t.Method == MethodFile {
		return t.Path
	}
	return t.Name + " for " + t.Unit
}

// parseManifest strictly decodes a manifest. Anything unexpected is
// ErrManifestUnreadable: an entry this agent could not have written is a sign
// that the file was damaged or edited, and guessing would be worse than
// stopping.
func parseManifest(data []byte) (*Manifest, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, ErrManifestUnreadable
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrManifestUnreadable
	}
	if m.Version != manifestVersion {
		return nil, ErrManifestUnreadable
	}
	if m.Entries == nil {
		m.Entries = map[string]*ManifestEntry{}
	}
	for id, e := range m.Entries {
		if !ValidDocumentID(id) || !validManifestEntry(e) {
			return nil, ErrManifestUnreadable
		}
	}
	return &m, nil
}

func validManifestEntry(e *ManifestEntry) bool {
	if e == nil || e.Generation == 0 {
		return false
	}
	if _, err := time.Parse(manifestTimestamp, e.UpdatedAt); err != nil {
		return false
	}
	if e.Method != MethodFile && e.Method != MethodEnvVar {
		return false
	}
	switch e.State {
	case EntryDeleted:
		return e.ValueVersion == 0 && e.Path == "" && e.Dev == 0 && e.Ino == 0 && e.CtimeNs == 0 &&
			e.Unit == "" && e.Name == "" && e.Restart == "" && e.EnvFileIno == 0 && e.DropinIno == 0
	case EntryApplied, entryIncomplete:
		if e.ValueVersion == 0 {
			return false
		}
		if e.Method == MethodFile {
			return ValidateFilePath(e.Path) == nil && e.Unit == "" && e.Name == "" && e.Restart == "" &&
				e.EnvFileIno == 0 && e.DropinIno == 0
		}
		return e.Path == "" && e.Dev == 0 && e.Ino == 0 && e.CtimeNs == 0 &&
			ValidUnitName(e.Unit) && ValidEnvName(e.Name) && ValidRestartPolicy(e.Restart)
	}
	return false
}

// marshalManifest encodes a manifest. Map keys are sorted by encoding/json, so
// the bytes are deterministic.
func marshalManifest(m *Manifest) ([]byte, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// pruneTombstones drops deleted entries older than 30 days and, beyond 1000
// tombstones, the oldest ones. Applied and incomplete entries are never
// dropped: forgetting one would orphan a file or a variable on the host.
func (m *Manifest) pruneTombstones(now time.Time) {
	type tomb struct {
		id string
		at time.Time
	}
	var tombs []tomb
	for id, e := range m.Entries {
		if e.State != EntryDeleted {
			continue
		}
		at, err := time.Parse(manifestTimestamp, e.UpdatedAt)
		if err != nil || now.Sub(at) > tombstoneTTL {
			delete(m.Entries, id)
			continue
		}
		tombs = append(tombs, tomb{id, at})
	}
	if len(tombs) <= maxTombstones {
		return
	}
	slices.SortFunc(tombs, func(a, b tomb) int {
		if c := a.at.Compare(b.at); c != 0 {
			return c
		}
		return strings.Compare(a.id, b.id)
	})
	for _, t := range tombs[:len(tombs)-maxTombstones] {
		delete(m.Entries, t.id)
	}
}

// tombstone replaces an entry with a deleted record at the given generation
// (never lowering a generation already recorded).
func (m *Manifest) tombstone(id, method string, generation uint32, now time.Time) {
	if e := m.Entries[id]; e != nil && e.Generation > generation {
		generation = e.Generation
	}
	m.Entries[id] = &ManifestEntry{
		Method:     method,
		State:      EntryDeleted,
		Generation: generation,
		UpdatedAt:  now.UTC().Format(manifestTimestamp),
	}
}

// applyDecision is the §5.11 decision for an apply before any target state is
// known.
type applyDecision int

const (
	applyProceed applyDecision = iota
	applySuperseded
	// applyMaybeCurrent: applied, same value version, generation not newer —
	// already_current if and only if the target state is present.
	applyMaybeCurrent
	// applyTargetMismatch: this injection is recorded for a different target
	// on this host. Proceeding would orphan what the old record owns.
	applyTargetMismatch
)

func decideApply(e *ManifestEntry, p HostApplyPayload) applyDecision {
	if e == nil {
		return applyProceed
	}
	if e.Generation > p.Generation {
		return applySuperseded
	}
	if e.State == EntryDeleted {
		return applyProceed
	}
	if !e.sameTarget(p.Target()) {
		return applyTargetMismatch
	}
	if e.State == EntryApplied && e.ValueVersion == p.ValueVersion {
		return applyMaybeCurrent
	}
	return applyProceed
}

// deleteDecision is the §5.11 decision for a delete.
type deleteDecision int

const (
	deleteProceed deleteDecision = iota
	deleteSuperseded
	// deleteAlreadyAbsent: nothing recorded, or already a tombstone.
	deleteAlreadyAbsent
	// deleteTargetMismatch: recorded for a different target; nothing of this
	// injection is at the payload's target.
	deleteTargetMismatch
)

func decideDelete(e *ManifestEntry, p HostDeletePayload) deleteDecision {
	if e == nil {
		return deleteAlreadyAbsent
	}
	if e.Generation > p.Generation {
		return deleteSuperseded
	}
	if e.State == EntryDeleted {
		return deleteAlreadyAbsent
	}
	if !e.sameTarget(p.Target()) {
		return deleteTargetMismatch
	}
	return deleteProceed
}

// sortedEntryIDs returns the manifest's ids in byte order.
func (m *Manifest) sortedEntryIDs() []string {
	ids := make([]string, 0, len(m.Entries))
	for id := range m.Entries {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// unitEntries returns the ids of every entry that owns a variable of unit.
func (m *Manifest) unitEntries(unit string) []string {
	var ids []string
	for _, id := range m.sortedEntryIDs() {
		e := m.Entries[id]
		if e.holdsTarget() && e.Method == MethodEnvVar && e.Unit == unit {
			ids = append(ids, id)
		}
	}
	return ids
}
