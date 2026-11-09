//go:build linux

package patchjournal

import (
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const cidA = "0123456789abcdef0123456789abcdef"
const cidB = "fedcba9876543210fedcba9876543210"

func newDir(t *testing.T) (*Dir, string, *[]string) {
	t.Helper()
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	var logs []string
	var mu sync.Mutex
	d := NewDir(filepath.Join(parent, DirName), uint32(os.Geteuid()), func(f string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		logs = append(logs, strings.TrimSpace(f))
	})
	return d, parent, &logs
}

func sampleJournal(cid string) *Journal {
	return &Journal{V: 1, CID: cid, Kind: "apply", CreatedAt: "2026-11-09T10:00:00Z", UpdatedAt: "2026-11-09T10:00:00Z",
		Helper: Helper{Mode: ModeSetsid}, ResultSeq: 1, Progress: Progress{Phase: PhaseAccepted}}
}

func TestJournalRoundTripAndAtomicity(t *testing.T) {
	d, _, _ := newDir(t)
	if err := d.Ensure(); err != nil {
		t.Fatal(err)
	}
	j := sampleJournal(cidA)
	if err := d.WriteJournal(j); err != nil {
		t.Fatal(err)
	}
	got, err := d.ReadJournal(cidA)
	if err != nil || got.CID != cidA || got.Progress.Phase != PhaseAccepted || got.Final {
		t.Fatalf("%+v %v", got, err)
	}
	j.ResultSeq, j.Final, j.Result = 9, true, &ApplyResult{Status: StatusSucceeded, AppliedCount: 2, Items: []ApplyItem{{Name: "a", Status: ItemInstalled}}}
	if err := d.WriteJournal(j); err != nil {
		t.Fatal(err)
	}
	got, _ = d.ReadJournal(cidA)
	if !got.Final || got.Result == nil || got.Result.AppliedCount != 2 || got.ResultSeq != 9 {
		t.Fatalf("%+v", got)
	}
	entries, _ := os.ReadDir(d.Path())
	if len(entries) != 1 || entries[0].Name() != cidA+".json" {
		t.Fatalf("no temporary file may be left behind: %v", entries)
	}
	st, _ := os.Stat(filepath.Join(d.Path(), cidA+".json"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("journal mode = %o", st.Mode().Perm())
	}
	ds, _ := os.Stat(d.Path())
	if ds.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode = %o", ds.Mode().Perm())
	}
}

func TestSpecAndAckRoundTrip(t *testing.T) {
	d, _, _ := newDir(t)
	if err := d.Ensure(); err != nil {
		t.Fatal(err)
	}
	spec := &Spec{V: 1, CID: cidA, Args: json.RawMessage(`{"pkg_mgr":"apt"}`), CreatedAt: "2026-11-09T10:00:00Z", Window: WindowBounds{Start: 1, End: 2}, Helper: SpecHelper{Mode: ModeSystemd, Unit: "sencai-patch-01234567"}}
	if err := d.WriteSpec(spec); err != nil {
		t.Fatal(err)
	}
	got, err := d.ReadSpec(cidA)
	if err != nil || string(got.Args) != `{"pkg_mgr":"apt"}` || got.Helper.Unit != "sencai-patch-01234567" {
		t.Fatalf("%+v %v", got, err)
	}
	if a, err := d.ReadAck(cidA); err != nil || a != (Ack{}) {
		t.Fatalf("a missing ack reads as the zero value: %+v %v", a, err)
	}
	if err := d.WriteAck(cidA, Ack{AckedSeq: 3, LastSentSeq: 9, PostScan: "scheduled"}); err != nil {
		t.Fatal(err)
	}
	if a, _ := d.ReadAck(cidA); a.AckedSeq != 3 || a.LastSentSeq != 9 || a.PostScan != "scheduled" {
		t.Fatalf("%+v", a)
	}
}

func TestListAndRemove(t *testing.T) {
	d, _, _ := newDir(t)
	if cids, err := d.List(); err != nil || len(cids) != 0 {
		t.Fatalf("a missing directory lists as empty: %v %v", cids, err)
	}
	_ = d.Ensure()
	_ = d.WriteJournal(sampleJournal(cidB))
	_ = d.WriteJournal(sampleJournal(cidA))
	_ = d.WriteSpec(&Spec{V: 1, CID: cidA, Args: json.RawMessage(`{}`)})
	_ = d.WriteAck(cidA, Ack{AckedSeq: 1})
	_ = os.WriteFile(filepath.Join(d.Path(), ".tmp-junk"), []byte("x"), 0o600)
	_ = os.WriteFile(filepath.Join(d.Path(), "notes.txt"), []byte("x"), 0o600)
	cids, err := d.List()
	if err != nil || len(cids) != 2 || cids[0] != cidA || cids[1] != cidB {
		t.Fatalf("%v %v (journals only, sorted)", cids, err)
	}
	if err := d.Remove(cidA); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{cidA + ".json", cidA + ".spec.json", cidA + ".ack"} {
		if _, err := os.Lstat(filepath.Join(d.Path(), n)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s must be gone: %v", n, err)
		}
	}
	if _, err := d.ReadJournal(cidA); !errors.Is(err, ErrNotExist) {
		t.Fatalf("%v", err)
	}
	if err := d.RemoveSpec(cidB); err != nil {
		t.Fatalf("removing a spec that does not exist is not an error: %v", err)
	}
}

func TestBadCIDsNeverBecomeFileNames(t *testing.T) {
	d, _, _ := newDir(t)
	_ = d.Ensure()
	for _, bad := range []string{"", "..", "../x", "a/b", "short", strings.Repeat("a", 33), "UPPERCASE0123456789012345678", "0123456789abcdef0123456789abcde.", "x\x00y01234567890123456789"} {
		if _, err := d.ReadJournal(bad); !errors.Is(err, ErrBadCID) {
			t.Errorf("ReadJournal(%q) = %v", bad, err)
		}
		j := sampleJournal(bad)
		if err := d.WriteJournal(j); !errors.Is(err, ErrBadCID) {
			t.Errorf("WriteJournal(%q) = %v", bad, err)
		}
		if err := d.Remove(bad); !errors.Is(err, ErrBadCID) {
			t.Errorf("Remove(%q) = %v", bad, err)
		}
	}
}

func TestUnsafeFilesAreDiscardedNotRead(t *testing.T) {
	d, _, logs := newDir(t)
	_ = d.Ensure()
	name := cidA + ".json"
	p := filepath.Join(d.Path(), name)
	good, _ := json.Marshal(sampleJournal(cidA))

	cases := map[string]func(){
		"symbolic link": func() {
			target := filepath.Join(t.TempDir(), "target")
			_ = os.WriteFile(target, good, 0o600)
			_ = os.Symlink(target, p)
		},
		"mode 0644": func() { _ = os.WriteFile(p, good, 0o600); _ = os.Chmod(p, 0o644) },
		"mode 0640": func() { _ = os.WriteFile(p, good, 0o600); _ = os.Chmod(p, 0o640) },
		"hard link": func() { _ = os.WriteFile(p, good, 0o600); _ = os.Link(p, filepath.Join(d.Path(), "other")) },
		"oversize": func() {
			_ = os.WriteFile(p, append(append([]byte(`{"pad":"`), make([]byte, MaxJournalBytes+10)...), `"}`...), 0o600)
		},
		"not json":   func() { _ = os.WriteFile(p, []byte("not json"), 0o600) },
		"wrong cid":  func() { j := sampleJournal(cidB); b, _ := json.Marshal(j); _ = os.WriteFile(p, b, 0o600) },
		"directory":  func() { _ = os.Mkdir(p, 0o700) },
		"fifo":       func() { _ = mkfifo(p) },
		"empty file": func() { _ = os.WriteFile(p, nil, 0o600) },
	}
	if os.Geteuid() == 0 {
		cases["wrong owner"] = func() { _ = os.WriteFile(p, good, 0o600); _ = os.Chown(p, 12345, 0) }
	}
	for name, setup := range cases {
		_ = os.RemoveAll(p)
		_ = os.Remove(filepath.Join(d.Path(), "other"))
		setup()
		before := len(*logs)
		j, err := d.ReadJournal(cidA)
		if err == nil || j != nil {
			t.Errorf("%s: an unsafe file must not be read: %+v", name, j)
		}
		if len(*logs) == before {
			t.Errorf("%s: a discarded file must be logged", name)
		}
		if _, lerr := os.Lstat(p); lerr == nil {
			if name != "directory" { // a directory is left alone (never recursively removed)
				t.Errorf("%s: the unsafe file should have been discarded", name)
			}
		}
	}
}

func TestUnsafeDirectoriesAreRefused(t *testing.T) {
	// directory that is a symbolic link
	d, parent, _ := newDir(t)
	real := filepath.Join(parent, "real")
	_ = os.Mkdir(real, 0o700)
	_ = os.Symlink(real, d.Path())
	if err := d.WriteJournal(sampleJournal(cidA)); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("symlinked directory: %v", err)
	}
	// directory with a wide mode
	d2, parent2, _ := newDir(t)
	_ = os.Mkdir(d2.Path(), 0o755)
	_ = os.Chmod(d2.Path(), 0o755)
	if err := d2.WriteJournal(sampleJournal(cidA)); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("mode 0755: %v", err)
	}
	if _, err := d2.List(); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("list of an unsafe directory: %v", err)
	}
	// parent writable by others
	d3, parent3, _ := newDir(t)
	_ = os.Chmod(parent3, 0o777)
	if err := d3.Ensure(); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("writable parent: %v", err)
	}
	_ = parent2
	// wrong owner of the directory
	if os.Geteuid() == 0 {
		d4, _, _ := newDir(t)
		_ = d4.Ensure()
		_ = os.Chown(d4.Path(), 12345, 0)
		if _, err := d4.List(); !errors.Is(err, ErrUnsafe) {
			t.Fatalf("foreign owner: %v", err)
		}
	}
}

func TestEnsureNeverCreatesTheParent(t *testing.T) {
	d := NewDir(filepath.Join(t.TempDir(), "gone", DirName), uint32(os.Geteuid()), nil)
	if err := d.Ensure(); err == nil {
		t.Fatal("a revoked agent must not recreate /etc/sencai-agent: Ensure creates one level only")
	}
}

func TestConcurrentWritersLeaveACompleteFile(t *testing.T) {
	d, _, _ := newDir(t)
	_ = d.Ensure()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			j := sampleJournal(cidA)
			j.ResultSeq = i + 1
			_ = d.WriteJournal(j)
		}(i)
	}
	wg.Wait()
	if _, err := d.ReadJournal(cidA); err != nil {
		t.Fatalf("a reader never sees half a file: %v", err)
	}
}

func TestLockFileLivesInTheSafeDirectoryAndIsChecked(t *testing.T) {
	d, _, _ := newDir(t)
	f, err := d.OpenLock()
	if err != nil {
		t.Fatal(err)
	}
	st, _ := f.Stat()
	f.Close()
	if st.Mode().Perm() != 0o600 || !st.Mode().IsRegular() || filepath.Dir(filepath.Join(d.Path(), LockName)) != d.Path() {
		t.Fatalf("mode %v", st.Mode())
	}
	// two opens see the same lock
	a, _ := d.OpenLock()
	b, _ := d.OpenLock()
	defer a.Close()
	defer b.Close()
	if err := unix.Flock(int(a.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(b.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
		t.Fatal("the second holder must not get the lock")
	}
	// wrong mode, a hard link, a symbolic link: refused, never used
	lock := filepath.Join(d.Path(), LockName)
	// our file with a wrong mode (an unusual umask) is put right, not refused for ever
	if err := os.Chmod(lock, 0o666); err != nil {
		t.Fatal(err)
	}
	if f, err := d.OpenLock(); err != nil {
		t.Fatalf("mode: %v", err)
	} else {
		f.Close()
	}
	if st, _ := os.Stat(lock); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode after OpenLock: %o", st.Mode().Perm())
	}
	// ...but a file of somebody else stays an error
	if os.Geteuid() == 0 {
		if err := os.Chown(lock, 1000, 1000); err != nil {
			t.Fatal(err)
		}
		if _, err := d.OpenLock(); !errors.Is(err, ErrUnsafe) {
			t.Fatalf("owner: %v", err)
		}
		_ = os.Chown(lock, 0, 0)
	}
	if err := os.Link(lock, filepath.Join(d.Path(), "other")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.OpenLock(); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("link: %v", err)
	}
	_ = os.Remove(filepath.Join(d.Path(), "other"))
	_ = os.Remove(lock)
	if err := os.Symlink("/etc/passwd", lock); err != nil {
		t.Fatal(err)
	}
	if _, err := d.OpenLock(); err == nil {
		t.Fatal("a symbolic link must not be followed")
	}
}
