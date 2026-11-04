//go:build linux

package spool

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *logSink) printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logSink) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// newSpool returns a spool inside a private (0700) temporary parent, so the tests
// do not depend on the umask or on where the test runner puts temporary files.
func newSpool(t *testing.T) (*Spool, *logSink, string) {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	logs := &logSink{}
	return New(filepath.Join(base, DirName), logs.printf), logs, base
}

func msg(kind Kind, extra string) []byte {
	return []byte(fmt.Sprintf(`{"type":%q,"agent_id":"a1","note":%q}`, string(kind), extra))
}

func mustPut(t *testing.T, s *Spool, kind Kind, extra string) []byte {
	t.Helper()
	p := msg(kind, extra)
	if err := s.Put(kind, p); err != nil {
		t.Fatalf("Put(%s): %v", kind, err)
	}
	return p
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

func TestRoundTripModesAndRemove(t *testing.T) {
	s, _, _ := newSpool(t)
	want := mustPut(t, s, KindInventory, "one")

	di, err := os.Lstat(s.Dir())
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o700 || !di.IsDir() {
		t.Errorf("spool dir mode = %v, want a directory with 0700", di.Mode())
	}
	fi, err := os.Lstat(filepath.Join(s.Dir(), "inventory_result.json"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode() != 0o600 {
		t.Errorf("spool file mode = %v, want exactly 0600", fi.Mode())
	}

	got, ok, err := s.Get(KindInventory)
	if err != nil || !ok {
		t.Fatalf("Get = ok %v err %v, want the stored result", ok, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("Get returned %q, want %q", got, want)
	}

	if err := s.Remove(KindInventory); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Get(KindInventory); ok {
		t.Error("result still present after Remove")
	}
	if err := s.Remove(KindInventory); err != nil {
		t.Errorf("removing an absent result is not an error, got %v", err)
	}
}

func TestGetOnMissingDirectoryIsEmptyNotAnError(t *testing.T) {
	s, _, _ := newSpool(t)
	if _, ok, err := s.Get(KindCISScan); ok || err != nil {
		t.Errorf("Get on a spool that was never written = ok %v err %v, want nothing", ok, err)
	}
	if kinds, err := s.Pending(); len(kinds) != 0 || err != nil {
		t.Errorf("Pending = %v, %v, want nothing", kinds, err)
	}
	if _, err := os.Lstat(s.Dir()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("reading must not create the spool directory, Lstat err = %v", err)
	}
}

func TestNewerResultReplacesOlderAndLeavesNoTemporaryFile(t *testing.T) {
	s, _, _ := newSpool(t)
	mustPut(t, s, KindPatchScan, "old")
	newer := mustPut(t, s, KindPatchScan, "new")

	got, ok, _ := s.Get(KindPatchScan)
	if !ok || !bytes.Equal(got, newer) {
		t.Fatalf("Get = %q ok %v, want the newer result %q", got, ok, newer)
	}
	if names := listDir(t, s.Dir()); len(names) != 1 || names[0] != "patch_scan_result.json" {
		t.Errorf("spool directory holds %v, want exactly patch_scan_result.json (no temporary leftovers)", names)
	}
}

func TestKindsAreIndependent(t *testing.T) {
	s, _, _ := newSpool(t)
	a := mustPut(t, s, KindInventory, "inv")
	b := mustPut(t, s, KindPatchScan, "patch")
	c := mustPut(t, s, KindCISScan, "cis")
	for kind, want := range map[Kind][]byte{KindInventory: a, KindPatchScan: b, KindCISScan: c} {
		got, ok, err := s.Get(kind)
		if err != nil || !ok || !bytes.Equal(got, want) {
			t.Errorf("Get(%s) = %q ok %v err %v, want %q", kind, got, ok, err, want)
		}
	}
}

func TestPendingIsOldestFirstThenKindOrder(t *testing.T) {
	s, _, _ := newSpool(t)
	mustPut(t, s, KindCISScan, "c")
	mustPut(t, s, KindInventory, "i")
	mustPut(t, s, KindPatchScan, "p")
	base := time.Now().Add(-time.Hour)
	set := func(k Kind, at time.Time) {
		t.Helper()
		if err := os.Chtimes(filepath.Join(s.Dir(), fileName(k)), at, at); err != nil {
			t.Fatal(err)
		}
	}
	set(KindCISScan, base)
	set(KindPatchScan, base.Add(time.Minute))
	set(KindInventory, base.Add(2*time.Minute))

	got, err := s.Pending()
	if err != nil {
		t.Fatal(err)
	}
	want := []Kind{KindCISScan, KindPatchScan, KindInventory}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("Pending = %v, want %v (oldest first)", got, want)
	}

	// Equal times fall back to the fixed order of Kinds.
	for _, k := range Kinds {
		set(k, base)
	}
	got, _ = s.Pending()
	if fmt.Sprint(got) != fmt.Sprint(Kinds) {
		t.Errorf("Pending with equal times = %v, want %v", got, Kinds)
	}
}

func TestPutRefusesOversizeEmptyInvalidAndUnknown(t *testing.T) {
	s, _, _ := newSpool(t)

	prefix := `{"type":"inventory_result","pad":"`
	suffix := `"}`
	fill := func(n int) []byte {
		pad := n - len(prefix) - len(suffix)
		return []byte(prefix + strings.Repeat("x", pad) + suffix)
	}
	if err := s.Put(KindInventory, fill(MaxFileBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Put of MaxFileBytes+1 = %v, want ErrTooLarge", err)
	}
	if _, err := os.Lstat(s.Dir()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a refused oversize result must not even create the directory, Lstat err = %v", err)
	}
	if err := s.Put(KindInventory, fill(MaxFileBytes)); err != nil {
		t.Errorf("Put of exactly MaxFileBytes = %v, want it accepted", err)
	}
	if got, ok, _ := s.Get(KindInventory); !ok || len(got) != MaxFileBytes {
		t.Errorf("a result of exactly MaxFileBytes must read back whole, got %d bytes ok %v", len(got), ok)
	}

	if err := s.Put(KindPatchScan, nil); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Put of an empty result = %v, want ErrTooLarge", err)
	}
	for name, p := range map[string][]byte{
		"not json":   []byte("{"),
		"wrong type": msg(KindCISScan, "x"),
		"array":      []byte(`[]`),
		"null":       []byte(`null`),
		"no type":    []byte(`{"agent_id":"a"}`),
	} {
		if err := s.Put(KindPatchScan, p); !errors.Is(err, ErrInvalidContent) {
			t.Errorf("Put(%s) = %v, want ErrInvalidContent", name, err)
		}
	}
	if err := s.Put("heartbeat", msg("heartbeat", "")); !errors.Is(err, ErrInvalidKind) {
		t.Errorf("Put of an unknown kind = %v, want ErrInvalidKind", err)
	}
	if _, _, err := s.Get("../x"); !errors.Is(err, ErrInvalidKind) {
		t.Errorf("Get of a path-like kind = %v, want ErrInvalidKind", err)
	}
}

// plant writes a file the way an attacker or a bug could: bypassing Put.
func plant(t *testing.T, s *Spool, name string, content []byte, mode os.FileMode) string {
	t.Helper()
	if err := os.MkdirAll(s.Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(s.Dir(), name)
	if err := os.WriteFile(p, content, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCorruptFilesAreDiscardedNotReturned(t *testing.T) {
	cases := map[string][]byte{
		"truncated":        []byte(`{"type":"inventory_result","packages":[{"name":"a"`),
		"empty":            {},
		"garbage":          []byte("\x00\xff\x00not json"),
		"wrong type":       msg(KindCISScan, "this file claims to be another kind"),
		"json array":       []byte(`[1,2,3]`),
		"trailing garbage": append(msg(KindInventory, "x"), []byte("junk")...),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			s, logs, _ := newSpool(t)
			p := plant(t, s, "inventory_result.json", content, 0o600)
			got, ok, err := s.Get(KindInventory)
			if ok || err != nil || got != nil {
				t.Fatalf("Get = %q ok %v err %v, want a quiet nothing", got, ok, err)
			}
			if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a corrupt file must be discarded, Lstat err = %v", err)
			}
			if !strings.Contains(logs.text(), "discarded inventory_result.json") {
				t.Errorf("discarding must leave a log line, got %q", logs.text())
			}
			// And the slot is usable again.
			mustPut(t, s, KindInventory, "fresh")
			if _, ok, _ := s.Get(KindInventory); !ok {
				t.Error("a new result must be storable after a discard")
			}
		})
	}
}

func TestOversizedFileIsDiscarded(t *testing.T) {
	s, logs, _ := newSpool(t)
	big := append(msg(KindInventory, strings.Repeat("y", MaxFileBytes)), '\n')
	p := plant(t, s, "inventory_result.json", big, 0o600)
	if _, ok, err := s.Get(KindInventory); ok || err != nil {
		t.Fatalf("Get = ok %v err %v, want a quiet nothing", ok, err)
	}
	if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("an oversized file must be discarded, Lstat err = %v", err)
	}
	if !strings.Contains(logs.text(), "over the") {
		t.Errorf("log must say why, got %q", logs.text())
	}
}

func TestSymlinkFileIsRefusedAndTargetUntouched(t *testing.T) {
	s, logs, base := newSpool(t)
	secret := filepath.Join(base, "secret.json")
	secretContent := msg(KindInventory, "contents of a file the spool must never read through a link")
	if err := os.WriteFile(secret, secretContent, 0o600); err != nil {
		t.Fatal(err)
	}
	plant(t, s, "x", []byte("x"), 0o600) // make the directory
	link := filepath.Join(s.Dir(), "inventory_result.json")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}

	got, ok, err := s.Get(KindInventory)
	if ok || err != nil || got != nil {
		t.Fatalf("Get through a symlink = %q ok %v err %v, want a quiet nothing", got, ok, err)
	}
	if _, err := os.Lstat(link); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the link must be removed, Lstat err = %v", err)
	}
	if b, err := os.ReadFile(secret); err != nil || !bytes.Equal(b, secretContent) {
		t.Errorf("the link target must be untouched, got %q err %v", b, err)
	}
	if !strings.Contains(logs.text(), "symbolic link") {
		t.Errorf("log must say why, got %q", logs.text())
	}

	// A symlink in the place Put renames to is replaced, never followed.
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, KindInventory, "put over a link")
	if b, _ := os.ReadFile(secret); !bytes.Equal(b, secretContent) {
		t.Errorf("Put wrote through a symlink: target now %q", b)
	}
	if fi, _ := os.Lstat(link); fi == nil || !fi.Mode().IsRegular() {
		t.Errorf("Put must leave a regular file in place of the link, got %v", fi)
	}
}

func TestFileWithWrongModeLinksOrTypeIsDiscarded(t *testing.T) {
	good := msg(KindInventory, "x")
	t.Run("mode 0644", func(t *testing.T) {
		s, logs, _ := newSpool(t)
		p := plant(t, s, "inventory_result.json", good, 0o644)
		if _, ok, err := s.Get(KindInventory); ok || err != nil {
			t.Fatalf("Get = ok %v err %v, want a quiet nothing", ok, err)
		}
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("file with mode 0644 must be discarded, Lstat err = %v", err)
		}
		if !strings.Contains(logs.text(), "mode 0644") {
			t.Errorf("log = %q", logs.text())
		}
	})
	t.Run("mode 0660 and setuid", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o660, 0o604, 0o600 | os.ModeSetuid} {
			s, _, _ := newSpool(t)
			plant(t, s, "inventory_result.json", good, mode)
			if _, ok, _ := s.Get(KindInventory); ok {
				t.Errorf("mode %v file was returned", mode)
			}
		}
	})
	t.Run("hard link", func(t *testing.T) {
		s, logs, _ := newSpool(t)
		p := plant(t, s, "inventory_result.json", good, 0o600)
		other := filepath.Join(s.Dir(), "other-name")
		if err := os.Link(p, other); err != nil {
			t.Fatal(err)
		}
		if _, ok, _ := s.Get(KindInventory); ok {
			t.Error("a hard-linked file was returned")
		}
		if !strings.Contains(logs.text(), "hard link") {
			t.Errorf("log = %q", logs.text())
		}
	})
	t.Run("fifo does not block", func(t *testing.T) {
		s, _, _ := newSpool(t)
		plant(t, s, "x", []byte("x"), 0o600)
		fifo := filepath.Join(s.Dir(), "inventory_result.json")
		if err := unix.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan bool, 1)
		go func() {
			_, ok, _ := s.Get(KindInventory)
			done <- ok
		}()
		select {
		case ok := <-done:
			if ok {
				t.Error("a FIFO was returned as a result")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Get blocked on a FIFO")
		}
		if _, err := os.Lstat(fifo); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the FIFO must be discarded, Lstat err = %v", err)
		}
	})
	t.Run("directory in place of the file", func(t *testing.T) {
		s, _, _ := newSpool(t)
		plant(t, s, "x", []byte("x"), 0o600)
		if err := os.Mkdir(filepath.Join(s.Dir(), "inventory_result.json"), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := s.Get(KindInventory); ok || err != nil {
			t.Errorf("Get = ok %v err %v, want a quiet nothing", ok, err)
		}
		mustPut(t, s, KindInventory, "recovered")
	})
}

func TestSymlinkedSpoolDirectoryIsRefused(t *testing.T) {
	s, _, base := newSpool(t)
	elsewhere := filepath.Join(base, "elsewhere")
	if err := os.Mkdir(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	planted := msg(KindInventory, "planted behind a link")
	if err := os.WriteFile(filepath.Join(elsewhere, "inventory_result.json"), planted, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, s.Dir()); err != nil {
		t.Fatal(err)
	}

	if err := s.Put(KindCISScan, msg(KindCISScan, "x")); !errors.Is(err, ErrUnsafe) {
		t.Errorf("Put into a symlinked spool dir = %v, want ErrUnsafe", err)
	}
	if _, _, err := s.Get(KindInventory); !errors.Is(err, ErrUnsafe) {
		t.Errorf("Get from a symlinked spool dir = %v, want ErrUnsafe", err)
	}
	if err := s.Remove(KindInventory); !errors.Is(err, ErrUnsafe) {
		t.Errorf("Remove in a symlinked spool dir = %v, want ErrUnsafe", err)
	}
	if _, err := s.Pending(); !errors.Is(err, ErrUnsafe) {
		t.Errorf("Pending in a symlinked spool dir = %v, want ErrUnsafe", err)
	}
	if names := listDir(t, elsewhere); len(names) != 1 {
		t.Errorf("nothing may be written through the link, directory holds %v", names)
	}
}

func TestSpoolDirectoryModeAndOwnerAreEnforced(t *testing.T) {
	t.Run("mode wider than 0700", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o755, 0o750, 0o710, 0o701, 0o770, 0o777, 0o700 | os.ModeSetgid} {
			s, _, _ := newSpool(t)
			mustPut(t, s, KindInventory, "x")
			if err := os.Chmod(s.Dir(), mode); err != nil {
				t.Fatal(err)
			}
			if err := s.Put(KindPatchScan, msg(KindPatchScan, "x")); !errors.Is(err, ErrUnsafe) {
				t.Errorf("dir mode %v: Put = %v, want ErrUnsafe", mode, err)
			}
			if _, _, err := s.Get(KindInventory); !errors.Is(err, ErrUnsafe) {
				t.Errorf("dir mode %v: Get = %v, want ErrUnsafe", mode, err)
			}
		}
	})
	t.Run("stricter than 0700 is fine", func(t *testing.T) {
		s, _, _ := newSpool(t)
		mustPut(t, s, KindInventory, "x")
		if err := os.Chmod(s.Dir(), 0o500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(s.Dir(), 0o700)
		if _, ok, err := s.Get(KindInventory); !ok || err != nil {
			t.Errorf("Get from a 0500 directory = ok %v err %v, want the result", ok, err)
		}
	})
	t.Run("directory owned by somebody else", func(t *testing.T) {
		s, _, _ := newSpool(t)
		mustPut(t, s, KindInventory, "x")
		// The spool expects a different owner than the one that created the directory.
		s.owner = uint32(os.Geteuid()) + 1
		if err := s.Put(KindPatchScan, msg(KindPatchScan, "x")); !errors.Is(err, ErrUnsafe) {
			t.Errorf("Put = %v, want ErrUnsafe", err)
		}
		if _, _, err := s.Get(KindInventory); !errors.Is(err, ErrUnsafe) {
			t.Errorf("Get = %v, want ErrUnsafe", err)
		}
	})
	t.Run("really chowned to another uid (root only)", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("needs root to chown")
		}
		s, _, _ := newSpool(t)
		mustPut(t, s, KindInventory, "x")
		if err := os.Chown(s.Dir(), 12345, 12345); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Get(KindInventory); !errors.Is(err, ErrUnsafe) {
			t.Errorf("a directory owned by uid 12345 must be refused for root, got %v", err)
		}
	})
	t.Run("file owned by somebody else is discarded (root only)", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("needs root to chown")
		}
		s, logs, _ := newSpool(t)
		mustPut(t, s, KindInventory, "x")
		p := filepath.Join(s.Dir(), "inventory_result.json")
		if err := os.Chown(p, 12345, 12345); err != nil {
			t.Fatal(err)
		}
		if _, ok, _ := s.Get(KindInventory); ok {
			t.Error("a file owned by another uid was returned")
		}
		if !strings.Contains(logs.text(), "owned by uid 12345") {
			t.Errorf("log = %q", logs.text())
		}
	})
}

func TestParentDirectoryWritableByOthersIsRefused(t *testing.T) {
	for _, mode := range []os.FileMode{0o777, 0o770, 0o757, 0o722} {
		s, _, base := newSpool(t)
		if err := os.Chmod(base, mode); err != nil {
			t.Fatal(err)
		}
		if err := s.Put(KindInventory, msg(KindInventory, "x")); !errors.Is(err, ErrUnsafe) {
			t.Errorf("parent mode %v: Put = %v, want ErrUnsafe", mode, err)
		}
		if _, err := os.Lstat(s.Dir()); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("parent mode %v: nothing may be created, Lstat err = %v", mode, err)
		}
	}
	// A parent others can read but not write is how /etc/sencai-agent may look and is fine.
	s, _, base := newSpool(t)
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(KindInventory, msg(KindInventory, "x")); err != nil {
		t.Errorf("parent mode 0755: Put = %v, want it accepted", err)
	}
}

func TestMissingParentIsNeverCreated(t *testing.T) {
	// A revoked agent has had its state directory removed; a late scan result must
	// not bring /etc/sencai-agent back to life.
	base := t.TempDir()
	parent := filepath.Join(base, "state")
	s := New(filepath.Join(parent, DirName), nil)
	if err := s.Put(KindInventory, msg(KindInventory, "x")); err == nil {
		t.Error("Put into a missing state directory succeeded")
	}
	if _, err := os.Lstat(parent); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the state directory must not be recreated, Lstat err = %v", err)
	}
}

func TestModesDoNotDependOnTheUmask(t *testing.T) {
	// The temporary directory is created BEFORE the umask changes: under 0377 its own mkdir
	// would produce a directory the owner cannot enter, which only an unprivileged user
	// notices (root ignores directory permissions) -- a run on a CI runner failed on it.
	s, _, _ := newSpool(t)
	old := syscall.Umask(0o377)
	defer syscall.Umask(old)
	mustPut(t, s, KindInventory, "x")
	di, _ := os.Lstat(s.Dir())
	fi, _ := os.Lstat(filepath.Join(s.Dir(), "inventory_result.json"))
	if di.Mode().Perm() != 0o700 {
		t.Errorf("directory mode = %v under umask 0377, want 0700", di.Mode().Perm())
	}
	if fi.Mode() != 0o600 {
		t.Errorf("file mode = %v under umask 0377, want 0600", fi.Mode())
	}
	if _, ok, err := s.Get(KindInventory); !ok || err != nil {
		t.Errorf("Get = ok %v err %v", ok, err)
	}
}

func TestLeftoverTemporaryFilesAreSweptAndNeverRead(t *testing.T) {
	s, _, _ := newSpool(t)
	stale := plant(t, s, ".tmp-inventory_result-deadbeefdeadbeef", msg(KindInventory, "half-written"), 0o600)
	if kinds, _ := s.Pending(); len(kinds) != 0 {
		t.Errorf("a temporary file must not count as a result, Pending = %v", kinds)
	}
	if _, ok, _ := s.Get(KindInventory); ok {
		t.Error("a temporary file was read as a result")
	}
	mustPut(t, s, KindPatchScan, "x")
	if _, err := os.Lstat(stale); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Put must sweep temporary files of a crashed write, Lstat err = %v", err)
	}
}

// A reader racing writers sees a complete previous or a complete new result, never a
// torn one: Put renames a finished file into place.
func TestConcurrentPutAndGetNeverSeeATornResult(t *testing.T) {
	s, logs, _ := newSpool(t)
	big := strings.Repeat("z", 256<<10)
	valid := map[string]bool{}
	var vmu sync.Mutex
	payloads := make([][]byte, 20)
	for i := range payloads {
		payloads[i] = msg(KindInventory, fmt.Sprintf("%d-%s", i, big))
		valid[string(payloads[i])] = true
	}
	mustPut(t, s, KindInventory, "seed")
	valid[string(msg(KindInventory, "seed"))] = true

	var wg sync.WaitGroup
	stop := make(chan struct{})
	errs := make(chan error, 8)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(stop)
		for _, p := range payloads {
			if err := s.Put(KindInventory, p); err != nil {
				errs <- err
				return
			}
		}
	}()
	for r := 0; r < 3; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				got, ok, err := s.Get(KindInventory)
				if err != nil {
					errs <- err
					return
				}
				vmu.Lock()
				known := valid[string(got)]
				vmu.Unlock()
				if ok && !known {
					errs <- fmt.Errorf("Get returned a result nobody stored (%d bytes)", len(got))
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if strings.Contains(logs.text(), "discarded") {
		t.Errorf("a reader discarded something during normal writes: %s", logs.text())
	}
}
