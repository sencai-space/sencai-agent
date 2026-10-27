//go:build linux

package fleetsig

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func openStore(t *testing.T, dir string) (*FileStore, *State, LoadInfo) {
	t.Helper()
	s := NewFileStore(dir)
	st, info, err := s.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return s, st, info
}

func TestFileStoreFirstStartCreatesAFixedSizeFile(t *testing.T) {
	dir := t.TempDir()
	s, st, info := openStore(t, dir)
	defer s.Close()
	if info.Existed || info.Reset {
		t.Fatalf("first start must be neither existing nor reset: %+v", info)
	}
	if st == nil || st.Seen == nil {
		t.Fatal("a usable empty state expected")
	}
	fi, err := os.Stat(filepath.Join(dir, StateFileName))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() != stateSize || fi.Mode().Perm() != 0o600 {
		t.Fatalf("size %d mode %o, want %d 0600", fi.Size(), fi.Mode().Perm(), stateSize)
	}
}

func TestFileStoreRoundTripAndSlotAlternation(t *testing.T) {
	dir := t.TempDir()
	s, st, _ := openStore(t, dir)
	for i := int64(1); i <= 5; i++ {
		st.MaxIAT = i
		st.Seen["jti"+itoa(int(i))] = i
		if err := s.Save(st); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.Close()
	s2, got, info := openStore(t, dir)
	defer s2.Close()
	if !info.Existed || info.Reset || got.MaxIAT != 5 || len(got.Seen) != 5 {
		t.Fatalf("round trip lost data: %+v %+v", info, got)
	}
	if s2.seq != 6 { // creation wrote seq 1, five saves followed
		t.Fatalf("seq = %d", s2.seq)
	}
}

func TestFileStoreTornWriteFallsBackToTheOtherSlot(t *testing.T) {
	dir := t.TempDir()
	s, st, _ := openStore(t, dir)
	st.MaxIAT = 111
	if err := s.Save(st); err != nil { // slot B, seq 2
		t.Fatal(err)
	}
	st.MaxIAT = 222
	if err := s.Save(st); err != nil { // slot A, seq 3 (the newest)
		t.Fatal(err)
	}
	newest := s.active
	_ = s.Close()

	// Simulate a power cut in the middle of the newest slot's payload.
	f, err := os.OpenFile(filepath.Join(dir, StateFileName), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("GARBAGE-GARBAGE"), int64(newest)*slotSize+slotHeader+10); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	s2, got, info := openStore(t, dir)
	defer s2.Close()
	if info.Reset {
		t.Fatal("one intact slot is enough, the state must not be reset")
	}
	if got.MaxIAT != 111 {
		t.Fatalf("recovered MaxIAT = %d, want the previous state (111), never a broken one", got.MaxIAT)
	}
}

func TestFileStoreDamagedFileIsSetAsideAndReported(t *testing.T) {
	cases := map[string]func(t *testing.T, path string){
		"garbage":    func(t *testing.T, p string) { _ = os.WriteFile(p, []byte("not a state"), 0o600) },
		"truncated":  func(t *testing.T, p string) { _ = os.Truncate(p, 100) },
		"both slots": func(t *testing.T, p string) { corruptBothSlots(t, p) },
		"group read": func(t *testing.T, p string) { _ = os.Chmod(p, 0o640) },
		"symlink": func(t *testing.T, p string) {
			target := p + ".elsewhere"
			_ = os.Rename(p, target)
			_ = os.Symlink(target, p)
		},
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			s, st, _ := openStore(t, dir)
			st.MaxIAT = 5
			_ = s.Save(st)
			_ = s.Close()
			damage(t, filepath.Join(dir, StateFileName))

			s2, got, info := openStore(t, dir)
			defer s2.Close()
			if !info.Reset {
				t.Fatalf("a damaged state must be reported as reset: %+v", info)
			}
			if got.MaxIAT != 0 {
				t.Fatal("the new state must be empty")
			}
			matches, _ := filepath.Glob(filepath.Join(dir, StateFileName+".corrupt-*"))
			if len(matches) != 1 {
				t.Fatalf("the damaged file must be kept as .corrupt-<unix>, found %v", matches)
			}
			// And the new file works.
			if err := s2.Save(got); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func corruptBothSlots(t *testing.T, p string) {
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i := 0; i < 2; i++ {
		if _, err := f.WriteAt([]byte("xxxxxxxx"), int64(i)*slotSize+slotHeader+3); err != nil {
			t.Fatal(err)
		}
	}
}

// A write must reuse the blocks that were allocated at creation: no new block, no
// new inode. That is what makes the channel immune to a full disk or exhausted inodes.
func TestFileStoreWritesInPlaceWithoutAllocatingBlocks(t *testing.T) {
	dir := t.TempDir()
	s, st, _ := openStore(t, dir)
	defer s.Close()
	statOf := func() (blocks int64, ino uint64) {
		fi, err := os.Stat(filepath.Join(dir, StateFileName))
		if err != nil {
			t.Fatal(err)
		}
		sys := fi.Sys().(*syscall.Stat_t)
		return sys.Blocks, sys.Ino
	}
	b0, i0 := statOf()
	if b0*512 < stateSize {
		t.Skipf("the filesystem under %s does not report preallocated blocks (%d)", dir, b0)
	}
	for i := 0; i < 50; i++ {
		st.MaxIAT = int64(i)
		if err := s.Save(st); err != nil {
			t.Fatal(err)
		}
	}
	b1, i1 := statOf()
	if b1 != b0 || i1 != i0 {
		t.Fatalf("blocks %d -> %d, inode %d -> %d: a save must not allocate", b0, b1, i0, i1)
	}
}

func TestFileStoreWriteErrorKeepsTheOldStateAndTheVerifierFailsClosed(t *testing.T) {
	dir := t.TempDir()
	s, st, _ := openStore(t, dir)
	st.MaxIAT = 7
	if err := s.Save(st); err != nil {
		t.Fatal(err)
	}
	s.writeAt = func(*os.File, []byte, int64) (int, error) { return 0, syscall.ENOSPC }
	st.MaxIAT = 8
	if err := s.Save(st); err == nil || !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("Save must surface ENOSPC, got %v", err)
	}
	_ = s.Close()
	s2, got, _ := openStore(t, dir)
	defer s2.Close()
	if got.MaxIAT != 7 {
		t.Fatalf("after a failed write the old state must remain, got %d", got.MaxIAT)
	}
}

func TestFileStoreRefusesAStateLargerThanASlot(t *testing.T) {
	s, st, _ := openStore(t, t.TempDir())
	defer s.Close()
	st.Seen["x"] = 1
	st.MinVersion = strings.Repeat("v", maxStateJSON)
	if err := s.Save(st); err == nil {
		t.Fatal("an oversized state must not be written")
	}
}

func TestFileStoreLatch(t *testing.T) {
	dir := t.TempDir()
	s := NewFileStore(dir)
	if ok, err := s.LockExists(); ok || err != nil {
		t.Fatalf("fresh dir: %v %v", ok, err)
	}
	if err := s.CreateLock(); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateLock(); err != nil {
		t.Fatal("CreateLock must be idempotent")
	}
	if ok, err := s.LockExists(); !ok || err != nil {
		t.Fatalf("after CreateLock: %v %v", ok, err)
	}
	if err := s.RemoveLock(); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.LockExists(); ok {
		t.Fatal("RemoveLock must remove it")
	}
	if matches, _ := filepath.Glob(filepath.Join(dir, "*.tmp-*")); len(matches) != 0 {
		t.Fatalf("temp files left behind: %v", matches)
	}
}

func TestFileStoreProcessLockIsExclusive(t *testing.T) {
	dir := t.TempDir()
	a := NewFileStore(dir)
	release, err := a.LockProcess()
	if err != nil {
		t.Fatal(err)
	}
	b := NewFileStore(dir)
	if _, err := b.LockProcess(); err == nil {
		t.Fatal("a second process must not get the command state")
	}
	release()
	if rel2, err := b.LockProcess(); err != nil {
		t.Fatalf("after release the lock must be free: %v", err)
	} else {
		rel2()
	}
}

// End to end over the real file store: the latch and the seen set survive a restart,
// and a damaged file fences the verifier.
func TestVerifierOverTheFileStore(t *testing.T) {
	dir := t.TempDir()
	e := newTestEnv(t, ModeAuto)
	fs := NewFileStore(dir)
	e.opts.Store = fs
	e.restart()
	e.mustAccept(spec{kind: KindExec, jti: "00000000000000000000000000000077", cid: "once"})
	if !e.v.Latched() {
		t.Fatal("latch expected")
	}
	_ = fs.Close()

	fs2 := NewFileStore(dir)
	e.opts.Store = fs2
	e.restart()
	if !e.v.Enforce() {
		t.Fatal("the latch must survive a restart")
	}
	e.mustReject(spec{kind: KindExec, jti: "00000000000000000000000000000077", cid: "once"}, Replay)
	_ = fs2.Close()

	// Wreck the state file: the verifier must fence, the latch must remain.
	p := filepath.Join(dir, StateFileName)
	corruptBothSlots(t, p)
	fs3 := NewFileStore(dir)
	e.opts.Store = fs3
	e.restart()
	defer fs3.Close()
	if !e.v.Enforce() {
		t.Fatal("a damaged state must not reopen the unsigned path")
	}
	if e.v.st.Fence <= tT0 {
		t.Fatal("a damaged state must set a fence")
	}
	e.mustReject(spec{kind: KindExec, jti: "00000000000000000000000000000078", cid: "old", iat: tT0}, BeforeReset)
}
