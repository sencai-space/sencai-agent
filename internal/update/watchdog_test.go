package update

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type wdEnv struct {
	dir, exec string
	exits     []int
	rolled    int
	now       time.Time
}

func newWd(t *testing.T, withBak bool) (*Watchdog, *wdEnv) {
	t.Helper()
	dir := t.TempDir()
	e := &wdEnv{dir: dir, exec: filepath.Join(dir, "sencai-agent"), now: time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)}
	if err := os.WriteFile(e.exec, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if withBak {
		if err := os.WriteFile(e.exec+".bak", []byte("old"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	w := &Watchdog{Dir: dir, ExecPath: e.exec, Running: "0.3.8", ConfirmWindow: time.Minute, MaxAttempts: 2,
		Now:      func() time.Time { return e.now },
		SelfTest: func() error { return nil },
		Rollback: func(p string) error { e.rolled++; return Rollback(p) },
		Exit:     func(c int) { e.exits = append(e.exits, c) },
	}
	return w, e
}

func seedConfirmed(t *testing.T, w *Watchdog, v string) {
	t.Helper()
	if err := w.save(State{ConfirmedVersion: v}); err != nil {
		t.Fatal(err)
	}
}

func TestFreshInstallIsStampedWithoutATrial(t *testing.T) {
	w, e := newWd(t, false)
	if armed, _ := w.Begin(); armed {
		t.Fatal("no .bak: nothing to roll back to, so no trial")
	}
	if w.load().ConfirmedVersion != "0.3.8" || len(e.exits) != 0 {
		t.Fatalf("%+v exits=%v", w.load(), e.exits)
	}
}

func TestAnUpdateIsOnTrialUntilItReachesTheGateway(t *testing.T) {
	w, e := newWd(t, true)
	seedConfirmed(t, w, "0.3.7")
	armed, deadline := w.Begin()
	if !armed || !deadline.Equal(e.now.Add(time.Minute)) {
		t.Fatalf("armed=%v deadline=%v", armed, deadline)
	}
	if p := w.load().Pending; p == nil || p.To != "0.3.8" || p.From != "0.3.7" || p.Attempts != 1 {
		t.Fatalf("pending: %+v", p)
	}
	connected := make(chan struct{})
	close(connected)
	w.Wait(connected, time.Now().Add(time.Hour))
	s := w.load()
	if s.ConfirmedVersion != "0.3.8" || s.Pending != nil {
		t.Fatalf("%+v", s)
	}
	if _, err := os.Stat(e.exec + ".bak"); !os.IsNotExist(err) {
		t.Error("the old binary must be removed once the new one is confirmed")
	}
	if len(e.exits) != 0 || e.rolled != 0 {
		t.Error("a confirmed update is never undone")
	}
}

func TestADeadlineWithoutAConnectionRestoresTheOldBinary(t *testing.T) {
	w, e := newWd(t, true)
	seedConfirmed(t, w, "0.3.7")
	_, deadline := w.Begin()
	e.now = e.now.Add(2 * time.Minute)
	w.Wait(make(chan struct{}), time.Now().Add(10*time.Millisecond)) // the wall clock decides the timer, the record the report
	if e.rolled != 1 || len(e.exits) != 1 || e.exits[0] != 75 {
		t.Fatalf("rolled=%d exits=%v", e.rolled, e.exits)
	}
	if b, _ := os.ReadFile(e.exec); string(b) != "old" {
		t.Errorf("the binary is %q, want the old one", b)
	}
	rb, ok := ConsumeRolledBack(e.dir)
	if !ok || rb.Tried != "0.3.8" || rb.Restored != "0.3.7" || rb.Reason == "" {
		t.Fatalf("%+v %v", rb, ok)
	}
	if _, ok := ConsumeRolledBack(e.dir); ok {
		t.Error("the record is consumed once")
	}
	_ = deadline
}

func TestACrashLoopIsUndoneAfterMaxAttempts(t *testing.T) {
	w, e := newWd(t, true)
	seedConfirmed(t, w, "0.3.7")
	for i := 1; i <= 2; i++ {
		if armed, _ := w.Begin(); !armed {
			t.Fatalf("attempt %d must still be on trial", i)
		}
	}
	if armed, _ := w.Begin(); armed || e.rolled != 1 || len(e.exits) != 1 {
		t.Fatalf("the third start must undo the update: armed=%v rolled=%d exits=%v", armed, e.rolled, e.exits)
	}
}

func TestAFailingSelfTestUndoesTheUpdateAtOnce(t *testing.T) {
	w, e := newWd(t, true)
	seedConfirmed(t, w, "0.3.7")
	w.SelfTest = func() error { return errors.New("no compiled-in keys") }
	if armed, _ := w.Begin(); armed || e.rolled != 1 {
		t.Fatalf("armed=%v rolled=%d", armed, e.rolled)
	}
	rb, _ := ConsumeRolledBack(e.dir)
	if rb.Reason == "" || rb.Restored != "0.3.7" {
		t.Fatalf("%+v", rb)
	}
}

func TestAConfirmedVersionIsLeftAlone(t *testing.T) {
	w, e := newWd(t, true) // a stale .bak must not make a confirmed version a candidate for a rollback
	seedConfirmed(t, w, "0.3.8")
	if armed, _ := w.Begin(); armed || e.rolled != 0 || len(e.exits) != 0 {
		t.Fatal("a confirmed version has nothing on trial")
	}
}

func TestAFailedRollbackIsNotReportedAsDone(t *testing.T) {
	w, e := newWd(t, true)
	seedConfirmed(t, w, "0.3.7")
	w.Rollback = func(string) error { return errors.New("read-only file system") }
	w.SelfTest = func() error { return errors.New("bad") }
	w.Begin()
	if len(e.exits) != 0 {
		t.Error("the process must not exit as if it had been restored")
	}
	if _, ok := ConsumeRolledBack(e.dir); ok {
		t.Error("no rollback record without a rollback")
	}
}
