package shell

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRecords(t *testing.T) {
	r := Records{Dir: filepath.Join(t.TempDir(), "shell")}
	sid := "ckshelltestsession000001"
	if err := r.Write(Record{SID: sid, Mode: "systemd", Unit: UnitName(sid) + ".service", User: "alice", By: "u", Email: "a@b.cz", StartedAt: time.Now(), MaxUntil: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(r.Dir, sid+".json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", st, err)
	}
	if d, _ := os.Stat(r.Dir); d.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %o", d.Mode().Perm())
	}
	// a foreign or malformed file is not a record
	_ = os.WriteFile(filepath.Join(r.Dir, "ckshelltestsession000002.json"), []byte(`{"sid":"ckshelltestsession000003"}`), 0o600)
	_ = os.WriteFile(filepath.Join(r.Dir, "junk.json"), []byte(`not json`), 0o600)
	list := r.List()
	if len(list) != 1 || list[0].SID != sid || list[0].User != "alice" {
		t.Fatalf("%+v", list)
	}
	if r.Killed(sid) {
		t.Fatal("marker before it exists")
	}
	if err := r.MarkKill("../x"); err == nil {
		t.Fatal("a path was accepted as a session id")
	}
	if err := r.MarkKill(sid); err != nil {
		t.Fatal(err)
	}
	if !r.Killed(sid) || r.Killed(sid) {
		t.Fatal("the marker must be seen exactly once")
	}
	r.Remove(sid)
	if len(r.List()) != 0 {
		t.Fatal("record not removed")
	}
	_ = r.Write(Record{SID: sid})
	r.Clear()
	if len(r.List()) != 0 {
		t.Fatal("Clear left a record")
	}
}
