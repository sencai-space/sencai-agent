package secretdelivery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestManifestStoreWritesAtomically(t *testing.T) {
	th := newTestHost(t)
	for i, path := range []string{"/run/sencai-secrets/one", "/run/sencai-secrets/two"} {
		id := docID(i + 1)
		p := path
		if err := th.manifest.update(func(m *Manifest) error {
			m.Entries[id] = &ManifestEntry{Method: MethodFile, State: EntryApplied, Generation: 1, ValueVersion: 1, Path: p, UpdatedAt: th.stamp()}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	st := lstatT(t, th.manifest.path)
	if st.Mode&0o7777 != 0o600 || st.Nlink != 1 || st.Uid != uint32(os.Getuid()) {
		t.Errorf("manifest mode %o nlink %d uid %d", st.Mode&0o7777, st.Nlink, st.Uid)
	}
	m, err := th.manifest.read()
	if err != nil || len(m.Entries) != 2 {
		t.Fatalf("read = %v, %d entries", err, len(m.Entries))
	}
	if names := dirNames(t, th.etc); len(names) != 1 || names[0] != "secret-deliveries.json" {
		t.Errorf("manifest directory holds %v", names)
	}

	if err := th.manifest.update(func(*Manifest) error { return errors.New("stop") }); err == nil {
		t.Fatal("an aborted update reported success")
	}
	if m2, _ := th.manifest.read(); len(m2.Entries) != 2 {
		t.Error("an aborted update changed the manifest")
	}
}

func TestCorruptManifestDisablesDeliveryAndIsNeverReset(t *testing.T) {
	th := newTestHost(t)
	writeFileT(t, th.manifest.path, "{not json", 0o600)

	if got := th.ManifestError(); got != ManifestUnreadableError {
		t.Errorf("ManifestError = %q", got)
	}
	p := fileApply(hsdInjA, hsdFilePath, 1, 1)
	out, done := th.PrepareApply(th.snap, p)
	if !done || out.Message != "refused_disabled: secret delivery manifest is unreadable" {
		t.Errorf("PrepareApply = %v %q", done, out.Message)
	}
	wantCode(t, th.Apply(context.Background(), th.snap, p, []byte("v")), CodeRefusedDisabled)
	wantCode(t, th.deliver(t, envApply(hsdInjB, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), "v"), CodeRefusedDisabled)
	wantCode(t, th.remove(t, fileDelete(hsdInjA, hsdFilePath, 1)), CodeRefusedDisabled)
	mustNotExist(t, th.p("/run/sencai-secrets"))
	mustNotExist(t, th.p("/run/sencai-agent"))
	if _, err := th.ReportTargets(); !errors.Is(err, ErrManifestUnreadable) {
		t.Errorf("ReportTargets error = %v", err)
	}
	if res := th.RevokeCleanup(context.Background(), th.snap); res != nil {
		t.Errorf("cleanup ran on an unreadable manifest: %v", res)
	}
	if !strings.Contains(th.logText(), "revoke cleanup skipped: secret delivery manifest is unreadable") {
		t.Errorf("logs = %q", th.logText())
	}
	if readFileT(t, th.manifest.path) != "{not json" {
		t.Error("the unreadable manifest was rewritten")
	}
	wantVerbs(t, th)
}

func TestManifestThisAgentCouldNotHaveWrittenIsUnreadable(t *testing.T) {
	valid := `{"version":1,"entries":{}}`
	cases := []struct {
		name  string
		root  bool
		setup func(t *testing.T, path string)
	}{
		{"a symlink", false, func(t *testing.T, path string) {
			elsewhere := filepath.Join(t.TempDir(), "m.json")
			writeFileT(t, elsewhere, valid, 0o600)
			symlinkT(t, elsewhere, path)
		}},
		{"world-writable", false, func(t *testing.T, path string) { writeFileT(t, path, valid, 0o666) }},
		{"group-writable", false, func(t *testing.T, path string) { writeFileT(t, path, valid, 0o620) }},
		{"a directory", false, func(t *testing.T, path string) { mkdirT(t, path, 0o700) }},
		{"owned by someone else", true, func(t *testing.T, path string) {
			writeFileT(t, path, valid, 0o600)
			if err := os.Chown(path, 1234, 1234); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.root {
				requireRoot(t)
			}
			th := newTestHost(t)
			c.setup(t, th.manifest.path)
			if _, err := th.manifest.read(); !errors.Is(err, ErrManifestUnreadable) {
				t.Errorf("read = %v, want ErrManifestUnreadable", err)
			}
		})
	}
	th := newTestHost(t)
	writeFileT(t, th.manifest.path, valid, 0o600)
	if _, err := th.manifest.read(); err != nil {
		t.Errorf("a valid manifest is unreadable: %v", err)
	}
}

func TestManifestWritesBoundTombstones(t *testing.T) {
	th := newTestHost(t)
	m := newManifest()
	for i := 0; i < maxTombstones+3; i++ {
		m.Entries[docID(i)] = &ManifestEntry{Method: MethodFile, State: EntryDeleted, Generation: 1, UpdatedAt: th.clock.Add(-time.Duration(i) * time.Minute).Format(manifestTimestamp)}
	}
	m.Entries[docID(50000)] = &ManifestEntry{Method: MethodFile, State: EntryDeleted, Generation: 1, UpdatedAt: th.clock.Add(-40 * 24 * time.Hour).Format(manifestTimestamp)}
	m.Entries[docID(60000)] = &ManifestEntry{Method: MethodFile, State: EntryApplied, Generation: 1, ValueVersion: 1, Path: hsdFilePath, UpdatedAt: th.clock.Add(-400 * 24 * time.Hour).Format(manifestTimestamp)}
	data, err := marshalManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	writeFileT(t, th.manifest.path, string(data), 0o600)

	if err := th.manifest.update(func(*Manifest) error { return nil }); err != nil {
		t.Fatal(err)
	}
	got, err := th.manifest.read()
	if err != nil {
		t.Fatal(err)
	}
	tombs := 0
	for _, e := range got.Entries {
		if e.State == EntryDeleted {
			tombs++
		}
	}
	if tombs != maxTombstones {
		t.Errorf("%d tombstones after a write, want %d", tombs, maxTombstones)
	}
	if _, ok := got.Entries[docID(50000)]; ok {
		t.Error("a 40-day-old tombstone survived a write")
	}
	if _, ok := got.Entries[docID(60000)]; !ok {
		t.Error("an applied entry was dropped")
	}
}
