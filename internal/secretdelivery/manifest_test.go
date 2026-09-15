package secretdelivery

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

// docID is a valid document id for test entry i.
func docID(i int) string { return fmt.Sprintf("%032d", i) }

// contractManifestExample is the §5.11 example with concrete ids and times.
const contractManifestExample = `{"version":1,"entries":{
  "iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii":{"method":"file","state":"applied","generation":7,"value_version":3,
     "path":"/run/sencai-secrets/app/db-password","dev":2049,"ino":1234,"ctime_ns":1789000000123456789,
     "updated_at":"2026-09-14T12:00:00Z"},
  "jjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjj":{"method":"env_var","state":"applied","generation":2,"value_version":1,
     "unit":"app.service","name":"DB_PASSWORD","restart":"none",
     "env_file_ino":555,"dropin_ino":556,"updated_at":"2026-09-14T12:00:00Z"},
  "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk":{"method":"file","state":"deleted","generation":9,"updated_at":"2026-09-14T12:00:00Z"}}}`

func TestManifestParsesTheContractExampleAndRoundTrips(t *testing.T) {
	m, err := parseManifest([]byte(contractManifestExample))
	if err != nil {
		t.Fatalf("parseManifest: %v", err)
	}
	want := map[string]*ManifestEntry{
		"iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii": {Method: MethodFile, State: EntryApplied, Generation: 7, ValueVersion: 3, Path: "/run/sencai-secrets/app/db-password", Dev: 2049, Ino: 1234, CtimeNs: 1789000000123456789, UpdatedAt: "2026-09-14T12:00:00Z"},
		"jjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjj": {Method: MethodEnvVar, State: EntryApplied, Generation: 2, ValueVersion: 1, Unit: "app.service", Name: "DB_PASSWORD", Restart: "none", EnvFileIno: 555, DropinIno: 556, UpdatedAt: "2026-09-14T12:00:00Z"},
		"kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk": {Method: MethodFile, State: EntryDeleted, Generation: 9, UpdatedAt: "2026-09-14T12:00:00Z"},
	}
	if !reflect.DeepEqual(m.Entries, want) {
		t.Fatalf("entries = %+v", m.Entries)
	}
	b1, err := marshalManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	m2, err := parseManifest(b1)
	if err != nil {
		t.Fatalf("re-parse: %v", err)
	}
	b2, _ := marshalManifest(m2)
	if !reflect.DeepEqual(m, m2) || string(b1) != string(b2) {
		t.Errorf("round trip changed the manifest:\n%s\n%s", b1, b2)
	}
	if empty, err := parseManifest([]byte(`{"version":1}`)); err != nil || len(empty.Entries) != 0 {
		t.Errorf("a manifest without entries: %v %+v", err, empty)
	}
}

// TestManifestEntryFieldSet pins the on-disk field set and proves no field can
// hold a value, its length or a hash of it.
func TestManifestEntryFieldSet(t *testing.T) {
	want := []string{"method", "state", "generation", "value_version,omitempty", "path,omitempty", "dev,omitempty", "ino,omitempty",
		"ctime_ns,omitempty", "unit,omitempty", "name,omitempty", "restart,omitempty", "env_file_ino,omitempty", "dropin_ino,omitempty", "updated_at"}
	typ := reflect.TypeOf(ManifestEntry{})
	var got []string
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		got = append(got, f.Tag.Get("json"))
		lower := strings.ToLower(f.Name)
		for _, bad := range []string{"len", "size", "hash", "sha", "digest", "secret", "content", "data"} {
			if strings.Contains(lower, bad) {
				t.Errorf("manifest field %s could carry value-derived data", f.Name)
			}
		}
		if strings.Contains(lower, "value") && f.Name != "ValueVersion" {
			t.Errorf("manifest field %s mentions a value", f.Name)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("fields %v, want %v", got, want)
	}
}

func TestParseManifestRefuses(t *testing.T) {
	const ts = `"updated_at":"2026-09-14T12:00:00Z"`
	base := func(entry string) string {
		return `{"version":1,"entries":{"iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii":` + entry + `}}`
	}
	good := `{"method":"file","state":"applied","generation":1,"value_version":1,"path":"/run/sencai-secrets/a","dev":1,"ino":2,"ctime_ns":3,` + ts + `}`
	if _, err := parseManifest([]byte(base(good))); err != nil {
		t.Fatalf("the fixture entry is refused: %v", err)
	}
	r := func(old, repl string) string { return base(strings.Replace(good, old, repl, 1)) }
	cases := map[string]string{
		"not JSON":                        `{not json`,
		"trailing data":                   base(good) + `{}`,
		"version 2":                       strings.Replace(base(good), `"version":1`, `"version":2`, 1),
		"unknown top-level field":         `{"version":1,"entries":{},"extra":1}`,
		"unknown entry field":             r(`"dev":1`, `"size":12,"dev":1`),
		"id that is not a document id":    strings.Replace(base(good), "iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii", "not-an-id", 1),
		"null entry":                      base(`null`),
		"generation 0":                    r(`"generation":1`, `"generation":0`),
		"unparseable timestamp":           r(ts, `"updated_at":"yesterday"`),
		"unknown method":                  r(`"method":"file"`, `"method":"k8s_secret"`),
		"unknown state":                   r(`"state":"applied"`, `"state":"pending"`),
		"applied without a value version": r(`"value_version":1,`, ``),
		"invalid path":                    r(`"/run/sencai-secrets/a"`, `"relative"`),
		"file entry with a unit":          r(`"dev":1`, `"unit":"app.service","dev":1`),
		"tombstone with a path":           base(`{"method":"file","state":"deleted","generation":1,"path":"/run/sencai-secrets/a",` + ts + `}`),
		"env entry with an invalid unit":  base(`{"method":"env_var","state":"applied","generation":1,"value_version":1,"unit":"app","name":"A","restart":"none",` + ts + `}`),
		"env entry with a path":           base(`{"method":"env_var","state":"applied","generation":1,"value_version":1,"unit":"app.service","name":"A","restart":"none","path":"/run/x",` + ts + `}`),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parseManifest([]byte(raw)); !errors.Is(err, ErrManifestUnreadable) {
				t.Errorf("parseManifest = %v, want ErrManifestUnreadable", err)
			}
		})
	}
}

func TestDecideApplyTable(t *testing.T) {
	const path = "/run/sencai-secrets/app/db-password"
	file := func(state string, gen, vv uint32, p string) *ManifestEntry {
		return &ManifestEntry{Method: MethodFile, State: state, Generation: gen, ValueVersion: vv, Path: p}
	}
	payload := HostApplyPayload{V: 1, SecretInjectionID: docID(1), Method: MethodFile, Path: path, Mode: "0600", Owner: "root", Group: "root", ValueVersion: 3, Generation: 7}
	envPayload := HostApplyPayload{V: 1, SecretInjectionID: docID(1), Method: MethodEnvVar, Unit: "app.service", Name: "A", Restart: "none", ValueVersion: 3, Generation: 7}
	cases := []struct {
		name  string
		entry *ManifestEntry
		p     HostApplyPayload
		want  applyDecision
	}{
		{"nothing recorded", nil, payload, applyProceed},
		{"applied with a higher generation", file(EntryApplied, 9, 3, path), payload, applySuperseded},
		{"tombstone with a higher generation", &ManifestEntry{Method: MethodFile, State: EntryDeleted, Generation: 9}, payload, applySuperseded},
		{"tombstone with a lower generation", &ManifestEntry{Method: MethodFile, State: EntryDeleted, Generation: 5}, payload, applyProceed},
		{"tombstone with the same generation", &ManifestEntry{Method: MethodFile, State: EntryDeleted, Generation: 7}, payload, applyProceed},
		{"applied, lower generation, same value version", file(EntryApplied, 5, 3, path), payload, applyMaybeCurrent},
		{"applied, same generation, same value version", file(EntryApplied, 7, 3, path), payload, applyMaybeCurrent},
		{"applied, other value version", file(EntryApplied, 5, 2, path), payload, applyProceed},
		{"incomplete, same value version", file(entryIncomplete, 5, 3, path), payload, applyProceed},
		{"applied for another path", file(EntryApplied, 5, 3, "/run/sencai-secrets/other"), payload, applyTargetMismatch},
		{"applied for another variable of the unit", &ManifestEntry{Method: MethodEnvVar, State: EntryApplied, Generation: 5, ValueVersion: 3, Unit: "app.service", Name: "B", Restart: "none"}, envPayload, applyTargetMismatch},
		{"applied env entry, same target", &ManifestEntry{Method: MethodEnvVar, State: EntryApplied, Generation: 5, ValueVersion: 3, Unit: "app.service", Name: "A", Restart: "none"}, envPayload, applyMaybeCurrent},
		// Only a delivery that fetched material may set the recorded restart
		// policy, because a removal restarts by it.
		{"applied env entry, other restart policy", &ManifestEntry{Method: MethodEnvVar, State: EntryApplied, Generation: 5, ValueVersion: 3, Unit: "app.service", Name: "A", Restart: "try-restart"}, envPayload, applyProceed},
		// A generation jump beyond maxGenerationStep is not taken at its word:
		// the apply fetches material, which the platform releases only for its
		// current command.
		{"applied, same value version, exactly maxGenerationStep ahead", file(EntryApplied, 7, 3, path), withGeneration(payload, 7+maxGenerationStep), applyMaybeCurrent},
		{"applied, same value version, more than maxGenerationStep ahead", file(EntryApplied, 7, 3, path), withGeneration(payload, 7+maxGenerationStep+1), applyProceed},
		{"applied, same value version, far ahead at the largest generation", file(EntryApplied, 1, 3, path), withGeneration(payload, math.MaxUint32), applyProceed},
	}
	for _, c := range cases {
		if got := decideApply(c.entry, c.p); got != c.want {
			t.Errorf("%s: decideApply = %d, want %d", c.name, got, c.want)
		}
	}
}

func TestDecideDeleteTable(t *testing.T) {
	const path = "/run/sencai-secrets/app/db-password"
	payload := HostDeletePayload{V: 1, SecretInjectionID: docID(1), Method: MethodFile, Path: path, Generation: 7}
	applied := func(gen uint32) *ManifestEntry {
		return &ManifestEntry{Method: MethodFile, State: EntryApplied, Generation: gen, ValueVersion: 1, Path: path}
	}
	cases := []struct {
		name  string
		entry *ManifestEntry
		gen   uint32 // 0: the payload's 7
		want  deleteDecision
	}{
		{"nothing recorded", nil, 0, deleteAlreadyAbsent},
		{"nothing recorded, far ahead", nil, math.MaxUint32, deleteAlreadyAbsent},
		{"applied with a higher generation", applied(8), 0, deleteSuperseded},
		{"tombstone with the same generation", &ManifestEntry{Method: MethodFile, State: EntryDeleted, Generation: 7}, 0, deleteAlreadyAbsent},
		{"tombstone with a lower generation", &ManifestEntry{Method: MethodFile, State: EntryDeleted, Generation: 3}, 0, deleteAlreadyAbsent},
		{"tombstone far behind", &ManifestEntry{Method: MethodFile, State: EntryDeleted, Generation: 3}, math.MaxUint32, deleteAlreadyAbsent},
		{"applied for this target", applied(7), 0, deleteProceed},
		{"incomplete for this target", &ManifestEntry{Method: MethodFile, State: entryIncomplete, Generation: 2, ValueVersion: 1, Path: path}, 0, deleteProceed},
		{"applied for another target", &ManifestEntry{Method: MethodFile, State: EntryApplied, Generation: 2, ValueVersion: 1, Path: "/run/sencai-secrets/x"}, 0, deleteTargetMismatch},
		{"applied for another target, far ahead", &ManifestEntry{Method: MethodFile, State: EntryApplied, Generation: 2, ValueVersion: 1, Path: "/run/sencai-secrets/x"}, math.MaxUint32, deleteTargetMismatch},
		{"applied, exactly maxGenerationStep ahead", applied(1), 1 + maxGenerationStep, deleteProceed},
		{"applied, more than maxGenerationStep ahead", applied(1), 1 + maxGenerationStep + 1, deleteGenerationTooFar},
		{"applied, far ahead at the largest generation", applied(1), math.MaxUint32, deleteGenerationTooFar},
		{"incomplete, more than maxGenerationStep ahead", &ManifestEntry{Method: MethodFile, State: entryIncomplete, Generation: 2, ValueVersion: 1, Path: path}, 2 + maxGenerationStep + 1, deleteGenerationTooFar},
	}
	for _, c := range cases {
		p := payload
		if c.gen != 0 {
			p.Generation = c.gen
		}
		if got := decideDelete(c.entry, p); got != c.want {
			t.Errorf("%s: decideDelete = %d, want %d", c.name, got, c.want)
		}
	}
}

func withGeneration(p HostApplyPayload, gen uint32) HostApplyPayload {
	p.Generation = gen
	return p
}

func TestPruneTombstones(t *testing.T) {
	now := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	at := func(age time.Duration) string { return now.Add(-age).Format(manifestTimestamp) }
	day := 24 * time.Hour

	m := newManifest()
	m.Entries[docID(1)] = &ManifestEntry{Method: MethodFile, State: EntryDeleted, Generation: 1, UpdatedAt: at(31 * day)}
	m.Entries[docID(2)] = &ManifestEntry{Method: MethodFile, State: EntryDeleted, Generation: 1, UpdatedAt: at(29 * day)}
	m.Entries[docID(3)] = &ManifestEntry{Method: MethodFile, State: EntryApplied, Generation: 1, ValueVersion: 1, Path: "/run/sencai-secrets/a", UpdatedAt: at(365 * day)}
	m.pruneTombstones(now)
	if _, ok := m.Entries[docID(1)]; ok {
		t.Error("a 31-day-old tombstone was kept")
	}
	if _, ok := m.Entries[docID(2)]; !ok {
		t.Error("a 29-day-old tombstone was dropped")
	}
	if _, ok := m.Entries[docID(3)]; !ok {
		t.Error("an applied entry was dropped")
	}

	big := newManifest()
	for i := 0; i < maxTombstones+5; i++ {
		big.Entries[docID(i)] = &ManifestEntry{Method: MethodFile, State: EntryDeleted, Generation: 1, UpdatedAt: at(time.Duration(i) * time.Minute)}
	}
	big.Entries[docID(99999)] = &ManifestEntry{Method: MethodEnvVar, State: EntryApplied, Generation: 1, ValueVersion: 1, Unit: "app.service", Name: "A", Restart: "none", UpdatedAt: at(40 * day)}
	big.pruneTombstones(now)
	if len(big.Entries) != maxTombstones+1 {
		t.Fatalf("%d entries after pruning, want %d tombstones + 1 applied", len(big.Entries), maxTombstones)
	}
	for i := maxTombstones; i < maxTombstones+5; i++ {
		if _, ok := big.Entries[docID(i)]; ok {
			t.Errorf("tombstone %d (one of the five oldest) was kept", i)
		}
	}
}

func TestTombstoneNeverLowersAGeneration(t *testing.T) {
	now := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	m := newManifest()
	m.Entries[docID(1)] = &ManifestEntry{Method: MethodFile, State: EntryApplied, Generation: 9, ValueVersion: 1, Path: "/run/sencai-secrets/a"}
	m.tombstone(docID(1), MethodFile, 4, now)
	if e := m.Entries[docID(1)]; e.State != EntryDeleted || e.Generation != 9 || e.Path != "" {
		t.Errorf("tombstone = %+v", e)
	}
}

// TestTombstoneIsAtMostOneAboveTheRecordedGeneration: a removal nobody
// confirmed must not leave a tombstone that turns the platform's next
// deliveries of the injection into superseded_noop.
func TestTombstoneIsAtMostOneAboveTheRecordedGeneration(t *testing.T) {
	now := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		recorded uint32
		removal  uint32
		want     uint32
	}{
		{"the next generation", 7, 8, 8},
		{"a few commands this host never recorded", 7, 12, 8},
		{"the largest generation", 7, math.MaxUint32, 8},
		{"a lower generation keeps the recorded one", 7, 3, 7},
		{"recorded at the largest generation", math.MaxUint32, math.MaxUint32, math.MaxUint32},
	}
	for _, c := range cases {
		m := newManifest()
		m.Entries[docID(1)] = &ManifestEntry{Method: MethodFile, State: EntryApplied, Generation: c.recorded, ValueVersion: 1, Path: "/run/sencai-secrets/a"}
		m.tombstone(docID(1), MethodFile, c.removal, now)
		if e := m.Entries[docID(1)]; e.State != EntryDeleted || e.Generation != c.want {
			t.Errorf("%s: tombstone = %+v, want generation %d", c.name, e, c.want)
		}
	}

	m := newManifest()
	m.tombstone(docID(2), MethodFile, math.MaxUint32, now)
	if e, ok := m.Entries[docID(2)]; ok {
		t.Errorf("a removal of an injection this host never recorded left an entry: %+v", e)
	}
}
