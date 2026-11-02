package fleetsig

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAcceptedCommandIsPersistedBeforeItRuns(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	r := e.mustAccept(spec{kind: KindExec, jti: "00000000000000000000000000000001", cid: "c-1"})
	if r.Cmd == nil || r.Cmd.Kind != KindExec || r.Cmd.CID != "c-1" {
		t.Fatalf("unexpected command %+v", r.Cmd)
	}
	// The decision is on disk by the time Process returned, so a crash right after
	// cannot replay the command: a new verifier over the same store refuses it.
	e.restart()
	e.mustReject(spec{kind: KindExec, jti: "00000000000000000000000000000001", cid: "c-1"}, Replay)
	// The same command id under a fresh jti is refused as well: one-shot.
	e.mustReject(spec{kind: KindExec, jti: "00000000000000000000000000000002", cid: "c-1"}, Replay)
}

func TestLatchIsCreatedWhenTheFirstSignedCommandIsAccepted(t *testing.T) {
	e := newTestEnv(t, ModeAuto)
	if e.v.Latched() || e.v.Enforce() {
		t.Fatal("a fresh auto agent must not be latched")
	}
	if e.v.Gate("exec") != GateLegacy {
		t.Fatal("auto, unlatched: the unsigned frame is still handled")
	}
	e.mustAccept(spec{kind: KindCaps})
	if !e.v.Latched() || !e.v.Enforce() {
		t.Fatal("the first accepted envelope must latch")
	}
	if ok, _ := e.store.LockExists(); !ok {
		t.Fatal("the lock was not created")
	}
	if e.v.Gate("exec") != GateRefuse || e.v.Gate("capabilities_update") != GateRefuse {
		t.Fatal("after the latch unsigned privileged frames are refused")
	}
	if e.v.Gate("secret_material_refused") != GateLegacy {
		t.Fatal("secret_material_refused stays unsigned, even latched")
	}
	if e.v.Gate("totally_new") != GateIgnore {
		t.Fatal("unknown types are only ignored")
	}
	// The latch survives a restart and no message ever opens it again.
	e.restart()
	if !e.v.Enforce() || e.v.Gate("revoke") != GateRefuse {
		t.Fatal("the latch must survive a restart")
	}
}

func TestLatchFailureMeansTheCommandDoesNotRun(t *testing.T) {
	e := newTestEnv(t, ModeAuto)
	e.store.LockErr = errors.New("read-only file system")
	e.mustReject(spec{kind: KindExec}, StateUnavailable)
	if e.v.Latched() {
		t.Fatal("a failed lock creation must not report a latch")
	}
}

func TestTrustUpdateNeverLatches(t *testing.T) {
	e := newTestEnv(t, ModeAuto)
	// A trust_update that revokes nothing and adds nothing but a new epoch.
	f := e.auth.trustFrame(t, 1, nil, nil, e.auth.root)
	if r := e.v.Process(f); !r.Accepted || !r.Trust {
		t.Fatalf("trust_update refused: %v", r)
	}
	if e.v.Latched() {
		t.Fatal("trust_update must not start the latch (a global update would silence every unlatched agent)")
	}
}

func TestDegradedModeRunsOnlyProtectiveAndIdempotentKinds(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.store.SaveErr = errors.New("no space left on device")

	e.mustReject(spec{kind: KindExec}, StateUnavailable)
	e.mustReject(spec{kind: KindPatches}, StateUnavailable)
	e.mustReject(spec{kind: KindUpdate}, StateUnavailable)
	e.mustReject(spec{kind: KindSecretDelivery}, StateUnavailable)
	e.mustReject(spec{kind: KindCaps}, StateUnavailable)
	e.mustReject(spec{kind: KindRunbook}, StateUnavailable) // restart_service is not idempotent

	e.mustAccept(spec{kind: KindQuarantine})
	e.mustAccept(spec{kind: KindQuarantineRelease, iat: tT0 + 5})
	e.mustAccept(spec{kind: KindRunbook, args: `{"actions":[{"type":"clear_disk_space","params":{}}],"dry_run":false}`})
	e.mustAccept(spec{kind: KindRevoke})

	if !e.v.Degraded() {
		t.Fatal("the verifier must report that it is degraded")
	}
	if e.v.Latched() {
		t.Fatal("no latch may be created while the state cannot be written")
	}
	if !e.v.Status("v1").StateDegraded {
		t.Fatal("command_status must say so")
	}
	// The disk recovers: the next accepted envelope persists and clears the flag.
	e.store.SaveErr = nil
	e.mustAccept(spec{kind: KindExec})
	if e.v.Degraded() {
		t.Fatal("a successful write clears the degraded flag")
	}
}

func TestRevokeNeedsNoCommit(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.store.SaveErr = errors.New("disk full")
	e.store.LockErr = errors.New("disk full")
	r := e.mustAccept(spec{kind: KindRevoke})
	if r.Cmd.Kind != KindRevoke {
		t.Fatal("revoke must be accepted without a state write")
	}
	if e.store.Saves != 0 {
		t.Fatal("revoke must not write the state")
	}
}

func TestOnlyOneOfManyConcurrentCopiesIsAccepted(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	frame := e.auth.frame(t, spec{kind: KindExec, cid: "race"})
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e.v.Process(frame).Accepted {
				mu.Lock()
				accepted++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if accepted != 1 {
		t.Fatalf("%d copies of one envelope were accepted, want exactly 1", accepted)
	}
}

func TestKindGateRefusesWorkDuringADrainButNeverProtection(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.opts.KindGate = func(kind string) Reason { return AgentUpdating }
	e.restart()
	for _, k := range []string{KindExec, KindRunbook, KindPatches, KindSecretDelivery, KindSecretMaterial, KindUpdate} {
		e.mustReject(spec{kind: k}, AgentUpdating)
	}
	e.mustAccept(spec{kind: KindQuarantine})
	e.mustAccept(spec{kind: KindQuarantineRelease, iat: tT0 + 3})
	e.mustAccept(spec{kind: KindCaps})
	e.mustAccept(spec{kind: KindRevoke})
}

func TestRefusedGateLeavesNoTrace(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	drain := true
	e.opts.KindGate = func(kind string) Reason {
		if drain {
			return AgentUpdating
		}
		return ""
	}
	e.restart()
	s := spec{kind: KindExec, jti: "00000000000000000000000000000009", cid: "after-drain"}
	e.mustReject(s, AgentUpdating)
	drain = false
	e.mustAccept(s) // the refusal wrote nothing, so the same envelope can still be accepted
}

func TestMinVersionIsRaisedWhenARunningBuildVerifiesAnEnvelope(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	cmp := func(a, b string) (int, bool) {
		parse := func(s string) (int, bool) {
			s = strings.TrimPrefix(s, "v")
			if len(s) != 5 || s[1] != '.' || s[3] != '.' {
				return 0, false
			}
			return int(s[0]-'0')*100 + int(s[2]-'0')*10 + int(s[4]-'0'), true
		}
		x, ok1 := parse(a)
		y, ok2 := parse(b)
		if !ok1 || !ok2 {
			return 0, false
		}
		return x - y, true
	}
	e.opts.RunningVersion, e.opts.VersionCmp = "v1.4.0", cmp
	e.restart()
	if e.v.MinVersion() != "" {
		t.Fatal("no floor before the build proved itself")
	}
	e.mustAccept(spec{kind: KindCaps})
	if got := e.v.MinVersion(); got != "v1.4.0" {
		t.Fatalf("min_version = %q after the first verified envelope", got)
	}
	// A rollback to an older build never lowers it.
	e.opts.RunningVersion = "v1.3.0"
	e.restart()
	e.mustAccept(spec{kind: KindExec})
	if got := e.v.MinVersion(); got != "v1.4.0" {
		t.Fatalf("min_version dropped to %q", got)
	}
	// A dev build ("0.1.0-dev" is not a release version) never sets a floor.
	e2 := newTestEnv(t, ModeRequired)
	e2.opts.RunningVersion, e2.opts.VersionCmp = "0.1.0-dev", cmp
	e2.restart()
	e2.mustAccept(spec{kind: KindCaps})
	if e2.v.MinVersion() != "" {
		t.Fatal("a non-release build must not set min_version")
	}
}

func TestStateOfAnotherAgentIdentityIsClearedAndFenced(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.mustAccept(spec{kind: KindCaps})
	e.mustAccept(spec{kind: KindExec, cid: "old-1"})
	if len(e.v.st.Seen) == 0 {
		t.Fatal("setup: nothing seen")
	}
	// Re-enrolled as a different agent over the same state file.
	e.opts.AgentID = "ffffffffffffffffffffffffffffff00"
	e.restart()
	if len(e.v.st.Seen) != 0 || e.v.st.OID != "" || e.v.st.Caps != nil {
		t.Fatal("per-agent state must be cleared when the agent id changes")
	}
	if e.v.st.Fence <= tT0 {
		t.Fatal("a fence must protect against envelopes issued before the identity change")
	}
	if !e.v.Status("v1").StateReset {
		t.Fatal("the reset must be visible in command_status")
	}
	// Trust (revocations) is not per agent and is kept.
}

func TestMissingStateNextToALatchIsTreatedAsLoss(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.mustAccept(spec{kind: KindCaps})
	e.store.state = nil // the state file vanished, the latch did not
	e.store.LoadInfo = LoadInfo{Existed: false}
	e.restart()
	if e.v.st.Fence == 0 {
		t.Fatal("a lost state next to a latch must fence")
	}
	e.mustReject(spec{kind: KindExec, iat: tT0 - 100}, BeforeReset)
}

func TestUnreadableStateRunsFailClosed(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	broken := &brokenStore{}
	e.opts.Store = broken
	e.restart()
	if !e.v.Degraded() {
		t.Fatal("a store that cannot load must leave the verifier degraded")
	}
	// The lost state fenced everything issued before now+300.
	e.mustReject(spec{kind: KindExec, iat: tT0}, BeforeReset)
	e.mustReject(spec{kind: KindExec, iat: tT0 + 310}, StateUnavailable)
	e.mustAccept(spec{kind: KindQuarantine, iat: tT0 + 310})
}

type brokenStore struct{ MemStore }

func (b *brokenStore) Load() (*State, LoadInfo, error) { return nil, LoadInfo{}, errors.New("EIO") }
func (b *brokenStore) Save(*State) error               { return errors.New("EIO") }

func TestLockStatErrorMeansLocked(t *testing.T) {
	e := newTestEnv(t, ModeAuto)
	e.opts.Store = &lockErrStore{}
	e.restart()
	if !e.v.Enforce() || e.v.Gate("exec") != GateRefuse {
		t.Fatal("an unreadable latch must read as set, never as clear")
	}
}

type lockErrStore struct{ MemStore }

func (l *lockErrStore) LockExists() (bool, error) { return false, errors.New("EACCES") }

func TestAutoModeEndsAtTheCompiledInSunset(t *testing.T) {
	e := newTestEnv(t, ModeAuto)
	e.opts.AutoSunsetUnix = tT0 + 1000
	e.restart()
	e.now.Store(tT0 + 999)
	if e.v.Gate("exec") != GateLegacy {
		t.Fatal("before the sunset auto still accepts unsigned frames")
	}
	e.now.Store(tT0 + 1000)
	if e.v.Gate("exec") != GateRefuse {
		t.Fatal("from the sunset on, auto behaves like required even without a latch")
	}
}

func TestUnknownModeBehavesAsRequired(t *testing.T) {
	e := newTestEnv(t, "off")
	if e.v.ModeRecognised() || e.v.Mode() != ModeRequired || !e.v.Enforce() {
		t.Fatal("an unrecognised value must fail closed")
	}
	if len(e.logs) == 0 || !strings.Contains(e.logs[0], "ERROR") {
		t.Fatalf("an unrecognised value must be logged as an error: %v", e.logs)
	}
	e2 := newTestEnv(t, "")
	if e2.v.Mode() != ModeAuto || e2.v.Enforce() {
		t.Fatal("an empty value is auto (an agent upgraded from a build without signing)")
	}
}

func TestRetainedCapabilitiesAfterTheLeaseExpires(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.mustAccept(spec{kind: KindCaps})
	e.now.Store(tT0 + 86400 + skewPast)
	if !contains(e.v.EffectiveCaps(), "exec") {
		t.Fatal("exec is still granted at the edge of the lease")
	}
	e.now.Store(tT0 + 86400 + skewPast + 1)
	got := e.v.EffectiveCaps()
	for _, dangerous := range []string{"exec", "runbook:execute", "agent:update"} {
		if contains(got, dangerous) {
			t.Fatalf("%s must lapse with the lease: %v", dangerous, got)
		}
	}
	if !contains(got, "monitor") || !contains(got, "quarantine:isolate") {
		t.Fatalf("read-only and protective capabilities must stay: %v", got)
	}
	if e.v.Status("v1").Resync == false {
		t.Fatal("an expired lease must make the agent ask for a resync")
	}
}

func TestStatusReportsWhatTheBackendNeeds(t *testing.T) {
	e := newTestEnv(t, ModeAuto)
	e.mustReject(spec{kind: KindExec, aid: "ffffffffffffffffffffffffffffffff"}, WrongAgent)
	st := e.v.Status("v1.2.3")
	if st.Type != "command_status" || st.Proto != ProtoVersion || st.AgentVersion != "v1.2.3" || st.Mode != ModeAuto {
		t.Fatalf("bad status header %+v", st)
	}
	if st.Rej[WrongAgent] != 1 || len(st.LastRej) != 1 || st.LastRej[0].Reason != WrongAgent {
		t.Fatalf("rejection not reported: %+v", st)
	}
	if len(st.Kids) != 1 || st.Kids[0] != e.auth.cmdKID[:16] {
		t.Fatalf("kids = %v", st.Kids)
	}
	e.mustAccept(spec{kind: KindCaps})
	st = e.v.Status("v1.2.3")
	if !st.Ratchet || st.CapsVer == 0 || st.CapsExp == 0 {
		t.Fatalf("a latched agent with caps must report them: %+v", st)
	}
}

func TestSeenSetFloodCannotLockOutQuarantine(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	for i := 0; i < maxSeen-seenReserve; i++ {
		e.v.st.Seen[strings.Repeat("0", 24)+string(rune('a'+i%26))+strings.Repeat("0", 7)+itoa(i)] = tT0 + 5000
	}
	e.mustReject(spec{kind: KindExec}, ReplayStoreFull)
	e.mustAccept(spec{kind: KindQuarantine})
	e.mustAccept(spec{kind: KindRevoke})
}

func itoa(i int) string {
	const d = "0123456789"
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{d[i%10]}, b...)
		i /= 10
	}
	return string(b)
}

func TestPanicInTheVerifierIsARefusal(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.v.keys = nil // forces a nil dereference inside the verification
	r := e.v.Process(e.auth.frame(t, spec{kind: KindExec}))
	if r.Accepted || r.Reason != BadFrame {
		t.Fatalf("a panic must never be an acceptance: %v", r)
	}
}

func TestLogLinesNeverCarryRawEnvelopeText(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.mustReject(spec{kind: KindExec, aid: "ffffffffffffffffffffffffffffffff"}, WrongAgent)
	for _, l := range e.logs {
		if strings.Contains(l, "ffffffffffffffffffffffffffffffff") {
			t.Fatalf("an envelope field leaked into a log line: %s", l)
		}
	}
}

func TestSelfTest(t *testing.T) {
	res, err := SelfTest(t.TempDir())
	if err != nil {
		t.Fatalf("selftest failed on a healthy build: %v", err)
	}
	if len(res.Checks) < 4 {
		t.Fatalf("checks: %v", res.Checks)
	}
	if _, err := SelfTest("/nonexistent-dir-for-selftest"); err == nil {
		t.Fatal("an unwritable state directory must fail the selftest")
	}
}

func TestInspectIsReadOnly(t *testing.T) {
	dir := t.TempDir()
	in := Inspect(dir, "", time.Unix(tT0, 0))
	if in.State != nil || in.StateError != nil || in.Latched || in.Enforce {
		t.Fatalf("empty dir: %+v", in)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("Inspect created files: %v", entries)
	}
	// With a latch the agent enforces and an unreadable state means "monitor" only.
	if err := os.WriteFile(filepath.Join(dir, LockFileName), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	in = Inspect(dir, "auto", time.Unix(tT0, 0))
	if !in.Latched || !in.Enforce || len(in.EffectiveCaps) != 1 || in.EffectiveCaps[0] != "monitor" {
		t.Fatalf("latched: %+v", in)
	}
	// A real state: the verified lease is what the CLI sees.
	dir = t.TempDir()
	e := newTestEnv(t, ModeRequired)
	fs := NewFileStore(dir)
	e.opts.Store = fs
	e.restart()
	e.mustAccept(spec{kind: KindCaps})
	_ = fs.Close()
	in = Inspect(dir, "required", time.Unix(tT0+10, 0))
	if in.State == nil || !contains(in.EffectiveCaps, "exec") {
		t.Fatalf("effective caps from the state: %+v", in)
	}
}
