package secretdelivery

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

const envHeaderApp = "# Managed by sencai-agent for app.service. Do not edit; changes are overwritten.\n"

func (th *testHost) envFile(unit string) string { return th.p(envFilePath(unit)) }
func (th *testHost) dropIn(unit string) string  { return th.p(dropInPath(unit)) }

func wantVerbs(t *testing.T, th *testHost, want ...string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	if got := th.sys.verbs(); !slices.Equal(got, want) {
		t.Errorf("systemctl calls = %q, want %q", got, want)
	}
}

func TestEnvApplyWritesTheExactFiles(t *testing.T) {
	th := newTestHost(t)
	out := th.deliver(t, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 3, 7), "pa\"ss$w\\or`d")
	wantCode(t, out, CodeAppliedCreated)
	if out.Message != "applied_created: set DB_PASSWORD for app.service; takes effect the next time app.service starts" {
		t.Errorf("message %q", out.Message)
	}
	if got, want := readFileT(t, th.envFile(hsdUnit)), envHeaderApp+"DB_PASSWORD=\"pa\\\"ss\\$w\\\\or\\`d\"\n"; got != want {
		t.Errorf("env file =\n%q\nwant\n%q", got, want)
	}
	if got, want := readFileT(t, th.dropIn(hsdUnit)), "# Managed by sencai-agent. Removed when the last Sencai-delivered variable for this unit is revoked.\n[Service]\nEnvironmentFile=/run/sencai-agent/env/app.service.env\n"; got != want {
		t.Errorf("drop-in =\n%q\nwant\n%q", got, want)
	}
	uid := uint32(os.Getuid())
	for _, c := range []struct {
		path string
		mode uint32
	}{
		{th.envFile(hsdUnit), 0o600},
		{th.p("/run/sencai-agent"), 0o700},
		{th.p(EnvDir), 0o700},
		{th.dropIn(hsdUnit), 0o644},
		{th.p("/run/systemd/system/app.service.d"), 0o755},
	} {
		if st := lstatT(t, c.path); st.Mode&0o7777 != c.mode || st.Uid != uid {
			t.Errorf("%s: mode %o uid %d, want %o owned by %d", c.path, st.Mode&0o7777, st.Uid, c.mode, uid)
		}
	}
	wantVerbs(t, th, "daemon-reload")
	e := th.entry(t, hsdInjA)
	if e == nil || e.State != EntryApplied || e.Unit != hsdUnit || e.Name != "DB_PASSWORD" || e.Restart != RestartNone ||
		e.EnvFileIno != lstatT(t, th.envFile(hsdUnit)).Ino || e.DropinIno != lstatT(t, th.dropIn(hsdUnit)).Ino {
		t.Errorf("manifest entry = %+v", e)
	}
	if targets, _ := th.ReportTargets(); len(targets) != 1 || targets[0].State != TargetPresent {
		t.Errorf("targets = %v", targets)
	}
	noTempFiles(t, th.p(EnvDir))
}

func TestEnvApplyTryRestart(t *testing.T) {
	th := newTestHost(t)
	out := th.deliver(t, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartTryRestart, 1, 1), "restart-value-one")
	wantCode(t, out, CodeAppliedCreated)
	if out.Message != "applied_created: set DB_PASSWORD for app.service; app.service restarted if it was running" {
		t.Errorf("message %q", out.Message)
	}
	wantVerbs(t, th, "daemon-reload", "try-restart app.service")

	th.sys.reset()
	th.sys.fail["try-restart"] = errors.New("exit status 1")
	out = th.deliver(t, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartTryRestart, 2, 2), "restart-value-two")
	wantCode(t, out, CodeAppliedRestartFailed)
	if out.Status() != StatusCompleted {
		t.Errorf("status %s", out.Status())
	}
	if out.Message != "applied_restart_failed: set DB_PASSWORD for app.service; try-restart of app.service failed (exit status 1: Failed to try-restart: Access denied)" {
		t.Errorf("message %q", out.Message)
	}
	if e := th.entry(t, hsdInjA); e.State != EntryApplied || e.ValueVersion != 2 {
		t.Errorf("entry = %+v", e)
	}
}

func TestEnvApplyKeepsTheUnitsOtherInjections(t *testing.T) {
	th := newTestHost(t)
	wantCode(t, th.deliver(t, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), "one"), CodeAppliedCreated)
	dropIno := lstatT(t, th.dropIn(hsdUnit)).Ino
	wantCode(t, th.deliver(t, envApply(hsdInjB, hsdUnit, "API_TOKEN", RestartNone, 1, 1), "two"), CodeAppliedCreated)
	if lstatT(t, th.dropIn(hsdUnit)).Ino != dropIno {
		t.Error("an exact drop-in was rewritten")
	}
	if got := readFileT(t, th.envFile(hsdUnit)); got != envHeaderApp+"API_TOKEN=\"two\"\nDB_PASSWORD=\"one\"\n" {
		t.Errorf("env file = %q", got)
	}

	wantCode(t, th.deliver(t, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 2, 2), "uno"), CodeAppliedUpdated)
	if got := readFileT(t, th.envFile(hsdUnit)); got != envHeaderApp+"API_TOKEN=\"two\"\nDB_PASSWORD=\"uno\"\n" {
		t.Errorf("env file = %q", got)
	}
	targets, _ := th.ReportTargets()
	if len(targets) != 2 || targets[0].State != TargetPresent || targets[1].State != TargetPresent {
		t.Errorf("after rewriting the unit's env file, targets = %v (the other injection must follow the new inode)", targets)
	}

	// A variable no injection records is dropped: the header says the file is managed.
	appendInPlace(t, th.envFile(hsdUnit), "STRAY=\"x\"\n")
	wantCode(t, th.deliver(t, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 3, 3), "tres"), CodeAppliedUpdated)
	if got := readFileT(t, th.envFile(hsdUnit)); got != envHeaderApp+"API_TOKEN=\"two\"\nDB_PASSWORD=\"tres\"\n" {
		t.Errorf("env file = %q", got)
	}
}

func TestEnvApplyForeignLineLeavesTheFileUntouched(t *testing.T) {
	th := newTestHost(t)
	wantCode(t, th.deliver(t, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), "one"), CodeAppliedCreated)
	appendInPlace(t, th.envFile(hsdUnit), "# note from an operator\n")
	before := readFileT(t, th.envFile(hsdUnit))
	th.sys.reset()
	out := th.deliver(t, envApply(hsdInjB, hsdUnit, "API_TOKEN", RestartNone, 1, 1), "two")
	wantCode(t, out, CodeFSError)
	if out.Message != "fs_error: /run/sencai-agent/env/app.service.env has a line this agent did not write, so it was left untouched" {
		t.Errorf("message %q", out.Message)
	}
	if readFileT(t, th.envFile(hsdUnit)) != before {
		t.Error("the env file was changed")
	}
	wantVerbs(t, th)
	if e := th.entry(t, hsdInjB); e != nil {
		t.Errorf("manifest recorded %+v", e)
	}
}

func TestEnvGatesRefuseBeforeAnythingIsWritten(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, th *testHost)
		p     HostApplyPayload
		code  Code
	}{
		{"unit not in env_units", nil, envApply(hsdInjA, "other.service", "DB_PASSWORD", RestartNone, 1, 1), CodeRefusedUnitNotAllowed},
		{"denied unit even when listed", func(t *testing.T, th *testHost) {
			th.snap.Policy.EnvUnits = append(th.snap.Policy.EnvUnits, "sshd.service")
		}, envApply(hsdInjA, "sshd.service", "DB_PASSWORD", RestartNone, 1, 1), CodeRefusedUnitNotAllowed},
		{"denied variable name", nil, envApply(hsdInjA, hsdUnit, "LD_PRELOAD", RestartNone, 1, 1), CodeRefusedEnvNameDenied},
		{"denied variable prefix", nil, envApply(hsdInjA, hsdUnit, "PYTHONWARNINGS", RestartNone, 1, 1), CodeRefusedEnvNameDenied},
		{"restart not allowed for this unit", nil, envApply(hsdInjA, "worker@1.service", "DB_PASSWORD", RestartTryRestart, 1, 1), CodeRefusedRestartNotAllowed},
		{"no systemd runtime directory", func(t *testing.T, th *testHost) {
			if err := os.RemoveAll(th.p("/run/systemd")); err != nil {
				t.Fatal(err)
			}
		}, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), CodeRefusedSystemdUnavailable},
		{"no systemctl", func(t *testing.T, th *testHost) {
			th.lookPath = func(string) (string, error) { return "", errors.New("not found") }
		}, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), CodeRefusedSystemdUnavailable},
		{"an env file this agent did not write", func(t *testing.T, th *testHost) {
			mkdirT(t, th.p("/run/sencai-agent"), 0o700)
			mkdirT(t, th.p(EnvDir), 0o700)
			writeFileT(t, th.envFile(hsdUnit), envHeaderApp, 0o600)
		}, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), CodeRefusedNotOwned},
		{"the env file is a symlink", func(t *testing.T, th *testHost) {
			mkdirT(t, th.p("/run/sencai-agent"), 0o700)
			mkdirT(t, th.p(EnvDir), 0o700)
			symlinkT(t, t.TempDir(), th.envFile(hsdUnit))
		}, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), CodeRefusedSymlink},
		{"a drop-in this agent did not write", func(t *testing.T, th *testHost) {
			mkdirT(t, th.p("/run/systemd/system/app.service.d"), 0o755)
			writeFileT(t, th.dropIn(hsdUnit), "[Service]\n", 0o644)
		}, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), CodeRefusedNotOwned},
		{"a world-writable env directory", func(t *testing.T, th *testHost) {
			mkdirT(t, th.p("/run/sencai-agent"), 0o777)
		}, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), CodeRefusedParentInsecure},
		{"another injection delivers the same variable", func(t *testing.T, th *testHost) {
			wantCode(t, th.deliver(t, envApply(hsdInjB, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), "b"), CodeAppliedCreated)
		}, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), CodeRefusedNotOwned},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			th := newTestHost(t)
			if c.setup != nil {
				c.setup(t, th)
			}
			th.sys.reset()
			envBefore, _ := os.ReadFile(th.envFile(c.p.Unit))
			out, done := th.PrepareApply(th.snap, c.p)
			if !done {
				t.Fatal("PrepareApply did not refuse")
			}
			wantCode(t, out, c.code)
			wantCode(t, th.Apply(context.Background(), th.snap, c.p, []byte("value")), c.code)
			wantVerbs(t, th)
			if envAfter, _ := os.ReadFile(th.envFile(c.p.Unit)); !bytes.Equal(envBefore, envAfter) {
				t.Error("a refused delivery changed the env file")
			}
		})
	}
}

func TestEnvApplyToATemplateInstance(t *testing.T) {
	th := newTestHost(t)
	wantCode(t, th.deliver(t, envApply(hsdInjA, "worker@1.service", "QUEUE_TOKEN", RestartNone, 1, 1), "q"), CodeAppliedCreated)
	mustExist(t, th.dropIn("worker@1.service"))
	if got := readFileT(t, th.envFile("worker@1.service")); !strings.HasSuffix(got, "QUEUE_TOKEN=\"q\"\n") {
		t.Errorf("env file = %q", got)
	}
}

func TestEnvValueMustBeEnvironmentSafe(t *testing.T) {
	for name, v := range map[string][]byte{
		"NUL":           []byte("a\x00b"),
		"LF":            []byte("a\nb"),
		"CR":            []byte("a\rb"),
		"invalid UTF-8": {0xff, 0xfe},
		"65537 bytes":   bytes.Repeat([]byte("a"), 65537),
	} {
		t.Run(name, func(t *testing.T) {
			th := newTestHost(t)
			out := th.Apply(context.Background(), th.snap, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), v)
			wantCode(t, out, CodeRefusedValueNotEnvSafe)
			mustNotExist(t, th.envFile(hsdUnit))
			wantVerbs(t, th)
		})
	}
	th := newTestHost(t)
	wantCode(t, th.deliver(t, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), strings.Repeat("a", 65536)), CodeAppliedCreated)
}

func TestEnvDaemonReloadFailureIsRetriedByTheNextDelivery(t *testing.T) {
	th := newTestHost(t)
	th.sys.fail["daemon-reload"] = errors.New("exit status 1")
	p := envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1)
	out := th.deliver(t, p, "reload-value-one")
	wantCode(t, out, CodeSystemdError)
	if out.Status() != StatusFailed {
		t.Errorf("status %s", out.Status())
	}
	if out.Message != "systemd_error: systemctl daemon-reload failed (exit status 1: Failed to daemon-reload: Access denied); the files stay in place and the next delivery retries" {
		t.Errorf("message %q", out.Message)
	}
	mustExist(t, th.envFile(hsdUnit))
	mustExist(t, th.dropIn(hsdUnit))
	if e := th.entry(t, hsdInjA); e == nil || e.State != entryIncomplete {
		t.Fatalf("entry = %+v, want incomplete", e)
	}
	if targets, _ := th.ReportTargets(); len(targets) != 0 {
		t.Errorf("an incomplete delivery was reported: %v", targets)
	}
	if _, done := th.PrepareApply(th.snap, p); done {
		t.Fatal("the retry of an incomplete delivery was short-circuited")
	}
	delete(th.sys.fail, "daemon-reload")
	wantCode(t, th.Apply(context.Background(), th.snap, p, []byte("reload-value-one")), CodeAppliedUpdated)
	if e := th.entry(t, hsdInjA); e.State != EntryApplied {
		t.Errorf("entry = %+v", e)
	}
	wantVerbs(t, th, "daemon-reload", "daemon-reload")
}

func TestEnvDeleteOrderingAndCodes(t *testing.T) {
	th := newTestHost(t)
	wantCode(t, th.deliver(t, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), "one"), CodeAppliedCreated)
	wantCode(t, th.deliver(t, envApply(hsdInjB, hsdUnit, "API_TOKEN", RestartTryRestart, 1, 1), "two"), CodeAppliedCreated)

	th.sys.reset()
	out := th.remove(t, envDelete(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 2))
	wantCode(t, out, CodeKeyRemoved)
	if out.Message != "key_removed: removed DB_PASSWORD from /run/sencai-agent/env/app.service.env" {
		t.Errorf("message %q", out.Message)
	}
	if got := readFileT(t, th.envFile(hsdUnit)); got != envHeaderApp+"API_TOKEN=\"two\"\n" {
		t.Errorf("env file = %q", got)
	}
	wantVerbs(t, th, "daemon-reload")
	if targets, _ := th.ReportTargets(); len(targets) != 1 || targets[0].SecretInjectionID != hsdInjB || targets[0].State != TargetPresent {
		t.Errorf("targets = %v", targets)
	}

	th.sys.reset()
	reloadSeen, dropInAtReload, envAtReload := false, false, false
	th.sys.onCall = func(args []string) {
		if args[0] == "daemon-reload" {
			reloadSeen = true
			_, err := os.Lstat(th.dropIn(hsdUnit))
			dropInAtReload = err == nil
			_, err = os.Lstat(th.envFile(hsdUnit))
			envAtReload = err == nil
		}
	}
	out = th.remove(t, envDelete(hsdInjB, hsdUnit, "API_TOKEN", RestartTryRestart, 2))
	wantCode(t, out, CodeDeleted)
	if out.Message != "deleted: removed API_TOKEN for app.service; app.service restarted if it was running" {
		t.Errorf("message %q", out.Message)
	}
	if !reloadSeen || dropInAtReload || !envAtReload {
		t.Errorf("at daemon-reload: seen %v, drop-in present %v, env file present %v; want the drop-in gone and the env file still there", reloadSeen, dropInAtReload, envAtReload)
	}
	mustNotExist(t, th.envFile(hsdUnit))
	mustNotExist(t, th.dropIn(hsdUnit))
	wantVerbs(t, th, "daemon-reload", "try-restart app.service")

	th.sys.reset()
	th.sys.onCall = nil
	wantCode(t, th.remove(t, envDelete(hsdInjB, hsdUnit, "API_TOKEN", RestartTryRestart, 2)), CodeAlreadyAbsent)
	wantCode(t, th.remove(t, envDelete(hsdInjC, hsdUnit, "NEVER_DELIVERED", RestartNone, 1)), CodeAlreadyAbsent)
	wantVerbs(t, th)
}

func TestEnvDeleteSkipsARestartThatIsNoLongerAllowed(t *testing.T) {
	th := newTestHost(t)
	wantCode(t, th.deliver(t, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartTryRestart, 1, 1), "skip-value-one"), CodeAppliedCreated)
	th.snap.Policy.TryRestartUnits = nil
	th.sys.reset()
	out := th.remove(t, envDelete(hsdInjA, hsdUnit, "DB_PASSWORD", RestartTryRestart, 2))
	wantCode(t, out, CodeDeleted)
	if !strings.HasSuffix(out.Message, "; restart skipped: app.service is no longer in try_restart_units") {
		t.Errorf("message %q", out.Message)
	}
	mustNotExist(t, th.envFile(hsdUnit))
	wantVerbs(t, th, "daemon-reload")
}

// TestEnvDeleteRestartsByTheRecordedPolicy: nothing proves that a delete
// command came from the platform, so the removal's restart step follows the
// restart policy the delivery recorded, not the one the delete carries.
func TestEnvDeleteRestartsByTheRecordedPolicy(t *testing.T) {
	t.Run("a delete asking for a restart the delivery did not record", func(t *testing.T) {
		th := newTestHost(t)
		wantCode(t, th.deliver(t, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), "recorded-none"), CodeAppliedCreated)
		th.sys.reset()
		out := th.remove(t, envDelete(hsdInjA, hsdUnit, "DB_PASSWORD", RestartTryRestart, 2))
		wantCode(t, out, CodeDeleted)
		if out.Message != "deleted: removed DB_PASSWORD for app.service" {
			t.Errorf("message %q", out.Message)
		}
		wantVerbs(t, th, "daemon-reload")
	})
	t.Run("a delete leaving out the restart the delivery recorded", func(t *testing.T) {
		th := newTestHost(t)
		wantCode(t, th.deliver(t, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartTryRestart, 1, 1), "recorded-restart"), CodeAppliedCreated)
		th.sys.reset()
		out := th.remove(t, envDelete(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 2))
		wantCode(t, out, CodeDeleted)
		if out.Message != "deleted: removed DB_PASSWORD for app.service; app.service restarted if it was running" {
			t.Errorf("message %q", out.Message)
		}
		wantVerbs(t, th, "daemon-reload", "try-restart app.service")
	})
}

// TestEnvAlreadyCurrentKeepsTheRecordedRestartPolicy: an apply that differs
// from the recorded delivery only in its restart policy fetches material, so
// only a delivery the platform released a value for can change the policy a
// removal restarts by.
func TestEnvAlreadyCurrentKeepsTheRecordedRestartPolicy(t *testing.T) {
	th := newTestHost(t)
	wantCode(t, th.deliver(t, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), "policy-value"), CodeAppliedCreated)
	if _, done := th.PrepareApply(th.snap, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartTryRestart, 1, 2)); done {
		t.Fatal("an apply with another restart policy was answered without fetching material")
	}
	if e := th.entry(t, hsdInjA); e.Restart != RestartNone || e.Generation != 1 {
		t.Errorf("entry = %+v, want restart none at generation 1", e)
	}
	out, done := th.PrepareApply(th.snap, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 2))
	if !done {
		t.Fatal("an unchanged redelivery fetched material")
	}
	wantCode(t, out, CodeAlreadyCurrent)
}

// TestEnvDeleteLeavesAReplacedEnvFileUntouched: the unit's env file was
// replaced locally (a new inode, as `sed -i` or an editor leaves it). The last
// removal for the unit still takes the Sencai drop-in away, so the unit stops
// loading that file, and reloads systemd; the replaced file is left alone.
// Because that file may still hold the value, the removal is a failed result
// and nothing is tombstoned: the platform keeps the removal unconfirmed until
// the file is gone.
func TestEnvDeleteLeavesAReplacedEnvFileUntouched(t *testing.T) {
	th := newTestHost(t)
	wantCode(t, th.deliver(t, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartTryRestart, 1, 1), "v"), CodeAppliedCreated)
	theirs := envHeaderApp + "DB_PASSWORD=\"theirs\"\n"
	replaceWithNewInode(t, th.envFile(hsdUnit), theirs)
	th.sys.reset()

	out := th.remove(t, envDelete(hsdInjA, hsdUnit, "DB_PASSWORD", RestartTryRestart, 2))
	wantCode(t, out, CodeRefusedNotOwned)
	if out.Status() != StatusFailed {
		t.Errorf("status %s", out.Status())
	}
	if out.Message != "refused_not_owned: removed /run/systemd/system/app.service.d/50-sencai-agent-secrets.conf so app.service no longer loads /run/sencai-agent/env/app.service.env; app.service restarted if it was running; but /run/sencai-agent/env/app.service.env was replaced by a file this agent did not write, so it was left in place and may still hold DB_PASSWORD" {
		t.Errorf("message %q", out.Message)
	}
	if got := readFileT(t, th.envFile(hsdUnit)); got != theirs {
		t.Errorf("the replaced env file was changed: %q", got)
	}
	mustNotExist(t, th.dropIn(hsdUnit))
	wantVerbs(t, th, "daemon-reload", "try-restart app.service")
	if e := th.entry(t, hsdInjA); e == nil || e.State != EntryApplied || e.DropinIno != 0 {
		t.Errorf("entry = %+v, want still applied, without a drop-in", e)
	}

	// Revoking again while the replaced file is there is still not confirmed.
	th.sys.reset()
	out = th.remove(t, envDelete(hsdInjA, hsdUnit, "DB_PASSWORD", RestartTryRestart, 3))
	wantCode(t, out, CodeRefusedNotOwned)
	if out.Message != "refused_not_owned: /run/sencai-agent/env/app.service.env was replaced by a file this agent did not write, so it was left in place and may still hold DB_PASSWORD" {
		t.Errorf("message %q", out.Message)
	}
	wantVerbs(t, th)
	if e := th.entry(t, hsdInjA); e == nil || e.State != EntryApplied {
		t.Errorf("entry = %+v, want still applied", e)
	}

	// Once the file is gone, the removal completes.
	if err := os.Remove(th.envFile(hsdUnit)); err != nil {
		t.Fatal(err)
	}
	wantCode(t, th.remove(t, envDelete(hsdInjA, hsdUnit, "DB_PASSWORD", RestartTryRestart, 4)), CodeAlreadyAbsent)
	wantVerbs(t, th)
	if e := th.entry(t, hsdInjA); e == nil || e.State != EntryDeleted {
		t.Errorf("entry = %+v, want a tombstone", e)
	}
}

// TestEnvDeleteFromAReplacedEnvFileSharedWithAnotherInjection: while another
// injection still uses the unit, a replaced env file cannot be rewritten and
// the drop-in must stay, so nothing changes and the removal is not confirmed.
func TestEnvDeleteFromAReplacedEnvFileSharedWithAnotherInjection(t *testing.T) {
	th := newTestHost(t)
	wantCode(t, th.deliver(t, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), "shared-a"), CodeAppliedCreated)
	wantCode(t, th.deliver(t, envApply(hsdInjB, hsdUnit, "API_TOKEN", RestartNone, 1, 1), "shared-b"), CodeAppliedCreated)
	theirs := envHeaderApp + "API_TOKEN=\"theirs-b\"\nDB_PASSWORD=\"theirs-a\"\n"
	replaceWithNewInode(t, th.envFile(hsdUnit), theirs)
	th.sys.reset()

	out := th.remove(t, envDelete(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 2))
	wantCode(t, out, CodeRefusedNotOwned)
	if out.Message != "refused_not_owned: /run/sencai-agent/env/app.service.env was replaced by a file this agent did not write, so DB_PASSWORD could not be removed from it; nothing was changed and the value may still be in that file" {
		t.Errorf("message %q", out.Message)
	}
	if got := readFileT(t, th.envFile(hsdUnit)); got != theirs {
		t.Errorf("the replaced env file was changed: %q", got)
	}
	mustExist(t, th.dropIn(hsdUnit))
	wantVerbs(t, th)
	if e := th.entry(t, hsdInjA); e == nil || e.State != EntryApplied {
		t.Errorf("entry = %+v, want still applied", e)
	}
}

func TestEnvReportStates(t *testing.T) {
	th := newTestHost(t)
	wantCode(t, th.deliver(t, envApply(hsdInjA, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), "a"), CodeAppliedCreated)
	wantCode(t, th.deliver(t, envApply(hsdInjB, "worker@1.service", "QUEUE_TOKEN", RestartNone, 1, 1), "b"), CodeAppliedCreated)

	replaceWithNewInode(t, th.envFile(hsdUnit), envHeaderApp+"DB_PASSWORD=\"a\"\n")
	if err := os.Remove(th.dropIn("worker@1.service")); err != nil {
		t.Fatal(err)
	}
	targets, err := th.ReportTargets()
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[0].State != TargetModified || targets[1].State != TargetMissing {
		t.Errorf("targets = %v, want modified then missing", targets)
	}
}
