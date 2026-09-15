package secretdelivery

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestRevokeCleanupRemovesEveryDeliveredTarget(t *testing.T) {
	th := newTestHost(t)
	const pathB = "/run/sencai-secrets/other/api-key"
	wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "a"), CodeAppliedCreated)
	wantCode(t, th.deliver(t, fileApply(hsdInjB, pathB, 1, 1), "b"), CodeAppliedCreated)
	wantCode(t, th.deliver(t, envApply(hsdInjC, hsdUnit, "DB_PASSWORD", RestartTryRestart, 1, 1), "c"), CodeAppliedCreated)
	wantCode(t, th.deliver(t, envApply(hsdInjD, hsdUnit, "API_TOKEN", RestartNone, 1, 1), "d"), CodeAppliedCreated)
	wantCode(t, th.deliver(t, envApply(hsdInjE, "worker@1.service", "QUEUE_TOKEN", RestartNone, 1, 1), "e"), CodeAppliedCreated)
	th.sys.reset()

	results := th.RevokeCleanup(context.Background(), th.snap)
	want := []CleanupResult{{hsdInjA, CodeDeleted}, {hsdInjB, CodeDeleted}, {hsdInjC, CodeDeleted}, {hsdInjD, CodeDeleted}, {hsdInjE, CodeDeleted}}
	if !reflect.DeepEqual(results, want) {
		t.Fatalf("results = %v, want %v", results, want)
	}
	for _, p := range []string{hsdFilePath, pathB, envFilePath(hsdUnit), dropInPath(hsdUnit), envFilePath("worker@1.service"), dropInPath("worker@1.service")} {
		mustNotExist(t, th.p(p))
	}
	mustExist(t, th.p("/run/sencai-secrets/app"))
	// One reload per unit, one restart for the unit that asked for it.
	wantVerbs(t, th, "daemon-reload", "try-restart app.service", "daemon-reload")

	lines := strings.Split(strings.TrimSpace(th.logText()), "\n")
	if len(lines) != 5 {
		t.Fatalf("log = %q", th.logText())
	}
	for i, r := range want {
		if lines[i] != "secretdelivery: revoke cleanup of injection "+r.SecretInjectionID+": deleted" {
			t.Errorf("log line %q", lines[i])
		}
	}
	m, _ := th.manifest.read()
	for id, e := range m.Entries {
		if e.State != EntryDeleted {
			t.Errorf("entry %s = %+v after cleanup", id, e)
		}
	}
}

func TestRevokeCleanupRunsOnlyWhenThePolicyAllowsIt(t *testing.T) {
	cases := map[string]func(s *PolicySnapshot){
		"cleanup_on_revoke false": func(s *PolicySnapshot) { s.Policy.CleanupOnRevoke = false },
		"delivery disabled":       func(s *PolicySnapshot) { s.Policy.Enabled = false },
		"policy error":            func(s *PolicySnapshot) { *s = PolicySnapshot{ConfigError: "policy file must be owned by root"} },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			th := newTestHost(t)
			wantCode(t, th.deliver(t, fileApply(hsdInjA, hsdFilePath, 1, 1), "a"), CodeAppliedCreated)
			change(&th.snap)
			if res := th.RevokeCleanup(context.Background(), th.snap); res != nil {
				t.Errorf("cleanup ran: %v", res)
			}
			mustExist(t, th.p(hsdFilePath))
			if th.logText() != "" {
				t.Errorf("logs = %q", th.logText())
			}
		})
	}
}

func TestRevokeCleanupUsesTheCurrentRestartPolicy(t *testing.T) {
	th := newTestHost(t)
	wantCode(t, th.deliver(t, envApply(hsdInjC, hsdUnit, "DB_PASSWORD", RestartTryRestart, 1, 1), "c"), CodeAppliedCreated)
	th.snap.Policy.TryRestartUnits = nil
	th.sys.reset()
	if res := th.RevokeCleanup(context.Background(), th.snap); len(res) != 1 || res[0].Code != CodeDeleted {
		t.Fatalf("results = %v", res)
	}
	wantVerbs(t, th, "daemon-reload")
}

// TestRevokeCleanupWithAReplacedEnvFile: when the unit's env file was replaced
// locally, cleanup still removes the Sencai drop-in (so the unit stops loading
// that file) and reloads systemd, leaves the replaced file alone, and records a
// failed code for the unit's injections instead of "deleted".
func TestRevokeCleanupWithAReplacedEnvFile(t *testing.T) {
	th := newTestHost(t)
	wantCode(t, th.deliver(t, envApply(hsdInjC, hsdUnit, "DB_PASSWORD", RestartNone, 1, 1), "c"), CodeAppliedCreated)
	wantCode(t, th.deliver(t, envApply(hsdInjD, hsdUnit, "API_TOKEN", RestartNone, 1, 1), "d"), CodeAppliedCreated)
	replaceWithNewInode(t, th.envFile(hsdUnit), envHeaderApp+"API_TOKEN=\"theirs\"\n")
	th.sys.reset()

	results := th.RevokeCleanup(context.Background(), th.snap)
	want := []CleanupResult{{hsdInjC, CodeRefusedNotOwned}, {hsdInjD, CodeRefusedNotOwned}}
	if !reflect.DeepEqual(results, want) {
		t.Fatalf("results = %v, want %v", results, want)
	}
	mustNotExist(t, th.dropIn(hsdUnit))
	if got := readFileT(t, th.envFile(hsdUnit)); got != envHeaderApp+"API_TOKEN=\"theirs\"\n" {
		t.Errorf("the replaced env file was changed: %q", got)
	}
	wantVerbs(t, th, "daemon-reload")
}

func valueForms(v []byte) []string {
	lower := hex.EncodeToString(v)
	return []string{
		string(v),
		base64.StdEncoding.EncodeToString(v),
		base64.RawStdEncoding.EncodeToString(v),
		base64.URLEncoding.EncodeToString(v),
		base64.RawURLEncoding.EncodeToString(v),
		lower,
		strings.ToUpper(lower),
	}
}

// TestHostSecretValuesNeverLeak drives every writer path with canary values
// and searches everything the writers produce that leaves them — result
// messages, the manifest file after every step, log output, systemctl's argv
// and environment, and the capability report's targets — for the values raw,
// in four base64 forms and in hex. Result messages must not even contain
// "[redacted]": the writers never put a value into a text, and the redaction
// in FormatResultMessage is only the second line of defence.
func TestHostSecretValuesNeverLeak(t *testing.T) {
	fileCanary := []byte("sencai-file-canary-7f3a9c1e5b2d")
	envCanary := []byte("sencai-env-canary-2d8b6e4f1a0c")
	otherCanary := []byte("sencai-other-canary-9e1b7c3d5f")
	unsafeCanary := []byte("sencai-unsafe-canary-4c2e\nsecond-line")
	canaries := [][]byte{fileCanary, envCanary, otherCanary, unsafeCanary, []byte("sencai-unsafe-canary-4c2e")}

	th := newTestHost(t)
	ctx := context.Background()
	var messages, others []string
	snapshotManifest := func() {
		if b, err := os.ReadFile(th.manifest.path); err == nil {
			others = append(others, string(b))
		}
	}
	apply := func(want Code, p HostApplyPayload, v []byte) {
		t.Helper()
		out, done := th.PrepareApply(th.snap, p)
		if !done {
			out = th.Apply(ctx, th.snap, p, bytes.Clone(v))
		}
		wantCode(t, out, want)
		messages = append(messages, out.Message)
		snapshotManifest()
	}
	remove := func(want Code, p HostDeletePayload) {
		t.Helper()
		out := th.remove(t, p)
		wantCode(t, out, want)
		messages = append(messages, out.Message)
		snapshotManifest()
	}

	const pathB = "/run/sencai-secrets/other/key"
	apply(CodeAppliedCreated, fileApply(hsdInjA, hsdFilePath, 1, 1), fileCanary)
	if readFileT(t, th.p(hsdFilePath)) != string(fileCanary) {
		t.Fatal("the canary was not delivered; this test would prove nothing")
	}
	apply(CodeAlreadyCurrent, fileApply(hsdInjA, hsdFilePath, 1, 2), fileCanary)
	apply(CodeSupersededNoop, fileApply(hsdInjA, hsdFilePath, 1, 1), fileCanary)
	apply(CodeAppliedUpdated, fileApply(hsdInjA, hsdFilePath, 2, 3), fileCanary)
	if err := os.Link(th.p(hsdFilePath), th.p("/run/sencai-secrets/app/link")); err != nil {
		t.Fatal(err)
	}
	apply(CodeRefusedHardlink, fileApply(hsdInjA, hsdFilePath, 3, 4), fileCanary)
	if err := os.Remove(th.p("/run/sencai-secrets/app/link")); err != nil {
		t.Fatal(err)
	}
	remove(CodeDeleted, fileDelete(hsdInjA, hsdFilePath, 5))
	apply(CodeAppliedCreated, fileApply(hsdInjB, pathB, 1, 1), fileCanary)

	apply(CodeAppliedCreated, envApply(hsdInjC, hsdUnit, "DB_PASSWORD", RestartTryRestart, 1, 1), envCanary)
	apply(CodeAppliedCreated, envApply(hsdInjD, hsdUnit, "API_TOKEN", RestartNone, 1, 1), otherCanary)
	th.sys.fail["try-restart"] = errors.New("exit status 1")
	apply(CodeAppliedRestartFailed, envApply(hsdInjC, hsdUnit, "DB_PASSWORD", RestartTryRestart, 2, 2), envCanary)
	delete(th.sys.fail, "try-restart")
	th.sys.fail["daemon-reload"] = errors.New("exit status 1")
	apply(CodeSystemdError, envApply(hsdInjC, hsdUnit, "DB_PASSWORD", RestartTryRestart, 3, 3), envCanary)
	delete(th.sys.fail, "daemon-reload")
	apply(CodeAppliedUpdated, envApply(hsdInjC, hsdUnit, "DB_PASSWORD", RestartTryRestart, 3, 3), envCanary)
	apply(CodeRefusedValueNotEnvSafe, envApply(hsdInjE, hsdUnit, "BAD_VALUE", RestartNone, 1, 1), unsafeCanary)
	apply(CodeAppliedCreated, envApply(hsdInjF, "worker@1.service", "QUEUE_TOKEN", RestartNone, 1, 1), otherCanary)
	appendInPlace(t, th.envFile("worker@1.service"), "# operator note\n")
	apply(CodeFSError, envApply(hsdInjG, "worker@1.service", "OTHER_TOKEN", RestartNone, 1, 1), envCanary)
	remove(CodeKeyRemoved, envDelete(hsdInjD, hsdUnit, "API_TOKEN", RestartNone, 2))

	targets, err := th.ReportTargets()
	if err != nil {
		t.Fatal(err)
	}
	report, _ := json.Marshal(targets)
	others = append(others, string(report))
	for _, r := range th.RevokeCleanup(ctx, th.snap) {
		others = append(others, string(r.Code))
	}
	snapshotManifest()
	others = append(others, th.logText())
	th.sys.mu.Lock()
	for i := range th.sys.argvs {
		others = append(others, strings.Join(th.sys.argvs[i], "\x00"), strings.Join(th.sys.envs[i], "\x00"))
	}
	th.sys.mu.Unlock()

	for _, h := range append(append([]string{}, messages...), others...) {
		for _, c := range canaries {
			for _, form := range valueForms(c) {
				if strings.Contains(h, form) {
					t.Errorf("a secret value (form %q) leaked into %q", form, h)
				}
			}
		}
	}
	for _, msg := range messages {
		if strings.Contains(msg, redactedMarker) {
			t.Errorf("a writer put a value into a result text and only redaction removed it: %q", msg)
		}
	}
}

// TestApplyZeroesTheValueItWasHanded covers the success path and a refusal.
func TestApplyZeroesTheValueItWasHanded(t *testing.T) {
	th := newTestHost(t)
	for _, snap := range []PolicySnapshot{th.snap, {}} {
		buf := []byte("sencai-zeroing-canary")
		th.Apply(context.Background(), snap, fileApply(hsdInjA, hsdFilePath, 1, 1), buf)
		if !bytes.Equal(buf, make([]byte, len(buf))) {
			t.Errorf("value not zeroed (usable=%v): %q", snap.Usable(), buf)
		}
	}
}
