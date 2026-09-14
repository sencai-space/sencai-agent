//go:build linux

package secretdelivery

import (
	"context"
	"os"
	"strings"
	"testing"
)

// TestHandlerOnARealHostNeverLeaksAValue drives the frame handler against the
// real writers on a temporary root, with the fake gateway sealing canary
// values: a file created, redelivered unchanged (already_current, no material
// fetched), an env var with try-restart, a value refused as not env-safe,
// material refused by the platform, a file removed, a capability report, and
// revoke cleanup. It then searches every frame the agent sent, the handler's
// and the host's log output, every result message, the manifest and
// systemctl's argv and environment for every canary in every encoding.
func TestHandlerOnARealHostNeverLeaksAValue(t *testing.T) {
	th := newTestHost(t)
	h, gw, _ := newTestHandler(t, th.Host, &staticPolicy{snap: th.snap})

	fileCanary := []byte("sencai-e2e-file-canary-3b9f1d7a")
	envCanary := []byte("sencai-e2e-env-canary-6c0e2a4b")
	unsafeCanary := []byte("sencai-e2e-unsafe-canary-9d2c\nsecond-line")
	refusedCanary := []byte("sencai-e2e-refused-canary-1f8d")
	canaries := [][]byte{fileCanary, envCanary, unsafeCanary, []byte("sencai-e2e-unsafe-canary-9d2c"), refusedCanary}

	var messages []string
	run := func(n int, typ string, payload any, value []byte, want Code) {
		t.Helper()
		gw.dispatch(hdCmd(n), typ, payload, value)
		r := gw.waitResult(t, hdCmd(n))
		wantResultCode(t, r, want)
		messages = append(messages, r.Message)
	}

	run(1, CommandTypeApply, fileApply(hsdInjA, hsdFilePath, 1, 1), fileCanary, CodeAppliedCreated)
	if readFileT(t, th.p(hsdFilePath)) != string(fileCanary) {
		t.Fatal("the canary was not written; this test would prove nothing")
	}
	run(2, CommandTypeApply, fileApply(hsdInjA, hsdFilePath, 1, 2), fileCanary, CodeAlreadyCurrent)
	if n := len(gw.requestsFor(hdCmd(2))); n != 0 {
		t.Errorf("an unchanged redelivery fetched material %d times", n)
	}

	run(3, CommandTypeApply, envApply(hsdInjC, hsdUnit, "DB_PASSWORD", RestartTryRestart, 1, 1), envCanary, CodeAppliedCreated)
	if !strings.Contains(readFileT(t, th.envFile(hsdUnit)), string(envCanary)) {
		t.Fatal("the env canary was not written; this test would prove nothing")
	}
	wantVerbs(t, th, "daemon-reload", "try-restart "+hsdUnit)
	run(4, CommandTypeApply, envApply(hsdInjE, hsdUnit, "BAD_VALUE", RestartNone, 1, 1), unsafeCanary, CodeRefusedValueNotEnvSafe)

	gw.mu.Lock()
	gw.answer = func(n int, req MaterialRequestFrame) (MaterialAnswer, bool) {
		if req.CommandID == hdCmd(5) {
			return MaterialAnswer{CommandID: req.CommandID, Refused: true, Status: 409}, true
		}
		return gw.sealedAnswer(n, req)
	}
	gw.mu.Unlock()
	const otherPath = "/run/sencai-secrets/app/other"
	run(5, CommandTypeApply, fileApply(hsdInjB, otherPath, 1, 1), refusedCanary, CodeMaterialRefused)
	mustNotExist(t, th.p(otherPath))

	run(6, CommandTypeDelete, fileDelete(hsdInjA, hsdFilePath, 3), nil, CodeDeleted)
	mustNotExist(t, th.p(hsdFilePath))

	if err := h.SendReport(); err != nil {
		t.Fatal(err)
	}
	gw.mu.Lock()
	report := gw.reports[len(gw.reports)-1]
	gw.mu.Unlock()
	body, err := DecodeB64URL(report.ReportB64)
	if err != nil {
		t.Fatal(err)
	}
	r := decodeReportStrict(t, body)
	if len(r.Targets) != 1 || r.Targets[0].SecretInjectionID != hsdInjC || r.Targets[0].State != TargetPresent {
		t.Errorf("report targets = %+v, want only %s present", r.Targets, hsdInjC)
	}
	if !r.Enabled || !r.CapabilityGrantedLocally || r.Systemd != ReportSystemdAvailable || r.ConfigError != "" {
		t.Errorf("report = %s", body)
	}

	cleanup := h.Revoke(context.Background())
	if len(cleanup) != 1 || cleanup[0].SecretInjectionID != hsdInjC || cleanup[0].Code != CodeDeleted {
		t.Errorf("revoke cleanup = %+v", cleanup)
	}
	mustNotExist(t, th.envFile(hsdUnit))
	mustNotExist(t, th.dropIn(hsdUnit))

	if n := len(gw.requestsFor(hdCmd(1))) + len(gw.requestsFor(hdCmd(3))) + len(gw.requestsFor(hdCmd(4))) + len(gw.requestsFor(hdCmd(5))); n != 4 {
		t.Errorf("%d material requests, want one each for commands 1, 3, 4 and 5", n)
	}

	haystacks := append(gw.frameTexts(), gw.logText(), th.logText())
	haystacks = append(haystacks, messages...)
	if b, err := os.ReadFile(th.manifest.path); err == nil {
		haystacks = append(haystacks, string(b))
	}
	th.sys.mu.Lock()
	for i := range th.sys.argvs {
		haystacks = append(haystacks, strings.Join(th.sys.argvs[i], "\x00"), strings.Join(th.sys.envs[i], "\x00"))
	}
	th.sys.mu.Unlock()
	for _, text := range haystacks {
		for _, c := range canaries {
			for _, form := range canaryForms(c) {
				if strings.Contains(text, form) {
					t.Errorf("a secret value (form %q) leaked into %q", form, text)
				}
			}
		}
	}
	for _, frame := range gw.frameTexts() {
		if strings.Contains(frame, redactedMarker) {
			t.Errorf("a frame needed redaction, so something put a value into a text: %s", frame)
		}
		if strings.Contains(frame, "recipient_public_key") && !strings.Contains(frame, `"type":"secret_material_request"`) {
			t.Errorf("key material outside a material request frame: %s", frame)
		}
	}
}
