package secretdelivery

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

type fakeReportSource struct {
	targets     []ReportTarget
	targetsErr  error
	systemd     bool
	manifestErr string
}

func (f fakeReportSource) ReportTargets() ([]ReportTarget, error) { return f.targets, f.targetsErr }
func (f fakeReportSource) SystemdAvailable() bool                 { return f.systemd }
func (f fakeReportSource) ManifestError() string                  { return f.manifestErr }

func decodeReportStrict(t *testing.T, body []byte) Report {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var r Report
	if err := dec.Decode(&r); err != nil {
		t.Fatalf("report does not decode strictly: %v\n%s", err, body)
	}
	return r
}

// TestReportFieldSet pins the report's key set to §5.9 and checks that an
// unconfigured host still sends arrays, never null.
func TestReportFieldSet(t *testing.T) {
	body, err := BuildReport("0.9.0", PolicySnapshot{}, fakeReportSource{}, false)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range raw {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	want := []string{"agent_version", "capability_granted_locally", "cleanup_on_revoke", "config_error", "enabled",
		"env_units", "file_path_prefixes", "protocol", "systemd", "targets", "try_restart_units"}
	if !slices.Equal(keys, want) {
		t.Fatalf("report keys = %v, want %v", keys, want)
	}
	for _, k := range []string{"file_path_prefixes", "env_units", "try_restart_units", "targets"} {
		if string(raw[k]) != "[]" {
			t.Errorf("%s = %s, want []", k, raw[k])
		}
	}
	want1 := `{"protocol":1,"agent_version":"0.9.0","enabled":false,"config_error":"","file_path_prefixes":[],"env_units":[],"try_restart_units":[],"systemd":"unavailable","cleanup_on_revoke":false,"capability_granted_locally":false,"targets":[]}`
	if string(body) != want1 {
		t.Errorf("unconfigured report =\n%s\nwant\n%s", body, want1)
	}
}

func TestReportCarriesThePolicyAndHostState(t *testing.T) {
	snap := PolicySnapshot{Policy: Policy{
		Enabled:          true,
		FilePathPrefixes: []string{"/run/sencai-secrets/", "/srv/app/"},
		EnvUnits:         []string{"app.service", "worker@.service"},
		TryRestartUnits:  []string{"app.service"},
		CleanupOnRevoke:  true,
	}}
	src := fakeReportSource{
		systemd: true,
		targets: []ReportTarget{
			{SecretInjectionID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Generation: 7, State: TargetPresent},
			{SecretInjectionID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Generation: 2, State: TargetMissing},
		},
	}
	body, err := BuildReport("0.9.0", snap, src, true)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"protocol":1,"agent_version":"0.9.0","enabled":true,"config_error":"","file_path_prefixes":["/run/sencai-secrets/","/srv/app/"],"env_units":["app.service","worker@.service"],"try_restart_units":["app.service"],"systemd":"available","cleanup_on_revoke":true,"capability_granted_locally":true,"targets":[{"secret_injection_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","generation":7,"state":"present"},{"secret_injection_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","generation":2,"state":"missing"}]}`
	if string(body) != want {
		t.Errorf("report =\n%s\nwant\n%s", body, want)
	}
	decodeReportStrict(t, body)
}

// TestReportConfigErrorPrecedence: the policy's error wins, then the
// manifest's; an unreadable manifest never leaves config_error empty.
func TestReportConfigErrorPrecedence(t *testing.T) {
	cases := []struct {
		name string
		snap PolicySnapshot
		src  fakeReportSource
		want string
	}{
		{"policy error wins", PolicySnapshot{ConfigError: "policy file must be owned by root"},
			fakeReportSource{manifestErr: ManifestUnreadableError, targetsErr: ErrManifestUnreadable}, "policy file must be owned by root"},
		{"manifest error when the policy is fine", PolicySnapshot{Policy: Policy{Enabled: true}},
			fakeReportSource{manifestErr: ManifestUnreadableError, targetsErr: ErrManifestUnreadable}, ManifestUnreadableError},
		{"targets error alone", PolicySnapshot{Policy: Policy{Enabled: true}},
			fakeReportSource{targetsErr: errors.New("boom")}, ManifestUnreadableError},
		{"nothing wrong", PolicySnapshot{Policy: Policy{Enabled: true}}, fakeReportSource{}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, err := BuildReport("v", tc.snap, tc.src, true)
			if err != nil {
				t.Fatal(err)
			}
			r := decodeReportStrict(t, body)
			if r.ConfigError != tc.want {
				t.Errorf("config_error = %q, want %q", r.ConfigError, tc.want)
			}
			if r.Enabled != tc.snap.Policy.Enabled {
				t.Errorf("enabled = %v, want the policy's %v", r.Enabled, tc.snap.Policy.Enabled)
			}
			if tc.src.targetsErr != nil && len(r.Targets) != 0 {
				t.Errorf("targets = %v after a manifest error", r.Targets)
			}
		})
	}
}

func TestReportBoundsItsFields(t *testing.T) {
	long := strings.Repeat("v", 200) + "\nsecond line"
	snap := PolicySnapshot{ConfigError: strings.Repeat("e", 400)}
	body, err := BuildReport(long, snap, fakeReportSource{}, false)
	if err != nil {
		t.Fatal(err)
	}
	r := decodeReportStrict(t, body)
	if len(r.AgentVersion) > 64 || strings.ContainsAny(r.AgentVersion, "\n\r") {
		t.Errorf("agent_version not bounded to one line of 64 bytes: %q", r.AgentVersion)
	}
	if len(r.ConfigError) > MaxConfigErrorBytes {
		t.Errorf("config_error is %d bytes", len(r.ConfigError))
	}

	var many []ReportTarget
	for i := 0; i < 600; i++ {
		many = append(many, ReportTarget{SecretInjectionID: fmt.Sprintf("%032d", i), Generation: 1, State: TargetPresent})
	}
	body, err = BuildReport("v", PolicySnapshot{}, fakeReportSource{targets: many}, false)
	if err != nil {
		t.Fatal(err)
	}
	if r := decodeReportStrict(t, body); len(r.Targets) != 500 {
		t.Errorf("targets = %d, want at most 500", len(r.Targets))
	}
}

// TestMaxSizeReportAccepted builds the largest report §5.9 allows and checks
// it fits the limits sencai-backend and agent-gateway enforce: 64 KiB decoded,
// 87 382 base64url characters. With every list at its longest, 500 targets do
// not fit (the contract's size estimate assumed short lists), so the report
// trims targets — present ones first — and keeps every policy list whole.
func TestMaxSizeReportAccepted(t *testing.T) {
	var prefixes []string
	for i := 0; i < maxPolicyPrefixes; i++ {
		p := fmt.Sprintf("/srv/%02d-%s/", i, strings.Repeat("p", 246))
		if len(p) != 255 {
			t.Fatalf("prefix is %d bytes, want 255", len(p))
		}
		prefixes = append(prefixes, p)
	}
	var units, tryUnits []string
	for i := 0; i < maxPolicyUnits; i++ {
		units = append(units, fmt.Sprintf("u%02d%s.service", i, strings.Repeat("x", 240-3-len(".service"))))
		tryUnits = append(tryUnits, units[i])
	}
	var targets []ReportTarget
	for i := 0; i < maxReportTargets; i++ {
		state := TargetPresent
		if i%10 == 0 {
			state = TargetModified
		}
		targets = append(targets, ReportTarget{SecretInjectionID: fmt.Sprintf("%032d", i), Generation: 4294967295, State: state})
	}
	snap := PolicySnapshot{Policy: Policy{Enabled: true, FilePathPrefixes: prefixes, EnvUnits: units, TryRestartUnits: tryUnits, CleanupOnRevoke: true}}
	src := fakeReportSource{systemd: true, targets: targets}

	body, err := BuildReport(strings.Repeat("9", 64), snap, src, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) > MaxReportBytes {
		t.Fatalf("report is %d bytes, more than %d", len(body), MaxReportBytes)
	}
	if n := len(base64.RawURLEncoding.EncodeToString(body)); n > 87382 {
		t.Fatalf("report_b64 is %d characters, more than 87382", n)
	}
	r := decodeReportStrict(t, body)
	if len(r.FilePathPrefixes) != maxPolicyPrefixes || len(r.EnvUnits) != maxPolicyUnits || len(r.TryRestartUnits) != maxPolicyUnits {
		t.Error("a policy list was trimmed; only targets may be")
	}
	if len(r.Targets) == 0 || len(r.Targets) >= maxReportTargets {
		t.Fatalf("targets = %d; expected a trimmed, non-empty list for this worst case", len(r.Targets))
	}
	modified := 0
	for i, tg := range r.Targets {
		if tg.State == TargetModified {
			modified++
		}
		if i > 0 && r.Targets[i-1].SecretInjectionID >= tg.SecretInjectionID {
			t.Fatal("kept targets are not sorted by injection id")
		}
	}
	if modified != 50 {
		t.Errorf("kept %d of 50 modified targets; non-present targets must be kept first", modified)
	}
	t.Logf("worst-case report: %d bytes, %d of %d targets kept", len(body), len(r.Targets), maxReportTargets)

	// A realistic host (short names) keeps every target.
	snap.Policy.FilePathPrefixes = []string{"/run/sencai-secrets/"}
	snap.Policy.EnvUnits = []string{"app.service"}
	snap.Policy.TryRestartUnits = nil
	body, err = BuildReport("0.9.0", snap, src, true)
	if err != nil {
		t.Fatal(err)
	}
	if r := decodeReportStrict(t, body); len(r.Targets) != maxReportTargets {
		t.Errorf("realistic report kept %d of %d targets", len(r.Targets), maxReportTargets)
	}
}
