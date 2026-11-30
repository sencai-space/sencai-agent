package cmd

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/shell"
)

func TestShellStatusReport(t *testing.T) {
	pol, err := shell.ParsePolicy([]byte("enabled: true\nusers:\n  a@b.cz: alice\n  c@d.cz: bob\nmax_sessions: 3\n"))
	if err != nil {
		t.Fatal(err)
	}
	started := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	recs := []shell.Record{
		{SID: "cksessionaaaaaaaaaaaaaaaa", Unit: "sencai-shell-cksessionaaaaaaaaaaaaaaaa.service", Mode: "systemd", User: "alice", By: "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", Email: "a@b.cz", StartedAt: started, MaxUntil: started.Add(time.Hour)},
		{SID: "cksessionbbbbbbbbbbbbbbbb", Unit: "sencai-shell-cksessionbbbbbbbbbbbbbbbb.service", Mode: "systemd", User: "bob", By: "x", Email: "c@d.cz", StartedAt: started.Add(time.Minute), MaxUntil: started.Add(time.Hour)},
	}
	var out bytes.Buffer
	printShellStatus(&out, shell.Snapshot{Policy: pol}, "yes", recs, func(unit string) bool { return strings.Contains(unit, "aaaa") })
	got := out.String()
	for _, want := range []string{
		"policy:          enabled", "mapped_people:   2 (local accounts: alice, bob)", "allow_root:      false",
		"3 sessions", "shell granted: yes", "sessions:        2",
		"cksessionaaaaaaaaaaaaaaaa  user=alice", "stale (unit is gone)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestShellStatusSaysWhyAFileIsUnusable(t *testing.T) {
	var out bytes.Buffer
	printShellStatus(&out, shell.Snapshot{Err: "policy file must be owned by root"}, "", nil, nil)
	got := out.String()
	if !strings.Contains(got, "DISABLED, the file is not usable: policy file must be owned by root") || strings.Contains(got, "mapped_people") {
		t.Fatalf("%s", got)
	}
	out.Reset()
	printShellStatus(&out, shell.Snapshot{}, "", nil, nil)
	if !strings.Contains(out.String(), "disabled (absent or enabled: false)") {
		t.Fatalf("%s", out.String())
	}
}

func TestShellKillNeedsRootAndAnArgument(t *testing.T) {
	// whatever the euid of the test, a bad invocation never reaches systemctl
	shellKillAll = false
	if err := runShellKill(shellKillCmd, nil); err == nil {
		t.Fatal("kill without an argument must fail")
	}
	shellKillAll = true
	if err := runShellKill(shellKillCmd, []string{"x"}); err == nil {
		t.Fatal("kill --all with an argument must fail")
	}
	shellKillAll = false
	if err := runShellKill(shellKillCmd, []string{"../../etc/passwd"}); err == nil {
		t.Fatal("a path was taken for a session id")
	}
}
