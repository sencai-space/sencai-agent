package whitelist_test

import (
	"testing"

	"github.com/sencai/sencai-agent/internal/whitelist"
)

func TestCheck(t *testing.T) {
	cases := []struct {
		cmd     string
		allowed bool
	}{
		{"monitor", true},
		{"patch_management:apply", true},
		{"exec:arbitrary", false},
		{"fs:write", false},
		{"MONITOR", true}, // case-insensitive
		{"unknown:command", false},
		{"agent:update", true},
		{"inventory:scan", true},
		{"cis:scan", true},
		{"log_shipping:system", true},
		{"", false},
		{"  monitor  ", true}, // whitespace trimmed
	}
	for _, tc := range cases {
		err := whitelist.Check(tc.cmd)
		if tc.allowed && err != nil {
			t.Errorf("Check(%q) denied but expected allowed: %v", tc.cmd, err)
		}
		if !tc.allowed && err == nil {
			t.Errorf("Check(%q) allowed but expected denied", tc.cmd)
		}
	}
}

func TestIsDenied(t *testing.T) {
	if whitelist.IsDenied("monitor") {
		t.Error("IsDenied('monitor') should be false")
	}
	if !whitelist.IsDenied("exec:arbitrary") {
		t.Error("IsDenied('exec:arbitrary') should be true")
	}
}

func TestErrDenied(t *testing.T) {
	err := whitelist.Check("bad:command")
	if err == nil {
		t.Fatal("expected error for bad:command")
	}
	var denied *whitelist.ErrDenied
	ok := false
	if de, cast := err.(*whitelist.ErrDenied); cast {
		denied = de
		ok = true
	}
	if !ok || denied == nil {
		t.Fatalf("expected *ErrDenied, got %T: %v", err, err)
	}
	if denied.Command != "bad:command" {
		t.Errorf("ErrDenied.Command = %q, want %q", denied.Command, "bad:command")
	}
}
