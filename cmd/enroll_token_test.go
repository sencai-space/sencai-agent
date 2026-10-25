package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func noEnv(string) string { return "" }

func envWith(v string) func(string) string {
	return func(k string) string {
		if k == enrollTokenEnv {
			return v
		}
		return ""
	}
}

func collectWarnings() (func(string), *[]string) {
	var got []string
	return func(m string) { got = append(got, m) }, &got
}

func writeTokenFile(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestResolveEnrollToken_FilePreferredAndTrimmed(t *testing.T) {
	warn, warnings := collectWarnings()
	p := writeTokenFile(t, "  tok-from-file\n", 0o600)
	got, err := resolveEnrollToken("tok-from-flag", p, envWith("tok-from-env"), warn)
	if err != nil || got != "tok-from-file" {
		t.Fatalf("got %q err=%v, want tok-from-file", got, err)
	}
	if len(*warnings) != 0 {
		t.Fatalf("a 0600 token file must not warn: %v", *warnings)
	}
}

func TestResolveEnrollToken_EnvBeatsFlag(t *testing.T) {
	warn, warnings := collectWarnings()
	got, err := resolveEnrollToken("tok-from-flag", "", envWith(" tok-from-env "), warn)
	if err != nil || got != "tok-from-env" {
		t.Fatalf("got %q err=%v, want tok-from-env", got, err)
	}
	if len(*warnings) != 0 {
		t.Fatalf("env must not warn: %v", *warnings)
	}
}

func TestResolveEnrollToken_FlagStillWorksButWarns(t *testing.T) {
	warn, warnings := collectWarnings()
	got, err := resolveEnrollToken("tok-from-flag", "", noEnv, warn)
	if err != nil || got != "tok-from-flag" {
		t.Fatalf("got %q err=%v, want tok-from-flag", got, err)
	}
	if len(*warnings) != 1 || !strings.Contains((*warnings)[0], "command line") {
		t.Fatalf("expected one warning about the command line, got %v", *warnings)
	}
	if strings.Contains((*warnings)[0], "tok-from-flag") {
		t.Fatal("the warning must not echo the token")
	}
}

func TestResolveEnrollToken_NothingGivenIsAnError(t *testing.T) {
	warn, _ := collectWarnings()
	if _, err := resolveEnrollToken("", "", noEnv, warn); err == nil {
		t.Fatal("expected an error when no token source is given")
	}
	if _, err := resolveEnrollToken("   ", "", envWith("  "), warn); err == nil {
		t.Fatal("blank sources count as nothing")
	}
}

func TestResolveEnrollToken_BadFilesRefused(t *testing.T) {
	warn, _ := collectWarnings()
	dir := t.TempDir()
	cases := map[string]string{
		"missing":   filepath.Join(dir, "nope"),
		"directory": dir,
		"empty":     writeTokenFile(t, "\n", 0o600),
		"multiline": writeTokenFile(t, "a\nb\n", 0o600),
		"huge":      writeTokenFile(t, strings.Repeat("x", maxEnrollTokenFileBytes+10), 0o600),
	}
	for name, p := range cases {
		if _, err := resolveEnrollToken("tok-from-flag", p, noEnv, warn); err == nil {
			t.Errorf("%s: expected an error — a broken --token-file must not fall back to --token silently", name)
		}
	}
}

func TestResolveEnrollToken_WorldReadableFileWarns(t *testing.T) {
	warn, warnings := collectWarnings()
	p := writeTokenFile(t, "tok", 0o644)
	got, err := resolveEnrollToken("", p, noEnv, warn)
	if err != nil || got != "tok" {
		t.Fatalf("got %q err=%v", got, err)
	}
	if len(*warnings) != 1 || !strings.Contains((*warnings)[0], "readable by other users") {
		t.Fatalf("expected a permissions warning, got %v", *warnings)
	}
}
