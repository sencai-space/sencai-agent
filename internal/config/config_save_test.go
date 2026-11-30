package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testConfig(version string) *Config {
	return &Config{GatewayURL: "https://gateway.example:4400/" + version}
}

func TestSaveReplacesTheFileAndKeepsItReadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent", "config.yaml")
	if err := Save(path, testConfig("one")); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, testConfig("two")); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(got.GatewayURL, "/two") {
		t.Fatalf("expected the second save, got %q", got.GatewayURL)
	}
	assertNoTempFiles(t, filepath.Dir(path))
}

func TestInterruptedSaveLeavesTheOriginalFileWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := Save(path, testConfig("original")); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// the write is cut off at the last step: the new content was written to the temporary file but never put in place
	orig := renameFile
	renameFile = func(string, string) error { return errors.New("simulated crash before the rename") }
	defer func() { renameFile = orig }()

	if err := Save(path, testConfig("replacement-that-must-not-appear")); err == nil {
		t.Fatal("Save must report the failed write")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("the original config changed:\nbefore: %q\nafter:  %q", before, after)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("the original config no longer loads: %v", err)
	}
	assertNoTempFiles(t, filepath.Dir(path))
}

func TestSaveKeepsThePermissionsOfAnExistingFileAndCreatesNewOnesAs0600(t *testing.T) {
	dir := t.TempDir()
	fresh := filepath.Join(dir, "fresh.yaml")
	if err := Save(fresh, testConfig("a")); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(fresh); st.Mode().Perm() != 0o600 {
		t.Fatalf("a new config must be 0600, got %v", st.Mode().Perm())
	}

	existing := filepath.Join(dir, "existing.yaml")
	if err := os.WriteFile(existing, []byte("gateway_url: https://old.example\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(existing, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := Save(existing, testConfig("b")); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(existing); st.Mode().Perm() != 0o640 {
		t.Fatalf("an existing config must keep its permissions, got %v", st.Mode().Perm())
	}
}

func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("leftover temporary file %s", e.Name())
		}
	}
}
