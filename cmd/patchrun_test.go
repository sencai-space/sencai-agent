package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPatchRunIsHiddenAndRefusesASpecOutsideThePatchDirectory(t *testing.T) {
	if !patchRunCmd.Hidden {
		t.Fatal("patch-run is started by the agent, not by hand: it must be hidden from help")
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	// a spec that is not in <config dir>/patch
	rootCmd.SetArgs([]string{"patch-run", "--config", cfg, "--spec", filepath.Join(dir, "0123456789abcdef0123456789abcdef.spec.json")})
	defer rootCmd.SetArgs(nil)
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("a spec outside the patch directory must be refused")
	}
	if _, serr := os.Stat(filepath.Join(dir, "patch")); serr == nil {
		t.Fatal("the helper must not create the patch directory")
	}
}

func TestPatchRunNeedsTheSpecFlag(t *testing.T) {
	rootCmd.SetArgs([]string{"patch-run"})
	defer rootCmd.SetArgs(nil)
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("--spec is required")
	}
}
