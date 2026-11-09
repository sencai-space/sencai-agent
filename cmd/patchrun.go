package cmd

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/sencai/sencai-agent/internal/patchjournal"
	"github.com/sencai/sencai-agent/internal/patchv2"
)

// patchRunCmd is the helper of a patch_apply (fix-design 8.5.2, 8.5.3). It is not meant to be
// run by hand: the agent starts it, detached, for a command it has verified, with a spec file
// it wrote. It is hidden for that reason, and it refuses to run unless the spec is a
// root-owned 0600 file in the patch directory that is not older than five minutes.
var patchRunCmd = &cobra.Command{
	Use:    "patch-run",
	Short:  "Runs one verified patch_apply (started by the agent, not by hand)",
	Hidden: true,
	// The configuration is not needed and must not be able to stop an apply that is already
	// half done: skip the root command's loading of config.yaml.
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error { return nil },
	RunE:              runPatchRun,
}

var patchRunSpec string

func init() {
	patchRunCmd.Flags().StringVar(&patchRunSpec, "spec", "", "path of the <cid>.spec.json written by the agent")
	_ = patchRunCmd.MarkFlagRequired("spec")
	rootCmd.AddCommand(patchRunCmd)
}

func runPatchRun(cmd *cobra.Command, args []string) error {
	// The patch directory is next to the config file, exactly where the agent put it; a spec
	// anywhere else is refused by the helper.
	dir := patchjournal.NewDir(filepath.Join(filepath.Dir(configPath), patchjournal.DirName), uint32(os.Geteuid()), nil)
	h := patchv2.NewHelper(dir)
	if code := h.Main(patchRunSpec); code != 0 {
		// A non-zero exit means no final result could be written; the agent synthesises
		// "interrupted" once it has proved this process dead.
		return fmt.Errorf("patch-run: no final result was written (code %d)", code)
	}
	return nil
}
