package cmd

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

var signingCmd = &cobra.Command{
	Use:   "signing",
	Short: "Signed command verification: status, local reset, self-test",
	Long: "The agent executes privileged commands from agent-gateway only inside an envelope signed by a key it trusts " +
		"(see internal/fleetsig). These subcommands inspect and, for diagnostics, reset that state. They are local " +
		"and need root; no remote message can run them.",
}

var (
	signingResetYes    bool
	signingResetUnlock bool
)

var signingStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Shows the signing mode, the latch, the trusted keys and the verified capabilities",
	RunE:  runSigningStatus,
}

var signingResetCmd = &cobra.Command{
	Use:   "reset",
	Short: "Clears the replay memory, version marks, leases and fence (NOT revocations, epoch or the latch)",
	Long: "Local diagnostics only. Clears the seen set, version high-water marks, capability and probe leases, " +
		"the quarantine order and the fence. It KEEPS the trust state (revoked keys, epoch, added keys), the " +
		"organisation pin, the minimum version and the one-way latch, so a leaked and revoked key stays revoked " +
		"and unsigned frames stay refused. It is not a repair: it adds no key and cannot cure a locked-out agent. " +
		"The agent service must be stopped (it holds the state). --unlock additionally removes the latch and lets " +
		"an agent in \"auto\" mode accept unsigned frames again until the next signed command; use it knowingly.",
	RunE: runSigningReset,
}

var signingSelftestCmd = &cobra.Command{
	Use:   "selftest",
	Short: "Checks that this build can verify signed commands (keys, known-answer vector, state directory, clock)",
	RunE:  runSigningSelftest,
}

func init() {
	signingResetCmd.Flags().BoolVar(&signingResetYes, "yes", false, "do not ask for confirmation")
	signingResetCmd.Flags().BoolVar(&signingResetUnlock, "unlock", false, "ALSO remove the latch (the agent may accept unsigned frames again in auto mode)")
	signingCmd.AddCommand(signingStatusCmd, signingResetCmd, signingSelftestCmd)
	rootCmd.AddCommand(signingCmd)
}

// stateDir is the directory next to the config file that holds the command state.
func stateDir() string { return filepath.Dir(configPath) }

func configuredSigningMode() string {
	if cfg == nil {
		return ""
	}
	return cfg.CommandSigning
}

func runSigningStatus(cmd *cobra.Command, args []string) error {
	in := fleetsig.Inspect(stateDir(), configuredSigningMode(), time.Now())
	fmt.Printf("command_signing:   %s", in.Mode)
	if !in.ModeRecognised {
		fmt.Printf("  (the configured value %q is not recognised; behaving as required)", configuredSigningMode())
	}
	fmt.Println()
	fmt.Printf("enforced:          %v\n", in.Enforce)
	fmt.Printf("latch:             %v\n", in.Latched)
	if in.AutoSunsetUnix > 0 {
		fmt.Printf("auto sunset:       %s\n", time.Unix(in.AutoSunsetUnix, 0).UTC().Format(time.RFC3339))
	} else {
		fmt.Printf("auto sunset:       none (this build was not stamped with one)\n")
	}
	if in.KeysError != nil {
		fmt.Printf("compiled-in keys:  UNUSABLE (%v)\n", in.KeysError)
	} else if in.DevReference {
		fmt.Printf("compiled-in keys:  DEV REFERENCE BUILD — production roots + bootstrap key + dev key %.16s… + %d DEV TRUST ROOTS — dev machines only\n", fleetsig.DevReferenceKID(), len(fleetsig.DevRootKIDs()))
	} else if in.TestKeys {
		fmt.Printf("compiled-in keys:  TEST KEYS — not a production build\n")
	} else {
		fmt.Printf("compiled-in keys:  production\n")
	}
	switch {
	case in.StateError != nil:
		fmt.Printf("state:             unreadable (%v)\n", in.StateError)
	case in.State == nil:
		fmt.Printf("state:             none yet\n")
	default:
		st := in.State
		fmt.Printf("state:             epoch=%d min_version=%q fence=%d revoked=%d added_keys=%d seen=%d\n",
			st.Trust.Epoch, st.MinVersion, st.Fence, len(st.Trust.Revoked), len(st.Trust.Extra), len(st.Seen))
		fmt.Printf("gateway CA set:    epoch=%d certificates=%d last_root=%.16s\n", st.GatewayCA.Epoch, len(st.GatewayCA.Set), st.GatewayCA.LastRoot)
		for _, k := range []string{fleetsig.KindCaps, fleetsig.KindProbes} {
			if hw, ok := st.HW[k]; ok {
				fmt.Printf("  %-6s ver=%d signed by %.16s…\n", k, hw, st.HWKid[k])
			}
		}
	}
	for _, kid := range in.TrustedKIDs {
		fmt.Printf("trusted command key: %.16s…\n", kid)
	}
	if in.Enforce {
		fmt.Printf("verified capabilities: %s\n", strings.Join(in.EffectiveCaps, ", "))
	} else {
		fmt.Printf("capabilities:      from config.yaml (legacy, unsigned) until the first signed command\n")
	}
	return nil
}

func runSigningReset(cmd *cobra.Command, args []string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("signing reset needs root")
	}
	if !signingResetYes {
		fmt.Printf("This clears the replay memory and leases of %s", stateDir())
		if signingResetUnlock {
			fmt.Printf(" AND removes the signing latch")
		}
		fmt.Printf(".\nType yes to continue: ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != "yes" {
			return fmt.Errorf("aborted")
		}
	}
	store := fleetsig.NewFileStore(stateDir())
	release, err := store.LockProcess()
	if err != nil {
		return fmt.Errorf("%w — stop the agent first (systemctl stop sencai-agent)", err)
	}
	defer release()
	defer store.Close()

	st, info, err := store.Load()
	if err != nil {
		return err
	}
	if info.Reset {
		fmt.Fprintln(os.Stderr, "the state file was damaged and has been set aside; a fresh one was created")
	}
	fleetsig.ResetLocal(st)
	if err := store.Save(st); err != nil {
		return err
	}
	fmt.Println("cleared: seen set, version marks, leases, quarantine order, fence (kept: revocations, epoch, added keys, latch)")
	if signingResetUnlock {
		fmt.Fprintln(os.Stderr, "WARNING: removing the signing latch — this agent will accept unsigned privileged frames again (auto mode) until it verifies the next signed command")
		if err := store.RemoveLock(); err != nil {
			return err
		}
		fmt.Println("latch removed")
	}
	return nil
}

func runSigningSelftest(cmd *cobra.Command, args []string) error {
	res, err := fleetsig.SelfTest(stateDir())
	for _, c := range res.Checks {
		fmt.Println(c)
	}
	if err != nil {
		fmt.Println("FAIL", err)
		return err
	}
	fmt.Println("selftest passed")
	return nil
}
