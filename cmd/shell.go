package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/shell"
)

// The local side of the interactive terminal (OPS-125): `sencai-agent shell status` shows the host's policy
// and the running sessions, `sencai-agent shell kill` ends one or all of them. It talks to no server and
// needs no running agent: the policy is a file, the sessions are listed in /run/sencai-agent/shell and a
// session is a transient systemd unit, which this command can stop itself.

var shellCmd = &cobra.Command{
	Use:   "shell",
	Short: "Shows and ends interactive terminal sessions on this host",
	Long: "The interactive terminal needs three things: the capability \"shell\" for this agent, a signed command from\n" +
		"the platform for one person, and /etc/sencai-agent/shell.yaml on this host, which maps that person to a\n" +
		"local account. This command shows the policy and the running sessions and can end them.",
}

var shellStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Shows the shell policy of this host and the running sessions",
	Args:  cobra.NoArgs,
	RunE:  runShellStatus,
}

var shellKillAll bool

var shellKillCmd = &cobra.Command{
	Use:   "kill [session-id | --all]",
	Short: "Ends one terminal session, or all of them (root only)",
	Args:  cobra.MaximumNArgs(1),
	RunE:  runShellKill,
}

func init() {
	shellKillCmd.Flags().BoolVar(&shellKillAll, "all", false, "end every session")
	shellCmd.AddCommand(shellStatusCmd, shellKillCmd)
	rootCmd.AddCommand(shellCmd)
}

func runShellStatus(cmd *cobra.Command, args []string) error {
	granted := ""
	if cfg != nil {
		caps := cfg.Capabilities
		if in := fleetsig.Inspect(stateDir(), cfg.CommandSigning, time.Now()); in.Enforce {
			caps = in.EffectiveCaps
		}
		granted = "no"
		for _, c := range caps {
			if c == "shell" {
				granted = "yes"
			}
		}
	}
	snap := shell.NewPolicyLoader().Load()
	recs := shell.Records{Dir: shell.RecordDir}.List()
	printShellStatus(cmd.OutOrStdout(), snap, granted, recs, unitActive)
	return nil
}

// printShellStatus writes the report. alive tells whether the unit of a systemd session still runs.
func printShellStatus(w io.Writer, snap shell.Snapshot, capability string, recs []shell.Record, alive func(unit string) bool) {
	fmt.Fprintf(w, "policy_file:     %s\n", shell.PolicyPath)
	switch {
	case snap.Err != "":
		fmt.Fprintf(w, "policy:          DISABLED, the file is not usable: %s\n", snap.Err)
	case !snap.Policy.Enabled:
		fmt.Fprintf(w, "policy:          disabled (absent or enabled: false)\n")
	default:
		fmt.Fprintf(w, "policy:          enabled\n")
	}
	if snap.Err == "" && snap.Policy.MaxSessions > 0 { // the limits of a file that exists
		p := snap.Policy
		fmt.Fprintf(w, "mapped_people:   %d (local accounts: %s)\n", len(p.Users), orNone(strings.Join(p.MappedAccounts(), ", ")))
		fmt.Fprintf(w, "allow_root:      %v\n", p.AllowRoot)
		fmt.Fprintf(w, "limits:          %d sessions, %d s each, idle %d s\n", p.MaxSessions, p.MaxSessionSeconds, p.IdleSeconds)
	}
	if capability != "" {
		fmt.Fprintf(w, "capability:      shell granted: %s\n", capability)
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].StartedAt.Before(recs[j].StartedAt) })
	fmt.Fprintf(w, "sessions:        %d\n", len(recs))
	for _, r := range recs {
		state := "running"
		if r.Unit != "" && alive != nil && !alive(r.Unit) {
			state = "stale (unit is gone)"
		}
		fmt.Fprintf(w, "  %s  user=%s  by=%s  email=%s  since=%s  until<=%s  %s\n", r.SID, r.User, r.By, r.Email,
			r.StartedAt.Format(time.RFC3339), r.MaxUntil.Format(time.RFC3339), state)
	}
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

var reShellUnit = regexp.MustCompile(`^sencai-shell-[a-z0-9]{24,32}\.service$`)

func systemctlOut(args ...string) (string, error) {
	p, err := shell.LookPath("systemctl")
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, p, args...)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, err := c.Output()
	return string(out), err
}

func unitActive(unit string) bool {
	out, _ := systemctlOut("show", "--property=ActiveState", "--", unit)
	st := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), "ActiveState="))
	return st == "active" || st == "activating" || st == "deactivating"
}

func runShellKill(cmd *cobra.Command, args []string) error {
	if os.Geteuid() != 0 {
		return errors.New("shell kill must run as root")
	}
	if shellKillAll == (len(args) == 1) {
		return errors.New("give a session id or --all")
	}
	w := cmd.OutOrStdout()
	recs := shell.Records{Dir: shell.RecordDir}
	targets := map[string]string{} // sid -> unit ("" = not in a record)
	if shellKillAll {
		for _, r := range recs.List() {
			targets[r.SID] = r.Unit
		}
		// Also the units whose agent is gone and whose record is gone with it.
		if out, err := systemctlOut("list-units", "--plain", "--no-legend", "--all", "sencai-shell-*.service"); err == nil {
			for _, l := range strings.Split(out, "\n") {
				f := strings.Fields(l)
				if len(f) > 0 && reShellUnit.MatchString(f[0]) {
					sid := strings.TrimSuffix(strings.TrimPrefix(f[0], "sencai-shell-"), ".service")
					targets[sid] = f[0]
				}
			}
		}
	} else {
		sid := args[0]
		if !regexp.MustCompile(`^[a-z0-9]{24,32}$`).MatchString(sid) {
			return errors.New("that is not a session id")
		}
		targets[sid] = ""
		for _, r := range recs.List() {
			if r.SID == sid {
				targets[sid] = r.Unit
			}
		}
		if targets[sid] == "" {
			targets[sid] = shell.UnitName(sid) + ".service"
		}
	}
	if len(targets) == 0 {
		fmt.Fprintln(w, "no sessions")
		return nil
	}
	var failed bool
	for sid, unit := range targets {
		// The marker lets a running agent report why the session ended; stopping the unit makes it end now even
		// when the agent is not running.
		if err := recs.MarkKill(sid); err != nil {
			fmt.Fprintf(w, "%s: could not mark: %v\n", sid, err)
		}
		if unit != "" && reShellUnit.MatchString(unit) {
			if _, err := systemctlOut("stop", "--", unit); err != nil {
				fmt.Fprintf(w, "%s: systemctl stop %s failed: %v\n", sid, unit, err)
				failed = true
				continue
			}
		}
		fmt.Fprintf(w, "%s: ended\n", sid)
	}
	if failed {
		return errors.New("some sessions could not be stopped")
	}
	return nil
}
