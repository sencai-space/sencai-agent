// Package quarantine implements network isolation of THIS agent's own host
// (F2.FLEET.08), by inserting/removing a tagged iptables OUTPUT DROP rule.
//
// Provenance: the mechanism (iptables OUTPUT DROP + per-agent comment tag
// used to unambiguously find the rule again) was originally written in
// agent-gateway's internal/quarantine package, but that copy has zero
// callers and — more importantly — runs the commands on the GATEWAY's own
// host, which can only ever isolate the gateway itself, never a compromised
// customer fleet host (see agent-gateway's SEC-168 comment on why its
// bridge() read-loop treats an agent-originated "quarantine"/
// "quarantine_release" frame as informational-only and refuses to act on
// it locally). Real host isolation has to run on the host being isolated —
// this agent — so the mechanism is reimplemented here, invoked from the
// agent's own WS server-push handler instead.
//
// Security model:
//   - Only supported on Linux. Non-Linux platforms return an explanatory
//     error without attempting any system modification.
//   - Both SetQuarantine and ReleaseQuarantine run `iptables` directly (no
//     `sudo` wrapper — unlike agent-gateway's copy, sencai-agent's systemd
//     unit already runs the whole process as root with CAP_NET_ADMIN, see
//     systemd/sencai-agent.service and this repo's CLAUDE.md "Běh jako
//     root"). If iptables is missing or the invocation fails (including
//     permission errors, e.g. if the process is ever run as non-root), the
//     error is returned to the caller — never silently swallowed into a
//     false "success".
//   - Both functions are idempotent: they first inspect the live OUTPUT
//     chain and no-op if the desired state (rule present / rule absent) is
//     already reached. This matters more than it looks — iptables -I would
//     happily insert a second identical DROP rule on a repeated
//     SetQuarantine call, and a single ReleaseQuarantine only ever removes
//     ONE matching rule per invocation (`-D` behaviour), so without the
//     idempotency check here two quarantine calls followed by one release
//     call would leave the host silently still isolated.
//   - Existence is determined by listing the real live chain (`iptables -S
//     OUTPUT`) and searching for the comment tag verbatim, NOT by relying
//     on `iptables -C`'s exit code. `-C`'s exit status does not reliably
//     distinguish "rule absent" from "some other error" (bad syntax,
//     permission denied) across iptables versions/distros — a failure to
//     list the chain at all is always surfaced as an error, never silently
//     read as "not quarantined".
//   - The comment tag "sencai-quarantine-<agentID>" is the sole identifier
//     used to find/remove the rule; agentID is this agent's own
//     sencai-backend documentId (from config.Config.AgentID).
package quarantine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// cmdTimeout bounds every individual iptables invocation.
const cmdTimeout = 10 * time.Second

// iptablesBin is the executable invoked for every iptables operation.
// Overridable in tests (same package) to stand in a fake script for the
// real binary, so tests never depend on the actual host having iptables,
// root, or NET_ADMIN.
var iptablesBin = "iptables"

// goos is runtime.GOOS, indirected so tests can simulate a non-Linux
// platform without needing OS-specific build tags.
var goos = runtime.GOOS

func commentTag(agentID string) string {
	return "sencai-quarantine-" + agentID
}

func checkLinux() error {
	if goos != "linux" {
		return fmt.Errorf("quarantine: only supported on Linux, current OS=%s", goos)
	}
	return nil
}

// ruleExists returns whether the OUTPUT DROP rule tagged for agentID is
// currently present. A non-nil error means the current state could not be
// determined at all (missing binary, permission denied, ...) — callers
// must treat that as a hard failure, never as "rule absent".
func ruleExists(ctx context.Context, agentID string) (bool, error) {
	cmd := exec.CommandContext(ctx, iptablesBin, "-S", "OUTPUT")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return false, fmt.Errorf("iptables -S OUTPUT failed: %w (stderr: %s)",
			err, strings.TrimSpace(stderr.String()))
	}
	return strings.Contains(stdout.String(), commentTag(agentID)), nil
}

// SetQuarantine activates network isolation of this host by inserting an
// iptables OUTPUT DROP rule tagged with agentID's comment. Idempotent: a
// second call while already quarantined is a no-op. Returns an error if the
// platform is not Linux, agentID is empty, or the iptables invocation
// (listing or inserting) fails for any reason.
func SetQuarantine(agentID string) error {
	if err := checkLinux(); err != nil {
		return err
	}
	if agentID == "" {
		return errors.New("quarantine: agentID must not be empty")
	}

	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()

	exists, err := ruleExists(ctx, agentID)
	if err != nil {
		return fmt.Errorf("quarantine: unable to determine current state for agent %s: %w", agentID, err)
	}
	if exists {
		return nil
	}

	cmd := exec.CommandContext(ctx, iptablesBin,
		"-I", "OUTPUT",
		"-j", "DROP",
		"-m", "comment",
		"--comment", commentTag(agentID),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("quarantine: iptables INSERT failed for agent %s: %w (output: %s)",
			agentID, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ReleaseQuarantine removes the iptables OUTPUT DROP rule previously added
// by SetQuarantine. Idempotent: if no such rule currently exists (already
// released, or never quarantined), this is a no-op success, not an error —
// a caller retrying a release (e.g. after a dropped WS connection) must
// never see a spurious failure. Returns an error if the platform is not
// Linux, agentID is empty, or the iptables invocation (listing or
// deleting) fails for any reason other than the rule already being gone.
func ReleaseQuarantine(agentID string) error {
	if err := checkLinux(); err != nil {
		return err
	}
	if agentID == "" {
		return errors.New("quarantine: agentID must not be empty")
	}

	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()

	exists, err := ruleExists(ctx, agentID)
	if err != nil {
		return fmt.Errorf("quarantine: unable to determine current state for agent %s: %w", agentID, err)
	}
	if !exists {
		return nil
	}

	cmd := exec.CommandContext(ctx, iptablesBin,
		"-D", "OUTPUT",
		"-j", "DROP",
		"-m", "comment",
		"--comment", commentTag(agentID),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("quarantine: iptables DELETE failed for agent %s: %w (output: %s)",
			agentID, err, strings.TrimSpace(string(out)))
	}
	return nil
}
