package ws

import (
	"context"
	"encoding/base64"
	"log"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/shell"
)

// The interactive terminal (OPS-125, docs/AGENT-SHELL-PROTOCOL.md). This file is the glue between the
// verified signed commands shell_open and shell_close and internal/shell.Manager, which holds the sessions.
//
// A shell_open reaches internal/shell only after the verifier accepted the envelope (signature, single use,
// 60 seconds, the agent, no update in progress). The Manager then applies the second layer on its own: the
// capability "shell" as effectiveCaps() sees it, and the host's shell.yaml. The platform's grant alone never
// opens a shell.

const (
	// CapabilityShell is the capability that gates the interactive terminal.
	CapabilityShell = "shell"
	// shellEndWait is how long the agent waits for its sessions to end before it goes on (revoke, update, exit).
	shellEndWait = 15 * time.Second
)

// initShell builds the session manager of this client.
func (c *Client) initShell() {
	c.shell = shell.NewManager(shell.Config{
		AgentID:           c.cfg.AgentID,
		Policy:            shell.NewPolicyLoader(),
		Spawner:           &shell.HostSpawner{},
		Dial:              c.dialShell,
		Signer:            c.proofSigner,
		CapabilityGranted: func() bool { return hasCapability(c.effectiveCaps(), CapabilityShell) },
		OnChange:          c.kickStatus,
		Records:           shell.Records{Dir: shell.RecordDir},
		Logf:              log.Printf,
	})
}

// dialShell opens the data connection of a session: wss://<gateway>/shell/<sid> with the dialer of the control
// connection, that is the same client certificate, the same pinned gateway CA and the same proxy settings.
func (c *Client) dialShell(ctx context.Context, sid string) (shell.Conn, error) {
	u, err := deriveGatewayURL(c.cfg.GatewayURL, "/shell/"+sid)
	if err != nil {
		return nil, err
	}
	return shell.DialStream(ctx, c.currentDialer(), u)
}

// handleShellOpen starts a session from a verified shell_open. It returns at once.
func (c *Client) handleShellOpen(cmd *fleetsig.Command, a fleetsig.ShellOpenArgs) {
	if c.shell == nil {
		log.Printf("ws: shell_open ignored: the interactive shell is not initialised")
		return
	}
	pub, err := base64.RawURLEncoding.Strict().DecodeString(a.RelayPub)
	if err != nil || len(pub) != shell.PubLen {
		log.Printf("ws: shell_open sid=%q ignored: relay_pub is not a 32 byte key", trimLog(a.SID))
		return
	}
	c.shell.Open(shell.OpenRequest{
		SID: a.SID, RelayPub: pub, Email: a.Email, Sub: cmd.By.Sub,
		Cols: uint16(a.Cols), Rows: uint16(a.Rows), MaxS: a.MaxS, IdleS: a.IdleS,
	})
}

// handleShellClose ends one session or every session. It is not drain-gated: it only ever stops things.
func (c *Client) handleShellClose(a fleetsig.ShellCloseArgs) {
	if c.shell == nil {
		return
	}
	code, ok := shell.CodeForCloseReason(a.Reason)
	if !ok {
		code = shell.CodeAdmin
	}
	log.Printf("ws: shell_close sid=%q reason=%q", trimLog(a.SID), trimLog(a.Reason))
	c.shell.Close(a.SID, code)
}

// shellCapabilityChanged ends every session when the capability "shell" is no longer in force. The call does not
// wait: the sessions end on their own goroutines and tell the relay why.
func (c *Client) shellCapabilityChanged() {
	if c.shell == nil || hasCapability(c.effectiveCaps(), CapabilityShell) {
		return
	}
	c.shell.Close("*", shell.CodeCapabilityRevoked)
}

// shellCloseAll ends every session and waits for the units to stop. stop makes the manager refuse new sessions
// from now on (revoke, shutdown).
func (c *Client) shellCloseAll(code uint16, stop bool) {
	if c.shell == nil {
		return
	}
	c.shell.CloseAll(code, shellEndWait, stop)
}

func (c *Client) shellStart() {
	if c.shell != nil {
		c.shell.Recover()
	}
}

func (c *Client) shellShutdown() { c.shellCloseAll(shell.CodeAgentShutdown, true) }

// statusFrame is the command_status frame plus the informative state of the local shell policy. The backend
// shows it ("shell ready", "no accounts mapped"); it is never used to authorise anything and carries no name,
// address or key of the policy's users.
type statusFrame struct {
	fleetsig.Status
	Shell *shell.Status `json:"shell,omitempty"`
}

func (c *Client) statusFrame() any {
	f := statusFrame{Status: c.fleet.Status(c.agentVersion)}
	if c.shell != nil {
		st := c.shell.PolicyStatus()
		f.Shell = &st
	}
	return f
}
