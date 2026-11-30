// Package shell is the interactive terminal that the agent relays to the platform (OPS-125). The normative text is
// docs/AGENT-SHELL-PROTOCOL.md; the agent's side of it is described in CLAUDE.md, section "Interactive shell".
//
// The pure parts of the stream (key schedule, sealed frames, inner messages, the agent proof) are crypto.go,
// messages.go and proof.go, pinned by the golden vectors in testdata/shell-stream-vectors-v1.json (identical in
// ssh-proxy-service). Around them:
//
//   - policy.go, policy_linux.go: the host's own /etc/sencai-agent/shell.yaml (strict, fail-closed)
//   - users.go: the local account database and /etc/shells
//   - pty_linux.go, spawn_linux.go: the pty and the shell, as a transient systemd unit (or a setsid child without systemd)
//   - session.go: the Manager and the session state machine
//   - stream.go, flow.go: the data connection to the gateway and the credit
//   - records.go: the per-session files the CLI reads
//
// shelltest is the other end for tests.
package shell
