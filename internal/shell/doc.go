// Package shell holds the interactive terminal session that the agent relays to the platform
// (OPS-125). The normative text is docs/AGENT-SHELL-PROTOCOL.md.
//
// F0 (this state) contains ONLY the pure, side-effect-free parts of the stream protocol: the
// per-session X25519 + HKDF key schedule, the AES-256-GCM frames with their strict sequence
// rules, the grammar of the inner messages, the agent proof and the HELLO_AGENT frame. There is
// no PTY, no policy file, no socket and no goroutine in this package yet, and nothing in the
// agent imports it: the feature does not exist until F2. The golden vectors in
// testdata/shell-stream-vectors-v1.json (identical in ssh-proxy-service) prove that this code
// and the relay's TypeScript implementation agree byte for byte.
package shell
