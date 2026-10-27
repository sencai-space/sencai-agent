// Package fleetsig verifies the signed command envelopes that sencai-backend
// sends to this agent (the "signed_command" WebSocket frame), so that the agent
// does not have to trust agent-gateway, the network or a shared service secret.
//
// Every privileged gateway-to-agent message (exec, runbook, patches, quarantine,
// update, secret delivery, revoke, capabilities, probes) is accepted only inside
// an envelope that carries an ECDSA P-256 signature over its exact payload bytes,
// made by a key this agent trusts: a command key compiled in (or added by a
// root-signed trust_update) for commands, a root key for trust_update. The
// envelope is bound to this agent (aid) and its organisation (oid), is
// short-lived (iat/exp), cannot be replayed (jti, and cid for one-shot
// commands, in a persistent seen set; ver for capability and probe state) and the
// decision is written to disk BEFORE the command runs.
//
// The package is a pure library: the clock, the state store and the key set are
// injected, there is no global state and no WebSocket code. The format, the
// algorithm and the reason codes are specified by the golden vectors in
// testdata/fleet-vectors-v1.json, which the tests replay byte for byte.
package fleetsig
