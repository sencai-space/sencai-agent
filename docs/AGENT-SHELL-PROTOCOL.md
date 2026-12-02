# Agent shell protocol (OPS-125), version 1

Status: **implemented on the agent side (F2).** `sencai-agent` reports `command_proto` 5, knows the capability `shell`,
dispatches `shell_open` and `shell_close` and runs the sessions (`internal/shell`, `internal/ws/shell.go`). The backend (F1),
the gateway (F3) and the relay (F4) are separate work. Where the agent implementation forced a change of this text, it is listed in
Appendix A, items 12 to 15.

This document is normative for four implementations: `sencai-agent` (Go, the host), `agent-gateway` (Go, a blind
relay), `sencai-backend` (Go, authorises and signs) and `ssh-proxy-service` (TypeScript, the relay between the
browser and the host). The words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

Language of the repository documentation is Czech for READMEs; this contract is English because it is read next to
the Go and TypeScript code of four repositories and next to the English consent text.

## 1. Scope and the picture

A person with the permission `fleet.exec:shell` opens an interactive terminal on a host that runs `sencai-agent`.
The session is **relayed by the agent**: the host opens an outbound data connection to the gateway, so no inbound
port, VPN or SSH daemon on the host is needed.

```
browser (xterm)
  | WSS, Keycloak token                                   [existing terminal route, new transport]
ssh-proxy-service  = "the relay": holds the X25519 private key of the session, seals and opens every frame
  | POST /sencai-agents/{id}/terminal/agent-shell         [backend authorises, signs shell_open]
sencai-backend
  | POST /dispatch-shell-open (service secret, internal listener)
agent-gateway --- control WebSocket (existing) ---> sencai-agent: signed_command shell_open
                                                      |  verifies the envelope, applies shell.yaml,
                                                      |  dials wss://<gateway>/shell/<sid> (mTLS, same certificate)
agent-gateway  <== data leg A (agent) ==============+
agent-gateway  <== data leg R (relay, attach token) = ssh-proxy-service
```

The gateway joins the two legs byte for byte and sees only ciphertext. A compromised gateway can drop or delay a
session and sees its metadata (timing, sizes); it cannot open a session (no signature of the backend), cannot read
or inject terminal data (it has neither private key), and cannot put another host in front of the user (the agent
proof is signed with the mTLS key of the agent and the backend pins that certificate).

What this document specifies in full: sections 3 to 12 (signed commands, stream, cryptography, messages, flow
control, close codes, timers, `shell.yaml`). What it describes only so the reader sees the whole (the F1, F3 and F4
work decides the details): the backend route, the rendezvous and the replica hop inside the gateway, the audit
events and the recording. Those parts are marked *informative*.

## 2. Terms

| Term | Meaning |
|---|---|
| agent | `sencai-agent` on the host. Identified by its document id `agentId` (`^[a-z0-9]{24,32}$`). |
| relay | `ssh-proxy-service`. It terminates the browser's WebSocket and speaks this protocol to the agent. |
| session | One interactive terminal. Identified by `sid` (a document id, `^[a-z0-9]{24,32}$`), made by the backend. |
| leg | One WebSocket connection to the gateway: the agent leg and the relay leg. |
| r2a, a2r | The direction relay to agent (the person's input) and agent to relay (the terminal output). |
| outer frame | One binary WebSocket message. Its first byte is the type. |
| sealed frame | An outer frame of type `0x10`: authenticated encryption of one inner message. |
| inner message | The plaintext of a sealed frame. Its first byte is the message type. |

All integers are unsigned and big endian. All JSON on the wire is UTF-8, compact (no insignificant whitespace),
with the members in the order given here. base64url is the unpadded URL-safe alphabet (RFC 4648 section 5) and
every implementation MUST decode it strictly (alphabet checked, no padding, no non-zero trailing bits).

## 3. Signed commands

The two kinds are ordinary members of the signed command protocol (`signed_command` envelope, ECDSA P-256 command
keys, domain separation `sencai.fleet.cmd.v1\0`; see `internal/fleetsig`). They exist only in signed form: there is
no legacy unsigned frame for either. Both need `command_proto >= 5`; an older agent refuses every one of them as
`bad_payload` (the kind is unknown to it).

Like every other kind the args are an **exact member set**: an unknown member, a `null`, a duplicate member, a wrong
type or a value outside its range is `bad_payload`. Integers are written without sign, fraction, exponent or
leading zero.

### 3.1 `shell_open`

Envelope: `exp - iat <= 60` seconds. The command id is single use (`oneShotCID`) **and equals the session id**
(`cid == args.sid`, otherwise `bad_payload`), so a replayed open is the replay of a single-use command id. The kind
is drain-gated: while the agent updates itself, a `shell_open` is refused with `agent_updating` and leaves no trace.

The envelope's `by` member names the person who opens the session: `by.act` MUST be `user` and `by.sub` MUST be the
person's Keycloak subject, a lower-case UUID (`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).
A shell is never opened by a service, a policy, an API key or the system. `by.req` is the request id as usual.

Args, in this order:

| Member | Type | Rule |
|---|---|---|
| `sid` | string | `^[a-z0-9]{24,32}$` |
| `relay_pub` | string | base64url of exactly 32 bytes: the relay's ephemeral X25519 public key |
| `email` | string | the person's address, 3 to 254 bytes: `^[a-z0-9!#$%&'*+/=?^_`{\|}~.-]{1,64}@[a-z0-9.-]{1,189}$`, i.e. lower-case ASCII, exactly one `@`, no quoting, no comments. An address that needs more (non-ASCII local part) cannot be mapped by e-mail; its owner is mapped by `by.sub` (section 12). |
| `cols` | integer | 20 to 500 |
| `rows` | integer | 5 to 200 |
| `max_s` | integer | 60 to 28800: the longest the session may last |
| `idle_s` | integer | 60 to 3600: the idle limit |

There is **no `local_user` member** and none may be added: the host decides which local account a person gets
(`shell.yaml`, section 12); the platform never names an account. A `shell_open` that carries one is `bad_payload`.
The agent never creates an account.

Example of the body of the args (the vector `SO01`):

```json
{"sid":"ckshellvectorsession0001","relay_pub":"6YyPhHrfPiKtt8NzKX21L8NJxHAmjnQauLOu_JJvOhc","email":"alice@example.com","cols":120,"rows":40,"max_s":14400,"idle_s":1800}
```

Effective limits on the host are the minimum of the signed values and the values of `shell.yaml`.

### 3.2 `shell_close`

Envelope: `exp - iat <= 300` seconds, single-use command id, **not** drain-gated, and it takes the reserved room of
the replay store like `revoke` and `quarantine` (a flood of the replay store cannot lock out a stop order). Any
actor type may sign it (`user`, `service`, `policy`, `apikey`, `system`).

Args, in this order:

| Member | Type | Rule |
|---|---|---|
| `sid` | string | a session id (`^[a-z0-9]{24,32}$`) or the literal `*` (every session of this agent) |
| `reason` | string | closed vocabulary: `admin`, `capability_revoked`, `consent_withdrawn`, `agent_revoked`, `platform` |

The reason is a closed set on purpose: it is mapped to a close code (section 10) and it is audited, so it must not
carry free text. Adding a value is a protocol change.

### 3.3 Reasons and order of checks on the agent

The verifier applies the same order of checks as for every kind (the envelope, the signature, the args, the target
and the time); the shell-specific envelope rules (`cid == sid`, `by.act`, `by.sub`) are part of the args check and
fail as `bad_payload`. After the envelope is accepted the *handler* (F2) checks, in this order: the capability
`shell`, the local policy (`shell.yaml`, section 12), the session limit, the update drain. A handler refusal is
never a verifier reason: it is reported through the data leg (section 10.2), because the platform wants to show the
person why.

## 4. The data connection

*Normative for the agent and the relay; the gateway's rendezvous is informative.*

After the envelope is accepted the agent dials `wss://<gateway host>:<port>/shell/<sid>` with the same mutual TLS
identity and the same pinned gateway CA as its control connection. The relay dials the gateway with
`Authorization: Bearer <attach token>` (informative: 32 random bytes, base64url, single use, 60 s, handed to the
relay by the backend together with the agent certificate's fingerprint). Both legs use the WebSocket subprotocol
`sencai.agent-shell.v1`; a connection that does not negotiate it is closed.

All WebSocket messages on both legs are binary. An outer frame is at most `MaxOuterFrame = 32768` bytes; a longer one
closes the connection. The gateway forwards messages unchanged in both directions after the preamble below and
MUST NOT buffer more than two frames per direction (TCP back pressure then reaches the sender).

Outer frame types (the first byte):

| Byte | Name | Direction | Body |
|---|---|---|---|
| `0x01` | `HELLO_AGENT` | agent, forwarded to relay | compact JSON, section 4.1 |
| `0x02` | `GW_PEER` | gateway to relay | the DER certificate the agent leg presented in TLS (at most 8 KiB). The gateway MUST send exactly one before it forwards `HELLO_AGENT`. |
| `0x03` | `GW_CLOSE` | gateway to either leg | `u16` code, then a UTF-8 reason of at most 128 bytes. Advisory and unauthenticated: a peer treats it as "the transport ends" and never as an authenticated close. |
| `0x10` | `SEALED` | both | `seq (u64) || ciphertext || tag(16)`, section 7 |

Any other type is a protocol violation: the receiver closes the connection. Gateway close codes (the `u16` of
`GW_CLOSE`, informative): `1` peer gone, `2` session time over, `3` relay disabled, `4` no second leg in time, `5`
protocol violation, `6` limit.

### 4.1 `HELLO_AGENT`

The first message of the agent on its leg, in the clear. Frame = `0x01` then exactly:

```
{"v":1,"sid":"<sid>","agent_pub":"<b64url, 32 bytes>","proof_ts":<unix seconds>,"proof":"<b64url, 1..1024 bytes>"}
```

The accepted language is exactly what this form produces (members in this order, no whitespace, no other members):
a receiver decodes the frame, re-encodes it and compares byte for byte, so an unknown member, a different order,
padding, whitespace or a wrongly typed value is refused by every implementation alike. A `HELLO_AGENT` frame is at
most 4096 bytes. `agent_pub` is the agent's ephemeral X25519 public key, `proof` is section 6.

### 4.2 Sequence

1. The relay holds `r_priv`; `relay_pub` went into the signed `shell_open` and the backend told the relay the
   fingerprint of the agent's certificate.
2. The agent verifies the envelope, makes `(a_priv, a_pub)`, derives the keys (section 5), dials, and sends
   `HELLO_AGENT`.
3. The gateway sends `GW_PEER` to the relay, then forwards `HELLO_AGENT`.
4. The relay verifies (section 6.2). On success it derives the same keys and sends a sealed `HELLO_ACK`
   (r2a sequence 0). On failure it closes (relay close code 4511).
5. The agent verifies `HELLO_ACK` (section 8). **Only now** does it start the PTY and the shell, so no shell ever
   runs without a verified peer. It sends a sealed `READY` (a2r sequence 0). If its policy refuses the session it
   sends a sealed `CLOSE` with a refusal code (section 10.2) instead of `READY`.
6. The relay MUST NOT send `DATA`, `RESIZE` or `WINDOW` before it has received `READY`. The initial terminal size is
   the signed `cols` and `rows`.
7. Data flows. Either side ends the session with `CLOSE` (section 10).

## 5. Key schedule

Both sides generate an ephemeral X25519 key pair per session. With `r_pub` from the signed command and `a_pub` from
`HELLO_AGENT`:

```
shared = X25519(a_priv, r_pub) = X25519(r_priv, a_pub)         // 32 bytes; an all-zero result is an error
okm    = HKDF-SHA256( ikm  = shared,
                      salt = r_pub || a_pub,                     // 64 bytes, always in this order
                      info = "sencai.agent-shell.v1|" || agentId || "|" || sid   (ASCII),
                      L    = 64 )
k_r2a  = okm[0:32]      // relay to agent
k_a2r  = okm[32:64]     // agent to relay
```

A peer public key that is not 32 bytes, or that makes `shared` all-zero (a low-order point), MUST be refused. The
private keys never leave the process that made them and are discarded when the session ends. `agentId` and `sid`
must both match `^[a-z0-9]{24,32}$`.

The **transcript hash** that `HELLO_ACK` carries:

```
th = SHA-256( "sencai-shell-transcript-v1\n" || agentId || "\n" || sid || "\n" || decimal(proof_ts) || "\n"
              || r_pub || a_pub || proof )
```

It binds the key confirmation to the whole `HELLO_AGENT` including the proof bytes: only a party that derived the
keys and saw the same hello can produce a valid `HELLO_ACK`.

## 6. The agent proof

### 6.1 Construction

The proof is made with the RSA key of the agent's mTLS certificate, with the same construction and the same
parameters as the secret delivery proof of the agent (`internal/secretdelivery/proof.go`):

```
input  = "sencai-agent-shell-proof-v1" "\n" agentId "\n" sid "\n" decimal(proof_ts) "\n"
         lowercase_hex( SHA-256( r_pub || a_pub ) )
digest = SHA-256(input)
sig    = RSASSA-PSS( agent mTLS private key, SHA-256, MGF1-SHA-256, salt length 32 )
wire   = base64url(sig), no padding
```

The salt length is fixed at 32, not "auto": a verifier MUST refuse a signature made with another salt length. The
key MUST be RSA of at least 2048 bits. `proof_ts` is the agent's clock in unix seconds.

### 6.2 What the relay verifies

In this order, any failure closes the session with relay close code 4511:

1. `SHA-256(DER from GW_PEER)` equals the certificate fingerprint the backend pinned for the agent (compared in
   constant time);
2. the certificate's subject is exactly `CN=<agentId>`;
3. the certificate is valid now (`notBefore <= now <= notAfter`, the relay's clock);
4. its public key is RSA of at least 2048 bits;
5. `|proof_ts - now| <= 120` seconds;
6. the signature of section 6.1 verifies under the certificate's public key.

The chain of the certificate is not validated by the relay: the pinned fingerprint is the trust anchor.

### 6.3 What it defends and what it does not

A gateway that was compromised after the agent enrolled cannot answer a session's hello in the agent's name, so it
cannot stand between the relay and the host with a key pair of its own. It does **not** defend against a gateway
that generated this RSA key itself: an agent that was enrolled without a certificate signing request (before SEC-17)
holds a key the gateway made. Nothing may claim otherwise.

## 7. Sealed frames

```
outer = 0x10 || seq (u64) || ciphertext || tag          // AES-256-GCM, 16 byte tag
key   = k_r2a for frames sent by the relay, k_a2r for frames sent by the agent
nonce = dir (u32) || seq (u64)                          // 12 bytes; dir = 1 for r2a, 2 for a2r
aad   = "sencai-shell-v1" || sid || 0x10                // ASCII, then the type byte
```

Rules, all fatal on violation (the receiver closes the session and MUST NOT try to resynchronise):

* `seq` starts at 0 in each direction and grows by exactly 1 per sealed frame. The receiver accepts only the next
  expected value: a gap, a repeat or a reordering is an error. The wire `seq` is checked **before** the tag, but it is
  also part of the nonce, so a rewritten `seq` fails the tag.
* A sealed frame shorter than 25 bytes (type, sequence, tag) is an error; a type byte other than `0x10` is an error.
* The receiver checks, in this order: length, type byte, sequence, tag. After the first failure the receiver stays
  failed.
* A sender MUST NOT use `seq > 2^40 - 1`; it ends the session instead.
* A sealed plaintext is at most `1 + 16384` bytes (one `DATA` message of the largest size), so the largest sealed
  frame is 16410 bytes.
* The two directions use different keys and different nonce prefixes; `seq` values of one direction never repeat
  under one key.

## 8. Inner messages

The first byte of the plaintext is the type. Every length and every range is exact; anything else is a protocol
violation.

| Byte | Name | From | Body |
|---|---|---|---|
| `0x01` | `DATA` | both | 1 to 16384 bytes of terminal data (no empty `DATA`) |
| `0x02` | `RESIZE` | relay | `cols u16`, `rows u16`; cols 20 to 500, rows 5 to 200 |
| `0x03` | `WINDOW` | both | `credit u32`, 1 to 262144 (section 9) |
| `0x04` | `PING` | both | 8 opaque bytes |
| `0x05` | `PONG` | both | the same 8 bytes |
| `0x06` | `CLOSE` | both | `code u16`, then a reason of 0 to 128 bytes: valid UTF-8, no control character (below `0x20` and `0x7f`) |
| `0x07` | `HELLO_ACK` | relay, r2a sequence 0 only | the 32 byte transcript hash `th` of section 5; the agent compares it in constant time |
| `0x08` | `READY` | agent, a2r sequence 0 only | exactly `{"local_user":"<account>"}`, the account matching `^[a-z_][a-z0-9_-]{0,31}$` |

`HELLO_ACK` and `READY` are valid only at their sequence and direction; anywhere else they are a violation. `PING`
is answered with `PONG` carrying the same bytes.

## 9. Flow control

Credit counts **bytes of `DATA` payload**, per direction. Each sender starts with 262144 bytes of credit
(`InitialCredit`, 256 KiB). A sender MUST NOT send a `DATA` whose payload exceeds its credit, and subtracts the
payload length when it sends. The receiver, after it has consumed (handed on to the terminal or the browser)
131072 bytes (`WindowStep`) since the last `WINDOW`, sends `WINDOW` with the number of bytes consumed. A sender
adds the credit it receives; a `WINDOW` that would take the credit above 262144, or a `WINDOW` of 0, is a violation.

The agent, at zero credit, stops reading the PTY master, so the process in the shell blocks on its write: the back
pressure reaches the program. The relay, at zero credit, stops reading the browser. The relay respects the
browser's `bufferedAmount` before it reads more from the agent. `PING`, `PONG`, `RESIZE`, `WINDOW` and `CLOSE` need
no credit.

## 10. Closing

### 10.1 Close codes

`CLOSE` carries a `u16` code and a short reason. The codes are a registry; an unknown code from the peer is treated as
`1003`. Origins: A = sent by the agent, R = sent by the relay.

| Code | Name | Origin | Meaning |
|---|---|---|---|
| 1000 | `normal` | A, R | A clean end: the shell exited (reason `exit=<n>` or `signal=<n>` when the agent knows it, otherwise `exit`; see Appendix A item 14) or the person closed the terminal. |
| 1001 | `idle` | A, R | The idle limit passed. |
| 1002 | `max_duration` | A, R | The absolute limit passed. |
| 1003 | `protocol_error` | A, R | The peer violated this protocol. |
| 1010 | `admin` | A | `shell_close` with reason `admin`, or `platform`. |
| 1011 | `capability_revoked` | A | `shell_close` with that reason, or the capability `shell` left the agent's set. |
| 1012 | `consent_withdrawn` | A | `shell_close` with that reason. |
| 1013 | `agent_revoked` | A | `shell_close` with that reason, or the agent was revoked. |
| 1014 | `agent_updating` | A | The agent is about to update itself. |
| 1015 | `agent_shutdown` | A | The agent stops or restarts. |
| 1016 | `policy_disabled` | A | `shell.yaml` now forbids the session (disabled, or the person's mapping went). |
| 2001 | `capability_missing` | A | Refusal at open: the capability `shell` is not granted. |
| 2002 | `shell_disabled` | A | Refusal at open: `shell.yaml` is absent, invalid or `enabled: false`. |
| 2003 | `user_not_mapped` | A | Refusal at open: the person is not in `users`, or two entries disagree. |
| 2004 | `user_missing` | A | Refusal at open: the mapped account does not exist on the host or has no usable login shell. |
| 2005 | `root_not_allowed` | A | Refusal at open: the mapped account is root and `allow_root` is not true. |
| 2006 | `too_many_sessions` | A | Refusal at open: `max_sessions` is reached. |
| 2007 | `spawn_failed` | A | Refusal at open: the shell could not be started. |

A `shell_close` reason maps to a code as shown (`admin` and `platform` to 1010). The relay maps these to its
browser-facing close codes and to the audit field `closed_by`; those mappings are informative here: 4510 for 2001 to
2007 (refused by the agent, the code is the reason), 4511 for stream integrity (a failed proof, tag or sequence),

**The name of the code in the WebSocket close frame (v0.3.14).** The `CLOSE` above is sealed: the gateway cannot read it, so it could not
tell the platform's ledger whether a session ended because the shell exited, the idle limit passed or an administrator closed it
(it saw only "a leg closed cleanly"). When the agent ends the session it therefore also writes the registry NAME of the code (the
name column of the table above: `normal`, `idle`, `max_duration`, `admin`, `capability_revoked`, ...) as the reason text of the
WebSocket close frame of its data connection (status 1000), in clear. It is advisory and unauthenticated, exactly like `GW_CLOSE`: one lower-case token of at
most 32 bytes, no terminal data, no person, no account, no text of the host. A relay never trusts it (the sealed `CLOSE` is the
authenticated one); the gateway passes it to the platform as `agent_close` in its closed report, only when the agent's leg was the first to
close, and the platform maps it to its closed list (`normal` is "the shell exited", `idle`, `max_duration` is "max") or ignores it. An agent
before v0.3.14 sends an empty reason, which the platform reads as "ended by the agent".
4512 for "the agent is not connected or the data connection did not come up in time".

### 10.2 Refusal at open

After a valid envelope the agent SHOULD dial and answer even when it refuses, so the person learns why: it sends the
`HELLO_AGENT`, receives `HELLO_ACK`, and sends a sealed `CLOSE` with a code of 2001 to 2007 instead of `READY`, then
closes the connection. It starts no PTY. If the envelope itself was refused (`bad_payload`, `replay`, `expired`...)
the agent cannot trust `relay_pub`, so it does not dial; the relay learns that from its timeout (4512).

### 10.3 Ending a session

* Either side sends `CLOSE` and then closes the WebSocket. A side that receives `CLOSE` ends its session at once.
* On the agent the end of a session stops everything the shell started. With systemd the shell is a transient unit and
  `systemctl stop` kills its whole control group (`KillMode=control-group`: `nohup` and `setsid` leftovers included), then the
  pty master is closed. Without systemd the agent kills the shell's session. Details and the traps that real systemd showed
  are in Appendix A, items 12 and 13.
* A `shell_close` for a session ends it with the mapped code; `sid = "*"` ends every session of the agent.
* Loss of the data connection ends the session: the agent kills the shell, the relay closes the browser.

## 11. Timers and limits

| What | Value | Who |
|---|---|---|
| open the data connection after the envelope is accepted | 30 s | agent |
| `HELLO_ACK` after `HELLO_AGENT` was sent | 15 s | agent |
| `READY` after `HELLO_ACK` was sent | 20 s | relay |
| proof timestamp skew | 120 s | relay |
| keepalive | `PING` every 20 s, from the relay | relay |
| silence (no sealed frame from the peer) | 60 s ends the session | both |
| idle (no input and no terminal output; `PING`, `PONG`, `WINDOW` do not count) | the minimum of signed `idle_s` and `idle_seconds` | agent and relay |
| absolute duration | the minimum of signed `max_s` and `max_session_seconds` | agent, relay and gateway |
| second leg of a rendezvous (informative) | 30 s | gateway |
| outer frame | 32768 bytes | gateway |

## 12. `/etc/sencai-agent/shell.yaml`

The local policy. It is the host administrator's decision and the one thing a compromised platform cannot change:
a signed command can open a session only if this file allows it. The agent only reads it (the file is not in the
agent's write path and the secret delivery denylist covers `/etc/sencai-agent/`); `install.sh --enable-shell` writes
a skeleton without users.

The file MUST be owned by root and not writable by group or others; otherwise it counts as absent. A file that does
not parse strictly (unknown key, duplicate key, wrong type, value out of range) counts as **disabled**, never as
"use the defaults". An absent file means disabled. The agent reads the file at every `shell_open` and every 60
seconds while a session runs; a change that forbids a running session ends it with `policy_disabled`.

```yaml
enabled: true                 # bool; default false
users:                        # person -> local account; the host administrator creates the accounts
  "jan.pajic@sencai.space": jpajic       # key: the person's e-mail (lower case) ...
  "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d": jpajic   # ... or the person's Keycloak subject
allow_root: false             # bool; default false: root is a target only if this is true
max_sessions: 2               # 1..8, default 2; concurrent sessions on this host, all persons together
max_session_seconds: 14400    # 60..28800, default 14400
idle_seconds: 1800            # 60..3600, default 1800
```

Rules:

* `users` keys are an e-mail matching section 3.1 or a lower-case UUID; a key in any other form invalidates the
  file. Values match `^[a-z_][a-z0-9_-]{0,31}$`.
* The agent finds the person by `email` (from the signed args) and by `by.sub`. If both entries exist they MUST name
  the same account, otherwise the session is refused (`user_not_mapped`). If neither exists the session is refused
  (`user_not_mapped`).
* The account MUST exist in the host's user database and have a login shell listed in `/etc/shells` (`user_missing`
  otherwise). If it is `root` (uid 0), `allow_root: true` is required (`root_not_allowed`).
* The agent **never creates, changes or deletes an account**. The shell runs as that account, started as a login
  shell, not as root and not as a member of any group the account is not already in.
* Effective limits: `max_s` and `idle_s` of the command, `max_session_seconds` and `idle_seconds` of the file, the
  smaller wins.
* **Informative: reporting.** The agent adds a `shell` member to its `command_status` frame (the unsigned, informational report to the
  backend): `{"enabled":bool,"mapped_users":n,"allow_root":bool,"max_sessions":n,"active_sessions":n,"error":"..."}`. It carries counts and the reason a
  file is unusable, never a name, an address or a key of the `users` map, and nothing may authorise on it; it exists so a UI can say "shell ready on
  this host" or "no person is mapped".
* What the agent writes to the host's journal at open: `shell open sid=<sid> by=<by.sub> email=<email> user=<account>`
  with the values quoted and truncated (`%q`), so the journal and `wtmp` show the person, not a shared account.

## 13. Security properties and their limits

* **Authorisation.** Only a holder of a command key can make the agent open a session, because the open is a signed
  command. The agent applies its own policy after that.
* **Confidentiality and integrity of the stream.** Between the agent and the relay, against anyone on the path
  including the gateway: AES-256-GCM under keys only the two endpoints can derive, strict sequence numbers (no
  replay, no reordering, no truncation that goes unnoticed because `CLOSE` is sealed).
* **Authentication of the host to the relay.** The proof of section 6 plus the pinned fingerprint.
* **Authentication of the relay to the agent.** `relay_pub` is inside the signed command, so only the key pair the
  platform chose can complete the schedule; `HELLO_ACK` proves it.
* **Forward secrecy.** Both key pairs are ephemeral per session.
* **Replay of an open.** A single-use `cid` equal to `sid`, a life of 60 seconds, the binding to agent and
  organisation, and the ephemeral keys.
* **Not defended.** A compromised backend or Vault Transit can sign an open (the local `shell.yaml` is what stops
  it). A compromised relay sees the plaintext of the sessions it relays. A compromised gateway can drop, delay and
  observe the timing and sizes of a session. Personal data: the signed command carries the person's e-mail address
  in clear text through the gateway and into the host's journal.

## 14. Golden vectors

Every implementation MUST reproduce them. The files are generated once and pinned by SHA-256 in each repository's
tests (ECDSA signatures and RSA material are not deterministic, so a regeneration means copying the file to every
repository and re-pinning).

| File | Generator | Copies | Content |
|---|---|---|---|
| `fleet-vectors-shell-v1.json` | `scripts/gen-shell-vectors` | `sencai-agent/internal/fleetsig/testdata`, `sencai-backend/internal/fleetsign/testdata`, `agent-gateway/internal/server/testdata` | the signed envelopes of `shell_open` and `shell_close`: valid, bad args, expired, wrong agent, replayed. Same format and the same TEST signing keys as `fleet-vectors-patch-v1.json`. |
| `shell-stream-vectors-v1.json` | `scripts/gen-shell-stream-vectors` | `sencai-agent/internal/shell/testdata`, `ssh-proxy-service/src/tests/fixtures` | X25519 and HKDF outputs, sealed frames of both directions, the frames that must be refused, the grammar of inner messages and the `HELLO_AGENT` frame, the proof (sign and verify), the certificate checks. |

All keys in the files are published TEST keys: the X25519 scalars and the ECDSA keys are derived from public seeds, the
RSA keys are one-off and their private halves are not written anywhere. They must never be used outside tests;
`scripts/check-fleet-keys.sh` already refuses the ECDSA test keys in a release.

## 15. Versioning

This is version 1 of the stream: the version is in the HKDF `info` (`sencai.agent-shell.v1`), in the AAD
(`sencai-shell-v1`), in the proof and transcript domains, in the `HELLO_AGENT` member `v` and in the WebSocket
subprotocol. A change that is not wire compatible changes all of them. The signed command kinds are versioned by
`command_proto` (5 for these two).

## Appendix A. Decisions made where the design left a gap

1. **The person is `by.sub` plus `args.email`.** The envelope's `by` has a fixed shape `{act, sub, req}` (`sub` at
   most 64 characters; the backend documents it as never an e-mail address), so the Keycloak subject goes in
   `by.sub` and the address in the args.
2. **`cid == sid`** (the design only said the command id is the session id).
3. **`shell_close` reason is a closed vocabulary** (the design said `{reason}`).
4. **`HELLO_ACK` carries a transcript hash** that binds the confirmation to the whole hello (the design said "the
   hash of the transcript" without defining it).
5. **A refusing agent dials and answers with a sealed `CLOSE`** so the person sees the reason; the design said the
   agent "rejects" without saying how the relay would learn.
6. **Canonical `HELLO_AGENT` and `READY`** (fixed member order, re-encode and compare) so two implementations cannot
   disagree about what they accept.
7. **Credit ceiling**: a sender never holds more than 256 KiB of credit, and `WINDOW` is 1 to 262144.
8. **Sequence ceiling 2^40 - 1**, no empty `DATA`, and a `RESIZE` out of range is fatal rather than clamped.
9. **Subprotocol `sencai.agent-shell.v1`** on both legs.
10. **`shell.yaml` fails closed**: an unparsable or insecure file is "disabled", and the same person under two keys
    must map to the same account.
11. **The verifier knows the two kinds from F0, the build still reports `command_proto` 4**, so no backend sends one
    and a stray one is consumed and logged as "no handler" until F2.
12. **The spawn on a systemd host is `systemd-run` with these properties** (`internal/shell/spawn_linux.go`, pinned by a test; revised in v0.3.14): the unit runs
    as ROOT (no `--uid`, no `PAMName`, no `UtmpIdentifier`) and its one process is `login -p -f <account>`. Further properties: `Type=exec`, `TTYPath=/dev/pts/N` with
    `StandardInput/Output/Error=tty`, `TTYReset=yes`, `TTYVHangup=yes`, `KillMode=control-group`, `SendSIGHUP=yes`, `TimeoutStopSec=10`,
    `RuntimeMaxSec=max_s+60`, `TERM=xterm-256color`, `XDG_SESSION_CLASS=none`. login(1) opens the PAM session as root, drops to the account for the shell and
    closes the session as root when the shell ends, which is what writes the login and the logout record. (Until v0.3.13 the unit was `--uid=<account>`
    with `PAMName=login` and `UtmpIdentifier`; see item 13 c.) There is no fallback to a direct child of the agent while systemd runs, and a host
    without `login` refuses (`spawn_failed`).
13. **Two corrections that real systemd (257, Debian 13) forced**, found by `scripts/integration-shell-debian13.sh`:
    (a) the working directory is the property `WorkingDirectory=~`, not `--working-directory=~`: `systemd-run` expands that tilde in its own context (the
    agent's, root's home) and the unit fails with status 200/CHDIR for every other account; (b) `PAMName=login` runs `pam_systemd`, which moves the process into a
    logind session scope **outside the unit's control group**, so `systemctl stop` ended the shell but not a `nohup` or `setsid` process the person had
    left, which defeated the rule that the end of a session ends everything the shell started. The agent sets `XDG_SESSION_CLASS=none` for the PAM stack (and
    unsets it again for the shell), which keeps the PAM session and the process in the unit. Consequence: there is no logind session (`loginctl`,
    `XDG_RUNTIME_DIR`, a user manager) for the person. (In v0.3.14 the variable is handed to PAM by login(1) with `-p` and is no longer unset for the shell;
    it reads `none` there, which nothing relies on.)
    (c) **A session was never recorded as ended** (Debian 13, found with the first live test of the whole chain): systemd runs its PAM helper (`sd-pam`) with the uid of
    `User=`, and that helper is the one that closes the PAM session; `pam_wtmpdb` (Debian 13 has no utmp/wtmp, `last` reads /var/log/wtmp.db) cannot write that root-owned
    database as the person (`update_logout: ... SQLITE_DONE: 8`), so `last` showed every session "still logged in" for ever. Not the tty, not `SendSIGHUP`: a plain
    service without a tty does the same. The fix is the item 12 shape: login(1) as root. On a host with `wtmpdbd` the old shape would have worked too; most hosts do not run it.
    Two consequences: login(1) calls `tcsetattr(TCSAFLUSH)` and `vhangup()` on the terminal before it starts the shell, so input typed in the first moments is discarded
    and the master reads `EIO` once, which the agent does not take for the end of the shell within `Timers.Hangup` (5 s) of the start; and `pam_systemd` before systemd 258
    does not know the class `none` and logs `Failed to create session: Invalid session class none` (priority err) once per session, then carries on (258 and later: silent).
    The shell still stays in the unit's control group, which is what the class is for.
14. **The reason of a clean `CLOSE 1000` is `exit=<n>`/`signal=<n>` only where the agent can know it.** A transient unit started with `--collect` is
    unloaded the moment it ends and its exit status is gone, so under systemd the reason is `exit`. The relay must not parse it.
15. **`command_status` carries the informative `shell` member** described in section 12, and the CLI `sencai-agent shell status|kill` and the file
    `/run/sencai-agent/shell/<sid>.json` exist on the agent for the host's administrator. Neither is part of the wire contract.
