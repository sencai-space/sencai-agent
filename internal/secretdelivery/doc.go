// Package secretdelivery is the host side of Sencai host secret delivery:
// writing a Secret Injection value of type file or env_var onto the host
// this agent runs on. The authoritative description of every wire format,
// shared constant and rule used here is the host secret delivery contract
// (v2); section numbers in comments (§3.3, §5.5, …) refer to it.
//
// # What exists in this package
//
// Foundations, each pinned by a test against bytes an independent
// implementation produced:
//
//   - validate.go — the shared validation rules of §3.3 and the canonical
//     list hash that pins every list to the bytes sencai-backend and the
//     frontend use.
//   - target.go — the target hash and serial key of §3.4.
//   - seal.go — opening the sealed material the backend releases (§5.5).
//   - proof.go — the proof-of-possession signature of §5.6.
//   - result.go — the result code allow-list of §5.12 and the one function
//     that renders a result message; outcome.go wraps it for the writers.
//   - payload.go — strict decoding of the §3.2 command payloads (shape only;
//     the denylists are local gates so they answer with their own codes).
//
// The host writers and their state:
//
//   - policy.go, policy_linux.go — the host's own read-only policy file
//     /etc/sencai-agent/secret-delivery.yaml (§5.2): strict parsing with
//     every default, validation that never panics, the statfs read-only
//     mount check, and a loader that re-reads the file at most once per
//     10 s and only when it changed. The agent never writes that file.
//   - fs_linux.go — the symlink-free directory walk (openat2 with
//     RESOLVE_NO_SYMLINKS, openat+O_NOFOLLOW where openat2 is missing) and
//     the atomic write (O_EXCL temporary file, fchown, fchmod, fsync,
//     RENAME_NOREPLACE or rename, directory fsync).
//   - file_linux.go — the file writer and remover of §5.7.
//   - envfile.go, env_linux.go — the Sencai-owned EnvironmentFile and
//     runtime drop-in of §5.8, daemon-reload, and try-restart only when the
//     command asks for it and the host allows it.
//   - manifest.go, manifeststore_linux.go — the manifest of §5.11 (never a
//     value, a length or a hash), its decision table (superseded_noop,
//     already_current, already_absent) and tombstone bounds.
//   - host_linux.go — Host: PrepareApply (everything that needs no value),
//     Apply, Delete, ReportTargets, SystemdAvailable, ManifestError.
//   - cleanup_linux.go — RevokeCleanup (§5.10).
//   - unsupported_other.go — on any other GOOS every operation refuses.
//
// The protocol on top of them:
//
//   - handler.go — Handler, which internal/ws feeds with decoded frames: the
//     §5.1 gate (secret:deliver AND a usable policy), strict payload
//     decoding, a per-target lock keyed by the serial key, at most four
//     commands at once, a 90 s budget per command, in-flight de-duplication,
//     the §5.4 material request with its retry mapping (0, 429, 502, 503,
//     504 and a silent 20 s are retried with a fresh proof and the same
//     recipient key, at most three attempts; other 4xx and 501 are
//     material_refused; anything else is material_error), signed results,
//     the report loop, and Revoke (stop, wait, then RevokeCleanup).
//   - report.go — the §5.9 capability report, bounded to 64 KiB.
//
// internal/ws/secretdelivery.go is the glue: it routes secret_delivery,
// secret_material and secret_material_refused to a Handler, gives it the
// mutex-guarded frame writer and the mTLS key as the proof signer, starts a
// report loop per connection, and calls Revoke before a revoke frame wipes
// /etc/sencai-agent.
//
// # What this package does not establish
//
// Nothing here has run against a real systemd host, a real agent-gateway or
// a real sencai-backend: the tests use a temporary root, a recording
// systemctl, and a fake gateway that seals and verifies with the contract's
// constructions. The proof of possession protects against a gateway
// compromised after this agent enrolled, not against one compromised while
// it enrolled (the gateway generates the agent's key today; contract §0.1).
//
// Nor does anything prove that a command came from the platform. The proof
// covers what the agent sends, not what it receives, so whoever holds the
// gateway's service secret can make it push commands. "Commands nobody
// confirmed" in manifest.go says what the host does about that and what stays
// open.
//
// # Hygiene rules this package keeps
//
// No log line, error, result text or frame produced here contains a secret
// value, its length or any hash of it. Logs carry command and injection ids,
// attempt numbers, HTTP statuses and result codes; a payload is never logged,
// and a frame's decode error is never logged for secret delivery frames.
// Every result message is additionally redacted against every value the
// operation held. Apply zeroes the value it is handed, the env writer zeroes
// the values of the other variables it read back, the opener zeroes the
// X25519 shared secret and the derived AES key. The per-command X25519
// private key cannot be zeroed through crypto/ecdh; it is dropped when the
// command ends. Zeroing is best-effort hygiene for the buffers this package
// holds, not a guarantee about every copy the Go runtime made. Because
// redaction is literal, a very short value also removes ordinary letters
// from a result text; that is accepted.
package secretdelivery
