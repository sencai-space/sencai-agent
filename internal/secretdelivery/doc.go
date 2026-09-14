// Package secretdelivery is the host side of Sencai host secret delivery:
// writing a Secret Injection value of type file or env_var onto the host
// this agent runs on. The authoritative description of every wire format,
// shared constant and rule used here is the host secret delivery contract
// (v2); section numbers in comments (§3.3, §5.5, …) refer to it.
//
// # What exists in this package today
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
//   - host_linux.go — Host, the API the frame handler calls: PrepareApply
//     (everything that needs no value), Apply, Delete, ReportTargets,
//     SystemdAvailable, ManifestError.
//   - cleanup_linux.go — RevokeCleanup (§5.10).
//   - unsupported_other.go — on any other GOOS every operation refuses.
//
// # What does NOT exist yet
//
// Nothing in the agent calls this package yet. There is no handler for the
// secret_delivery, secret_material and secret_material_refused frames in
// internal/ws, no material request with its retry mapping (§5.4), no
// capability report builder or sender (§5.9), and the revoke frame does not
// call RevokeCleanup. Until those land, a granted secret:deliver capability
// is kept in the agent's capability set but has no effect.
//
// # Hygiene rules this package keeps
//
// No function here logs a value; only RevokeCleanup logs at all, and then
// only an injection id and a result code. No error or result text produced
// here contains a secret value, its length or any hash of it, and every
// result message is additionally redacted against every value the operation
// held. Apply zeroes the value it is handed, the env writer zeroes the values
// of the other variables it read back, the opener zeroes the X25519 shared
// secret and the derived AES key. Zeroing is best-effort hygiene for the
// buffers this package holds, not a guarantee about every copy the Go runtime
// made. Because redaction is literal, a very short value also removes
// ordinary letters from a result text; that is accepted.
package secretdelivery
