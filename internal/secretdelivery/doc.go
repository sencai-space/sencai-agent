// Package secretdelivery is the host side of Sencai host secret delivery:
// writing a Secret Injection value of type file or env_var onto the host
// this agent runs on. The authoritative description of every wire format,
// shared constant and rule used here is the host secret delivery contract
// (v2); section numbers in comments (§3.3, §5.5, …) refer to it.
//
// # What exists in this package today
//
// The foundations every later piece stands on, each pinned by a test
// against bytes an independent implementation produced:
//
//   - validate.go — the shared validation rules of §3.3 (document ids, file
//     paths and their hard denylist, modes, owners, systemd units and their
//     denylists, environment variable names and their denylists, restart
//     policies) and the canonical list hash that pins every list to the
//     same bytes sencai-backend and the frontend use.
//   - target.go — the target hash and serial key of §3.4.
//   - seal.go — opening the sealed material the backend releases (§5.5).
//     The agent never seals anything; the sealing half lives in the tests.
//   - proof.go — the proof-of-possession signature of §5.6, made with the
//     agent's mTLS private key, that the backend verifies before it releases
//     material, records a result or stores a report.
//   - result.go — the result code allow-list of §5.12 with each code's
//     status, and the one function that renders a result message.
//
// # What does NOT exist yet
//
// Nothing in the agent calls this package yet. There is no handler for the
// secret_delivery frame, no local policy file (/etc/sencai-agent/
// secret-delivery.yaml), no file or environment writer, no manifest and no
// capability report. Until those land, a granted secret:deliver capability
// is kept in the agent's capability set (internal/whitelist accepts it) but
// has no effect: an unknown frame type is ignored by the read loop, and an
// agent that never sends a report is refused as a delivery target by the
// backend.
//
// # Hygiene rules this package keeps
//
// No function here logs. No error string produced here contains a secret
// value, its length or any hash of it. The opener zeroes the X25519 shared
// secret and the derived AES key before it returns; the plaintext is the
// caller's to zero. Zeroing is best-effort hygiene for the buffers this
// package holds, not a guarantee about every copy the Go runtime made.
package secretdelivery
