# Changelog — sencai-agent

All notable changes to the Sencai Agent binary.

Format: [Keep a Changelog](https://keepachangelog.com/) | Versioning: [Semantic Versioning](https://semver.org/)

---

## [Unreleased]

### Fixed

- **CLAUDE.md code-structure map reconciled with shipped packages.** The "Struktura kódu" tree was missing `internal/cis`, `internal/logshipper`, `internal/runbook`, `.github/workflows/package.yml`, `nfpm.yaml`, and `scripts/`; the capability whitelist listing was missing `runbook:execute`; the `config.yaml` example was missing the log-shipping fields (`log_shipping_enabled`, `loki_url`, `log_file_patterns`, `org_id`).
- **Enroll bootstrap no longer blindly trusts the gateway TLS certificate.** `cmd/enroll.go`'s TOFU (trust-on-first-use) HTTP client previously set `InsecureSkipVerify: true` unconditionally on every `sencai-agent enroll` invocation, with no gate — an on-path attacker during the enrollment window could impersonate `agent-gateway`, steal the one-time enrollment token, and/or return a malicious `ca_cert` that the agent would then trust for its entire lifetime (`internal/ws/client.go` `RootCAs`). `enroll` now requires either `--gateway-fingerprint <sha256>` (pins the connection to an expected certificate fingerprint via `VerifyPeerCertificate`, obtained out-of-band alongside the enrollment token — preferred) or an explicit `--insecure-tofu` opt-in (prints a loud stderr warning); without one of the two, `enroll` refuses to run. Successful enrollment now also prints the observed gateway certificate fingerprint for post-hoc audit. `install.sh` gained a matching optional `SENCAI_GATEWAY_FINGERPRINT` env var, falling back to `--insecure-tofu` with a warning when unset.

### Added

- **Renovate + `govulncheck` (F4.SECOPS.03).** New `renovate.json` (`gomod` + `docker` managers enabled) — this Go module was previously relying purely on manual/agent-driven dependency updates. `.github/workflows/ci.yml` gains a `govulncheck` step (pinned to `v1.1.4` — the last release still compatible with the repo's pinned Go 1.22 toolchain; `@latest` now requires Go >= 1.25), `continue-on-error: true` for now.

- **Register `agent-update-policy` in Strapi on release (F4.SECOPS.01).** `.github/workflows/release.yml` now POSTs a new `agent-update-policy` record (version, binary URL, SHA-256 checksum, staged rollout percentages) to Strapi after building and pushing the release image, using `STRAPI_URL`/`STRAPI_API_TOKEN` repo secrets. Skips silently (does not fail the release) if either secret is unset. Ports the one step from the now-retired, never-runnable monorepo-root `.github/workflows/sign-agent-release.yml` (root of the monorepo is not a git repository) that had no existing equivalent in this repo's own pipeline.

- **Lynis CIS hardening scan with daily goroutine (F2.AGT.06 + F2.S.02).** New package `internal/cis` with `Run()` (checks Lynis availability via `exec.LookPath`, invokes `lynis audit system --quiet --no-log --no-colors --cronjob`, parses hardening score, test count, warnings, and suggestions from stdout) and `parseLynisOutput()` / `parseFindings()` helpers. `ScanResult` carries `HardeningScore` (0–100), `TotalTests`, `WarningCount`, `SuggestionCount`, and slices of `Finding{ID, Message}`. The `start` command launches a fourth background goroutine that exits early when Lynis is not installed, waits 15 minutes after startup (giving patch+inventory scans a head start), then runs a CIS scan every 24 hours.

- **Log shipping to Loki with PII redaction (F2.AGT.03).** New package `internal/logshipper` with `CollectJournal()` (reads from systemd journald via `journalctl --output=short-iso`), `CollectFiles()` (reads log files matching glob patterns, skipping files unchanged since the last run), `RedactPII()` (five regex patterns covering email addresses, IPv4, MAC addresses, credential key-value pairs, and 16-digit card numbers), and `PushToLoki()` (Loki HTTP push API with `X-Scope-OrgID` multi-tenant header and 10-second client timeout). `RunShipper()` drives the 5-minute ticker loop and returns immediately when `LokiURL` is empty. `cmd/start.go` launches the shipper goroutine after the inventory goroutine. New config fields in `internal/config/config.go`: `log_shipping_enabled`, `loki_url`, `log_file_patterns` (defaults to `/var/log/syslog`, `/var/log/messages`, `/var/log/*.log`), `org_id`.

- **Alert-triggered runbook executor (F2.AGT.07).** New package `internal/runbook` with `Execute(action, dryRun)` function gated by a deny-by-default `AllowedActions` whitelist (`restart_service`, `clear_disk_space`, `kill_process`, `run_approved_script`). Per-action rate limiter caps executions at 5 per hour (in-memory, resets on restart). `run_approved_script` is restricted to scripts under `/etc/sencai-agent/scripts/`. The WS client (`internal/ws`) handles the new `execute_runbook` server-push message type: decodes actions from the enriched `serverMsg` struct, dispatches to `runbook.Execute` in a goroutine so the read-loop is never blocked, and sends a `runbook_result` reply with per-action outcomes and overall success flag. Capability `runbook:execute` added to `internal/whitelist/whitelist.go`.

- **deb/rpm packaging with GPG signing (F2.FLEET.02).** New `nfpm.yaml` drives nfpm v2 to produce `.deb` and `.rpm` packages for linux/amd64 and linux/arm64. New `scripts/postinstall.sh` runs `systemctl daemon-reload && systemctl enable sencai-agent` on package install; `scripts/preremove.sh` stops and disables the service before removal. New GitHub Actions workflow `.github/workflows/package.yml` cross-compiles the binary via `golang:1.22-alpine` in Docker, calls nfpm to build both package formats, and on tag pushes imports a GPG private key (`GPG_PRIVATE_KEY` / `GPG_PASSPHRASE` repo secrets) to produce detached `.asc` signatures, then attaches all artifacts to the GitHub Release. Non-tag (`workflow_dispatch`) builds upload packages as workflow artifacts. `install.sh` now hints at the deb/rpm install path when `apt-get` is detected before falling through to the binary installer. `README.md` has a new Installation section covering deb, rpm, and universal curl methods.

- **Supply-chain security (F2.FLEET.01).** GitHub Actions release workflow (`.github/workflows/release.yml`) cross-compiles linux/amd64 and linux/arm64 binaries, signs each artifact and the `checksums.txt` manifest with `cosign sign-blob` (keyless OIDC), generates `sbom.spdx.json` via `anchore/sbom-action`, publishes a GitHub Release, and pushes the Docker image to GHCR. PR build workflow (`.github/workflows/ci.yml`) runs `go build`, `go vet`, and `go test` on every push to `main`/`dev` and on pull requests. New package `internal/update` with `VerifyChecksum` (SHA-256 validation), `AtomicReplace` (atomic binary swap with `.bak` backup), `Rollback`, and `RingAssignment` (10/50/100% staged rollout by first byte of `agent_id`). New `sencai-agent update` subcommand uses ring assignment and `Updater.CheckAndApply`. New package `internal/whitelist` with deny-by-default `AllowedCommands` map; `ws/client.go` `handleCapabilitiesUpdate` now validates every server-pushed capability through `whitelist.CheckCapability` before persisting — rejected capabilities are logged and discarded.

- **Software inventory collection with EOL detection (F2.AGT.05).** New package `internal/inventory` with `Collect()` (tries `dpkg-query` then `rpm -qa`, returns `ScanResult` with `[]Package{Name, Version, Source}`) and `CheckEOL()` (queries `endoflife.date/api` for known product slugs mapped via `EOLMap`, returns `[]EOLFinding{Package, EOLInfo{EOL, EOLDate, DaysUntil, LTS, Latest}, Urgency}` with urgency levels critical/warning/info). The `start` command launches a background goroutine that waits 10 minutes after startup, then collects inventory and runs EOL checks every 24 hours. Build verified with `golang:1.22-alpine`.

- **Patch management — scan goroutine (F2.AGT.04).** New package `internal/patch` with `Scan()` (detects apt/dnf/zypper, runs the appropriate list-updates command, returns `ScanResult` with package list and severity hints) and `Apply()` (installs all updates; requires `patch_management:apply` capability check before calling). `InMaintenanceWindow()` in `internal/patch/window.go` parses simplified cron expressions (hour + weekday fields) to support scheduled patching windows. The `start` command launches a background goroutine that waits 5 minutes after startup, then scans every 24 hours and logs the result.

- **Prometheus PushGateway integration (F2.AGT.02).** New package `internal/pushgateway` with `Client` type that pushes three gauges (`sencai_agent_cpu_percent`, `sencai_agent_memory_used_bytes`, `sencai_agent_disk_used_bytes`) to a Prometheus Pushgateway on every heartbeat. Integration is opt-in via env `SENCAI_PUSHGATEWAY_URL` — when unset, the agent works exactly as before. Push is dispatched in a background goroutine (`go c.pgClient.Push(sample)`) so network latency to the gateway never delays the WebSocket heartbeat. New dependency: `github.com/prometheus/client_golang v1.20.5`.

---

## [0.1.0] — 2026-06-20

### Added

- Initial release: `enroll`, `start`, `status` CLI commands (F2.AGT.01).
- WebSocket heartbeat loop with exponential reconnect backoff.
- mTLS klientský certifikát vydaný agent-gateway při enrollmentu.
- Hostitelská telemetrie: CPU %, paměť (bytes), disk (bytes), uptime přes `gopsutil/v3`.
- Revoke server-push: smaže lokální stav a (best-effort) zastaví systemd službu.
- Capabilities update server-push: perzistuje aktualizovanou sadu schopností do config YAML.
- Systemd unit `sencai-agent.service` a installer skript `install.sh`.
