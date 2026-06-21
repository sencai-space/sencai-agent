# Changelog — sencai-agent

All notable changes to the Sencai Agent binary.

Format: [Keep a Changelog](https://keepachangelog.com/) | Versioning: [Semantic Versioning](https://semver.org/)

---

## [Unreleased]

### Added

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
