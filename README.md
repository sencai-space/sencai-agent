# Sencai Agent

Lightweight host agent for the Sencai platform. It enrolls with the
**agent-gateway**, sends periodic heartbeats with host telemetry, and receives
capability updates and revocation commands over a WebSocket-over-TLS connection
secured with an mTLS client certificate. Beyond the core heartbeat loop it also
runs patch management, software inventory + EOL detection, CIS/Lynis hardening
scans, Loki log shipping, and an alert-triggered runbook executor — all gated
behind a deny-by-default capability whitelist.

Lightweight host agent: it registers with agent-gateway, sends heartbeats,
and receives commands over WSS with mTLS. Beyond that, it runs patch management,
software inventory + EOL detection, CIS/Lynis hardening scans, Loki log shipping,
and an alert-triggered runbook executor in the background — all behind a deny-by-default capability whitelist.

> **Note: this repo builds TWO binaries.** Alongside the host-fleet agent described
> above there is `cmd/k8sagent/` — an in-cluster Kubernetes agent, a separate image
> `sencai-k8s-agent`, no mTLS or agent-gateway. It is deployed by the sibling
> repo `k8s-agent`, which itself contains no code. See
> [Two binaries in one repo](#two-binaries-in-one-repo).

---

## Contents

- [Two binaries in one repo](#two-binaries-in-one-repo)
- [Installation](#installation)
- [Commands](#commands)
- [What the agent does in the background](#background-features)
- [Configuration](#configuration)
- [Build from source](#build-from-source)
- [Docker build](#docker-build)
- [systemd](#systemd)
- [How it works](#how-it-works)
- [Security / Supply-chain](#security--supply-chain)
- [License](#license)
- [Publishing a release (RELEASE.md)](RELEASE.md)
- [Related components](#related-components)
- [GitHub Overview](#github-overview)

---

## Two binaries in one repo

This repository builds **two separate programs and two separate images**.
They share `go.mod`/`go.sum` and nothing else — at runtime they never talk to each other.

| | host-fleet agent | Kubernetes agent |
|---|---|---|
| Package | `main` at the repo root + `cmd/{enroll,start,status,update}.go` | `cmd/k8sagent/` |
| Dockerfile | `Dockerfile` | `Dockerfile.k8sagent` |
| Image | `ghcr.io/sencai-space/sencai-agent` | `ghcr.io/sencai-space/sencai-k8s-agent` |
| Where it runs | on the host (VM/server), systemd | as a pod in the customer's cluster |
| Counterpart | `agent-gateway` (WSS + mTLS, port 4400) | `sencai-backend`'s `/api/v1/k8s-agents/*` (HTTP) |
| State / identity | `/etc/sencai-agent/` (certs + `config.yaml`) | Kubernetes Secret in its own namespace |
| Deployed by | `install.sh`, `.deb`/`.rpm` | sibling repo `k8s-agent` (Helm chart / flat manifest) |

**The rest of this README describes the host-fleet agent**, unless stated otherwise.
The Kubernetes agent has its own contract and its own gotchas — the full description (identity,
health endpoints, URL redaction, HTTP client without redirects) is in
[`CLAUDE.md`](./CLAUDE.md), in the "`cmd/k8sagent`" section.

`cmd/k8sagent` was added by commit `3ea9500` (2026-08-08), and its
commit message gives as the reason that, until then, `k8s-agent`'s DaemonSet had been deploying
the **host-fleet** image, which never read a single one of the env variables from its ConfigMap.

**Provable from git:** `k8s-agent`'s flat manifest and its chart both referenced
`ghcr.io/sencai-space/sencai-agent` (the host-fleet image) up until commit
`a523a80` (`k8s-agent`, 2026-08-08), and set six env variables on it
(`SENCAI_API_URL`, `SENCAI_CLUSTER_NAME`, `SENCAI_NAMESPACE`,
`SENCAI_ORGANISATION_ID`, `SENCAI_HEARTBEAT_INTERVAL`,
`SENCAI_REGISTRATION_TOKEN`), while the only `os.Getenv` in this entire tree at the
time was `SENCAI_PUSHGATEWAY_URL` (`git grep os.Getenv 3ea9500^`).
So the host-fleet binary read none of those six.

**An interpretation the code does not support:** the phrasing "the container started,
reported healthy, and did nothing" (taken from that same commit message).
The DaemonSet set neither `command` nor `args`, the `Dockerfile`'s ENTRYPOINT is the
bare binary, and `rootCmd` (`cmd/root.go`) has no `Run`/`RunE` — so cobra just
prints the help text and `Execute()` returns nil, and the process exits with 0. With
`restartPolicy: Always` that is not a quietly running pod but a restart loop
(`CrashLoopBackOff`). What's more, no CI job published the `sencai-agent:dev-latest` tag as of
that same commit (`publish-dev` was only introduced in it), so
it is not certain that pod ever even started. **What that DaemonSet actually did on the
live cluster cannot be verified from this repo.**

Switching the workload to a `Deployment` with a single replica is a separate, later
change (`k8s-agent` commit `0b31c3e`, 2026-08-09 — this used to say "as of the same
date", which git does not support): the agent reads exclusively cluster-wide data, so one
pod per node produced one independent registration of the same cluster per node. That
duplication is a live observation from GKE (2 nodes) recorded in the commit message —
not verifiable from this repo.

Both images are published by a single `publish-dev` job in `.github/workflows/ci.yml`
(push to `dev` → `dev-latest`).

---

## Installation

### Debian / Ubuntu (apt) / RHEL / CentOS / Fedora (rpm)

**No public apt/yum repository is published yet.** The `.deb`/`.rpm` packages
built and cosign/KMS-signed by `.github/workflows/release.yml` (via `nfpm`)
are attached to GitHub Releases and are downloadable anonymously — the repo
is public — but there is still no `signed-by`/`gpg --dearmor` package
repository to point `apt`/`dnf`/`yum`/`zypper` at. The binary install below
(via `install.sh` or the public GCS mirror) is the supported path for now.

The packages install with `dpkg -i` / `rpm -i`; postinstall
(`scripts/postinstall.sh`) runs `systemctl daemon-reload` + `enable`, and
`scripts/preremove.sh` stops the service before removal. They are also
mirrored, with their `.sig` files, to `gs://sencai-agent-downloads/<version>/`
— the same bucket `install.sh` and the self-updater use, and the recommended
download path even though GitHub Releases work too now. Verify before
installing:

```bash
cosign verify-blob --key cosign.pub \
  --signature sencai-agent_0.1.0_amd64.deb.sig sencai-agent_0.1.0_amd64.deb
```

### Universal (curl)

```bash
curl -fsSL https://storage.googleapis.com/sencai-agent-downloads/latest/install.sh | SENCAI_GATEWAY_URL=https://agent-gateway:4400 SENCAI_TOKEN=<token> bash
```

`install.sh` itself is mirrored to the same public GCS bucket as the
binaries — that remains the primary distribution path even after the repo went public (it's
what `install.sh`, the self-updater, and `release.yml` actually point at, and where
the binary, `checksums.txt`, `.sig` files, and `cosign.pub` all live together as
a single point of verification) — see [Security / Supply-chain](#security--supply-chain).
On Debian/Ubuntu hosts (detected via `apt-get`/`dnf`/`yum`/`zypper`) it prints the
note above (no public package repository yet) and falls through to the binary
fallback described below.

After installation via deb/rpm, enroll the agent and start the service:

```bash
sencai-agent enroll --gateway https://agent-gateway:4400 --token <token> \
  --gateway-fingerprint <sha256-obtained-out-of-band>
systemctl start sencai-agent
```

`enroll` requires either `--gateway-fingerprint` (preferred — pins the TOFU
connection to a SHA-256 fingerprint of the gateway's TLS certificate,
obtained out-of-band from whoever issued the enrollment token) or the
explicit `--insecure-tofu` opt-in (no certificate verification at all —
vulnerable to MITM during the enrollment window). See [How it
works](#how-it-works).

---

## Install (curl | bash) — binary fallback

Run on the target host as **root**:

```bash
curl -fsSL https://agent.sencai.space/install.sh \
  | SENCAI_GATEWAY_URL=https://agent-gateway:4400 SENCAI_TOKEN=xxx bash
```

The installer downloads the binary, installs the systemd unit, enrolls the
agent, and starts the `sencai-agent` service.

Environment variables:

| Variable | Required | Description |
|----------|----------|-------------|
| `SENCAI_GATEWAY_URL` | yes | agent-gateway URL, e.g. `https://agent-gateway:4400` |
| `SENCAI_TOKEN` | yes | one-time enrollment token (alias: `SENCAI_ENROLLMENT_TOKEN`) |
| `SENCAI_GATEWAY_FINGERPRINT` | no | SHA-256 fingerprint of the gateway's TLS cert — pins TOFU enrollment against MITM; if omitted the installer falls back to `--insecure-tofu` (unverified) and prints a warning |
| `BINARY_URL` | no | override the release binary URL (defaults to the public GCS mirror, `.../latest/sencai-agent-linux-<arch>`) |
| `CHECKSUMS_URL` | no | override the `checksums.txt` URL (defaults alongside `BINARY_URL`) |
| `SIG_URL` | no | override the cosign `.sig` URL for the optional key-based signature check (defaults to `${BINARY_URL}.sig`) |
| `COSIGN_PUBKEY_URL` | no | override the cosign public key URL used for the optional signature check (defaults to the GCS mirror's `cosign.pub`) |

---

## Commands

```bash
# 1) Enroll — exchange the token for an mTLS client cert
#    (requires --gateway-fingerprint <sha256> OR the explicit --insecure-tofu opt-in)
sencai-agent enroll --gateway https://agent-gateway:4400 --token <token> \
  --gateway-fingerprint <sha256-obtained-out-of-band>

# 2) Start — connect, heartbeat (30s), background scans, handle server pushes
sencai-agent start

# 3) Status — config, cert expiry, gateway reachability
sencai-agent status

# 4) Update — check for a new signed release and apply it (ring rollout)
sencai-agent update
```

Config and certificates live in `/etc/sencai-agent/` (config `config.yaml`,
certs under `certs/`).

---

## Background features

Alongside the heartbeat, `sencai-agent start` launches several staggered background
goroutines (delayed after startup so they don't step on each other's toes, then periodic every 24h).
All of them are subject to the deny-by-default capability whitelist (see
[Security / Supply-chain](#security--supply-chain)) — the server must explicitly grant
the given capability, otherwise the scan/action does not run.

| Feature | Package | Start delay | Period | Capability |
|--------|---------|-------------|---------|-----------|
| Patch scan | `internal/patch` | 5 min | 24 h | `patch_management:scan` |
| Patch apply (reactive, see below) | `internal/patch` | — | — (server-push) | `patch_management:apply` + maintenance window |
| Software inventory + EOL detection (endoflife.date API) | `internal/inventory` | 10 min | 24 h | `inventory:scan` |
| CIS/Lynis hardening scan | `internal/cis` | 15 min | 24 h | — (runs locally, requires the `lynis` binary on the host) |
| Log shipping to Loki (journald + files, PII redaction) | `internal/logshipper` | immediately, 5 min tick | 5 min | `log_shipping:system` / `log_shipping:app` + `log_shipping_enabled: true` in config.yaml |
| Prometheus Pushgateway export (opt-in) | `internal/pushgateway` | on every heartbeat | 30 s | — (opt-in via `SENCAI_PUSHGATEWAY_URL`) |
| Alert-triggered runbook executor | `internal/runbook` | reactive (server-push) | — | `runbook:execute` |
| Self-update | `internal/update` | reactive (server-push) | — | `agent:update` |

### Patch management

`internal/patch` detects `apt`/`dnf`/`zypper` and always lists available updates
(`Scan()`) on its own 24h ticker, regardless of the `patch_management:apply`
capability's state — it is the separate `patch_management:scan` capability that
gates only whether the scan result gets sent (see JSON contracts). `Apply()`
installs the available updates, but **does not run on its own** — it requires a
server-push `apply_patches` message (F2.AGT.04, added
2026-08-08 — previously, granting `patch_management:apply` was a complete no-op,
because nothing ever sent or handled that message) — see "JSON
contracts" below for the exact shape and the dual gating (capability AND maintenance
window). `InMaintenanceWindow()` parses a simplified cron format (hour +
day of week) for scheduled maintenance windows — an empty window list means
"never", not "anytime".

### Software inventory + EOL detection

`internal/inventory` reads installed packages via `dpkg-query` or
`rpm -qa` and compares them against `endoflife.date/api` to detect packages
approaching or past EOL (`critical`/`warning`/`info` urgency).

### CIS/Lynis hardening scan

`internal/cis` calls `lynis audit system --quiet --no-log --no-colors --cronjob`
(if `lynis` is installed on the host — otherwise the goroutine exits without error)
and parses the hardening score (0–100), test count, warnings, and recommendations from
the stdout output.

### Log shipping (Loki)

`internal/logshipper` reads the systemd journal (`journalctl --output=short-iso`)
as well as log files matched by glob patterns (default `/var/log/syslog`,
`/var/log/messages`, `/var/log/*.log`), redacts PII (emails, IPv4, MAC
addresses, credential key-value pairs, payment card numbers), and sends batches to
Loki (`PushToLoki`, Loki push API, `X-Scope-OrgID` header for multi-tenant
separation). Disabled by default — enabled via `log_shipping_enabled`
+ `loki_url` in the config.

### Prometheus Pushgateway (opt-in)

`internal/pushgateway` sends three gauge metrics (`sencai_agent_cpu_percent`,
`sencai_agent_memory_used_bytes`, `sencai_agent_disk_used_bytes`) to the
Prometheus Pushgateway on every heartbeat. It is enabled only by setting
`SENCAI_PUSHGATEWAY_URL` — without it, the agent behaves exactly as before (no
extra network traffic).

### Runbook executor

`internal/runbook` reacts to the server-push message `execute_runbook` and runs
pre-approved actions (`restart_service`, `clear_disk_space`, `kill_process`,
`run_approved_script`) through the deny-by-default `AllowedActions` whitelist.
A rate limiter caps it at 5 executions/hour per action (in-memory, reset on
agent restart). `run_approved_script` may only run scripts under
`/etc/sencai-agent/scripts/`. The result is returned as a `runbook_result` message
with a per-action result and an overall success flag.

---

## Configuration

### Host-fleet agent — `/etc/sencai-agent/config.yaml`

```yaml
gateway_url: https://agent-gateway:4400
agent_id: <uuid>
cert_path: /etc/sencai-agent/certs/cert.pem
key_path: /etc/sencai-agent/certs/key.pem
ca_cert_path: /etc/sencai-agent/certs/ca.pem
capabilities:
  - monitor
log_shipping_enabled: false
loki_url: ""
log_file_patterns:
  - /var/log/syslog
  - /var/log/messages
  - /var/log/*.log
org_id: ""
docker_socket_path: /var/run/docker.sock
probes:
  - id: "..."
    name: "keycloak image check"
    binary: docker
    args: ["inspect", "--format", "{{.Config.Image}}", "keycloak"]
    timeout_seconds: 30
    interval_minutes: 60
```

Certs live in `/etc/sencai-agent/certs/` (directory `0700`, `key.pem` `0600`).

`probes` is not edited by hand — it is populated by the server-push message `probes_update`,
and each `binary` is checked against a fixed compile-time set,
`internal/probe.AllowedBinaries`. See [`CLAUDE.md`](./CLAUDE.md).

Prometheus Pushgateway export is configured exclusively via the environment
variable `SENCAI_PUSHGATEWAY_URL` (it is not in `config.yaml`).

### Kubernetes agent — environment variables only

`cmd/k8sagent` **has no `config.yaml`** or anything under `/etc`. It reads only these
variables (`internal/k8s/config.go`), which are set for it by the ConfigMap/Secret
from the `k8s-agent` repo:

| Variable | Required | Description |
|---|---|---|
| `SENCAI_API_URL` | yes | Platform API URL (absolute `http://`/`https://`) |
| `SENCAI_CLUSTER_NAME` | yes | Cluster name shown in the dashboard |
| `SENCAI_REGISTRATION_TOKEN` | yes | Registration token (from the Secret, not the ConfigMap) |
| `SENCAI_HEARTBEAT_INTERVAL` | no | Seconds, default `30`; must be a positive integer |
| `SENCAI_NAMESPACE` | no | Namespace the agent runs in — determines where it looks for the identity Secret |
| `SENCAI_IDENTITY_SECRET_NAME` | no | Secret the identity is persisted into after registration |
| `SENCAI_ORGANISATION_ID` | no | Optional consistency check; a wrong value only breaks registration |
| `SENCAI_HEALTH_ADDR` | no | Probe listener address, default `:8081`; **an explicitly empty value disables it** |

A missing required variable (or an unparsable interval) is fail-closed:
the process exits non-zero and never starts the loop.

---

## Build from source

Go 1.22+ (`go.mod` declares `go 1.22.0`, toolchain `go1.22.12`):

```bash
# host-fleet agent (repo root package)
go build -ldflags="-s -w" -o sencai-agent .

# Kubernetes agent (separate binary)
go build -ldflags="-s -w" -o sencai-k8s-agent ./cmd/k8sagent
```

Cross-compile for a Linux host:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o sencai-agent-linux-amd64 .
```

Go is not installed on the development machine — use `./scripts/go-docker.sh`,
or directly:

```bash
docker run --rm -v "$PWD":/app -w /app golang:1.22-alpine \
  sh -c "go build ./... && go vet ./... && go test ./..."
```

---

## Docker build

Two images, two Dockerfiles:

```bash
# host-fleet agent
docker build -t sencai-agent .
docker run --rm sencai-agent --help

# Kubernetes agent — requires an in-cluster environment; outside a cluster
# it fails on rest.InClusterConfig (this is expected behavior, not a bug)
docker build -f Dockerfile.k8sagent -t sencai-k8s-agent .
```

Both are minimal `scratch` images containing only the static binary. The version is
injected via `-ldflags -X`; `Dockerfile.k8sagent` has
`--build-arg AGENT_VERSION` for that, default `0.1.0-dev`.

> `sencai-k8s-agent` runs under `readOnlyRootFilesystem: true` and has no shell —
> that's why it has liveness/readiness over HTTP (`/healthz`, `/readyz`), not an `exec`
> probe. See [`CLAUDE.md`](./CLAUDE.md).

---

## systemd

The unit file is at `systemd/sencai-agent.service`. Manual install:

```bash
install -m 0755 sencai-agent /usr/local/bin/sencai-agent
install -m 0644 systemd/sencai-agent.service /etc/systemd/system/sencai-agent.service
sencai-agent enroll --gateway https://agent-gateway:4400 --token <token>
systemctl daemon-reload
systemctl enable --now sencai-agent
systemctl status sencai-agent
```

The service runs as `root` (required for host-level metrics) with
`CAP_NET_ADMIN`, `NoNewPrivileges`, and `ProtectSystem=full`; only
`/etc/sencai-agent` is writable.

---

## How it works

> This section describes the **host-fleet** agent. The Kubernetes agent
> (`cmd/k8sagent`) does not enroll, and has no mTLS or WebSocket — it registers via
> an HTTP POST, persists its identity into a Kubernetes Secret, and sends heartbeats
> with the `X-K8s-Agent-Token` header. See [`CLAUDE.md`](./CLAUDE.md).

- **Enroll** POSTs `{enrollment_token, hostname, os, arch, version}` to
  `<gateway>/enroll`. The first contact uses trust-on-first-use (the gateway's
  self-signed cert), and the response delivers the CA the agent trusts from then
  on. Because the TOFU connection has no CA to verify against yet, `enroll`
  requires either `--gateway-fingerprint <sha256>` (pins the connection to an
  expected certificate fingerprint, obtained out-of-band — preferred) or the
  explicit `--insecure-tofu` opt-in; without one of the two, `enroll` refuses
  to run rather than silently trusting whatever certificate is presented.
- **Heartbeat** every 30s carries `cpu_percent`, `memory_used_bytes`,
  `disk_used_bytes` collected via gopsutil.
- **Background scans** (patch, inventory, CIS, log shipping — see
  [What the agent does in the background](#background-features)) run staggered goroutines
  alongside the heartbeat loop, each gated by the capability whitelist.
- **Server pushes**: `capabilities_update` persists a new capability set
  (filtered through the whitelist — unlisted capabilities are dropped and
  logged); `revoke` removes `/etc/sencai-agent` and stops the service;
  `execute_runbook` dispatches an approved runbook action and replies with
  `runbook_result`.
- **Reconnect** uses exponential backoff (1s → 60s), resetting after a
  connection that stays up for at least 30s.

Pairs with the **agent-gateway** (port `4400`) and **sencai-backend (Go)**'s
`sencai-agent` content-type (`/api/v1/sencai-agents`) — repointed from Strapi
2026-07-29. See [`CLAUDE.md`](./CLAUDE.md) for full architecture details,
including the separate `cmd/k8sagent` contract.

---

## Security / Supply-chain

- **mTLS** — after enrollment, the agent verifies the gateway against the CA issued during
  enrollment (no trust-on-first-use except for the first `/enroll` call, and even
  that only with a pinned fingerprint or an explicit `--insecure-tofu`).
- **Deny-by-default capability whitelist** (`internal/whitelist`) — every
  capability granted by the server (including runbook actions) must be explicitly
  whitelisted in the binary, otherwise it is dropped.
- **Signed releases** — `.github/workflows/release.yml` cross-compiles for
  linux/amd64 + linux/arm64, builds `.deb`/`.rpm` (`nfpm`), generates an SPDX SBOM,
  and signs **every** artifact as well as `checksums.txt` via
  `cosign sign-blob --key gcpkms://...` (key-based, against the GCP KMS key
  `agent-signing`, **not** keyless). The repo is public, so the original reason for
  key-based signing (the repo was private, keyless would have published its identity to
  the public Rekor log) no longer applies — key-based signing stays anyway, because
  `cosign.pub` is a stable trust anchor that a customer downloads once and
  pins, whereas keyless requires an online Rekor and verification via a
  certificate chain on every single verification. It publishes a GitHub
  Release + a signed image `ghcr.io/sencai-space/sencai-agent`, and mirrors
  artifacts to the public GCS bucket `gs://sencai-agent-downloads` under
  `/<version>/` and `/latest/` (stable versions only — a prerelease does not
  overwrite `/latest/`).

  The pipeline **has no unsigned path**: without a signing credential it fails before
  it builds anything, and before publishing it verifies every signature with the same command
  a customer would run. It is triggered **only by a tag**, never by a push. How a release
  is built and how to verify a downloaded release is in **[RELEASE.md](RELEASE.md)**;
  the one-time GCP setup (two `gcloud` commands that the project owner
  must run) is an internal operational document outside this public repository.
- **Dev packages** — `.github/workflows/package.yml` is only a manual
  (`workflow_dispatch`) `.deb`/`.rpm` build for testing the packaging. Its output is
  **unsigned** and goes only into workflow artifacts, never into a Release or the
  distribution bucket. The earlier GPG signing is gone — everything is now signed by
  the single KMS key described above.
- **Self-update with ring rollout** (`internal/update`) — `sencai-agent update`
  verifies the SHA-256 checksum, performs an atomic binary swap with a backup
  (`.bak`), and supports rollback; the rollout is controlled by a ring assignment
  (10 / 50 / 100 %) based on `agent_id`.

Verifying a downloaded binary (key-based — requires `cosign.pub`,
not a certificate):

```bash
cosign verify-blob \
  --key cosign.pub \
  --signature sencai-agent-linux-amd64.sig \
  sencai-agent-linux-amd64
```

`install.sh` performs this verification automatically if `cosign` is
installed on the host — an addition to the mandatory sha256 checksum check, not a replacement.

Full details (message JSON formats, gotchas, code structure) are in
[`CLAUDE.md`](./CLAUDE.md).

---

## License

`sencai-agent` is licensed under the **[Apache License 2.0](LICENSE)**.

**Why open source, and why this repo specifically.** This binary installs
and runs **as root** on a customer's own server — it holds an mTLS client
certificate, executes remote commands (`exec`, `runbook:execute`), can
isolate the host's network (`quarantine:isolate`), and can replace its own
binary via self-update. A customer accepting that level of access has a
legitimate interest in being able to read exactly what the code does,
rather than trusting a closed binary alone. Making the source available —
and independently verifiable via signed releases and a published SBOM (see
[Security / Supply-chain](#security--supply-chain) above) — is how that
trust gets earned instead of asked for.

**Why Apache License 2.0, specifically** (not MIT, not a copyleft license):

- **Permissive, with an explicit patent grant.** MIT is permissive too, but
  says nothing about patents. Apache 2.0 adds an explicit patent license
  from every contributor, plus a termination clause if a user sues over
  patents the contributed code reads on — real protection for both Sencai
  and anyone who builds on this code, which matters more here than for a
  typical library because this is security/fleet-management tooling
  running with root privileges on other people's infrastructure.
- **Matches this repo's own biggest dependency's license.** `cmd/k8sagent`
  is built directly on `k8s.io/client-go`/`k8s.io/api`/`k8s.io/apimachinery`
  — all Apache 2.0. Licensing this repo the same way avoids a license
  mismatch with the ecosystem it's most tightly integrated with.
- **The convention for this class of software.** Comparable host/fleet
  agents that customers install with elevated privilege — osquery, Elastic
  Beats, Prometheus `node_exporter`, Grafana Agent — all ship under
  Apache 2.0. A security reviewer evaluating `sencai-agent` alongside those
  tools sees a familiar, already-vetted license, not a one-off to
  re-review from scratch.
- **Deliberately not copyleft.** The goal here is transparency and
  auditability for anyone running this binary, not obligating downstream
  users to release their own derivative work. A copyleft license (GPL,
  AGPL) would work against that goal by adding friction neither this
  project nor its customers need.

✅ **The source is public.** The `sencai-agent` GitHub repository was made
public — a customer running this binary as root should be able to read what
it does, not just trust a signed artifact. That closes the gap this section
used to describe: release artifacts were already public via the GCS mirror
(see [Supply-chain security](#security--supply-chain)), and now the source
tree is too. See `CLAUDE.md`'s own "Distribution: private repo + public GCS
mirror" section for what did and did not change with the switch — in
particular, repository history from before the switch was **not** rewritten;
the identifiers it still carries (a GCS bucket name, a KMS key resource
path, a service account email scoped to this one repo via Workload Identity
Federation) are meant to be public and are not secrets.

---

## Related components

- **agent-gateway** (port `4400`) — the C2 gateway that the **host-fleet** agent pairs with (WS + REST, enrollment, server-push). The Kubernetes agent does not go through it at all.
- **sencai-backend (Go)** — the `sencai-agent` content-type (`/api/v1/sencai-agents`) records host-fleet agents; the `k8s-agent` content-type (`/api/v1/k8s-agents/*`) records clusters and receives their register/heartbeat calls (repointed from Strapi 2026-07-29).
- **k8s-agent** — deployment artifacts (Helm chart + flat manifest) for the Kubernetes agent. **Contains no source code at all** — the binary it deploys is built here, from `cmd/k8sagent/`. The name of that repo invites the opposite reading.

---

## GitHub Overview

![CI](https://github.com/sencai-space/sencai-agent/actions/workflows/ci.yml/badge.svg)

| | |
|---|---|
| **CI/CD** | `ci.yml` builds, vets, and tests (`go build`/`go vet`/`go test`) on push to `main`/`dev` and on PRs, plus `govulncheck` (pinned to `v1.1.4` — the last version compatible with Go 1.22, `continue-on-error: true`, so **a finding does not fail the pipeline**). On push to `dev`, the `publish-dev` job additionally builds and pushes both `dev-latest` images. Release (`release.yml`) runs **only on tag `v*`** (or a manual `workflow_dispatch`) — no push trigger, see [RELEASE.md](RELEASE.md); it builds, signs, and packages everything in a single run. `package.yml` is only a manual, unsigned dev package build. This repo has no separate Dependency Audit or Gitleaks workflow (unlike some other services in the monorepo). |
| **Security** | mTLS, cosign key-based signing (GCP KMS) of **all** release artifacts — binaries, `.deb`/`.rpm`, SBOM (SPDX), and `checksums.txt` — with signature verification in the pipeline before publishing, a deny-by-default capability whitelist, atomic self-update with rollback, and ring rollout. |
| **Image** | Two images, see [Two binaries in one repo](#two-binaries-in-one-repo). `dev-latest` for **both** is published by `ci.yml`'s `publish-dev` job under the `sencai-space` org. A tagged release is published by `release.yml` — only the **host-fleet** image, now under the same org, `ghcr.io/sencai-space/sencai-agent:<tag>`, signed by cosign against its digest (an earlier `ghcr.io/sencai/…` was a real inconsistency, now fixed). `sencai-k8s-agent` still today **has no tagged release path at all**, it exists only as `dev-latest` — deployed by the Helm chart in the `k8s-agent` repo. The signed `.deb`/`.rpm` are built by that same `release.yml`. |
