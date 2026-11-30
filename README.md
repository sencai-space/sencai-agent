# Sencai Agent

> **Read-only mirror.** This repository is a read-only mirror published for transparency; development happens elsewhere, so issues and pull requests opened here are not processed.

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
- [Signed commands](#signed-commands)
- [systemd](#systemd)
- [How it works](#how-it-works)
- [Security / Supply-chain](#security--supply-chain)
- [License](#license)
- [Publishing a release (RELEASE.md)](RELEASE.md)
- [Related components](#related-components)

---

## Two binaries in one repo

This repository builds **two separate programs and two separate images**.
They share `go.mod`/`go.sum` and nothing else — at runtime they never talk to each other.

| | host-fleet agent | Kubernetes agent |
|---|---|---|
| Package | `main` at the repo root + `cmd/{enroll,start,status,update}.go` | `cmd/k8sagent/` |
| Dockerfile | `Dockerfile` | `Dockerfile.k8sagent` |
| Image | `sencai-agent` (private container registry of the project) | `sencai-agent/sencai-k8s-agent` (same registry) |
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

Both images are published by the jobs `publish-host-agent` and `publish-k8s-agent` in `.gitlab-ci.yml`
(push to `main` → `dev-latest`, `prod-latest`, `prod-<sha>`; the image tags kept their names
because deployments reference them by that exact string).

---

## Installation

### Debian / Ubuntu (apt) / RHEL / CentOS / Fedora (rpm)

**No public apt/yum repository is published yet.** The `.deb`/`.rpm` packages
built and cosign/KMS-signed by `.gitlab/ci/release.yml` (via `nfpm`)
are attached to the release of the CI project, which is **not** anonymously downloadable, and there is still no `signed-by`/`gpg --dearmor` package
repository to point `apt`/`dnf`/`yum`/`zypper` at. The binary install below
(via `install.sh` or the public download mirror on Hetzner Object Storage) is the supported path for now.

The packages install with `dpkg -i` / `rpm -i`; postinstall
(`scripts/postinstall.sh`) runs `systemctl daemon-reload` + `enable`, and
`scripts/preremove.sh` stops the service before removal. They are also
mirrored, with their `.sig` files, to `https://sencai-agent-downloads.hel1.your-objectstorage.com/<version>/`
— the same bucket `install.sh` and the self-updater use, and the recommended
download path even though the CI project's release has them too. Verify before
installing:

```bash
cosign verify-blob --key cosign.pub \
  --signature sencai-agent_0.1.0_amd64.deb.sig sencai-agent_0.1.0_amd64.deb
```

### Universal (curl)

Take the real command from the platform (Enroll New Agent). It downloads `install.sh`, checks its SHA-256 against the
value the platform issues (second channel, see "Install" below) and only then runs it; it is never piped into a shell:

```bash
d=$(mktemp -d) && curl -fsSL https://sencai-agent-downloads.hel1.your-objectstorage.com/latest/install.sh -o "$d/install.sh" \
  && echo "<INSTALLER_SHA256>  $d/install.sh" | sha256sum -c - \
  && SENCAI_GATEWAY_URL=https://fleet.sencai.space:4400 SENCAI_GATEWAY_FINGERPRINT=<sha256> SENCAI_TOKEN=<token> bash "$d/install.sh"
```

`install.sh` itself is mirrored to the same public bucket as the
binaries — that remains the primary distribution path even after the repo went public (it's
what `install.sh`, the self-updater, and `.gitlab/ci/release.yml` actually point at, and where
the binary, `checksums.txt`, `.sig` files, and `cosign.pub` all live together as
a single point of verification) — see [Security / Supply-chain](#security--supply-chain).
On Debian/Ubuntu hosts (detected via `apt-get`/`dnf`/`yum`/`zypper`) it prints the
note above (no public package repository yet) and falls through to the binary
fallback described below.

After installation via deb/rpm, enroll the agent and start the service:

```bash
sencai-agent enroll --gateway https://fleet.sencai.space:4400 --token-file /root/enroll-token \
  --gateway-fingerprint <sha256-obtained-out-of-band>
systemctl start sencai-agent
```

The enrollment token is read from `--token-file <path>` (preferred; keep the
file mode 0600), else from the `SENCAI_ENROLL_TOKEN` environment variable, else
from `--token <token>`, which still works but prints a warning: a token on the
command line is readable by every local user (`ps`, `/proc/<pid>/cmdline`).

`enroll` requires either `--gateway-fingerprint` (preferred — pins the TOFU
connection to a SHA-256 fingerprint of the gateway's TLS certificate,
obtained out-of-band from whoever issued the enrollment token) or the
explicit `--insecure-tofu` opt-in (no certificate verification at all —
vulnerable to MITM during the enrollment window). See [How it
works](#how-it-works).

---

## Install — binary fallback

The installer runs as root and then installs a root daemon, so the script itself is verified
before it runs, through a channel the download location does not control (VULN-71). Run on the
target host as **root**:

```bash
d=$(mktemp -d) && curl -fsSL https://sencai-agent-downloads.hel1.your-objectstorage.com/latest/install.sh -o "$d/install.sh" \
  && echo "<INSTALLER_SHA256>  $d/install.sh" | sha256sum -c - \
  && SENCAI_GATEWAY_URL=https://fleet.sencai.space:4400 \
     SENCAI_GATEWAY_FINGERPRINT=<sha256> SENCAI_TOKEN=xxx bash "$d/install.sh"
```

`<INSTALLER_SHA256>` is not a constant: the platform (Enroll New Agent, `POST /sencai-agents/generate-token`)
fills it into the command. It takes the value from the `install.sh` line of the release's `checksums.txt`
**only after** the signature of `checksums.txt` verifies against the key pinned in the backend
(`cosign.pub`, GCP KMS `agent-signing`), and refuses to issue a command (503) when it cannot. Someone
who can write to the download bucket can replace `install.sh`, but cannot produce that signature, so a
replaced script fails the `sha256sum -c` step before it runs. Without the platform you can do the same
by hand: download `checksums.txt` and `checksums.txt.sig` next to `install.sh`, run
`cosign verify-blob --key cosign.pub --signature checksums.txt.sig checksums.txt`, and compare the `install.sh`
line with `sha256sum install.sh`. A host without `sha256sum` cannot run the command; install coreutils
rather than dropping the check.

The installer downloads the binary, verifies its checksum and release signature,
installs the systemd unit, enrolls the agent, and starts the `sencai-agent`
service. Options follow the script: `bash "$d/install.sh" --token-file FILE`,
`--insecure-tofu`.

The enrollment token never goes on a command line (it would be readable by every
local user in the process list): the installer hands it to `sencai-agent enroll`
through the environment. Without a gateway fingerprint the installer **refuses to
enroll** unless you pass `--insecure-tofu` (or `SENCAI_INSECURE_TOFU=true`).

Environment variables:

| Variable | Required | Description |
|----------|----------|-------------|
| `SENCAI_GATEWAY_URL` | yes | public agent-gateway URL: `https://fleet.sencai.space:4400` (prod), `https://fleet.dev.sencai.space:4400` (dev); must be a name in the gateway certificate's SANs |
| `SENCAI_ENROLL_TOKEN` | yes (one of three) | one-time enrollment token (aliases `SENCAI_TOKEN`, `SENCAI_ENROLLMENT_TOKEN`); alternatively `--token-file FILE`; `--token VALUE` also works but warns (visible in the process list) |
| `SENCAI_GATEWAY_FINGERPRINT` | yes, unless `--insecure-tofu` | SHA-256 fingerprint of the gateway's TLS cert — pins TOFU enrollment against MITM. If omitted the installer exits before downloading anything, unless `--insecure-tofu` / `SENCAI_INSECURE_TOFU=true` is given |
| `SENCAI_INSECURE_TOFU` | no | `true` = same as `--insecure-tofu`: enroll WITHOUT verifying the gateway certificate (MITM risk) |
| `BINARY_URL` | no | override the release binary URL (defaults to the public download mirror, `.../latest/sencai-agent-linux-<arch>`) |
| `CHECKSUMS_URL` | no | override the `checksums.txt` URL (defaults alongside `BINARY_URL`) |
| `SIG_URL` | no | override the `.sig` URL (defaults to `${BINARY_URL}.sig`) |
| `SENCAI_COSIGN_PUBKEY_FILE` | no | path to a PEM public key to verify the signature against INSTEAD of the key pinned in `install.sh` (key rotation only). The key is never downloaded — the former `COSIGN_PUBKEY_URL` is gone |

The release signature is checked against the signing public key **pinned inside
`install.sh`** (the same key is compiled into the agent for self-updates). With
`cosign` installed it runs `cosign verify-blob`; otherwise `openssl` performs the
same ECDSA/SHA-256 check; a failure aborts the installation. Only a host with
neither tool prints a loud warning and relies on the SHA-256 checksum alone.

---

## Commands

```bash
# 1) Enroll — exchange the token for an mTLS client cert
#    (requires --gateway-fingerprint <sha256> OR the explicit --insecure-tofu opt-in;
#     the token comes from --token-file, else $SENCAI_ENROLL_TOKEN, else --token)
sencai-agent enroll --gateway https://fleet.sencai.space:4400 --token-file /root/enroll-token \
  --gateway-fingerprint <sha256-obtained-out-of-band>

# 2) Start — connect, heartbeat (30s), background scans, handle server pushes
sencai-agent start

# 3) Status — config, cert expiry, gateway reachability
sencai-agent status

# 4) Update — apply a signed release (ring rollout). The signature is checked
#    against the key built into this binary; a lower version is refused unless
#    --allow-downgrade is given.
sencai-agent update --version v0.3.0

# 5) Inventory — print the software inventory message this host would send, as
#    one line of JSON on stdout. Read-only: no network, no capability check, no
#    enrolment needed (agent_id is empty on a host that is not enrolled), and the
#    end-of-life findings stay empty because computing them needs the network.
#    Exits non-zero (after printing) when neither dpkg nor rpm is found. For
#    support, and for producing real samples.
sencai-agent inventory | jq '.packages | length'
```

Config and certificates live in `/etc/sencai-agent/` (config `config.yaml`,
certs under `certs/`).

---

## Background features

Alongside the heartbeat, `sencai-agent start` launches several staggered background
goroutines (the three scans start a random while after the first gateway connection, so a fleet that restarts together does not scan together; then periodic every 24h plus up to 5 %, see
[`internal/scanrun/schedule.go`](internal/scanrun/schedule.go); a restart of the agent starts them again).
All of them are subject to the deny-by-default capability whitelist (see
[Security / Supply-chain](#security--supply-chain)) — the server must explicitly grant
the given capability, otherwise the scan/action does not run.

| Feature | Package | Start delay | Period | Capability |
|--------|---------|-------------|---------|-----------|
| Patch scan (runs `apt-get update` on apt hosts: refreshes the package lists, takes the apt lock, up to 2 min; installs nothing) | `internal/patch` | 2 to 4 min after the first gateway connection (5 min after start if the gateway is unreachable) | 24 h + up to 5 % | `patch_management:scan` |
| Patch apply (reactive, see below) | `internal/patch` | — | — (server-push) | `patch_management:apply` + maintenance window |
| Software inventory + EOL detection (endoflife.date API) | `internal/inventory` | 60 to 120 s after the first gateway connection (10 min after start if the gateway is unreachable) | 24 h + up to 5 % | `inventory:scan` |
| CIS/Lynis hardening scan | `internal/cis` | 3 to 6 min after the first gateway connection (15 min after start if the gateway is unreachable) | 24 h + up to 5 % | — (runs locally, requires the `lynis` binary on the host) |
| Log shipping to Loki (journald + files, PII redaction) | `internal/logshipper` | immediately, 5 min tick | 5 min | `log_shipping:system` / `log_shipping:app` + `log_shipping_enabled: true` in config.yaml |
| Prometheus Pushgateway export (opt-in) | `internal/pushgateway` | on every heartbeat | 30 s | — (opt-in via `SENCAI_PUSHGATEWAY_URL`) |
| Alert-triggered runbook executor | `internal/runbook` | reactive (server-push) | — | `runbook:execute` |
| Self-update | `internal/update` | reactive (server-push) | — | `agent:update` |
| Host secret delivery (Secret Injection `file` / `env_var`, see below) | `internal/secretdelivery` | reactive (server-push); capability report 5 s after connecting | 5 min (report) | `secret:deliver` + `enabled: true` in `/etc/sencai-agent/secret-delivery.yaml` |

### Patch management

`internal/patch` detects `apt`/`dnf`/`zypper` and always lists available updates
(`Scan()`) on its own 24h ticker, regardless of any apply capability; the separate
`patch_management:scan` capability gates only whether the scan result gets sent (see JSON
contracts). It installs nothing.

**Installing is controlled fix, apply v2 (apt only, `command_proto` 3).** Three signed
kinds, no unsigned form: `patch_preview` (simulates a transaction with `apt-get -s` and
reports it; capability `patch_management:scan`), `patch_apply` (installs exactly an approved
list; capability `patch_management:apply`, **sensitive**) and `gate_check` (capability
`patch_management:gate`, handled by VM-A07). What `patch_apply` does and refuses:

- installs only the approved items plus the dependency names the approval allows
  (`allow_deps`); a package outside them, a **removal**, a **held** package or any package
  of the hard deny list (kernel, Docker/containerd/runc, k3s/Kubernetes, MongoDB, PostgreSQL,
  MySQL/MariaDB, Redis/Valkey, also as a dependency) refuses the whole run before apt
  changes anything. The signed `exclude` list can only add to the deny list;
- never reboots, never restarts a service (a temporary `policy-rc.d` defers restarts unless
  the signed command says `allow`; a `policy-rc.d` the host already has is left alone and
  reported; removed as soon as apt is done), never edits `sources.list`, never uses `-f`, `--allow-downgrades`,
  `--allow-remove-essential`, `dist-upgrade` or `autoremove`;
- the **window** is the absolute `[window_start, window_end)` of the command, checked in the
  agent against `max(wall clock, highest authenticated iat)` and again in the helper against
  the wall clock. It is a *start* constraint: a started install is never signalled;
  `max_run_s` only raises `overran_max_run` in the result;
- the install runs in a **detached helper**, `sencai-agent patch-run --spec <file>` (hidden;
  started by `systemd-run` as a transient unit, or as a `setsid` child where there is no
  systemd), not in the agent and not in the websocket session. It writes a journal in
  `<config dir>/patch/` (`<cid>.spec.json`, `<cid>.json`, `<cid>.ack`; mode 0600 in a 0700 directory).
  The agent reports what the journal says and keeps reporting across a dropped connection or
  an agent restart: the current state after every (re)connect, the final result again every
  60 s until the gateway sends `result_ack`. A helper that is gone without a result is
  reported as `interrupted` after 15 s, with `dpkg --audit` and the restart facts; **nothing
  repairs dpkg automatically**;
- the install is bound to the simulated transaction: every package of it is named
  `name[:arch]=version` and apt may remove nothing; right before the install the transaction is
  simulated once more and the signed window checked again (a repository that moved, or a window
  that closed meanwhile, refuses the run with nothing changed: `transaction_changed`,
  `outside_window`); after it, a package outside the transaction that changed fails the result
  (`transaction_exceeded`). One apply runs per host: the lock is a file in the root-only patch
  directory, which a preview and the patch scan's `apt-get update` also respect; an apply that
  coincides with one of those waits up to 150 s for it before it answers `another_apply_running`;
- packages named explicitly keep their *automatic* install mark (apt would otherwise turn it
  manual), and the result carries real counts: `applied_count` is the number of items whose
  installed version equals the simulated one;
- after the final result the agent asks for a fresh inventory and patch scan through the
  registered scan runners (`post_scan`); the result says `scheduled` or `skipped`;
- the legacy `apply_patches` frame and the signed kind `patches` (which carried no package
  list and ran `apt-get upgrade -y`) are only **refused**: `blanket_upgrade_retired`.

The helper needs root, `apt-get`, `dpkg-query` and `apt-mark` and, for the transient unit,
`systemd-run`; without systemd it runs as a `setsid` child. See "systemd" below for why it
must not simply be a child of the agent.

### Software inventory + EOL detection

`internal/inventory` reads installed packages via `dpkg-query` or
`rpm -qa` and compares them against `endoflife.date/api` to detect packages
approaching or past EOL (`critical`/`warning`/`info` urgency).

The message is inventory format v2 (`"format_version": 2`). Besides the binary
package name and version, every package carries its architecture and its
**source package** (`src_name`/`src_version`; Debian and Red Hat track
vulnerabilities by source package, so a list without it cannot be matched), and
the message carries host facts: `/etc/os-release` fields, package-manager
architecture, the running kernel, whether a reboot is pending, and the k3s and
containerd versions. Only dpkg packages in state `installed` are listed (removed
packages with configuration files left behind are not). Docker containers carry
`image_id` and the registry `repo_digests` of their image (at most 200 images per
scan). Limits: 20 000 packages, 255 bytes per string, 4 MiB per message; anything
cut is named in the top-level `error`. A fact that cannot be read is left empty
or omitted, never guessed. `sencai-agent inventory` prints exactly this message.

### CIS/Lynis hardening scan

`internal/cis` calls `lynis audit system --quiet --no-log --no-colors --cronjob`
(if `lynis` is installed on the host — otherwise the goroutine exits without error)
and parses the hardening score (0–100), test count, warnings, and recommendations from
the stdout output.

### Delivery of scan results while offline

The patch scan, the software inventory and the CIS scan run once a day. A result that
cannot be written because there is no connection to the gateway (or the write fails)
is no longer dropped: it is kept in `/etc/sencai-agent/spool/` and sent right after the
next successful connect, oldest first. Only the **newest** result of each kind is
kept, so a long outage leaves at most three small files, and a newer scan replaces an
older spooled one. A result sent live also removes an older spooled one of the same
kind, so an older result is never delivered after a newer one.

The agent runs as root, so the spool is strict about what it trusts: the directory must
be a real directory (not a symbolic link) owned by the agent user with mode `0700`,
`/etc/sencai-agent` itself must not be writable by group or others, files are `0600`,
written to a temporary file and renamed into place, and at most 8 MiB. A file that is
a link, has another owner or mode, is hard-linked, is not a regular file, is too large or
is not the JSON the agent wrote is **discarded with a log line**; it is never sent and
never stops the agent. A spooled result is also checked again before it is sent: the
matching capability must still be granted and it must carry this agent's id. Revoking the
agent removes the directory with the rest of `/etc/sencai-agent`.

**There is no end-to-end acknowledgement.** The gateway passes a result on to the
backend without answering the agent, so the agent can only know that the WebSocket write
succeeded, and that is what it treats as delivered. A result lost after that point (the
gateway or the backend down at that instant) is not resent; the next daily scan replaces
it. A crash between the write and removing the file sends the same result once more after
the restart.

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

Action parameters are validated strictly: `clear_disk_space` only cleans under
`/tmp`, `/var/tmp`, `/var/log` and `/var/cache` (checked on the symlink-resolved
path; `older_than_days` is a whole number from 1 to 3650; `find -xdev` never
crosses a mount point); `kill_process` takes an exact process **name**
(`pkill -x`, not a pattern; `sshd`, `sencai-agent`, `systemd` and `init` are
protected); `restart_service` rejects unit names that start with `-`. Each
action's output is capped at 64 KiB.

### Host secret delivery

`internal/secretdelivery` writes a Secret Injection value of type `file` or
`env_var` onto this host when the platform sends a `secret_delivery` command. It
does nothing unless **both** of these hold:

1. the platform granted the `secret:deliver` capability (treat it as sensitive as
   `exec`), and
2. the host's owner created `/etc/sencai-agent/secret-delivery.yaml` with
   `enabled: true`. The agent only ever reads this file; it is separate from
   `config.yaml`, which the agent rewrites on every capability push.

```yaml
enabled: true
file_path_prefixes:          # omitted → ["/run/sencai-secrets/"]; [] → no file delivery
  - /run/sencai-secrets/
env_units: [app.service]     # units that may receive variables; default: none
try_restart_units: []        # units the agent may try-restart after a change
cleanup_on_revoke: true      # omitted → true
```

The file must be a regular file owned by root, not writable by group or others,
and at most 16 KiB. Anything wrong disables delivery and is reported to the
platform as a configuration error. The agent looks at the file again before each
command and each report (at most once every 10 s), so a change needs no restart.

A prefix under `/etc` can never be allowed. The unit's `ProtectSystem=full` keeps
`/etc`, `/usr` and `/boot` read-only for the agent, so use a location like
`/var/lib/myapp/` or `/srv/myapp/`.

How a value travels:

- The command carries only ids.
- The agent generates a one-off X25519 key and asks for the value with a request
  signed by its mTLS key. The value comes back sealed to that key, so the gateway
  only relays ciphertext.
- Files are written atomically, without following symlinks. An existing file is
  overwritten only when the agent's own manifest
  (`/etc/sencai-agent/secret-deliveries.json`) shows it wrote that file.
- Variables go into a Sencai-owned EnvironmentFile under `/run/sencai-agent/env/`
  plus a runtime drop-in, followed by `systemctl daemon-reload`. It runs
  `try-restart` only when both the command and `try_restart_units` allow it.
- The value never appears in a log line, a command line, a result or the manifest.

The agent sends the platform a signed report of its policy and of whether each
delivered target is still present:

- 5 s after connecting,
- every 5 minutes,
- after each delivery.

On revoke, with `cleanup_on_revoke: true`, the agent removes what it delivered
before it wipes `/etc/sencai-agent`. It can only do that if it is connected when
it is revoked: an agent that is offline then never receives the revoke. Deleting
an agent in the platform sends nothing to the host at all.

The signed request protects against a gateway compromised after this agent
enrolled. It does not protect against one compromised while it enrolled: today the
gateway generates the agent's private key.

The signature also proves nothing about the commands the agent receives. Whoever
holds the gateway's service secret can make it push a `secret_delivery` command.
Such a command cannot deliver a value, because the platform releases a value only
for its own current command. It can still remove a delivered value, or turn the
platform's next command for that injection into a no-op. The agent narrows this:

- it refuses a removal far out of sequence;
- it restarts a unit only as the delivery recorded;
- it does not let an accepted forged removal block later deliveries.

Closing the gap needs the platform to confirm each command before the host acts on
it, and that is not built yet.

Details are in [`CLAUDE.md`](./CLAUDE.md).

---

## Configuration

### Host-fleet agent — `/etc/sencai-agent/config.yaml`

```yaml
gateway_url: https://fleet.sencai.space:4400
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

### Behind a proxy

`sencai-agent enroll` and `sencai-agent start` honour `HTTPS_PROXY` and `NO_PROXY` (and the
lower-case spellings), the same way other Go programs do (`http.ProxyFromEnvironment`). The
update download, the Loki and Pushgateway clients and the end-of-life lookup use Go's default
transport and therefore already did.

```bash
# enrollment: the variables are read from your shell
HTTPS_PROXY=http://proxy.corp:3128 NO_PROXY=.corp \
  sencai-agent enroll --gateway https://fleet.sencai.space:4400 --token-file /root/token \
  --gateway-fingerprint <sha256>

# the service: put them in the unit's environment, not in config.yaml
systemctl edit sencai-agent        # then add:
#   [Service]
#   Environment=HTTPS_PROXY=http://proxy.corp:3128
#   Environment=NO_PROXY=.corp
systemctl restart sencai-agent
```

The gateway link is TLS between the agent and the gateway **inside** an HTTP `CONNECT`
tunnel: the proxy sees the gateway's host name and port, not the traffic. The pinned
gateway fingerprint of enrollment and the mTLS handshake (server certificate checked
against `ca.pem`, client certificate presented) are exactly the same as without a proxy,
and a proxy that answers `CONNECT` and then terminates TLS itself is rejected by them.

Rules: the proxy URL must be `http://` (an `https://` or `socks5://` proxy is refused with
a message saying so); credentials may be given as `http://user:password@host:3128` and are
never logged (the log says only `http://host:3128`); Go never proxies `localhost` or a
loopback address whatever `NO_PROXY` says. **Quarantine behind a proxy:** network isolation
keeps the control channel alive by excepting the gateway's address in the firewall and, when
the gateway link goes through a proxy (the same decision the connection itself makes,
`NO_PROXY` included), also the proxy's address, limited to the proxy's TCP port (default 80
when the proxy URL names none). The rule is tagged `sencai-quarantine-proxy-<agent id>` and
removed by `quarantine_release` like the other two. **What this means for isolation:** an
isolated host can still use that proxy, so what it can still reach is whatever the proxy
allows. Limit the proxy's access list to the gateway (for example a CONNECT allowlist of the
gateway's host and port) if an isolated host must not reach anything else. If the proxy's
name cannot be resolved when the host is to be isolated, the agent refuses to isolate, as it
does for the gateway. A host that was isolated by an earlier release (DROP and the gateway
exception only) is not repaired remotely: its link through the proxy is already cut, so
remove the rules tagged `sencai-quarantine-<agent id>` and `sencai-quarantine-gateway-<agent id>`
on the host once.

### On-premise hosts: check before you install

A server in your own network (behind a firewall, perhaps behind a proxy) can be checked
before anything is installed with `scripts/onprem-preflight.sh`. It is read-only: it
checks the operating system, architecture, systemd, the tools the installer needs
(`curl`, `cosign` or `openssl`+`base64`), the clock, DNS, HTTPS to the download mirror,
TCP/TLS to the gateway (through `HTTPS_PROXY` when one is set, with `NO_PROXY`
honoured) and `endoflife.date`, and prints the SHA-256 fingerprint of the gateway
certificate it sees, which must equal the one in your install command.

```bash
# from the release mirror (published with the first release after VM-D03; not yet there before that).
# Download first, compare with the line in the signed checksums.txt (see "Install"), then run:
curl -fsSL https://sencai-agent-downloads.hel1.your-objectstorage.com/latest/onprem-preflight.sh -o onprem-preflight.sh
bash onprem-preflight.sh
# from a checkout (before that release):
bash scripts/onprem-preflight.sh [--gateway URL] [--download-base URL] [--skip-eol]
```

Exit code `0` = nothing blocks the installation, `1` = at least one `[FAIL]`. The
network requirements, the proxy and mirror options and what the agent does and does
not do are in the customer documentation, "Installing the agent on-premise"
(`docs.sencai.space/fleet/onprem-install/`).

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
| `SENCAI_SECRET_INJECTION_ENABLED` | no | `true`/`false`, default `false` — lets the agent execute Secret Injection commands (`k8s_secret.apply`/`k8s_secret.delete`) |
| `SENCAI_SECRET_INJECTION_NAMESPACES` | no | Comma-separated namespaces Secret Injection may write to (at most 50; `kube-*` and the agent's own namespace are refused). Must be non-empty when enabled |

A missing required variable (or an unparsable interval) is fail-closed:
the process exits non-zero and never starts the loop.

The two Secret Injection variables are the exception: an invalid value
never stops the agent. The feature stays off, the error is logged once and
reported in every heartbeat (the platform shows it as a configuration
error), and monitoring keeps running. Secret Injection writes only Secrets
it can prove it created (labels, `sencai.space/agent-id` and
`sencai.space/writer` annotations), reads a Secret's metadata before ever
reading its data, and fetches each value sealed to a per-command X25519 key
— see `internal/k8s/secretinject.go` and the `k8s-agent` chart's
`secretInjection` values for the RBAC it needs.

---

## Build from source

Go 1.27 is the toolchain used by CI and the Dockerfiles (`go.mod` declares the minimum `go 1.26.0`, no separate `toolchain` directive):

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
docker run --rm -v "$PWD":/app -w /app golang:1.27-alpine \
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

## Signed commands

The agent executes privileged commands from agent-gateway (`exec`, runbooks, patches,
quarantine, updates, secret delivery, revoke, capabilities, probes) only inside a
`signed_command` envelope signed by a key it trusts, so the gateway, the network and the
shared service secret are carriers, not authorities. Format, algorithm and the reason
codes are specified by the golden vectors in `internal/fleetsig/testdata/`.

| Setting | Meaning |
|---|---|
| `command_signing: required` in `config.yaml` | unsigned privileged frames are refused from the first moment (default for new enrollments of a build with production keys) |
| `command_signing: auto` (or unset) | unsigned frames still work until the first signed envelope is accepted; then the one-way latch `command-signing.lock` is created and they are refused for good; after the build's compiled-in sunset (build date + 30 days) `auto` behaves like `required` |
| anything else | behaves as `required` (there is no `off`) |

State lives in `/etc/sencai-agent/command-state.json` (fixed size, written in place),
`command-signing.lock` and `command-state.flock`. Commands:

```bash
sencai-agent signing status           # mode, latch, trusted keys, verified capabilities
sencai-agent signing selftest         # can this build verify a signed command at all?
sudo systemctl stop sencai-agent
sudo sencai-agent signing reset --yes # clear replay memory/leases/fence; keeps revocations and the latch
```

`SENCAI_AGENT_ALLOW_EXTRA_KEYS=true` in the service environment (development hosts only,
`install.sh --extra-keys-dir`) makes the agent also trust `extra-roots.pub` and
`extra-command-keys.pub` from the config directory. For test machines on dev there is a DEV REFERENCE BUILD that compiles the dev fleet key in
(`scripts/build-dev-reference.sh`, Go tag `devtrust`; never a release, no self-update), so no extra
key files are needed. The keys compiled into this repository
are production keys: two trust roots and one bootstrap command key (identifiers in
`RELEASE.md`, section 6). The bootstrap command key has no private half, so a build that
carries only it cannot be ordered to do anything until the production command key arrives with
a later release or a `trust_update` signed by both roots (operator tool `cmd/fleet-trust`,
procedure in `RELEASE.md`, section 7). A release build that still carried
the published TEST keys is refused (`scripts/check-fleet-keys.sh --release`). Details:
`CLAUDE.md`, "Signed commands".

---

## systemd

The unit file is at `systemd/sencai-agent.service`. Manual install:

```bash
install -m 0755 sencai-agent /usr/local/bin/sencai-agent
install -m 0644 systemd/sencai-agent.service /etc/systemd/system/sencai-agent.service
sencai-agent enroll --gateway https://fleet.sencai.space:4400 --token <token>
systemctl daemon-reload
systemctl enable --now sencai-agent
systemctl status sencai-agent
```

The service runs as `root` (required for host-level metrics) with
`CAP_NET_ADMIN`, `NoNewPrivileges`, and `ProtectSystem=full`. That makes `/usr`,
`/boot` and `/etc` read-only for the agent, except `/etc/sencai-agent` and
`/usr/local/bin` (`ReadWritePaths`; the second one lets a self-update replace the
binary — before signed commands it was missing, so a self-update under the shipped
unit most likely failed with a read-only file system, which was never checked on a
host). `/run` and `/var` stay writable, and host secret delivery
relies on that: the default prefix is `/run/sencai-secrets/`, env files live
under `/run/sencai-agent/env/`, and drop-ins under `/run/systemd/system/`. (This
paragraph used to say only `/etc/sencai-agent` was writable, which is not what
`ProtectSystem=full` does.)

**This sandbox is why the patch apply helper is not a child of the agent.** Anything the
agent starts inherits `ProtectSystem=full` and `NoNewPrivileges=true`, so `/usr` and `/etc`
are read-only for it and `apt-get install` would fail halfway (the retired `patch.Apply`
could never have installed anything under this unit). `patch_apply` therefore starts its helper
with `systemd-run` (a transient unit in PID 1's namespace: no `ProtectSystem`, not in the agent's
cgroup, so it also survives an agent restart or self-update). The unit file is unchanged. Apply
v2 needs `systemd-run`, or a host/container without systemd, where the helper is a `setsid`
child. Release note: this has been derived from systemd's documentation and from a container
without systemd; the `systemd-run` path has not yet been run on a real systemd host.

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
- **Server pushes**:
  - `capabilities_update` persists a new capability set, filtered through the
    whitelist (unlisted capabilities are dropped and logged).
  - `revoke` first removes what host secret delivery wrote (when the local
    policy allows it), then removes `/etc/sencai-agent` and stops the service.
  - `execute_runbook` dispatches an approved runbook action and replies with
    `runbook_result`.
  - `secret_delivery` writes a Secret Injection value to a file or to a systemd
    unit's environment (see [Host secret delivery](#host-secret-delivery)).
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
- **Signed releases** — `.gitlab/ci/release.yml` cross-compiles for
  linux/amd64 + linux/arm64, builds `.deb`/`.rpm` (`nfpm`), generates an SPDX SBOM,
  and signs **every** artifact as well as `checksums.txt` via
  `cosign sign-blob --key gcpkms://...` (key-based, against the GCP KMS key
  `agent-signing`, **not** keyless). Two independent reasons, both current: the
  repository is private, and keyless signing would publish its identity and workflow
  to the public Rekor transparency log; and, regardless of visibility,
  `cosign.pub` is a stable trust anchor that a customer downloads once and
  pins, whereas keyless requires an online Rekor and verification via a
  certificate chain on every single verification. It publishes a release of the CI project
  + a signed image in the project's private container registry, and mirrors
  artifacts to the public Hetzner Object Storage bucket `sencai-agent-downloads` (`https://sencai-agent-downloads.hel1.your-objectstorage.com`) under
  `/<version>/` and `/latest/` (stable versions only — a prerelease does not
  overwrite `/latest/`).

  The pipeline **has no unsigned path**: without a signing credential it fails before
  it builds anything, and before publishing it verifies every signature with the same command
  a customer would run. It is triggered **only by a tag or by a manual pipeline with `VERSION`**,
  never by a push to a branch. How a release
  is built and how to verify a downloaded release is in **[RELEASE.md](RELEASE.md)**,
  which also lists the CI variables and the one-time signing-trust setup that the project owner must run (documented internally).
- **Dev packages** — the `package-dev` job in `.gitlab-ci.yml` is only a manual
  `.deb`/`.rpm` build for testing the packaging. Its output is
  **unsigned** and goes only into job artifacts, never into a Release or the
  distribution bucket. The earlier GPG signing is gone — everything is now signed by
  the single KMS key described above.
- **Self-update with ring rollout** (`internal/update`) — `sencai-agent update`
  validates the target version, refuses a downgrade, verifies the SHA-256
  checksum and then the **release signature against the public key compiled into
  the agent** (mandatory: no signature, no key, or a wrong signature makes the
  update fail; the key is never downloaded from the mirror), executes the new binary
  only after that, performs an atomic swap with an executable backup (`.bak`), and
  rolls back on a failed healthcheck; the rollout is controlled by a ring assignment
  (10 / 50 / 100 %) based on `agent_id`. Two environment switches exist for
  development hosts and deliberate rollbacks: `SENCAI_AGENT_ALLOW_UNSIGNED_UPDATE=true`
  (waives only a MISSING signature, logged loudly) and `SENCAI_AGENT_ALLOW_DOWNGRADE=true`.

Verifying a downloaded binary (key-based — requires `cosign.pub`,
not a certificate):

```bash
cosign verify-blob \
  --key cosign.pub \
  --signature sencai-agent-linux-amd64.sig \
  sencai-agent-linux-amd64
```

`install.sh` performs this verification automatically (with `cosign`, or `openssl`
if `cosign` is missing) against a key pinned inside the script — in addition to the
mandatory sha256 checksum check. `cosign.pub` on the mirror is for humans verifying
by hand; neither `install.sh` nor the agent downloads it.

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
rather than trusting a closed binary alone. Apache 2.0 is chosen so that
publishing the source stays possible without a licensing decision standing
in the way. ⚠️ **Today the source is not published** — see the note at the
end of this section. What *is* independently verifiable right now is the
build: signed releases and a published SBOM (see
[Security / Supply-chain](#security--supply-chain) above).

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

⚠️ **The source is not published today.** The repository was briefly made
public on 2026-09-09 and reverted the same day. What is published is the
**build**: signed binaries, `checksums.txt`, `.sig` files, `cosign.pub` and
`install.sh` on the public mirror `https://sencai-agent-downloads.hel1.your-objectstorage.com`. That mirror is
the only way a user obtains this agent, and it needs no account.

So the gap this section describes is **open**: a customer can verify that the
binary they downloaded is the one Sencai built and signed, but cannot read what
it does. The Apache 2.0 license above is not conditional on that — it is the
license this code carries, and it removes one obstacle to publishing later.

⚠️ One measured consequence, stated because the opposite is the natural
assumption: **keeping the repository private does not conceal the dependency
versions.** A release binary is built with `-ldflags="-s -w"`, which strips
symbols but leaves Go's embedded build info intact — `go version -m` on a
downloaded binary prints every module and its exact version (measured
2026-09-09: 16 modules for the host agent, 39 for the Kubernetes agent). Anyone
who downloads a build can run `govulncheck` against it and reach the same
conclusions a dependency alert would. Dependency hygiene answers that;
visibility does not.

## Enrollment

Enrollment requires sencai-agent v0.3.7 or newer: the agent makes its own private key and enrolls with a certificate signing request, so the gateway never sees the key (see `RELEASE.md`).
