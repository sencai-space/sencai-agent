# Sencai Agent

Lightweight host agent for the Sencai platform. It enrolls with the
**agent-gateway**, sends periodic heartbeats with host telemetry, and receives
capability updates and revocation commands over a WebSocket-over-TLS connection
secured with an mTLS client certificate. Beyond the core heartbeat loop it also
runs patch management, software inventory + EOL detection, CIS/Lynis hardening
scans, Loki log shipping, and an alert-triggered runbook executor — all gated
behind a deny-by-default capability whitelist.

Lehký hostitelský agent: zaregistruje se u agent-gateway, posílá heartbeaty
a přijímá příkazy přes WSS s mTLS. Kromě toho běží na pozadí patch management,
software inventář + EOL detekce, CIS/Lynis hardening scan, Loki log shipping
a alert-triggered runbook executor — vše za deny-by-default whitelistem schopností.

---

## Obsah

- [Instalace](#installation)
- [Příkazy](#commands)
- [Co agent dělá na pozadí](#background-features)
- [Konfigurace](#configuration)
- [Build ze zdroje](#build-from-source)
- [Docker build](#docker-build)
- [systemd](#systemd)
- [Jak to funguje](#how-it-works)
- [Bezpečnost a supply-chain](#security--supply-chain)
- [Související komponenty](#related-components)
- [GitHub Overview](#github-overview)

---

## Installation

### Debian / Ubuntu (apt) / RHEL / CentOS / Fedora (rpm)

**No public apt/yum repository is published yet.** The `sencai-agent` GitHub
repo stays private, so `.deb`/`.rpm` packages built and GPG-signed by
`.github/workflows/package.yml` (přes `nfpm`) are attached only to GitHub
Releases in that private repo — not downloadable anonymously (the
`api.github.com`/`github.com/.../releases/download/...` URLs this section
used to suggest 404 for an unauthenticated `curl`). The binary install below
(via `install.sh` or the public GCS mirror) is the supported path for now.

If you have authenticated access to the private repo, the packages are
attached to each tagged release as usual and install with `dpkg -i` /
`rpm -i`; postinstall (`scripts/postinstall.sh`) runs `systemctl
daemon-reload` + `enable`, and `scripts/preremove.sh` stops the service
before removal.

### Universal (curl)

```bash
curl -fsSL https://storage.googleapis.com/sencai-agent-downloads/latest/install.sh | SENCAI_GATEWAY_URL=https://agent-gateway:4400 SENCAI_TOKEN=<token> bash
```

`install.sh` samo o sobě je zrcadleno na stejný veřejný GCS bucket jako
binárky (repo je privátní, takže `raw.githubusercontent.com` na něm
nefunguje pro anonymní stažení) — viz [Bezpečnost a
supply-chain](#security--supply-chain). Na Debian/Ubuntu hostech (detekce
`apt-get`/`dnf`/`yum`/`zypper`) vypíše poznámku výše (žádný veřejný balíčkový
repozitář zatím) a pokračuje binárním fallbackem popsaným níže.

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

Vedle heartbeatu spouští `sencai-agent start` několik staggerovaných background
goroutin (odloženy po startu, aby si nešlapaly na paty, dále periodické á 24h).
Všechny podléhají deny-by-default capability whitelistu (viz
[Bezpečnost a supply-chain](#security--supply-chain)) — server musí danou
schopnost explicitně přiznat, jinak se scan/akce neprovede.

| Funkce | Balíček | Start delay | Perioda | Capability |
|--------|---------|-------------|---------|-----------|
| Patch scan | `internal/patch` | 5 min | 24 h | `patch_management:scan` |
| Patch apply (reaktivní, viz níže) | `internal/patch` | — | — (server-push) | `patch_management:apply` + maintenance window |
| Software inventory + EOL detekce (endoflife.date API) | `internal/inventory` | 10 min | 24 h | `inventory:scan` |
| CIS/Lynis hardening scan | `internal/cis` | 15 min | 24 h | — (spuštěno lokálně, vyžaduje `lynis` binárku na hostu) |
| Log shipping do Loki (journald + soubory, PII redakce) | `internal/logshipper` | ihned, tick 5 min | 5 min | `log_shipping:system` / `log_shipping:app` + `log_shipping_enabled: true` v config.yaml |
| Prometheus Pushgateway export (opt-in) | `internal/pushgateway` | při každém heartbeatu | 30 s | — (opt-in přes `SENCAI_PUSHGATEWAY_URL`) |
| Alert-triggered runbook executor | `internal/runbook` | reaktivní (server-push) | — | `runbook:execute` |
| Self-update | `internal/update` | reaktivní (server-push) | — | `agent:update` |

### Patch management

`internal/patch` detekuje `apt`/`dnf`/`zypper` a vypíše dostupné aktualizace
(`Scan()`) na vlastním 24h tikeru, vždy — beze změny stavem `patch_management:apply`
capability, tahle jen gatuje odeslání skenu (`patch_management:scan`, viz
JSON kontrakty). `Apply()` nainstaluje dostupné aktualizace, ale **nespouští
se sama** — vyžaduje server-push `apply_patches` zprávu (F2.AGT.04, přidáno
2026-08-08 — dřív bylo `patch_management:apply`'s udělení úplný no-op,
protože nic tuhle zprávu neposílalo ani neobsluhovalo) — viz „JSON
kontrakty" níže pro přesný tvar a dvojí gating (capability A maintenance
window). `InMaintenanceWindow()` parsuje zjednodušený cron formát (hodina +
den v týdnu) pro plánovaná okna údržby — prázdný seznam oken znamená
"nikdy", ne "kdykoliv".

### Software inventory + EOL detekce

`internal/inventory` čte instalované balíčky přes `dpkg-query` nebo
`rpm -qa` a porovnává je s `endoflife.date/api`, aby detekoval balíčky
blížící se/po EOL (`critical`/`warning`/`info` urgency).

### CIS/Lynis hardening scan

`internal/cis` volá `lynis audit system --quiet --no-log --no-colors --cronjob`
(pokud je `lynis` na hostu nainstalován — jinak se goroutine bez chyby ukončí)
a parsuje hardening score (0–100), počet testů, varování a doporučení ze
stdout výstupu.

### Log shipping (Loki)

`internal/logshipper` čte systemd journal (`journalctl --output=short-iso`)
i logové soubory podle glob patternů (výchozí `/var/log/syslog`,
`/var/log/messages`, `/var/log/*.log`), redaguje PII (e-maily, IPv4, MAC
adresy, credential key-value páry, čísla platebních karet) a posílá dávky do
Loki (`PushToLoki`, Loki push API, hlavička `X-Scope-OrgID` pro multi-tenant
oddělení). Vypnuto ve výchozím stavu — aktivuje se přes `log_shipping_enabled`
+ `loki_url` v configu.

### Prometheus Pushgateway (opt-in)

`internal/pushgateway` posílá tři gauge metriky (`sencai_agent_cpu_percent`,
`sencai_agent_memory_used_bytes`, `sencai_agent_disk_used_bytes`) na
Prometheus Pushgateway při každém heartbeatu. Zapíná se pouze nastavením
`SENCAI_PUSHGATEWAY_URL` — bez něj se agent chová přesně jako dřív (žádný
extra síťový provoz).

### Runbook executor

`internal/runbook` reaguje na server-push zprávu `execute_runbook` a spouští
předschválené akce (`restart_service`, `clear_disk_space`, `kill_process`,
`run_approved_script`) přes deny-by-default whitelist `AllowedActions`.
Rate limiter omezuje max. 5 spuštění/hodinu na akci (in-memory, reset po
restartu agenta). `run_approved_script` smí spouštět jen skripty pod
`/etc/sencai-agent/scripts/`. Výsledek se vrací zprávou `runbook_result`
s per-akčním výsledkem a celkovým success flagem.

---

## Configuration

`/etc/sencai-agent/config.yaml`:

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
```

Certy v `/etc/sencai-agent/certs/` (adresář `0700`, `key.pem` `0600`).

Prometheus Pushgateway export je konfigurován výhradně přes proměnnou
prostředí `SENCAI_PUSHGATEWAY_URL` (není v `config.yaml`).

---

## Build from source

Go 1.22+:

```bash
go build -ldflags="-s -w" -o sencai-agent .
```

Cross-compile for a Linux host:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o sencai-agent-linux-amd64 .
```

---

## Docker build

```bash
docker build -t sencai-agent .
docker run --rm sencai-agent --help
```

The image is a minimal `scratch` image containing only the static binary.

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
  [Co agent dělá na pozadí](#background-features)) run staggered goroutines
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
2026-07-29. See [`CLAUDE.md`](./CLAUDE.md) for full architecture details.

---

## Security / Supply-chain

- **mTLS** — po enrollmentu agent ověřuje gateway proti CA vydané při
  enrollmentu (žádné trust-on-first-use kromě prvního `/enroll` volání, a i
  to jen s pinovaným fingerprintem nebo explicitním `--insecure-tofu`).
- **Deny-by-default capability whitelist** (`internal/whitelist`) — každá
  schopnost přiznaná serverem (i runbook akce) musí být explicitně
  whitelistovaná v binárce, jinak je zahozena.
- **Signed releases** — `.github/workflows/release.yml` cross-kompiluje
  linux/amd64 + linux/arm64, podepisuje binárky a `checksums.txt` přes
  `cosign sign-blob --key gcpkms://...` (key-based proti GCP KMS klíči, **ne**
  keyless — repo je privátní, keyless by publikoval jeho identitu do
  veřejného Rekor logu), generuje SPDX SBOM (`anchore/sbom-action`),
  publikuje GitHub Release + Docker image na `ghcr.io/sencai/sencai-agent` a
  zrcadlí artefakty (binárky, `checksums.txt`, `.sig`, `cosign.pub`,
  `install.sh`) na veřejný GCS bucket `gs://sencai-agent-downloads` pod
  `/<verze>/` a `/latest/` — repo samo zůstává privátní, bucket je veřejná
  distribuční cesta.
- **Signed packages** — `.github/workflows/package.yml` staví `.deb`/`.rpm`
  přes `nfpm` a na tagované release je GPG podepisuje (detached `.asc`
  signatures) — reálný OpenPGP klíč, nezávislý na KMS klíči výše (GCP KMS
  nemůže držet OpenPGP klíč).
- **Self-update s ring rollout** (`internal/update`) — `sencai-agent update`
  ověří SHA-256 checksum, provede atomickou výměnu binárky se zálohou
  (`.bak`) a umí rollback; nasazení je řízeno ring-assignmentem
  (10 / 50 / 100 %) podle `agent_id`.

Verifikace staženého binárního souboru (key-based — vyžaduje `cosign.pub`,
ne certifikát):

```bash
cosign verify-blob \
  --key cosign.pub \
  --signature sencai-agent-linux-amd64.sig \
  sencai-agent-linux-amd64
```

`install.sh` tohle ověření provádí automaticky, pokud je `cosign` na hostu
nainstalovaný — doplněk k povinné sha256 checksum kontrole, ne náhrada.

Plné detaily (JSON formáty zpráv, gotchas, kód-struktura) viz
[`CLAUDE.md`](./CLAUDE.md).

---

## Related components

- **agent-gateway** (port `4400`) — C2 brána, se kterou se agent páruje (WS + REST, enrollment, server-push).
- **sencai-backend (Go) `sencai-agent` content-type** (`/api/v1/sencai-agents`) — eviduje registrované agenty a jejich stav (repointed from Strapi 2026-07-29).
- **k8s-agent** — obdobná role pro Kubernetes clustery (Helm chart / manifesty), samostatný projekt.

---

## GitHub Overview

![CI](https://github.com/sencai-space/sencai-agent/actions/workflows/ci.yml/badge.svg)

| | |
|---|---|
| **CI/CD** | `ci.yml` builduje, vetuje a testuje (`go build`/`go vet`/`go test`) na push do `main`/`dev` a na PR. Release (`release.yml`) a balíčkování (`package.yml`) běží samostatně na tag `v*` nebo `workflow_dispatch`. Tento repo nemá samostatné Dependency Audit ani Gitleaks workflow (na rozdíl od některých jiných služeb v monorepu). |
| **Security** | mTLS, cosign key-based signing binárek (GCP KMS) + SBOM (SPDX), GPG-podepsané `.deb`/`.rpm` balíčky, deny-by-default capability whitelist, atomické self-update s rollbackem a ring rollout. |
| **Image** | Publikováno na `ghcr.io/sencai/sencai-agent:<tag>` (přes `release.yml`); vedle toho na stejném tagu i signed native `.deb`/`.rpm` balíčky (přes `package.yml`). |
