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

> **Pozor: tenhle repo staví DVĚ binárky.** Vedle host-fleet agenta popsaného
> výše je tu `cmd/k8sagent/` — in-cluster Kubernetes agent, samostatný image
> `sencai-k8s-agent`, žádné mTLS ani agent-gateway. Nasazuje ho sourozenecký
> repo `k8s-agent`, který sám žádný kód neobsahuje. Viz
> [Dvě binárky v jednom repu](#two-binaries-in-one-repo).

---

## Obsah

- [Dvě binárky v jednom repu](#two-binaries-in-one-repo)
- [Instalace](#installation)
- [Příkazy](#commands)
- [Co agent dělá na pozadí](#background-features)
- [Konfigurace](#configuration)
- [Build ze zdroje](#build-from-source)
- [Docker build](#docker-build)
- [systemd](#systemd)
- [Jak to funguje](#how-it-works)
- [Bezpečnost a supply-chain](#security--supply-chain)
- [Licence](#license)
- [Vydání release (RELEASE.md)](RELEASE.md)
- [Související komponenty](#related-components)
- [GitHub Overview](#github-overview)

---

## Two binaries in one repo

Tenhle repozitář staví **dva samostatné programy a dva samostatné images**.
Sdílejí `go.mod`/`go.sum` a nic víc — za běhu spolu vůbec nemluví.

| | host-fleet agent | Kubernetes agent |
|---|---|---|
| Balíček | `main` v kořeni + `cmd/{enroll,start,status,update}.go` | `cmd/k8sagent/` |
| Dockerfile | `Dockerfile` | `Dockerfile.k8sagent` |
| Image | `ghcr.io/sencai-space/sencai-agent` | `ghcr.io/sencai-space/sencai-k8s-agent` |
| Kde běží | na hostu (VM/server), systemd | jako pod v clusteru zákazníka |
| Protějšek | `agent-gateway` (WSS + mTLS, port 4400) | `sencai-backend`'s `/api/v1/k8s-agents/*` (HTTP) |
| Stav / identita | `/etc/sencai-agent/` (certy + `config.yaml`) | Kubernetes Secret ve vlastním namespace |
| Nasazuje | `install.sh`, `.deb`/`.rpm` | sourozenecký repo `k8s-agent` (Helm chart / flat manifest) |

**Zbytek tohohle README popisuje host-fleet agenta**, pokud není řečeno jinak.
Kubernetes agent má vlastní kontrakt a vlastní gotchas — plný popis (identita,
health endpointy, redakce URL, HTTP klient bez redirectů) je v
[`CLAUDE.md`](./CLAUDE.md) v sekci „`cmd/k8sagent`".

`cmd/k8sagent` přidal commit `3ea9500` (2026-08-08) a jako důvod ve své
commit message uvádí, že `k8s-agent`'s DaemonSet do té doby nasazoval
**host-fleet** image, který ani jednu z env proměnných z jeho ConfigMapy
nikdy nečetl.

**Doložitelné z gitu:** `k8s-agent`'s flat manifest i chart odkazovaly
`ghcr.io/sencai-space/sencai-agent` (host-fleet image) až do commitu
`a523a80` (`k8s-agent`, 2026-08-08) a nastavovaly mu šest env proměnných
(`SENCAI_API_URL`, `SENCAI_CLUSTER_NAME`, `SENCAI_NAMESPACE`,
`SENCAI_ORGANISATION_ID`, `SENCAI_HEARTBEAT_INTERVAL`,
`SENCAI_REGISTRATION_TOKEN`), zatímco jediný `os.Getenv` v celém tomhle
stromě byl tehdy `SENCAI_PUSHGATEWAY_URL` (`git grep os.Getenv 3ea9500^`).
Host-fleet binárka tedy z těch šesti nečetla ani jednu.

**Interpretace, kterou kód nepodporuje:** formulace „kontejner startoval,
hlásil se jako zdravý a nedělal nic" (převzatá z téže commit message).
DaemonSet nenastavoval `command` ani `args`, `Dockerfile`'s ENTRYPOINT je
holá binárka a `rootCmd` (`cmd/root.go`) nemá `Run`/`RunE` — cobra tedy jen
vypíše nápovědu a `Execute()` vrátí nil, proces skončí s 0. Při
`restartPolicy: Always` to není tiše běžící pod, ale restart smyčka
(`CrashLoopBackOff`). Tag `sencai-agent:dev-latest` navíc do stejného
commitu nepublikoval žádný CI job (`publish-dev` vznikl až v něm), takže
není jisté, že se ten pod vůbec kdy rozběhl. **Co ten DaemonSet dělal na
živém clusteru, z tohohle repa ověřit nejde.**

Přepnutí workloadu na `Deployment` s jednou replikou je samostatná, pozdější
změna (`k8s-agent` commit `0b31c3e`, 2026-08-09 — dřív tu stálo „od téhož
data", což git nedokládá): agent čte výhradně clusterová data, takže jeden
pod na uzel vyráběl jednu nezávislou registraci téhož clusteru na uzel. Ta
duplicita je živé pozorování z GKE (2 uzly) zapsané v commit message —
z repa neověřitelné.

Oba images publikuje jeden `publish-dev` job v `.github/workflows/ci.yml`
(push do `dev` → `dev-latest`).

---

## Installation

### Debian / Ubuntu (apt) / RHEL / CentOS / Fedora (rpm)

**No public apt/yum repository is published yet.** The `.deb`/`.rpm` packages
built and cosign/KMS-signed by `.github/workflows/release.yml` (přes `nfpm`)
are attached to GitHub Releases and are downloadable anonymously — the repo
is public — but there is still no `signed-by`/`gpg --dearmor` package
repository to point `apt`/`dnf`/`yum`/`zypper` at. The binary install below
(via `install.sh` or the public GCS mirror) is the supported path for now.

The packages install with `dpkg -i` / `rpm -i`; postinstall
(`scripts/postinstall.sh`) runs `systemctl daemon-reload` + `enable`, and
`scripts/preremove.sh` stops the service before removal. They are also
mirrored, with their `.sig` files, to `gs://sencai-agent-downloads/<verze>/`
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

`install.sh` samo o sobě je zrcadleno na stejný veřejný GCS bucket jako
binárky — to zůstává primární distribuční cestou i po zveřejnění repa (je to
to, na co `install.sh`, self-updater i `release.yml` reálně míří, a kde
binárka, `checksums.txt`, `.sig` soubory a `cosign.pub` leží pohromadě pro
jedno místo ověření) — viz [Bezpečnost a supply-chain](#security--supply-chain).
Na Debian/Ubuntu hostech (detekce `apt-get`/`dnf`/`yum`/`zypper`) vypíše
poznámku výše (žádný veřejný balíčkový repozitář zatím) a pokračuje binárním
fallbackem popsaným níže.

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

Certy v `/etc/sencai-agent/certs/` (adresář `0700`, `key.pem` `0600`).

`probes` se needituje ručně — plní ho server-push zpráva `probes_update`,
a každá `binary` se ověřuje proti pevné compile-time množině
`internal/probe.AllowedBinaries`. Viz [`CLAUDE.md`](./CLAUDE.md).

Prometheus Pushgateway export je konfigurován výhradně přes proměnnou
prostředí `SENCAI_PUSHGATEWAY_URL` (není v `config.yaml`).

### Kubernetes agent — pouze proměnné prostředí

`cmd/k8sagent` **nemá `config.yaml`** ani nic v `/etc`. Čte jen tyhle
proměnné (`internal/k8s/config.go`), které mu nastavuje ConfigMap/Secret
z repa `k8s-agent`:

| Proměnná | Povinná | Popis |
|---|---|---|
| `SENCAI_API_URL` | ano | URL platformního API (absolutní `http://`/`https://`) |
| `SENCAI_CLUSTER_NAME` | ano | Jméno clusteru v dashboardu |
| `SENCAI_REGISTRATION_TOKEN` | ano | Registrační token (ze Secretu, ne z ConfigMapy) |
| `SENCAI_HEARTBEAT_INTERVAL` | ne | Sekundy, default `30`; musí být kladné celé číslo |
| `SENCAI_NAMESPACE` | ne | Namespace, kde agent běží — určuje, kde hledá identity Secret |
| `SENCAI_IDENTITY_SECRET_NAME` | ne | Secret, do kterého se persistuje identita po registraci |
| `SENCAI_ORGANISATION_ID` | ne | Volitelný consistency check; špatná hodnota registraci jen rozbije |
| `SENCAI_HEALTH_ADDR` | ne | Adresa probe listeneru, default `:8081`; **explicitně prázdná hodnota ho vypne** |

Chybějící povinná proměnná (nebo neparsovatelný interval) je fail-closed:
proces skončí nenulově a nikdy nespustí smyčku.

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

Go není na vývojovém stroji nainstalované — použij `./scripts/go-docker.sh`,
nebo přímo:

```bash
docker run --rm -v "$PWD":/app -w /app golang:1.22-alpine \
  sh -c "go build ./... && go vet ./... && go test ./..."
```

---

## Docker build

Dva images, dva Dockerfily:

```bash
# host-fleet agent
docker build -t sencai-agent .
docker run --rm sencai-agent --help

# Kubernetes agent — vyžaduje in-cluster prostředí, mimo cluster
# skončí na rest.InClusterConfig (to je správné chování, ne chyba)
docker build -f Dockerfile.k8sagent -t sencai-k8s-agent .
```

Obojí je minimální `scratch` image obsahující jen statickou binárku. Verze se
injektuje přes `-ldflags -X`; `Dockerfile.k8sagent` na to má
`--build-arg AGENT_VERSION`, default `0.1.0-dev`.

> `sencai-k8s-agent` běží pod `readOnlyRootFilesystem: true` a nemá shell —
> proto má liveness/readiness přes HTTP (`/healthz`, `/readyz`), ne `exec`
> probe. Viz [`CLAUDE.md`](./CLAUDE.md).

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

> Tahle sekce popisuje **host-fleet** agenta. Kubernetes agent
> (`cmd/k8sagent`) se neenrolluje, nemá mTLS ani WebSocket — registruje se
> HTTP POSTem, persistuje identitu do Kubernetes Secretu a heartbeatuje
> hlavičkou `X-K8s-Agent-Token`. Viz [`CLAUDE.md`](./CLAUDE.md).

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
2026-07-29. See [`CLAUDE.md`](./CLAUDE.md) for full architecture details,
including the separate `cmd/k8sagent` contract.

---

## Security / Supply-chain

- **mTLS** — po enrollmentu agent ověřuje gateway proti CA vydané při
  enrollmentu (žádné trust-on-first-use kromě prvního `/enroll` volání, a i
  to jen s pinovaným fingerprintem nebo explicitním `--insecure-tofu`).
- **Deny-by-default capability whitelist** (`internal/whitelist`) — každá
  schopnost přiznaná serverem (i runbook akce) musí být explicitně
  whitelistovaná v binárce, jinak je zahozena.
- **Signed releases** — `.github/workflows/release.yml` cross-kompiluje
  linux/amd64 + linux/arm64, staví `.deb`/`.rpm` (`nfpm`), generuje SPDX SBOM
  a podepisuje **každý** artefakt i `checksums.txt` přes
  `cosign sign-blob --key gcpkms://...` (key-based proti GCP KMS klíči
  `agent-signing`, **ne** keyless). Repo je veřejné, takže původní důvod pro
  key-based signing (repo je privátní, keyless by publikoval jeho identitu do
  veřejného Rekor logu) dnes neplatí — key-based zůstává i tak, protože
  `cosign.pub` je stabilní kotva důvěry, kterou si zákazník jednou stáhne a
  připne, zatímco keyless vyžaduje online dostupný Rekor a ověřování přes
  certifikátový řetězec při každé jednotlivé verifikaci. Publikuje GitHub
  Release + podepsaný image `ghcr.io/sencai-space/sencai-agent` a zrcadlí
  artefakty na veřejný GCS bucket `gs://sencai-agent-downloads` pod
  `/<verze>/` a `/latest/` (jen stabilní verze — prerelease `/latest/`
  nepřepisuje).

  Pipeline **nemá nepodepsanou cestu**: bez podpisového credentialu selže dřív,
  než cokoliv postaví, a před publikací každý podpis ověří stejným příkazem,
  jaký spouští zákazník. Spouští ji **jen tag**, ne push. Jak se release
  vyrábí a jak si stažený release ověřit je v **[RELEASE.md](RELEASE.md)**;
  jednorázový GCP setup (dva `gcloud` příkazy, které musí spustit majitel
  projektu) je interní provozní dokument mimo tenhle veřejný repozitář.
- **Dev balíčky** — `.github/workflows/package.yml` je jen ruční
  (`workflow_dispatch`) build `.deb`/`.rpm` pro testování balení. Jeho výstup je
  **nepodepsaný** a jde pouze do workflow artefaktů, nikdy do Release ani do
  distribučního bucketu. Dřívější GPG podepisování zaniklo — vše podepisuje
  jediný KMS klíč výše.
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
tree is too. See `CLAUDE.md`'s own "Distribuce: veřejné repo + veřejný GCS
mirror" section for what did and did not change with the switch — in
particular, repository history from before the switch was **not** rewritten;
the identifiers it still carries (a GCS bucket name, a KMS key resource
path, a service account email scoped to this one repo via Workload Identity
Federation) are meant to be public and are not secrets.

---

## Related components

- **agent-gateway** (port `4400`) — C2 brána, se kterou se páruje **host-fleet** agent (WS + REST, enrollment, server-push). Kubernetes agent přes ni nejde vůbec.
- **sencai-backend (Go)** — `sencai-agent` content-type (`/api/v1/sencai-agents`) eviduje host-fleet agenty; `k8s-agent` content-type (`/api/v1/k8s-agents/*`) eviduje clustery a přijímá jejich register/heartbeat (repointed from Strapi 2026-07-29).
- **k8s-agent** — deployment artefakty (Helm chart + flat manifest) pro Kubernetes agenta. **Neobsahuje žádný zdrojový kód** — binárka, kterou nasazuje, se staví tady z `cmd/k8sagent/`. Jméno toho repa svádí k opačnému čtení.

---

## GitHub Overview

![CI](https://github.com/sencai-space/sencai-agent/actions/workflows/ci.yml/badge.svg)

| | |
|---|---|
| **CI/CD** | `ci.yml` builduje, vetuje a testuje (`go build`/`go vet`/`go test`) na push do `main`/`dev` a na PR, plus `govulncheck` (pinnutý na `v1.1.4` — poslední verze kompatibilní s Go 1.22, `continue-on-error: true`, takže **nález pipeline neshodí**). Na push do `dev` navíc job `publish-dev` staví a pushuje oba `dev-latest` images. Release (`release.yml`) běží **jen na tag `v*`** (nebo ruční `workflow_dispatch`) — žádný push trigger, viz [RELEASE.md](RELEASE.md); staví, podepisuje i balíčkuje vše v jednom běhu. `package.yml` je jen ruční nepodepsaný dev build balíčků. Tento repo nemá samostatné Dependency Audit ani Gitleaks workflow (na rozdíl od některých jiných služeb v monorepu). |
| **Security** | mTLS, cosign key-based signing (GCP KMS) **všech** release artefaktů — binárky, `.deb`/`.rpm`, SBOM (SPDX) i `checksums.txt` — s ověřením podpisů v pipeline před publikací, deny-by-default capability whitelist, atomické self-update s rollbackem a ring rollout. |
| **Image** | Dva images, viz [Dvě binárky v jednom repu](#two-binaries-in-one-repo). `dev-latest` pro **oba** publikuje `ci.yml`'s `publish-dev` job pod org `sencai-space`. Tagovaný release publikuje `release.yml` — jen **host-fleet** image, nově pod stejnou org `ghcr.io/sencai-space/sencai-agent:<tag>` a podepsaný cosignem podle digestu (dřívější `ghcr.io/sencai/…` byl reálný rozpor, opraveno). `sencai-k8s-agent` dnes pořád **nemá tagovanou release cestu vůbec**, existuje jen jako `dev-latest` — nasazuje ho Helm chart v repu `k8s-agent`. Podepsané `.deb`/`.rpm` staví tentýž `release.yml`. |
