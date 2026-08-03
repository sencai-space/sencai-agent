# CLAUDE.md — sencai-agent

Lehký hostitelský agent (Go binárka), který se zaregistruje u **agent-gateway**,
odesílá heartbeaty s telemetrií a přijímá aktualizace schopností a příkaz
k odvolání přes WebSocket-over-TLS s mTLS klientským certifikátem.

---

## Účel

`sencai-agent` běží na spravovaném hostiteli (VM/server) zákazníka. Jeho úkolem je:

1. **Enroll** — vyměnit jednorázový enrollment token za mTLS klientský
   certifikát vydaný agent-gateway a uložit konfiguraci do `/etc/sencai-agent/`.
2. **Heartbeat** — každých 30 s odeslat snímek telemetrie (CPU, paměť, disk).
3. **Capability/Revoke** — přijímat server-push zprávy: aktualizaci sady
   schopností (perzistuje se) nebo odvolání (smaže lokální stav a zastaví službu).

Páruje se se službou **agent-gateway** (port `4400`) a se **sencai-backend (Go)**'s
content-typem `sencai-agent` (`/api/v1/sencai-agents`), který eviduje registrované
agenty a jejich stav — repointed ze Strapi 2026-07-29; Strapi i její databáze byly
smazány 2026-07-30 (viz monorepo `CLAUDE.md`).

---

## Architektura

CLI (cobra) má čtyři příkazy:

| Příkaz | Popis |
|--------|-------|
| `sencai-agent enroll --gateway <url> --token <t>` | registrace, uloží certy + config |
| `sencai-agent start` | naváže perzistentní WSS+mTLS spojení, heartbeat smyčka |
| `sencai-agent status` | vypíše config, platnost certifikátu, dostupnost gateway |
| `sencai-agent update` | zkontroluje dostupnost nové verze a aplikuje podepsanou aktualizaci |

### Tok

```
enroll:
  POST <gateway>/enroll {enrollment_token, hostname, os, arch, version}
    ← {agent_id, cert, key, ca_cert, capabilities}
  → zápis certs do /etc/sencai-agent/certs/{cert,key,ca}.pem
  → zápis /etc/sencai-agent/config.yaml

start:
  wss://<gateway-host>/ws  (mTLS klientský cert)
  → heartbeat každých 30 s
  → read-loop pro server-push
  → výpadek → reconnect s exponenciálním backoffem (1s → 60s, reset po 30s stabilního spojení)

revoke:
  server pošle {type:"revoke", reason}
  → os.RemoveAll(/etc/sencai-agent)
  → best-effort `systemctl stop sencai-agent`
  → proces skončí s exit 0
```

### Struktura kódu

```
main.go                       # entrypoint → cmd.Execute()
cmd/
  root.go                     # cobra root, --config flag, AgentVersion var (ldflags-overridable)
  enroll.go                   # POST /enroll, zápis certů + configu
  start.go                    # signal handling + ws.Client.Run
  status.go                   # config + x509 expiry + TCP dial reachability
  update.go                   # sencai-agent update — ring-based signed self-update
internal/
  cis/                         # Lynis CIS hardening scan (F2.AGT.06)
  config/config.go            # Load/Save YAML, ConfigDir, DataDir
  inventory/                  # software inventory + EOL detection (F2.AGT.05) + Docker/K8s-node BOM (Modul B FLEET.B.02)
  logshipper/                  # log shipping do Loki s PII redakcí (F2.AGT.03)
  metrics/collector.go        # gopsutil sběr (cpu/mem/disk/host)
  patch/                      # patch scan + apply + maintenance window (F2.AGT.04)
  probe/                      # custom probe: hardcoded binary allowlist + rate-limited exec (Modul B FLEET.B.06)
  pushgateway/                # Prometheus Pushgateway push klient (F2.AGT.02)
  quarantine/                 # síťová izolace TOHOTO hostitele — iptables OUTPUT DROP (F2.FLEET.08)
  runbook/                     # alert-triggered runbook executor (F2.AGT.07)
  update/updater.go           # self-update: VerifyChecksum, AtomicReplace, Rollback, RingAssignment
  whitelist/whitelist.go      # deny-by-default capability whitelist (F2.FLEET.01)
  ws/client.go                # WSS+mTLS klient, heartbeat, reconnect, revoke, whitelist-gated caps
.github/
  workflows/ci.yml            # PR build: go build + vet + test
  workflows/release.yml       # Release: cross-compile + cosign KMS (key-based) signing + SBOM + GHCR push + GCS mirror
  workflows/package.yml       # deb/rpm balíčky přes nfpm + GPG signing (F2.FLEET.02)
nfpm.yaml                     # nfpm konfigurace pro .deb/.rpm balíčky
scripts/postinstall.sh        # deb/rpm postinstall — systemctl enable
scripts/preremove.sh          # deb/rpm preremove — systemctl stop
systemd/sencai-agent.service  # systemd unit (root, CAP_NET_ADMIN)
install.sh                    # root installer (curl|bash)
Dockerfile                    # multi-stage → scratch
```

---

## Supply-chain security (F2.FLEET.01)

### Distribuce: privátní repo + veřejný GCS mirror

**`sencai-agent` GitHub repo zůstává privátní.** GitHub Releases tam jsou
build/versioning zdroj pravdy, ale nejsou anonymně stažitelné (private repo
release assets vyžadují autentizaci) — proto `install.sh` i tenhle dokument
míří na veřejný GCS bucket `gs://sencai-agent-downloads`
(`https://storage.googleapis.com/sencai-agent-downloads`), který
`release.yml` zrcadlí při každém tagovaném releasu. Layout: `/v<verze>/<artefakt>`
plus kopie do `/latest/` (binárky, `checksums.txt`, `.sig` soubory, `cosign.pub`,
`install.sh`).

### CI/CD — cosign (KMS key-based) + SBOM

`.github/workflows/release.yml` je spuštěn na push tagu `v*` nebo manuálně.

Postup:

1. Cross-kompilace pro linux/amd64 a linux/arm64 (`CGO_ENABLED=0`), verze
   injektována přes `-ldflags -X github.com/sencai/sencai-agent/cmd.AgentVersion=<tag>`.
2. `sha256sum` manifest `checksums.txt`.
3. Autentizace ke GCP (`google-github-actions/auth`, Workload Identity
   Federation nebo service-account-key secret — přesné secrets viz komentář
   v `release.yml` hlavičce).
4. `cosign sign-blob --yes --key gcpkms://...` (key-based, **ne** keyless) —
   podepisovací klíč žije v GCP KMS:
   `projects/sencaispace/locations/europe-west3/keyRings/sencai-release/cryptoKeys/agent-signing/cryptoKeyVersions/1`
   (EC_SIGN_P256_SHA256). Každý binární soubor i `checksums.txt` dostane
   `.sig`; `cosign public-key` exportuje odpovídající veřejný klíč jako
   `cosign.pub` (žádný `.pem` certifikát — key-based signing negeneruje
   Fulcio cert). **Proč ne keyless:** repo je privátní, a keyless signing by
   publikoval identitu repa/workflow do veřejného Rekor transparency logu.
5. `anchore/sbom-action` generuje `sbom.spdx.json` (SPDX formát).
6. Docker image pushnut na `ghcr.io/sencai/sencai-agent:<tag>`.
7. Artefakty (binárky, `checksums.txt`, `.sig`, `cosign.pub`, `install.sh`)
   nahrány do `gs://sencai-agent-downloads/<verze>/` i `/latest/`.

Verifikace staženého binárního souboru (key-based — vyžaduje `cosign.pub`,
ne `--certificate`):

```bash
cosign verify-blob \
  --key cosign.pub \
  --signature sencai-agent-linux-amd64.sig \
  sencai-agent-linux-amd64
```

`install.sh` provádí tohle ověření automaticky, pokud je `cosign`
nainstalovaný — je to doplněk k povinné sha256 checksum kontrole, ne náhrada;
bez `cosign` na hostu se krok jen přeskočí s hláškou.

### Self-update s ring rollout

`internal/update/updater.go` implementuje:

- **`RingAssignment(agentID)`** — zařadí agenta do ring-skupiny (10 / 50 / 100 %)
  na základě prvního bajtu `agent_id`. Ring 10 dostane aktualizaci jako první.
- **`VerifyChecksum(path, expectedHex)`** — SHA-256 ověření staženého binárního
  souboru před nasazením.
- **`AtomicReplace(execPath, newBinaryPath)`** — atomické nahrazení binárního
  souboru přes `os.Rename`; záloha v `<path>.bak` pro rollback.
- **`Rollback(execPath)`** — obnoví zálohu pokud healthcheck selže.

Příkaz `sencai-agent update` respektuje ring assignment agenta. Plné stahování
podepsaného releasu ze serveru gateway je připraveno pro WAVE-10 (server-push
manifest bude nést tag verze a checksum).

### Whitelist schopností (deny-by-default)

`internal/whitelist/whitelist.go` definuje pevný seznam povolených schopností.
`ws/client.go` filtruje každou `capabilities_update` zprávu ze server-push
přes `whitelist.CheckCapability()` — nepovolené schopnosti jsou zahozeny a
zalogují se jako varování.

Povolené schopnosti (kompletní seznam):

```text
monitor, monitor:metrics, monitor:processes, monitor:services
patch_management:scan, patch_management:apply
inventory:scan
cis:scan
log_shipping:system, log_shipping:app
agent:update, agent:status
runbook:execute
exec
quarantine:isolate, quarantine:release
probe
```

Vše ostatní je implicitně odmítnuto. Rozšíření whitelist vyžaduje security review.

**`probe` je jiné než `patch_management:scan`/`inventory:scan`/`cis:scan` výše:**
u těch se lokální scan spustí vždy, capability gatuje jen odeslání výsledku.
U `probe` gatuje samotné SPUŠTĚNÍ — bez grantu `RunDueProbes`
(`internal/ws/client.go`) nikdy nezavolá `probe.Execute`, ať je v
`cfg.Probes` cokoliv nakonfigurováno (viz „Custom probes" níže). Zároveň je
`probe` úmyslně jiná capability než `exec` — `exec` je zdokumentovaný jako
hrubozrnný "root remote exec" bez druhotného whitelistu, zatímco probe smí
spustit jen binárku z `internal/probe.AllowedBinaries` (pevná, compile-time
množina — `docker`, `kubectl`, `systemctl`, `journalctl`, `cat` omezené na
`/etc/os-release`, `dpkg-query`, `rpm`). Rozšíření té množiny vyžaduje nový
release agenta, ne runtime/server-side změnu.

---

## Tech stack

| Vrstva | Technologie |
|--------|------------|
| Jazyk | Go 1.22 |
| CLI | spf13/cobra |
| WebSocket | gorilla/websocket |
| Telemetrie | shirou/gopsutil/v3 (cpu, mem, disk, host) |
| Konfigurace | gopkg.in/yaml.v3 |
| TLS | stdlib `crypto/tls` (mTLS klientský cert) |

---

## JSON formáty

### Heartbeat (agent → gateway)

```json
{
  "type": "heartbeat",
  "agent_id": "...",
  "timestamp": 1718900000,
  "cpu_percent": 12.5,
  "memory_used_bytes": 1073741824,
  "disk_used_bytes": 21474836480
}
```

### Server-push (gateway → agent)

Aktualizace schopností:

```json
{ "type": "capabilities_update", "capabilities": ["monitor", "patch_management:apply"] }
```

Aktualizace custom probe definic (Modul B, FLEET.B.05 agent-side — mirror
`capabilities_update` mechaniky 1:1, jen jiná struktura):

```json
{ "type": "probes_update", "probes": [
  { "id": "...", "name": "keycloak image check", "binary": "docker",
    "args": ["inspect", "--format", "{{.Config.Image}}", "keycloak"],
    "timeout_seconds": 30, "interval_minutes": 60 }
] }
```

Každá `binary` je znovu ověřena proti `internal/probe.AllowedBinaries` PŘED
zápisem do `cfg.Probes` (`internal/ws/client.go` `handleProbesUpdate`) —
definice s nepovolenou binárkou se ze seznamu tiše zahodí (zaloguje se jako
varování), zbytek dávky se zpracuje normálně, stejná fail-closed disciplína
jako u `capabilities_update`. Persistuje se do `config.yaml` stejným
mechanismem jako `capabilities`. `agent-gateway`/`sencai-backend`'s strana
tohoto řetězce (kde `probes_update` vzniká, `GET
/probe-definitions/for-agent/{agentId}`) mimo scope tohoto repa — viz
`ai-context-staging/fleet/agent-plan.md` Modul B, FLEET.B.04/B.05.

Odvolání:

```json
{ "type": "revoke", "reason": "customer_requested" }
```

Vzdálený příkaz (F2.FLEET.07, `POST /dispatch-exec` na agent-gateway — přesný
tvar, viz `handleDispatchExec` v `agent-gateway/internal/server/server.go`):

```json
{ "type": "exec", "command": "systemctl status nginx", "result_id": "...", "timeout_seconds": 30 }
```

Vyžaduje lokálně grantovanou capability `exec` (deny-by-default, viz výše) —
bez ní agent odpoví `exec_result` se `status: "blocked"` a příkaz vůbec
nespustí. `command` se dělí čistě na whitespace a spouští jako argv
(`exec.CommandContext`), **nikdy** přes shell — uvozovky/escapování v
`command` se tedy nechovají jako v shellu, jen se doslova rozdělí na
whitespace.

Síťová izolace (F2.FLEET.08) — **stav 2026-07-31: agent-gateway dnes
tohle nikdy neodešle** (jeho `/bulk-action` whitelist akce `quarantine`/
`quarantine_release` neobsahuje a `sencai-backend`'s `quarantine-event`
handlery jsou záměrně nezapojené, viz `sencai-backend/internal/
quarantineevent/types.go`'s WAVE-21 poznámka) — tvar níže je tedy
návrh/kontrakt pro agenta, ne dnes ověřený provoz:

```json
{ "type": "quarantine", "reason": "manual_trigger" }
{ "type": "quarantine_release", "reason": "operator_release" }
```

Vyžadují capability `quarantine:isolate` resp. `quarantine:release`
(nezávislé grant — jedna neautorizuje druhou). Mechanismus izolace
(iptables OUTPUT DROP + comment tag) je v `internal/quarantine` — běží
na hostitele TOHOTO agenta, ne na agent-gateway (viz balíček doc
comment).

**Výjimka pro bránu (F6.FLEET.01 B13).** `SetQuarantine` vždy nejdřív
vloží `ACCEPT` pravidlo pro `config.Config.GatewayURL`'s hostname (přeloží
ho na IP v Go, PŘED jakoukoliv úpravou `iptables` — DNS dotaz je taky
odchozí provoz, který by blanket `-j DROP` sám zablokoval, kdyby už byl
aktivní) a teprve pak `-j DROP` na explicitní pozici 2 (pod výjimkou).
Pořadí vkládání je záměrně obrácené vůči finálnímu pořadí v řetězu —
`iptables -I OUTPUT` bez čísla vkládá vždy na vrchol, takže poslední
vložené pravidlo se vyhodnotí jako první. Bez týhle výjimky by karanténa
odřízla i vlastní řídicí WS kanál a `quarantine_release` by se ke stroji
nikdy nedostal (host natrvalo odříznutý). Self-heal: pokud `DROP` pravidlo
už existuje bez výjimky (agent zakaranténovaný starší binárkou před B13),
`SetQuarantine` doplní jen chybějící výjimku, `DROP` znovu nevkládá.

---

### WS rámce (agent → gateway) — potvrzení/výsledky

```json
{ "type": "exec_result", "result_id": "...", "exit_code": 0, "stdout": "...", "stderr": "...", "duration_ms": 42, "status": "completed" }
```

`status` je jedno z `completed` (proces doběhl, exit_code může být
nenulový), `failed` (nepodařilo se spustit / timeout), `blocked`
(zamítnuto lokálním capability gatem).

```json
{ "type": "quarantine", "success": true }
{ "type": "quarantine_release", "success": false, "error": "quarantine: iptables -S OUTPUT failed: ..." }
```

Potvrzení matchuje `Type` přijaté zprávy; `success`/`error` navíc oproti
tomu, co agent-gateway's dnešní "quarantine echo" listener čte (jen `Type`)
— forward-kompatibilní rozšíření, aby operátor nikdy nemohl zaměnit
doručení zprávy za reálně provedenou izolaci.

**Výsledky periodických scanů (F2.AGT.04/.05/.06, F6.FLEET.01 B15).**
`cmd/start.go`'s tři goroutiny (patch scan, software inventory, CIS scan)
odesílají výsledek přes stejné WS spojení, kterým jde `exec_result`/
`runbook_result` — žádný druhý transport. Sběr dat lokálně proběhne vždy
bez ohledu na capability; capability gatuje jen samotné odeslání
(deny-by-default, stejný vzor jako `hasCapability` u exec/runbook výše).

```json
{ "type": "patch_scan_result", "agent_id": "...", "scanned_at": "...", "packages": [...], "package_mgr": "apt", "error": "" }
{ "type": "inventory_result", "agent_id": "...", "collected_at": "...", "packages": [...], "eol_findings": [...], "docker": {"docker_version": "24.0.7", "containers": [{"name": "keycloak", "image": "quay.io/keycloak/keycloak:24.0", "digest": "sha256:...", "status": "Up 3 days"}]}, "kubernetes_version": "", "error": "" }
{ "type": "cis_scan_result", "agent_id": "...", "hardening_score": 68, "total_tests": 208, "warning_count": 3, "suggestion_count": 12, "warnings": [...], "suggestions": [...], "error": "" }
```

Vyžadují capability `patch_management:scan`, `inventory:scan` resp.
`cis:scan` — bez grantu se zpráva vůbec neodešle (zaloguje se jen "not
sent", žádné potvrzení zamítnutí navíc, na rozdíl od `exec_result`
`status:"blocked"`, protože žádnou operaci na příkaz zvenčí nespouští,
jen lokálně už proběhlý scan neuploaduje). Gateway je má přeposlat na
sencai-backend's `POST /patch-runs/report-scan`, `POST
/software-inventories/report` resp. `POST /cis-scans/report`
(accessServiceSecret, existují a čekají na volajícího).

**`inventory_result`'s `docker`/`kubernetes_version` pole (Modul B,
FLEET.B.02).** `docker` je `null`/chybí, pokud tenhle host nemá dosažitelný
Docker Engine (chybějící/nedostupný `/var/run/docker.sock`, konfigurovatelné
přes `docker_socket_path`) — to je normální, běžný stav, ne chyba. Pokud
je Docker dosažitelný, `docker` je vždy neprázdný objekt, i když
`containers` je prázdné pole — `null` vs. `{"containers": []}` musí
zůstat rozlišitelné, aby "Docker tu není" nebylo nikdy k nerozeznání od
"Docker tu je a nemá kontejnery" (stejná třída chyby, jaké se `internal/cis`
scanner.go's hardening-score guard vyhýbá). `kubernetes_version` je prázdný
řetězec na hostu bez `kubelet` node agenta (běžný stav pro VM/Compose
hosty) — jde o node-level detekci (běží na TOMHLE hostu kubelet?), ne o
cluster-wide workload inventář (to řeší samostatný `k8s-agent` proces,
FLEET.B.08/B.09, mimo scope tohoto souboru).

**Custom probe výsledek (Modul B, FLEET.B.07 agent-side).** `RunDueProbes`
(`internal/ws/client.go`), volané z vlastní goroutiny v `cmd/start.go` na
1-minutovém tikeru, spustí každou `cfg.Probes` definici, jejíž
`interval_minutes` uplynul, a odešle výsledek:

```json
{ "type": "probe_result", "agent_id": "...", "probe_definition_id": "...", "output": "...", "exit_code": 0, "truncated": false, "error": "", "collected_at": "..." }
```

Na rozdíl od patch/inventory/CIS scanů výše (kde lokální scan běží vždy a
gatuje se jen odeslání) gatuje capability `probe` samotné SPUŠTĚNÍ — bez
grantu `RunDueProbes` nikdy nezavolá `internal/probe.Execute`, ať je v
`cfg.Probes` cokoliv. `internal/probe.Execute` navíc znovu ověří `binary`
proti `AllowedBinaries` (defense in depth — stejná kontrola už proběhla při
`probes_update` příjmu výše), vynutí rate limit 6 spuštění/hodinu na probe
ID (in-memory, mirror `internal/runbook`'s per-action limiteru), a ořízne
kombinovaný stdout+stderr na 64 KiB s `truncated: true`. Gateway/backend
strana (`POST /probe-results/report`) mimo scope tohoto repa.

---

## Konfigurace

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

---

## Gotchas

- **První `cpu.Percent` vrací 0** — gopsutil počítá vytížení od posledního
  volání; první vzorek po startu procesu nemá s čím porovnat. Je to očekávané,
  další heartbeaty už mají reálnou hodnotu.
- **Trust-on-first-use jen pro enroll** — gateway při prvním kontaktu používá
  self-signed server cert a teprve v odpovědi pošle CA. `enroll` proto nemůže
  ověřit server proti systémovým CA, ale NESMÍ to řešit bezpodmínečným
  `InsecureSkipVerify` (dřívější stav — MITM během enroll okna mohl ukrást
  token i podstrčit vlastní CA, kterému by agent trvale důvěřoval) — vyžaduje
  buď `--gateway-fingerprint <sha256>` (pinuje TOFU spojení proti MITM přes
  `VerifyPeerCertificate`, preferováno) nebo explicitní `--insecure-tofu`
  opt-in s hlasitým stderr varováním; bez jednoho z nich `enroll` selže
  hned na startu (`cmd/enroll.go`). **Po enrollmentu** klient (`start`)
  ověřuje server proti `ca.pem` (RootCAs) a `InsecureSkipVerify` nepoužívá
  vůbec — selže-li načtení/parsování CA **nebo klientského certifikátu/klíče**,
  spojení se fail-closed nevytvoří (SEC-193/SEC-194, `internal/ws/client.go
  buildTLSConfig`) — dřívější stav u klientského certifikátu jen logoval
  varování a pokračoval bez mTLS (tichý downgrade na neautentizované spojení).
- **Běh jako root** — gopsutil potřebuje root pro systémové metriky; systemd
  unit běží jako `root` s `CAP_NET_ADMIN` (pro budoucí síťové schopnosti) a
  `ReadWritePaths=/etc/sencai-agent`.
- **Revoke nemaže z knihovny procesně** — `internal/ws` nikdy nevolá
  `os.Exit`; vrátí sentinel `errRevoked` až do `cmd/start`, který skončí s 0.
- **Reconnect backoff** — start 1 s, strop 60 s, reset na 1 s po spojení, které
  vydrželo alespoň 30 s. Zrušení kontextu (SIGINT/SIGTERM) má přednost před retry.

---

## Build a běh

```bash
# build (Docker — Go není lokálně)
docker run --rm -v "$PWD":/app -w /app golang:1.22-alpine \
  sh -c "go build -o /tmp/sencai-agent . && echo OK"

# nebo image
docker build -t sencai-agent .

# lokální běh
./sencai-agent enroll --gateway https://agent-gateway:4400 --token <token>
./sencai-agent start
./sencai-agent status
```
