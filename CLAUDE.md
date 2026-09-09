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
  update/updater.go           # self-update: CheckAndApply, VerifyChecksum, AtomicReplace, Rollback, RingAssignment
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
Dockerfile                    # multi-stage → scratch — host-fleet sencai-agent binary
cmd/k8sagent/main.go          # entrypoint — samostatná binárka, viz sekce níže
internal/k8s/                 # config, register/heartbeat HTTP klient, client-go collector, Run smyčka
Dockerfile.k8sagent           # multi-stage → scratch — cmd/k8sagent binárka (sencai-k8s-agent image)
```

---

## `cmd/k8sagent` — in-cluster Kubernetes agent (jiná binárka, jiný image)

**Není totéž co host-fleet `sencai-agent` výše** — sdílí jen tenhle repo/`go.mod`,
za běhu spolu vůbec nemluví. `cmd/k8sagent` se nikdy neenrolluje do
`agent-gateway`, nepoužívá mTLS certifikáty ani `/etc/sencai-agent/` — jediné,
co dělá, je mluvit s `sencai-backend`'s `/api/v1/k8s-agents/*` HTTP
kontraktem a s in-cluster Kubernetes API (`k8s.io/client-go`,
`rest.InClusterConfig()`).

Nasazuje ho sourozenecký repo **`k8s-agent`** (Helm chart / flat manifest)
jako `Deployment` s `replicas: 1` (do 2026-08-08 to byl `DaemonSet` — jeden
pod na node vyráběl jednu nezávislou registraci clusteru na node, viz
`k8s-agent/CLAUDE.md` sekce „Workload: Deployment, ne DaemonSet") — image
`ghcr.io/sencai-space/sencai-k8s-agent:dev-latest`, publikovaný z tohoto
repa vedle host-fleet `sencai-agent` image (`.github/workflows/ci.yml`'s
`publish-dev` job, oba images stejným workflow během).

**Vznikl proto, že DaemonSet předtím nasazoval `sencai-agent` image a
nastavoval čtyři env proměnné, které ta binárka nikdy nečetla** (ověřeno
`grep -rhoE 'os\.Getenv\("[A-Z_]+"\)'` napříč celým repem — jediný hit je
`SENCAI_PUSHGATEWAY_URL`) — DaemonSet tedy vždy jen běžel, hlásil se jako
zdravý a nedělal nic. `internal/inventory/kubernetes.go`'s vlastní
komentář na tenhle in-cluster proces odkazoval už dřív, ale kód pro něj
neexistoval.

### Tok (identita → register → heartbeat)

```
enroll (fail-closed při startu):
  chybí SENCAI_API_URL / SENCAI_CLUSTER_NAME / SENCAI_REGISTRATION_TOKEN
  nebo SENCAI_HEARTBEAT_INTERVAL neparsuje jako kladné celé číslo
    → exit 1, nikdy nespustí smyčku

identita (přednost před register, od 2026-08-08):
  GET Secret <SENCAI_IDENTITY_SECRET_NAME> v namespace agenta
    (`sencai-agent-identity` default, viz k8s-agent Helm/manifest)
  existuje a obsahuje agentId+connectionToken → SKIP register,
    rovnou heartbeat smyčka s touhle identitou
  chybí / poškozený / API chyba čtení → register jako dřív

register (jen když žádná platná identita neexistuje; retry +
exponenciální backoff 1s→60s, jako WSS reconnect výše):
  POST {SENCAI_API_URL}/api/v1/k8s-agents/register
    {registrationToken, clusterName, organisationId?, namespace?,
     agentVersion?, kubernetesVersion?}   ← ŽÁDNÁ auth hlavička,
                                             secret jde jen v těle
    ← {"data":{"agentId","connectionToken","clusterName"}}
  úspěch → zapiš agentId+connectionToken do identity Secretu
    (best-effort — chyba zápisu se jen zaloguje, Run nespadne;
     příští restart prostě zaregistruje znovu)
  4xx (špatný/expirovaný token) → trvalé selhání, exit s chybou
    (retry nikdy nepomůže, ať běží donekonečna)
  síťová chyba / 5xx → retry s backoffem donekonečna

heartbeat (každých SENCAI_HEARTBEAT_INTERVAL, default 30s):
  POST {SENCAI_API_URL}/api/v1/k8s-agents/{agentId}/heartbeat
    hlavička X-K8s-Agent-Token: <connectionToken>   ← NIKDY Authorization,
                                                        NIKDY registrationToken
    {nodeCount?, podCount?, namespaceCount?, agentVersion?, kubernetesVersion?}
  404/401/403 → connectionToken už neplatí → re-registruj (bounded, viz níže)
    (backend dnes vždy vrací 404 pro obojí "agent neexistuje" i "token
     nesedí" — existence-oracle-safe kolaps, viz
     sencai-backend/internal/k8sagent/handler.go — 401/403 se zpracovává
     stejně jen jako defense-in-depth pro budoucí změnu kontraktu)
  jiná chyba (5xx apod.) → zaloguj, zkus znovu za SENCAI_HEARTBEAT_INTERVAL

re-registrace (bounded):
  úspěšná re-registrace → zapiš NOVOU identitu do Secretu (přepíše starou)
  strop 5 po sobě jdoucích pokusů (reset na 0 při jakémkoliv úspěšném
  heartbeatu) + minimální prodleva ReRegistrationCooldown (5 min, na
  SENCAI_HEARTBEAT_INTERVAL nezávislá) mezi jednotlivými pokusy →
    bez toho by opakovaná 404 zaplavovala backend jedním /register
    voláním za každý heartbeat tick (default 30s, méně pokud operátor
    interval zkrátí)
  po vyčerpání stropu → Run vrátí chybu, proces skončí nenulovým exit
    kódem (viditelný CrashLoopBackOff, který operátor může řešit —
    typicky obnovení registračního tokenu — místo tichého nekonečného
    opakování)

shutdown:
  SIGTERM/SIGINT → signal.NotifyContext zruší kontext → čisté ukončení
```

**Klient NIKDY nenásleduje HTTP přesměrování (2026-08-09).**
`NewBackendClient` instaluje `CheckRedirect`, které každý `30x` odmítne
(`ErrRedirectRefused`) — i nad klientem, který si zavolající dodá sám.
Důvod: `net/http` při přesměrování na jiný host strhává jen
`Authorization`/`WWW-Authenticate`/`Cookie`/`Cookie2`, **vlastní hlavičky
přeposílá dál** — a celá autentizace heartbeatu je vlastní hlavička
(`X-K8s-Agent-Token`). `307`/`308` navíc přehraje i tělo požadavku, tedy
`registrationToken`. Backend, proxy nebo unesený/špatně nastavený DNS
záznam odpovídající přesměrováním by tak předal živé credentials cizímu
hostu a `2xx` na konci řetězu by to zamaskoval jako zdravý heartbeat.
Není to teoretické: `dns.hetzner.com` odpovídá `301` na jiný host.
Ověřeno vypnutím zábradlí — bez něj `Register` přes cross-host `307`
**uspěl** proti cizímu hostu a převzal identitu, kterou mu vrátil.

**Chybové hlášky se před logováním čistí.** `Heartbeat`/`Register` vkládají
tělo odpovědi serveru do textu chyby a `Run` tu chybu loguje při každém
neúspěšném ticku — takže error page proxy/WAF, která cituje inkriminovanou
hlavičku, by zapsala živý `connectionToken` do logu podu. Obě místa proto
jdou přes `sanitizeErrorBody` (odstranění secretu, který ten hovor poslal,
a teprve pak ořez na 512 B).

**`SENCAI_API_URL` se nikdy nevypisuje syrově — jediná cesta je
`internal/k8s/redact.go`'s `redactURL` (2026-08-09).** Ta proměnná smí
legitimně nést basic-auth userinfo (`http://uzivatel:heslo@host`, backend za
autentizující proxy), takže jde o reálný únik credentials, ne teorii. Místa,
která ji renderují pro člověka, jsou **tři** — startovní banner
(`Config.StartupLogLine`, úplně první řádek logu každého podu),
`LoadConfig`'s hláška „is not a valid absolute URL" (kterou `main.go` posílá
do `log.Fatalf`) a endpoint v chybách `Register`/`Heartbeat` (loguje
`agent.go` při každém neúspěšném ticku a `health.go` ho navíc servíruje v
těle `/readyz`). Všechny tři to dřív pouštěly ven: první bez jakékoliv
redakce, zbylé dvě proto, že tehdejší kontrola byla `if err != nil ||
u.User == nil { return rawURL }` — tedy přesně obráceně, než měla být.

`redactURL` je **fail-closed**: dobře utvořená URL bez userinfo se vrací
byte-for-byte, s userinfo přes `url.Redacted()`, a **cokoliv jiného**
(neparsovatelná URL, nebo opaque URL typu `svc:heslo@host` — `url.Parse`
uspěje, ale `u.User` je `nil`) dostane textový scrub, který celou userinfo
sekci nahradí `[redacted]`. Scrub pracuje jen s authority částí, takže `@`
v cestě nestojí operátora hostname, ale heslo obsahující `@` zmizí celé
(vyhrává poslední `@` v authority). `redactURLError` totéž dělá s
`*url.Error` z `net/http` — `http.NewRequestWithContext` vrací ten od
`url.Parse` se **syrovým** URL polem, a `net/http`'s vlastní
`stripPassword` je no-op na URL bez naparsované userinfo sekce.

**Proč `StartupLogLine` není prostý `Printf` v `main()`:** `main()` je z
testu nedosažitelný (skončí na `rest.InClusterConfig` dávno předtím, než
cokoliv zaloguje), takže `Printf` tam jde pojistit jen testem, který si
formátovací řetězec přepíše a assertuje na vlastní kopii. Formátování proto
žije v `internal/k8s/config.go` a binárka volá tutéž funkci jako test.
`TestAPIURLPasswordNeverReachesLog` (v `logleak_test.go`) prožene URL s
heslem všemi třemi cestami a assertuje **obsah zachyceného log bufferu**,
ne to, že „kód neloguje".

### Liveness/readiness endpointy (`internal/k8s/health.go`, 2026-08-09)

Binárka do 2026-08-09 **neměla žádný HTTP povrch**, takže `k8s-agent`'s
Deployment nemohl mít probe žádného druhu — a to zrovna u workloadu,
jehož zdokumentovaná, jednou už reálně nastalá porucha je „kontejner
běží, hlásí se jako zdravý, nedělá nic". Naslouchá se na
`SENCAI_HEALTH_ADDR` (default `:8081`; **explicitně prázdná** hodnota
listener vypne — `LoadConfig` používá `os.LookupEnv`, takže „nastaveno na
prázdno" a „nenastaveno" jsou schválně různé vstupy; neparsovatelná
hodnota je fail-closed chyba).

⚠️ **`net.SplitHostPort` NENÍ validace portu** — dělí jen na posledním
dvojtečce a co je za ní vůbec nezkoumá. `":abc"`, `":-1"`, `":0"`, `":"`
i `":99999"` z něj vyjdou s `err == nil`. `LoadConfig` proto port navíc
parsuje a vynucuje rozsah 1–65535. Nejzrádnější z těch hodnot je `":0"`:
ta se **úspěšně nabinduje** na náhodný ephemeral port, takže startovní
log hlásí naslouchající health endpointy, kubelet probuje port z
manifestu, kde nikdo neodpovídá, a pod se restartuje donekonečna z
důvodu, který jeho vlastní log popírá. Bind chyba je tu záměrně
nefatální (zabít funkčního agenta kvůli konfliktu portu je horší
výsledek), takže špatnou hodnotu nezachytí nic jiného než tahle
validace.

| Endpoint | Otázka | Selže když |
|----------|--------|------------|
| `/healthz` (liveness) | Postupuje register→heartbeat smyčka vůbec? | `max(4× interval, 2 min)` bez jakéhokoliv pokroku |
| `/readyz` (readiness) | Je agent zaregistrovaný A přijímá backend jeho heartbeaty? | není identita, nebo `max(3× interval, 90 s)` bez přijatého heartbeatu |

**Liveness je záměrně NEZÁVISLÁ na dostupnosti backendu.** Restart cizí
výpadek neopraví; liveness navázaná na vzdálenou závislost udělá z jednoho
incidentu fleet-wide CrashLoopBackOff, který ten incident přežije. Pokrok
značí každý pokus o registraci (včetně každého backoff retry, strop 60 s)
i každý pokus o heartbeat — takže ji shodí jen skutečně zaseknutý proces.

**Readiness je ta provozně zajímavá.** Před nasazením není žádná Service,
takže její selhání nic neodřízne — přináší (a) viditelný, alertovatelný
NotReady stav a (b) gating rolloutu: s `maxUnavailable: 0`/`maxSurge: 1`
se nový pod, který se nedokáže zaregistrovat, nikdy nestane Ready, takže
rollout uvázne místo aby nahradil funkční pod rozbitým. Identita načtená
z persistovaného Secretu se počítá stejně jako čerstvá registrace — jinak
by pod, který registraci přeskočil, hlásil NotReady po celý svůj život.

**Ani jeden endpoint nevrací statickou 200** — statický health je horší
než žádný, protože z „zaseknuto / nikdy nezaregistrováno / všechny
heartbeaty odmítnuté" udělá zelené zaškrtnutí. Tělo (JSON) nese čítače,
stáří a poslední chybu heartbeatu (ořez 256 B). **Pozor: `kubectl describe
pod` to tělo neukáže** — kubelet do události dává jen `HTTP probe failed
with statuscode: <kód>` a tělo odpovědi z ní záměrně vynechává (upstream
`pkg/probe/http/http.go`, viz kubernetes/kubernetes#99425; chování upstream
Kubernetes, odsud neověřitelné). Čte se `kubectl port-forward … 8081:8081`
+ `curl -s localhost:8081/readyz`; do 2026-08-09 tady stálo, že ho ukáže
`kubectl describe pod`.

`Health` **nikdy nedostane ani neuloží** agentId ani žádný
token — tělo je čitelné pro cokoliv, co dosáhne na pod IP (assertnuto
testem, ne jen konvencí).

**Proč HTTP, a ne `exec` probe:** image je `FROM scratch` — znovu
spuštěný potomek by neviděl in-memory stav rodiče a musel by si vyrobit
IPC přes soubor v `/tmp`, aby odpověděl na otázku, na kterou dva HTTP
handlery odpovídají přímo. Selhání bindu listeneru se hlasitě loguje, ale
**není fatální** — vlastní práce agenta funguje i bez probes a zabít
funkčního agenta kvůli konfliktu portu je horší výsledek než zhoršená
observabilita.

**Proč perzistence vůbec existuje (nález 2026-08-08).** Bez ní se agent po
KAŽDÉM restartu (rollout, upgrade uzlu, OOM kill, evikce) registroval od
nuly. Registrační token má výchozí TTL 24 h (strop 7 dní,
`sencai-backend/internal/k8sagent/regtoken.go`), takže restart po
expiraci tokenu znamenal trvale odmítnutou re-registraci → `Fatalf` →
exit 1 → **CrashLoopBackOff, ze kterého se agent sám nikdy nedostal**. I
"úspěšný" restart navíc vyráběl nový duplicitní záznam clusteru na
serveru (server-side dedup je mimo scope tohoto repa). Identita se
ukládá do Kubernetes Secretu (`internal/k8s/identity.go`), nikdy na disk
— pod má `readOnlyRootFilesystem: true` a `/tmp` je `emptyDir`, který
restart nepřežije, Secret ano.

### Sběr metrik (`internal/k8s/collector.go`)

Node/pod/namespace počty přes `k8s.io/client-go` (`v0.31.14`, poslední
verze deklarující `go 1.22.0` — sedí s tímhle repem pinnutým toolchainem
beze změny). `List` s `Limit: 1` + čtení `ListMeta.RemainingItemCount` je
levnější než tahat všechny objekty; pokud server `RemainingItemCount`
nevyplní, fallback na skutečný neomezený `List`. RBAC pro tohle stačí
`list`/`watch` — žádné `Get` se nikde nevolá, takže existující, dnes už
zúžené ClusterRole (SEC-259, `k8s-agent` repo) nepotřebovalo žádnou změnu.

Selhání čtení jednoho typu zdroje (např. `pods`) nikdy nezastaví ostatní a
nikdy se nepošle jako `0` — pole se v heartbeat těle prostě vynechá
(`omitempty` na `nil` pointeru). Server verze (`kubernetesVersion`) se
čte přes `Discovery().ServerVersion()` — nevyžaduje žádné extra RBAC
(`/version` je bindnutý na `system:discovery` pro každého autentizovaného
volajícího defaultně).

### Testování

`internal/k8s/*_test.go` — HTTP kontrakt přes `httptest.Server`
(přesný tvar požadavků/hlaviček, 404/401/403→re-register, permanent-vs-
transient registrace), Kubernetes přes `k8s.io/client-go/kubernetes/fake`
(counting logic, partial-failure-never-zeroes-other-fields, server verze).
`identity_test.go` pokrývá `LoadIdentity`/`SaveIdentity` samostatně
(chybějící/částečný/cizí-namespace Secret, create-vs-update). `agent_test.go`
pokrývá celý `Run()` běh end-to-end přes fake klienty: uložená identita →
žádné volání `/register`; chybějící identita → registrace + zápis do
Secretu se správným obsahem; heartbeat 404 → zahození identity +
re-registrace + přepsání Secretu; opakovaná 404 nikdy nevede k nekonečné
smyčce (bounded pokusy, ověřeno počtem volání `/register`, ne jen
timeoutem); `connectionToken` se nikdy neobjeví v zachyceném log výstupu
(assertnuto na obsahu bufferu, ne jen že kód "neloguje").

---

## Supply-chain security (F2.FLEET.01)

### Distribuce: veřejné repo + veřejný GCS mirror

**`sencai-agent` GitHub repo je veřejné** (rozhodnutí majitele — zákazník,
který si tenhle binární soubor pouští pod rootem, má vidět, co dělá, ne jen
věřit podepsanému artefaktu; viz `README.md`'s License sekce). GitHub
Releases tam jsou build/versioning zdroj pravdy a jsou dnes anonymně
stažitelné stejně jako dřív jen autentizovaně.

⚠️ **Historie repa se přitom vědomě nepřepisovala.** Dva starší commity nesou
infrastrukturní identifikátory (`gs://sencai-agent-downloads`, KMS klíč
`projects/sencaispace/.../cryptoKeys/agent-signing`, e-mail servisního účtu
release podepisovače) — jsou to záměrné kotvy důvěry, ne uniklá tajemství.
Workload Identity Federation vazba i `principalSet` v podepisovacím
servisním účtu jsou připnuté na `assertion.repository ==
'sencai-space/sencai-agent'`, takže fork repozitáře nic z toho nezmintí, a
žádný skutečný secret (klíč, token) v gitu není — jen jméno bucketu, cesta ke
klíči a e-mail účtu bez klíče.

`install.sh` i tenhle dokument přesto dál míří na veřejný GCS bucket
`gs://sencai-agent-downloads`
(`https://storage.googleapis.com/sencai-agent-downloads`), který
`release.yml` zrcadlí při každém tagovaném releasu — zůstává primární
distribuční cestou, protože je to skutečně to, na co `install.sh`,
self-updater i `release.yml` míří, a kde binárka, `checksums.txt`, `.sig`
soubory a `cosign.pub` leží pohromadě pro jedno místo ověření. Layout:
`/v<verze>/<artefakt>` plus kopie do `/latest/` (binárky, `checksums.txt`,
`.sig` soubory, `cosign.pub`, `install.sh`).

Jednorázový GCP setup potřebný k tomu, aby `release.yml` vůbec mohl
podepisovat (Workload Identity Federation pool/provider, servisní účet, IAM
grant) je mimo tenhle veřejný repozitář — viz
`orchestration/docs/sencai-agent-release-setup.md`.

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
   Fulcio cert). **Proč ne keyless, i po zveřejnění repa:** původní důvod
   (repo je privátní, keyless by publikoval identitu repa/workflow do
   veřejného Rekor transparency logu) od zveřejnění neplatí — key-based ale
   zůstává, protože `cosign.pub` je stabilní kotva důvěry, kterou si
   zákazník jednou stáhne a připne (`--key cosign.pub`), zatímco keyless
   vyžaduje online dostupný Rekor a ověřování přes certifikátový řetězec při
   každé jednotlivé verifikaci — horší vlastnost pro binárku ověřovanou
   opakovaně na produkčních hostech.
5. `anchore/sbom-action` generuje `sbom.spdx.json` (SPDX formát).
6. Docker image pushnut na `ghcr.io/sencai-space/sencai-agent:<tag>` (dřívější
   `ghcr.io/sencai/…` byl reálný rozpor s `dev-latest`, opraveno 2026-08-31).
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

`internal/update/updater.go` implementuje (od 2026-08-08 skutečně zapojené,
dřív byl `CheckAndApply` trvalý stub — logoval verzi/ring a vždy vrátil
`(false, currentVersion, nil)`, roky-starý komentář odkazoval na
"WAVE-10"):

- **`RingAssignment(agentID)`** — zařadí agenta do ring-skupiny (10 / 50 / 100 %)
  na základě prvního bajtu `agent_id`. Ring 10 dostane aktualizaci jako první.
- **`VerifyChecksum(path, expectedHex)`** — SHA-256 ověření staženého binárního
  souboru před nasazením.
- **`AtomicReplace(execPath, newBinaryPath)`** — atomické nahrazení binárního
  souboru přes `os.Rename`; záloha v `<path>.bak` pro rollback.
- **`Rollback(execPath)`** — obnoví zálohu pokud healthcheck selže.
- **`CheckAndApply(ctx, targetVersion, ring)`** — skutečná implementace:
  stáhne `sencai-agent-linux-<arch>` + `checksums.txt` ze stejného veřejného
  GCS mirroru, který používá `install.sh` (`update.DownloadBaseURL`,
  `var`, ne `const`, aby ho testy mohly přesměrovat), ověří SHA-256
  (fail-closed — chybějící/neshodující se checksum = žádná výměna),
  volitelně ověří cosign podpis (stejný best-effort vzor jako `install.sh`:
  chybějící `cosign` binárka nebo nedostupný `.sig`/`cosign.pub` se
  přeskočí s logem, ale PŘÍTOMNÝ `cosign` s NEÚSPĚŠNOU verifikací update
  odmítne), healthcheckne staženou binárku (`<binary> --version` musí
  obsahovat `targetVersion` — cobra's vestavěný `--version` flag to
  splňuje automaticky, protože release build injektuje `AgentVersion` přes
  ldflags), teprve pak `AtomicReplace`, a healthcheckne znovu už na místě —
  při selhání `Rollback` a chyba se vrátí volajícímu (nikdy tichý částečný
  úspěch). `targetVersion` se nikdy nezjišťuje samo — přichází buď ze
  server-push `update_available` zprávy (`internal/ws/client.go`'s
  `handleUpdateAvailable`, viz JSON formáty níže), nebo z `sencai-agent
  update --version <verze>` pro ruční/offline použití. `ring` je jen
  informativní/auditní (loguje se) — volající (gateway push, nebo operátor
  přes CLI flag) už tuhle konkrétní instanci vybral, takže `CheckAndApply`
  ring znovu neověřuje jako druhou bránu.

Příkaz `sencai-agent update` vyžaduje lokálně grantovanou capability
`agent:update` (deny-by-default, stejná disciplína jako `runbook:execute`/
`exec`/`quarantine:*`) — bez ní odmítne spustit. Po úspěšné aplikaci
server-push cestou (`update_available`) proces sám čistě skončí
(`errUpdateApplied` sentinel, mirror `errRevoked`), aby ho systemd's
`Restart=always` vrátil zpátky už s novou binárkou na disku.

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

**`log_shipping:system`/`log_shipping:app` — od 2026-08-08 skutečně
kontrolované, dřív ve whitelistu existovaly, ale nic je nekontrolovalo.**
`internal/logshipper.RunShipper` (respektive `shipOnce`, vytčené kvůli
testovatelnosti) na každém cyklu čte `cfg.Capabilities` znovu (živý
ukazatel sdílený s `ws.Client`, takže se `capabilities_update` doručený za
běhu projeví bez restartu) — `log_shipping:system` gatuje sběr z journald
(`CollectJournal`), `log_shipping:app` nezávisle gatuje sběr ze souborů
(`CollectFiles`), symetricky k tomu, jak `quarantine:isolate`/
`quarantine:release` negrantují jedna druhou. **`config.LogShippingEnabled`
(`log_shipping_enabled` v config.yaml) je od stejného data taky skutečně
čtené** — AND s neprázdným `cfg.LokiURL` (dřív gatoval shipping jen
`LokiURL != ""`, pole `LogShippingEnabled` nemělo žádný efekt).

**`agent:update` — od 2026-08-08 skutečně kontrolované** (viz „Self-update
s ring rollout" výše) — jak CLI `sencai-agent update`, tak server-push
`update_available` cesta odmítnou pokračovat bez tohohle grantu.

**`agent:status` — vědomě zůstává NEkontrolované, rozhodnutí, ne
přehlédnutí.** `sencai-agent status` je čistě lokální, read-only
diagnostický příkaz (config, platnost certu, TCP dial dostupnosti gateway)
spouštěný s právy, které už na hostu vyžadují root/shell přístup — negatuje
tedy nic, co by šlo zneužít vzdáleně, a defaultní capability set po
enrollmentu je `["monitor"]` (`agent:update`/`agent:status` se negrantují
automaticky), takže by gatování téhle konkrétní CLI příkaz rozbilo pro
úplně každého čerstvě enrollovaného agenta bez jakéhokoliv bezpečnostního
přínosu (nic přes `status` neopouští host). Pokud v budoucnu vznikne
skutečná vzdálená "status report" funkce (dnes žádná neexistuje — capability
byla čistě aspirační), tahle capability je pro ni připravená; gatovat samotný
lokální CLI výpis bez takového reálného cíle by byl regres, ne oprava.

---

## Tech stack

| Vrstva | Technologie |
|--------|------------|
| Jazyk | Go 1.22 (`go.mod`: `go 1.22.0`, toolchain `go1.22.12`) |
| CLI | spf13/cobra (jen host-fleet binárka — `cmd/k8sagent` cobru nepoužívá) |
| WebSocket | gorilla/websocket (jen host-fleet) |
| Telemetrie | shirou/gopsutil/v3 (cpu, mem, disk, host) — jen host-fleet |
| Konfigurace | gopkg.in/yaml.v3 (host-fleet); `cmd/k8sagent` čte výhradně env proměnné, žádný config soubor |
| TLS | stdlib `crypto/tls` (mTLS klientský cert) — jen host-fleet |
| Kubernetes | `k8s.io/client-go` `v0.31.14` (poslední verze deklarující `go 1.22.0`, sedí s pinnutým toolchainem beze změny) — jen `cmd/k8sagent` |
| Build targets | `Dockerfile` → `sencai-agent`; `Dockerfile.k8sagent` → `sencai-k8s-agent`; oba `FROM scratch` |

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
mechanismem jako `capabilities`. `agent-gateway`'s strana tohoto řetězce
(kde `probes_update` vzniká — `bridge()` pollne sencai-backend `GET
/probe-definitions/for-agent/{agentId}` a pushne při změně) byla dostavěna
2026-08-08 (dřív tahle brána o probes neměla ani řádek kódu, i když obě
strany — tenhle repo i sencai-backend — byly hotové); viz
`agent-gateway/CLAUDE.md`.

Aktualizace dostupné verze (F6.FLEET.01, self-update — přidáno 2026-08-08,
posílá `agent-gateway`'s `/bulk-action`'s `force_update` akce):

```json
{ "type": "update_available", "version": "v0.5.0", "ring": 100 }
```

Vyžaduje lokálně grantovanou capability `agent:update` — viz „Self-update
s ring rollout" výše pro plný popis `handleUpdateAvailable`'s chování
(stažení+ověření+výměna binárky, healthcheck, rollback při selhání,
`update_result` zpět). `ring` je jen informativní — zpráva je adresovaná
přímo tomuto spojení, agent proto ring znovu neověřuje jako druhou bránu.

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

Patch apply (F2.AGT.04, přidáno 2026-08-08 — `POST /dispatch-patch-apply`
na agent-gateway, viz `handleDispatchPatchApply` v
`agent-gateway/internal/server/server.go`). Dřív byla `patch_management:apply`
capability grantovatelná z UI, ale agent na žádnou server-push zprávu
tohoto typu nikdy nereagoval (`patch.Apply`/`patch.InMaintenanceWindow`
neměly volajícího) — grant byl úplný no-op:

```json
{ "type": "apply_patches", "result_id": "...", "maintenance_windows": ["* 2-4 * * *"] }
```

Vyžaduje **dvě** nezávislé podmínky: lokálně grantovanou capability
`patch_management:apply` A `patch.InMaintenanceWindow(maintenance_windows)`
musí vrátit `true` pro aktuální čas — **prázdný/chybějící
`maintenance_windows` znamená "žádné okno nakonfigurováno", ne "kdykoliv",
takže se apply vždy odmítne jako `status: "skipped"`**, i s grantovanou
capability. Package manager (apt/dnf/zypper) se zjišťuje čerstvým
`patch.Scan` těsně před `patch.Apply`. Odpověď:

```json
{ "type": "patch_apply_result", "result_id": "...", "applied_count": 1, "package_mgr": "apt", "error": "", "status": "completed" }
```

`status` je jedno z `completed`/`failed`/`blocked`/`skipped`. Gateway
tuhle zprávu dnes jen loguje jako audit řádek — sencai-backend nemá
vyhrazenou ingest routu pro apply výsledky (jen `POST
/patch-runs/report-scan` pro skeny).

Síťová izolace (F2.FLEET.08) — **stav 2026-08-08: živé, ne jen kontrakt.**
Dřívější tvrzení ("agent-gateway dnes tohle nikdy neodešle", platilo
2026-07-31) je zastaralé — `sencai-backend`'s `quarantineevent.QuarantineHandler`/
`ReleaseHandler` dnes reálně volá `/bulk-action`'s `quarantine`/
`quarantine_release` akce (`internal/agentgatewayclient/bulkaction.go`),
gateway strana kontroluje `quarantine:isolate`/`quarantine:release`
capability PŘED dispatchem (SEC-192, doplněno 2026-08-08 — viz
`agent-gateway/CLAUDE.md`). `reason` je u dnešního volajícího vždy prázdný
řetězec (Payload se neposílá):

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
jen lokálně už proběhlý scan neuploaduje). Gateway je přeposílá na
sencai-backend's `POST /patch-runs/report-scan`, `POST
/software-inventories/report` resp. `POST /cis-scans/report`
(accessServiceSecret) — zapojeno na gateway straně 2026-08-03
(F6.FLEET.01 B15), viz `agent-gateway/CLAUDE.md`.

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
kombinovaný stdout+stderr na 64 KiB s `truncated: true`. Gateway relayuje
na sencai-backend's `POST /probe-results/report` (accessServiceSecret) —
zapojeno na gateway straně 2026-08-08, viz `agent-gateway/CLAUDE.md`.

**Výsledek self-update pokusu (F6.FLEET.01, self-update).**
`handleUpdateAvailable` (`internal/ws/client.go`) odešle po dokončení
(úspěšném i neúspěšném) pokusu:

```json
{ "type": "update_result", "agent_id": "...", "status": "applied", "from_version": "0.4.2", "to_version": "v0.5.0", "error": "" }
```

`status` je jedno z `applied`/`failed`/`skipped`/`blocked` (viz „Self-update
s ring rollout" výše pro plný popis). Gateway dnes tuhle zprávu jen loguje
jako audit řádek — sencai-backend nemá vyhrazenou ingest routu pro
update-result.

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

Go na vývojovém stroji **není** — `scripts/go-docker.sh` pouští `go` uvnitř
`golang:1.22-alpine` s cache volumy (sourozenec `sencai-backend`'s
stejnojmenného skriptu, pinnutý na toolchain z `go.mod`, ne na backendový).

```bash
# testy + vet přes helper (preferovaná cesta)
./scripts/go-docker.sh build ./...
./scripts/go-docker.sh vet ./...
./scripts/go-docker.sh test ./...

# obě binárky
./scripts/go-docker.sh build -o /tmp/sencai-agent .
./scripts/go-docker.sh build -o /tmp/sencai-k8s-agent ./cmd/k8sagent

# images (dva Dockerfily, dva různé image)
docker build -t sencai-agent .
docker build -f Dockerfile.k8sagent -t sencai-k8s-agent .

# lokální běh host-fleet agenta
./sencai-agent enroll --gateway https://agent-gateway:4400 --token <token>
./sencai-agent start
./sencai-agent status
```

`cmd/k8sagent` **nejde smysluplně spustit mimo cluster** — skončí na
`rest.InClusterConfig()` s hláškou, že je určený jen pro běh jako pod
s namountovaným ServiceAccount tokenem. To je správné chování, ne chyba;
testovat ho lokálně jde přes `internal/k8s/*_test.go` (`httptest.Server`
pro HTTP kontrakt, `client-go/kubernetes/fake` pro Kubernetes stranu).

⚠️ **`go build ./...` nezkompiluje testovací soubory.** Balíček, jehož
`_test.go` se nezkompiluje, projde buildem zeleně a jeho testy prostě
**neběží** — zelený build a rozbitý test suite vypadají zvenčí stejně
(stejná třída chyby, jakou zaznamenává monorepo root `CLAUDE.md` u smazání
`dbsync`). Proto vždy `vet` **i** `test`, ne jen `build`.
