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

Páruje se se službou **agent-gateway** (port `4400`) a se Strapi content-typem
`sencai-agent`, který eviduje registrované agenty a jejich stav.

---

## Architektura

CLI (cobra) má tři příkazy:

| Příkaz | Popis |
|--------|-------|
| `sencai-agent enroll --gateway <url> --token <t>` | registrace, uloží certy + config |
| `sencai-agent start` | naváže perzistentní WSS+mTLS spojení, heartbeat smyčka |
| `sencai-agent status` | vypíše config, platnost certifikátu, dostupnost gateway |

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
  root.go                     # cobra root, --config flag, AgentVersion const
  enroll.go                   # POST /enroll, zápis certů + configu
  start.go                    # signal handling + ws.Client.Run
  status.go                   # config + x509 expiry + TCP dial reachability
internal/
  config/config.go            # Load/Save YAML, ConfigDir, DataDir
  metrics/collector.go        # gopsutil sběr (cpu/mem/disk/host)
  ws/client.go                # WSS+mTLS klient, heartbeat, reconnect, revoke
systemd/sencai-agent.service  # systemd unit (root, CAP_NET_ADMIN)
install.sh                    # root installer (curl|bash)
Dockerfile                    # multi-stage → scratch
```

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

Odvolání:

```json
{ "type": "revoke", "reason": "customer_requested" }
```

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
```

Certy v `/etc/sencai-agent/certs/` (adresář `0700`, `key.pem` `0600`).

---

## Gotchas

- **První `cpu.Percent` vrací 0** — gopsutil počítá vytížení od posledního
  volání; první vzorek po startu procesu nemá s čím porovnat. Je to očekávané,
  další heartbeaty už mají reálnou hodnotu.
- **Trust-on-first-use jen pro enroll** — gateway při prvním kontaktu používá
  self-signed server cert a teprve v odpovědi pošle CA. Proto `enroll` volá
  `/enroll` s `InsecureSkipVerify=true`. **Po enrollmentu** klient (`start`)
  ověřuje server proti `ca.pem` (RootCAs) a `InsecureSkipVerify` nepoužívá —
  výjimkou je dev fallback, když se CA nepodaří načíst (zaloguje varování).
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
