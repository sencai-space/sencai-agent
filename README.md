# Sencai Agent

Lightweight host agent for the Sencai platform. It enrolls with the
**agent-gateway**, sends periodic heartbeats with host telemetry, and receives
capability updates and revocation commands over a WebSocket-over-TLS connection
secured with an mTLS client certificate.

Lehký hostitelský agent: zaregistruje se u agent-gateway, posílá heartbeaty
a přijímá příkazy přes WSS s mTLS.

---

## Installation

### Debian / Ubuntu (apt)

```bash
# Download package directly from GitHub Releases
VERSION=$(curl -s https://api.github.com/repos/sencai-space/sencai-agent/releases/latest | grep tag_name | cut -d'"' -f4 | tr -d v)
curl -LO "https://github.com/sencai-space/sencai-agent/releases/download/v${VERSION}/sencai-agent_${VERSION}_amd64.deb"
sudo dpkg -i "sencai-agent_${VERSION}_amd64.deb"
```

### RHEL / CentOS / Fedora (rpm)

```bash
VERSION=$(curl -s https://api.github.com/repos/sencai-space/sencai-agent/releases/latest | grep tag_name | cut -d'"' -f4 | tr -d v)
curl -LO "https://github.com/sencai-space/sencai-agent/releases/download/v${VERSION}/sencai-agent_${VERSION}_amd64.rpm"
sudo rpm -i "sencai-agent_${VERSION}_amd64.rpm"
```

### Universal (curl)

```bash
curl -fsSL https://raw.githubusercontent.com/sencai-space/sencai-agent/dev/install.sh | SENCAI_GATEWAY_URL=https://agent-gateway:4400 SENCAI_TOKEN=<token> bash
```

After installation via deb/rpm, enroll the agent and start the service:

```bash
sencai-agent enroll --gateway https://agent-gateway:4400 --token <token>
systemctl start sencai-agent
```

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
| `BINARY_URL` | no | override the release binary URL (placeholder by default) |

---

## Commands

```bash
# 1) Enroll — exchange the token for an mTLS client cert
sencai-agent enroll --gateway https://agent-gateway:4400 --token <token>

# 2) Start — connect, heartbeat (30s), handle server pushes
sencai-agent start

# 3) Status — config, cert expiry, gateway reachability
sencai-agent status
```

Config and certificates live in `/etc/sencai-agent/` (config `config.yaml`,
certs under `certs/`).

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
  on.
- **Heartbeat** every 30s carries `cpu_percent`, `memory_used_bytes`,
  `disk_used_bytes` collected via gopsutil.
- **Server pushes**: `capabilities_update` persists a new capability set;
  `revoke` removes `/etc/sencai-agent` and stops the service.
- **Reconnect** uses exponential backoff (1s → 60s), resetting after a
  connection that stays up for at least 30s.

Pairs with the **agent-gateway** (port `4400`) and the Strapi `sencai-agent`
content-type. See [`CLAUDE.md`](./CLAUDE.md) for full architecture details.
