#!/usr/bin/env bash
#
# Sencai Agent installer (F2.AGT.01)
#
# Stáhne/zkopíruje binárku, nainstaluje systemd unit, zaregistruje agenta
# u agent-gateway a spustí službu.
#
# Použití:
#   curl -fsSL https://agent.sencai.space/install.sh \
#     | SENCAI_GATEWAY_URL=https://agent-gateway:4400 SENCAI_TOKEN=xxx bash
#
set -euo pipefail

INSTALL_DIR="/usr/local/bin"
BINARY_PATH="${INSTALL_DIR}/sencai-agent"
CONFIG_DIR="/etc/sencai-agent"
UNIT_PATH="/etc/systemd/system/sencai-agent.service"

# Adresář skriptu (pro dev/CI: preferuj lokální binárku a unit soubor).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" >/dev/null 2>&1 && pwd || echo "")"

log()  { printf '[sencai-agent] %s\n' "$*"; }
err()  { printf '[sencai-agent] ERROR: %s\n' "$*" >&2; }

usage() {
  cat >&2 <<'EOF'
Sencai Agent installer

Required environment variables:
  SENCAI_GATEWAY_URL   URL of the agent-gateway (e.g. https://agent-gateway:4400)
  SENCAI_TOKEN         one-time enrollment token
                       (alias: SENCAI_ENROLLMENT_TOKEN)

Example:
  SENCAI_GATEWAY_URL=https://agent-gateway:4400 SENCAI_TOKEN=xxx ./install.sh
EOF
}

# --- preflight ---------------------------------------------------------------

if [ "$(id -u)" -eq 0 ]; then
  : # běžíme jako root, OK
else
  err "this installer must be run as root"
  exit 1
fi

# Token: akceptuj SENCAI_TOKEN nebo alias SENCAI_ENROLLMENT_TOKEN.
SENCAI_TOKEN="${SENCAI_TOKEN:-${SENCAI_ENROLLMENT_TOKEN:-}}"
SENCAI_GATEWAY_URL="${SENCAI_GATEWAY_URL:-}"

if [ -z "${SENCAI_GATEWAY_URL}" ] || [ -z "${SENCAI_TOKEN}" ]; then
  err "missing required environment variables"
  usage
  exit 1
fi

# --- tipy pro správce balíčků -----------------------------------------------

# Check for package managers first
if command -v apt-get &>/dev/null; then
  echo "Tip: Install via apt (recommended for Debian/Ubuntu):"
  echo "  curl -fsSL https://github.com/sencai-space/sencai-agent/releases/latest/download/sencai_KEY.gpg | sudo gpg --dearmor -o /usr/share/keyrings/sencai.gpg"
  echo "  echo 'deb [signed-by=/usr/share/keyrings/sencai.gpg] https://github.com/sencai-space/sencai-agent/releases/latest/download/ stable main' | sudo tee /etc/apt/sources.list.d/sencai.list"
  echo "  sudo apt-get update && sudo apt-get install sencai-agent"
  echo ""
  echo "Or continue with binary install below..."
fi

# --- detekce architektury ----------------------------------------------------

RAW_ARCH="$(uname -m)"
case "${RAW_ARCH}" in
  x86_64 | amd64) ARCH="amd64" ;;
  aarch64 | arm64) ARCH="arm64" ;;
  *)
    err "unsupported architecture: ${RAW_ARCH}"
    exit 1
    ;;
esac
log "detected architecture: ${ARCH}"

# Placeholder release URL — nahradit skutečnou GHCR/release adresou,
# až bude release pipeline aktivní.
BINARY_URL="${BINARY_URL:-https://github.com/sencai/sencai-agent/releases/latest/download/sencai-agent-linux-${ARCH}}"

# --- instalace binárky -------------------------------------------------------

install -d -m 0755 "${INSTALL_DIR}"

if [ -n "${SCRIPT_DIR}" ] && [ -x "${SCRIPT_DIR}/sencai-agent" ]; then
  log "using local binary ${SCRIPT_DIR}/sencai-agent"
  install -m 0755 "${SCRIPT_DIR}/sencai-agent" "${BINARY_PATH}"
else
  log "downloading binary from ${BINARY_URL}"
  curl -fsSL "${BINARY_URL}" -o "${BINARY_PATH}"
  chmod +x "${BINARY_PATH}"
fi

# --- konfigurace + systemd unit ----------------------------------------------

install -d -m 0700 "${CONFIG_DIR}"

if [ -n "${SCRIPT_DIR}" ] && [ -f "${SCRIPT_DIR}/systemd/sencai-agent.service" ]; then
  log "installing systemd unit from ${SCRIPT_DIR}/systemd/sencai-agent.service"
  install -m 0644 "${SCRIPT_DIR}/systemd/sencai-agent.service" "${UNIT_PATH}"
else
  log "writing embedded systemd unit to ${UNIT_PATH}"
  cat > "${UNIT_PATH}" <<'EOF'
[Unit]
Description=Sencai Agent
Documentation=https://doc.sencai.space
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/sencai-agent start
Restart=always
RestartSec=5
User=root
AmbientCapabilities=CAP_NET_ADMIN
NoNewPrivileges=true
ProtectSystem=full
ReadWritePaths=/etc/sencai-agent

[Install]
WantedBy=multi-user.target
EOF
fi

# --- enrollment --------------------------------------------------------------

log "enrolling with gateway ${SENCAI_GATEWAY_URL}"
"${BINARY_PATH}" enroll --gateway "${SENCAI_GATEWAY_URL}" --token "${SENCAI_TOKEN}"

# --- spuštění služby ---------------------------------------------------------

log "enabling and starting service"
systemctl daemon-reload
systemctl enable --now sencai-agent

log "installation complete"
log "check status with: systemctl status sencai-agent"
