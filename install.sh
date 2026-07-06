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

Optional environment variables:
  SENCAI_GATEWAY_FINGERPRINT   SHA-256 fingerprint of the gateway's TLS certificate
                               (obtained out-of-band, e.g. alongside the enrollment
                               token). Pins the trust-on-first-use enrollment
                               connection against MITM. If not set, enrollment falls
                               back to --insecure-tofu (no certificate verification)
                               and prints a warning.

Example:
  SENCAI_GATEWAY_URL=https://agent-gateway:4400 SENCAI_TOKEN=xxx \
    SENCAI_GATEWAY_FINGERPRINT=<sha256> ./install.sh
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
SENCAI_GATEWAY_FINGERPRINT="${SENCAI_GATEWAY_FINGERPRINT:-}"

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
CHECKSUMS_URL="${CHECKSUMS_URL:-https://github.com/sencai/sencai-agent/releases/latest/download/checksums.txt}"
BINARY_NAME="sencai-agent-linux-${ARCH}"

# --- instalace binárky -------------------------------------------------------

install -d -m 0755 "${INSTALL_DIR}"

if [ -n "${SCRIPT_DIR}" ] && [ -x "${SCRIPT_DIR}/sencai-agent" ]; then
  log "using local binary ${SCRIPT_DIR}/sencai-agent"
  install -m 0755 "${SCRIPT_DIR}/sencai-agent" "${BINARY_PATH}"
else
  DOWNLOAD_DIR="$(mktemp -d)"
  trap 'rm -rf "${DOWNLOAD_DIR}"' EXIT
  DOWNLOADED_BINARY="${DOWNLOAD_DIR}/${BINARY_NAME}"

  log "downloading binary from ${BINARY_URL}"
  curl -fsSL "${BINARY_URL}" -o "${DOWNLOADED_BINARY}"

  # Povinné ověření integrity: SHA-256 checksum ze stejného release manifestu.
  # Bez tohoto ověření by kompromitovaný/MITM download vedl k tichému spuštění
  # neautorizovaného binárního souboru s root právy (viz release.yml — checksums.txt
  # se generuje a podepisuje cosign při každém releasu).
  log "downloading checksums manifest from ${CHECKSUMS_URL}"
  curl -fsSL "${CHECKSUMS_URL}" -o "${DOWNLOAD_DIR}/checksums.txt"

  EXPECTED_SHA256="$(grep -F "${BINARY_NAME}" "${DOWNLOAD_DIR}/checksums.txt" | awk '{print $1}' | head -1)"
  if [ -z "${EXPECTED_SHA256}" ]; then
    err "no checksum entry found for ${BINARY_NAME} in checksums.txt — refusing to install unverified binary"
    exit 1
  fi

  ACTUAL_SHA256="$(sha256sum "${DOWNLOADED_BINARY}" | awk '{print $1}')"
  if [ "${EXPECTED_SHA256}" != "${ACTUAL_SHA256}" ]; then
    err "checksum mismatch for ${BINARY_NAME}: expected ${EXPECTED_SHA256}, got ${ACTUAL_SHA256} — refusing to install"
    exit 1
  fi
  log "checksum verified: ${ACTUAL_SHA256}"

  install -m 0755 "${DOWNLOADED_BINARY}" "${BINARY_PATH}"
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
ENROLL_ARGS=(enroll --gateway "${SENCAI_GATEWAY_URL}" --token "${SENCAI_TOKEN}")
if [ -n "${SENCAI_GATEWAY_FINGERPRINT}" ]; then
  ENROLL_ARGS+=(--gateway-fingerprint "${SENCAI_GATEWAY_FINGERPRINT}")
else
  log "WARNING: SENCAI_GATEWAY_FINGERPRINT not set — enrolling with --insecure-tofu " \
      "(no certificate verification; vulnerable to MITM during this enrollment). " \
      "Set SENCAI_GATEWAY_FINGERPRINT to pin the gateway certificate instead."
  ENROLL_ARGS+=(--insecure-tofu)
fi
"${BINARY_PATH}" "${ENROLL_ARGS[@]}"

# --- spuštění služby ---------------------------------------------------------

log "enabling and starting service"
systemctl daemon-reload
systemctl enable --now sencai-agent

log "installation complete"
log "check status with: systemctl status sencai-agent"
