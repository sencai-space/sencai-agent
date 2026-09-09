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
# warn(): stderr, not stdout — a warning that only shows up in a log file
# nobody tails during `curl | bash` is the same as no warning at all.
warn() { printf '[sencai-agent] WARNING: %s\n' "$*" >&2; }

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

# Poznámka: .deb/.rpm balíčky se dnes staví a GPG-podepisují
# (.github/workflows/package.yml) a přikládají se ke GitHub Release. Ty jsou
# od zveřejnění repozitáře anonymně stažitelné (i tak zůstávají zrcadlené na
# veřejný GCS bucket níže — viz jeho komentář), ale žádný veřejný apt/yum
# repozitář (signed-by / gpg --dearmor) zatím neexistuje, takže sem přesto
# není co odkazovat.
if command -v apt-get &>/dev/null || command -v dnf &>/dev/null || command -v yum &>/dev/null || command -v zypper &>/dev/null; then
  echo "Note: no public apt/yum package repository is published yet."
  echo "Signed .deb/.rpm packages are attached to GitHub Releases (and mirrored"
  echo "to the public GCS bucket used below)."
  echo "The binary install below is the supported path for now."
  echo ""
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

# Veřejná distribuce: GitHub repo je od zveřejnění repozitáře veřejné, takže
# GitHub Releases jsou dnes taky anonymně stažitelné — tenhle skript ale dál
# míří na veřejný GCS bucket, který release.yml zrcadlí při každém tagovaném
# releasu (viz .github/workflows/release.yml). Zůstává primární distribuční
# cestou: je to jediné místo, kde binárka, checksums.txt, .sig soubory a
# cosign.pub leží pohromadě pro jedno ověření.
GCS_BASE_URL="https://storage.googleapis.com/sencai-agent-downloads"
BINARY_URL="${BINARY_URL:-${GCS_BASE_URL}/latest/sencai-agent-linux-${ARCH}}"
CHECKSUMS_URL="${CHECKSUMS_URL:-${GCS_BASE_URL}/latest/checksums.txt}"
# Volitelné cosign key-based ověření (viz níže) — signature souboru a KMS
# public key mirroruje release.yml na stejné místo jako binárku.
SIG_URL="${SIG_URL:-${BINARY_URL}.sig}"
COSIGN_PUBKEY_URL="${COSIGN_PUBKEY_URL:-${GCS_BASE_URL}/latest/cosign.pub}"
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

  # Volitelné ověření cosign key-based podpisem (KMS-signed, viz release.yml).
  # Toto je doplněk k povinné sha256 kontrole výše, ne náhrada — pokud cosign
  # není nainstalovaný, krok se přeskočí s jasnou hláškou a sha256 checksum
  # zůstává jediným (povinným) základem ověření integrity.
  if command -v cosign &>/dev/null; then
    log "cosign found — verifying key-based signature (optional, in addition to sha256)"
    curl -fsSL "${SIG_URL}" -o "${DOWNLOAD_DIR}/${BINARY_NAME}.sig"
    curl -fsSL "${COSIGN_PUBKEY_URL}" -o "${DOWNLOAD_DIR}/cosign.pub"
    if cosign verify-blob \
        --key "${DOWNLOAD_DIR}/cosign.pub" \
        --signature "${DOWNLOAD_DIR}/${BINARY_NAME}.sig" \
        "${DOWNLOADED_BINARY}"; then
      log "cosign signature verified"
    else
      err "cosign signature verification failed — refusing to install"
      exit 1
    fi
  else
    log "cosign not installed — skipping optional signature verification (sha256 checksum above is the mandatory baseline; install cosign to also verify the KMS-signed provenance)"
  fi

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
INSECURE_ENROLLMENT=false
if [ -n "${SENCAI_GATEWAY_FINGERPRINT}" ]; then
  ENROLL_ARGS+=(--gateway-fingerprint "${SENCAI_GATEWAY_FINGERPRINT}")
else
  # Loud and on stderr, deliberately: a silent fall-through to an
  # unverified TLS connection is worse than one that makes noise about it.
  # `sencai-backend`'s GenerateTokenHandler now always fetches and embeds a
  # real fingerprint when it generates an install command (closed
  # 2026-09-01, see CHANGELOG.md), so this branch should no longer be
  # reachable from a command copy-pasted out of the platform UI — but it
  # stays here for anyone who builds/edits the command by hand (offline
  # use, an older cached command, a manual `enroll` call), so nobody
  # mistakes a missing fingerprint for "secure by default" in that case
  # either.
  INSECURE_ENROLLMENT=true
  warn "=============================================================="
  warn "  INSECURE ENROLLMENT — SENCAI_GATEWAY_FINGERPRINT is not set."
  warn "  This host will trust the gateway's TLS certificate on first"
  warn "  contact WITHOUT verifying it (--insecure-tofu). Anyone able"
  warn "  to intercept this connection can steal the enrollment token"
  warn "  or substitute their own certificate, which this agent would"
  warn "  then trust for its entire lifetime."
  warn "  Ask whoever issued this token for the gateway's certificate"
  warn "  fingerprint and re-run with SENCAI_GATEWAY_FINGERPRINT=<sha256>."
  warn "=============================================================="
  ENROLL_ARGS+=(--insecure-tofu)
fi
"${BINARY_PATH}" "${ENROLL_ARGS[@]}"

# --- spuštění služby ---------------------------------------------------------

log "enabling and starting service"
systemctl daemon-reload
systemctl enable --now sencai-agent

log "installation complete"
log "check status with: systemctl status sencai-agent"

# Repeated deliberately: this is the last thing printed, and during
# `curl | bash` the enrollment warning above has usually already scrolled
# out of view by the time the operator looks back at the terminal.
if [ "${INSECURE_ENROLLMENT}" = "true" ]; then
  warn "=============================================================="
  warn "  This host enrolled WITHOUT gateway certificate verification"
  warn "  (--insecure-tofu, see above). Re-run with"
  warn "  SENCAI_GATEWAY_FINGERPRINT=<sha256> to pin the gateway"
  warn "  certificate instead."
  warn "=============================================================="
fi
