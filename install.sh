#!/usr/bin/env bash
#
# Sencai Agent installer (F2.AGT.01)
#
# Downloads/copies the binary, installs the systemd unit, enrolls the agent
# with agent-gateway, and starts the service.
#
# Usage:
#   curl -fsSL https://storage.googleapis.com/sencai-agent-downloads/latest/install.sh \
#     | SENCAI_GATEWAY_URL=https://fleet.sencai.space:4400 SENCAI_TOKEN=xxx bash
#
# Take the real command from the platform (POST /sencai-agents/generate-token):
# it carries SENCAI_GATEWAY_FINGERPRINT too. Gateway host per environment:
# prod fleet.sencai.space:4400, dev fleet.dev.sencai.space:4400 (Traefik
# "fleet" entrypoint, TLS passthrough). The host must be in the gateway
# certificate's SANs: after enrollment the WebSocket verifies it against
# the gateway CA.
#
set -euo pipefail

INSTALL_DIR="/usr/local/bin"
BINARY_PATH="${INSTALL_DIR}/sencai-agent"
CONFIG_DIR="/etc/sencai-agent"
UNIT_PATH="/etc/systemd/system/sencai-agent.service"

# Script directory (for dev/CI: prefer the local binary and unit file).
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
  SENCAI_GATEWAY_URL   URL of the agent-gateway (e.g. https://fleet.sencai.space:4400)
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
  SENCAI_GATEWAY_URL=https://fleet.sencai.space:4400 SENCAI_TOKEN=xxx \
    SENCAI_GATEWAY_FINGERPRINT=<sha256> ./install.sh
EOF
}

# --- preflight ---------------------------------------------------------------

if [ "$(id -u)" -eq 0 ]; then
  : # running as root, OK
else
  err "this installer must be run as root"
  exit 1
fi

# Token: accept SENCAI_TOKEN or its alias SENCAI_ENROLLMENT_TOKEN.
SENCAI_TOKEN="${SENCAI_TOKEN:-${SENCAI_ENROLLMENT_TOKEN:-}}"
SENCAI_GATEWAY_URL="${SENCAI_GATEWAY_URL:-}"
SENCAI_GATEWAY_FINGERPRINT="${SENCAI_GATEWAY_FINGERPRINT:-}"

if [ -z "${SENCAI_GATEWAY_URL}" ] || [ -z "${SENCAI_TOKEN}" ]; then
  err "missing required environment variables"
  usage
  exit 1
fi

# --- package manager tips ----------------------------------------------------

# Note: .deb/.rpm packages are built and GPG-signed today
# (.github/workflows/package.yml) and attached to GitHub Releases. Since
# this repo is private, those releases aren't anonymously downloadable
# (they're mirrored to the public GCS bucket below regardless — see its
# comment), and no public apt/yum repository (signed-by / gpg --dearmor)
# exists yet either, so there's still nothing else to point at here.
if command -v apt-get &>/dev/null || command -v dnf &>/dev/null || command -v yum &>/dev/null || command -v zypper &>/dev/null; then
  echo "Note: no public apt/yum package repository is published yet."
  echo "Signed .deb/.rpm packages are attached to GitHub Releases (and mirrored"
  echo "to the public GCS bucket used below)."
  echo "The binary install below is the supported path for now."
  echo ""
fi

# --- architecture detection ---------------------------------------------------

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

# Distribution: this repo is private, so GitHub Releases aren't anonymously
# downloadable — this script instead targets the public GCS bucket that
# release.yml mirrors to on every tagged release (see
# .github/workflows/release.yml). That mirror is the actual distribution
# path: it's the one place where the binary, checksums.txt, .sig files, and
# cosign.pub all live together for a single point of verification.
GCS_BASE_URL="https://storage.googleapis.com/sencai-agent-downloads"
BINARY_URL="${BINARY_URL:-${GCS_BASE_URL}/latest/sencai-agent-linux-${ARCH}}"
CHECKSUMS_URL="${CHECKSUMS_URL:-${GCS_BASE_URL}/latest/checksums.txt}"
# Optional cosign key-based verification (see below) — release.yml mirrors
# the signature file and the KMS public key to the same place as the binary.
SIG_URL="${SIG_URL:-${BINARY_URL}.sig}"
COSIGN_PUBKEY_URL="${COSIGN_PUBKEY_URL:-${GCS_BASE_URL}/latest/cosign.pub}"
BINARY_NAME="sencai-agent-linux-${ARCH}"

# --- binary installation ------------------------------------------------------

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

  # Mandatory integrity check: SHA-256 checksum from the same release manifest.
  # Without this check, a compromised/MITM download would silently run an
  # unauthorized binary with root privileges (see release.yml — checksums.txt
  # is generated and cosign-signed on every release).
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

  # Optional verification via a cosign key-based signature (KMS-signed, see
  # release.yml). This is a supplement to the mandatory sha256 check above,
  # not a replacement — if cosign isn't installed, the step is skipped with
  # a clear message, and the sha256 checksum remains the sole (mandatory)
  # basis for integrity verification.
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

# --- configuration + systemd unit ---------------------------------------------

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

# --- enrollment ----------------------------------------------------------------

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

# --- starting the service -------------------------------------------------------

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
