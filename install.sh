#!/usr/bin/env bash
#
# Sencai Agent installer (F2.AGT.01)
#
# Downloads/copies the binary, installs the systemd unit, enrolls the agent
# with agent-gateway, and starts the service.
#
# Usage (download, check the script's SHA-256, then run; never pipe it into a shell, VULN-71):
#   d=$(mktemp -d) && curl -fsSL https://sencai-agent-downloads.hel1.your-objectstorage.com/latest/install.sh -o "$d/install.sh" \
#     && echo "<INSTALLER_SHA256>  $d/install.sh" | sha256sum -c - \
#     && SENCAI_GATEWAY_URL=https://fleet.sencai.space:4400 \
#        SENCAI_GATEWAY_FINGERPRINT=<sha256> SENCAI_TOKEN=xxx bash "$d/install.sh"
#
# Take the real command from the platform (POST /sencai-agents/generate-token):
# it carries SENCAI_GATEWAY_FINGERPRINT too and the <INSTALLER_SHA256> the platform took from the
# signed checksums.txt of the release (a second channel: whoever can write to the download bucket
# can replace this script but cannot sign checksums.txt). Gateway host per environment:
# prod fleet.sencai.space:4400, dev fleet.dev.sencai.space:4400 (Traefik
# "fleet" entrypoint, TLS passthrough). The host must be in the gateway
# certificate's SANs: after enrollment the WebSocket verifies it against
# the gateway CA.
#
# The enrollment token never goes on a command line (it would be readable by
# every local user in `ps` / /proc/<pid>/cmdline): pass it in the environment
# or in a file (--token-file). --token still works but warns.
#
# Without a gateway fingerprint the installer REFUSES to enroll, unless you
# say --insecure-tofu (or SENCAI_INSECURE_TOFU=true) and accept that the
# enrollment connection is not authenticated.
#
# A downloaded binary is installed only after its release signature has been
# verified against the key pinned in this script. A host with neither cosign
# nor openssl (+ base64) cannot verify it, and the installer REFUSES there,
# unless you say --insecure-unsigned (or SENCAI_INSECURE_UNSIGNED=true) and
# accept that only the SHA-256 checksum from the download location is checked.
#
set -euo pipefail

INSTALL_DIR="/usr/local/bin"
BINARY_PATH="${INSTALL_DIR}/sencai-agent"
CONFIG_DIR="/etc/sencai-agent"
UNIT_PATH="/etc/systemd/system/sencai-agent.service"

# Script directory (for dev/CI: prefer the local binary and unit file). Only
# when this script is a real file: under `curl | bash` BASH_SOURCE[0] is empty
# and $0 is just "bash", which would make "the script directory" the CURRENT
# directory — and an executable called `sencai-agent` lying there would be
# installed as root with no verification at all.
SCRIPT_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd || echo "")"
fi

log()  { printf '[sencai-agent] %s\n' "$*"; }
err()  { printf '[sencai-agent] ERROR: %s\n' "$*" >&2; }
# warn(): stderr, not stdout — a warning that only shows up in a log file
# nobody tails during `curl | bash` is the same as no warning at all.
warn() { printf '[sencai-agent] WARNING: %s\n' "$*" >&2; }

usage() {
  cat >&2 <<'EOF'
Sencai Agent installer

Required (environment variables; the command printed by the platform sets them):
  SENCAI_GATEWAY_URL           URL of the agent-gateway (e.g. https://fleet.sencai.space:4400)
  SENCAI_GATEWAY_FINGERPRINT   SHA-256 fingerprint of the gateway's TLS certificate
                               (issued together with the enrollment token). Pins the
                               trust-on-first-use enrollment connection against MITM.
                               Without it the installer refuses to enroll unless
                               --insecure-tofu is given.
  the enrollment token, from ONE of (in this order):
    --token-file FILE          first line of FILE (keep it mode 0600)
    SENCAI_ENROLL_TOKEN        environment (aliases: SENCAI_TOKEN, SENCAI_ENROLLMENT_TOKEN)
    --token TOKEN              DEPRECATED: visible to every local user in the process list

Optional:
  --insecure-tofu              enroll WITHOUT verifying the gateway certificate
  SENCAI_INSECURE_TOFU=true    same as --insecure-tofu
  --insecure-unsigned          install a downloaded binary on the SHA-256 checksum alone when
                               the host has no signature verifier (neither cosign nor
                               openssl+base64). Without it the installer REFUSES in that case.
                               It never skips a signature that fails to verify.
  SENCAI_INSECURE_UNSIGNED=true  same as --insecure-unsigned
  SENCAI_COSIGN_PUBKEY_FILE    path to a PEM public key to verify release signatures
                               against INSTEAD of the key pinned in this script
                               (key rotation only; a key is never downloaded)
  --command-signing MODE       "required": refuse every unsigned privileged command from the
                               first moment. "auto": accept unsigned ones until the first signed
                               command arrives. Default (SENCAI_COMMAND_SIGNING): the agent
                               decides: "required" for a build with production fleet keys.
  --extra-keys-dir DIR         DEVELOPMENT ONLY: copy extra-roots.pub and extra-command-keys.pub
                               from DIR to /etc/sencai-agent and let the service trust them
                               (SENCAI_AGENT_ALLOW_EXTRA_KEYS=true). Never on a production host.
  SENCAI_EXTRA_KEYS_DIR        same as --extra-keys-dir
  --enable-shell               allow people to open an interactive terminal on this host: writes the
                               skeleton /etc/sencai-agent/shell.yaml (root, mode 0600, enabled: true,
                               NO users) unless the file already exists. Nobody can open a session
                               until YOU add a line mapping a person to a local account you created;
                               the installer never creates an account. The platform also needs the
                               capability "shell" for this agent and a signed command per session.
  SENCAI_ENABLE_SHELL=true     same as --enable-shell

Pass options after the script path (the script is run from a verified file, see Usage):
  SENCAI_GATEWAY_URL=... SENCAI_GATEWAY_FINGERPRINT=... bash "$d/install.sh" --token-file /root/enroll-token
(When it is piped anyway, the options go after `bash -s --`; do not pipe an unverified script.)

Example:
  SENCAI_GATEWAY_URL=https://fleet.sencai.space:4400 SENCAI_TOKEN=xxx \
    SENCAI_GATEWAY_FINGERPRINT=<sha256> ./install.sh
EOF
}

# --- arguments ---------------------------------------------------------------

ARG_TOKEN=""
ARG_TOKEN_FILE=""
ARG_INSECURE_TOFU=false
ARG_INSECURE_UNSIGNED=false
ARG_COMMAND_SIGNING=""
ARG_EXTRA_KEYS_DIR=""
ARG_ENABLE_SHELL=false
while [ "$#" -gt 0 ]; do
  case "$1" in
    --token-file)
      [ "$#" -ge 2 ] || { err "--token-file needs a file path"; exit 2; }
      ARG_TOKEN_FILE="$2"; shift 2 ;;
    --token-file=*)
      ARG_TOKEN_FILE="${1#--token-file=}"; shift ;;
    --token)
      [ "$#" -ge 2 ] || { err "--token needs a value"; exit 2; }
      ARG_TOKEN="$2"; shift 2 ;;
    --token=*)
      ARG_TOKEN="${1#--token=}"; shift ;;
    --insecure-tofu)
      ARG_INSECURE_TOFU=true; shift ;;
    --insecure-unsigned)
      ARG_INSECURE_UNSIGNED=true; shift ;;
    --command-signing)
      [ "$#" -ge 2 ] || { err "--command-signing needs auto or required"; exit 2; }
      ARG_COMMAND_SIGNING="$2"; shift 2 ;;
    --command-signing=*)
      ARG_COMMAND_SIGNING="${1#--command-signing=}"; shift ;;
    --extra-keys-dir)
      [ "$#" -ge 2 ] || { err "--extra-keys-dir needs a directory"; exit 2; }
      ARG_EXTRA_KEYS_DIR="$2"; shift 2 ;;
    --extra-keys-dir=*)
      ARG_EXTRA_KEYS_DIR="${1#--extra-keys-dir=}"; shift ;;
    --enable-shell)
      ARG_ENABLE_SHELL=true; shift ;;
    -h | --help)
      usage; exit 0 ;;
    *)
      err "unknown argument: $1"
      usage
      exit 2 ;;
  esac
done

COMMAND_SIGNING="${ARG_COMMAND_SIGNING:-${SENCAI_COMMAND_SIGNING:-}}"
case "${COMMAND_SIGNING}" in
  "" | auto | required) ;;
  *) err "--command-signing must be auto or required (got: ${COMMAND_SIGNING})"; exit 2 ;;
esac
EXTRA_KEYS_DIR="${ARG_EXTRA_KEYS_DIR:-${SENCAI_EXTRA_KEYS_DIR:-}}"
if [ -n "${EXTRA_KEYS_DIR}" ] && [ ! -d "${EXTRA_KEYS_DIR}" ]; then
  err "--extra-keys-dir ${EXTRA_KEYS_DIR}: not a directory"
  exit 2
fi

# --- preflight ---------------------------------------------------------------

if [ "$(id -u)" -eq 0 ]; then
  : # running as root, OK
else
  err "this installer must be run as root"
  exit 1
fi

SENCAI_GATEWAY_URL="${SENCAI_GATEWAY_URL:-}"
SENCAI_GATEWAY_FINGERPRINT="${SENCAI_GATEWAY_FINGERPRINT:-}"

# Enrollment token: file > environment > --token. It is only ever handed to
# the enroll process through its environment (see the enrollment section),
# never on a command line.
SENCAI_TOKEN_VALUE=""
if [ -n "${ARG_TOKEN_FILE}" ]; then
  if [ ! -f "${ARG_TOKEN_FILE}" ] || [ ! -r "${ARG_TOKEN_FILE}" ]; then
    err "--token-file ${ARG_TOKEN_FILE}: not a readable file"
    exit 1
  fi
  if [ -n "$(find "${ARG_TOKEN_FILE}" -maxdepth 0 -perm /077 2>/dev/null)" ]; then
    warn "${ARG_TOKEN_FILE} is readable by other users — chmod 600 it (and delete it after the install)"
  fi
  IFS= read -r SENCAI_TOKEN_VALUE < "${ARG_TOKEN_FILE}" || true
elif [ -n "${SENCAI_ENROLL_TOKEN:-}" ]; then
  SENCAI_TOKEN_VALUE="${SENCAI_ENROLL_TOKEN}"
elif [ -n "${SENCAI_TOKEN:-}" ]; then
  SENCAI_TOKEN_VALUE="${SENCAI_TOKEN}"
elif [ -n "${SENCAI_ENROLLMENT_TOKEN:-}" ]; then
  SENCAI_TOKEN_VALUE="${SENCAI_ENROLLMENT_TOKEN}"
elif [ -n "${ARG_TOKEN}" ]; then
  warn "--token puts the enrollment token on the command line, where every local user can read it"
  warn "(ps, /proc/<pid>/cmdline). Use --token-file <file> or SENCAI_ENROLL_TOKEN=<token> instead."
  SENCAI_TOKEN_VALUE="${ARG_TOKEN}"
fi
# Whitespace/CR from a copied file or pasted value would make the token fail
# on the gateway with a message that points at the wrong thing.
SENCAI_TOKEN_VALUE="$(printf '%s' "${SENCAI_TOKEN_VALUE}" | tr -d '[:space:]')"
unset SENCAI_TOKEN SENCAI_ENROLLMENT_TOKEN SENCAI_ENROLL_TOKEN

INSECURE_TOFU="${ARG_INSECURE_TOFU}"
if [ "${SENCAI_INSECURE_TOFU:-}" = "true" ]; then
  INSECURE_TOFU=true
fi

# Install without a signature verifier on the host (see verify_release_signature).
INSECURE_UNSIGNED="${ARG_INSECURE_UNSIGNED}"
if [ "${SENCAI_INSECURE_UNSIGNED:-}" = "true" ]; then
  INSECURE_UNSIGNED=true
fi

if [ -z "${SENCAI_GATEWAY_URL}" ] || [ -z "${SENCAI_TOKEN_VALUE}" ]; then
  err "missing required environment variables"
  usage
  exit 1
fi

# No fingerprint, no enrollment — decided BEFORE anything is downloaded or
# installed, so a refused run leaves the host untouched. Enrolling without it
# lets anyone who can intercept the connection steal the one-time token or
# substitute their own CA, which the agent would then trust for its whole life.
if [ -z "${SENCAI_GATEWAY_FINGERPRINT}" ] && [ "${INSECURE_TOFU}" != "true" ]; then
  err "SENCAI_GATEWAY_FINGERPRINT is not set — refusing to enroll without a way to authenticate the gateway."
  err "Ask whoever issued the enrollment token for the gateway certificate fingerprint, or accept the"
  err "man-in-the-middle risk explicitly with --insecure-tofu (SENCAI_INSECURE_TOFU=true)."
  exit 1
fi

# No verifier, no download — decided BEFORE anything is fetched or installed, for the
# same reason as the fingerprint above: a refused run leaves the host untouched.
# The local-binary path (install.sh as a real file next to a `sencai-agent` binary,
# dev/CI) is not downloaded and not verified; it is not affected.
if [ "${INSECURE_UNSIGNED}" != "true" ] \
  && ! { [ -n "${SCRIPT_DIR}" ] && [ -x "${SCRIPT_DIR}/sencai-agent" ]; } \
  && ! command -v cosign &>/dev/null \
  && ! { command -v openssl &>/dev/null && command -v base64 &>/dev/null; }; then
  err "neither cosign nor openssl (with base64) is installed — this host cannot verify the release signature,"
  err "and the SHA-256 checksum from the download location does not prove who built the binary."
  err "Install cosign or openssl and re-run, or accept the risk explicitly with --insecure-unsigned"
  err "(SENCAI_INSECURE_UNSIGNED=true). Nothing has been downloaded or installed."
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
# .github/workflows/release.yml). That mirror carries the binary,
# checksums.txt and the .sig files. It does NOT supply the key the signature
# is checked against: that key is pinned inside this script (below).
GCS_BASE_URL="https://sencai-agent-downloads.hel1.your-objectstorage.com"
BINARY_URL="${BINARY_URL:-${GCS_BASE_URL}/latest/sencai-agent-linux-${ARCH}}"
CHECKSUMS_URL="${CHECKSUMS_URL:-${GCS_BASE_URL}/latest/checksums.txt}"
SIG_URL="${SIG_URL:-${BINARY_URL}.sig}"
BINARY_NAME="sencai-agent-linux-${ARCH}"

# --- pinned release signing key -----------------------------------------------
#
# Public half of the GCP KMS key `agent-signing` (EC P-256) that signs every
# release artifact. A key downloaded from the same bucket as the binary proves
# nothing — whoever can write the bucket can serve a binary, a signature and a
# matching key together — so the key is part of this script instead. It must
# equal internal/update/cosign.pub (the key compiled into the agent) and the
# key release.yml exports from KMS; scripts/check-pinned-key.sh enforces that in
# CI and at release time.
write_pinned_pubkey() {
  cat > "$1" <<'PINNED_KEY_EOF'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEK8fAjBqCYvtRJ/OisRJArMYZS1G4
aFIeGJGg2MXSWa+wWYAMiDJIbeTX+lLRr4BGdPjlGKnkELdasrdsTkP5xw==
-----END PUBLIC KEY-----
PINNED_KEY_EOF
}

# verify_release_signature <file> <signature-file> <public-key-file>
#
# The key file may hold several PEM public keys (key rotation: a release pins
# old+new); the signature is valid if ANY of them verifies it.
#
# cosign installed   -> `cosign verify-blob`, MANDATORY: a failure aborts.
# else openssl       -> the same ECDSA/SHA-256 check with `openssl dgst -verify`
#                       (cosign's .sig is the base64 of a DER ECDSA signature),
#                       MANDATORY: a failure aborts.
# neither            -> REFUSES (return 1): the SHA-256 checksum comes from the
#                       same download location as the binary, so it only proves
#                       the download was not corrupted, not who made it. Unless
#                       INSECURE_UNSIGNED=true (--insecure-unsigned), then a loud
#                       warning and the checksum is all there is.
# Returns 0 = verified (or explicitly allowed unverified), 1 = refused.
verify_release_signature() {
  local file="$1" sig="$2" keys="$3"
  local verifier=""
  if command -v cosign &>/dev/null; then
    verifier="cosign"
  elif command -v openssl &>/dev/null && command -v base64 &>/dev/null; then
    verifier="openssl"
  elif [ "${INSECURE_UNSIGNED:-false}" = "true" ]; then
    warn "=============================================================="
    warn "  NO SIGNATURE VERIFICATION (--insecure-unsigned): neither cosign"
    warn "  nor openssl is installed. Only the SHA-256 checksum from the same"
    warn "  download location was checked, which does not protect against a"
    warn "  tampered download location. This binary runs as root. Install"
    warn "  cosign (or openssl) and re-run without --insecure-unsigned to"
    warn "  verify the KMS-signed release against the key pinned here."
    warn "=============================================================="
    return 0
  else
    err "cannot verify the release signature: neither cosign nor openssl (with base64) is installed."
    err "The SHA-256 checksum comes from the same location as the binary and does not prove who built it,"
    err "so the installer refuses to install a binary it cannot verify. Install cosign or openssl and re-run,"
    err "or accept the risk explicitly with --insecure-unsigned (SENCAI_INSECURE_UNSIGNED=true)."
    return 1
  fi

  local work
  work="$(mktemp -d)"
  # One file per PEM block.
  awk -v dir="${work}" '
    /^-----BEGIN PUBLIC KEY-----/ { n++; f = dir "/key" n ".pem" }
    f { print > f }
    /^-----END PUBLIC KEY-----/   { close(f); f = "" }
  ' "${keys}"

  local der="${work}/sig.der" k rc=1 out="" last=""
  if [ "${verifier}" = "openssl" ]; then
    if ! base64 -d < "${sig}" > "${der}" 2>/dev/null; then
      err "the signature file is not valid base64"
      rm -rf "${work}"
      return 1
    fi
  fi
  log "verifying the release signature with ${verifier} (pinned key)"
  for k in "${work}"/key*.pem; do
    [ -f "${k}" ] || continue
    if [ "${verifier}" = "cosign" ]; then
      out="$(cosign verify-blob --key "${k}" --signature "${sig}" "${file}" 2>&1)" && rc=0
    else
      out="$(openssl dgst -sha256 -verify "${k}" -signature "${der}" "${file}" 2>&1)" && rc=0
    fi
    last="${out}"
    [ "${rc}" -eq 0 ] && break
  done
  rm -rf "${work}"
  if [ "${rc}" -eq 0 ]; then
    log "release signature verified (${verifier})"
  else
    err "${verifier}: ${last:-no usable public key}"
  fi
  return "${rc}"
}

# --- binary installation ------------------------------------------------------

install -d -m 0755 "${INSTALL_DIR}"

if [ -n "${SCRIPT_DIR}" ] && [ -x "${SCRIPT_DIR}/sencai-agent" ]; then
  log "using local binary ${SCRIPT_DIR}/sencai-agent (NOT downloaded, so neither its checksum nor its signature is checked)"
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

  # Release signature (KMS-signed, see release.yml) against the key pinned in
  # this script. Fetch the .sig only if something can check it; if a verifier
  # exists, a missing or wrong signature aborts the install.
  PINNED_PUBKEY="${DOWNLOAD_DIR}/pinned-cosign.pub"
  if [ -n "${SENCAI_COSIGN_PUBKEY_FILE:-}" ]; then
    if [ ! -f "${SENCAI_COSIGN_PUBKEY_FILE}" ]; then
      err "SENCAI_COSIGN_PUBKEY_FILE=${SENCAI_COSIGN_PUBKEY_FILE}: no such file"
      exit 1
    fi
    warn "verifying against the key in ${SENCAI_COSIGN_PUBKEY_FILE}, NOT the key pinned in this installer"
    cp "${SENCAI_COSIGN_PUBKEY_FILE}" "${PINNED_PUBKEY}"
  else
    write_pinned_pubkey "${PINNED_PUBKEY}"
  fi
  SIG_FILE="${DOWNLOAD_DIR}/${BINARY_NAME}.sig"
  if command -v cosign &>/dev/null || { command -v openssl &>/dev/null && command -v base64 &>/dev/null; }; then
    if ! curl -fsSL "${SIG_URL}" -o "${SIG_FILE}"; then
      err "could not download the release signature ${SIG_URL} — refusing to install an unsigned binary"
      exit 1
    fi
  fi
  if ! verify_release_signature "${DOWNLOADED_BINARY}" "${SIG_FILE}" "${PINNED_PUBKEY}"; then
    err "release signature verification failed — refusing to install"
    exit 1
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
After=network-online.target time-sync.target
Wants=network-online.target time-sync.target

[Service]
Type=simple
ExecStart=/usr/local/bin/sencai-agent start
Restart=always
RestartSec=5
User=root
AmbientCapabilities=CAP_NET_ADMIN
NoNewPrivileges=true
ProtectSystem=full
ReadWritePaths=/etc/sencai-agent /usr/local/bin

[Install]
WantedBy=multi-user.target
EOF
fi

# --- interactive terminal: the host's own opt-in (OPS-125) ----------------------

ENABLE_SHELL="${ARG_ENABLE_SHELL}"
[ "${SENCAI_ENABLE_SHELL:-}" = "true" ] && ENABLE_SHELL=true
if [ "${ENABLE_SHELL}" = "true" ]; then
  SHELL_POLICY="${CONFIG_DIR}/shell.yaml"
  if [ -e "${SHELL_POLICY}" ]; then
    log "${SHELL_POLICY} already exists, not touching it"
  else
    log "writing the skeleton ${SHELL_POLICY} (root, 0600, no users: nobody can open a terminal yet)"
    ( umask 077
      cat > "${SHELL_POLICY}" <<'SHELLEOF'
# /etc/sencai-agent/shell.yaml - the interactive terminal policy of THIS host (read by sencai-agent, never written by it).
# A terminal session needs: the capability "shell" for this agent in the Sencai platform, a signed command for one
# person, AND a line below that maps that person to a local account that you created. The agent never creates accounts.
# Remove this file or set enabled: false to switch the terminal off at once (running sessions end within a minute).
enabled: true
users: {}
#users:
#  "jan.pajic@sencai.space": jpajic          # the person's e-mail (lower case) -> an existing local account
#  "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d": jpajic   # or the person's Keycloak subject
allow_root: false            # true lets a person be mapped to root; leave false
max_sessions: 2              # 1..8 sessions at the same time on this host
max_session_seconds: 14400   # 60..28800
idle_seconds: 1800           # 60..3600
SHELLEOF
    )
    chown root:root "${SHELL_POLICY}" 2>/dev/null || true
    chmod 0600 "${SHELL_POLICY}"
  fi
fi

# --- development key files (never on a production host) -------------------------

if [ -n "${EXTRA_KEYS_DIR}" ]; then
  warn "=============================================================="
  warn "  --extra-keys-dir: this host will ALSO trust the fleet keys in"
  warn "  ${EXTRA_KEYS_DIR}. Development hosts only."
  warn "=============================================================="
  for f in extra-roots.pub extra-command-keys.pub; do
    if [ -f "${EXTRA_KEYS_DIR}/${f}" ]; then
      install -m 0644 -o root -g root "${EXTRA_KEYS_DIR}/${f}" "${CONFIG_DIR}/${f}"
    fi
  done
  install -d -m 0755 /etc/systemd/system/sencai-agent.service.d
  cat > /etc/systemd/system/sencai-agent.service.d/extra-keys.conf <<'EOF'
[Service]
Environment=SENCAI_AGENT_ALLOW_EXTRA_KEYS=true
EOF
fi

# --- enrollment ----------------------------------------------------------------

log "enrolling with gateway ${SENCAI_GATEWAY_URL}"
# The token is NOT part of ENROLL_ARGS: it goes to the enroll process through
# its environment, so it never appears in a command line (`ps`,
# /proc/<pid>/cmdline) where every local user could read it.
ENROLL_ARGS=(enroll --gateway "${SENCAI_GATEWAY_URL}")
INSECURE_ENROLLMENT=false
if [ -n "${SENCAI_GATEWAY_FINGERPRINT}" ]; then
  ENROLL_ARGS+=(--gateway-fingerprint "${SENCAI_GATEWAY_FINGERPRINT}")
else
  # Only reachable with an explicit --insecure-tofu / SENCAI_INSECURE_TOFU=true
  # (the preflight refuses otherwise). Loud and on stderr, deliberately.
  INSECURE_ENROLLMENT=true
  warn "=============================================================="
  warn "  INSECURE ENROLLMENT (--insecure-tofu) — no gateway fingerprint."
  warn "  This host will trust the gateway's TLS certificate on first"
  warn "  contact WITHOUT verifying it. Anyone able to intercept this"
  warn "  connection can steal the enrollment token or substitute their"
  warn "  own certificate, which this agent would then trust for its"
  warn "  entire lifetime."
  warn "  Ask whoever issued this token for the gateway's certificate"
  warn "  fingerprint and re-run with SENCAI_GATEWAY_FINGERPRINT=<sha256>."
  warn "=============================================================="
  ENROLL_ARGS+=(--insecure-tofu)
fi
# An agent binary that predates --command-signing simply does not get it.
ENROLL_HELP_PRE="$("${BINARY_PATH}" enroll --help 2>&1 || true)"
if [ -n "${COMMAND_SIGNING}" ]; then
  case "${ENROLL_HELP_PRE}" in
    *"--command-signing"*) ENROLL_ARGS+=(--command-signing "${COMMAND_SIGNING}") ;;
    *) warn "this agent binary predates signed commands; --command-signing ${COMMAND_SIGNING} is ignored" ;;
  esac
fi
# An agent binary that predates SENCAI_ENROLL_TOKEN (a local binary next to the
# script, an old mirror) only knows --token; fall back to it, loudly, rather
# than fail the install.
ENROLL_HELP="$("${BINARY_PATH}" enroll --help 2>&1 || true)"
case "${ENROLL_HELP}" in
  *"--token-file"*)
    SENCAI_ENROLL_TOKEN="${SENCAI_TOKEN_VALUE}" "${BINARY_PATH}" "${ENROLL_ARGS[@]}"
    ;;
  *)
    warn "this agent binary predates SENCAI_ENROLL_TOKEN: the enrollment token has to be passed as --token for this run,"
    warn "which makes it visible in the process list for the few seconds enrollment takes"
    "${BINARY_PATH}" "${ENROLL_ARGS[@]}" --token "${SENCAI_TOKEN_VALUE}"
    ;;
esac
unset SENCAI_TOKEN_VALUE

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
