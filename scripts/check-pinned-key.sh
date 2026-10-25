#!/usr/bin/env bash
#
# Keeps the three copies of the release signing PUBLIC key in step:
#
#   internal/update/cosign.pub   compiled into the agent (go:embed) — what the
#                                self-updater verifies releases against
#   install.sh                   pinned inside the installer (write_pinned_pubkey)
#   <exported key>               what release.yml exports from GCP KMS with
#                                `cosign public-key --key gcpkms://...agent-signing`
#
# Usage:
#   scripts/check-pinned-key.sh                  # CI: agent key == installer key
#   scripts/check-pinned-key.sh dist/cosign.pub  # release: ... and == the KMS key
#
# A release signed by a key the shipped agents do not pin would be refused by
# every agent in the fleet, and a placeholder or typo'd key would do the same
# silently until the first update — so both are caught here, before anything is
# published. Pure shell + awk, no openssl needed.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

# One line per PEM public key block in $1: the base64 body with whitespace removed.
bodies() {
  awk '
    /^-----BEGIN PUBLIC KEY-----/ { b = ""; inkey = 1; next }
    /^-----END PUBLIC KEY-----/   { if (inkey) print b; inkey = 0; next }
    inkey { gsub(/[ \t\r]/, ""); b = b $0 }
  ' "$1" | sort -u
}

fail() { echo "check-pinned-key: $*" >&2; exit 1; }

embedded="$(bodies internal/update/cosign.pub)"
installer="$(bodies install.sh)"

[ -n "${embedded}" ]  || fail "internal/update/cosign.pub holds no PEM public key (placeholder?)"
[ -n "${installer}" ] || fail "install.sh holds no pinned PEM public key"

# Every key must at least look like a P-256 SubjectPublicKeyInfo (the fixed DER
# prefix of an EC P-256 PKIX key base64-encodes to "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE").
while IFS= read -r body; do
  case "${body}" in
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE*) ;;
    *) fail "a pinned key is not an EC P-256 public key: ${body:0:24}..." ;;
  esac
done <<< "${embedded}"$'\n'"${installer}"

[ "${embedded}" = "${installer}" ] || fail "internal/update/cosign.pub and install.sh pin different keys"

if [ "$#" -ge 1 ]; then
  exported="$(bodies "$1")"
  [ -n "${exported}" ] || fail "$1 holds no PEM public key"
  # Every exported key must be pinned (the pinned set may be larger during a rotation).
  while IFS= read -r body; do
    grep -Fxq "${body}" <<< "${embedded}" \
      || fail "the key exported from KMS (${body:0:24}...) is NOT pinned in internal/update/cosign.pub / install.sh — agents would refuse this release"
  done <<< "${exported}"
fi
echo "check-pinned-key: OK ($(wc -l <<< "${embedded}") pinned key(s))"
