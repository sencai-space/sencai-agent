#!/usr/bin/env bash
#
# Generates TWO DEV trust roots for DEV REFERENCE BUILDS (VULN-61): ECDSA P-256 key pairs whose public halves
# scripts/build-dev-reference.sh compiles into a test agent (internal/fleetsig/dev-root-keys.pub), so a test machine on dev
# takes a root-signed frame (gateway_ca, trust_update) that two dev roots signed. The private halves stay in the output
# directory, mode 0600, and never go anywhere else.
#
# These roots are not production roots and a production fleet does not trust them. The output directory must be OUTSIDE the
# repository (the default is the monorepo's git-ignored secrets/hetzner-dev/fleet-dev-roots).
#
# Usage:  scripts/gen-dev-fleet-roots.sh [--out <dir>] [--force]
#   writes <dir>/dev-root-a.key, dev-root-a.pub, dev-root-b.key, dev-root-b.pub and dev-roots.pem (both public keys, the file
#   build-dev-reference.sh --dev-roots takes and `fleet-trust --roots` accepts). Never overwrites without --force.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${repo}/../secrets/hetzner-dev/fleet-dev-roots"; force=false
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift 2 ;;
    --force) force=true; shift ;;
    -h|--help) sed -n '2,15p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "gen-dev-fleet-roots: unknown argument $1" >&2; exit 2 ;;
  esac
done
die() { echo "gen-dev-fleet-roots: $*" >&2; exit 1; }
command -v openssl >/dev/null || die "openssl is required"
mkdir -p "${out}"
out="$(cd "${out}" && pwd)"
case "${out}" in "${repo}"|"${repo}"/*) die "--out must be outside the repository (${repo})" ;; esac
if [ -e "${out}/dev-root-a.key" ] && [ "${force}" != "true" ]; then die "${out}/dev-root-a.key exists (use --force to replace the dev roots, which invalidates every devref build that pinned the old ones)"; fi
umask 077
for n in a b; do
  openssl ecparam -name prime256v1 -genkey -noout -out "${out}/dev-root-${n}.key"
  chmod 600 "${out}/dev-root-${n}.key"
  openssl pkey -in "${out}/dev-root-${n}.key" -pubout -out "${out}/dev-root-${n}.pub"
  chmod 644 "${out}/dev-root-${n}.pub"
done
cat "${out}/dev-root-a.pub" "${out}/dev-root-b.pub" >"${out}/dev-roots.pem"
chmod 644 "${out}/dev-roots.pem"
echo "gen-dev-fleet-roots: wrote two DEV roots to ${out}"
for n in a b; do
  echo "  dev-root-${n}  kid $(openssl pkey -pubin -in "${out}/dev-root-${n}.pub" -outform DER | sha256sum | cut -d' ' -f1)"
done
