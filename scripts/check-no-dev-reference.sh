#!/usr/bin/env bash
#
# Fails when a binary (or the source tree) belongs to a DEV REFERENCE BUILD
# (scripts/build-dev-reference.sh): the Go tag `devtrust`, the pinned dev kid in the link flags or
# a "-devref." version. Used by release.yml and package.yml after the build, so a released or
# packaged agent can never carry the dev fleet key.
#
#   scripts/check-no-dev-reference.sh [--tree] <binary>...
#
# --tree additionally refuses a source tree that holds internal/fleetsig/dev-command-keys.pub.
# The checks read the build information every Go binary embeds (it survives -s -w), no Go
# toolchain is needed.
set -euo pipefail

tree=false
if [ "${1:-}" = "--tree" ]; then tree=true; shift; fi
[ $# -gt 0 ] || [ "${tree}" = "true" ] || { echo "usage: $0 [--tree] <binary>..." >&2; exit 2; }
fail() { echo "check-no-dev-reference: $*" >&2; exit 1; }

if [ "${tree}" = "true" ]; then
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  [ ! -e "${root}/internal/fleetsig/dev-command-keys.pub" ] || fail "internal/fleetsig/dev-command-keys.pub exists in the tree: not a release tree"
fi

for bin in "$@"; do
  [ -f "${bin}" ] || fail "${bin}: no such file"
  # the embedded build info must exist, otherwise this check would see nothing and pass
  grep -aq $'\xff Go buildinf:' "${bin}" || fail "${bin}: no Go build information found, cannot verify"
  if grep -aEq -- '-tags=[^[:space:]]*devtrust|fleetsig\.devTrustKID|-devref\.' "${bin}"; then
    fail "${bin}: is a DEV REFERENCE BUILD (devtrust tag / dev kid / -devref version)"
  fi
  echo "check-no-dev-reference: ${bin}: no dev reference markers"
done
