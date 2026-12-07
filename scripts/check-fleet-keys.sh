#!/usr/bin/env bash
#
# Guards the PUBLIC keys that decide which signed commands this agent obeys:
#
#   internal/fleetsig/fleet-roots.pub    trust roots (sign trust_update only)
#   internal/fleetsig/command-keys.pub   command keys (sign every other command)
#   internal/update/cosign.pub           the RELEASE key -- must never be a fleet key
#
# Usage:
#   scripts/check-fleet-keys.sh             # CI: structure + separation; test keys are allowed
#                                           # but reported
#   scripts/check-fleet-keys.sh --release   # tag build: also refuses the published TEST keys
#                                           # (FLEET_ALLOW_TEST_KEYS=true waives that only when
#                                           # FLEET_RELEASE_VERSION is a prerelease, e.g. v1.2.3-rc.1)
#
# A release that carried a placeholder, a typo'd key or the test keys would make every
# agent either refuse all commands (required) or trust keys nobody can use (the test
# keys' private halves were discarded, but a key file that "works" in tests and is
# shipped by accident is exactly the failure this catches). Pure shell + awk.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

release=false
[ "${1:-}" = "--release" ] && release=true

roots=internal/fleetsig/fleet-roots.pub
cmds=internal/fleetsig/command-keys.pub
cosign=internal/update/cosign.pub
# EVERY vector file carries published test keys: v1 (private halves discarded) and the patch v2
# file (private halves derived from a published seed, so anyone can sign with them). A key from
# any of them in the fleet key files is a test key.
vector_files="internal/fleetsig/testdata/fleet-vectors-v1.json internal/fleetsig/testdata/fleet-vectors-patch-v1.json"

bodies() {
  awk '
    /^-----BEGIN PUBLIC KEY-----/ { b = ""; inkey = 1; next }
    /^-----END PUBLIC KEY-----/   { if (inkey) print b; inkey = 0; next }
    inkey { gsub(/[ \t\r]/, ""); b = b $0 }
  ' "$1"
}

fail() { echo "check-fleet-keys: $*" >&2; exit 1; }

# A DEV REFERENCE BUILD (scripts/build-dev-reference.sh) leaves its generated dev trust key next
# to the fleet key files. That file is git-ignored; if it exists in the tree being checked, a
# --release must not be cut from it (a release is built without the devtrust tag, but a tree
# that holds the dev key is not a clean checkout of a tag, which is what a release requires).
# The same holds for the DEV ROOTS file (VULN-61): two extra trust roots, compiled into a dev reference build only.
for devkey in internal/fleetsig/dev-command-keys.pub internal/fleetsig/dev-root-keys.pub; do
  if [ -e "${devkey}" ]; then
    if [ "${release}" = "true" ]; then
      fail "${devkey} exists: this tree was used for a DEV REFERENCE BUILD and is not a release candidate (remove it, or use a clean checkout)"
    fi
    echo "check-fleet-keys: NOTE ${devkey} exists (dev reference build material; not a release candidate)"
  fi
done

r="$(bodies "${roots}")"
c="$(bodies "${cmds}")"
k="$(bodies "${cosign}" | sort -u)"

[ -n "${r}" ] || fail "${roots} holds no PEM public key (placeholder?)"
[ -n "${c}" ] || fail "${cmds} holds no PEM public key (placeholder?)"
[ "$(wc -l <<< "${r}")" -ge 2 ] || fail "${roots} needs at least two independent roots (found $(wc -l <<< "${r}"))"

# Every key must look like an EC P-256 SubjectPublicKeyInfo.
while IFS= read -r body; do
  case "${body}" in
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE*) ;;
    *) fail "a fleet key is not an EC P-256 public key: ${body:0:24}..." ;;
  esac
done <<< "${r}"$'\n'"${c}"

# One key, one role: no key twice (inside or across the two files)...
dups="$(printf '%s\n%s\n' "${r}" "${c}" | sort | uniq -d)"
[ -z "${dups}" ] || fail "a key appears more than once in the fleet key files (${dups:0:24}...)"
# ...and the release key is never a fleet key.
while IFS= read -r body; do
  [ -n "${body}" ] || continue
  if grep -Fxq "${body}" <<< "${r}"$'\n'"${c}"; then
    fail "the release signing key (${body:0:24}...) is also a fleet key: the release key must never be able to order commands"
  fi
done <<< "${k}"

# The published test keys (every vector file above): list their SPKI bodies.
test_bodies=""
for vf in ${vector_files}; do
  [ -f "${vf}" ] || fail "the vector file ${vf} is missing: the test-key guard cannot run without it"
  keys_in_file="$(grep -o '"pub_pem": "[^"]*"' "${vf}" | sed -e 's/^"pub_pem": "//' -e 's/"$//' |
    awk '{ gsub(/\\n/, "\n"); print }' | awk '
      /^-----BEGIN PUBLIC KEY-----/ { b = ""; inkey = 1; next }
      /^-----END PUBLIC KEY-----/   { if (inkey) print b; inkey = 0; next }
      inkey { gsub(/[ \t\r]/, ""); b = b $0 }')"
  [ -n "${keys_in_file}" ] || fail "${vf} yields no public keys: the test-key guard would be blind"
  test_bodies="${test_bodies}${keys_in_file}"$'\n'
done
found_test=false
while IFS= read -r body; do
  [ -n "${body}" ] || continue
  if grep -Fxq "${body}" <<< "${r}"$'\n'"${c}"; then found_test=true; fi
done <<< "${test_bodies}"

if [ "${found_test}" = "true" ]; then
  if [ "${release}" = "true" ]; then
    if [ "${FLEET_ALLOW_TEST_KEYS:-}" != "true" ]; then
      fail "the fleet key files contain the published TEST keys; a release must carry production keys (FLEET_ALLOW_TEST_KEYS=true waives this for a pre-production tag only)"
    fi
    # The waiver is tied to the version being built (VULN-73): a stable tag is promoted to
    # /latest/ and reaches every new install, so it never carries test keys, whatever the CI
    # variable says. An unknown version fails closed.
    if ! printf '%s' "${FLEET_RELEASE_VERSION:-}" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+-[0-9A-Za-z.]+$'; then
      fail "the fleet key files contain the published TEST keys and FLEET_ALLOW_TEST_KEYS=true cannot waive it for '${FLEET_RELEASE_VERSION:-<unknown version>}': only a prerelease version (vX.Y.Z-rc.N) may carry them"
    fi
  fi
  echo "check-fleet-keys: WARNING the fleet key files contain the published TEST keys (not a production build)"
fi
echo "check-fleet-keys: OK ($(wc -l <<< "${r}") root(s), $(wc -l <<< "${c}") command key(s))"
