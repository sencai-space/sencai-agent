#!/usr/bin/env bash
#
# Regression probe for scripts/check-fleet-keys.sh (review B1 of VM-A02): a published TEST key
# from ANY vector file, pasted into the fleet key files, must make `--release` fail unless
# FLEET_ALLOW_TEST_KEYS=true. Works on a temporary copy of the repo files, changes nothing.
#
#   bash scripts/test-check-fleet-keys.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

fail() { echo "test-check-fleet-keys: FAIL $*" >&2; exit 1; }

# pem_of <vector file> <key name>: the PEM block of keys.<name>.pub_pem
pem_of() {
  python3 - "$1" "$2" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
sys.stdout.write(d["keys"][sys.argv[2]]["pub_pem"])
PY
}

fresh() {
  rm -rf "${tmp}/w"
  mkdir -p "${tmp}/w/scripts" "${tmp}/w/internal/fleetsig/testdata" "${tmp}/w/internal/update"
  cp scripts/check-fleet-keys.sh "${tmp}/w/scripts/"
  cp internal/fleetsig/fleet-roots.pub internal/fleetsig/command-keys.pub "${tmp}/w/internal/fleetsig/"
  cp internal/fleetsig/testdata/fleet-vectors-v1.json internal/fleetsig/testdata/fleet-vectors-patch-v1.json "${tmp}/w/internal/fleetsig/testdata/"
  cp internal/update/cosign.pub "${tmp}/w/internal/update/"
}

run() { (cd "${tmp}/w" && "$@" bash scripts/check-fleet-keys.sh --release >"${tmp}/out" 2>&1); }

fresh
run env FLEET_ALLOW_TEST_KEYS= || fail "the untouched key files must pass --release: $(cat "${tmp}/out")"

for vf in fleet-vectors-v1.json fleet-vectors-patch-v1.json; do
  for role in command root; do
    file=command-keys.pub
    [ "${role}" = root ] && file=fleet-roots.pub
    fresh
    pem_of "internal/fleetsig/testdata/${vf}" "${role}" >>"${tmp}/w/internal/fleetsig/${file}"
    if run env FLEET_ALLOW_TEST_KEYS=; then
      fail "${vf} ${role} key pasted into ${file}: --release printed OK ($(cat "${tmp}/out"))"
    fi
    grep -q "TEST keys" "${tmp}/out" || fail "${vf} ${role}: --release failed for another reason: $(cat "${tmp}/out")"
    # the explicit waiver still works (pre-production tag), and the plain CI run only warns
    run env FLEET_ALLOW_TEST_KEYS=true FLEET_RELEASE_VERSION=v9.9.9-rc.1 || fail "${vf} ${role}: FLEET_ALLOW_TEST_KEYS=true must waive it for a prerelease: $(cat "${tmp}/out")"
    # VULN-73: never for a stable tag, and an unknown version fails closed
    for v in v9.9.9 "" garbage; do
      if run env FLEET_ALLOW_TEST_KEYS=true FLEET_RELEASE_VERSION="${v}"; then
        fail "${vf} ${role}: the waiver must not apply to version '${v}' ($(cat "${tmp}/out"))"
      fi
      grep -q "cannot waive" "${tmp}/out" || fail "${vf} ${role}: stable '${v}' failed for another reason: $(cat "${tmp}/out")"
    done
    (cd "${tmp}/w" && bash scripts/check-fleet-keys.sh >"${tmp}/out" 2>&1) || fail "${vf} ${role}: the CI run must only warn: $(cat "${tmp}/out")"
    grep -q WARNING "${tmp}/out" || fail "${vf} ${role}: the CI run must warn about the test key"
  done
done

# A vector file that is gone, or that yields no keys, must not turn the guard blind.
fresh
rm "${tmp}/w/internal/fleetsig/testdata/fleet-vectors-patch-v1.json"
if run env FLEET_ALLOW_TEST_KEYS=; then fail "a missing vector file must fail the check"; fi

# A tree that holds the generated dev trust key (DEV REFERENCE BUILD) is not a release candidate,
# not even with the test-key waiver; the plain CI run only notes it.
fresh
echo "# dev" >"${tmp}/w/internal/fleetsig/dev-command-keys.pub"
if run env FLEET_ALLOW_TEST_KEYS=true FLEET_RELEASE_VERSION=v9.9.9-rc.1; then fail "a tree holding dev-command-keys.pub must fail --release"; fi
grep -q "DEV REFERENCE BUILD" "${tmp}/out" || fail "dev key file: --release failed for another reason: $(cat "${tmp}/out")"
(cd "${tmp}/w" && bash scripts/check-fleet-keys.sh >"${tmp}/out" 2>&1) || fail "dev key file: the CI run must only note it: $(cat "${tmp}/out")"

# The DEV ROOTS file (VULN-61) is the same kind of material: a tree that holds it is not a release candidate.
fresh
echo "# dev roots" >"${tmp}/w/internal/fleetsig/dev-root-keys.pub"
if run env FLEET_ALLOW_TEST_KEYS=true FLEET_RELEASE_VERSION=v9.9.9-rc.1; then fail "a tree holding dev-root-keys.pub must fail --release"; fi
grep -q "DEV REFERENCE BUILD" "${tmp}/out" || fail "dev roots file: --release failed for another reason: $(cat "${tmp}/out")"
(cd "${tmp}/w" && bash scripts/check-fleet-keys.sh >"${tmp}/out" 2>&1) || fail "dev roots file: the CI run must only note it: $(cat "${tmp}/out")"

echo "test-check-fleet-keys: OK (4 test keys from 2 vector files refused by --release, waiver and warning checked, dev reference tree and dev roots file refused)"
