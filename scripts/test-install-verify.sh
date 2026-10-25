#!/usr/bin/env bash
#
# Tests install.sh's verify_release_signature against a signature produced by
# the real `cosign sign-blob` (internal/update/testdata, generated with cosign
# v2.6.5), through the openssl path — the one a host without cosign takes.
# Needs openssl and base64; exits 0 on success. Run from anywhere.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

if ! command -v openssl >/dev/null || ! command -v base64 >/dev/null; then
  echo "SKIP: openssl/base64 not installed"
  exit 0
fi

log()  { :; }
err()  { :; }
warn() { :; }
# Load just the function under test out of install.sh.
# shellcheck disable=SC1090
source <(awk '/^verify_release_signature\(\) \{/,/^}/' install.sh)
declare -F verify_release_signature >/dev/null || { echo "FAIL: verify_release_signature not found in install.sh"; exit 1; }

# This test is about the openssl path; do not let a cosign on PATH change that.
cosign() { return 127; }
command() { if [ "${1:-}" = "-v" ] && [ "${2:-}" = "cosign" ]; then return 1; fi; builtin command "$@"; }

D=internal/update/testdata
tmp="$(mktemp -d)"; trap 'rm -rf "${tmp}"' EXIT
fails=0
check() { # name expected-rc actual-rc
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 (rc=$3, want $2)"; fails=$((fails + 1)); fi
}

verify_release_signature "${D}/blob.bin" "${D}/blob.bin.sig" "${D}/cosign-test.pub"; check "valid cosign signature verifies" 0 $?

printf 'tampered\n' > "${tmp}/blob.bin"
verify_release_signature "${tmp}/blob.bin" "${D}/blob.bin.sig" "${D}/cosign-test.pub"; check "tampered file is rejected" 1 $?

verify_release_signature "${D}/blob.bin" "${D}/blob.bin.sig" "internal/update/cosign.pub"; check "signature under another key is rejected" 1 $?

printf 'not base64 !!!' > "${tmp}/bad.sig"
verify_release_signature "${D}/blob.bin" "${tmp}/bad.sig" "${D}/cosign-test.pub"; check "garbage signature is rejected" 1 $?

# Key rotation: a key file holding several PEM blocks verifies a signature made
# by any one of them.
cat "internal/update/cosign.pub" "${D}/cosign-test.pub" > "${tmp}/two-keys.pub"
verify_release_signature "${D}/blob.bin" "${D}/blob.bin.sig" "${tmp}/two-keys.pub"; check "any key of a multi-key file may verify" 0 $?
cat "${D}/cosign-test.pub" "internal/update/cosign.pub" > "${tmp}/two-keys-reversed.pub"
verify_release_signature "${D}/blob.bin" "${D}/blob.bin.sig" "${tmp}/two-keys-reversed.pub"; check "key order does not matter" 0 $?

[ "${fails}" -eq 0 ] || exit 1
