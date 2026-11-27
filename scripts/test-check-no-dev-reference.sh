#!/usr/bin/env bash
#
# Regression probe for scripts/check-no-dev-reference.sh (VULN-61): a source tree that holds a dev trust file, or a binary that carries the
# link-flag marker of a dev key or of the dev ROOTS, must be refused; a clean tree and a clean binary pass. The binaries are tiny Go
# programs, with the same -X link flags build-dev-reference.sh sets, so the check is run against what
# a real dev reference build leaves in the binary's build information. They are built with the host Go toolchain (CI) or in docker.
#
#   bash scripts/test-check-no-dev-reference.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
fail() { echo "test-check-no-dev-reference: FAIL $*" >&2; exit 1; }

# --- tree cases: the script judges the tree it lives in, so run a copy of it inside a scratch tree
mkdir -p "${tmp}/t/scripts" "${tmp}/t/internal/fleetsig"
cp scripts/check-no-dev-reference.sh "${tmp}/t/scripts/"
tree() { (cd "${tmp}/t" && bash scripts/check-no-dev-reference.sh --tree >"${tmp}/out" 2>&1); }
tree || fail "a clean tree must pass: $(cat "${tmp}/out")"
for f in dev-command-keys.pub dev-root-keys.pub; do
  echo "# dev" >"${tmp}/t/internal/fleetsig/${f}"
  if tree; then fail "a tree holding ${f} must be refused"; fi
  grep -q "not a release tree" "${tmp}/out" || fail "${f}: refused for another reason: $(cat "${tmp}/out")"
  rm "${tmp}/t/internal/fleetsig/${f}"
done

# --- binary cases
if ! command -v go >/dev/null && ! command -v docker >/dev/null; then echo "test-check-no-dev-reference: SKIP binary cases (neither go nor docker); tree cases passed"; exit 0; fi
mkdir -p "${tmp}/b/fleetsig"
cat >"${tmp}/b/go.mod" <<'MOD'
module example.com/probe

go 1.22
MOD
cat >"${tmp}/b/fleetsig/f.go" <<'GO'
package fleetsig

var devTrustKID = ""
var devRootKIDs = ""

func Marker() string { return devTrustKID + devRootKIDs }
GO
cat >"${tmp}/b/main.go" <<'GO'
package main

import (
	"fmt"

	"example.com/probe/fleetsig"
)

func main() { fmt.Println(fleetsig.Marker()) }
GO
build() { # build <out> [ldflags]: with a Go toolchain (CI), else in docker
  if command -v go >/dev/null; then
    (cd "${tmp}/b" && CGO_ENABLED=0 go build -ldflags "$2" -o "${tmp}/$1" .)
    return
  fi
  docker run --rm -e CGO_ENABLED=0 -v "${tmp}/b":/app -v "${tmp}":/out -w /app golang:1.27-alpine \
    sh -ec "go build -ldflags '$2' -o /out/$1 . && chown $(id -u):$(id -g) /out/$1" >/dev/null
}
build clean "-s -w"
build devkey "-s -w -X example.com/probe/fleetsig.devTrustKID=aaaa"
build devroots "-s -w -X example.com/probe/fleetsig.devRootKIDs=aaaa,bbbb"
bash scripts/check-no-dev-reference.sh "${tmp}/clean" >/dev/null || fail "a clean binary must pass"
for b in devkey devroots; do
  if bash scripts/check-no-dev-reference.sh "${tmp}/${b}" >"${tmp}/out" 2>&1; then fail "the ${b} binary must be refused"; fi
  grep -q "DEV REFERENCE BUILD" "${tmp}/out" || fail "${b}: refused for another reason: $(cat "${tmp}/out")"
done
echo "test-check-no-dev-reference: OK (tree with dev-command-keys.pub / dev-root-keys.pub refused, binaries with the dev key or the dev root link flag refused, clean ones pass)"
