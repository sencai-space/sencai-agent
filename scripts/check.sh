#!/usr/bin/env bash
# scripts/check.sh — the one pass/fail verification for this repo.
# Used by developers, agents and CI.
# Contract: run from a fresh clone, no running stack or database required,
# non-zero on any failure. --quick = gofmt + vet + tests of changed packages
# (under 2 min); default = gofmt + vet + the whole test suite.
# Live suites (scripts/live-*.sh need docker servers) are not run here.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

MODE="${1:-full}"            # full | --quick
case "$MODE" in full|--quick) ;; *) echo "usage: scripts/check.sh [--quick]" >&2; exit 2 ;; esac
fail() { echo "check.sh: FAIL — $*" >&2; exit 1; }
step() { echo "== $*"; }

GO=go
if ! command -v go >/dev/null 2>&1; then
  [ -x scripts/go-docker.sh ] || fail "no go toolchain and no scripts/go-docker.sh"
  GO="scripts/go-docker.sh"
fi

# gofmt -l exits 0 even when it lists files: check that its output is empty.
if command -v gofmt >/dev/null 2>&1; then
  step "gofmt"
  out=$(git ls-files '*.go' | grep -vE '^(vendor|third_party)/' | xargs -r gofmt -l)
  [ -z "$out" ] || fail "gofmt needs: $out"
else
  echo "== gofmt skipped (no host toolchain; CI image runs it)"
fi

step "go vet"; $GO vet ./...

if [ "$MODE" = "--quick" ]; then
  changed=$( { git diff --name-only origin/HEAD...HEAD -- '*.go' 2>/dev/null || true; git diff --name-only HEAD -- '*.go' 2>/dev/null || true; } | sort -u)
  pkgs=$(echo "$changed" | xargs -r -n1 dirname | sort -u | sed 's#^\.$#.#; t; s#^#./#')
  if [ -n "$pkgs" ]; then step "go test (changed packages)"; $GO test -count=1 $pkgs; else echo "no Go changes"; fi
else
  step "go test"; $GO test -count=1 -timeout "${GO_TEST_TIMEOUT:-30m}" ./...
fi
echo "check.sh: OK ($MODE)"
