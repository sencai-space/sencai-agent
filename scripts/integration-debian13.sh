#!/usr/bin/env bash
# Integration suite of patch apply v2 in a THROWAWAY Debian 13 container (fix-design 8.11, 16.3).
#
#   scripts/integration-debian13.sh                     # everything
#   SENCAI_INTEGRATION_TESTS=patchv2 scripts/integration-debian13.sh
#   SENCAI_INTEGRATION_RUN='Killed' scripts/integration-debian13.sh    # a -test.run pattern
#
# 1. builds a static sencai-agent and the integration test binaries in golang:1.25-alpine
#    (heavy: start it through the admission queue, tools/slot.sh go 2 -- ...)
# 2. runs them in `docker run --rm debian:13`, against a local flat apt repository of test
#    packages. The host's apt, dpkg and packages are never touched: everything that installs
#    runs inside the container, which is thrown away afterwards.
#
# NOT proven by this: systemd-run (the container has no systemd), a real customer host, a reboot.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
out=${SENCAI_INTEGRATION_OUT:-$(mktemp -d)}
mkdir -p "$out"
docker volume create sencai-agent-go-mod >/dev/null
docker volume create sencai-agent-go-build >/dev/null

docker run --rm -e CGO_ENABLED=0 \
  -v "$repo":/app -v "$out":/out \
  -v sencai-agent-go-mod:/go/pkg/mod -v sencai-agent-go-build:/root/.cache/go-build \
  -w /app golang:1.25-alpine sh -ec '
    go build -o /out/sencai-agent .
    go test -c -tags=integration -o /out/patchv2.test ./internal/patchv2
    go test -c -tags=integration -o /out/ws.test ./internal/ws
  '

docker run --rm \
  -v "$out":/out:ro -v "$repo/scripts":/s:ro \
  -e SENCAI_INTEGRATION_BIN=/out \
  -e SENCAI_INTEGRATION_TESTS -e SENCAI_INTEGRATION_RUN \
  debian:13 bash /s/integration-in-container.sh
