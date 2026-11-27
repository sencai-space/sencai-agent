#!/usr/bin/env bash
# Runs `go` inside golang:1.27-alpine for machines without a host Go
# toolchain — the sibling of sencai-backend/scripts/go-docker.sh, pinned to
# the toolchain the CI and both Dockerfiles use (go.mod declares `go 1.26.0` as the minimum, required by golang.org/x/net; the toolchain moved to 1.27
# on 2026-11-27 because the 1.25 line has unfixed standard-library vulnerabilities). Raised from 1.22
# on 2026-09-10 together with go.mod, both Dockerfiles and all three
# workflows: golang.org/x/net v0.55.0 requires go >= 1.25, so the security
# bump could not land without moving the whole set at once.
#
# Usage: ./scripts/go-docker.sh <go-subcommand> [args...]
# Example: ./scripts/go-docker.sh test ./...
# Example: ./scripts/go-docker.sh build ./...
#
# No --network flag: nothing in this repo's test suite talks to the
# orchestration stack (the k8s client tests use httptest on loopback and
# client-go's fake clientset), so the default bridge — which has the
# internet access the module cache needs — is exactly right.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="golang:1.27-alpine"
MODCACHE_VOLUME="sencai-agent-go-mod"
BUILDCACHE_VOLUME="sencai-agent-go-build"

docker volume create "$MODCACHE_VOLUME" >/dev/null
docker volume create "$BUILDCACHE_VOLUME" >/dev/null

exec docker run --rm \
  -v "$REPO_DIR":/app \
  -v "$MODCACHE_VOLUME":/go/pkg/mod \
  -v "$BUILDCACHE_VOLUME":/root/.cache/go-build \
  -w /app \
  "$IMAGE" \
  go "$@"
