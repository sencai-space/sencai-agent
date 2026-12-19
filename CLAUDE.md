# CLAUDE.md — sencai-agent

Two separate Go binaries and two images in one module:

1. **Host-fleet agent** (repo root: `main.go`, `cmd/{enroll,start,status,update,inventory}.go`) — runs as root on a customer host, enrolls with `agent-gateway`, holds a WSS+mTLS connection (heartbeat, monitoring, patch, inventory, runbooks, shell).
2. **`cmd/k8sagent`** — in-cluster Kubernetes agent (`Dockerfile.k8sagent`, image `sencai-k8s-agent`), deployed by the `k8s-agent` repo as a `Deployment` with `replicas: 1`. It never talks to `agent-gateway`, has no mTLS certs and no `/etc/sencai-agent/`; it only speaks `sencai-backend` `/api/v1/k8s-agents/*` and the Kubernetes API.

Default branch is `main` (a stale `dev` branch exists; do not land there). Image tags stay `dev-latest` / `prod-latest` (deployment contract), published from `main`.

## Verify and build

- `scripts/check.sh` (`--quick` = gofmt + vet + tests of changed packages; no argument = whole suite). The same command runs in CI (`check-go`). `repo-checks`, `shellcheck` and `go-test-root` stay separate CI jobs.
- No Go on the dev machine: `scripts/go-docker.sh <go-subcommand>` (e.g. `vet ./...`, `test ./...`).
- `go build` does not compile `_test.go`, and `gofmt -l` exits 0 while listing files: always vet AND test, and check that gofmt output is empty.
- Negative tests of `internal/secretdelivery` and `internal/fleetsig` need root; as a normal user they skip and the run is green without proof. CI job `go-test-root` runs them as root with `SENCAI_REQUIRE_ROOT_TESTS=1`.
- Keep GOPATH outside the project tree: `internal/fleetsig` has a tripwire that scans every source file under the repo and would find third-party code in `.go/pkg/mod`.

## Invariants (and why)

- **Privileged gateway requests are accepted only inside a verified `signed_command` frame** (`internal/fleetsig`, ES256, domain-separated key classes). A rejected or unwritable decision never runs the command; the decision is committed to disk BEFORE the handler runs. Do not move the commit after the handler.
- **Read `Config.Capabilities`/`Config.Probes` only through `effectiveCaps()`/`effectiveProbes()`**; a tripwire test lists the legacy exceptions.
- **Test vectors** `internal/fleetsig/testdata/fleet-vectors-*.json` are pinned by SHA-256 and must stay byte-identical with agent-gateway and sencai-backend.
- **Trust roots in a release build are production ones** (`internal/fleetsig/*.pub`, at least two, never the release key). `scripts/check-fleet-keys.sh` and `check-no-dev-reference.sh` refuse a release with test keys or a dev reference.
- **The signing public key exists in two places** (`go:embed internal/update/cosign.pub` and pinned in `install.sh`); they must be equal and real (`scripts/check-pinned-key.sh`).
- **`enroll` never uses unconditional `InsecureSkipVerify`**: it needs `--gateway-fingerprint` (preferred) or explicit `--insecure-tofu`; otherwise a MITM in the enroll window could steal the token or substitute the CA.
- **After enrollment the client fails closed**: a bad CA or client certificate/key aborts the connection instead of downgrading to no mTLS.
- **`internal/ws` never calls `os.Exit`**; revoke returns a sentinel up to `cmd/start`, which wipes `/etc/sencai-agent` and exits 0.
- **Runbook parameters are validated strictly** (allowed cleanup roots, exact process names, symlink-resolved script paths, 64 KiB output cap because a result is one WS frame).
- **Updates are verified** (checksum + cosign signature) before the binary is replaced; the source repo is private and customers only get signed builds from the public mirror.
- **The two images are different**: never point the k8s agent chart at the host-fleet image (the old DaemonSet did and ran silently doing nothing).

## Traps

- The first `cpu.Percent` sample is 0 by design.
- Reconnect backoff 1 s → 60 s, reset after a connection that lived 30 s; context cancellation always wins over retry.
- `cmd/k8sagent` cannot run outside a cluster (exits at `rest.InClusterConfig()`); test it through `internal/k8s/*_test.go`.
- `-X` on a non-existent symbol is silently ignored by the linker: the version symbol is `cmd.AgentVersion`, not `main.Version`.
- Release is a tag pipeline (`.gitlab/ci/release.yml`, see `RELEASE.md`); it waits for human steps (WIF provider, CI variables).

## Podrobně

- Podrobně: `claude-workspace/repos/sencai-agent/overview-architecture.md` (repo sencai/claude-workspace) — purpose, CLI, enroll/start/revoke flow
- Podrobně: `claude-workspace/repos/sencai-agent/k8sagent.md` (repo sencai/claude-workspace) — in-cluster Kubernetes agent
- Podrobně: `claude-workspace/repos/sencai-agent/supply-chain.md` (repo sencai/claude-workspace) — distribution, signing, updates, fleet roots
- Podrobně: `claude-workspace/repos/sencai-agent/signed-commands.md` (repo sencai/claude-workspace) — fleetsig verifier, state file, latch
- Podrobně: `claude-workspace/repos/sencai-agent/shell.md` (repo sencai/claude-workspace) — interactive shell (OPS-125)
- Podrobně: `claude-workspace/repos/sencai-agent/certs.md` (repo sencai/claude-workspace) — certificate renewal, gateway CA set
- Podrobně: `claude-workspace/repos/sencai-agent/stack-json-formats.md` (repo sencai/claude-workspace) — tech stack and JSON wire formats
- Podrobně: `claude-workspace/repos/sencai-agent/configuration-gotchas.md` (repo sencai/claude-workspace) — config.yaml, gotchas, build and run
