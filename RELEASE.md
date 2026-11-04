# Releasing sencai-agent

The host-fleet agent (`sencai-agent`) runs as root on customer machines. Every
released artifact is therefore signed with the GCP KMS key `agent-signing`, and
the release pipeline **fails rather than publishing anything unsigned**. There is
no unsigned fallback path and none should be added.

> The Kubernetes agent (`cmd/k8sagent`) is a different binary with a different
> image and is deployed by the `k8s-agent` Helm chart. It is not released here.

---

## 1. One-time setup — internal, not in this repository

Nothing in this repository can produce a release until two GitHub repository
secrets exist: `GCP_WORKLOAD_IDENTITY_PROVIDER` and `GCP_SERVICE_ACCOUNT_EMAIL`.
Creating them requires GCP IAM rights on the `sencaispace` project that only
the project owner has.

The exact `gcloud` commands (Workload Identity Federation pool/provider, the
release-signing service account and its IAM bindings) are a map of internal
GCP infrastructure, not customer-facing content, so they live in Sencai's
internal operations documentation rather than here. Neither the commands nor
the resource names they touch are secrets by themselves — the two GitHub
secrets above are — but a step-by-step setup runbook naming a specific
project, key ring and service account is not what belongs in a public
repository's release doc.

What matters as a contributor: without those two secrets, `release.yml`
refuses to start (see "Where the pipeline refuses to continue" below) — there
is no path that falls back to publishing something unsigned.

---

## 2. Cutting a release

The release workflow has **no push-to-branch or pull-request trigger**. It starts for a
`v*` tag push or for a manual dispatch (`workflow_dispatch`, input `version`, including
the leading `v`).

**The skip-CI trap: use the dispatch, not the tag push.** Every commit in this repository
carries the skip-CI directive (the `commit-msg` hook appends it), and GitHub does not start
a push-triggered workflow for a commit whose message carries it. A tag push whose tagged
commit has the directive therefore starts nothing: `v0.1.0` and `v0.2.0` were tagged that way
and the workflow has never run for either. A dispatch is not subject to the directive.

```bash
# 1. Land the release notes in CHANGELOG.md under a real version heading and push main.
# 2. Tag that commit and push the tag. This starts nothing; it gives the dispatch a ref.
git tag -a v0.3.0 -m "sencai-agent v0.3.0"
git push origin v0.3.0
# 3. Dispatch the workflow ON THE TAG and watch it.
gh workflow run release.yml --ref v0.3.0 -f version=v0.3.0
gh run watch "$(gh run list --workflow release.yml --limit 1 --json databaseId --jq '.[0].databaseId')"
```

`--ref` decides which commit is built, `-f version=` decides what the artifacts and the GitHub
Release are called. For a stable version the workflow requires both to name the same tag and
refuses a dispatch from a branch. If a tag push *did* start a run (the tagged commit carries no
directive), let that run finish and do not dispatch a second one.

**Never publish one version twice.** Every run stamps the build time plus 30 days into the
binary (the `auto` signing sunset, see `CLAUDE.md`, "Signed commands"), so a second run of the
same version produces different binaries with different SHA-256 and overwrites the first one's
files in the bucket and in `/latest/`. A failed run that got as far as the upload needs the
versioned path inspected (and cleaned) before the next attempt.

A prerelease tag (`v0.3.0-rc1`) is published to its own versioned path and marked as a
prerelease on GitHub, but is **not** promoted to `/latest/` — otherwise every new customer
install would pick up a release candidate. `install.sh` can still install it explicitly, with
`BINARY_URL` and `CHECKSUMS_URL` pointing at the versioned path (`SIG_URL` defaults to
`BINARY_URL.sig`).

**Fleet keys and the `FLEET_ALLOW_TEST_KEYS` variable.** The first gate of the workflow runs
`scripts/check-fleet-keys.sh --release`, which refuses a build whose key files contain the
published TEST keys. The workflow reads the repository **variable** `FLEET_ALLOW_TEST_KEYS`
(Settings, Secrets and variables, Variables; unset by default) and passes it to that script;
only the value `true` lets a *pre-production* tag carry the test keys. The key files carry
production keys since v0.3.0, so leave the variable unset.

**The agent release stays on GCP.** The signing key (`agent-signing` in KMS) and the download
bucket (`sencai-agent-downloads`) are in Google Cloud, the agent hardcodes the bucket URL
(`update.DownloadBaseURL`, `install.sh`) and pins the key, and the key is not exportable.
Moving the Sencai platform to Hetzner does not move them: the GCP project and its billing have
to stay alive for as long as agents run in the field.

**Protocol level.** v0.3.0 reports command protocol level 2 (the signed `scan` kind). The patch
kinds of the fix program (VM-A02) need level 3 and therefore a further agent release.

### What a release produces

For `linux/amd64` and `linux/arm64` — the only platforms built, and the only ones
claimed anywhere. This is a systemd daemon; there is no macOS or Windows build.

| Artifact | Notes |
|---|---|
| `sencai-agent-linux-amd64`, `sencai-agent-linux-arm64` | raw binaries |
| `sencai-agent_<version>_<arch>.deb` / `.rpm` | distro packages |
| `checksums.txt` | SHA-256 of every artifact above |
| `<artifact>.sig` | cosign signature for each artifact **and** for `checksums.txt` |
| `cosign.pub` | the public key, exported from KMS |
| `sbom.spdx.json` | SBOM, checksummed and signed like everything else |
| `install.sh` | mirrored so the `curl \| bash` install works |

Published to the GitHub Release, to
`gs://sencai-agent-downloads/<version>/`, and (stable only) to
`gs://sencai-agent-downloads/latest/`. The container image
`ghcr.io/sencai-space/sencai-agent:<version>` is pushed and signed by digest.

### Where the pipeline refuses to continue

1. **Missing secrets** — checked before anything is built.
2. **Bad version string** — anything that is not `vX.Y.Z[-prerelease]`.
3. **Public key export fails** — an empty or non-PEM `cosign.pub` aborts.
4. **Empty signature** — a zero-byte `.sig` aborts.
5. **Verification fails** — every artifact is verified with
   `cosign verify-blob --key cosign.pub --signature …`, the *same command a
   customer runs*, before anything is published.
6. **Incomplete artifact set** — every expected file must exist, be non-empty,
   and have a signature.
7. **Test keys in the fleet key files** — `scripts/check-fleet-keys.sh --release`
   (see "Fleet keys and the `FLEET_ALLOW_TEST_KEYS` variable" above), and the pinned
   release key check `scripts/check-pinned-key.sh` against the key exported from KMS.
8. **A stable version that is not dispatched on its own tag.**

---

## 3. Verifying a download (customer-facing)

```bash
VERSION=v0.1.0
BASE=https://storage.googleapis.com/sencai-agent-downloads/${VERSION}

curl -fsSLO ${BASE}/sencai-agent-linux-amd64
curl -fsSLO ${BASE}/sencai-agent-linux-amd64.sig
curl -fsSLO ${BASE}/cosign.pub
curl -fsSLO ${BASE}/checksums.txt

sha256sum -c --ignore-missing checksums.txt
cosign verify-blob --key cosign.pub \
  --signature sencai-agent-linux-amd64.sig sencai-agent-linux-amd64
```

Container image:

```bash
cosign verify --key cosign.pub ghcr.io/sencai-space/sencai-agent:v0.1.0
```

> **Signing mode is deliberate.** Artifacts are signed with `cosign sign-blob`
> using the default `--tlog-upload=true`. `install.sh` and the self-updater both
> run a bare `cosign verify-blob --key … --signature …`, and cosign v2 requires a
> transparency-log entry in that mode. Adding `--tlog-upload=false` to the
> workflow would produce artifacts that verify fine in CI and fail on every
> customer host. Key-based signing (rather than keyless) keeps the repository and
> workflow identity out of the public log; only the digest, signature and public
> key are recorded.

---

## 4. After the release — fleet rollout is a separate, manual act

Publishing a release does **not** offer it to any running agent. To start a
staged rollout, a platform admin signs in and creates an `agent-update-policy`
(`POST /api/v1/agent-update-policies`) with the version, the binary URL and the
SHA-256 that the workflow prints in its run summary.

This is deliberately manual. The endpoint is `accessAuthenticated` and
platform-admin gated, so CI has no credential for it and should not have one —
pushing a new root-privileged binary to every customer host deserves a human.

> Historical note: the workflow used to end by POSTing this policy to Strapi with
> a Strapi API token. That step was dead twice over — Strapi was deleted on
> 2026-07-30, and even before that the token authenticated as a service user with
> no realm roles, so the controller's admin gate rejected it every time. It has
> been removed rather than reimplemented.

---

## 5. The agent pins the signing key (closed 2026-10-25)

Until 2026-10-25 the self-updater's signature check was best-effort and it
downloaded `cosign.pub` from the same bucket as the binary, so anyone able to
write that bucket could serve a binary, a signature and a matching key together.
Now:

- `internal/update/cosign.pub` (`go:embed`) holds the signing public key and the
  self-updater verifies every release against it, in-process, with no `cosign`
  binary needed and no key download. A missing `.sig`, a build without a usable
  key or a bad signature makes the update fail.
- `install.sh` pins the same key (`write_pinned_pubkey`).
- `scripts/check-pinned-key.sh` keeps the copies in step. `release.yml` runs it
  with the key exported from KMS (`dist/cosign.pub`) before anything is signed or
  published, so **a release whose signing key is not the pinned one is refused**;
  CI runs it without an argument (agent key == installer key).

**Key rotation.** Add the new public key as an additional PEM block to
`internal/update/cosign.pub` and to `install.sh` (the check script accepts a
pinned set that contains the exported key), release that version signed with the
OLD key, wait until the fleet runs it, and only then switch `KMS_KEY_URI` to the
new key version. Remove the old block in a later release. Rotating without that
intermediate release leaves every deployed agent unable to verify updates.

**Downgrade protection.** The updater refuses a lower version than the running
one (`SENCAI_AGENT_ALLOW_DOWNGRADE=true` on the host, or `sencai-agent update
--allow-downgrade`, for a deliberate rollback).

**Commands are a separate trust chain.** What the gateway pushes over the WebSocket
(commands, capability leases, the update order) is not trusted on the strength of the gateway:
privileged messages are accepted only in a `signed_command` envelope verified against the
fleet keys compiled into the agent (`CLAUDE.md`, "Signed commands"), and the release key above
is never a fleet key. What is not covered yet: no command can be signed for a v0.3.0 host until
the production command key is in place (section 6), and a host in `auto` mode accepts unsigned
privileged frames until it has seen its first signed envelope or until the 30-day sunset
stamped into the build.

---

## 6. Fleet keys embedded in v0.3.0

`internal/fleetsig/fleet-roots.pub` (two trust roots) and `command-keys.pub` (one bootstrap
command key) hold ECDSA P-256 keys generated on 2026-11-04. A `kid` is the SHA-256 of the
key's SubjectPublicKeyInfo DER; `sencai-agent signing status` prints the first 16 hex
characters of the trusted command key's `kid`.

| Role | `kid` (SHA-256 of the SPKI DER) |
|---|---|
| root A | `708b148e1c8f2390e30b3062cd140b1667f1824d053310a8fde5c55303f23335` |
| root B | `86c8ced7fb9887c5bfbcb9a6c2668971b80038d8a2618ded246d142c4c6562ca` |
| bootstrap command key | `24cedbe0ef93f2a1d222e71951d4ed023ffc175cbde367ece0da4fe3d3503835` |

Recompute them from a checkout with
`openssl pkey -pubin -in <one key block> -outform DER | sha256sum`.

- The roots were generated on the maintainer's machine on 2026-11-04. Their private halves
  must be moved to separate offline media, and every other copy wiped, before the first
  customer host is enrolled; this document does not claim that has happened.
- The bootstrap command key has no private half (destroyed at generation). It only satisfies
  the release guard and the self-test; **a host running v0.3.0 in `required` mode (the default
  of `enroll` for a production-keyed build) can report but cannot be commanded** until the
  production command key arrives, either in a later release that compiles it into
  `command-keys.pub` or through a `trust_update` signed by both roots.
