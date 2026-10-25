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

CI minutes are a shared, exhausted resource until 2026-09-02, and every commit
here carries `[skip ci]`. The release workflow has **no push trigger** — it runs
only for a tag, on purpose.

```bash
# 1. Land the release notes in CHANGELOG.md under a real version heading.
# 2. Tag and push. This is the only thing that starts a release.
git tag -a v0.1.0 -m "sencai-agent v0.1.0"
git push origin v0.1.0
```

A prerelease tag (`v0.2.0-rc1`) is published to its own versioned path and marked
as a prerelease on GitHub, but is **not** promoted to `/latest/` — otherwise every
new customer install would pick up a release candidate.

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

**What is still not covered** — the commands and capabilities the gateway pushes
over the WS channel are not signed by a long-lived key, so a compromised gateway
or backend can still direct what an enrolled agent does (including offering it a
signed, higher version). Tracked in `zranitelnosti.md` section 5.3.
