# Releasing sencai-agent

The host-fleet agent (`sencai-agent`) runs as root on customer machines. Every
released artifact is therefore signed with the GCP KMS key `agent-signing`, and
the release pipeline **fails rather than publishing anything unsigned**. There is
no unsigned fallback path and none should be added.

> The Kubernetes agent (`cmd/k8sagent`) is a different binary with a different
> image and is deployed by the `k8s-agent` Helm chart. It is not released here.

---

## 1. One-time setup — two commands only the project owner can run

Nothing in this repository can produce a release until two GitHub secrets exist.
They cannot be created by CI or by an engineer without GCP IAM rights on the
`sencaispace` project.

**What already exists and is _not_ created below:** the signing key itself,
`projects/sencaispace/locations/europe-west3/keyRings/sencai-release/cryptoKeys/agent-signing`
(algorithm `EC_SIGN_P256_SHA256`). The commands below only grant this repository
the ability to *use* it.

First, capture the project number — both commands need it:

```bash
gcloud config set project sencaispace

PROJECT_NUMBER=$(gcloud projects describe sencaispace --format='value(projectNumber)')
echo "$PROJECT_NUMBER"
```

### Command 1 — the Workload Identity Federation provider

**What it is for:** lets a GitHub Actions run in *this repository* exchange its
OIDC token for GCP credentials, so no long-lived service-account key has to be
stored as a GitHub secret.

```bash
# The pool that holds GitHub as an identity source.
gcloud iam workload-identity-pools create github-actions \
  --project=sencaispace \
  --location=global \
  --display-name="GitHub Actions"

# The provider that trusts GitHub's OIDC issuer.
#
# The --attribute-condition is load-bearing security, NOT boilerplate. Without
# it, ANY repository on GitHub can mint a token this provider accepts and can
# then sign binaries with the Sencai release key. It must name this repo exactly.
gcloud iam workload-identity-pools providers create-oidc sencai-agent-release \
  --project=sencaispace \
  --location=global \
  --workload-identity-pool=github-actions \
  --display-name="sencai-agent release" \
  --issuer-uri="https://token.actions.githubusercontent.com" \
  --attribute-mapping="google.subject=assertion.sub,attribute.repository=assertion.repository" \
  --attribute-condition="assertion.repository == 'sencai-space/sencai-agent'"
```

Then print the value to paste into the GitHub secret
**`GCP_WORKLOAD_IDENTITY_PROVIDER`**:

```bash
gcloud iam workload-identity-pools providers describe sencai-agent-release \
  --project=sencaispace \
  --location=global \
  --workload-identity-pool=github-actions \
  --format='value(name)'
# -> projects/<PROJECT_NUMBER>/locations/global/workloadIdentityPools/github-actions/providers/sencai-agent-release
```

### Command 2 — the signing service account and its roles

**What it is for:** the identity the workflow impersonates. It signs release
artifacts with the KMS key and writes them to the public download bucket.

```bash
gcloud iam service-accounts create agent-release-signer \
  --project=sencaispace \
  --display-name="sencai-agent release signer"

SA="agent-release-signer@sencaispace.iam.gserviceaccount.com"

# (a) Permission to sign with the agent-signing key -- the whole point.
#     Scoped to this one key, not the whole project or key ring.
gcloud kms keys add-iam-policy-binding agent-signing \
  --project=sencaispace \
  --location=europe-west3 \
  --keyring=sencai-release \
  --member="serviceAccount:${SA}" \
  --role="roles/cloudkms.signerVerifier"

# (b) Permission to publish the signed artifacts to the public mirror.
#     install.sh downloads from this bucket; the GitHub repo is private and
#     cannot serve anonymous downloads. Scoped to this one bucket.
gcloud storage buckets add-iam-policy-binding gs://sencai-agent-downloads \
  --member="serviceAccount:${SA}" \
  --role="roles/storage.objectAdmin"

# (c) Allow ONLY this GitHub repository to impersonate the account.
gcloud iam service-accounts add-iam-policy-binding "${SA}" \
  --project=sencaispace \
  --role="roles/iam.workloadIdentityUser" \
  --member="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/github-actions/attribute.repository/sencai-space/sencai-agent"
```

The value for the GitHub secret **`GCP_SERVICE_ACCOUNT_EMAIL`** is:

```
agent-release-signer@sencaispace.iam.gserviceaccount.com
```

### Store both secrets

Repository → Settings → Secrets and variables → Actions → New repository secret:

| Secret | Value |
|---|---|
| `GCP_WORKLOAD_IDENTITY_PROVIDER` | output of the `providers describe` command above |
| `GCP_SERVICE_ACCOUNT_EMAIL` | `agent-release-signer@sencaispace.iam.gserviceaccount.com` |

Or from the CLI:

```bash
gh secret set GCP_WORKLOAD_IDENTITY_PROVIDER --repo sencai-space/sencai-agent
gh secret set GCP_SERVICE_ACCOUNT_EMAIL      --repo sencai-space/sencai-agent
```

### Preconditions worth checking first (read-only)

```bash
# The signing key must exist and be EC_SIGN_P256_SHA256.
gcloud kms keys describe agent-signing \
  --project=sencaispace --location=europe-west3 --keyring=sencai-release

# The public download bucket must exist.
gcloud storage buckets describe gs://sencai-agent-downloads
```

If the bucket does not exist yet, create it and make it publicly readable —
`install.sh` fetches from it anonymously:

```bash
gcloud storage buckets create gs://sencai-agent-downloads \
  --project=sencaispace --location=europe-west3 --uniform-bucket-level-access
gcloud storage buckets add-iam-policy-binding gs://sencai-agent-downloads \
  --member=allUsers --role=roles/storage.objectViewer
```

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

## 5. Known gap — the self-updater trusts the mirror

`internal/update/updater.go` verifies the SHA-256 checksum unconditionally
(fail-closed), but its cosign check is **best-effort**: it skips silently when
cosign is not installed or when the signature/key cannot be fetched, and it
downloads `cosign.pub` from the same origin as the binary. Anyone who can serve
that bucket can serve a matching binary, signature and public key together.

Signing the release is a precondition for closing this, not a substitute. The fix
is to pin the expected public key (or its fingerprint) into the agent at build
time and make verification mandatory. `install.sh` has the same property. Tracked
separately; it is agent code, not release-pipeline code.
