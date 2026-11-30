# Releasing sencai-agent

The host-fleet agent (`sencai-agent`) runs as root on customer machines. Every
released artifact is therefore signed with the GCP KMS key `agent-signing`, and
the release pipeline **fails rather than publishing anything unsigned**. There is
no unsigned fallback path and none should be added.

> The Kubernetes agent (`cmd/k8sagent`) is a different binary with a different
> image and is deployed by the `k8s-agent` Helm chart. It is not released here.

---

## 1. CI variables and one-time setup (internal)

> The release runs in the project's CI (`.gitlab-ci.yml`, `.gitlab/ci/release.yml`; tests, dev/prod images, manual `package-dev` and
> `promote-latest` jobs). The runner is a docker executor without privileged services: no dind, images are built through the
> host Docker socket, jobs run as root. The source is mirrored to https://github.com/sencai-space/sencai-agent.

### CI/CD variables (Settings, CI/CD, Variables)

Nothing in this repository can produce a release until these exist. All four are **Masked** (the two non-secret ones may be plain)
and **Protected** (available only on protected refs; `release-build` also refuses to run on an unprotected ref).
Protect the `v*` tags (create allowed for Maintainers) and the `main` branch. The two `HETZNER_S3_*` variables are
additionally scoped to the environment `release-mirror` (section 1b): only `release-publish` and `promote-latest` see them.

| Variable | Purpose |
|---|---|
| `GCP_WORKLOAD_IDENTITY_PROVIDER` | full Workload Identity Federation provider resource name `projects/<NUMBER>/locations/global/workloadIdentityPools/<POOL>/providers/<PROVIDER>` (no leading `//iam.googleapis.com/`) |
| `GCP_SERVICE_ACCOUNT_EMAIL` | service account the release impersonates; it may sign with the `agent-signing` KMS key and nothing else |
| `HETZNER_S3_ACCESS_KEY` | access key of the object storage project that holds the `sencai-agent-downloads` bucket (write) |
| `HETZNER_S3_SECRET_KEY` | its secret |

Optional: `FLEET_ALLOW_TEST_KEYS=true` (see "Fleet keys" in section 2; leave unset), `K8S_IMAGE_RELEASE_ENABLED=false`
(disables the in-cluster agent image in a release; by default it is built, pushed and signed).

### 1b. The write key of the download mirror (VULN-71, steps for the owner)

The install command in the platform checks `install.sh` against a SHA-256 that comes from the signed `checksums.txt`
(second channel), so a replaced script is caught on the customer's host. The write key of the bucket is the other half:
whoever holds it can overwrite the binaries and the script (the signatures would then not verify, but a customer who skips
verification would be hit). It therefore must be reachable only by the job that publishes. The pipeline is prepared for this
(`release-publish` and `promote-latest` declare `environment: release-mirror`; `release-build` no longer needs or sees the
keys). The settings below live in GitLab and Hetzner, so they are done by the owner, nothing in this repository does them:

1. **Protected tags.** Settings, Repository, Protected tags: pattern `v*`, allowed to create: Maintainers (or only the owner).
   Settings, Repository, Protected branches: `main` protected (already the case). Without a protected tag a release does not start
   (`release-build` refuses), and a variable that is Protected is not exposed on an unprotected ref.
2. **Environment scope of the two keys.** Settings, CI/CD, Variables: edit `HETZNER_S3_ACCESS_KEY` and `HETZNER_S3_SECRET_KEY`:
   *Protect variable* on, *Mask variable* on (secret), **Environment scope `release-mirror`** (not `*`). An unscoped variable is
   delivered to every job of the pipeline, including `release-build`, which runs repository code; a scoped one only to jobs whose
   `environment:name` matches. Keep `GCP_*` as they are (they are needed by build, sign and images).
3. **Environment `release-mirror`.** Operate, Environments: it appears after the first job that declares it (or create it by hand).
   Optionally under Settings, CI/CD, Protected environments: allow deployment only for Maintainers/the owner, which adds an approval
   step before the key is released to the job.
4. **Rotate the key.** The old value has been readable by every job on a protected ref. In the Hetzner console (the project that
   holds the `sencai-agent-downloads` bucket) create a new Object Storage access key, put it into the two variables, then delete
   the old key. Check whether that Hetzner project also holds other buckets (backups, audit archive): a Hetzner key is
   project-wide, so a downloads key that can also write the backup buckets is a wider key than this procedure assumes. If the
   project is shared, move `sencai-agent-downloads` to its own project and key.
5. **Check it works without releasing.** Do not cut a release for this. Play the manual job `promote-latest` on `main` with a
   `PROMOTE_VERSION` that does not exist (for example `v0.0.0`): it must start, receive the variables (`HETZNER_S3_ACCESS_KEY is
   not set` would mean a scope mistake) and then fail on the missing GitLab Release, which touches nothing. A pipeline on a feature
   branch must show the variables as empty in a job with `environment: release-mirror` (they are Protected).

What stays open after this: a Maintainer can still create a `v*` tag and thereby run a release, and the pipeline is code from the
tagged commit. That is why the tag creation is limited in step 1 and why the clients (installer, updater, customers) verify the
signatures with the pinned key instead of trusting the bucket.

### One-time setup of the signing trust

The job receives an OIDC token from the CI system (`id_tokens`, audience `sencai-agent-release`); Workload Identity Federation
exchanges it for the service account, and only for this project on a protected ref. The service account needs no bucket
access: the mirror is object storage, GCP is used only for the KMS key.

The exact commands (pool, provider, service account, IAM bindings) are a map of internal infrastructure, not customer-facing
content, so they live in Sencai's internal operations documentation, not in this repository. The audience is a fixed string that
appears in `.gitlab/ci/release.yml` (`id_tokens.GCP_ID_TOKEN.aud`) and in the provider's allowed audiences; the two must match.

What matters as a contributor: without these variables `release-build` refuses to start (see "Where the pipeline
refuses to continue" below) — there is no path that falls back to publishing something unsigned.

---

## 2. Cutting a release

The release pipeline (`.gitlab/ci/release.yml`) has **no push-to-branch or merge-request trigger**. It starts for a
`vX.Y.Z[-pre]` tag pipeline, or for a manual pipeline with the variable `VERSION` (including the leading `v`).

**The skip-CI trap: run the pipeline manually on the tag.** Every commit in this repository carries the
skip-CI directive (the `commit-msg` hook appends it) and GitLab does not create a pipeline for a push whose commit
message carries it (the whole message counts, and a tag push on such a commit too). A tag push therefore usually
starts nothing. A manually created pipeline is not subject to the directive:

```bash
# 1. Land the release notes in CHANGELOG.md under a real version heading and push main.
# 2. Tag that commit and push the tag. This usually starts nothing; it gives the pipeline a ref.
git tag -a v0.3.0 -m "sencai-agent v0.3.0"
git push origin v0.3.0
# 3. Create the pipeline ON THE TAG with VERSION (UI: CI/CD, Pipelines, Run pipeline, ref v0.3.0, variable VERSION=v0.3.0)
#    or through the CI server's pipeline API (POST /projects/<id>/pipeline?ref=v0.3.0 with the variable VERSION=v0.3.0;
#    use a token with the api scope, read from a file, never typed into a shell history)
```

`ref` decides which commit is built, `VERSION` decides what the artifacts and the GitLab Release are called. For a stable
version the pipeline requires both to name the same tag and refuses a manual pipeline on a branch. A prerelease may be
run from any **protected** ref. If a tag push *did* start a pipeline (the tagged commit carries no directive), let it
finish and do not create a second one.

**Never publish one version twice.** Every run stamps the build time plus 30 days into the
binary (the `auto` signing sunset, see `CLAUDE.md`, "Signed commands"), so a second run of the
same version produces different binaries with different SHA-256 and overwrites the first one's
files in the bucket and in `/latest/` (the second `POST /releases` fails because the GitLab Release exists, but only after the
packages were uploaded). A failed run that got as far as the upload needs the versioned path inspected (and cleaned) before the next attempt.

**If a step after the signing fails (upload to the mirror, promote to `/latest/`).** Do not
run the release again: the new run would rebuild different binaries and overwrite a
version that is already signed and partly published. First measure what is already out: the
GitLab Release files (generic package registry of the project) against `https://sencai-agent-downloads.hel1.your-objectstorage.com/<version>/<file>`
(sha256 of each file). If the versioned path is complete and identical, only `/latest/` is
missing, and the manual job `promote-latest` repairs exactly that without building or signing anything.
Create a pipeline on `main`, play `promote-latest` and give it the variable `PROMOTE_VERSION=v0.3.6`
(not `VERSION`: that one starts a release):

Run the pipeline on `main` (UI: CI/CD, Pipelines, Run pipeline), then play the job `promote-latest` and set `PROMOTE_VERSION`.

It refuses a prerelease, requires every GitLab Release file on the mirror with an identical
sha256 and `checksums.txt` to match, uploads those verified files to `latest/` with
`Cache-Control: no-cache`, then downloads `latest/` over HTTPS and compares again. It deletes
nothing. If the versioned path is incomplete or differs, stop and ask the owner: that case needs the
bucket cleaned by hand before any new attempt. (First used for v0.3.6, 2026-11-17: the upload
step failed on a transient throughput error on the last `.sig`. The release retries the
upload steps up to three times with the same files.)

A prerelease tag (`v0.3.0-rc1`) is published to its own versioned path and marked as a
prerelease in the Release description, but is **not** promoted to `/latest/` — otherwise every new customer
install would pick up a release candidate. (GitLab has no prerelease flag for a Release.) `install.sh` can still install it explicitly, with
`BINARY_URL` and `CHECKSUMS_URL` pointing at the versioned path (`SIG_URL` defaults to
`BINARY_URL.sig`).

**Fleet keys and the `FLEET_ALLOW_TEST_KEYS` variable.** The first gate of the pipeline runs
`scripts/check-fleet-keys.sh --release`, which refuses a build whose key files contain the
published TEST keys. The script reads the CI/CD **variable** `FLEET_ALLOW_TEST_KEYS`
(Settings, CI/CD, Variables; unset by default);
only the value `true` lets a *pre-production* tag carry the test keys. The key files carry
production keys since v0.3.0, so leave the variable unset.

**The agent release stays on GCP (KMS key only).** The signing key (`agent-signing` in KMS) is in Google Cloud,
the agent pins the key and hardcodes the download base URL (`update.DownloadBaseURL`, `install.sh`), and the key is not exportable.
Moving the Sencai platform to Hetzner does not move them: the GCP project and its billing have
to stay alive for as long as agents run in the field.

**Protocol level.** v0.3.0 reports command protocol level 2 (the signed `scan` kind). The patch
kinds of the fix program (VM-A02) need level 3 and therefore a further agent release.

### Pipeline stages of a release

`release-build` (gates, vet and tests, build, `.deb`/`.rpm`, SBOM, `checksums.txt`) -> `release-sign` (KMS signature of every
artifact, verification with the customer's command, completeness check) -> `release-images` (host-agent image and Kubernetes-agent
image, pushed and signed by digest) -> `release-publish` (GitLab Release with package files, upload to the Hetzner mirror, `/latest/` for
stable versions, `release-summary.md`). All four share one `resource_group`; the artifacts of `release-sign` are kept 30 days.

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
| `install.sh` | mirrored for the install command (download, SHA-256 check against the platform-issued value, run); its hash is a line of the signed `checksums.txt` |
| `onprem-preflight.sh` | read-only pre-install check for on-premise hosts, checksummed and signed like `install.sh` (from the first release after VM-D03) |

Published to the GitLab Release (files in the project's generic package registry), to the
Hetzner mirror `sencai-agent-downloads/<version>/` and (stable only) to `sencai-agent-downloads/latest/`.
The container image `sencai-agent:<version>` is pushed to the project's private container registry and signed by digest.

### Where the pipeline refuses to continue

1. **Missing CI variables or an unprotected ref** — the two GCP variables are checked before anything is built; the two mirror keys (`HETZNER_S3_*`) are visible only to `release-publish` and checked as its first step, before a GitLab Release is created (section 1b).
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
8. **A stable version that is not built from its own tag**, and a ref that is not protected.

---

## 3. Verifying a download (customer-facing)

```bash
VERSION=v0.1.0
BASE=https://sencai-agent-downloads.hel1.your-objectstorage.com/${VERSION}

curl -fsSLO ${BASE}/sencai-agent-linux-amd64
curl -fsSLO ${BASE}/sencai-agent-linux-amd64.sig
curl -fsSLO ${BASE}/cosign.pub
curl -fsSLO ${BASE}/checksums.txt

sha256sum -c --ignore-missing checksums.txt
cosign verify-blob --key cosign.pub \
  --signature sencai-agent-linux-amd64.sig sencai-agent-linux-amd64
```

Container image (private registry; the digest is in the release summary):

```bash
cosign verify --key cosign.pub <registry>/sencai-agent@sha256:<digest>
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

### The in-cluster Kubernetes agent image (VULN-13)

Every release also builds, pushes and signs `<registry>/sencai-agent/sencai-k8s-agent:<version>` (`Dockerfile.k8sagent`, `cmd/k8sagent`), with the same KMS key and the same `cosign.pub` as
the host agent (set the CI variable `K8S_IMAGE_RELEASE_ENABLED=false` to skip it; on GitHub it was off until the GHCR package was linked to the repository, which has no equivalent here). It is the image a pod with a ClusterRole runs, so a customer pins a **version and its digest**, never a moving tag: `dev-latest`, `prod-latest` and `prod-<sha>` (`.gitlab-ci.yml`)
are development builds and nothing signs them. The Helm chart (`k8s-agent` repository) has no default `image.tag` any more and refuses to render without one. The registry of a private project needs credentials (a deploy token with `read_registry`, or `docker login`; cosign reads the same Docker credentials).

```bash
# the key is the one of section 3 (cosign.pub of the release; the agent pins the same one)
cosign verify --key cosign.pub <registry>/sencai-agent/sencai-k8s-agent:v0.3.9
# pin by content: take the digest of the verified tag, give BOTH to the chart
docker buildx imagetools inspect <registry>/sencai-agent/sencai-k8s-agent:v0.3.9 | sed -n 's/^Digest: *//p'
helm install sencai-agent <chart> --set image.tag=v0.3.9 --set image.digest=sha256:<digest> ...
```

A version tag is published once and never moved (same rule as section 2). The chart itself is published by the `k8s-agent` repository (its own release pipeline); it is NOT signed with the KMS
key, because the trust in GCP that lets a pipeline use that key is bound to this project (the WIF attribute condition of section 1). The chart contains no binary; what it starts is the image above, verified by digest.

## 4. After the release — fleet rollout is a separate, manual act

Publishing a release does **not** offer it to any running agent. To start a
staged rollout, a platform admin signs in and creates an `agent-update-policy`
(`POST /api/v1/agent-update-policies`) with the version, the binary URL and the
SHA-256 that the release prints in its job log and in `release-summary.md` (artifact of `release-publish`).

The body uses the backend's camelCase field names (`version`, `binaryUrl`, `binarySha256`,
`cosignSignature` = the text of `sencai-agent-linux-amd64.sig`, `sbomUrl`, `status`, `currentRing`);
snake_case names are silently ignored and leave the URL and hash empty. A policy carries one binary
(linux/amd64). `POST /agent-update-policies/{id}/verify-signature` checks the stored signature with the
backend's release key.

**Rollout waves (owner decision 2026-11-17): 10 % / 50 % / 100 % with 24 hours between them.** A new
policy starts in `ring1` (default `stagedRollout` `{"ring1_pct":10,"ring2_pct":50,"ring3_pct":100}`);
24 hours later `POST /agent-update-policies/{id}/promote` moves it to `ring2`, another 24 hours later to
`ring3`. An agent is in a ring when `sum(character codes of its agent id) % 100` is below the ring's
percentage, so the same agents are always first. Nothing promotes automatically. What the policy does
today: `cloud-connector` answers `GET /v1/fleet/agents/{id}/rollout-decision` from it (service secret,
in cluster); no component calls that route yet, and the update an operator actually sends is the signed
`force_update` bulk action (`POST /sencai-agents/bulk-actions`), which needs the release resolver and the
operator's confirmation of the checksums file. Check both before telling anyone that a policy "rolls out".

This is deliberately manual. The endpoint is `accessAuthenticated` and
platform-admin gated, so CI has no credential for it and should not have one —
pushing a new root-privileged binary to every customer host deserves a human.

> Historical note: the release used to end by POSTing this policy to Strapi with
> a Strapi API token. That step was dead twice over — Strapi was deleted on
> 2026-07-30, and even before that the token authenticated as a service user with
> no realm roles, so the controller's admin gate rejected it every time. It has
> been removed rather than reimplemented.

---

## 4b. A release that carries the interactive terminal (OPS-125, `command_proto` 5)

The first release built from a tree with `internal/shell` reports `command_proto` 5 and knows the capability `shell`. What that changes for the person cutting it:

- Nothing turns on by itself. The terminal needs the capability `shell` (granted by an org admin in the platform), a signed command per session, and the host's own `/etc/sencai-agent/shell.yaml`; `install.sh --enable-shell` writes only a skeleton without people. A host that is simply updated has no `shell.yaml`, so the terminal stays refused (`shell_disabled`).
- The backend sends `shell_open` only to an agent that reports 5. Roll the release out before the platform offers the terminal (the order of the OPS-125 phases is in the task).
- Before tagging, run `scripts/integration-shell-debian13.sh` (Docker, a throwaway Debian 13 container with systemd as PID 1). It is the proof that the shell is outside the agent unit's sandbox and that ending a session kills what the person left behind; unit tests cannot show either.
- `check-fleet-keys.sh` and the golden vectors are unchanged: the shell kinds reuse the command keys, there is no new key.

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
- `scripts/check-pinned-key.sh` keeps the copies in step. `release-sign` runs it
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
  `command-keys.pub` or through a `trust_update` signed by both roots (the operator tool is
  `cmd/fleet-trust`, procedure in section 7).

---

## 7. Changing the command keys without a release: `fleet-trust`

A new command key (for example the production Vault Transit key) can reach the fleet in two ways:
a new agent release that compiles its public half into `internal/fleetsig/command-keys.pub` (section
2; the only way that needs no extra tooling), or a **trust update**: a frame signed by **both**
trust roots that adds the key to every agent that trusts those roots. The tool for the second way is
`cmd/fleet-trust` (see its `README.md` for every option). It is a separate binary: not in the agent
image, not built by `.gitlab/ci/release.yml`, not in sencai-backend.

### What you need

- Both root private keys, each on its own offline machine (kids in section 6). **As of 2026-11-04 the
  roots were still on the maintainer's machine; moving them to separate offline media is a human step
  that nothing here has checked.** Do not run this procedure with both roots on one machine unless you
  accept that machine as a single point of compromise.
- `fleet-trust` built from the commit of the agent release the fleet runs (its default roots are the
  ones compiled into that commit): `./scripts/go-docker.sh build -o /tmp/fleet-trust ./cmd/fleet-trust`,
  copied to both signing machines; compare `sha256sum fleet-trust` on them.
- The public key of the new command key as PEM, and its kid from its owner. For the Vault key:
  `vault read -format=json sencai-fleet-signing/keys/fleet-command`, field `keys.<version>.public_key`
  into `fleet-command.pub`; the kid is what `internal/fleetsign/vault-fleet-signing-setup.sh kids`
  prints.
- The epoch of the last applied update (the first update is epoch 1) and, from epoch 2 on, the file of
  the previous update. Keep every trust update you ever made.

### Steps

1. **Build** (any machine; only public data), epoch 1 shown:
   ```bash
   fleet-trust build --primary-root root-a.pub --epoch 1 --out trust-update.json \
       --why "add the production command key" --add-command-key fleet-command.pub
   ```
   Check that the printed `add` kid is the kid of the key's owner, and note the printed payload sha256.
   For a later update use `--epoch N --carry-keys-from <previous trust-update.json>`; without it `build`
   refuses, because an update replaces the keys added by earlier ones. To retire a key add `--revoke <kid>`
   (a revocation-only update needs one root, unless it would leave the agent with no general command key: then two roots sign, SEC-93; keep both signatures for the record in any case). If the update would leave
   fewer than two roots (retiring a lost root without a replacement), `build` refuses unless you add a replacement
   root (`--add-key file=NEW-ROOT.pub,role=root`) or say `--i-understand-single-root`: with one root left the agent
   takes the next change of trust, even a new command key, on ONE signature.
2. **Root A's machine**: `fleet-trust sign --in trust-update.json --key root-a.key --expect-sha256 <hash from step 1>`.
   **Read what it prints before it signs** (epoch, why, every revoked and added kid) and compare every kid with the
   ones their owners gave you; the check of the hash only proves the file is the one whose hash you were told.
   Carry the file to root B's machine.
3. **Root B's machine**: the same command with `--key root-b.key` and the hash told over a different channel than the
   file. The file is now the finished frame.

   Every signature, the primary one too, needs this confirmation: `--expect-sha256 <hash>`, or, at a terminal and
   without the flag, typing the first 12 characters of the payload sha256 when asked. With neither (a script,
   `</dev/null`, or `--key -`, which uses standard input for the key) `sign` refuses and writes nothing. Without this a
   forged `trust-update.json` would get a root's signature as easily as the real one. The hash is only as good as the
   channel it came over: do not take it from the same USB stick as the file.
4. **Verify** with the agent's own code: `fleet-trust verify --in trust-update.json` must print `ACCEPTED`. For
   epoch 2 and up also `--after <previous trust-update.json>`. `fleet-trust show --in trust-update.json` must
   show both signatures `valid`.
5. **Deliver** (below), and keep the finished file with the previous ones.

### How the frame reaches the agents (what exists in the code, and what does not)

What exists, read from the code (sencai-backend `internal/fleetsign`, `internal/fleetstate`; agent-gateway
`internal/server/signing.go`; this repository `internal/ws/fleet.go`):

- The backend reads the optional file **`trust-update.json`** from the directory of the ConfigMap `fleet-trust`
  (mounted at `/etc/fleet-trust`) every five minutes, verifies it against `roots.pem` and remembers its epoch and
  the keys it adds and revokes. It hands the verbatim frame to the gateway in the signed state of each agent that
  signs in the signed mode; the gateway sends it first (before the capability lease), and sends it again when the
  agent reports another trust epoch. The agent verifies it with `internal/fleetsig` and reports the first 16 hex
  characters of every command key it trusts. A frame produced by this tool was loaded by the backend's
  `LoadTrust` in a test run (epoch, added key and etag read correctly).
- The backend signs with a key added this way only when at least 99 % of the recently reporting agents report that
  they trust it. Until then it reports `kid_not_allowed` and signs nothing.

What does not exist or has not been done:

- **No tool or job puts the file into the ConfigMap.** It is a manual `kubectl`/manifest change of `fleet-trust`
  (key `trust-update.json`). The orchestration gate (rule R10 of `scripts/ci/check-findings-flags.sh`) today
  insists that the ConfigMap holds exactly `roots.pem` and `embedded-kids`; adding the key needs that rule
  changed in the same commit.
- **`embedded-kids` must name at least one release or the backend loads nothing at all**, including
  `trust-update.json` (`no_trust`, "names no release"). Production ships it without a release line on purpose, so
  on production a trust update cannot be delivered until a line exists (the bootstrap release `v0.3.0` with the
  bootstrap kid from section 6 would be the line that matches what the deployed agents embed).
- **There is no second, hourly channel** independent of the gateway (listed as deferred in the design), and no
  alert for an agent that has not applied an update. Nobody has delivered a trust update to a live agent: this
  was verified with the agent's verifier and the backend's loader, not end to end.
- An agent that is offline is sent the frame when it connects. An agent that loses its state file starts from the
  compiled-in keys again and reports epoch 0, which makes the backend ask the gateway to resend (read from the code,
  not exercised); `signing reset` keeps the trust state.

---

## Minimum agent version for enrollment

**Enrollment requires sencai-agent >= v0.3.7** (SEC-17). From v0.3.7 `sencai-agent enroll` makes its own private key and sends a certificate
signing request; the gateway signs the public key and never sees the private one. Once the gateway runs with `AGENT_ENROLL_LEGACY_KEYGEN=false`
(see `agent-gateway/README.md`), an older agent that enrolls without a request is refused with `400 CSR_REQUIRED`. `install.sh` downloads `/latest/`,
so a new install always enrolls with a request; an agent that is already enrolled keeps its certificate and is not affected. Do not move `/latest/`
back to a version older than v0.3.7 while the gateway runs with the switch off.

---

## Update safety net (from v0.3.8)

A self-update (force_update / update_available) replaces the binary and keeps the old one as `<exec>.bak`. From v0.3.8 the NEW binary proves itself: until it reaches the gateway for the first
time it is "on trial" (`update-state.json` next to `config.yaml`). A failing signing self test, three starts without a connection, or no connection within `SENCAI_AGENT_UPDATE_CONFIRM_SECONDS`
(default 300) put the `.bak` back and exit 75, so systemd starts the old binary; the restored agent then reports an ordinary `update_result` `failed`. Before releasing, remember that the first
update from a version older than v0.3.8 TO v0.3.8 is already protected (the new binary finds the `.bak` itself), while an update FROM v0.3.8 to a worse version is protected by v0.3.8's own code.
