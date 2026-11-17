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

**If a step after the signing fails (upload to the mirror, promote to `/latest/`).** Do not
dispatch `release.yml` again: the new run would rebuild different binaries and overwrite a
version that is already signed and partly published. First measure what is already out: the
GitHub Release assets against `https://sencai-agent-downloads.hel1.your-objectstorage.com/<version>/<file>`
(sha256 of each file). If the versioned path is complete and identical, only `/latest/` is
missing, and `promote-latest.yml` repairs exactly that without building or signing anything:

```bash
gh workflow run promote-latest.yml --ref main -f version=v0.3.6
gh run watch "$(gh run list --workflow promote-latest.yml --limit 1 --json databaseId --jq '.[0].databaseId')"
```

It refuses a prerelease, requires every GitHub Release file on the mirror with an identical
sha256 and `checksums.txt` to match, uploads those verified files to `latest/` with
`Cache-Control: no-cache`, then downloads `latest/` over HTTPS and compares again. It deletes
nothing. If the versioned path is incomplete or differs, stop and ask the owner: that case needs the
bucket cleaned by hand before any new attempt. (First used for v0.3.6, 2026-11-17: the upload
step failed on a transient throughput error on the last `.sig`. `release.yml` now retries the
upload steps up to three times with the same files.)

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
| `onprem-preflight.sh` | read-only pre-install check for on-premise hosts, checksummed and signed like `install.sh` (from the first release after VM-D03) |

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
BASE=https://sencai-agent-downloads.hel1.your-objectstorage.com/${VERSION}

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

### The in-cluster Kubernetes agent image (VULN-13)

Once the repository variable `K8S_IMAGE_RELEASE_ENABLED` is `true` (off until the GHCR package `sencai-k8s-agent` is connected to this repository with the Write role: owner step, see the comment in `release.yml`; the first attempt, v0.3.9-rc1, failed with `permission_denied: write_package`), every release also builds, pushes and signs `ghcr.io/sencai-space/sencai-k8s-agent:<version>` (`Dockerfile.k8sagent`, `cmd/k8sagent`), with the same KMS key and the same `cosign.pub` as
the host agent. It is the image a pod with a ClusterRole runs, so a customer pins a **version and its digest**, never a moving tag: `dev-latest`, `prod-latest` and `prod-<sha>` (`ci.yml`)
are development builds and nothing signs them. The Helm chart (`k8s-agent` repository) has no default `image.tag` any more and refuses to render without one.

```bash
# the key is the one of section 3 (cosign.pub of the release; the agent pins the same one)
cosign verify --key cosign.pub ghcr.io/sencai-space/sencai-k8s-agent:v0.3.9
# pin by content: take the digest of the verified tag, give BOTH to the chart
docker buildx imagetools inspect ghcr.io/sencai-space/sencai-k8s-agent:v0.3.9 | sed -n 's/^Digest: *//p'
helm install sencai-agent <chart> --set image.tag=v0.3.9 --set image.digest=sha256:<digest> ...
```

A version tag is published once and never moved (same rule as section 2). The chart itself is published by the `k8s-agent` repository (`release.yml` there, OCI in GHCR); it is NOT signed with the KMS
key, because the trust in GCP that lets a workflow use that key is bound to this repository (an owner step in GCP IAM). The chart contains no binary; what it starts is the image above, verified by digest.

## 4. After the release — fleet rollout is a separate, manual act

Publishing a release does **not** offer it to any running agent. To start a
staged rollout, a platform admin signs in and creates an `agent-update-policy`
(`POST /api/v1/agent-update-policies`) with the version, the binary URL and the
SHA-256 that the workflow prints in its run summary.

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
  `command-keys.pub` or through a `trust_update` signed by both roots (the operator tool is
  `cmd/fleet-trust`, procedure in section 7).

---

## 7. Changing the command keys without a release: `fleet-trust`

A new command key (for example the production Vault Transit key) can reach the fleet in two ways:
a new agent release that compiles its public half into `internal/fleetsig/command-keys.pub` (section
2; the only way that needs no extra tooling), or a **trust update**: a frame signed by **both**
trust roots that adds the key to every agent that trusts those roots. The tool for the second way is
`cmd/fleet-trust` (see its `README.md` for every option). It is a separate binary: not in the agent
image, not built by `release.yml`, not in sencai-backend.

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
   (a revocation-only update needs one root, but keep both signatures for the record). If the update would leave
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
