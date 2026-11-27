# fleet-trust

Operator tool for the **trust update** of the sencai-agent fleet. It builds, signs, verifies and
shows `trust-update.json`: the one frame, signed by the two offline trust roots, with which the
command keys the agents obey are added or revoked **without a new agent release** (for example
the production Vault Transit key, or a lost key being retired).

It is a separate binary on purpose. It is not part of the agent image, not built by `.gitlab/ci/release.yml`
and not part of sencai-backend. It runs on the machines that hold the root keys and on the
machine of whoever prepares the update. It contains no key, generates no key and prints no key.

The verification is the agent's own code: `verify` hands the bytes to `internal/fleetsig`, the
package the agent itself runs, so "the tool says accepted" and "the agent accepts" cannot drift
apart (the tool is built from the same commit as the agent it checks).

```
go build -o fleet-trust ./cmd/fleet-trust                      # on a machine with Go
./scripts/go-docker.sh build -o /tmp/fleet-trust ./cmd/fleet-trust   # on this repo's dev machines
```

Without `--roots`, `build`, `sign`, `verify` and `show` use the roots compiled into **this build**
of the agent (`internal/fleetsig/fleet-roots.pub`). Build the tool from the commit of the release
the fleet runs, or pass `--roots` with the PEM file of the roots the agents really hold.

## What a trust update is (and what it is not)

- A `signed_command` frame whose payload has `kind: trust_update`, an `epoch`, a list of key ids
  to **revoke** and a list of keys to **add** (`add_keys`).
- Signed by **two different roots** (the first one is the *primary* signature, the others are
  *cosignatures*). Exceptions that need only one root: an update that only revokes keys (but not one that would leave
  the agent with NO general command key: revoking the last one takes two roots, SEC-93), and one that only
  adds command keys limited to `quarantine`/`quarantine_release` and valid for at most one hour.
- **The epoch only goes up.** An agent refuses an epoch not greater than the one it applied
  (`stale_epoch`), and the same epoch with different content too. Repeating the very same update is
  harmless.
- **`add_keys` is the complete list of added keys after this update.** It *replaces* what earlier updates
  added; only revocations accumulate. This is the one trap of the format: an epoch 2 that does not
  repeat the production command key of epoch 1 removes that key from every agent. `build` therefore
  refuses epoch 2 and above unless you say `--carry-keys-from <previous update>` (keep them) or
  `--replace-added-keys` (drop them on purpose).
- A revoked key stays revoked; it cannot be added again. Keys compiled into the agent can be revoked but
  not removed or added.
- It never creates or lifts the signing latch of an agent.

## Commands

### `build` - write the payload (public information only)

```
fleet-trust build --primary-root root-a.pub --epoch 1 --out trust-update.json \
    --why "add the production command key" \
    --add-command-key fleet-command.pub
```

| Option | Meaning |
|---|---|
| `--primary-root FILE` | PEM public key of the root that makes the **primary** signature. It is named here because its kid is part of the signed bytes. Must be one of the trusted roots. |
| `--epoch N` | Greater than the epoch of the last applied update. |
| `--out FILE` | Written exclusively; `--force` replaces. |
| `--add-command-key FILE` | Add a command key without limits (the production key). Repeatable. |
| `--add-key 'file=PATH[,role=command\|root][,scope=KIND+KIND][,nbf=T][,naf=T]'` | Add a key with attributes. `T` is unix seconds or RFC 3339. A time-limited command key needs a `scope`; a root has neither scope nor end. Repeatable. |
| `--revoke KID`, `--revoke-file FILE` | Revoke a key (64 hex). The file has one kid per line, `#` comments. |
| `--carry-keys-from FILE` | Keep the added keys of an earlier update (see above). The epoch must exceed that update's. |
| `--replace-added-keys` | Drop the keys added by earlier updates, on purpose. |
| `--why TEXT` | At most 256 characters, signed with the update. |
| `--iat T` | Issue time, default now. |
| `--roots FILE` | The trusted roots (PEM, one or more `PUBLIC KEY` blocks); default: compiled in. |
| `--allow-unknown-root` | Allow a primary root that is not among the trusted roots. |
| `--i-understand-single-root` | Allow an update after which **fewer than two** trusted roots remain (for instance revoking a lost root without adding a replacement). The agent then accepts the next change of trust, a new command key or a new root, with **one** signature, so the holder of the last root alone controls the fleet. Without the flag `build` refuses; with it, it prints a warning. Prefer adding a replacement root (`--add-key file=PATH,role=root`) in the same update. Revoking every root stays refused. |

`build` prints every kid it revokes or adds and the **SHA-256 of the payload**. Before writing, it
runs the body through the agent's verifier with two throwaway roots, so content the agent would refuse
(a wrong shape, a root with a scope, more than 16 added keys, ...) is never written. It also refuses a
key already compiled into the agent, an update that would leave no root, a key given twice and a file path
that is really pasted key text.

### `sign` - one root per run

```
fleet-trust sign --in trust-update.json --key root-a.key --expect-sha256 <hash from build>
```

Signs with **one** root. Run it once per root, each on the machine that holds that root; the file is carried
between them (a USB stick). It prints what it is about to sign (epoch, why, every kid revoked/added, the payload hash) first;
read it before the signature is made.

**Every signature needs a confirmation, the primary one too.** Either `--expect-sha256 HASH` (the hash the author of the
update printed, told to you over another channel than the file), or, when standard input is a terminal and the flag is
missing, typing the first 12 characters of the payload sha256 when asked. With neither, `sign` refuses and writes nothing:
a script, `</dev/null`, or `--key -` (standard input carries the key, so there is no one to ask) is a refusal, not a silent
signature. A forged update that nobody compared would otherwise get a root's signature as easily as the real one.

- `--key FILE` is the PEM private key (`EC PRIVATE KEY` as `openssl ecparam -genkey` writes it, or an unencrypted PKCS#8).
  `--key -` reads it from standard input, which is the way to use an encrypted key without leaving it unencrypted on disk:
  `openssl ec -in root-a.key.enc | fleet-trust sign --in trust-update.json --key -`.
  The key is **never** taken from an environment variable or from the command line; a value that looks like pasted
  key text is rejected and not echoed.
- The key must be one of the trusted roots (`--roots`, default compiled in); a second signature by the same key is refused.
- `--expect-sha256 HASH` (all 64 hex characters, any case) refuses to sign unless the payload has that hash. Each signer uses it
  with the hash that the author of the update told them over another channel.
- Without `--out` the input file is replaced (atomically); with `--out` it stays and the result goes to the new file.
- The file is a *partial document* until the primary root has signed; from then on it is the **finished frame**
  (`type: signed_command`, `kid`, `payload`, `sig`, `cosigs`). Order does not matter: the cosigner may sign first.

### `verify` - would an agent accept it?

```
fleet-trust verify --in trust-update.json
fleet-trust verify --in trust-update.json --after previous-update.json     # an agent that applied the previous one
fleet-trust verify --in trust-update.json --current-epoch 4                # an agent already at epoch 4
```

Exit 0 and `ACCEPTED`, or exit 1 and `REFUSED` with the agent's reason code (`insufficient_signatures`, `bad_signature`,
`unknown_kid`, `stale_epoch`, `would_orphan_roots`, ...) and a sentence on what it means. `--after FILE` (repeatable) applies
earlier frames first (each must be accepted by itself), `--current-epoch N` pretends the agent holds epoch N, `--at T` moves
the clock (key validity), `--roots` names the roots the agent trusts.

### `show` - what does the file say?

Prints epoch, time, `why`, every revoked and added key with role, validity and scope, the payload hash and the state of every
signature (`valid`, `INVALID signature`, or `not a trusted root: cannot be checked`). It judges signatures only; whether an agent
accepts the update is `verify`.

## Files

| File | Content |
|---|---|
| `trust-update.json` after `build` | `{"format":"sencai-fleet-trust-partial/1","primary_kid":...,"payload":<base64url>,"signatures":[...]}` |
| `trust-update.json` after the primary root signed | `{"type":"signed_command","v":1,"kid":<primary>,"payload":<base64url>,"sig":<base64url>,"cosigs":[{"kid","sig"}]}` - exactly what the backend loads and an agent receives |

The signature is ECDSA P-256 over `SHA-256("sencai.fleet.trust.v1\0" || payload)`, ASN.1 DER, base64url without padding.
The `kid` of a key is the SHA-256 of its SubjectPublicKeyInfo DER, in lowercase hex
(`openssl pkey -pubin -in key.pub -outform DER | sha256sum`).

## Exit codes

`0` done, `1` refused or failed (a bad key, a refused frame), `2` usage error.

## How an update reaches the agents, and the operator procedure

See `RELEASE.md`, section 7 of this repository, and `kubernetes/PROD-FLEET-SIGNING.md` in `orchestration`.

## Publishing

Agents pull the finished frame once an hour from `trust/trust-update.json` under the release mirror
(`https://sencai-agent-downloads.hel1.your-objectstorage.com/trust/trust-update.json`), independently of the gateway, and
also still receive it from the gateway when it is delivered. Publishing is therefore an upload of the finished,
verified file, with the credentials of the release bucket:

```
fleet-trust verify --in trust-update.json                  # must say accepted
aws s3 cp trust-update.json s3://sencai-agent-downloads/trust/trust-update.json \
    --endpoint-url https://hel1.your-objectstorage.com --content-type application/json --cache-control no-cache
```

A file that is not a trust update, is not signed by two roots, or has an epoch that is not above the one an agent applied
is refused by the agent (and logged there); publishing the same file again is harmless. To withdraw nothing is needed:
a bad update is replaced by a higher epoch, not deleted. A missing file (404) is the normal state before the first update.
