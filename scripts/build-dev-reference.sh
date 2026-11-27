#!/usr/bin/env bash
#
# DEV REFERENCE BUILD of sencai-agent: a binary for TEST machines on the dev platform that has the
# dev fleet signing key (Vault Transit `fleet-command`) compiled in as one additional command key.
# Such a host verifies the dev backend's signed commands out of the box: no extra-command-keys.pub,
# no SENCAI_AGENT_ALLOW_EXTRA_KEYS=true, no `install.sh --extra-keys-dir`.
#
# It is NOT a release and can never become one:
#   - it is built with the Go tag `devtrust` (internal/fleetsig/devtrust_on.go); nothing else sets it,
#     release.yml and package.yml do not;
#   - the kid of the key is pinned with -ldflags and checked against the PEM at start-up (fail closed);
#   - the version carries the suffix -devref.<commit> (e.g. 0.3.2-devref.fc847d4), and `signing status`
#     and the start-up log say "DEV REFERENCE BUILD";
#   - it refuses every self-update (internal/update, ErrDevReferenceBuild);
#   - the generated key file internal/fleetsig/dev-command-keys.pub is git-ignored, removed again when
#     this script ends, and `scripts/check-fleet-keys.sh --release` refuses a tree that holds it.
# Do not install it on a production host, do not upload it to the download bucket, do not tag it.
#
# Usage:
#   scripts/build-dev-reference.sh --pem <dev-public-key.pem> --out <dir> [--version-base 0.3.2]
#                                  [--kid <64 hex> | --configmap <fleet-trust export> | --from-cluster]
#                                  [--dev-roots <dev-roots.pem>]
#
#   --pem          PEM PUBLIC KEY of the dev Vault key (ONE ECDSA P-256 key). Public data. The
#                  ConfigMap `fleet-trust` holds only its KID (`embedded-kids`), not the key itself.
#   --kid          the pinned kid. Default: the line labelled *devkey* in `embedded-kids` of --configmap
#                  / --from-cluster; if none is given at all, the kid of the PEM is used and printed
#                  (then nothing cross-checks the PEM against the cluster: say so in your notes).
#   --configmap    a file with `kubectl -n sencai get configmap fleet-trust -o yaml` (or the embedded-kids text)
#   --from-cluster read that ConfigMap now (KUBECONFIG=$HOME/.kube/config-sencai-dev-hetzner, VPN up). Reads a
#                  ConfigMap only, never a Secret or Vault.
#   --dev-roots    PEM with exactly TWO PUBLIC KEYs (scripts/gen-dev-fleet-roots.sh): two DEV trust roots compiled in next to the production
#                  roots, so a test host takes root-signed frames (gateway_ca, trust_update) that the two dev roots signed (VULN-61).
#                  Default: ../secrets/hetzner-dev/fleet-dev-roots/dev-roots.pem next to the repository. Public data; the private
#                  halves never enter this script. Their kids are pinned with -ldflags and checked at start (fail closed).
#   --out          output directory, OUTSIDE the repository (binaries + SHA256SUMS + BUILDINFO)
#   --version-base base version, default: the next patch after the newest `v*` tag, else 0.1.0
#
# Needs docker (builds in golang:1.27-alpine like scripts/go-docker.sh) and openssl.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"

pem="" out="" kid="" cmfile="" tmpcm="" fromcluster=false base="" devroots=""
while [ $# -gt 0 ]; do
  case "$1" in
    --pem) pem="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    --kid) kid="$2"; shift 2 ;;
    --configmap) cmfile="$2"; shift 2 ;;
    --from-cluster) fromcluster=true; shift ;;
    --version-base) base="$2"; shift 2 ;;
    --dev-roots) devroots="$2"; shift 2 ;;
    -h|--help) sed -n '2,36p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "build-dev-reference: unknown argument $1" >&2; exit 2 ;;
  esac
done
die() { echo "build-dev-reference: $*" >&2; exit 1; }
[ -n "$pem" ] && [ -f "$pem" ] || die "--pem <file> is required"
[ -n "$out" ] || die "--out <dir> is required"
case "$(cd "$(dirname "$out")" 2>/dev/null && pwd)/$(basename "$out")" in
  "$repo"|"$repo"/*) die "--out must be outside the repository ($repo)" ;;
esac
command -v openssl >/dev/null || die "openssl is required"
command -v docker >/dev/null || die "docker is required"

# --- the PEM: exactly one P-256 public key; compute its kid (SHA-256 of the SPKI DER) ----------------
nblocks="$(grep -c '^-----BEGIN PUBLIC KEY-----' "$pem" || true)"
[ "$nblocks" = "1" ] || die "$pem must hold exactly one PEM PUBLIC KEY block (found $nblocks)"
grep -q 'PRIVATE' "$pem" && die "$pem contains a private key block: refusing"
pem_kid="$(openssl pkey -pubin -in "$pem" -outform DER | sha256sum | cut -d' ' -f1)"
openssl pkey -pubin -in "$pem" -noout -text 2>/dev/null | grep -q 'prime256v1\|P-256' || die "$pem is not an ECDSA P-256 key"

trap 'rm -f "$tmpcm"' EXIT
# --- the dev roots: exactly two P-256 public keys; their kids are pinned too ------------------------------------
[ -n "$devroots" ] || devroots="$repo/../secrets/hetzner-dev/fleet-dev-roots/dev-roots.pem"
[ -f "$devroots" ] || die "no dev roots at $devroots: run scripts/gen-dev-fleet-roots.sh first (or pass --dev-roots <pem>)"
grep -q 'PRIVATE' "$devroots" && die "$devroots contains a private key block: refusing"
nroots="$(grep -c '^-----BEGIN PUBLIC KEY-----' "$devroots" || true)"
[ "$nroots" = "2" ] || die "$devroots must hold exactly two PEM PUBLIC KEY blocks (found $nroots)"
root_kids=""
rootsplit="$(mktemp -d)"
awk -v d="$rootsplit" '/^-----BEGIN PUBLIC KEY-----/{n++} n>0{print > (d "/r" n ".pem")}' "$devroots"
for rf in "$rootsplit"/r1.pem "$rootsplit"/r2.pem; do
  openssl pkey -pubin -in "$rf" -noout -text 2>/dev/null | grep -q 'prime256v1\|P-256' || die "a dev root in $devroots is not an ECDSA P-256 key"
  k="$(openssl pkey -pubin -in "$rf" -outform DER | sha256sum | cut -d' ' -f1)"
  root_kids="${root_kids:+$root_kids,}$k"
done
rm -rf "$rootsplit"
[ "$(tr ',' '\n' <<<"$root_kids" | grep -c .)" = "2" ] || die "could not derive two dev root kids from $devroots"

# --- the pinned kid: from --kid, else from the cluster ConfigMap's devkey line ---------------------
if $fromcluster; then
  export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config-sencai-dev-hetzner}"
  cmfile="$(mktemp)"; tmpcm="$cmfile"
  kubectl --server=https://10.101.0.10:6443 -n sencai get configmap fleet-trust -o yaml >"$cmfile" || die "cannot read ConfigMap fleet-trust (VPN up?)"
fi
cm_kid=""
if [ -n "$cmfile" ]; then
  cm_kid="$(grep -Eo '^[[:space:]]*[A-Za-z0-9._-]*devkey[A-Za-z0-9._-]*[[:space:]]+[0-9a-f]{64}' "$cmfile" | awk '{print $2}' | sort -u)"
  [ "$(wc -w <<<"$cm_kid")" = "1" ] || die "expected exactly one *devkey* line with a 64-hex kid in $cmfile (found: '$cm_kid')"
fi
if [ -n "$kid" ] && [ -n "$cm_kid" ] && [ "$kid" != "$cm_kid" ]; then die "--kid $kid differs from the ConfigMap devkey kid $cm_kid"; fi
pinned="${kid:-${cm_kid:-$pem_kid}}"
[[ "$pinned" =~ ^[0-9a-f]{64}$ ]] || die "the pinned kid is not 64 lower-case hex characters"
[ "$pem_kid" = "$pinned" ] || die "the PEM hashes to kid $pem_kid, but the pinned kid is $pinned: wrong key file"
if [ -n "$cm_kid" ]; then src="ConfigMap fleet-trust devkey line"; elif [ -n "$kid" ]; then src="--kid"; else src="PEM itself (NOT cross-checked against the cluster)"; fi

# --- version ----------------------------------------------------------------------------------------
sha="$(git rev-parse --short HEAD)"
dirty=""; [ -z "$(git status --porcelain --untracked-files=no)" ] || dirty=".dirty"
if [ -z "$base" ]; then
  last="$(git tag -l 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | grep -Ev -- '-' | head -1 | sed 's/^v//')"
  if [ -n "$last" ]; then IFS=. read -r a b c <<<"$last"; base="$a.$b.$((c+1))"; else base="0.1.0"; fi
fi
version="${base}-devref.${sha}${dirty}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+-[0-9A-Za-z.]+$ ]] || die "version $version has an unexpected shape"

# --- generate the (git-ignored) key file, build, always remove it again -----------------------------
keyfile=internal/fleetsig/dev-command-keys.pub
rootfile=internal/fleetsig/dev-root-keys.pub
cleanup() { rm -f "$keyfile" "$rootfile" "$tmpcm" 2>/dev/null || true; }
trap cleanup EXIT
{ echo "# GENERATED by scripts/build-dev-reference.sh -- DEV REFERENCE BUILD only. kid $pinned"; sed -n '/^-----BEGIN PUBLIC KEY-----/,/^-----END PUBLIC KEY-----/p' "$pem"; } >"$keyfile"

{ echo "# GENERATED by scripts/build-dev-reference.sh -- DEV REFERENCE BUILD only. dev root kids $root_kids"; cat "$devroots"; } >"$rootfile"

mkdir -p "$out"
out="$(cd "$out" && pwd)"
docker volume create sencai-agent-go-mod >/dev/null
docker volume create sencai-agent-go-build >/dev/null
ld="-s -w -X github.com/sencai/sencai-agent/cmd.AgentVersion=${version} -X github.com/sencai/sencai-agent/internal/fleetsig.devTrustKID=${pinned} -X github.com/sencai/sencai-agent/internal/fleetsig.devRootKIDs=${root_kids}"
docker run --rm -e CGO_ENABLED=0 -e GOOS=linux \
  -v "$repo":/app -v "$out":/out \
  -v sencai-agent-go-mod:/go/pkg/mod -v sencai-agent-go-build:/root/.cache/go-build \
  -w /app golang:1.27-alpine sh -ec "
    for arch in amd64 arm64; do
      GOARCH=\$arch go build -tags devtrust -trimpath -ldflags '$ld' -o /out/sencai-agent-devref-linux-\$arch .
    done
    chown -R $(id -u):$(id -g) /out
  "

( cd "$out" && sha256sum sencai-agent-devref-linux-amd64 sencai-agent-devref-linux-arm64 >SHA256SUMS )
cat >"$out/BUILDINFO" <<INFO
DEV REFERENCE BUILD of sencai-agent. Dev machines only. Never install on production, never upload, never tag.
version:      ${version}
commit:       $(git rev-parse HEAD)${dirty:+ (working tree had uncommitted changes to tracked files)}
dev key kid:  ${pinned}
dev root kids: ${root_kids}
kid source:   ${src}
built (UTC):  $(date -u +%Y-%m-%dT%H:%M:%SZ)
go tags:      devtrust
INFO
echo "build-dev-reference: OK ${version} (kid ${pinned:0:16}, ${src}, two dev roots)"
cat "$out/SHA256SUMS"
