#!/usr/bin/env bash
# Prepares a THROWAWAY Debian 13 container (or VM) for the integration suite: points apt at the
# test repositories built by build-repo.sh, installs the 1.0 versions and puts one package on
# hold. NEVER run this on a machine you care about: it reconfigures the host's apt to read only the test repositories.
#
#   setup-host.sh <repo-outdir>
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root, in a throwaway container" >&2; exit 1; }
[ -f /.dockerenv ] || [ "${SENCAI_I_KNOW_THIS_IS_THROWAWAY:-}" = yes ] || { echo "refusing: not inside a container (set SENCAI_I_KNOW_THIS_IS_THROWAWAY=yes to override)" >&2; exit 1; }
src=$(readlink -f "${1:?usage: setup-host.sh <repo-outdir>}")
# A copy owned by root and world-readable: apt's unprivileged helper (_apt) must be able to read
# the repository, which a bind mount from a user's 0700 directory does not allow.
out=/srv/sencai-test-repo
mkdir -p "$out"
cp -a "$src"/sec "$src"/upd "$out"/
chmod -R a+rX "$out"

# apt is pointed at the test repositories by configuration; the host's own sources are left on
# disk and simply not read (nothing is deleted).
cat >/etc/sencai-test-sources.list <<LIST
deb [trusted=yes] file:$out/sec ./
deb [trusted=yes] file:$out/upd ./
LIST
cat >/etc/apt/apt.conf.d/99sencai-test <<CONF
Dir::Etc::sourcelist "/etc/sencai-test-sources.list";
Dir::Etc::sourceparts "/nonexistent-sencai-test";
APT::Sandbox::User "root";
CONF
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  sencai-test-a=1.0 sencai-test-b=1.0 sencai-test-user=1.0 sencai-test-dep-user=1.0 sencai-test-slow=1.0 \
  sencai-test-reboot=1.0 sencai-test-docker=1.0 docker-test-shim=1.0 sencai-test-old=1.0 sencai-test-conflict=1.0 \
  sencai-test-held=1.0 sencai-test-svc=1.0 sencai-test-fail=1.0 sencai-test-nosec=1.0 >/dev/null
# lib came in as a dependency of user: automatic
apt-mark showauto | grep -qx sencai-test-lib
apt-mark hold sencai-test-held >/dev/null
echo "host ready: $(dpkg-query -W -f='${Package}=${Version} ' sencai-test-a sencai-test-user sencai-test-lib)"
