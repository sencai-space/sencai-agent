#!/usr/bin/env bash
#
# Tests scripts/preremove.sh and scripts/postinstall.sh (the deb and rpm maintainer scripts) with a stub
# `systemctl` that only records what it was asked to do. VULN-28: a package UPGRADE used to stop and disable the
# service (preremove ran unconditionally) and leave it stopped; every case below pins one argument form of dpkg
# or rpm. Needs only bash; run from anywhere.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
mkdir -p "${work}/bin"
cat > "${work}/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "${SYSTEMCTL_LOG}"
STUB
chmod +x "${work}/bin/systemctl"

fail=0
run() { # script, expected calls (newline separated, may be empty), description, then the script's arguments
  local script="$1" want="$2" desc="$3"; shift 3
  : > "${work}/calls.log"
  PATH="${work}/bin:${PATH}" SYSTEMCTL_LOG="${work}/calls.log" SENCAI_AGENT_CONFIG_FILE="${CFG}" bash "scripts/${script}" "$@" >/dev/null 2>&1
  local rc=$? got
  got="$(cat "${work}/calls.log")"
  if [ "${rc}" -ne 0 ] || [ "${got}" != "${want}" ]; then
    echo "FAIL: ${desc}: exit ${rc}, systemctl calls:"; printf '%s\n' "${got:-<none>}" | sed 's/^/    /'; echo "  wanted:"; printf '%s\n' "${want:-<none>}" | sed 's/^/    /'
    fail=1
  else
    echo "ok:   ${desc}"
  fi
}

STOP=$'stop sencai-agent\ndisable sencai-agent'

# ---- pre-removal: stop and disable on a removal, never on an upgrade ----
CFG="${work}/none"
run preremove.sh "${STOP}" "preremove: deb remove" remove
run preremove.sh "${STOP}" "preremove: deb purge" purge
run preremove.sh "${STOP}" "preremove: rpm last instance removed (0)" 0
run preremove.sh "${STOP}" "preremove: called by hand with no argument" 
run preremove.sh "" "preremove: deb upgrade leaves the service alone" upgrade
run preremove.sh "" "preremove: deb failed-upgrade leaves the service alone" failed-upgrade
run preremove.sh "" "preremove: deb deconfigure leaves the service alone" deconfigure
run preremove.sh "" "preremove: rpm upgrade (1) leaves the service alone" 1

# ---- post-install: enable on a first install, restart an enrolled agent on an upgrade ----
printf 'agent_id: x\n' > "${work}/config.yaml"
ENROLLED="${work}/config.yaml"
UNENROLLED="${work}/missing.yaml"

CFG="${UNENROLLED}"
run postinstall.sh $'daemon-reload\nenable sencai-agent' "postinstall: deb first install enables, does not start" configure
run postinstall.sh $'daemon-reload\nenable sencai-agent' "postinstall: rpm first install (1) enables, does not start" 1
run postinstall.sh "daemon-reload" "postinstall: upgrade of a host that was never enrolled touches nothing" configure 0.3.2
run postinstall.sh "daemon-reload" "postinstall: rpm upgrade (2) of a host that was never enrolled touches nothing" 2

CFG="${ENROLLED}"
run postinstall.sh $'daemon-reload\nenable sencai-agent' "postinstall: first install on a host that has a config still only enables (no restart)" configure
run postinstall.sh $'daemon-reload\nenable sencai-agent\nrestart sencai-agent' "postinstall: deb upgrade of an enrolled agent re-enables and restarts it" configure 0.3.2
run postinstall.sh $'daemon-reload\nenable sencai-agent\nrestart sencai-agent' "postinstall: rpm upgrade (2) of an enrolled agent re-enables and restarts it" 2

exit "${fail}"
