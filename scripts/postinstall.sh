#!/bin/bash
# Package post-install script, shared by the deb and the rpm package.
#
#   deb postinst: $1 = configure, $2 = the previously configured version (empty on a first install)
#   rpm %post   : $1 = number of instances of the package after this step (1 = first install, 2 = upgrade)
#
# First install: enable the unit; the host still has to be enrolled before it is started.
# Upgrade: the new binary only runs after a restart, and an agent that was enrolled before the
# upgrade must keep reporting. The pre-removal script of versions before VULN-28 stopped AND
# disabled the unit on every upgrade, so an enrolled host is enabled again here as well; without
# that, upgrading from such a version would leave the agent stopped once more.
set -e
# The path can be overridden only so scripts/test-package-scripts.sh can run this without root; packages never set it.
CONFIG_FILE="${SENCAI_AGENT_CONFIG_FILE:-/etc/sencai-agent/config.yaml}"
systemctl daemon-reload || true

upgrade=0
case "${1:-}" in
  configure) [ -n "${2:-}" ] && upgrade=1 ;;
  *) if [[ "${1:-}" =~ ^[0-9]+$ ]] && [ "$1" -ge 2 ]; then upgrade=1; fi ;;
esac

if [ "${upgrade}" = "1" ]; then
  if [ -f "${CONFIG_FILE}" ]; then
    systemctl enable sencai-agent || true
    systemctl restart sencai-agent || true
  fi
  echo "sencai-agent upgraded."
else
  systemctl enable sencai-agent || true
  echo "sencai-agent installed. Run: systemctl start sencai-agent"
fi
