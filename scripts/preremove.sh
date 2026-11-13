#!/bin/bash
# Package pre-removal script, shared by the deb and the rpm package.
#
#   deb prerm : $1 = remove | purge | upgrade | deconfigure | failed-upgrade
#   rpm %preun: $1 = number of instances of the package that remain after this step
#               (0 = the last one is being removed, 1 or more = an upgrade)
#
# Stopping and disabling the service is for a REMOVAL only. This script used to do it
# unconditionally, so every package upgrade stopped the agent and, because postinstall.sh
# only enables, left it stopped: a host that upgraded the package silently stopped
# reporting (VULN-28). An empty argument counts as a removal (a manual call).
set -e
case "${1:-remove}" in
  remove|purge|0)
    systemctl stop sencai-agent || true
    systemctl disable sencai-agent || true
    ;;
  *)
    # upgrade, deconfigure, failed-upgrade, rpm 1+: the service is left exactly as it is
    ;;
esac
