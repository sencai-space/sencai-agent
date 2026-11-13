#!/usr/bin/env bash
#
# Sencai Agent - pre-install check for a host that is not in Sencai's cloud
# (an on-premise server behind a firewall and perhaps a proxy).
#
# Read-only: it installs nothing, writes nothing outside a private temp
# directory and sends nothing but plain requests to the two hosts below. It can
# be run as an ordinary user; run as root it also tells you whether the install
# locations are writable.
#
# Usage:
#   bash onprem-preflight.sh [--gateway URL] [--download-base URL] [--skip-eol]
#
#   --gateway URL        agent-gateway to test (default $SENCAI_GATEWAY_URL, else
#                        https://fleet.sencai.space:4400)
#   --download-base URL  where install.sh and the binary are fetched from (default
#                        $SENCAI_DOWNLOAD_BASE_URL, else the public Sencai mirror).
#                        Give your own mirror's URL if you serve the files internally.
#   --skip-eol           do not test endoflife.date (the agent's inventory scan asks it for
#                        end-of-life dates; without it the scan still works, only the
#                        end-of-life findings stay empty)
#
# Proxy: HTTPS_PROXY / NO_PROXY (and the lower-case spellings) are honoured the
# same way the agent honours them. The proxy must be http:// (HTTP CONNECT).
#
# Exit code: 0 = nothing blocks the installation (warnings may remain),
#            1 = at least one blocking problem, 2 = bad usage.
#
# What is NOT checked here: the enrollment token, the gateway certificate
# fingerprint you were given (this script prints the one it sees, you compare
# it), and the consent to the root agent (given in the Sencai app per
# environment). See https://docs.sencai.space/fleet/onprem-install/.
set -uo pipefail

GATEWAY_URL="${SENCAI_GATEWAY_URL:-https://fleet.sencai.space:4400}"
DOWNLOAD_BASE="${SENCAI_DOWNLOAD_BASE_URL:-https://sencai-agent-downloads.hel1.your-objectstorage.com}"
EOL_URL="https://endoflife.date/api/v1/products/ubuntu/"
SKIP_EOL=0
TIMEOUT=10

while [ "$#" -gt 0 ]; do
  case "$1" in
    --gateway)       [ "$#" -ge 2 ] || { echo "--gateway needs a URL" >&2; exit 2; }; GATEWAY_URL="$2"; shift 2 ;;
    --gateway=*)     GATEWAY_URL="${1#--gateway=}"; shift ;;
    --download-base) [ "$#" -ge 2 ] || { echo "--download-base needs a URL" >&2; exit 2; }; DOWNLOAD_BASE="$2"; shift 2 ;;
    --download-base=*) DOWNLOAD_BASE="${1#--download-base=}"; shift ;;
    --skip-eol)      SKIP_EOL=1; shift ;;
    -h|--help)       sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *)               echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

DOWNLOAD_BASE="${DOWNLOAD_BASE%/}"

fails=0
warns=0
if [ -t 1 ]; then G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; N=$'\033[0m'; else G=""; Y=""; R=""; N=""; fi
pass() { printf '%s[ OK ]%s %s\n' "$G" "$N" "$*"; }
warn() { printf '%s[WARN]%s %s\n' "$Y" "$N" "$*"; warns=$((warns + 1)); }
fail() { printf '%s[FAIL]%s %s\n' "$R" "$N" "$*"; fails=$((fails + 1)); }
info() { printf '       %s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

WORK="$(mktemp -d 2>/dev/null || echo "")"
[ -n "$WORK" ] && trap 'rm -rf "$WORK"' EXIT

# ---- helpers -----------------------------------------------------------------

# host_of URL -> host (no scheme, port or path); port_of URL DEFAULT -> port
host_of() { local u="${1#*://}"; u="${u%%/*}"; u="${u%%:*}"; printf '%s' "$u"; }
port_of() {
  local u="${1#*://}"; u="${u%%/*}"
  case "$u" in *:*) printf '%s' "${u##*:}" ;; *) printf '%s' "$2" ;; esac
}

# Strip user:password@ from a proxy URL before it is printed.
scrub() { printf '%s' "$1" | sed -E 's#(://)[^/@]*@#\1***@#'; }

proxy_for_https() { printf '%s' "${HTTPS_PROXY:-${https_proxy:-}}"; }

no_proxy_matches() { # host
  local np="${NO_PROXY:-${no_proxy:-}}" entry h="$1"
  [ -z "$np" ] && return 1
  local IFS=','
  for entry in $np; do
    entry="${entry// /}"; entry="${entry#.}"
    [ -z "$entry" ] && continue
    [ "$entry" = "*" ] && return 0
    [ "$h" = "$entry" ] && return 0
    case "$h" in *."$entry") return 0 ;; esac
  done
  return 1
}

# uses_proxy HOST -> true when a request to HOST would go through the proxy
uses_proxy() { [ -n "$(proxy_for_https)" ] && ! no_proxy_matches "$1"; }

# tcp_open HOST PORT -> direct TCP connect with a timeout (no proxy)
tcp_open() {
  if have timeout; then timeout "$TIMEOUT" bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null
  else bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; fi
}

# ---- 1. the host itself -------------------------------------------------------

echo "== This host"

if [ "$(uname -s)" = "Linux" ]; then pass "operating system: Linux"; else fail "operating system is $(uname -s); the agent supports Linux only"; fi

case "$(uname -m)" in
  x86_64|amd64)  pass "architecture: amd64" ;;
  aarch64|arm64) pass "architecture: arm64" ;;
  *)             fail "architecture $(uname -m) is not supported (amd64 and arm64 only)" ;;
esac

if [ -d /run/systemd/system ]; then pass "systemd is the init system"
else fail "systemd is not running as init: the agent is installed as a systemd service"; fi

pm=""
for c in apt-get dnf yum zypper; do have "$c" && { pm="$c"; break; }; done
if [ -n "$pm" ]; then pass "package manager: $pm (patch scan and inventory supported)"
else warn "no apt, dnf, yum or zypper found: monitoring works, patch scan and package inventory will be empty"; fi

if [ "$(id -u)" -eq 0 ]; then
  pass "running as root"
  for d in /usr/local/bin /etc; do
    if [ -w "$d" ]; then
      free_kb="$(df -Pk "$d" 2>/dev/null | awk 'NR==2{print $4}')"
      if [ -n "$free_kb" ] && [ "$free_kb" -lt 102400 ] 2>/dev/null; then fail "$d has only $((free_kb / 1024)) MiB free (need about 100 MiB)"
      else pass "$d is writable"; fi
    else fail "$d is not writable even for root (read-only filesystem?)"; fi
  done
else
  warn "not running as root: the installer needs root; writable install locations were not checked"
fi

now="$(date +%s)"
echo "== Tools the installer uses"
if have curl; then pass "curl is installed"; else fail "curl is missing: install.sh downloads with it"; fi
if have cosign; then pass "cosign is installed (release signature check)"
elif have openssl && have base64; then pass "openssl and base64 are installed (release signature check)"
else fail "neither cosign nor openssl+base64 found: install.sh refuses to install an unverified binary"; fi
if have iptables; then pass "iptables is installed (needed only for network isolation)"
else warn "iptables not found: the quarantine (network isolation) capability will not work on this host"; fi

# ---- 2. proxy -------------------------------------------------------------------

echo "== Proxy"
proxy="$(proxy_for_https)"
if [ -z "$proxy" ]; then
  pass "no HTTPS_PROXY set: the host connects directly"
else
  case "$proxy" in
    http://*) pass "HTTPS_PROXY = $(scrub "$proxy") (http:// proxy, HTTP CONNECT)" ;;
    *)        fail "HTTPS_PROXY = $(scrub "$proxy"): the agent accepts only an http:// proxy (https:// and socks5:// are refused)" ;;
  esac
  info "The service does not read your shell: put HTTPS_PROXY and NO_PROXY into the unit"
  info "(systemctl edit sencai-agent -> [Service] Environment=...) after the install."
  info "A proxy only forwards the TCP tunnel; it must allow CONNECT to the gateway port."
fi

# ---- 3. DNS and connectivity ------------------------------------------------------

echo "== Network"
GW_HOST="$(host_of "$GATEWAY_URL")"
GW_PORT="$(port_of "$GATEWAY_URL" 4400)"
DL_HOST="$(host_of "$DOWNLOAD_BASE")"

resolve() { getent hosts "$1" >/dev/null 2>&1 || { have nslookup && nslookup "$1" >/dev/null 2>&1; } || { have host && host "$1" >/dev/null 2>&1; }; }

if uses_proxy "$GW_HOST"; then
  info "$GW_HOST goes through the proxy: name resolution happens on the proxy, not here"
elif resolve "$GW_HOST"; then pass "DNS: $GW_HOST resolves"
else fail "DNS: $GW_HOST does not resolve"; fi

if uses_proxy "$DL_HOST"; then
  info "$DL_HOST goes through the proxy: name resolution happens on the proxy, not here"
elif resolve "$DL_HOST"; then pass "DNS: $DL_HOST resolves"
else fail "DNS: $DL_HOST does not resolve"; fi

# Download host: HTTPS to the mirror, install.sh must be there. The Date header is
# also the clock reference (agent certificates are time-limited).
if have curl; then
  hdr="$WORK/dl.hdr"
  code="$(curl -sS -I -m "$TIMEOUT" -o "$hdr" -w '%{http_code}' "$DOWNLOAD_BASE/latest/install.sh" 2>"$WORK/dl.err")"
  if [ "$code" = "200" ]; then pass "download: $DOWNLOAD_BASE/latest/install.sh answers 200"
  else
    fail "download: $DOWNLOAD_BASE/latest/install.sh answered '${code:-no answer}'"
    [ -s "$WORK/dl.err" ] && info "$(head -c 200 "$WORK/dl.err" | tr -d '\r\n')"
  fi
  dl_date="$(grep -i '^date:' "$hdr" 2>/dev/null | head -1 | cut -d' ' -f2- | tr -d '\r')"
  if [ -n "$dl_date" ]; then
    remote="$(date -d "$dl_date" +%s 2>/dev/null || echo "")"
    if [ -n "$remote" ]; then
      skew=$((now - remote)); [ "$skew" -lt 0 ] && skew=$((-skew))
      if [ "$skew" -le 300 ]; then pass "clock: within ${skew}s of the download server"
      else fail "clock is ${skew}s off the download server: certificate checks will fail; fix NTP first"; fi
    fi
  fi
fi

# Gateway: TLS reachable and answering. -k because the first contact is
# trust-on-first-use; the fingerprint below is what you pin.
if have curl; then
  gcode="$(curl -sk -m "$TIMEOUT" -o /dev/null -w '%{http_code}' "https://$GW_HOST:$GW_PORT/health" 2>"$WORK/gw.err")"
  if [ "$gcode" = "200" ]; then pass "gateway: https://$GW_HOST:$GW_PORT/health answers 200"
  else
    fail "gateway: https://$GW_HOST:$GW_PORT/health answered '${gcode:-no answer}': port $GW_PORT must be allowed outbound (or through the proxy)"
    [ -s "$WORK/gw.err" ] && info "$(head -c 200 "$WORK/gw.err" | tr -d '\r\n')"
  fi
elif ! uses_proxy "$GW_HOST"; then
  if tcp_open "$GW_HOST" "$GW_PORT"; then pass "gateway: TCP $GW_HOST:$GW_PORT open"
  else fail "gateway: TCP $GW_HOST:$GW_PORT is not reachable"; fi
fi

# The fingerprint the agent will see on first contact. Compare it with the one
# printed in the install command the Sencai app gave you; never accept a mismatch.
if have openssl; then
  sopts=(-connect "$GW_HOST:$GW_PORT" -servername "$GW_HOST")
  if uses_proxy "$GW_HOST" && [ -n "$proxy" ]; then sopts+=(-proxy "$(printf '%s' "${proxy#*://}" | sed -E 's#^[^@]*@##; s#/.*$##')"); fi
  if have timeout; then sc=(timeout "$TIMEOUT" openssl s_client "${sopts[@]}"); else sc=(openssl s_client "${sopts[@]}"); fi
  fp="$(printf '' | "${sc[@]}" 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//' | tr -d ':' | tr 'A-F' 'a-f')"
  if [ -n "$fp" ]; then
    pass "gateway certificate fingerprint seen from this host (sha256):"
    info "$fp"
    info "It must equal the SENCAI_GATEWAY_FINGERPRINT in your install command. If it differs,"
    info "something on the path terminates TLS (a proxy doing inspection): do not enroll."
  else
    warn "could not read the gateway certificate (no TLS answer, or an openssl without -proxy)"
  fi
fi

if [ "$SKIP_EOL" -eq 0 ] && have curl; then
  ecode="$(curl -sS -m "$TIMEOUT" -o /dev/null -w '%{http_code}' "$EOL_URL" 2>/dev/null)"
  if [ "$ecode" = "200" ]; then pass "endoflife.date answers 200 (end-of-life dates for the inventory)"
  else warn "endoflife.date is not reachable ('${ecode:-no answer}'): the agent works, end-of-life findings stay empty"; fi
fi

# ---- summary --------------------------------------------------------------------

echo
if [ "$fails" -gt 0 ]; then
  printf '%s%d blocking problem(s), %d warning(s).%s Fix the [FAIL] lines before installing.\n' "$R" "$fails" "$warns" "$N"
  exit 1
fi
printf '%sNothing blocks the installation%s (%d warning(s)).\n' "$G" "$N" "$warns"
echo "Next: give the root-agent consent for the environment, create the enrollment token, run the install command."
exit 0
