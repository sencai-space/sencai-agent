#!/usr/bin/env bash
# Integration suite of the interactive terminal (OPS-125) with REAL systemd, PAM and accounts, in a THROWAWAY
# Debian 13 container whose PID 1 is systemd.
#
#   scripts/integration-shell-debian13.sh
#
# 1. builds the test binary (go test -c -tags=integration ./internal/shell) in golang:1.27-alpine, and the agent;
# 2. builds a local image (debian:13 + systemd, dbus, sudo, PAM) and starts it with systemd as PID 1;
# 3. creates the account alice (sudo without a password) and runs the test binary AS A SYSTEMD SERVICE with the
#    sandbox of the shipped agent unit (NoNewPrivileges=true, ProtectSystem=full), so that what is proven is what the
#    agent can do: start a session that is outside that sandbox, as the person's own account, and end it with all it started;
# 4. removes the container.
#
# Needs Docker. The container runs systemd, which needs SYS_ADMIN, no seccomp profile and the cgroup tree mounted
# read-write; it is not --privileged and it is removed at the end. It touches nothing on the host: every account,
# file and unit lives in the container.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
out=${SENCAI_INTEGRATION_OUT:-$(mktemp -d)}
name=sencai-shell-it-$$
mkdir -p "$out"
docker volume create sencai-agent-go-mod >/dev/null
docker volume create sencai-agent-go-build >/dev/null

cleanup() { [ -n "${SENCAI_IT_KEEP:-}" ] && { echo "kept container $name"; return; }; docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run --rm -e CGO_ENABLED=0 \
  -v "$repo":/app -v "$out":/out \
  -v sencai-agent-go-mod:/go/pkg/mod -v sencai-agent-go-build:/root/.cache/go-build \
  -w /app golang:1.27-alpine sh -ec '
    go build -o /out/sencai-agent .
    go test -c -tags=integration -o /out/shell.test ./internal/shell
  '

img=sencai-shell-it:debian13-wtmpdb
if ! docker image inspect "$img" >/dev/null 2>&1; then
  docker build -t "$img" - <<'DOCKERFILE'
FROM debian:13
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv dbus sudo procps util-linux libpam-systemd login passwd libpam-wtmpdb wtmpdb \
    && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
DOCKERFILE
fi

docker run -d --name "$name" --cgroupns=host --cap-add SYS_ADMIN \
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  --tmpfs /run --tmpfs /run/lock --tmpfs /tmp \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  -v "$out":/it:ro "$img" >/dev/null

for _ in $(seq 1 60); do
  s=$(docker exec "$name" systemctl is-system-running 2>/dev/null || true)
  case "$s" in running | degraded) break ;; esac
  sleep 1
done
echo "systemd in the container: ${s:-unknown}"
docker exec "$name" sh -ec '
  systemctl --version | head -1
  useradd -m -s /bin/bash alice
  echo "alice ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/alice && chmod 0440 /etc/sudoers.d/alice
  mkdir -p /etc/sencai-agent
  cat > /etc/systemd/system/sencai-it-shell-test.service <<UNIT
[Unit]
Description=sencai shell integration test (in the sandbox of the agent unit)
[Service]
Type=oneshot
User=root
NoNewPrivileges=true
ProtectSystem=full
ReadWritePaths=/etc/sencai-agent /usr/local/bin
Environment=SENCAI_IT=1
StandardOutput=file:/tmp/shell-it.out
StandardError=file:/tmp/shell-it.out
ExecStart=/it/shell.test -test.v -test.count=1 -test.timeout=280s -test.run ^TestIT
UNIT
  systemctl daemon-reload
'
rc=0
docker exec "$name" systemctl start sencai-it-shell-test.service || rc=$?
docker exec "$name" cat /tmp/shell-it.out | tail -${SENCAI_IT_TAIL:-200}
echo "--- sencai-agent shell status inside the container (no policy file) ---"
docker cp "$out/sencai-agent" "$name:/usr/local/bin/sencai-agent"
docker exec "$name" /usr/local/bin/sencai-agent shell status || true
echo "integration exit status: $rc"
exit "$rc"
