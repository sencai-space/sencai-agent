export PATH="$PATH:/usr/local/bin"   # the agent runs gate scripts with PATH=/usr/sbin:/usr/bin:/sbin:/bin; k3s lives in /usr/local/bin
# sourced by the Openplatform gate checks: detects how this host runs the stack
if command -v k3s >/dev/null 2>&1 && k3s kubectl -n openplatform get pods >/dev/null 2>&1; then MODE=k3s
elif command -v docker >/dev/null 2>&1; then MODE=compose
else echo "no k3s and no docker on this host"; exit 2; fi
run_in() { # run_in <mongodb|kafka> <cmd...>
  svc=$1; shift
  if [ "$MODE" = k3s ]; then
    case $svc in mongodb) pod=mongodb-0;; *) pod=$(k3s kubectl -n openplatform get pod -l app=$svc -o name | head -1 | cut -d/ -f2);; esac
    k3s kubectl -n openplatform exec "$pod" -- "$@"
  else docker compose -f /root/compose.yaml exec -T "$svc" "$@"; fi
}
KC_URL=http://127.0.0.1:80; [ "$MODE" = compose ] && KC_URL=http://127.0.0.1:8080
