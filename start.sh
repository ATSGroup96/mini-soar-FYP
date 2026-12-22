#!/usr/bin/env bash
# Mini-SOAR — daily start. Usage:
#   ./start.sh          start everything + health check
#   ./start.sh scan     ...and run one scan of the lab
#   ./start.sh update   ...after a new zip: rebuild, sync CVEs, scan
#   ./start.sh stop     stop all containers
set -uo pipefail
cd "$(dirname "$0")"

TARGET="${TARGET:-}"     # empty = the whole authorized scope (ALLOWED_RANGES in .env)
IFACE="${IFACE:-eth1}"   # the lab / host-only adapter of this engine machine
IP=$(ip -4 addr show "$IFACE" 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1)
IP="${IP:-$(hostname -I 2>/dev/null | awk '{print $1}')}"
IP="${IP:-localhost}"
ok()   { echo -e "  \e[32m✔\e[0m $*"; }
bad()  { echo -e "  \e[31m✘\e[0m $*"; }

if [ "${1:-}" = "stop" ]; then docker compose down; exit 0; fi

echo "== Mini-SOAR =="
[ -f .env ] && ok ".env found" || { bad ".env missing — copy it back from your backup"; exit 1; }

if [ "${1:-}" = "update" ]; then
  echo "-- rebuilding (first time can take a few minutes)"
  docker compose build || { bad "build failed"; exit 1; }
fi

docker compose up -d --remove-orphans >/dev/null 2>&1 && ok "containers started" || { bad "docker compose up failed"; exit 1; }

for i in $(seq 1 20); do
  curl -sf http://localhost:8000/health >/dev/null && break; sleep 1
done
curl -sf http://localhost:8000/health >/dev/null && ok "API healthy" || bad "API not answering (docker compose logs api)"

if [ -n "$TARGET" ]; then
  ping -c1 -W2 "${TARGET%%/*}" >/dev/null 2>&1 && ok "target $TARGET reachable" || bad "target $TARGET not reachable (is the VM on?)"
fi
docker compose run --rm scanner show-scope 2>/dev/null | head -10

if [ "${1:-}" = "update" ]; then
  echo "-- syncing CVEs for the software found in the lab"
  docker compose run --rm --entrypoint python api -m intel.cli sync-lab || true
  # the exploit model ships with the project (data/model/kev_*): no training needed here
  [ -f data/model/kev_mlp.pt ] || echo "  [!] exploit model missing: risk scores use EPSS only (docs/ml)"
fi

if [ "${1:-}" = "scan" ] || [ "${1:-}" = "update" ]; then
  if [ -n "$TARGET" ]; then
    echo "-- scanning $TARGET (about 1-3 minutes)"
    docker compose run --rm scanner scan --targets "$TARGET"
  else
    echo "-- scanning the whole authorized scope (a few minutes for a /24)"
    docker compose run --rm scanner scan
  fi
fi

echo
echo "Dashboard: http://$IP:3000"
