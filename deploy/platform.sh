#!/bin/bash
# Platform control. Start the lab first: the platform reads its log volume.
#
#   deploy/platform.sh up      start, then open http://localhost:8420
#   deploy/platform.sh logs    follow the service logs
#   deploy/platform.sh down    stop, keep the data
#   deploy/platform.sh reset   remove all bait, stop, and delete all data
set -euo pipefail
cd "$(dirname "$0")"

if [[ ! -f .env ]]; then
    echo "MNEMOTRAP_DB_PASSWORD=$(openssl rand -hex 24)" > .env
    chmod 600 .env
fi

# Only the database knows where bait is, so the hosts are cleaned before it goes.
remove_bait() {
    docker compose ps --status running --services 2> /dev/null | grep -qx actuator || return 0
    docker compose exec -T actuator python -m mnemotrap.service.clean_up
}

case "${1:-}" in
    up) docker compose up --detach --build --wait ;;
    logs) docker compose logs --follow --tail 50 ;;
    down) docker compose down ;;
    reset)
        remove_bait
        docker compose down --volumes
        ;;
    *)
        sed -n '2,8s/^# \{0,1\}//p' "$0"
        exit 2
        ;;
esac
