#!/bin/bash
# Lab control.
#
#   lab/lab.sh up              start the lab and wait until every host is ready
#   lab/lab.sh attack NAME     run a scripted attack (or "all")
#   lab/lab.sh exec HOST CMD   run a command on a lab host, out of band
#   lab/lab.sh export DIR      copy the raw archive and the attacker log to DIR
#   lab/lab.sh down            stop the lab and delete its data
#   lab/lab.sh prepare         load the KVM module only
set -euo pipefail

# Git Bash on Windows rewrites arguments that look like Unix paths.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"

prepare() {
    if docker run --rm --device /dev/kvm alpine:3.21 true 2> /dev/null; then
        return
    fi
    echo "loading the KVM module"
    docker run --rm --privileged --pid host alpine:3.21 nsenter -t 1 -m -- \
        sh -c 'modprobe kvm_amd 2> /dev/null || modprobe kvm_intel'
}

case "${1:-}" in
    prepare)
        prepare
        ;;
    up)
        prepare
        docker compose up --detach --build --wait
        ;;
    attack)
        docker compose exec -T attacker python attacks.py "${2:?attack name}"
        ;;
    exec)
        host=${2:?host}
        shift 2
        docker compose exec -T "$host" guest-exec "$@"
        ;;
    export)
        directory=${2:?directory}
        mkdir -p "$directory"
        docker compose exec -T wazuh cat /var/ossec/logs/archives/archives.json \
            > "$directory/archives.json"
        docker compose exec -T attacker cat /var/log/attacker/steps.jsonl \
            > "$directory/steps.jsonl"
        wc -l "$directory"/*.json*
        ;;
    down)
        docker compose down --volumes
        ;;
    *)
        sed -n '2,10s/^# \{0,1\}//p' "$0"
        exit 2
        ;;
esac
