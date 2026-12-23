#!/bin/bash
# Lab control.
#
#   lab/lab.sh up [dashboard]  start the lab and wait until every host is ready,
#                              with Wazuh's own dashboard if asked for
#   lab/lab.sh attack NAME     run a scripted attack (or "all")
#   lab/lab.sh everyday [...]  do everyday work, see lab/office/everyday.py
#   lab/lab.sh exec HOST CMD   run a command on a lab host, out of band
#   lab/lab.sh export DIR      copy the raw archive and the logs of all runs to DIR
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

# Hosts are only useful once their agents deliver events to the manager.
wait_for_agents() {
    local expected active
    expected=$(grep -c '<<: \*host' compose.yaml)
    for _ in $(seq 60); do
        active=$(docker compose exec -T wazuh /var/ossec/bin/agent_control -lc | grep -c 'ID: [0-9]*[1-9],' || true)
        [[ "$active" -ge "$expected" ]] && return
        sleep 1
    done
    echo "error: only $active of $expected agents are connected" >&2
    return 1
}

# Mnemotrap's account for the Wazuh API, and the certificate to recognise it by.
create_api_user() {
    local account
    account=$(docker compose exec -T wazuh /var/ossec/framework/python/bin/python3 - \
        < manager/api_user.py)
    [[ -z "$account" ]] && return
    mkdir -p manager/api
    echo "$account" > manager/api/account.json
    docker compose exec -T wazuh cat /var/ossec/api/configuration/ssl/server.crt \
        > manager/api/server.crt
}

case "${1:-}" in
    prepare)
        prepare
        ;;
    up)
        prepare
        files=(-f compose.yaml)
        if [[ "${2:-}" == dashboard ]]; then
            dashboard/certs.sh
            files+=(-f compose.dashboard.yaml)
        fi
        docker compose "${files[@]}" up --detach --build --wait
        wait_for_agents
        create_api_user
        ;;
    attack)
        docker compose exec -T attacker python attacks.py "${2:?attack name}"
        ;;
    everyday)
        docker compose exec -T office python everyday.py "${@:2}"
        ;;
    exec)
        host=${2:?host}
        shift 2
        docker compose exec -T "$host" guest-exec "$@"
        ;;
    export)
        directory=${2:?directory}
        mkdir -p "$directory"
        # Wazuh starts a new file at midnight UTC and compresses the old one.
        docker compose exec -T -w /var/ossec/logs/archives wazuh bash -c '
            find 2* -name "*.json*" ! -name "*.sum" ! -samefile archives.json -printf "%T@ %p\n" |
                sort -n | cut -d" " -f2 | xargs -r zcat -f
            cat archives.json' > "$directory/archives.json"
        docker compose exec -T attacker cat /var/log/attacker/steps.jsonl \
            > "$directory/steps.jsonl" || true  # there may be no attack
        docker compose exec -T office cat /var/log/office/runs.jsonl \
            > "$directory/runs.jsonl" || true
        wc -l "$directory"/*.json*
        ;;
    down)
        docker compose -f compose.yaml -f compose.dashboard.yaml down --volumes
        # Docker keeps a volume that is in use, and the next lab would start with it.
        if docker volume inspect mnemotrap-lab_wazuh-logs > /dev/null 2>&1; then
            echo "error: the platform still uses the logs of this lab. Run" \
                "deploy/platform.sh reset, then lab/lab.sh down again" >&2
            exit 1
        fi
        ;;
    *)
        sed -n '2,12s/^# \{0,1\}//p' lab.sh
        exit 2
        ;;
esac
