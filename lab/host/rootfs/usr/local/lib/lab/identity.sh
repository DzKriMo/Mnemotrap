#!/bin/bash
# First boot: network address, name resolution, host keys, role content.
set -euo pipefail

parameter() {
    tr ' ' '\n' < /proc/cmdline | sed -n "s/^lab\.$1=//p"
}

address=$(parameter address)
role=$(parameter role)

for _ in $(seq 50); do
    device=$(ip -o link show | awk -F': ' '$2 != "lo" {print $2; exit}')
    [[ -n "$device" ]] && break
    sleep 0.1
done
ip link set lo up
ip addr replace "$address" dev "$device"
ip link set "$device" up

hostname > /etc/hostname
cat /usr/local/lib/lab/hosts > /etc/hosts

if [[ ! -f /var/lib/lab-role-applied ]]; then
    ssh-keygen -A
    /usr/local/lib/lab/roles/base.sh
    if [[ "$role" != base ]]; then
        "/usr/local/lib/lab/roles/$role.sh"
    fi
    touch /var/lib/lab-role-applied
fi
