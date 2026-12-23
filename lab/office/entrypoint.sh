#!/bin/sh
# One user and one source address per run, so that every run looks like another
# day or another person. The kernel picks the address by user, which works for
# any program, also those that cannot choose one themselves. See desk.py.
set -eu
for number in $(seq 1 223); do
    user=$((3000 + number))
    ip address add "10.77.1.$number/23" dev eth0
    ip rule add uidrange "$user-$user" lookup "$user"
    ip route add 10.77.0.0/23 dev eth0 src "10.77.1.$number" table "$user"
    echo "desk$number:x:$user:$user::/home/desk$number:/bin/sh" >> /etc/passwd
    install -d -o "$user" -g "$user" "/home/desk$number"
done
exec sleep infinity
