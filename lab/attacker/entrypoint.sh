#!/bin/sh
# One source address per attack run, so parallel runs look like different
# attackers. See ADDRESS_POOL in session.py.
for number in $(seq 101 250); do
    ip address add "10.77.0.$number/24" dev eth0
done
exec sleep infinity
