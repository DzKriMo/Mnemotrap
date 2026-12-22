#!/bin/bash
# Boot the guest and hand it this container's network identity.
#
# The container's address and MAC move to the guest through a bridge, so the
# rest of the lab network talks to the guest directly and its logs show real
# peer addresses.
set -euo pipefail

: "${LAB_ROLE:?set LAB_ROLE}"
memory="${LAB_MEMORY:-384}"

if [[ ! -c /dev/kvm ]]; then
    echo "error: /dev/kvm is missing, run lab/lab.sh prepare" >&2
    exit 1
fi

# A restarted container still has the bridge from its previous run.
if [[ ! -f /run/guest-net ]]; then
    address=$(ip -4 -o addr show dev eth0 | awk '{print $4}')
    mac=$(cat /sys/class/net/eth0/address)
    echo "$address $mac" > /run/guest-net
fi
read -r address mac < /run/guest-net

if [[ ! -d /sys/class/net/br0 ]]; then
    ip addr flush dev eth0
    ip link set eth0 down
    ip link set eth0 address "02:fe:${mac:6}"
    ip link add br0 type bridge
    ip tuntap add tap0 mode tap
    ip link set eth0 master br0
    ip link set tap0 master br0
    # Docker's bridge can reflect a guest's own broadcasts back to it. Without
    # these two lines br0 would then learn the guest's MAC on the wrong port.
    bridge link set dev eth0 learning off
    bridge fdb replace "$mac" dev tap0 master static
    ip link set eth0 up
    ip link set tap0 up
    ip link set br0 up
fi

# Writes go to a throwaway overlay: recreating the container resets the host.
if [[ ! -f /vm/overlay.qcow2 ]]; then
    qemu-img create -q -f qcow2 -b /vm/root.qcow2 -F qcow2 /vm/overlay.qcow2
fi

exec qemu-system-x86_64 \
    -enable-kvm -cpu host -smp 1 -m "$memory" \
    -nodefaults -no-user-config -display none -no-reboot \
    -kernel /vm/vmlinuz -initrd /vm/initrd.img \
    -append "root=/dev/vda rw console=ttyS0 quiet systemd.hostname=$HOSTNAME lab.role=$LAB_ROLE lab.address=$address" \
    -drive file=/vm/overlay.qcow2,if=virtio,format=qcow2,cache=unsafe \
    -netdev tap,id=net0,ifname=tap0,script=no,downscript=no \
    -device virtio-net-pci,netdev=net0,mac="$mac" \
    -device virtio-rng-pci \
    -device virtio-serial-pci \
    -chardev socket,id=qga0,path=/run/qga.sock,server=on,wait=off \
    -device virtserialport,chardev=qga0,name=org.qemu.guest_agent.0 \
    -chardev stdio,id=console,signal=off,logfile=/run/console.log \
    -serial chardev:console
