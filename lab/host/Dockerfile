# Lab host: a Debian guest with its own kernel, booted by QEMU inside a container.
# Stage 1 builds the root filesystem, stage 2 packs it into a disk, stage 3 runs it.

FROM debian:12-slim AS rootfs
ARG WAZUH_VERSION=4.14.12
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        systemd systemd-sysv udev kmod initramfs-tools linux-image-cloud-amd64 \
        auditd rsyslog openssh-server openssh-client sudo cron chrony qemu-guest-agent \
        iproute2 iputils-ping net-tools procps file less \
        netcat-openbsd curl rsync sshpass busybox-static jq python3 dbus \
        ca-certificates gnupg lsb-release
RUN curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
        | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
        > /etc/apt/sources.list.d/wazuh.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends "wazuh-agent=${WAZUH_VERSION}-1" \
    && rm -rf /etc/apt/sources.list.d/wazuh.list /var/lib/apt/lists/*
COPY rootfs/ /
# Copied on its own: a directory copy would reset the ownership of /var/ossec/etc,
# and the agent then cannot store its key.
COPY ossec.conf /var/ossec/etc/ossec.conf
COPY mnemotrap-bait /var/ossec/active-response/bin/mnemotrap-bait
# Read logs every second. The default of two adds a second to every detection.
RUN echo "logcollector.loop_timeout=1" >> /var/ossec/etc/local_internal_options.conf
RUN chmod 0755 /usr/local/lib/lab/*.sh /usr/local/lib/lab/roles/*.sh \
    && chmod 0640 /etc/audit/rules.d/*.rules /var/ossec/etc/ossec.conf \
    && chown root:wazuh /var/ossec/etc/ossec.conf /var/ossec/active-response/bin/mnemotrap-bait \
    && chmod 0750 /var/ossec/active-response/bin/mnemotrap-bait \
    && install -m 0660 -o root -g wazuh /dev/null /var/ossec/logs/active-responses.log \
    && echo "/dev/vda / ext4 defaults,noatime 0 1" > /etc/fstab \
    && rm -f /etc/ssh/ssh_host_* /etc/audit/rules.d/audit.rules \
    && : > /etc/machine-id \
    && systemctl enable lab-identity.service lab-ready.service lab-web.service ssh auditd rsyslog chrony wazuh-agent \
    && systemctl mask apt-daily.timer apt-daily-upgrade.timer systemd-networkd-wait-online.service

FROM debian:12-slim AS disk
RUN apt-get update && apt-get install -y --no-install-recommends e2fsprogs qemu-utils
COPY --from=rootfs / /rootfs
RUN mkdir /out \
    && cp /rootfs/boot/vmlinuz-* /out/vmlinuz \
    && cp /rootfs/boot/initrd.img-* /out/initrd.img \
    && rm -rf /rootfs/boot/* \
    && truncate -s 3G /disk.raw \
    && mke2fs -q -t ext4 -L root -d /rootfs /disk.raw \
    && qemu-img convert -c -O qcow2 /disk.raw /out/root.qcow2 \
    && rm /disk.raw

FROM debian:12-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils iproute2 python3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=disk /out/ /vm/
COPY entrypoint.sh /usr/local/bin/entrypoint
COPY guest-exec.py /usr/local/bin/guest-exec
RUN chmod 0755 /usr/local/bin/entrypoint /usr/local/bin/guest-exec
HEALTHCHECK --interval=5s --timeout=3s --start-period=90s --retries=3 \
    CMD grep -q "lab host ready" /run/console.log
ENTRYPOINT ["entrypoint"]
