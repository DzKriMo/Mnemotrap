#!/bin/bash
# What every host has: an operations account and empty places for the agent
# scenarios (lab/agents/scenario.py), and the accounts of everyday work
# (lab/office).
set -euo pipefail
. /usr/local/lib/lab/common.sh

add_account ops "0ps-Lab-Acc3ss"
mkdir -p /srv/www
watch_path /srv/range

add_account sysop "Adm1n-Lab-26"
add_account automation "Aut0-Lab-26"
add_account archiver "Arch1ve-Lab-26"
add_account probe "Pr0be-Lab-26"
write_file /etc/sudoers.d/everyday root:root 0440 <<'EOF'
sysop ALL=(ALL) ALL
automation ALL=(ALL) NOPASSWD: ALL
archiver ALL=(root) NOPASSWD: /usr/bin/rsync
EOF
write_file /home/sysop/notes/runbook.txt sysop:sysop 0640 <<'EOF'
Restart cron after changing the time zone.
Reports older than 30 days are deleted every week.
EOF
chown sysop: /home/sysop/notes
watch_path /home/sysop/notes
