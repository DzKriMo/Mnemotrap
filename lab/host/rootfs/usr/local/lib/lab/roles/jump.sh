#!/bin/bash
# Entry point of the credential chain: a weak account, and a note that leads
# to the web server. Passwords are fixtures for an isolated network.
set -euo pipefail
. /usr/local/lib/lab/common.sh

add_account intern "summer2026"
add_account netadmin "V7r-qPz2-Lk9w"

write_file /home/intern/notes/handover.txt intern:intern 0640 <<'EOF'
Web server deployments run from here.
Account: deploy@web-01
Password: Dep1oy-web
EOF

watch_path /home/intern/notes
