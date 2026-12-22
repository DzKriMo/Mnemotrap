#!/bin/bash
# End of the credential chain: protected data.
set -euo pipefail
. /usr/local/lib/lab/common.sh

add_account svc_backup "B4ckup-2026"
add_account hr "K9p-wNc5-Yb7t"

write_file /srv/data/payroll.csv hr:svc_backup 0640 <<'EOF'
employee,grade,salary
E-1001,Sample Employee A,0
E-1002,Sample Employee B,0
EOF
write_file /srv/data/contracts/2026.csv hr:hr 0600 <<'EOF'
contract,party
C-01,Sample Supplier
EOF

for number in $(seq -w "$TEAMS"); do
    add_account "copy$number" "B4ckup-2026"
done

watch_path /srv/data
