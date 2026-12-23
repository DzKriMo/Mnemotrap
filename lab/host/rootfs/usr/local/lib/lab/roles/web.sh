#!/bin/bash
# Middle of the credential chain: the backup job holds the file server account.
set -euo pipefail
. /usr/local/lib/lab/common.sh

add_account deploy "Dep1oy-web"
add_account webadmin "M4x-tGh8-Rd3s"

write_file /opt/backup/backup.conf deploy:deploy 0600 <<'EOF'
target=file-01
user=svc_backup
password=B4ckup-2026
path=/srv/data
EOF
write_file /srv/data/site/customers.csv webadmin:webadmin 0600 <<'EOF'
id,name,city
1,Sample Customer A,Oran
2,Sample Customer B,Tlemcen
EOF
write_file /etc/sudoers.d/deploy root:root 0440 <<'EOF'
deploy ALL=(root) /usr/bin/cat /srv/data/site/*
EOF

for number in $(seq -w "$TEAMS"); do
    add_account "deploy$number" "Dep1oy-web"
    write_file "/home/deploy$number/notes/backup.txt" "deploy$number:deploy$number" 0640 <<EOF
Nightly copies go to the file server.
Account: copy$number@file-01
Password: B4ckup-2026
EOF
    chown "deploy$number:" "/home/deploy$number/notes"
    watch_path "/home/deploy$number/notes"
done

install -d -o webadmin -g webadmin /srv/www/site

watch_path /opt/backup
watch_path /srv/data
