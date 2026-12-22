# Helpers for the role scripts. Sourced, not executed.

# Sets of accounts for the attacks on the trap, see roles/jump.sh.
TEAMS=30

add_account() {
    local name=$1 password=$2
    id "$name" > /dev/null 2>&1 || useradd --create-home --shell /bin/bash "$name"
    echo "$name:$password" | chpasswd
}

write_file() {
    local path=$1 owner=$2 mode=$3
    mkdir -p "$(dirname "$path")"
    cat > "$path"
    chown "$owner" "$path"
    chmod "$mode" "$path"
}

# Record every read and write below a path. Runs before auditd loads its rules.
watch_path() {
    mkdir -p "$1"
    echo "-a always,exit -F arch=b64 -F dir=$1 -F perm=rwa -F auid!=unset -k mt_data" \
        >> /etc/audit/rules.d/60-scenario.rules
}
