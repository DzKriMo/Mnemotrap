# Helpers for the role scripts. Sourced, not executed.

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
