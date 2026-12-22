#!/bin/bash
# Create the certificates that Wazuh's indexer needs, once per checkout.
set -euo pipefail

export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
[[ -f certs/admin.pem ]] && exit
mkdir -p certs
cd certs

openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/OU=Wazuh/O=Wazuh/L=California" \
    -keyout root-ca.key -out root-ca.pem 2> /dev/null

certificate() {
    local file=$1 name=$2
    openssl req -newkey rsa:2048 -nodes -subj "/C=US/L=California/O=Wazuh/OU=Wazuh/CN=$name" \
        -keyout "$file.key" -out "$file.csr" 2> /dev/null
    printf 'subjectAltName=DNS:%s\n' "$name" > "$file.ext"
    openssl x509 -req -in "$file.csr" -CA root-ca.pem -CAkey root-ca.key -CAcreateserial \
        -days 3650 -extfile "$file.ext" -out "$file.pem" 2> /dev/null
    rm "$file.csr" "$file.ext"
}

certificate indexer wazuh.indexer
certificate manager wazuh.manager
certificate admin admin
