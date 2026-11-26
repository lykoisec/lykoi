#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# TLS for the bundled Wazuh (ADR 0020), run once by the wazuh-certs service with the
# Wazuh manager image's own openssl. A private CA signs one certificate per
# component; its key is discarded, so nothing can sign more. Each component's
# volume gets only its own key. Delete the wazuh-*-certs volumes to start over.
#
# Every start it checks the passwords in deploy/.env, and writes the agent enrolment
# password where the manager reads it.
set -euo pipefail
umask 077

for name in WAZUH_INDEXER_PASSWORD WAZUH_DASHBOARD_PASSWORD WAZUH_API_PASSWORD \
  WAZUH_ENROLMENT_PASSWORD; do
  if [[ -z "${!name:-}" ]]; then
    echo "Set $name in deploy/.env: the bundled Wazuh has no default passwords." >&2
    exit 1
  fi
done
# The Wazuh API refuses weaker ones, and would stop the manager.
api="$WAZUH_API_PASSWORD"
if (( ${#api} < 8 || ${#api} > 64 )) || [[ ! "$api" =~ [A-Z] || ! "$api" =~ [a-z] \
  || ! "$api" =~ [0-9] || ! "$api" =~ [^A-Za-z0-9] ]]; then
  echo "WAZUH_API_PASSWORD needs 8 to 64 characters, with upper and lower case letters," \
    "a digit and a symbol." >&2
  exit 1
fi
# Docker gives a new volume the owner of its mount point in whichever container it
# creates first, which may be the component's own (the indexer's is 1000:1000, 0750).
# Take the directories back; the files in them say who may read them.
for dir in /certs/ca /certs/indexer /certs/manager /certs/dashboard; do
  chown 0:0 "$dir"
  chmod 0755 "$dir"
done
DN="/O=Lykoi/OU=Wazuh"
DAYS=3650

if [[ -s /certs/ca/root-ca.pem ]]; then
  echo "Wazuh certificates exist; keeping them."
else
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  cd "$work"
  openssl req -x509 -new -nodes -newkey rsa:3072 -sha256 -days "$DAYS" \
    -subj "$DN/CN=Lykoi bundled Wazuh CA" -keyout root-ca.key -out root-ca.pem \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

  issue() { # name, common name, subjectAltName
    openssl req -new -nodes -newkey rsa:3072 -subj "$DN/CN=$2" \
      -keyout "$1-key.pem" -out "$1.csr" 2>/dev/null
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=%s\n' "$3" > "$1.ext"
    openssl x509 -req -in "$1.csr" -CA root-ca.pem -CAkey root-ca.key -CAcreateserial \
      -sha256 -days "$DAYS" -extfile "$1.ext" -out "$1.pem" 2>/dev/null
  }
  issue indexer wazuh-indexer "DNS:wazuh-indexer"
  issue admin admin "DNS:admin"
  issue manager wazuh-manager "DNS:wazuh-manager"
  issue dashboard wazuh-dashboard "DNS:wazuh-dashboard,DNS:localhost,IP:127.0.0.1"

  # owner uid:gid, mode, destination, files (source:target)
  place() {
    local owner=$1 mode=$2 dir=$3; shift 3
    for pair in "$@"; do
      install -o "${owner%:*}" -g "${owner#*:}" -m "$mode" "${pair%%:*}" "$dir/${pair#*:}"
    done
  }
  place 1000:1000 0400 /certs/indexer root-ca.pem:root-ca.pem indexer.pem:indexer.pem \
    indexer-key.pem:indexer-key.pem admin.pem:admin.pem admin-key.pem:admin-key.pem
  place 0:999 0440 /certs/manager root-ca.pem:root-ca.pem manager.pem:filebeat.pem \
    manager-key.pem:filebeat-key.pem
  place 1000:1000 0400 /certs/dashboard root-ca.pem:root-ca.pem dashboard.pem:dashboard.pem \
    dashboard-key.pem:dashboard-key.pem
  # Lykoi reads only the CA, to verify the API's and the indexer's certificates.
  place 0:0 0444 /certs/ca root-ca.pem:root-ca.pem
  echo "Created the Wazuh CA and certificates."
fi

rm -f /certs/manager/authd.pass
printf '%s' "$WAZUH_ENROLMENT_PASSWORD" > /certs/manager/authd.pass
chown 0:999 /certs/manager/authd.pass
chmod 0440 /certs/manager/authd.pass
