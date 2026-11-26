#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The bundled indexer's users (ADR 0020), run by the wazuh-indexer-security service
# with the indexer image's own hash tool. Only two users exist: admin (the manager
# writes alerts with it) and kibanaserver (the dashboard's own). The image's demo
# users, whose passwords are public, are left out. Lykoi's read-only user is made
# by wazuh-setup through the security API.
#
# The indexer reads these files only the first time it starts: to change a password
# later, use the security API or securityadmin.sh (deploy/README.md).
set -euo pipefail
umask 077

: "${WAZUH_INDEXER_PASSWORD:?set WAZUH_INDEXER_PASSWORD in deploy/.env}"
: "${WAZUH_DASHBOARD_PASSWORD:?set WAZUH_DASHBOARD_PASSWORD in deploy/.env}"
export JAVA_HOME=/usr/share/wazuh-indexer/jdk
TOOL=/usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh
SECURITY=/usr/share/wazuh-indexer/config/opensearch-security

hash() { bash "$TOOL" -env "$1" 2>/dev/null | tail -1; }

cat > "$SECURITY/internal_users.yml.new" <<USERS
---
_meta:
  type: "internalusers"
  config_version: 2

admin:
  hash: "$(hash WAZUH_INDEXER_PASSWORD)"
  reserved: true
  backend_roles:
  - "admin"
  description: "Administrator: the Wazuh manager writes alerts with it"

kibanaserver:
  hash: "$(hash WAZUH_DASHBOARD_PASSWORD)"
  reserved: true
  description: "The Wazuh dashboard's own user"
USERS
grep -q '^  hash: "\$2' "$SECURITY/internal_users.yml.new"
mv "$SECURITY/internal_users.yml.new" "$SECURITY/internal_users.yml"
echo "Wrote the indexer's users."
