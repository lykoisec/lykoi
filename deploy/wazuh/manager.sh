#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Runs inside the bundled Wazuh manager before it starts (ADR 0020), from the image's
# /entrypoint-scripts hook: points it at the bundled indexer, requires the enrolment
# password for new agents, and serves the API with the bundled CA's certificate.
set -euo pipefail

CONF=/var/ossec/etc/ossec.conf
CERTS=/etc/filebeat/certs

sed -i 's#<host>https://0.0.0.0:9200</host>#<host>https://wazuh-indexer:9200</host>#' "$CONF"
sed -i 's#<use_password>no</use_password>#<use_password>yes</use_password>#' "$CONF"
# Vulnerability detection downloads a CVE database of about 16 GB (11 GB more while it
# unpacks): WAZUH_VULNERABILITY_DETECTION=false leaves it out on small machines.
if [[ "${WAZUH_VULNERABILITY_DETECTION:-true}" == "false" ]]; then want=no; else want=yes; fi
sed -i "/<vulnerability-detection>/,/<\/vulnerability-detection>/ s#<enabled>[a-z]*</enabled>#<enabled>$want</enabled>#" "$CONF"
install -o root -g wazuh -m 0640 "$CERTS/authd.pass" /var/ossec/etc/authd.pass
install -d -o wazuh -g wazuh -m 0750 /var/ossec/api/configuration/ssl
install -o wazuh -g wazuh -m 0400 "$CERTS/filebeat-key.pem" /var/ossec/api/configuration/ssl/server.key
install -o wazuh -g wazuh -m 0444 "$CERTS/filebeat.pem" /var/ossec/api/configuration/ssl/server.crt
echo "Lykoi: bundled indexer, enrolment password required, vulnerability detection: $want."
