# SPDX-License-Identifier: AGPL-3.0-or-later
"""Lykoi connector for Wazuh.

Reads agents, listening ports and failed SCA checks from the Wazuh server API,
and vulnerabilities and alerts from the Wazuh indexer (requirement F1).
"""

from lykoi.connectors.wazuh.connector import WazuhConnector

__all__ = ["WazuhConnector"]
