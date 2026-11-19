# SPDX-License-Identifier: AGPL-3.0-or-later
"""Lykoi connector for Wazuh.

Not implemented yet. It will read alerts, agents, vulnerabilities and
configuration assessment (SCA) results through the Wazuh API (requirement F1).
"""

from lykoi.connectors.wazuh.connector import WazuhConnector

__all__ = ["WazuhConnector"]
