# SPDX-License-Identifier: AGPL-3.0-or-later
"""Lykoi's own threat intelligence feeds (requirement F4, ADR 0017).

CISA's Known Exploited Vulnerabilities catalogue and FIRST's EPSS scores, public and
keyless, collected daily: facts about CVEs that weigh the vulnerabilities other
sources found.
"""

from lykoi.connectors.intel.connector import IntelFeedsConnector

__all__ = ["IntelFeedsConnector"]
