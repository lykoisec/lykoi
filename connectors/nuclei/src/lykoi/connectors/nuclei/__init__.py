# SPDX-License-Identifier: AGPL-3.0-or-later
"""Lykoi connector for Nuclei (requirement F3, ADR 0016).

Imports ``nuclei -jsonl`` output, and runs Nuclei on the targets a source lists:
web applications, services and domains join the graph, and each match with a
severity above info becomes a finding.
"""

from lykoi.connectors.nuclei.connector import NucleiConnector

__all__ = ["NucleiConnector"]
