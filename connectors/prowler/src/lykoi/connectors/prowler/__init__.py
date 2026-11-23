# SPDX-License-Identifier: AGPL-3.0-or-later
"""Lykoi connector for Prowler (requirement F2).

Imports ``json-ocsf`` reports of AWS accounts and Kubernetes clusters, or runs
Prowler on AWS from a runner: FAIL results become findings, PASS results resolve
them (ADR 0012, 0013).
"""

from lykoi.connectors.prowler.connector import ProwlerConnector

__all__ = ["ProwlerConnector"]
