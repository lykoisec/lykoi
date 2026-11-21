# SPDX-License-Identifier: AGPL-3.0-or-later
"""Lykoi connector for Trivy (requirement F3).

Imports the JSON report of ``trivy image --format json``: the image becomes a
``container_image`` entity, named by its digest, and each vulnerability a finding.
"""

from lykoi.connectors.trivy.connector import TrivyConnector

__all__ = ["TrivyConnector"]
