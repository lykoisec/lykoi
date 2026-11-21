# SPDX-License-Identifier: AGPL-3.0-or-later
"""Correlation: rules over OCSF and the graph that open incidents (ADR 0010)."""

from lykoi.core.correlation.engine import CorrelationStats, correlate

__all__ = ["CorrelationStats", "correlate"]
