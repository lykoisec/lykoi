# SPDX-License-Identifier: AGPL-3.0-or-later
"""Lykoi MCP server (ADR 0018): a read-only client of the Lykoi API for AI agents, over
stdio or streamable HTTP. Text from monitored systems goes out wrapped as untrusted."""

from importlib.metadata import version

__version__ = version("lykoi-mcp")
