# SPDX-License-Identifier: AGPL-3.0-or-later
"""Smoke test: every workspace package is installed and importable."""

import importlib

import pytest

PACKAGES = [
    "lykoi.api",
    "lykoi.cli",
    "lykoi.connectors.sdk",
    "lykoi.connectors.wazuh",
    "lykoi.core",
    "lykoi.mcp",
]


@pytest.mark.parametrize("name", PACKAGES)
def test_package_imports(name: str) -> None:
    assert importlib.import_module(name).__doc__
