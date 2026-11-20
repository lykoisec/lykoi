# SPDX-License-Identifier: AGPL-3.0-or-later
"""Discover installed connectors through the ``lykoi.connectors`` entry point.

The core never imports a connector package directly (CLAUDE.md): connector
packages register themselves, for example in their pyproject.toml:

    [project.entry-points."lykoi.connectors"]
    wazuh = "lykoi.connectors.wazuh:WazuhConnector"
"""

import logging
from functools import cache
from importlib.metadata import entry_points

from lykoi.connectors.sdk import Connector

log = logging.getLogger(__name__)

GROUP = "lykoi.connectors"


@cache
def available() -> dict[str, type[Connector]]:
    found: dict[str, type[Connector]] = {}
    for entry in entry_points(group=GROUP):
        try:
            cls = entry.load()
        except Exception:
            log.exception("connector %s could not be loaded", entry.name)
            continue
        if (
            not (isinstance(cls, type) and issubclass(cls, Connector))
            or cls.info.name != entry.name
        ):
            log.error("entry point %s does not name a matching Connector class", entry.name)
            continue
        found[entry.name] = cls
    return dict(sorted(found.items()))


def get(name: str) -> type[Connector] | None:
    return available().get(name)
