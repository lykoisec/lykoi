# SPDX-License-Identifier: AGPL-3.0-or-later
"""Wazuh connector. A placeholder until the entity model and OCSF mapping exist."""

from collections.abc import AsyncIterator, Iterable
from datetime import datetime

from pydantic import BaseModel

from lykoi.connectors.sdk import ApiSource, ConnectorInfo, EntityRef, RawRecord, RelationshipRef

_NOT_IMPLEMENTED = "The Wazuh connector is not implemented yet."


class WazuhConnector(ApiSource):
    """Reads from the Wazuh server API (Connect mode). Read-only."""

    # Provisional: confirm the supported range when the connector is built
    # and tested against recorded data from each version.
    info = ConnectorInfo(name="wazuh", version="0.0.0", supported_source_versions=">=4.8")

    def collect(self, *, since: datetime | None = None) -> AsyncIterator[RawRecord]:
        raise NotImplementedError(_NOT_IMPLEMENTED)

    def normalize(self, record: RawRecord) -> Iterable[BaseModel]:
        raise NotImplementedError(_NOT_IMPLEMENTED)

    def entities(self, record: RawRecord) -> Iterable[EntityRef | RelationshipRef]:
        raise NotImplementedError(_NOT_IMPLEMENTED)
