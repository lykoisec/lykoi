# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Wazuh connector is a placeholder: it declares itself and implements nothing."""

from datetime import UTC, datetime

import pytest

from lykoi.connectors.sdk import ApiSource, IngestMode, RawRecord
from lykoi.connectors.wazuh import WazuhConnector


def test_declares_itself() -> None:
    assert issubclass(WazuhConnector, ApiSource)
    assert WazuhConnector.modes() == {IngestMode.CONNECT}
    assert WazuhConnector.info.name == "wazuh"
    assert WazuhConnector.info.supported_source_versions


def test_every_step_is_not_implemented_yet() -> None:
    connector = WazuhConnector()
    record = RawRecord(source="wazuh", kind="alert", observed_at=datetime.now(UTC), data={})

    with pytest.raises(NotImplementedError):
        connector.collect()
    with pytest.raises(NotImplementedError):
        connector.normalize(record)
    with pytest.raises(NotImplementedError):
        connector.entities(record)
