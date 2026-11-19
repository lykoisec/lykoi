# SPDX-License-Identifier: AGPL-3.0-or-later
"""Helpers for testing connectors against recorded data."""

from pathlib import Path

from lykoi.connectors.sdk.models import RawRecord


def load_recorded(path: Path) -> list[RawRecord]:
    """Load recorded raw records from a JSON Lines file.

    Each non-empty line is one ``RawRecord`` as JSON. Keep fixtures free of
    secrets and personal data.
    """
    with path.open(encoding="utf-8") as fixture:
        return [RawRecord.model_validate_json(line) for line in fixture if line.strip()]
