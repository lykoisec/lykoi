# SPDX-License-Identifier: AGPL-3.0-or-later
"""The streaming JSON array reader."""

import io
import json

import pytest

from lykoi.connectors.sdk import jsonstream
from lykoi.connectors.sdk.jsonstream import iter_json_array


def read(text: str | bytes) -> list[object]:
    data = text.encode() if isinstance(text, str) else text
    return list(iter_json_array(io.BytesIO(data)))


def test_reads_every_element_across_buffer_boundaries(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(jsonstream, "_READ", 7)  # elements, strings and numbers split often
    elements = [
        {"a": "x" * 30, "n": 12345},
        [],
        0,
        123456789,
        "é ünï 漢",
        {"nested": {"k": [1, 2]}},
    ]

    assert read(json.dumps(elements, ensure_ascii=False)) == elements
    assert read("﻿" + json.dumps(elements)) == elements
    assert read(" [ ] ") == []


@pytest.mark.parametrize(
    "text",
    ['{"a": 1}', "[1, 2", "[1 2]", "[1,]", "[1] x", "", b"[\xff]"],
)
def test_anything_but_one_json_array_is_refused(text: str | bytes) -> None:
    with pytest.raises(ValueError):
        read(text)


def test_a_huge_element_is_refused() -> None:
    with pytest.raises(ValueError, match="too large"):
        list(iter_json_array(io.BytesIO(b'["' + b"x" * 5000 + b'"]'), max_element=1000))
