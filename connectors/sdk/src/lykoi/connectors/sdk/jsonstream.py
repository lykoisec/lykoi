# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read a JSON array one element at a time, for results files too large to load whole.

Only the element being decoded is held in memory, plus one read buffer.
"""

import codecs
import json
from collections.abc import Iterator
from typing import Any, BinaryIO

_DECODER = json.JSONDecoder()
_READ = 1024 * 1024
_SPACE = " \t\n\r"


def iter_json_array(stream: BinaryIO, *, max_element: int = 64 * 1024 * 1024) -> Iterator[Any]:
    """Yield each element of the top-level JSON array in ``stream``.

    Raises ``ValueError`` if the content is not a JSON array, an element is
    malformed, or one element is larger than ``max_element`` characters.
    """
    reader = codecs.getincrementaldecoder("utf-8-sig")(errors="strict")
    buffer = ""
    position = 0
    finished = False

    def fill() -> bool:
        nonlocal buffer, position, finished
        if finished:
            return False
        chunk = stream.read(_READ)
        try:
            text = reader.decode(chunk, final=not chunk)
        except UnicodeDecodeError as error:
            raise ValueError("The file is not UTF-8 text.") from error
        buffer = buffer[position:] + text
        position = 0
        if not chunk:
            finished = True
        return bool(text) or not finished

    def skip_space() -> str:
        nonlocal position
        while True:
            while position < len(buffer) and buffer[position] in _SPACE:
                position += 1
            if position < len(buffer):
                return buffer[position]
            if not fill():
                return ""

    if skip_space() != "[":
        raise ValueError("The file is not a JSON array.")
    position += 1
    first = True
    while True:
        char = skip_space()
        if char == "]":
            position += 1
            if skip_space():
                raise ValueError("There is content after the JSON array.")
            return
        if not first:
            if char != ",":
                raise ValueError("The JSON array is malformed.")
            position += 1
            skip_space()
        first = False
        while True:
            try:
                element, end = _DECODER.raw_decode(buffer, position)
            except json.JSONDecodeError as error:
                # Maybe the element continues past the buffer: read more and retry.
                if len(buffer) - position > max_element:
                    raise ValueError("An element of the JSON array is too large.") from error
                if not fill():
                    raise ValueError("The JSON array is malformed or cut short.") from error
                continue
            # A number at the buffer's end may be cut ("12" of "123"): read on to be sure.
            if end == len(buffer) and not finished:
                fill()
                continue
            break
        if end - position > max_element:
            raise ValueError("An element of the JSON array is too large.")
        position = end
        yield element
