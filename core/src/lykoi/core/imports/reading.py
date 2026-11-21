# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read a stored file into a local temporary file, decompressing gzip (ADR 0011).

The parser then gets an ordinary seekable stream and memory stays bounded.
A gzip file may not expand past a limit, so a small upload cannot fill the disk.
"""

import tempfile
import zlib
from collections.abc import AsyncIterable
from typing import BinaryIO

DEFAULT_MAX_BYTES = 100 * 1024 * 1024
DEFAULT_MAX_EXPANDED_BYTES = 1024 * 1024 * 1024
GZIP_MAGIC = b"\x1f\x8b"
_STEP = 1024 * 1024


class FileTooLarge(ValueError):
    """The file, once decompressed, is larger than Lykoi accepts."""


def _too_large(limit: int) -> FileTooLarge:
    return FileTooLarge(
        f"The file expands to more than {limit // (1024 * 1024)} MiB, the most Lykoi accepts "
        "(LYKOI_IMPORT_MAX_EXPANDED_BYTES)."
    )


async def spool(chunks: AsyncIterable[bytes], *, max_expanded: int) -> BinaryIO:
    """Write the file to a temporary file, decompressed, and return it at position 0.

    Raises :class:`FileTooLarge` past ``max_expanded`` bytes and ``ValueError``
    on a broken gzip stream. The caller closes the file.
    """
    out = tempfile.TemporaryFile()  # noqa: SIM115 - returned to the caller, who closes it
    try:
        inflater: zlib._Decompress | None = None
        first = True
        written = 0
        async for chunk in chunks:
            if first:
                first = False
                if chunk.startswith(GZIP_MAGIC):
                    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
            if inflater is None:
                written += len(chunk)
                if written > max_expanded:
                    raise _too_large(max_expanded)
                out.write(chunk)
                continue
            data = chunk
            while data:
                # Bounded output per step: a tiny chunk can expand a thousandfold.
                part = inflater.decompress(data, _STEP)
                written += len(part)
                if written > max_expanded:
                    raise _too_large(max_expanded)
                out.write(part)
                data = inflater.unconsumed_tail
        if inflater is not None:
            if not inflater.eof:
                raise ValueError("The gzip file is incomplete.")
            tail = inflater.flush()
            written += len(tail)
            if written > max_expanded:
                raise _too_large(max_expanded)
            out.write(tail)
    except zlib.error as error:
        out.close()
        raise ValueError("The file looks like gzip but cannot be decompressed.") from error
    except BaseException:
        out.close()
        raise
    out.seek(0)
    return out
