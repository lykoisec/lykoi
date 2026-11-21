# SPDX-License-Identifier: AGPL-3.0-or-later
"""Where an uploaded file waits until the worker parses it (ADR 0011).

The rest of Lykoi sees only :class:`ImportStore`. The PostgreSQL store keeps a
file as rows of up to :data:`CHUNK_BYTES` in the unlogged ``import_chunks``
table; an S3 store can replace it behind the same interface.
"""

import uuid
from collections.abc import AsyncIterable, AsyncIterator
from typing import Protocol

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.core.db.models import ImportChunk

CHUNK_BYTES = 4 * 1024 * 1024


class StoredFileLost(Exception):
    """The stored file is incomplete, for example after a database crash."""


class ImportStore(Protocol):
    async def write(
        self, session: AsyncSession, import_id: uuid.UUID, chunks: AsyncIterable[bytes]
    ) -> int:
        """Store the file; returns how many bytes were stored. The caller commits."""
        ...

    def read(self, session: AsyncSession, import_id: uuid.UUID, size: int) -> AsyncIterator[bytes]:
        """Yield the file's bytes in order. Raises StoredFileLost if fewer than ``size``."""
        ...

    async def delete(self, session: AsyncSession, import_id: uuid.UUID) -> None:
        """Forget the file. The caller commits."""
        ...


class PostgresStore:
    """Chunks in PostgreSQL: no new service, bounded memory, no WAL."""

    async def write(
        self, session: AsyncSession, import_id: uuid.UUID, chunks: AsyncIterable[bytes]
    ) -> int:
        size = 0
        seq = 0
        buffer = bytearray()
        async for part in chunks:
            buffer += part
            while len(buffer) >= CHUNK_BYTES:
                session.add(
                    ImportChunk(import_id=import_id, seq=seq, data=bytes(buffer[:CHUNK_BYTES]))
                )
                await session.flush()
                del buffer[:CHUNK_BYTES]
                seq += 1
            size += len(part)
        if buffer:
            session.add(ImportChunk(import_id=import_id, seq=seq, data=bytes(buffer)))
            await session.flush()
        return size

    async def read(
        self, session: AsyncSession, import_id: uuid.UUID, size: int
    ) -> AsyncIterator[bytes]:
        seen = 0
        seq = 0
        while True:
            data = await session.scalar(
                select(ImportChunk.data).where(
                    ImportChunk.import_id == import_id, ImportChunk.seq == seq
                )
            )
            if data is None:
                break
            seen += len(data)
            yield data
            seq += 1
        if seen != size:
            raise StoredFileLost(
                "The uploaded file is no longer complete (the database restarted before it "
                "was read). Upload it again."
            )

    async def delete(self, session: AsyncSession, import_id: uuid.UUID) -> None:
        await session.execute(delete(ImportChunk).where(ImportChunk.import_id == import_id))
