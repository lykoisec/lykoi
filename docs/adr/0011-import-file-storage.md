# 11. Where imported files wait, and how they are read

Date: 2026-11-21

## Status

Accepted.

## Context

In Import mode, and in Managed mode through the same endpoint, a results file is pushed to the API (ADR 0003): from the portal, the CLI, a CI job or a runner. The API answers at once and the worker parses the file later, so the file has to wait somewhere between the two.

Sizes vary a lot. A Trivy report for one image is tens of kilobytes to a few megabytes; a Nuclei run is similar. A Prowler `json-ocsf` report for a large AWS organisation can be hundreds of megabytes or more.

The options considered:

- **PostgreSQL**, already in the stack. One `bytea` value is capped at 1 GB and is read whole into memory, and every byte is written to the WAL, so it reaches replicas and backups and bloats the database until vacuum, even though the file is gone minutes later.
- **Object storage (S3 compatible)**. It scales best: no practical size limit, streamed in and out, outside the database. It is one more service to run, which CLAUDE.md asks us not to add without a measured need.
- **A shared volume** between the API and the worker. Simple in Compose, but in Kubernetes it needs `ReadWriteMany` storage that many clusters lack, and orphaned files need cleaning.
- **Parsing during the request.** No storage, but long requests that proxies cut, and ingest and correlation running inside the API.

What limits scale with many findings and sources is not this file, which is transient. It is parsing large files without reading them whole into memory, and storing findings (partitioning now, ClickHouse later, per the stack).

## Decision

- **One small storage interface** (`lykoi.core.imports.storage`): write a file as a stream of bytes, read it back as a stream, delete it. Nothing else in the code knows where the file lives.
- **The first implementation is PostgreSQL, in chunks.** The file is stored as rows of up to 4 MiB in an `import_chunks` table, so there is no 1 GB limit and memory stays bounded on both sides. The table is `UNLOGGED`: no WAL, not replicated, emptied after a crash. If the database restarts before the worker reads a file, the import fails with a message asking to upload it again. Chunks are deleted as soon as the import finishes, whether it succeeded or failed.
- **Gzip is accepted.** Clients (CLI, CI, runners) may compress the file; JSON shrinks about tenfold. The API stores the bytes as uploaded and the worker decompresses while reading.
- **Limits**, both configurable: `LYKOI_IMPORT_MAX_BYTES` for what is uploaded (default 100 MiB) and `LYKOI_IMPORT_MAX_EXPANDED_BYTES` for what a gzip file may expand to (default 1 GiB), so a small compressed file cannot fill the worker's disk.
- **The worker spools the file** to a temporary file on its own disk before parsing, so the parser gets an ordinary seekable stream and memory stays bounded. Parsers must not read the whole file into memory when the format allows streaming; the Prowler parser will read record by record.
- **An S3 implementation comes behind the same interface** when there is a measured need (files near the limit, or more than one worker host). It gets its own ADR and changes nothing else.

### What a file resolves

A file is not a full collection of its source: one CI job scans one image, another scans the next. A connector that reads whole reports declares `full_state` on its `FileSource`, meaning **a file is the whole state of the entities it names**. After a successful import, the source's open state findings on those entities that the file did not contain are resolved (ADR 0010), and findings on other entities are left alone. A Trivy report for one image therefore resolves the CVEs fixed in that image and nothing else.

## Consequences

- No new service. Imports work in the demo and in `docker compose up` as they are.
- An unclean database restart loses files waiting to be parsed; their imports fail and say so. Files are transient, and the client still has them.
- Very large files cost database I/O while they wait. When that shows up in practice, the S3 implementation replaces this one.
- The SDK's `FileSource` gains `full_state`, with the per-entity meaning above.
