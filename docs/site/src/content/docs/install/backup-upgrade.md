---
title: Back up and upgrade
description: Back up Lykoi's database, restore it, and move to a new release.
sidebar:
  order: 4
---

Everything Lykoi keeps is in PostgreSQL. The credentials of sources are encrypted with
`LYKOI_SECRET_KEY`: keep `deploy/.env` with the backup, or the restored credentials cannot
be read.

## Back up

With Lykoi running:

```sh
docker compose -f deploy/docker-compose.yml --env-file deploy/.env exec -T postgres \
  sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' > lykoi.dump
```

## Restore

Into an empty install: start only `postgres`, then run
`pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner` in it, reading `lykoi.dump`,
before you start the rest.

## Upgrade

1. Read the release notes. A change marked breaking may need clients of the API changed.
2. Back up, as above.
3. Check out the new release, or set `LYKOI_VERSION` to it and
   [check its signatures](/install/release/#check-the-signatures).
4. Run the same `up -d` with the same profiles: with `--build` if you build from the
   checkout, or after a `pull`. The `migrate` service brings the database up to date
   before the API and the worker start. Data, tokens, sources and incidents stay.
5. If the release notes say the problem grouping rules changed, recalculate the stored keys
   ([ADR 0009](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0009-finding-problems.md)):

   ```sh
   docker compose -f deploy/docker-compose.yml --env-file deploy/.env exec api \
     python -m lykoi.core.problems recompute
   ```
