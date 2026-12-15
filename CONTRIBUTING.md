# Contributing to Lykoi

Thanks for helping. Lykoi is in early development, so the codebase moves fast and some parts are only skeletons. Open an issue before starting anything large, so we can agree on the approach first.

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). To report a vulnerability, follow [SECURITY.md](SECURITY.md) instead of opening an issue.

## Contributor Licence Agreement

External contributions need a signed [Contributor Licence Agreement](docs/CLA.md). Your code stays open under the AGPL-3.0, and the CLA also lets the project offer a commercial licence to organisations that cannot use AGPL software. [OPEN-CORE.md](docs/OPEN-CORE.md) explains what will always be free.

Signing takes one comment. On your first pull request, a bot asks you to reply with:

```
I have read the CLA Document and I hereby sign the CLA
```

Pull requests cannot be merged until every author has signed.

## Set up the environment

You need [uv](https://docs.astral.sh/uv/) and Docker. uv installs the right Python (3.12 or newer) for you.

```sh
git clone https://github.com/lykoisec/lykoi.git
cd lykoi
uv sync
```

Run the checks that CI runs:

```sh
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest
```

Tests that need PostgreSQL are skipped unless `LYKOI_TEST_DATABASE_URL` points to a server where they can create and drop databases. A throwaway one:

```sh
docker run -d --name lykoi-test-pg -e POSTGRES_USER=lykoi -e POSTGRES_PASSWORD=test \
  -p 127.0.0.1:55432:5432 postgres:18
export LYKOI_TEST_DATABASE_URL=postgresql+psycopg://lykoi:test@127.0.0.1:55432/lykoi
uv run pytest
```

Run the API with PostgreSQL locally:

```sh
cp deploy/.env.example deploy/.env    # then change the passwords
docker compose -f deploy/docker-compose.yml --env-file deploy/.env up --build
curl http://127.0.0.1:8000/health
```

Compose applies the database migrations before the API starts. To call the API, create a token on the server:

```sh
docker compose -f deploy/docker-compose.yml --env-file deploy/.env exec api \
  python -m lykoi.api.admin create-token "my laptop"
```

### Database changes

Change the models in `core/src/lykoi/core/db/models.py`, then generate a migration against a database at the latest schema, and review it before committing:

```sh
LYKOI_DATABASE_URL=… uv run python -m lykoi.core.db.migrate upgrade
LYKOI_DATABASE_URL=… uv run python -m lykoi.core.db.migrate revision "add something"
```

A test checks that the models and the migrations agree.

### API changes

The OpenAPI schema is generated from the code and committed. After changing routes or models, regenerate it, and review the diff as part of your change:

```sh
uv run python -m lykoi.api.openapi > api/openapi.json
```

## Repository layout

Each component is its own package in a uv workspace. Imports live under the `lykoi` namespace.

| Folder | Package | Import |
| --- | --- | --- |
| `api/` | `lykoi-api` | `lykoi.api` |
| `core/` | `lykoi-core` | `lykoi.core` |
| `connectors/sdk/` | `lykoi-connector-sdk` | `lykoi.connectors.sdk` |
| `connectors/wazuh/` | `lykoi-connector-wazuh` | `lykoi.connectors.wazuh` |
| `mcp/` | `lykoi-mcp` | `lykoi.mcp` |
| `cli/` | `lykoi-cli` | `lykoi.cli` |

`portal/` and `deploy/` are not Python packages. `tests/` holds cross-package tests. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) describes how the parts fit together, and `docs/adr/` records the decisions behind them.

## Code conventions

- Type hints everywhere. `mypy --strict` must pass.
- `ruff` handles lint and format. Do not fight the formatter.
- Every source file starts with `# SPDX-License-Identifier: AGPL-3.0-or-later`.
- No secrets in code, fixtures or logs. Configuration comes from environment variables with documented defaults.
- Times are stored and returned in UTC, in ISO 8601.
- Data that comes from logs is untrusted: it may contain text written by an attacker. Never execute it, render it as HTML or treat it as instructions.
- Public API changes go through the OpenAPI schema first.
- New dependencies should be well maintained and under a licence compatible with the AGPL. List every new dependency in the pull request description.
- Visual work (portal, website, README images) follows [DESIGN.md](DESIGN.md).

## Connectors

Connectors implement the interfaces in `lykoi.connectors.sdk`: `normalize` and `entities`, plus one class per ingest mode (`ApiSource`, `FileSource`, `ManagedSource`). They declare their settings and secrets as pydantic models, and register themselves as a `lykoi.connectors` entry point in their `pyproject.toml`. `connectors/wazuh/` is the reference.

- Keep a connector under about 300 lines.
- Test against recorded data (fixtures in the connector's `tests/`), never against live services in CI. Remove anything sensitive from fixtures.
- Declare the source versions you support.
- Connectors are read-only. Response actions use a separate interface, which does not exist yet.

To propose a new source, open a "New connector" issue first.

## Commits and pull requests

- Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `build:`, `ci:`, `chore:`. Add a scope when it helps, for example `feat(connectors): …`.
- Keep commits small and focused, and write them in English.
- One topic per pull request. Fill in the template, and make sure CI passes.
- If the change is something people who run Lykoi will notice, add a line under `## Unreleased` in [CHANGELOG.md](CHANGELOG.md) (create the section if it is not there), then run `uv run python scripts/docs_reference.py` so the docs' Releases page follows. [RELEASING.md](RELEASING.md) explains how a release turns that section into its notes.
- Do not mark work as done while tests fail.
