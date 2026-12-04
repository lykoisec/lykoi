---
title: Write a connector
description: Add a source to Lykoi, from the package to its tests.
sidebar:
  order: 2
---

A connector teaches Lykoi to read one tool. It is a small Python package under `connectors/`
that implements the interfaces in `lykoi.connectors.sdk`
([ADR 0003](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0003-ingest-modes-and-managed-runners.md)).
The core never imports a connector: it finds them through an entry point. Open a
[new connector issue](https://github.com/lykoisec/lykoi/issues/new/choose) before you start.

Read `connectors/trivy/` alongside this page. It is the smallest connector that has both
Import and Managed modes.

## The rules

- **Under about 300 lines.** If it grows past that, the tool probably needs two connectors.
- **Read-only.** A connector never changes the tool it reads.
- **Pure where it can be.** `normalize` and `entities` only look at the record they get, so
  they can be tested without the tool running.
- **Tested on recorded data**, never on live services in CI. Remove anything sensitive from
  fixtures before you commit them.
- **The source's data is untrusted.** Treat every field as text an attacker may have written.
- **Declare the versions** of the tool you tested with.

## 1. The package

```
connectors/mytool/
├── pyproject.toml
├── src/lykoi/connectors/mytool/
│   ├── __init__.py
│   └── connector.py
└── tests/
    ├── fixtures/
    └── test_mytool_connector.py
```

Register the connector as an entry point in its `pyproject.toml`. In the root `pyproject.toml`,
add the package to the workspace `members`, to the dependencies and to `[tool.uv.sources]`,
then run `uv lock`. Pin every dependency to an exact version.

```toml
[project.entry-points."lykoi.connectors"]
mytool = "lykoi.connectors.mytool:MyToolConnector"
```

## 2. The connector

Subclass `Connector` and one class per way the tool's data can arrive:

| Class | Mode | You write |
| --- | --- | --- |
| `ApiSource` | Connect: Lykoi reads the tool's API | `collect`, and `check` to test the settings |
| `FileSource` | Import: people push results files | `parse` |
| `ManagedSource` | Managed: a runner runs the tool | a `RunnerSpec` and `build_argv`; the output goes through `parse` |

Every connector sets:

- `info`: a `ConnectorInfo` with its `name`, `version`, `supported_source_versions` and
  `display_name`;
- `config_model` and `secrets_model`: pydantic models for its settings and its credentials.
  The portal builds the form from them, and Lykoi stores the secrets encrypted;
- `normalize(record)`: one raw record to zero or more OCSF records, with `py-ocsf-models`;
- `entities(record)`: the entities and relationships the record reveals.

Optional: `resolves` for records that say a finding is fixed, `links` for pages of the tool
about an entity (Lykoi links to them, never embeds them), and `enrolment` for tools with agents.

## 3. Entities and identifiers

`entities` returns `EntityRef` and `RelationshipRef` objects. A connector never decides which
stored entity a reference means. It gives identifiers, and Lykoi resolves them
([Inventory and graph](/concepts/graph/)):

- give every identifier the tool has: instance IDs, ARNs, agent IDs, digests, addresses,
  host names;
- strong identifiers, such as an ARN or a digest, merge entities on their own; weak ones, such
  as a host name, only suggest it;
- an identifier that only means something inside one tool carries the source's instance, so
  two Wazuh servers never share an agent `001`.

Keep only identifiers. Never store environment variables, user data, policy documents or
anything else the tool sends along.

## 4. Tests

- Record real data from the tool, anonymise it, and put it in `tests/fixtures/`.
  `lykoi.connectors.sdk.testing.load_recorded` reads a JSON Lines file of raw records.
- Test what the connector makes of it: the OCSF fields, the entities and their identifiers, and
  that sensitive fields are dropped.
- Add the fixture to `RECORDED` in `core/tests/test_core_problems.py`, so a golden file of its
  problem keys lands in `core/tests/golden/` and a change in how findings group shows up in
  review. `LYKOI_UPDATE_GOLDEN=1 uv run pytest core/tests/test_core_problems.py` writes it.

Then run the whole suite, as [CONTRIBUTING.md](https://github.com/lykoisec/lykoi/blob/main/CONTRIBUTING.md)
says. The API image installs every workspace package, and the core finds the connector by
its entry point, so the new source appears under **Add source** in the portal.

## 5. A runner, if Lykoi should run the tool

See [Add a runner](/contribute/#add-a-runner).
