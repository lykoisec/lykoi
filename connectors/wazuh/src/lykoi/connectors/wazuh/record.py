# SPDX-License-Identifier: AGPL-3.0-or-later
"""Record fixtures from a live Wazuh lab, for connector tests.

Never point it at production: fixtures are committed. Settings come from
the environment:

    WAZUH_MANAGER_URL, WAZUH_INDEXER_URL, WAZUH_MANAGER_USER, WAZUH_MANAGER_PASSWORD,
    WAZUH_INDEXER_USER, WAZUH_INDEXER_PASSWORD, WAZUH_INSTANCE (optional)
    WAZUH_VERIFY_TLS=false   only for labs with self-signed certificates
    RECORD_REDACT="word=replacement,…"   personal names to replace in the output

    uv run python -m lykoi.connectors.wazuh.record OUTPUT.jsonl [--hours 2] [--per-kind 40]
        [--kinds address,os,hardware,account]

Records are capped per kind (and alerts per rule) to keep fixtures small.
The output is checked for the passwords before it is written.
"""

import argparse
import asyncio
import json
import os
import sys
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from lykoi.connectors.wazuh.connector import WazuhConnector


def _redactions() -> list[tuple[str, str]]:
    pairs = [p.split("=", 1) for p in os.environ.get("RECORD_REDACT", "").split(",") if "=" in p]
    return [(a, b) for a, b in pairs if a]


async def record(
    output: Path, hours: int, per_kind: int, kinds: set[str] | None = None
) -> Counter[str]:
    connector = WazuhConnector.build(
        {
            "manager_url": os.environ["WAZUH_MANAGER_URL"],
            "indexer_url": os.environ["WAZUH_INDEXER_URL"],
            "manager_username": os.environ["WAZUH_MANAGER_USER"],
            "indexer_username": os.environ["WAZUH_INDEXER_USER"],
            "instance": os.environ.get("WAZUH_INSTANCE") or "wazuh-lab",
            "verify_tls": os.environ.get("WAZUH_VERIFY_TLS", "true").lower() != "false",
        },
        {
            "manager_password": os.environ["WAZUH_MANAGER_PASSWORD"],
            "indexer_password": os.environ["WAZUH_INDEXER_PASSWORD"],
        },
    )
    counts: Counter[str] = Counter()
    per_rule: Counter[str] = Counter()
    lines: list[str] = []
    since = datetime.now(UTC) - timedelta(hours=hours)
    async for item in connector.collect(since=since):
        if kinds and item.kind not in kinds:
            continue
        if item.kind == "alert":
            rule_data: dict[str, Any] = item.data.get("rule") or {}  # type: ignore[assignment]
            rule = str(rule_data.get("id"))
            if per_rule[rule] >= 3:
                continue
            per_rule[rule] += 1
        if counts[item.kind] >= per_kind:
            continue
        counts[item.kind] += 1
        lines.append(item.model_dump_json())

    text = "\n".join(lines) + "\n"
    for word, replacement in _redactions():
        text = text.replace(word, replacement)
    for secret in (os.environ["WAZUH_MANAGER_PASSWORD"], os.environ["WAZUH_INDEXER_PASSWORD"]):
        if secret and secret in text:
            raise SystemExit("A password appears in the recorded data. Nothing was written.")
    output.write_text(text)
    return counts


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("output", type=Path)
    parser.add_argument("--hours", type=int, default=2, help="Alerts from the last N hours.")
    parser.add_argument("--per-kind", type=int, default=40, help="Maximum records per kind.")
    parser.add_argument("--kinds", default="", help="Only these record kinds, comma-separated.")
    args = parser.parse_args()
    kinds = {k.strip() for k in args.kinds.split(",") if k.strip()} or None
    counts = asyncio.run(record(args.output, args.hours, args.per_kind, kinds))
    print(json.dumps(counts, sort_keys=True), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
