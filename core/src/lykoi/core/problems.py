# SPDX-License-Identifier: AGPL-3.0-or-later
"""Group findings by the problem they report (portal spec D7, gap G31).

The key comes from the normalised OCSF record, so the core never needs to know
which connector produced it:

- a vulnerability groups by CVE, across every source (``cve:CVE-2024-6387``);
- a compliance check groups by connector, standard and check
  (``wazuh:check:cis_ubuntu24-04:28500``);
- a detection groups by connector and rule, from ``finding_info.analytic``
  (``wazuh:rule:5712``);
- anything else is a problem of its own (``wazuh:finding:<uid>``).

Why these rules, their known limits and the plan for each: ADR 0009. When the
rules change, update the golden tests (core/tests/test_core_problems.py),
review their diff, and recompute stored keys:

    python -m lykoi.core.problems recompute     # uses LYKOI_DATABASE_URL
"""

import os
import sys
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

ProblemKind = Literal["vulnerability", "check", "rule", "finding"]

MAX_KEY = 500


def _first(value: Any) -> dict[str, Any]:
    if isinstance(value, list) and value and isinstance(value[0], dict):
        return value[0]
    return {}


def problem_of(
    ocsf: dict[str, Any], connector: str, dedup_key: str, *, resolved: bool = False
) -> tuple[str, str]:
    """The problem key and title for one OCSF finding. A resolved check is titled by
    the check's name, which says what is now true, as ``RESOLVED_TITLE`` does."""
    info = ocsf.get("finding_info") or {}
    title = str(info.get("title") or dedup_key)

    vulnerability = _first(ocsf.get("vulnerabilities"))
    cve = str((vulnerability.get("cve") or {}).get("uid") or "").upper()
    if cve:
        return f"cve:{cve}"[:MAX_KEY], cve
    # No CVE yet (a GHSA, a distribution's TEMP- ID): the advisory is the problem,
    # so one advisory on many images is one row.
    aliases = vulnerability.get("related_vulnerabilities") or []
    if aliases and str(aliases[0]).strip():
        advisory = str(aliases[0]).strip()
        return f"advisory:{advisory}"[:MAX_KEY], advisory

    check = _first((ocsf.get("compliance") or {}).get("checks"))
    if check.get("uid"):
        standards = check.get("standards") or []
        standard = str(standards[0]) if standards else ""
        prefix = f"{connector}:check:{standard}:" if standard else f"{connector}:check:"
        name = str(check.get("name") or "")
        return f"{prefix}{check['uid']}"[:MAX_KEY], name if resolved and name else title

    analytic = info.get("analytic") or {}
    if analytic.get("uid"):
        return f"{connector}:rule:{analytic['uid']}"[:MAX_KEY], str(analytic.get("name") or title)

    return f"{connector}:finding:{dedup_key}"[:MAX_KEY], title


MAX_TITLE = 1000


def problem_columns(
    ocsf: dict[str, Any], connector: str, dedup_key: str, *, resolved: bool = False
) -> dict[str, str]:
    """The stored columns for a finding's problem. Ingest and recompute both use this."""
    key, title = problem_of(ocsf, connector, dedup_key, resolved=resolved)
    return {"problem_key": key, "problem_title": title[:MAX_TITLE]}


def kind_of(key: str) -> ProblemKind:
    if key.startswith(("cve:", "advisory:")):
        return "vulnerability"
    middle = key.split(":", 2)[1] if key.count(":") >= 2 else ""
    if middle == "check":
        return "check"
    if middle == "rule":
        return "rule"
    return "finding"


def recompute(url: str, batch: int = 1000) -> int:
    """Recalculate every stored problem key with the current rules. Returns how many changed.

    Walks findings in (time, id) order and commits each batch, so it can run on a
    live install. Findings whose source was deleted use the connector name
    "unknown", as the first back-fill did.
    """
    from sqlalchemy import create_engine, literal, select, tuple_, update

    from lykoi.core.db import normalise_url
    from lykoi.core.db.models import Finding, Source

    engine = create_engine(normalise_url(url))
    changed = 0
    after: tuple[datetime, uuid.UUID] = (datetime(1970, 1, 1, tzinfo=UTC), uuid.UUID(int=0))
    try:
        with engine.connect() as conn:
            while True:
                rows = conn.execute(
                    select(
                        Finding.id,
                        Finding.time,
                        Finding.ocsf,
                        Finding.dedup_key,
                        Finding.problem_key,
                        Finding.problem_title,
                        Finding.status,
                        Source.connector,
                    )
                    .outerjoin(Source, Source.id == Finding.source_id)
                    .where(
                        tuple_(Finding.time, Finding.id)
                        > tuple_(literal(after[0]), literal(after[1]))
                    )
                    .order_by(Finding.time, Finding.id)
                    .limit(batch)
                ).all()
                if not rows:
                    return changed
                for row in rows:
                    columns = problem_columns(
                        row.ocsf,
                        row.connector or "unknown",
                        row.dedup_key,
                        resolved=row.status == "resolved",
                    )
                    if (row.problem_key, row.problem_title) != (
                        columns["problem_key"],
                        columns["problem_title"],
                    ):
                        conn.execute(
                            update(Finding)
                            .where(Finding.id == row.id, Finding.time == row.time)
                            .values(**columns)
                        )
                        changed += 1
                conn.commit()
                last = rows[-1]
                after = (last.time, last.id)
    finally:
        engine.dispose()


def main(argv: list[str]) -> int:
    url = os.environ.get("LYKOI_DATABASE_URL")
    if argv != ["recompute"]:
        print(__doc__, file=sys.stderr)
        return 2
    if not url:
        print("Set LYKOI_DATABASE_URL to the PostgreSQL URL.", file=sys.stderr)
        return 2
    print(f"{recompute(url)} findings changed problem.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
