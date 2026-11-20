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

The migration that added these columns back-fills old rows with the same
rules in SQL. Change both together.
"""

from typing import Any, Literal

ProblemKind = Literal["vulnerability", "check", "rule", "finding"]

MAX_KEY = 500


def _first(value: Any) -> dict[str, Any]:
    if isinstance(value, list) and value and isinstance(value[0], dict):
        return value[0]
    return {}


def problem_of(ocsf: dict[str, Any], connector: str, dedup_key: str) -> tuple[str, str]:
    """The problem key and title for one OCSF finding."""
    info = ocsf.get("finding_info") or {}
    title = str(info.get("title") or dedup_key)

    cve = str((_first(ocsf.get("vulnerabilities")).get("cve") or {}).get("uid") or "").upper()
    if cve:
        return f"cve:{cve}"[:MAX_KEY], cve

    check = _first((ocsf.get("compliance") or {}).get("checks"))
    if check.get("uid"):
        standards = check.get("standards") or []
        standard = str(standards[0]) if standards else ""
        prefix = f"{connector}:check:{standard}:" if standard else f"{connector}:check:"
        return f"{prefix}{check['uid']}"[:MAX_KEY], title

    analytic = info.get("analytic") or {}
    if analytic.get("uid"):
        return f"{connector}:rule:{analytic['uid']}"[:MAX_KEY], str(analytic.get("name") or title)

    return f"{connector}:finding:{dedup_key}"[:MAX_KEY], title


def kind_of(key: str) -> ProblemKind:
    if key.startswith("cve:"):
        return "vulnerability"
    middle = key.split(":", 2)[1] if key.count(":") >= 2 else ""
    if middle == "check":
        return "check"
    if middle == "rule":
        return "rule"
    return "finding"
