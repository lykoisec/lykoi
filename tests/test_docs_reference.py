# SPDX-License-Identifier: AGPL-3.0-or-later
"""The docs reference pages are what scripts/docs_reference.py writes from the code, and the
numbers in the risk page are the ones the code uses."""

import importlib.util
import re
from pathlib import Path
from types import ModuleType

from lykoi.core import risk

ROOT = Path(__file__).resolve().parents[1]
RISK_PAGE = ROOT / "docs" / "site" / "src" / "content" / "docs" / "concepts" / "risk.md"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "docs_reference", ROOT / "scripts/docs_reference.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_reference_pages_match_the_code() -> None:
    script = _script()
    stale = [
        name
        for name, page in script.PAGES.items()
        if (script.OUT / name).read_text("utf-8") != page()
    ]
    assert not stale, f"Run `uv run python scripts/docs_reference.py`: {stale} are out of date."


def test_every_route_and_scope_is_documented() -> None:
    script = _script()
    assert set(script.SCOPES) == set(script.Scope)
    paths = {path for _, path, _ in script.routes()}
    assert "/v1/tokens" in paths and len(paths) > 30


def _number(value: float) -> str:
    return f"{value:g}"


def test_risk_page_uses_the_code_numbers() -> None:
    page = RISK_PAGE.read_text("utf-8")
    for severity, points in risk.FINDING_POINTS.items():
        word = risk.WORDS[severity]
        assert re.search(rf"\| {word} \| {re.escape(_number(points))} \|", page), (word, points)
    incidents = ", ".join(
        f"{risk.WORDS[s]} {_number(p)}" for s, p in risk.INCIDENT_POINTS.items() if s != 6
    )
    assert incidents in page, incidents
    for domain, cap in risk.DOMAIN_CAP.items():
        label = "Threat intelligence" if domain == "threat_intel" else domain.capitalize()
        assert re.search(rf"^\| {label} \|.*\| {_number(cap)} \|$", page, re.M), (domain, cap)
