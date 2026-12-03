# SPDX-License-Identifier: AGPL-3.0-or-later
"""One version for the whole workspace: it is what /health and the API reference say, and
the release workflow refuses a tag that does not match it (scripts/check_release_tag.py)."""

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _versions() -> dict[str, str]:
    root = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))
    members = root["tool"]["uv"]["workspace"]["members"]
    found = {"pyproject.toml": root["project"]["version"]}
    for member in members:
        data = tomllib.loads((ROOT / member / "pyproject.toml").read_text("utf-8"))
        found[f"{member}/pyproject.toml"] = data["project"]["version"]
    return found


def test_every_package_has_the_workspace_version() -> None:
    versions = _versions()
    assert len(set(versions.values())) == 1, versions
    assert versions["pyproject.toml"] != "0.0.0"


def test_a_release_tag_names_its_python_version() -> None:
    import importlib.util

    import pytest

    spec = importlib.util.spec_from_file_location("check", ROOT / "scripts/check_release_tag.py")
    assert spec and spec.loader
    check = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check)

    assert check.expected("v0.1.0") == "0.1.0"
    assert check.expected("v0.1.0-rc.5") == "0.1.0rc5"
    assert check.expected("v1.2.3-b.1") == "1.2.3b1"
    with pytest.raises(SystemExit):
        check.expected("0.1.0")
    tag = "v" + _versions()["pyproject.toml"].replace("rc", "-rc.")
    assert check.main([tag]) == 0
