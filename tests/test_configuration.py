# SPDX-License-Identifier: AGPL-3.0-or-later
"""Every setting people can change is in deploy/.env.example, reaches a container, and
is documented. A setting the code reads but Compose never passes does nothing, silently:
that is how the retention settings went unread until 2026-12-03."""

import re
from pathlib import Path

from lykoi.api.settings import Settings

ROOT = Path(__file__).resolve().parents[1]
ENV_EXAMPLE = ROOT / "deploy" / ".env.example"
COMPOSE = ROOT / "deploy" / "docker-compose.yml"
DOCS = ROOT / "docs" / "site" / "src" / "content" / "docs" / "install" / "configuration.md"

# Read by the code, but set by an image or by Compose itself, never by people in .env.
INTERNAL = {
    "LYKOI_DATABASE_URL": "Compose builds it from the POSTGRES_ settings",
    "LYKOI_API_URL": "Compose points runners and the MCP server at the api service",
    "LYKOI_PORTAL_DIR": "the api image holds the built portal",
    "LYKOI_WORKER_POLL_SECONDS": "a tuning knob for development, with a safe default",
    "LYKOI_RUNNER_CONNECTOR": "each runner image names its connector",
    "LYKOI_RUNNER_TOKEN_FILE": "Compose mounts the runner's token volume there",
    "LYKOI_RUNNER_POLL_SECONDS": "a tuning knob for development, with a safe default",
    "LYKOI_RUNNER_WORK_DIR": "the runner image's scratch directory",
    "LYKOI_RUNNER_CONCURRENCY": "Compose sets it from LYKOI_<TOOL>_CONCURRENCY",
    "LYKOI_URL": "set by an MCP client that starts the server itself (docs: MCP server)",
    "LYKOI_TOKEN": "set by an MCP client that starts the server itself (docs: MCP server)",
}

ENV_NAME = re.compile(r"\bLYKOI_[A-Z0-9_]+\b")


def _read_by_code() -> set[str]:
    found: set[str] = set()
    for path in ROOT.glob("*/**/src/**/*.py"):
        if "node_modules" in path.parts or ".venv" in path.parts:
            continue
        found |= set(ENV_NAME.findall(path.read_text("utf-8")))
    prefix = Settings.model_config.get("env_prefix", "")
    found |= {f"{prefix}{name}".upper() for name in Settings.model_fields}
    return found


def _in_env_example() -> set[str]:
    return {
        line.split("=", 1)[0]
        for line in ENV_EXAMPLE.read_text("utf-8").splitlines()
        if re.match(r"^[A-Z][A-Z0-9_]*=", line)
    }


def test_every_setting_the_code_reads_is_in_env_example_or_internal() -> None:
    missing = _read_by_code() - _in_env_example() - set(INTERNAL)
    assert not missing, f"Add these to deploy/.env.example, or to INTERNAL with why: {missing}"


def test_internal_settings_are_still_read() -> None:
    stale = set(INTERNAL) - _read_by_code()
    assert not stale, f"No longer read by the code: remove them from INTERNAL: {stale}"


def test_every_setting_in_env_example_reaches_compose() -> None:
    compose = COMPOSE.read_text("utf-8")
    unused = {name for name in _in_env_example() if f"${{{name}" not in compose}
    assert not unused, f"In deploy/.env.example but never passed by Compose: {unused}"


def test_every_setting_in_env_example_is_documented() -> None:
    docs = DOCS.read_text("utf-8")
    undocumented = {name for name in _in_env_example() if f"`{name}`" not in docs}
    assert not undocumented, f"Document these in {DOCS.relative_to(ROOT)}: {undocumented}"
