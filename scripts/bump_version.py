# SPDX-License-Identifier: AGPL-3.0-or-later
"""Set the release version everywhere it is written, for a release pull request.

    uv run python scripts/bump_version.py 0.1.1
    uv run python scripts/bump_version.py 0.2.0rc1

Sets ``project.version`` in the workspace and every member, then runs ``uv lock`` and
regenerates ``api/openapi.json``. For a final release (not a pre-release) it also moves the
install examples in the docs to the new version, since they name the latest release, and
turns the ``## Unreleased`` section of CHANGELOG.md into ``## X.Y.Z (date)``, then writes
the docs pages again so the Releases page follows.
Prose that says which release is current (README, SECURITY.md) is left to the person
releasing: RELEASING.md lists it.
"""

import re
import shutil
import subprocess
import sys
import tomllib
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = re.compile(r"^\d+\.\d+\.\d+(?:(a|b|rc)\d+)?$")
PROJECT_VERSION = re.compile(r'^(version\s*=\s*")[^"]+(")', re.MULTILINE)
# Install examples that name the latest release.
EXAMPLES = [
    "deploy/README.md",
    "deploy/.env.example",
    "docs/site/src/content/docs/install/release.md",
]


def pyprojects() -> list[Path]:
    root = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))
    members = root["tool"]["uv"]["workspace"]["members"]
    return [ROOT / "pyproject.toml"] + [ROOT / member / "pyproject.toml" for member in members]


def set_version(path: Path, version: str) -> str:
    """Set the version in [project] (the first ``version =`` line) and return the old one."""
    text = path.read_text("utf-8")
    old = tomllib.loads(text)["project"]["version"]
    new_text, count = PROJECT_VERSION.subn(rf"\g<1>{version}\g<2>", text, count=1)
    if count != 1:
        raise SystemExit(f"No version line in {path.relative_to(ROOT)}.")
    path.write_text(new_text, "utf-8")
    return str(old)


def move_examples(new: str) -> None:
    """Move the examples from the release they name now (the last final one) to ``new``."""
    named = re.search(r"LYKOI_VERSION=(\d+\.\d+\.\d+)\b", (ROOT / EXAMPLES[-1]).read_text("utf-8"))
    if not named or named.group(1) == new:
        return
    pattern = re.compile(rf"(LYKOI_VERSION=|:){re.escape(named.group(1))}\b")
    for name in EXAMPLES:
        path = ROOT / name
        text = path.read_text("utf-8")
        new_text, count = pattern.subn(rf"\g<1>{new}", text)
        if count:
            path.write_text(new_text, "utf-8")
            print(f"  {name}: {count} example(s) now say {new}")


def date_changelog(version: str) -> bool:
    """Turn ``## Unreleased`` into ``## <version> (<today, UTC>)``. False if there is none."""
    path = ROOT / "CHANGELOG.md"
    text = path.read_text("utf-8")
    today = datetime.now(UTC).date().isoformat()
    heading = f"## {version} ({today})"
    new_text, count = re.subn(r"^## Unreleased$", heading, text, count=1, flags=re.M)
    if count:
        path.write_text(new_text, "utf-8")
    return bool(count)


def main(argv: list[str]) -> int:
    match = VERSION.match(argv[0]) if len(argv) == 1 else None
    if match is None:
        raise SystemExit(__doc__)
    version = argv[0]
    olds = {set_version(path, version) for path in pyprojects()}
    if len(olds) != 1:
        print(f"Warning: the members had different versions: {sorted(olds)}", file=sys.stderr)
    old = sorted(olds)[0]
    print(f"Version {old} -> {version} in {len(pyprojects())} pyproject.toml files")
    uv = shutil.which("uv")
    if uv is None:
        raise SystemExit("uv is not on PATH.")
    # Fixed arguments, uv from PATH: nothing here comes from outside.
    subprocess.run([uv, "lock"], cwd=ROOT, check=True)  # noqa: S603
    subprocess.run([uv, "sync"], cwd=ROOT, check=True)  # noqa: S603
    openapi = [uv, "run", "python", "-m", "lykoi.api.openapi"]
    with (ROOT / "api/openapi.json").open("w", encoding="utf-8") as out:
        subprocess.run(openapi, cwd=ROOT, check=True, stdout=out)  # noqa: S603
    print("  uv.lock and api/openapi.json updated")
    if match.group(1) is None:  # a final release, not a pre-release
        move_examples(version)
        dated = date_changelog(version)
        # Always, so a run that failed here after dating the changelog can simply be repeated.
        pages = [uv, "run", "python", "scripts/docs_reference.py"]
        subprocess.run(pages, cwd=ROOT, check=True)  # noqa: S603
        if dated:
            print(f"  CHANGELOG.md: Unreleased is now {version}, and the Releases page follows")
        elif f"## {version} (" not in (ROOT / "CHANGELOG.md").read_text("utf-8"):
            print("  CHANGELOG.md has no Unreleased section: write the notes before tagging")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
