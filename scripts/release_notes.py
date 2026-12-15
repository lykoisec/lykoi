# SPDX-License-Identifier: AGPL-3.0-or-later
"""Print one release's section of CHANGELOG.md, for the tag message and the GitHub release.

uv run python scripts/release_notes.py 0.1.1 > notes.md
uv run python scripts/release_notes.py Unreleased > notes.md   # for a pre-release
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def notes(version: str, changelog: str) -> str:
    """The body of the ``## <version>`` section, without its heading."""
    heading = re.compile(rf"^## {re.escape(version)}\b.*$", re.MULTILINE)
    match = heading.search(changelog)
    if match is None:
        raise SystemExit(f"CHANGELOG.md has no section for {version}.")
    rest = changelog[match.end() :]
    following = re.search(r"^## ", rest, re.MULTILINE)
    return (rest[: following.start()] if following else rest).strip() + "\n"


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        raise SystemExit(__doc__)
    sys.stdout.write(notes(argv[0], (ROOT / "CHANGELOG.md").read_text("utf-8")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
