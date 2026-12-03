# SPDX-License-Identifier: AGPL-3.0-or-later
"""Refuse to release a tag that is not the workspace's version.

    python scripts/check_release_tag.py v0.1.0-rc.5

The tag ``v0.1.0-rc.5`` is the Python version ``0.1.0rc5``; ``v0.1.0`` is ``0.1.0``.
"""

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TAG = re.compile(r"^v(\d+\.\d+\.\d+)(?:-(a|b|rc)\.(\d+))?$")


def expected(tag: str) -> str:
    match = TAG.match(tag)
    if not match:
        raise SystemExit(f"{tag} is not a release tag such as v0.1.0 or v0.1.0-rc.5.")
    base, kind, number = match.groups()
    return f"{base}{kind}{number}" if kind else base


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        raise SystemExit(__doc__)
    want = expected(argv[0])
    root = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))
    paths = ["pyproject.toml"] + [
        f"{member}/pyproject.toml" for member in root["tool"]["uv"]["workspace"]["members"]
    ]
    wrong = {}
    for path in paths:
        version = tomllib.loads((ROOT / path).read_text("utf-8"))["project"]["version"]
        if version != want:
            wrong[path] = version
    if wrong:
        print(f"The tag {argv[0]} needs version {want} everywhere. Set it in:", file=sys.stderr)
        for path, version in wrong.items():
            print(f"  {path} (now {version})", file=sys.stderr)
        return 1
    print(f"{argv[0]} matches version {want}.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
