# SPDX-License-Identifier: AGPL-3.0-or-later
"""python -m lykoi.api.demo load [--now ISO-8601] [--scale FACTOR]"""

import argparse
import sys
from datetime import UTC, datetime

from lykoi.api.demo import DemoError, load
from lykoi.api.settings import get_settings


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="python -m lykoi.api.demo")
    commands = parser.add_subparsers(dest="command", required=True)
    loading = commands.add_parser("load", help="Load the demo into an empty database.")
    loading.add_argument(
        "--now",
        type=datetime.fromisoformat,
        default=None,
        help="Pin the demo clock (ISO 8601 with a time zone). Default: now.",
    )
    loading.add_argument("--scale", type=float, default=1.0, help="Shrink or grow the noise.")
    args = parser.parse_args(argv)

    now = args.now or datetime.now(UTC)
    if now.tzinfo is None:
        parser.error("--now needs a time zone, for example 2026-11-21T12:00:00Z")
    try:
        loaded = load(get_settings().database_url, now.astimezone(UTC), args.scale)
    except DemoError as error:
        print(error, file=sys.stderr)
        return 1
    print(f"Demo loaded: {loaded.stats.summary()}.")
    print("Demo admin token (shown once, for this demo only):")
    print(loaded.token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
