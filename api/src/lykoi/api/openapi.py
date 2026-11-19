# SPDX-License-Identifier: AGPL-3.0-or-later
"""Print the OpenAPI schema. The committed copy lives in api/openapi.json (ADR 0005).

uv run python -m lykoi.api.openapi > api/openapi.json
"""

import json
from typing import Any

from lykoi.api.app import create_app


def schema() -> dict[str, Any]:
    return create_app().openapi()


def render() -> str:
    return json.dumps(schema(), indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    print(render(), end="")
