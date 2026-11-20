# SPDX-License-Identifier: AGPL-3.0-or-later
"""Encrypt source credentials at rest with a key from the environment.

The key is ``LYKOI_SECRET_KEY``: 32 random bytes, base64url. Create one with

    python -m lykoi.core.secrets generate-key

Losing the key means re-entering every source's credentials; it does not
expose them. Rotating keys is not supported yet.
"""

import json
import os
import sys
from typing import Any

from cryptography.fernet import Fernet, InvalidToken


class SecretKeyError(RuntimeError):
    pass


def _fernet(key: str | None = None) -> Fernet:
    key = key or os.environ.get("LYKOI_SECRET_KEY")
    if not key:
        raise SecretKeyError(
            "LYKOI_SECRET_KEY is not set, so source credentials cannot be stored or read."
        )
    try:
        return Fernet(key.encode())
    except ValueError as error:
        raise SecretKeyError(
            "LYKOI_SECRET_KEY is not a valid key. Generate one with: "
            "python -m lykoi.core.secrets generate-key"
        ) from error


def encrypt(secrets: dict[str, Any], key: str | None = None) -> str:
    return _fernet(key).encrypt(json.dumps(secrets).encode()).decode()


def decrypt(token: str, key: str | None = None) -> dict[str, Any]:
    try:
        value: dict[str, Any] = json.loads(_fernet(key).decrypt(token.encode()))
    except InvalidToken as error:
        raise SecretKeyError(
            "Stored credentials cannot be decrypted with the current LYKOI_SECRET_KEY."
        ) from error
    return value


def generate_key() -> str:
    return Fernet.generate_key().decode()


if __name__ == "__main__":
    if sys.argv[1:] == ["generate-key"]:
        print(generate_key())
        raise SystemExit(0)
    print(__doc__, file=sys.stderr)
    raise SystemExit(2)
