# SPDX-License-Identifier: AGPL-3.0-or-later
"""PEM certificates as people paste them: into a one-line field, from a terminal or a
Windows file. The line breaks a PEM needs are often lost on the way."""

import base64
import binascii
import re

_BLOCK = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.DOTALL)


def normalize_pem(text: str) -> str:
    """The certificates in ``text`` as well-formed PEM, one block after another.

    Raises ValueError when there is no certificate, or a block's body is not base64.
    """
    blocks = []
    for label, body in _BLOCK.findall(text):
        if label != "CERTIFICATE":
            raise ValueError(f"Paste certificates only, not a {label.lower()}.")
        compact = re.sub(r"\s+", "", body)
        try:
            base64.b64decode(compact, validate=True)
        except binascii.Error:
            raise ValueError("The certificate is damaged: its body is not base64.") from None
        lines = [compact[i : i + 64] for i in range(0, len(compact), 64)]
        blocks.append(
            "\n".join(["-----BEGIN CERTIFICATE-----", *lines, "-----END CERTIFICATE-----"])
        )
    if not blocks:
        raise ValueError(
            "Paste the whole certificate, from -----BEGIN CERTIFICATE----- to "
            "-----END CERTIFICATE-----."
        )
    return "\n".join(blocks) + "\n"
