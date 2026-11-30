# SPDX-License-Identifier: AGPL-3.0-or-later
"""Certificates pasted the ways people paste them."""

import ssl
from pathlib import Path

import pytest

from lykoi.connectors.sdk import normalize_pem

# A throwaway self-signed certificate, its key discarded when it was made.
PEM = (Path(__file__).parent / "fixtures" / "test-ca.pem").read_text()


@pytest.mark.parametrize(
    "pasted",
    [
        PEM,
        PEM.replace("\n", ""),  # into a one-line field
        PEM.replace("\n", "\r\n"),  # from a Windows file
        "  " + PEM.replace("\n", " ") + "  ",  # from a terminal that wrapped it
    ],
)
def test_a_pasted_certificate_comes_back_as_pem_tls_accepts(pasted: str) -> None:
    fixed = normalize_pem(pasted)

    assert fixed == PEM
    ssl.create_default_context(cadata=fixed)  # raises if Python cannot read it


def test_a_chain_keeps_every_certificate() -> None:
    assert normalize_pem(PEM.replace("\n", "") + PEM) == PEM + PEM


@pytest.mark.parametrize(
    ("pasted", "says"),
    [
        ("https://wazuh.example:55000", "from -----BEGIN CERTIFICATE-----"),
        ("-----BEGIN PRIVATE KEY-----AAAA-----END PRIVATE KEY-----", "not a private key"),
        ("-----BEGIN CERTIFICATE-----not*base64-----END CERTIFICATE-----", "not base64"),
    ],
)
def test_what_is_not_a_certificate_is_refused_with_a_reason(pasted: str, says: str) -> None:
    with pytest.raises(ValueError, match=says):
        normalize_pem(pasted)
