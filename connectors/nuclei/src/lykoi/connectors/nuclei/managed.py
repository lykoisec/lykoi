# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a Nuclei source scans, and one runner job's parameters (ADR 0013, ADR 0016)."""

import re
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, IPvAnyAddress

# A host name or address, optionally with a port: never starts with "-", so it can
# never become an option, and holds no spaces or shell characters.
_HOST = re.compile(r"^[A-Za-z0-9\[](?:[A-Za-z0-9.:\-\[\]]{0,252})$")


def _target(value: str) -> str:
    value = value.strip()
    if len(value) > 2048:
        raise ValueError("A target is at most 2048 characters.")
    if "://" in value:
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.hostname or value.startswith("-"):
            raise ValueError("A URL target is http:// or https:// with a host name.")
        if any(c.isspace() for c in value):
            raise ValueError("A URL target holds no spaces.")
        return value
    if not _HOST.match(value):
        raise ValueError(
            "Not a target. Use a URL (https://shop.example.com) or a host name or "
            "address with an optional port (shop.example.com, 203.0.113.7:8443)."
        )
    return value


Target = Annotated[str, AfterValidator(_target)]
Scope = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9:._/-]{0,127}$")]


class NucleiSettings(BaseModel):
    """A Nuclei source. Targets only matter in Managed mode; imports ignore them."""

    model_config = ConfigDict(extra="forbid")

    targets: list[Target] = Field(
        default_factory=list,
        max_length=100,
        title="Targets to scan",
        description="URLs or host names you are allowed to scan, separated by commas, for "
        "example https://shop.example.com, api.example.com:8443. Only these are scanned.",
    )
    network_scope: Scope | None = Field(
        default=None,
        title="Network of the targets",
        description="Where the private addresses Nuclei reaches live, if another source "
        "sees the same network, for example aws:subnet-0abc. Leave empty and they stay "
        "in this source's own network.",
    )
    # Optional, and nullable for it: the portal requires every managed setting that is not.
    scanner_addresses: list[IPvAnyAddress] | None = Field(
        default=None,
        max_length=16,
        title="Addresses the scans come from",
        description="Only behind NAT: the addresses the targets see the scans come from. "
        "Lykoi finds the runner's own address by itself, and marks what other sources see "
        "from these during a scan as its own scan, never an attack.",
    )


class NucleiJob(BaseModel):
    """One runner job: one target."""

    model_config = ConfigDict(extra="forbid")

    target: Target
