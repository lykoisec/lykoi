# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a managed Trivy source scans, and one runner job's parameters (ADR 0013)."""

import re
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

# A container image reference: optional registry (host[:port]), path, then :tag and/or
# @sha256:digest. It never starts with "-", so it can never become an option.
_LABEL = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?"
_DOMAIN = rf"(?:{_LABEL}(?:\.{_LABEL})*(?::[0-9]{{1,5}})?/)?"
_PATH = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*"
_TAG = r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?"
_DIGEST = r"(?:@sha256:[0-9a-f]{64})?"
IMAGE_REFERENCE = re.compile(f"^{_DOMAIN}{_PATH}{_TAG}{_DIGEST}$")


def _reference(value: str) -> str:
    value = value.strip()
    if len(value) > 255 or not IMAGE_REFERENCE.match(value):
        raise ValueError(
            "Not an image reference. Use the form registry/name:tag, for example "
            "ghcr.io/acme/web:1.4 or nginx:1.27."
        )
    return value


ImageReference = Annotated[str, AfterValidator(_reference)]


class TrivySettings(BaseModel):
    """A Trivy source. Images only matter in Managed mode; imports ignore them."""

    model_config = ConfigDict(extra="forbid")

    images: list[ImageReference] = Field(
        default_factory=list,
        max_length=100,
        title="Images to scan",
        description="Separated by commas, for example nginx:1.27, ghcr.io/acme/web:1.4. "
        "Public registries only for now.",
    )


class TrivyJob(BaseModel):
    """One runner job: one image."""

    model_config = ConfigDict(extra="forbid")

    image: ImageReference
