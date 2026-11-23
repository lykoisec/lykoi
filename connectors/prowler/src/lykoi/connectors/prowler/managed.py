# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a managed Prowler source scans, and one runner job's parameters (ADR 0013).

Lykoi never holds AWS credentials: the runner reads them from where it runs (an
instance or task role, a mounted read-only profile). A source can name a role for
the runner to assume, to scan another account.
"""

import re
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

# Patterns are anchored and never allow a leading "-", so no value can become an option.
REGION = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d{1,2}$")
ROLE_ARN = re.compile(r"^arn:aws(?:-[a-z]+)*:iam::\d{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$")
EXTERNAL_ID = re.compile(r"^[A-Za-z0-9+=,.@:/_][A-Za-z0-9+=,.@:/_-]{1,1223}$")


def _checked(pattern: re.Pattern[str], message: str) -> AfterValidator:
    def check(value: str) -> str:
        value = value.strip()
        if not pattern.match(value):
            raise ValueError(message)
        return value

    return AfterValidator(check)


Region = Annotated[str, _checked(REGION, "Not an AWS region, for example eu-west-1.")]
RoleArn = Annotated[
    str,
    _checked(ROLE_ARN, "Not an IAM role ARN, for example arn:aws:iam::123456789012:role/Audit."),
]
ExternalId = Annotated[
    str, _checked(EXTERNAL_ID, "An external ID is 2 to 1224 letters, digits or +=,.@:/_-.")
]


class ProwlerSettings(BaseModel):
    """A Prowler source. Only Managed mode reads these; imports ignore them."""

    model_config = ConfigDict(extra="forbid")

    regions: list[Region] | None = Field(
        default=None,
        max_length=40,
        title="Regions",
        description="Separated by commas, for example eu-west-1, us-east-1. "
        "Empty scans every region enabled in the account.",
    )
    role_arn: RoleArn | None = Field(
        default=None,
        title="Role to assume",
        description="To scan another account: a read-only role there that the runner's own "
        "credentials can assume. Empty scans the runner's own account.",
    )
    external_id: ExternalId | None = Field(
        default=None,
        title="External ID",
        description="If the role's trust policy asks for one.",
    )

    @model_validator(mode="after")
    def _external_id_needs_a_role(self) -> "ProwlerSettings":
        if self.external_id and not self.role_arn:
            raise ValueError("An external ID only applies with a role to assume.")
        return self


class ProwlerJob(ProwlerSettings):
    """One runner job: one AWS account, as the source describes it."""
