# SPDX-License-Identifier: AGPL-3.0-or-later
"""Settings and credentials for the Wazuh connector."""

from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, SecretStr, field_validator

from lykoi.connectors.sdk import normalize_pem


class WazuhConfig(BaseModel):
    """Where the Wazuh server API and indexer are, and what to collect. Not secret."""

    model_config = ConfigDict(extra="forbid")

    manager_url: HttpUrl = Field(
        title="Wazuh API URL",
        description="Wazuh server API, for example https://wazuh.manager:55000.",
    )
    indexer_url: HttpUrl = Field(
        title="Wazuh indexer URL",
        description="Wazuh indexer, for example https://wazuh.indexer:9200.",
    )
    manager_username: str = Field(
        title="API user", min_length=1, description="API user. Read-only permissions are enough."
    )
    indexer_username: str = Field(
        title="Indexer user", min_length=1, description="Indexer user with read access to wazuh-*."
    )
    instance: str | None = Field(
        title="Deployment label",
        default=None,
        max_length=200,
        description=(
            "Label for this Wazuh deployment, used in entity identifiers. Defaults to the "
            "manager URL's host and port. Set it if two deployments could share a URL."
        ),
    )
    network_scope: str | None = Field(
        title="Network of the agents",
        default=None,
        pattern=r"^[a-z0-9][a-z0-9:._/-]{0,127}$",
        description=(
            "Where the agents' private addresses live, if they share one network with "
            "another source, for example aws:subnet-0abc for an AWS subnet. Leave empty "
            "and they stay in this deployment's own network, never joined to another's."
        ),
    )
    ca_cert_pem: str | None = Field(
        title="CA certificate (PEM)",
        default=None,
        description="PEM of the CA that signed the TLS certificates.",
    )

    @field_validator("ca_cert_pem")
    @classmethod
    def _well_formed(cls, value: str | None) -> str | None:
        # Pasted into a one-line field, a PEM loses its line breaks, and TLS then fails.
        return normalize_pem(value) if value and value.strip() else None

    verify_tls: bool = Field(
        title="Verify the TLS certificate",
        default=True,
        description=(
            "Turn off only for labs with self-signed certificates. Shown in the source status."
        ),
    )
    min_alert_level: int = Field(
        title="Lowest alert level",
        default=7,
        ge=0,
        le=16,
        description=(
            "Ignore alerts below this rule level, except logins, failed logins and account "
            "changes, which correlation needs whatever their level."
        ),
    )
    ignore_rule_ids: list[str] = Field(
        title="Rules to ignore",
        default_factory=list,
        max_length=500,
        description="Alert rules to skip, for noise that is known and accepted (for example 510).",
    )
    initial_lookback_hours: int = Field(
        title="First collection reads back (hours)",
        default=24,
        ge=1,
        le=720,
        description="How far back the first collection reads alerts.",
    )
    agent_address: str | None = Field(
        title="Address agents connect to",
        default=None,
        max_length=253,
        pattern=r"^[A-Za-z0-9]([A-Za-z0-9.:-]*[A-Za-z0-9])?$",
        description=(
            "The host name or IP address agents reach the Wazuh manager at, on ports 1514 "
            "and 1515. Used in the enrolment commands."
        ),
    )
    agent_version: str | None = Field(
        title="Agent version",
        default=None,
        pattern=r"^\d+\.\d+\.\d+$",
        description="The Wazuh agent version to install, never newer than the manager.",
    )
    dashboard_url: HttpUrl | None = Field(
        title="Wazuh dashboard URL",
        default=None,
        description="Where people open the Wazuh dashboard, for links from Lykoi to it.",
    )
    page_size: int = Field(
        default=500, ge=10, le=5000, title="Page size", description="Items per API request."
    )

    @property
    def instance_id(self) -> str:
        return self.instance or (urlsplit(str(self.manager_url)).netloc)

    @property
    def scope(self) -> str:
        """The network private addresses are identified in (ADR 0015)."""
        return self.network_scope or f"wazuh:{self.instance_id}"


class WazuhSecrets(BaseModel):
    model_config = ConfigDict(extra="forbid")

    manager_password: SecretStr = Field(title="API password")
    indexer_password: SecretStr = Field(title="Indexer password")
    enrolment_password: SecretStr | None = Field(
        title="Agent enrolment password",
        default=None,
        description="The manager's authd password, for the enrolment commands. Optional.",
    )
