# SPDX-License-Identifier: AGPL-3.0-or-later
"""Threat intelligence sources: indicators and CVE facts, never entities (ADR 0017).

An :class:`IntelSource` collects like a Connect source, but each record is read as
indicators (``indicators``) and facts about CVEs (``cve_facts``). The core keeps
them in their own tables and matches the indicators against the entities other
sources reported. Each match comes back to the source as a ``match`` record,
which this base class turns into a finding on that entity: an intelligence
connector only has to read its feeds.
"""

import re
from collections.abc import Iterable
from datetime import date
from typing import Any, ClassVar, Literal

from py_ocsf_models.events.findings.activity_id import ActivityID
from py_ocsf_models.events.findings.detection_finding import DetectionFinding
from py_ocsf_models.events.findings.detection_finding_type_id import DetectionFindingTypeID
from py_ocsf_models.events.findings.severity_id import SeverityID
from py_ocsf_models.events.findings.status_id import StatusID
from py_ocsf_models.objects.analytic import Analytic
from py_ocsf_models.objects.finding_info import FindingInformation
from py_ocsf_models.objects.metadata import Metadata
from py_ocsf_models.objects.product import Product
from py_ocsf_models.objects.remediation import Remediation
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

from lykoi.connectors.sdk.connector import ApiSource
from lykoi.connectors.sdk.models import (
    EntityKind,
    EntityRef,
    Identifier,
    RawRecord,
    RelationshipRef,
)

INDICATOR_TYPE = "Indicator match"
"""``finding_info.types`` of a match: the core treats these findings as states, open
while the feed lists the indicator (ADR 0017)."""

MATCHED_KINDS: dict[str, EntityKind] = {
    "ip": EntityKind.IP,
    "fqdn": EntityKind.DOMAIN,
    "url_origin": EntityKind.WEB_APP,
    "sha256": EntityKind.FILE,
}
"""The identifier schemes an indicator can be, and the kind each one names."""

CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Indicator(_Frozen):
    """Something a feed says is malicious, by the identifier it would match."""

    identifier: Identifier
    feed: str = Field(min_length=1, max_length=100)
    """Where it comes from, for example ``ThreatFox``."""
    threat: str = Field(min_length=1, max_length=200)
    """What it is, for example ``Cobalt Strike C2``. From the feed, so untrusted."""
    confidence: int = Field(default=50, ge=0, le=100)
    reference: str | None = Field(default=None, max_length=2048)
    url: str | None = Field(default=None, max_length=2048)
    """For a URL indicator matched by its host: the URL itself, to explain the match."""
    first_seen: AwareDatetime | None = None

    @field_validator("identifier")
    @classmethod
    def _matchable(cls, identifier: Identifier) -> Identifier:
        if identifier.scheme not in MATCHED_KINDS:
            raise ValueError(f"an indicator is one of {sorted(MATCHED_KINDS)}")
        return identifier


class CveFact(_Frozen):
    """What a feed knows about one CVE. Facts from several feeds about one CVE merge."""

    cve: str
    kev: bool | None = None
    """In CISA's catalogue of known exploited vulnerabilities."""
    kev_added: date | None = None
    ransomware: bool | None = None
    """Known to be used in ransomware campaigns."""
    epss: float | None = Field(default=None, ge=0, le=1)
    """FIRST's probability of exploitation in the next 30 days."""
    epss_percentile: float | None = Field(default=None, ge=0, le=1)

    @field_validator("cve")
    @classmethod
    def _cve(cls, value: str) -> str:
        value = value.strip().upper()
        if not CVE_ID.match(value):
            raise ValueError("not a CVE ID")
        return value


SEVERITY = [(80, SeverityID.High), (50, SeverityID.Medium), (0, SeverityID.Low)]
WORDS: dict[str, str] = {
    "ip": "address",
    "fqdn": "domain",
    "url_origin": "web application",
    "sha256": "file",
}


class IntelSource(ApiSource):
    """A source of indicators and CVE facts (ADR 0017). Each collection is the whole state
    of what the source lists, so ``full_state`` is always true."""

    full_state: ClassVar[bool] = True

    def indicators(self, record: RawRecord) -> Iterable[Indicator]:
        """The indicators one collected record holds. Most feeds yield one per record."""
        return []

    def cve_facts(self, record: RawRecord) -> Iterable[CveFact]:
        """The CVE facts one collected record holds."""
        return []

    # A match is the core's record of an indicator found on an entity. The finding and
    # its entity follow from it, the same for every intelligence source.

    def entities(self, record: RawRecord) -> Iterable[EntityRef | RelationshipRef]:
        if record.kind != "match":
            return []
        data: dict[str, Any] = record.data
        identifier = Identifier.model_validate(data["identifier"])
        return [
            EntityRef(
                kind=MATCHED_KINDS[identifier.scheme],
                identifiers=(identifier,),
                display_name=identifier.value,
            )
        ]

    def normalize(self, record: RawRecord) -> Iterable[BaseModel]:
        if record.kind != "match":
            return []
        data: dict[str, Any] = record.data
        identifier = Identifier.model_validate(data["identifier"])
        feed, threat = str(data["feed"]), str(data["threat"])
        word = WORDS[identifier.scheme]
        confidence = int(data.get("confidence") or 0)
        severity = next(s for floor, s in SEVERITY if confidence >= floor)
        reference = data.get("reference")
        url = data.get("url")
        title = f"Known malicious {word}: {identifier.value} ({feed}: {threat})"
        if url:
            title = f"{word.capitalize()} hosts a known malicious URL ({feed}: {threat})"
        return [
            DetectionFinding(
                metadata=Metadata(
                    product=Product(vendor_name=feed, name=feed), log_provider=self.info.name
                ),
                activity_id=ActivityID.Create,
                type_uid=DetectionFindingTypeID.Create,
                severity_id=severity,
                status_id=StatusID.New,
                time=int(record.observed_at.timestamp() * 1000),
                time_dt=record.observed_at,
                finding_info=FindingInformation(
                    uid=f"{feed}:{identifier.scheme}:{identifier.value}"[:500],
                    title=title[:1000],
                    desc=(f"{feed} lists {url or identifier.value} as {threat}.")[:4000],
                    types=[INDICATOR_TYPE],
                    # One problem per feed and threat: "ThreatFox: Cobalt Strike C2".
                    analytic=Analytic(
                        uid=f"indicator:{feed}:{threat}"[:300],
                        name=f"{feed}: {threat}",
                        type="Rule",
                        type_id=1,
                    ),
                ),
                message=title[:1000],
                remediation=Remediation(
                    desc="Check what talked to it, and block it if nothing should.",
                    references=[str(reference)] if reference else None,
                ),
                unmapped={"confidence": confidence, "indicator": identifier.value, "url": url},
            )
        ]


def match_record(indicator: Indicator, kind: Literal["match"] = "match") -> dict[str, Any]:
    """The data of a ``match`` record for an indicator found on an entity."""
    return {
        "identifier": indicator.identifier.model_dump(),
        "feed": indicator.feed,
        "threat": indicator.threat,
        "confidence": indicator.confidence,
        "reference": indicator.reference,
        "url": indicator.url,
    }
