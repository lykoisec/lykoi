# SPDX-License-Identifier: AGPL-3.0-or-later
"""Collect CISA KEV and FIRST EPSS (ADR 0017)."""

import csv
import gzip
import io
import json
from collections.abc import AsyncIterator, Iterable
from datetime import UTC, date, datetime
from importlib.metadata import version as package_version
from typing import Any, ClassVar

import httpx
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, JsonValue

from lykoi.connectors.sdk import (
    CheckFailed,
    CheckResult,
    ConnectorInfo,
    CveFact,
    IntelSource,
    RawRecord,
)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
# EPSS rows travel in records of this many, so 400,000 scores are not 400,000 records.
EPSS_BATCH = 5000
MAX_DOWNLOAD = 64 * 1024 * 1024


class IntelFeedsSettings(BaseModel):
    """Which public feeds to read. Both are on by default and need no key."""

    model_config = ConfigDict(extra="forbid")

    kev: bool = Field(
        default=True,
        title="CISA KEV",
        description="CVEs exploited in the wild: they count as critical wherever found.",
    )
    epss: bool = Field(
        default=True,
        title="FIRST EPSS",
        description="Each CVE's probability of exploitation: 0.5 or more counts as high.",
    )
    kev_url: HttpUrl = Field(default=HttpUrl(KEV_URL), title="KEV URL", description="For mirrors.")
    epss_url: HttpUrl = Field(
        default=HttpUrl(EPSS_URL), title="EPSS URL", description="For mirrors."
    )


def _date(value: Any) -> date | None:
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        return None


class IntelFeedsConnector(IntelSource):
    info: ClassVar[ConnectorInfo] = ConnectorInfo(
        name="intel",
        version=package_version("lykoi-connector-intel"),
        supported_source_versions=">=0",
        display_name="Threat intelligence feeds",
        description="CISA KEV and FIRST EPSS: which CVEs are being exploited, and how likely.",
    )
    config_model: ClassVar[type[BaseModel]] = IntelFeedsSettings
    transport: httpx.AsyncBaseTransport | None = None
    """For tests: answer requests without the network."""

    @property
    def settings(self) -> IntelFeedsSettings:
        config = self.config
        return config if isinstance(config, IntelFeedsSettings) else IntelFeedsSettings()

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=self.transport,
            timeout=httpx.Timeout(60.0),
            follow_redirects=True,
            headers={"User-Agent": "lykoi-intel"},
        )

    async def _get(self, client: httpx.AsyncClient, url: str) -> bytes:
        response = await client.get(url)
        if response.status_code != 200:
            raise CheckFailed("unreachable", f"{url} answered HTTP {response.status_code}.")
        if len(response.content) > MAX_DOWNLOAD:
            raise ValueError(f"{url} is larger than Lykoi accepts.")
        return response.content

    async def check(self) -> CheckResult:
        async with self._client() as client:
            try:
                response = await client.get(str(self.settings.kev_url))
            except httpx.HTTPError as error:
                raise CheckFailed("unreachable", "Could not reach CISA's KEV feed.") from error
        if response.status_code != 200:
            raise CheckFailed(
                "unreachable", f"CISA's KEV feed answered HTTP {response.status_code}."
            )
        version = str(response.json().get("catalogVersion") or "")
        return CheckResult(detail=f"CISA KEV {version}.".replace(" .", "."), source_version=None)

    async def collect(self, *, since: datetime | None = None) -> AsyncIterator[RawRecord]:
        """Every KEV entry, then EPSS scores in batches. Each collection is whole."""
        now = datetime.now(UTC)
        async with self._client() as client:
            if self.settings.kev:
                catalogue = json.loads(await self._get(client, str(self.settings.kev_url)))
                for entry in catalogue.get("vulnerabilities") or []:
                    if isinstance(entry, dict):
                        yield RawRecord(
                            source="intel",
                            kind="kev",
                            observed_at=now,
                            data={
                                "cve": str(entry.get("cveID") or ""),
                                "added": str(entry.get("dateAdded") or ""),
                                "ransomware": str(entry.get("knownRansomwareCampaignUse") or ""),
                            },
                        )
            if self.settings.epss:
                for rows in epss_batches(await self._get(client, str(self.settings.epss_url))):
                    yield RawRecord(
                        source="intel", kind="epss", observed_at=now, data={"rows": rows}
                    )

    def cve_facts(self, record: RawRecord) -> Iterable[CveFact]:
        data: dict[str, Any] = record.data
        if record.kind == "kev":
            return [
                CveFact(
                    cve=str(data["cve"]),
                    kev=True,
                    kev_added=_date(data.get("added")),
                    ransomware=str(data.get("ransomware")).lower() == "known",
                )
            ]
        if record.kind == "epss":
            facts = []
            for cve, score, percentile in data.get("rows") or []:
                try:
                    facts.append(
                        CveFact(cve=str(cve), epss=float(score), epss_percentile=float(percentile))
                    )
                except ValueError:
                    continue  # one odd row never costs the rest
            return facts
        return []


def epss_batches(content: bytes) -> Iterable[list[JsonValue]]:
    """EPSS's CSV, gzipped or not: a ``#model_version`` comment, a header, then
    ``cve,epss,percentile`` rows."""
    raw = gzip.decompress(content) if content[:2] == b"\x1f\x8b" else content
    lines = (line for line in io.StringIO(raw.decode("utf-8")) if not line.startswith("#"))
    batch: list[JsonValue] = []
    for row in csv.DictReader(lines):
        batch.append([row.get("cve"), row.get("epss"), row.get("percentile")])
        if len(batch) >= EPSS_BATCH:
            yield batch
            batch = []
    if batch:
        yield batch
