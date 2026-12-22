# SPDX-License-Identifier: AGPL-3.0-or-later
"""abuse.ch ThreatFox and URLhaus: indicators, with the team's own Auth-Key (ADR 0017).

Each collection downloads both feeds' full exports, a few megabytes zipped each, and
reads them line by line. Lykoi keeps the indicators it can match (addresses, domains,
URL hosts, SHA-256 hashes) and marks the entities other sources reported.

The exports take the Auth-Key in their URL. Those URLs never go through an HTTP client
that logs requests, and never into an error message.
"""

import csv
import io
import ipaddress
import zipfile
from collections.abc import AsyncIterator, Iterable, Iterator
from datetime import UTC, datetime
from importlib.metadata import version as package_version
from typing import Any, ClassVar, cast
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, JsonValue, SecretStr

from lykoi.connectors.sdk import (
    CheckFailed,
    CheckResult,
    ConnectorInfo,
    Identifier,
    Indicator,
    IntelSource,
    RawRecord,
)

THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"
THREATFOX_EXPORT = "https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip"
URLHAUS_EXPORT = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.csv.zip"
TERMS = "https://abuse.ch/terms-of-use/"
BATCH = 5000
MAX_DOWNLOAD = 64 * 1024 * 1024
MAX_UNZIPPED = 512 * 1024 * 1024
TIMEOUT = httpx.Timeout(120.0, connect=15.0)
# Confidence of a URLhaus URL: one that serves malware now, or did in the last 90 days.
URLHAUS_CONFIDENCE = {"online": 80, "offline": 50}
THREAT_WORDS = {
    "botnet_cc": "C2",
    "payload_delivery": "payload delivery",
    "payload": "payload",
    "cc_skimming": "card skimming",
    "malware_download": "malware download",
}


class AbuseChSettings(BaseModel):
    """Which abuse.ch feeds to read."""

    model_config = ConfigDict(extra="forbid")

    threatfox: bool = Field(
        default=True,
        title="ThreatFox",
        description="Command-and-control servers, payload hosts and malware hashes.",
    )
    urlhaus: bool = Field(
        default=True,
        title="URLhaus",
        description="Hosts of URLs that serve malware now or did in the last 90 days.",
    )


class AbuseChSecrets(BaseModel):
    model_config = ConfigDict(extra="forbid")

    auth_key: SecretStr = Field(
        title="Auth-Key",
        description=(
            "From https://auth.abuse.ch. Free for non-commercial use; commercial use may "
            f"need a subscription ({TERMS})."
        ),
    )


def _time(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.removesuffix(" UTC")).replace(tzinfo=UTC)
    except ValueError:
        return None


def _host(url: str) -> Identifier:
    """The indicator a URL's host would match: its address or its domain."""
    host = urlsplit(url.strip()).hostname or ""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if "." not in host:
            raise ValueError("not a host name") from None
        return Identifier(scheme="fqdn", value=host)
    return Identifier(scheme="ip", value=host)  # a private one raises: nobody else's


def _threatfox(row: list[Any]) -> Indicator | None:
    value, kind, threat_type, malware, confidence, first_seen, ioc_id = (str(v) for v in row)
    url = None
    match kind:
        case "ip:port":
            identifier = Identifier(scheme="ip", value=value.rpartition(":")[0].strip("[]"))
        case "domain":
            identifier = Identifier(scheme="fqdn", value=value)
        case "url":
            identifier, url = _host(value), value
        case "sha256_hash":
            identifier = Identifier(scheme="sha256", value=value)
        case _:
            return None  # MD5 and SHA-1: nothing in Lykoi is named by them
    if malware in ("", "None"):
        malware = "Unknown malware"
    return Indicator(
        identifier=identifier,
        feed="ThreatFox",
        threat=f"{malware} {THREAT_WORDS.get(threat_type, threat_type.replace('_', ' '))}"[:200],
        confidence=max(0, min(100, int(confidence or 50))),
        reference=f"https://threatfox.abuse.ch/ioc/{int(ioc_id)}/",
        url=url,
        first_seen=_time(first_seen),
    )


def _urlhaus(row: list[Any]) -> Indicator:
    url, status, threat, link, added = (str(v) for v in row)
    return Indicator(
        identifier=_host(url),
        feed="URLhaus",
        threat=THREAT_WORDS.get(threat, threat.replace("_", " ")).capitalize()[:200],
        confidence=URLHAUS_CONFIDENCE.get(status, 50),
        reference=link if link.startswith("https://urlhaus.abuse.ch/") else None,
        url=url[:2048],
        first_seen=_time(added),
    )


def export_rows(content: bytes) -> Iterator[dict[str, str]]:
    """An abuse.ch CSV export, zipped: ``#`` comments, the last of them the header."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(content))
    except zipfile.BadZipFile as error:
        raise CheckFailed(
            "invalid_response", "abuse.ch sent an export that is not a zip."
        ) from error
    members = archive.infolist()
    if len(members) != 1 or members[0].file_size > MAX_UNZIPPED:
        raise CheckFailed("invalid_response", "abuse.ch sent an export Lykoi does not expect.")
    with archive.open(members[0]) as raw:
        header: list[str] = []
        lines = io.TextIOWrapper(raw, encoding="utf-8", errors="replace", newline="")
        data: list[str] = []
        for line in lines:
            if line.startswith("#"):
                comment = line.lstrip("#").strip()
                if comment.startswith(('"', "id,")):
                    header = next(csv.reader([comment], skipinitialspace=True))
                continue
            data.append(line)
            if len(data) >= BATCH:
                yield from _rows(header, data)
                data = []
        yield from _rows(header, data)


def _rows(header: list[str], lines: list[str]) -> Iterator[dict[str, str]]:
    for values in csv.reader(lines, skipinitialspace=True):
        if len(values) == len(header):
            yield dict(zip(header, values, strict=True))


class AbuseChConnector(IntelSource):
    info: ClassVar[ConnectorInfo] = ConnectorInfo(
        name="abusech",
        version=package_version("lykoi-connector-intel"),
        supported_source_versions=">=0",
        display_name="abuse.ch",
        description="ThreatFox and URLhaus: known malicious addresses, domains and files.",
    )
    config_model: ClassVar[type[BaseModel]] = AbuseChSettings
    secrets_model: ClassVar[type[BaseModel]] = AbuseChSecrets
    transport: httpx.AsyncBaseTransport | None = None
    """For tests: answer requests without the network."""

    @property
    def settings(self) -> AbuseChSettings:
        return cast(AbuseChSettings, self.config)

    @property
    def _key(self) -> str:
        return cast(AbuseChSecrets, self.secrets).auth_key.get_secret_value().strip()

    async def _send(self, request: httpx.Request, what: str) -> bytes:
        """One request straight through the transport: no client logs its URL."""
        request.headers["User-Agent"] = "lykoi-intel"
        request.extensions["timeout"] = TIMEOUT.as_dict()
        own = self.transport is None
        transport = self.transport or httpx.AsyncHTTPTransport(retries=2)
        try:
            response = await transport.handle_async_request(request)
            try:
                if response.status_code in (401, 403):
                    raise CheckFailed("auth", f"abuse.ch refused the Auth-Key ({what}).")
                if response.status_code != 200:
                    raise CheckFailed(
                        "unreachable", f"abuse.ch {what} answered HTTP {response.status_code}."
                    )
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_DOWNLOAD:
                        raise CheckFailed("invalid_response", f"abuse.ch {what} is too large.")
                return bytes(body)
            finally:
                await response.aclose()
        except httpx.HTTPError:
            # The error may carry the URL, and with it the key: say what failed, not where.
            raise CheckFailed("unreachable", f"Could not reach abuse.ch {what}.") from None
        finally:
            if own:
                await transport.aclose()

    async def check(self) -> CheckResult:
        """Ask ThreatFox about an address nobody lists: proves the key, downloads nothing."""
        body = await self._send(
            httpx.Request(
                "POST",
                THREATFOX_API,
                headers={"Auth-Key": self._key},
                json={"query": "search_ioc", "search_term": "192.0.2.1", "exact_match": True},
            ),
            "ThreatFox",
        )
        if b"query_status" not in body:
            raise CheckFailed("invalid_response", "ThreatFox answered something unexpected.")
        return CheckResult(detail="abuse.ch accepted the Auth-Key.", source_version=None)

    async def _export(self, template: str, what: str) -> bytes:
        return await self._send(httpx.Request("GET", template.format(key=self._key)), what)

    async def collect(self, *, since: datetime | None = None) -> AsyncIterator[RawRecord]:
        """Both full exports, in records of ``BATCH`` rows. Each collection is whole."""
        now = datetime.now(UTC)
        if self.settings.threatfox:
            rows = (
                [
                    r.get("ioc_value"),
                    r.get("ioc_type"),
                    r.get("threat_type"),
                    r.get("malware_printable"),
                    r.get("confidence_level"),
                    r.get("first_seen_utc"),
                    r.get("ioc_id"),
                ]
                for r in export_rows(await self._export(THREATFOX_EXPORT, "ThreatFox export"))
            )
            for batch in _batches(rows):
                yield RawRecord(source="abusech", kind="threatfox", observed_at=now, data=batch)
        if self.settings.urlhaus:
            rows = (
                [
                    r.get("url"),
                    r.get("url_status"),
                    r.get("threat"),
                    r.get("urlhaus_link"),
                    r.get("dateadded"),
                ]
                for r in export_rows(await self._export(URLHAUS_EXPORT, "URLhaus export"))
            )
            for batch in _batches(rows):
                yield RawRecord(source="abusech", kind="urlhaus", observed_at=now, data=batch)

    def indicators(self, record: RawRecord) -> Iterable[Indicator]:
        read = {"threatfox": _threatfox, "urlhaus": _urlhaus}.get(record.kind)
        if read is None:
            return []
        found = []
        for row in cast(dict[str, Any], record.data).get("rows") or []:
            try:
                indicator = read(row)
            except (ValueError, TypeError):
                continue  # a private address, an odd line: never the rest of the batch
            if indicator is not None:
                found.append(indicator)
        return found


def _batches(rows: Iterable[list[str | None]]) -> Iterator[dict[str, JsonValue]]:
    batch: list[JsonValue] = []
    for row in rows:
        batch.append(cast(JsonValue, row))
        if len(batch) >= BATCH:
            yield {"rows": batch}
            batch = []
    if batch:
        yield {"rows": batch}
