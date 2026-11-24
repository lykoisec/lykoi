# SPDX-License-Identifier: AGPL-3.0-or-later
"""abuse.ch ThreatFox and URLhaus against invented exports in the real format.

The fixtures copy the structure of the full CSV exports of 24 November 2026 (comment
header, columns, quoting); every value in them is invented, on documentation ranges
and ``example`` domains, because abuse.ch data is not licensed for redistribution.
"""

import asyncio
import io
import json
import zipfile
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from lykoi.connectors.intel import AbuseChConnector
from lykoi.connectors.intel.abusech import (
    THREATFOX_API,
    THREATFOX_EXPORT,
    URLHAUS_EXPORT,
    export_rows,
)
from lykoi.connectors.sdk import CheckFailed, Indicator, IntelSource, RawRecord

FIXTURES = Path(__file__).parent / "fixtures"
KEY = "0123456789abcdef0123456789abcdef0123456789abcdef"


def zipped(name: str, member: str = "full.csv") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(member, (FIXTURES / name).read_text())
    return buffer.getvalue()


def abusech(status: int = 200, seen: list[httpx.Request] | None = None) -> httpx.MockTransport:
    def answer(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        if status != 200:
            return httpx.Response(status)
        url = str(request.url)
        if url == THREATFOX_EXPORT.format(key=KEY):
            return httpx.Response(200, content=zipped("threatfox.csv"))
        if url == URLHAUS_EXPORT.format(key=KEY):
            return httpx.Response(200, content=zipped("urlhaus.csv", "csv.txt"))
        if url == THREATFOX_API and request.headers.get("Auth-Key") == KEY:
            return httpx.Response(200, json={"query_status": "no_result", "data": None})
        return httpx.Response(401)

    return httpx.MockTransport(answer)


def connector(transport: httpx.MockTransport | None = None, **config: bool) -> AbuseChConnector:
    c = AbuseChConnector.build(config, {"auth_key": KEY})
    c.transport = transport or abusech()
    return c


def collected(c: AbuseChConnector) -> list[RawRecord]:
    async def run() -> list[RawRecord]:
        return [r async for r in c.collect()]

    return asyncio.run(run())


def indicators(c: AbuseChConnector) -> dict[tuple[str, str, str], Indicator]:
    return {
        (i.feed, i.identifier.scheme, i.identifier.value): i
        for r in collected(c)
        for i in c.indicators(r)
    }


def test_abusech_is_an_intelligence_source_that_needs_a_key() -> None:
    assert issubclass(AbuseChConnector, IntelSource) and AbuseChConnector.full_state
    with pytest.raises(ValidationError):
        AbuseChConnector.build({}, {})


def test_threatfox_yields_what_lykoi_can_match() -> None:
    found = {k: v for k, v in indicators(connector(urlhaus=False)).items()}

    assert set(found) == {
        ("ThreatFox", "ip", "203.0.113.45"),
        ("ThreatFox", "ip", "198.51.100.7"),
        ("ThreatFox", "fqdn", "c2.example.net"),
        ("ThreatFox", "fqdn", "shop-cdn.example.com"),
        ("ThreatFox", "ip", "192.0.2.80"),
        ("ThreatFox", "sha256", "4f6b9a0c2d1e8f7a3b5c6d4e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a"),
        ("ThreatFox", "ip", "2001:db8::66"),
    }  # not the private address, the MD5 or the broken row
    cobalt = found[("ThreatFox", "ip", "203.0.113.45")]
    assert cobalt.threat == "Cobalt Strike C2" and cobalt.confidence == 100
    assert cobalt.reference == "https://threatfox.abuse.ch/ioc/900001/"
    assert cobalt.first_seen is not None and cobalt.first_seen.isoformat().endswith("+00:00")
    assert found[("ThreatFox", "fqdn", "c2.example.net")].threat == "Unknown malware C2"
    skimmer = found[("ThreatFox", "fqdn", "shop-cdn.example.com")]
    assert skimmer.url == "https://shop-cdn.example.com/assets/checkout.js"
    assert skimmer.threat == "magecart card skimming"


def test_urlhaus_marks_the_hosts_of_malware_urls() -> None:
    found = indicators(connector(threatfox=False))

    assert set(found) == {
        ("URLhaus", "ip", "198.51.100.7"),
        ("URLhaus", "fqdn", "files.example.org"),
    }
    online = found[("URLhaus", "ip", "198.51.100.7")]
    assert online.threat == "Malware download" and online.confidence == 80
    assert online.url == "http://198.51.100.7:8080/x.sh"
    assert online.reference == "https://urlhaus.abuse.ch/url/800001/"


def test_urlhaus_trusts_only_its_own_links_as_references() -> None:
    c = connector(threatfox=False)
    hosted = [
        i
        for r in collected(c)
        for i in c.indicators(r)
        if i.identifier.value == "files.example.org"
    ]

    assert {(i.confidence, i.reference) for i in hosted} == {
        (50, "https://urlhaus.abuse.ch/url/800002/"),  # offline: it served malware recently
        (80, None),
    }


def test_the_check_proves_the_key_without_downloading() -> None:
    seen: list[httpx.Request] = []
    result = asyncio.run(connector(abusech(seen=seen)).check())

    assert "accepted" in result.detail
    assert [str(r.url) for r in seen] == [THREATFOX_API]
    assert json.loads(seen[0].content)["query"] == "search_ioc"


@pytest.mark.parametrize(("status", "code"), [(401, "auth"), (403, "auth"), (503, "unreachable")])
def test_a_refusal_says_what_failed_and_never_shows_the_key(status: int, code: str) -> None:
    c = connector(abusech(status))
    for step in (c.check, lambda: anext(c.collect())):
        with pytest.raises(CheckFailed) as failed:
            asyncio.run(step())  # type: ignore[arg-type]
        assert failed.value.code == code
        assert KEY not in str(failed.value) and failed.value.__cause__ is None


def test_an_unreachable_feed_never_shows_its_url() -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot connect to {request.url}", request=request)

    with pytest.raises(CheckFailed) as failed:
        collected(connector(httpx.MockTransport(down)))

    assert failed.value.code == "unreachable" and KEY not in str(failed.value)
    assert failed.value.__cause__ is None and failed.value.__suppress_context__


def test_an_export_that_is_not_what_abusech_sends_is_refused() -> None:
    with pytest.raises(CheckFailed):
        list(export_rows(b"<html>maintenance</html>"))
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("a.csv", "")
        archive.writestr("b.csv", "")
    with pytest.raises(CheckFailed):
        list(export_rows(buffer.getvalue()))


def test_exports_travel_in_batches() -> None:
    rows = "".join(
        f'"2026-11-24 10:00:00", "{n}", "203.0.113.{n % 250}:80", "ip:port", "botnet_cc", '
        f'"x", "None", "X", "", "50", "False", "", "", "0", "r"\n'
        for n in range(12_000)
    )
    header = (FIXTURES / "threatfox.csv").read_text().split("\n")[8]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("full.csv", f"{header}\n{rows}")

    def answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=buffer.getvalue())

    records = collected(connector(httpx.MockTransport(answer), urlhaus=False))

    assert [len(r.data["rows"]) for r in records] == [5000, 5000, 2000]  # type: ignore[arg-type]
