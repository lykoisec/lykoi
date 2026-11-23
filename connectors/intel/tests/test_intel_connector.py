# SPDX-License-Identifier: AGPL-3.0-or-later
"""The KEV and EPSS feeds against trimmed copies of the real ones (23 November 2026)."""

import asyncio
import gzip
from pathlib import Path

import httpx
import pytest

from lykoi.connectors.intel import IntelFeedsConnector
from lykoi.connectors.intel.connector import EPSS_URL, KEV_URL, epss_batches
from lykoi.connectors.sdk import CheckFailed, CveFact, IntelSource, RawRecord

FIXTURES = Path(__file__).parent / "fixtures"


def feeds(status: int = 200, gzipped: bool = True) -> httpx.MockTransport:
    def answer(request: httpx.Request) -> httpx.Response:
        if status != 200:
            return httpx.Response(status)
        if str(request.url) == KEV_URL:
            return httpx.Response(200, content=(FIXTURES / "kev.json").read_bytes())
        if str(request.url) == EPSS_URL:
            csv = (FIXTURES / "epss.csv").read_bytes()
            return httpx.Response(200, content=gzip.compress(csv) if gzipped else csv)
        return httpx.Response(404)

    return httpx.MockTransport(answer)


def collected(connector: IntelFeedsConnector) -> list[RawRecord]:
    async def run() -> list[RawRecord]:
        return [r async for r in connector.collect()]

    return asyncio.run(run())


def connector(transport: httpx.MockTransport | None = None, **config: bool) -> IntelFeedsConnector:
    c = IntelFeedsConnector.build(config, None)
    c.transport = transport or feeds()
    return c


def facts(c: IntelFeedsConnector, records: list[RawRecord]) -> dict[str, CveFact]:
    return {f.cve: f for r in records for f in c.cve_facts(r)}


def test_an_intelligence_source_is_whole_on_every_collection() -> None:
    assert issubclass(IntelFeedsConnector, IntelSource)
    assert IntelFeedsConnector.full_state


def test_kev_marks_exploited_cves_and_ransomware() -> None:
    c = connector(epss=False)
    found = facts(c, collected(c))

    assert len(found) == 6
    looney = found["CVE-2023-4911"]  # glibc's Looney Tunables, in the Trivy fixture
    assert looney.kev and looney.kev_added is not None and looney.epss is None
    assert any(f.ransomware for f in found.values())  # Log4Shell is known in ransomware
    assert not all(f.ransomware for f in found.values())


def test_epss_scores_every_listed_cve_gzipped_or_not() -> None:
    for gzipped in (True, False):
        c = connector(feeds(gzipped=gzipped), kev=False)
        found = facts(c, collected(c))

        rapid_reset = found["CVE-2023-44487"]  # HTTP/2 Rapid Reset
        assert rapid_reset.epss is not None and rapid_reset.epss > 0.9
        assert rapid_reset.kev is None  # EPSS says nothing about KEV
        assert len(found) == 34


def test_epss_travels_in_batches_not_one_record_per_cve() -> None:
    rows = "".join(f"CVE-2026-{n:05d},0.1,0.5\n" for n in range(12_000))
    batches = list(epss_batches(f"#model_version:x\ncve,epss,percentile\n{rows}".encode()))

    assert [len(b) for b in batches] == [5000, 5000, 2000]


def test_a_feed_that_fails_says_where() -> None:
    with pytest.raises(CheckFailed, match="HTTP 503"):
        collected(connector(feeds(status=503)))
