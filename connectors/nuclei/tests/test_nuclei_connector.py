# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Nuclei connector against a real scan of OWASP Juice Shop, and its rules."""

import io
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from lykoi.connectors.nuclei import NucleiConnector
from lykoi.connectors.nuclei.managed import NucleiJob, NucleiSettings
from lykoi.connectors.sdk import EntityKind, EntityRef, IngestMode, RawRecord, RelationshipRef

FIXTURE = Path(__file__).parent / "fixtures" / "juice-shop.jsonl"


def connector(**config: Any) -> NucleiConnector:
    return NucleiConnector.build(config, None)


def records(text: str | bytes, c: NucleiConnector | None = None) -> list[RawRecord]:
    data = text.encode() if isinstance(text, str) else text
    return list((c or connector()).parse(io.BytesIO(data)))


def line(**changes: Any) -> str:
    """One result shaped like Nuclei 3.11's -jsonl output."""
    result: dict[str, Any] = {
        "template-id": "exposed-panel",
        "info": {
            "name": "Admin panel",
            "severity": "medium",
            "description": "An admin panel is exposed.",
            "reference": ["https://example.com/advisory"],
            "classification": {"cve-id": None, "cwe-id": ["cwe-200"]},
            "remediation": "Restrict access to the panel.",
        },
        "type": "http",
        "host": "shop.example.com",
        "port": "443",
        "scheme": "https",
        "url": "https://shop.example.com",
        "matched-at": "https://shop.example.com/admin",
        "ip": "203.0.113.7",
        "timestamp": "2026-11-23T17:12:27.474946671Z",
        "extracted-results": ["AKIAIOSFODNN7EXAMPLE"],
        "request": "GET /admin HTTP/1.1",
        "response": "HTTP/1.1 200 OK",
        "curl-command": "curl -X GET https://shop.example.com/admin",
    }
    result.update(changes)
    return json.dumps(result)


def test_imports_files_and_runs_scans() -> None:
    assert NucleiConnector.modes() == {IngestMode.IMPORT, IngestMode.MANAGED}
    assert "-no-interactsh" in NucleiConnector.file_command
    assert NucleiConnector.runner.env_prefixes == ()  # no credentials of any kind


def test_a_run_is_safe_by_default() -> None:
    (job,) = NucleiConnector.job_params({"targets": ["https://shop.example.com"]})
    argv = connector().build_argv(job, "/work/run-1/results")

    assert argv[0] == "nuclei" and argv[-2:] == ["-u", "https://shop.example.com"]
    for flag in ("-no-interactsh", "-disable-update-check", "-omit-raw", "-system-resolvers"):
        assert flag in argv
    assert argv[argv.index("-exclude-tags") + 1] == "dos,fuzz,intrusive"
    assert argv[argv.index("-t") + 1] == "/opt/nuclei-templates"


@pytest.mark.parametrize(
    "target",
    ["-u evil", "ftp://files.example.com", "shop example com", "https://", "a;rm -rf /", ""],
)
def test_a_target_never_becomes_an_option_or_a_shell_word(target: str) -> None:
    with pytest.raises(ValidationError):
        NucleiSettings.model_validate({"targets": [target]})


def test_only_nuclei_output_is_accepted() -> None:
    for text in ('{"SchemaVersion": 2}', "not json", '{"template-id": "x"}'):
        with pytest.raises(ValueError):
            records(text + "\n")


def test_secrets_requests_and_responses_are_never_kept() -> None:
    (record,) = records(line() + "\n")
    stored = json.dumps(record.data)

    for dropped in ("AKIAIOSFODNN7EXAMPLE", "GET /admin", "200 OK", "curl"):
        assert dropped not in stored


def _relationships(refs: list[EntityRef | RelationshipRef]) -> set[tuple[str, str, str]]:
    return {
        (r.kind.value, r.source_entity.kind.value, r.target_entity.kind.value)
        for r in refs
        if isinstance(r, RelationshipRef)
    }


def test_a_web_match_is_a_web_app_served_by_a_service_a_domain_reaches() -> None:
    (record,) = records(line() + "\n")
    subject, *links = connector().entities(record)

    assert isinstance(subject, EntityRef) and subject.kind is EntityKind.WEB_APP
    assert subject.identifiers[0].value == "https://shop.example.com:443"
    assert _relationships(list(links)) == {
        ("resolves_to", "domain", "ip"),
        ("has_ip", "service", "ip"),
        ("served_by", "web_app", "service"),
    }
    service = next(
        r.target_entity
        for r in links
        if isinstance(r, RelationshipRef) and r.kind.value == "served_by"
    )
    assert [i.value for i in service.strong_identifiers] == ["203.0.113.7:443/tcp"]
    # Only the web application is a standalone entity, so findings attach to it alone.
    assert not any(isinstance(r, EntityRef) for r in links)


def test_a_private_address_lives_in_the_sources_network() -> None:
    text = line(ip="10.0.1.5") + "\n"
    (default,) = records(text)
    joined = connector(network_scope="aws:subnet-0abc")
    (declared,) = records(text, joined)

    def address(c: NucleiConnector, r: RawRecord) -> str:
        return next(
            ref.target_entity.identifiers[0].value
            for ref in c.entities(r)
            if isinstance(ref, RelationshipRef) and ref.kind.value == "resolves_to"
        )

    assert address(connector(), default) == "nuclei|10.0.1.5"
    assert address(joined, declared) == "aws:subnet-0abc|10.0.1.5"


def test_info_matches_name_the_target_but_are_not_findings() -> None:
    (info,) = records(line(info={"name": "Tech detect", "severity": "info"}) + "\n")
    (medium,) = records(line() + "\n")

    assert list(connector().normalize(info)) == []
    assert list(connector().entities(info))  # it still names what was scanned
    (finding,) = connector().normalize(medium)
    body = finding.model_dump(mode="json", exclude_none=True)
    assert body["finding_info"]["analytic"]["uid"] == "exposed-panel"  # the template's problem
    assert body["severity_id"] == 3


def test_a_cve_match_is_the_cves_problem() -> None:
    cve = line(
        info={
            "name": "Old framework RCE",
            "severity": "critical",
            "classification": {"cve-id": ["cve-2021-41773"], "cvss-score": 9.8},
        }
    )
    (record,) = records(cve + "\n")
    (finding,) = connector().normalize(record)
    body = finding.model_dump(mode="json", exclude_none=True)

    assert body["vulnerabilities"][0]["cve"]["uid"] == "CVE-2021-41773"
    assert body["vulnerabilities"][0]["cve"]["cvss"][0]["base_score"] == 9.8


# A real scan: Nuclei 3.11.1, nuclei-templates 10.5.2, OWASP Juice Shop v20.4.0


def test_a_real_scan_names_the_app_and_finds_its_exposure() -> None:
    parsed = records(FIXTURE.read_bytes())
    findings = [f for r in parsed for f in connector().normalize(r)]

    assert len(parsed) == 20
    (metrics,) = findings  # 19 informational matches only name what was scanned
    body = metrics.model_dump(mode="json", exclude_none=True)
    assert body["finding_info"]["analytic"]["uid"] == "prometheus-metrics"
    assert body["severity_id"] == 3

    subjects = {
        (ref.kind.value, ref.identifiers[0].value)
        for r in parsed
        for ref in connector().entities(r)[:1]
        if isinstance(ref, EntityRef)
    }
    assert subjects == {
        ("web_app", "http://shop.lykoi.test:3000"),
        ("domain", "shop.lykoi.test"),  # the DNS match
    }
    links = {
        (
            ref.kind.value,
            ref.source_entity.identifiers[0].value,
            ref.target_entity.identifiers[0].value,
        )
        for r in parsed
        for ref in connector().entities(r)
        if isinstance(ref, RelationshipRef)
    }
    assert links == {
        ("resolves_to", "shop.lykoi.test", "nuclei|172.21.0.2"),
        ("has_ip", "nuclei:nuclei|172.21.0.2:3000/tcp", "nuclei|172.21.0.2"),
        ("served_by", "http://shop.lykoi.test:3000", "nuclei:nuclei|172.21.0.2:3000/tcp"),
    }


@pytest.mark.parametrize(
    ("target", "reached"),
    [
        ("https://shop.example.com", ("shop.example.com", 443)),
        ("http://172.23.0.11", ("172.23.0.11", 80)),
        ("api.example.com:8443", ("api.example.com", 8443)),
        ("203.0.113.7", ("203.0.113.7", 443)),
    ],
)
def test_a_job_says_which_host_and_port_it_probes(target: str, reached: tuple[str, int]) -> None:
    """The runner finds its own address towards it (ADR 0022)."""
    assert connector().reaches(NucleiJob(target=target)) == [reached]


SKIPPED_TARGET = (
    "\x1b[34mINF\x1b[0m] Skipped sweep-victim:80 from target list as found unresponsive "
    'permanently: cause="no address found for host"'
)
SKIPPED_OTHER_PORT = (
    "[INF] Skipped sweep-victim:4040 from target list as found unresponsive permanently: "
    'cause="port closed or filtered" address=sweep-victim:4040'
)


def test_a_dropped_target_makes_the_scan_incomplete_other_ports_do_not() -> None:
    job = NucleiJob(target="http://sweep-victim")

    reason = connector().incomplete(job, f"{SKIPPED_OTHER_PORT}\n{SKIPPED_TARGET}\n")

    assert reason is not None
    assert reason.startswith("Nuclei stopped scanning sweep-victim:80: no address found for host.")
    assert connector().incomplete(job, SKIPPED_OTHER_PORT) is None
    assert connector().incomplete(job, "[INF] Scan completed in 4m. 21 matches found.") is None


def test_only_the_targets_are_required_to_set_up_a_scan() -> None:
    """The portal requires every managed setting the schema does not let be null."""
    schema = NucleiSettings.model_json_schema()
    nullable = {
        name
        for name, field in schema["properties"].items()
        if any(v.get("type") == "null" for v in field.get("anyOf", []))
    }

    assert set(schema["properties"]) - nullable == {"targets"}
    assert (
        NucleiSettings.model_validate({"targets": ["https://shop.example.com"]}).scanner_addresses
        is None
    )
