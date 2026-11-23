# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Trivy connector against a real report of the image Lykoi itself is built on."""

import io
import json
from pathlib import Path
from typing import Any

import pytest

from lykoi.connectors.sdk import EntityKind, EntityRef, IngestMode
from lykoi.connectors.trivy import TrivyConnector

FIXTURE = Path(__file__).parent / "fixtures" / "python-3.12-slim-trixie.json"
DIGEST = "sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"


def connector() -> TrivyConnector:
    return TrivyConnector.build({}, None)


def records() -> list[Any]:
    with FIXTURE.open("rb") as stream:
        return list(connector().parse(stream))


def finding(vulnerability_id: str) -> dict[str, Any]:
    record = next(
        r
        for r in records()
        if r.kind == "vulnerability"
        and r.data["vulnerability"]["VulnerabilityID"] == vulnerability_id
    )
    (model,) = connector().normalize(record)
    return model.model_dump(mode="json", exclude_none=True)


def test_declares_import_and_managed_modes() -> None:
    assert TrivyConnector.modes() == {IngestMode.IMPORT, IngestMode.MANAGED}
    assert TrivyConnector.info.display_name == "Trivy"


def test_a_report_is_one_image_and_its_vulnerabilities() -> None:
    parsed = records()

    assert parsed[0].kind == "image"
    assert [r.kind for r in parsed[1:]] == ["vulnerability"] * 30
    (image,) = connector().entities(parsed[0])
    assert isinstance(image, EntityRef)
    assert image.kind is EntityKind.CONTAINER_IMAGE
    assert {(i.scheme, i.value) for i in image.identifiers} == {
        ("image_digest", DIGEST),
        ("image_name", "docker.io/library/python:3.12-slim-trixie"),
    }


def test_vulnerabilities_map_to_ocsf_with_fix_and_aliases() -> None:
    pip = finding("CVE-2025-8869")

    vulnerability = pip["vulnerabilities"][0]
    assert pip["class_uid"] == 2004
    assert vulnerability["cve"]["uid"] == "CVE-2025-8869"
    assert "GHSA-4xh5-x5gv-qwph" in vulnerability["related_vulnerabilities"]
    assert vulnerability["affected_packages"][0]["name"] == "pip"
    assert vulnerability["affected_packages"][0]["fixed_in_version"] == "25.3"
    assert pip["remediation"]["desc"] == "Update pip to 25.3 or later."
    assert pip["finding_info"]["title"].startswith("CVE-2025-8869: ")
    assert pip["resources"][0]["uid"] == DIGEST


def test_severities_map_and_unknown_stays_unknown() -> None:
    severities = {
        r.data["vulnerability"]["Severity"]: connector().normalize(r)[0].severity_id  # type: ignore[index]
        for r in records()[1:]
    }

    assert severities["HIGH"] == 4 and severities["MEDIUM"] == 3 and severities["LOW"] == 2
    assert severities["UNKNOWN"] == 0


@pytest.mark.parametrize(
    "content",
    [
        b"not json",
        b"[]",
        json.dumps({"SchemaVersion": 1}).encode(),
        json.dumps(
            {"SchemaVersion": 2, "ArtifactType": "filesystem", "ArtifactName": "."}
        ).encode(),
    ],
)
def test_anything_but_a_trivy_image_report_is_refused(content: bytes) -> None:
    with pytest.raises(ValueError):
        list(connector().parse(io.BytesIO(content)))


def test_attacker_text_stays_data() -> None:
    hostile = {
        "SchemaVersion": 2,
        "ArtifactType": "container_image",
        "ArtifactName": "evil:<img src=x onerror=alert(1)>",
        "Results": [
            {
                "Target": "x",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2024-0001", "Title": "<script>alert(1)</script>"}
                ],
            }
        ],
    }
    parsed = list(connector().parse(io.BytesIO(json.dumps(hostile).encode())))
    (model,) = connector().normalize(parsed[1])

    assert "<script>alert(1)</script>" in model.model_dump()["finding_info"]["title"]


def test_a_saved_image_is_named_by_its_tag_and_identified_by_its_image_id() -> None:
    image_id = "sha256:" + "6a" * 32
    saved = {
        "SchemaVersion": 2,
        "ArtifactType": "container_image",
        "ArtifactName": "/in/lykoi-api.tar",
        "Metadata": {"ImageID": image_id, "RepoTags": ["lykoi-api:dev"]},
        "Results": [],
    }

    (record,) = connector().parse(io.BytesIO(json.dumps(saved).encode()))
    (image,) = connector().entities(record)

    assert isinstance(image, EntityRef)
    assert image.display_name == "lykoi-api:dev"
    assert ("image_digest", image_id) in {(i.scheme, i.value) for i in image.identifiers}


@pytest.mark.parametrize(
    "image",
    [
        "nginx",
        "nginx:1.27",
        "library/nginx:1.27-alpine",
        "ghcr.io/acme/web:1.4",
        "localhost:5000/app",
        "registry.example.com:8443/team/app@sha256:" + "a" * 64,
        "python:3.12-slim-trixie@sha256:" + "b" * 64,
    ],
)
def test_managed_jobs_take_image_references(image: str) -> None:
    (job,) = TrivyConnector.job_params({"images": [image]})

    argv = connector().build_argv(job, "/work/report.json")

    assert argv[-2:] == ["--", image]
    assert argv[:2] == ["trivy", "image"] and "/work/report.json" in argv


@pytest.mark.parametrize(
    "image",
    ["--help", "-o/etc/passwd", "nginx; rm -rf /", "nginx latest", "NGINX", "a" * 300, ""],
)
def test_anything_but_an_image_reference_is_refused(image: str) -> None:
    with pytest.raises(ValueError):
        TrivyConnector.job_params({"images": [image]})


def test_a_source_splits_into_one_job_per_image() -> None:
    jobs = TrivyConnector.job_params({"images": ["nginx:1.27", "redis:7"]})

    assert [j.model_dump() for j in jobs] == [{"image": "nginx:1.27"}, {"image": "redis:7"}]
    assert TrivyConnector.job_params({}) == []
    assert TrivyConnector.modes() >= {IngestMode.IMPORT, IngestMode.MANAGED}


def test_a_failed_pull_reads_as_one_sentence() -> None:
    stderr = (
        "2026-11-23T07:11:35Z\tFATAL\tFatal error\trun error: image scan error: unable to "
        'find the specified image "ghcr.io/acme/nope:1" in ["docker" "remote"]: 2 errors '
        "occurred:\n\t* docker error: unable to inspect the image\n\t* remote error: GET "
        "https://ghcr.io/token?scope=x: DENIED: requested access to the resource is denied\n"
    )

    assert TrivyConnector.failure_reason(stderr) == (
        "Trivy could not pull ghcr.io/acme/nope:1 from its registry: requested access to the "
        "resource is denied"
    )
    assert TrivyConnector.failure_reason("x\tFATAL\tsomething broke") == "something broke"
