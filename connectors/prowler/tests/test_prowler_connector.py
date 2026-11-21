# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Prowler connector against a real Kubernetes report and Prowler's AWS example."""

import io
import json
from pathlib import Path
from typing import Any

import pytest

from lykoi.connectors.prowler import ProwlerConnector
from lykoi.connectors.sdk import EntityKind, EntityRef, IngestMode, RawRecord, RelationshipRef

FIXTURES = Path(__file__).parent / "fixtures"
K8S = FIXTURES / "kubernetes-kind.ocsf.json"
AWS = FIXTURES / "aws-upstream-example.ocsf.json"
IAC = FIXTURES / "iac-terraform.ocsf.json"


def connector() -> ProwlerConnector:
    return ProwlerConnector.build({}, None)


def records(path: Path) -> list[RawRecord]:
    with path.open("rb") as stream:
        return list(connector().parse(stream))


def dump(record: RawRecord) -> dict[str, Any]:
    (model,) = connector().normalize(record)
    return model.model_dump(mode="json", exclude_none=True)


def test_declares_import_mode() -> None:
    assert ProwlerConnector.modes() == {IngestMode.IMPORT}
    assert "json-ocsf" in ProwlerConnector.file_command


def test_fail_becomes_a_finding_pass_resolves_manual_is_skipped() -> None:
    parsed = records(K8S)

    kinds = [r.kind for r in parsed]
    assert kinds.count("fail") == 48 and kinds.count("pass") == 25 and len(parsed) == 73
    passing = next(r for r in parsed if r.kind == "pass")
    failing = next(r for r in parsed if r.kind == "fail")
    assert list(connector().resolves(passing)) == [passing.data["uid"]]
    assert list(connector().resolves(failing)) == []
    assert list(connector().normalize(passing)) == []
    assert list(connector().entities(passing)) == []


def test_a_privileged_pod_is_a_resource_of_its_cluster() -> None:
    privileged = next(
        r
        for r in records(K8S)
        if r.data["check"] == "core_minimize_privileged_containers"
        and r.data["resource"]["namespace"] == "shop"  # type: ignore[index, call-overload]
    )
    finding = dump(privileged)
    account, resource, link = connector().entities(privileged)

    assert finding["class_uid"] == 2003
    assert finding["compliance"]["checks"][0]["uid"] == "core_minimize_privileged_containers"
    assert finding["resources"][0]["namespace"] == "shop"
    assert isinstance(account, EntityRef) and isinstance(resource, EntityRef)
    assert account.kind is EntityKind.CLOUD_ACCOUNT
    assert account.identifiers[0].scheme == "k8s_cluster"
    assert account.identifiers[0].value == "kind-lykoi-prowler"
    assert resource.kind is EntityKind.CLOUD_RESOURCE
    assert resource.identifiers[0].scheme == "k8s_uid"
    assert resource.display_name == "shop/web"
    assert isinstance(link, RelationshipRef) and link.kind.value == "belongs_to"


def test_resource_data_is_never_kept() -> None:
    raw = json.loads(K8S.read_text())
    assert any(r["resources"][0]["data"] for r in raw), "the fixture keeps some data to test this"

    for record in records(K8S):
        assert "data" not in record.data["resource"]  # type: ignore[operator]
        if record.kind == "fail":
            assert "data" not in dump(record)["resources"][0]


def test_aws_results_map_accounts_and_frameworks() -> None:
    (first, *_) = [r for r in records(AWS) if r.kind == "fail"]
    finding = dump(first)
    (account,) = connector().entities(first)  # no ARN: an account-level check

    assert isinstance(account, EntityRef)
    assert account.identifiers[0].scheme == "aws_account_id"
    assert finding["compliance"]["checks"][0]["uid"] == "accessanalyzer_enabled"
    assert "CIS-2.0" in finding["compliance"]["standards"]
    assert "CIS-2.0 1.20" in finding["compliance"]["requirements"]
    assert finding["remediation"]["desc"].startswith("Enable IAM Access Analyzer")
    assert finding["severity_id"] == 2


def test_iac_reports_are_refused_with_the_reason() -> None:
    with pytest.raises(ValueError, match="Infrastructure as code reports are not supported yet"):
        records(IAC)


@pytest.mark.parametrize(
    "content",
    [
        b"not json",
        b"{}",
        json.dumps([{"metadata": {"product": {"name": "Other"}}}]).encode(),
        json.dumps(
            [
                {
                    "metadata": {"product": {"name": "Prowler"}},
                    "finding_info": {"uid": "x"},
                    "unmapped": {"provider": "azure"},
                }
            ]
        ).encode(),
    ],
)
def test_anything_else_is_refused(content: bytes) -> None:
    with pytest.raises(ValueError):
        list(connector().parse(io.BytesIO(content)))
