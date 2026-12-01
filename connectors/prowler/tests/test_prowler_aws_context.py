# SPDX-License-Identifier: AGPL-3.0-or-later
"""The runner's AWS context step: the roles instances and functions run as."""

import io
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from lykoi.connectors.prowler import aws_context
from lykoi.connectors.prowler.connector import CONTEXT_SCRIPT, ProwlerConnector
from lykoi.connectors.sdk import EntityRef, RelationshipRef

ACCOUNT = "123456789012"
PROFILE = f"arn:aws:iam::{ACCOUNT}:instance-profile/web"
WEB_ROLE = f"arn:aws:iam::{ACCOUNT}:role/web-server"
FN_ROLE = f"arn:aws:iam::{ACCOUNT}:role/service-role/resize"


class Fake:
    """A boto3 client answering from canned pages; a refused call raises."""

    def __init__(self, pages: dict[str, list[dict[str, Any]]], refuse: bool = False) -> None:
        self.pages, self.refuse = pages, refuse
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def __getattr__(self, name: str) -> Any:
        def call(**params: Any) -> dict[str, Any]:
            if self.refuse:
                raise PermissionError("AccessDenied")
            self.calls.append((name, params))
            return self.pages[name][len([c for c in self.calls if c[0] == name]) - 1]

        return call


def clients(refuse: set[str] = frozenset()) -> Any:  # type: ignore[assignment]
    iam = Fake(
        {
            "list_instance_profiles": [
                {"InstanceProfiles": [{"Arn": "x", "Roles": []}], "Marker": "m1"},
                {"InstanceProfiles": [{"Arn": PROFILE, "Roles": [{"Arn": WEB_ROLE}]}]},
            ]
        },
        refuse="iam" in refuse,
    )
    ec2 = Fake(
        {
            "describe_instances": [
                {
                    "Reservations": [
                        {
                            "Instances": [
                                {"InstanceId": "i-0abc", "IamInstanceProfile": {"Arn": PROFILE}},
                                {"InstanceId": "i-0def"},  # no profile: nothing to add
                            ]
                        }
                    ]
                }
            ]
        },
        refuse="ec2" in refuse,
    )
    functions = Fake(
        {
            "list_functions": [
                {
                    "Functions": [
                        {
                            "FunctionArn": f"arn:aws:lambda:eu-west-1:{ACCOUNT}:function:resize",
                            "FunctionName": "resize",
                            "Role": FN_ROLE,
                            "Environment": {"Variables": {"SECRET": "never kept"}},
                        }
                    ]
                }
            ]
        },
        refuse="lambda" in refuse,
    )
    made = {"iam": iam, "ec2": ec2, "lambda": functions}
    return lambda service, region: made[service], made


def test_records_name_only_the_roles_instances_and_functions_run_as() -> None:
    factory, made = clients()

    found = aws_context.records(factory, ACCOUNT, "aws", ["eu-west-1"])

    by_type = {r["resources"][0]["type"]: r["resources"][0] for r in found}
    assert by_type["AwsEc2Instance"]["uid"] == f"arn:aws:ec2:eu-west-1:{ACCOUNT}:instance/i-0abc"
    assert by_type["AwsEc2Instance"]["data"]["metadata"]["iam_roles"] == [WEB_ROLE]
    assert by_type["AwsLambdaFunction"]["data"]["metadata"] == {"iam_roles": [FN_ROLE]}
    assert len(found) == 2  # i-0def has no profile
    assert "never kept" not in json.dumps(found)
    # The second page of instance profiles was asked for with the first page's marker.
    assert made["iam"].calls[1] == ("list_instance_profiles", {"Marker": "m1"})


def test_a_refused_call_only_costs_its_links(capsys: pytest.CaptureFixture[str]) -> None:
    factory, _ = clients(refuse={"iam", "lambda"})

    assert aws_context.records(factory, ACCOUNT, "aws", ["eu-west-1"]) == []
    assert "iam:ListInstanceProfiles failed" in capsys.readouterr().err


def test_the_wrapper_runs_prowler_and_keeps_its_report_if_aws_says_no(tmp_path: Path) -> None:
    report = tmp_path / "results.ocsf.json"
    write = f"open({str(report)!r}, 'w').write('[]')"

    # No boto3 here, as with no credentials: Prowler's report stands as it is.
    code = aws_context.main(["--report", str(report), "--", sys.executable, "-c", write])

    assert code == 0 and json.loads(report.read_text()) == []
    assert aws_context.main(["--report", str(report), "--", sys.executable, "-c", "exit(2)"]) == 2


def test_the_connector_links_instances_and_functions_to_their_roles(tmp_path: Path) -> None:
    factory, _ = clients()
    report = tmp_path / "r.json"
    report.write_text("[]")
    aws_context.append(str(report), aws_context.records(factory, ACCOUNT, "aws", ["eu-west-1"]))
    connector = ProwlerConnector.build({}, {})

    records = list(connector.parse(io.BytesIO(report.read_bytes())))
    refs = [ref for record in records for ref in connector.entities(record)]

    assert {r.kind for r in records} == {"context"}
    assert not [f for record in records for f in connector.normalize(record)]  # no findings
    runs_as = {
        (r.source_entity.display_name, r.target_entity.display_name)
        for r in refs
        if isinstance(r, RelationshipRef) and r.kind.value == "runs_as"
    }
    assert runs_as == {("i-0abc", "web-server"), ("resize", "resize")}
    hosts = [r for r in refs if isinstance(r, EntityRef) and r.kind.value == "host"]
    assert {i.scheme for i in hosts[0].identifiers} >= {"aws_arn", "aws_instance_id"}


def test_a_run_wraps_prowler_with_the_same_account_and_regions() -> None:
    from lykoi.connectors.prowler.managed import ProwlerJob

    job = ProwlerJob(regions=["eu-west-1"], role_arn=f"arn:aws:iam::{ACCOUNT}:role/Audit")
    args = ProwlerConnector.build({}, {}).wrapper_args(job, "/work/run-1/results")

    assert args == [
        "--report",
        "/work/run-1/results.ocsf.json",
        "--role",
        f"arn:aws:iam::{ACCOUNT}:role/Audit",
        "--region",
        "eu-west-1",
    ]
    assert ProwlerConnector.runner.wrapper[-1] == "/opt/lykoi/aws_context.py"


class NoCredentialsError(Exception):
    """Named as botocore's: the check reads the name, as boto3 is not installed here."""


class ClientError(Exception):
    def __init__(self, code: str) -> None:
        self.response = {"Error": {"Code": code}}


class EndpointConnectionError(Exception):
    pass


def _raises(error: Exception) -> Any:
    def call() -> dict[str, Any]:
        raise error

    return call


def test_the_check_says_why_the_runners_credentials_cannot_scan() -> None:
    assert aws_context.check(lambda: {"Account": ACCOUNT}) is None
    assert aws_context.check(_raises(NoCredentialsError())) == aws_context.NO_CREDENTIALS
    refused = aws_context.check(_raises(ClientError("ExpiredToken")))
    assert refused is not None and "(ExpiredToken)" in refused
    unreachable = aws_context.check(_raises(EndpointConnectionError()))
    assert unreachable is not None and "cannot reach AWS" in unreachable


def test_the_prowler_runner_checks_its_credentials_with_its_own_script() -> None:
    check = ProwlerConnector.runner.check
    assert check[-2:] == (CONTEXT_SCRIPT, "--check")
    assert check[:-1] == ProwlerConnector.runner.wrapper
