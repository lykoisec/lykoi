# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Prowler connector against real Kubernetes and AWS reports and Prowler's AWS example."""

import io
import json
import os
from pathlib import Path
from typing import Any

import pytest

from lykoi.connectors.prowler import ProwlerConnector, graph
from lykoi.connectors.sdk import EntityKind, EntityRef, IngestMode, RawRecord, RelationshipRef

FIXTURES = Path(__file__).parent / "fixtures"
K8S = FIXTURES / "kubernetes-kind.ocsf.json"
AWS = FIXTURES / "aws-upstream-example.ocsf.json"
AWS_ACCOUNT = FIXTURES / "aws-account.ocsf.json"
IAC = FIXTURES / "iac-terraform.ocsf.json"
GOLDEN = Path(__file__).parent / "golden"


def connector() -> ProwlerConnector:
    return ProwlerConnector.build({}, None)


def records(path: Path) -> list[RawRecord]:
    with path.open("rb") as stream:
        return list(connector().parse(stream))


def dump(record: RawRecord) -> dict[str, Any]:
    (model,) = connector().normalize(record)
    return model.model_dump(mode="json", exclude_none=True)


def test_imports_reports_and_runs_on_aws() -> None:
    assert ProwlerConnector.modes() == {IngestMode.IMPORT, IngestMode.MANAGED}
    assert "json-ocsf" in ProwlerConnector.file_command
    assert ProwlerConnector.runner.tool == "prowler"
    assert ProwlerConnector.runner.env_prefixes == ("AWS_",)  # credentials from the runner


def test_a_run_scans_the_runners_own_account_by_default() -> None:
    first, whole = ProwlerConnector.job_params({})

    # A quick first look where the global IAM checks run, then the whole account.
    assert connector().build_argv(first, "/w/results")[-2:] == ["--region", "us-east-1"]
    argv = connector().build_argv(whole, "/work/run-1/results")

    assert argv[:2] == ["prowler", "aws"]
    assert "--ignore-exit-code-3" in argv
    assert argv[argv.index("--output-directory") + 1] == "/work/run-1"
    assert argv[argv.index("--output-filename") + 1] == "results"
    assert "--role" not in argv and "--region" not in argv
    assert ProwlerConnector.runner.output_suffix == ".ocsf.json"


def test_a_run_can_assume_a_role_in_some_regions() -> None:
    settings = {
        "regions": ["eu-west-1", " us-east-1"],
        "role_arn": "arn:aws:iam::123456789012:role/LykoiAudit",
        "external_id": "lykoi-7f3a",
    }
    jobs = ProwlerConnector.job_params(settings)

    # One job per region, so they run side by side and report as each finishes.
    argvs = [connector().build_argv(job, "/w/results") for job in jobs]
    assert [argv[-2:] for argv in argvs] == [["--region", "eu-west-1"], ["--region", "us-east-1"]]
    for argv in argvs:
        assert argv[argv.index("--role") + 1] == "arn:aws:iam::123456789012:role/LykoiAudit"
        assert argv[argv.index("--external-id") + 1] == "lykoi-7f3a"


@pytest.mark.parametrize(
    "settings",
    [
        {"regions": ["--output-directory=/etc"]},
        {"regions": ["eu-west-1 --role x"]},
        {"role_arn": "--external-id"},
        {"role_arn": "arn:aws:iam::123:role/short-account"},
        {"role_arn": "arn:aws:iam::123456789012:role/A", "external_id": "-z"},
        {"external_id": "lykoi-7f3a"},  # an external ID without a role
        {"profile": "default"},  # credentials never come from Lykoi
    ],
)
def test_settings_that_could_change_the_command_are_refused(settings: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        ProwlerConnector.job_params(settings)


def test_failures_say_what_to_do() -> None:
    no_credentials = (
        "2026-11-23 09:57:10 [File: aws_provider.py:1471] [Module: aws_provider] "
        "CRITICAL: NoCredentialsError[1432]: Unable to locate credentials\n"
    )
    denied = (
        "x CRITICAL: ClientError[200]: An error occurred (AccessDenied) when calling the "
        "AssumeRole operation: not authorized\n"
    )

    assert "no AWS credentials where the runner runs" in ProwlerConnector.failure_reason(
        no_credentials
    )
    assume = (
        "x CRITICAL: AWSAssumeRoleError[1012]: AWSAssumeRoleError[1012]: AWS assume role "
        "error - An error occurred (AccessDenied) when calling the AssumeRole operation\n"
    )

    assert ProwlerConnector.failure_reason(denied).startswith(
        "Prowler stopped: ClientError: An error occurred (AccessDenied)"
    )
    reason = ProwlerConnector.failure_reason(assume)
    assert reason.startswith(
        "The runner's credentials cannot assume the source's role: An error occurred"
    )
    assert reason.count("AWSAssumeRoleError") == 0
    assert "operation. Check that the role trusts them" in reason


def test_fail_becomes_a_finding_pass_resolves_manual_is_skipped() -> None:
    parsed = records(K8S)

    kinds = [r.kind for r in parsed]
    assert kinds.count("fail") == 48 and kinds.count("pass") == 25 and len(parsed) == 73
    passing = next(r for r in parsed if r.kind == "pass")
    failing = next(r for r in parsed if r.kind == "fail")
    assert list(connector().resolves(passing)) == [passing.data["uid"]]
    assert list(connector().resolves(failing)) == []
    assert list(connector().normalize(passing)) == []
    # A passing resource is still inventory: it is part of the graph (ADR 0015).
    assert any(
        isinstance(ref, EntityRef) and ref.kind is not EntityKind.CLOUD_ACCOUNT
        for ref in connector().entities(passing)
    )


def test_a_privileged_pod_is_a_workload_of_its_cluster() -> None:
    privileged = next(
        r
        for r in records(K8S)
        if r.data["check"] == "core_minimize_privileged_containers"
        and r.data["resource"]["namespace"] == "shop"  # type: ignore[index, call-overload]
    )
    finding = dump(privileged)
    account, resource, link, *_ = connector().entities(privileged)

    assert finding["class_uid"] == 2003
    assert finding["compliance"]["checks"][0]["uid"] == "core_minimize_privileged_containers"
    assert finding["resources"][0]["namespace"] == "shop"
    assert isinstance(account, EntityRef) and isinstance(resource, EntityRef)
    assert account.kind is EntityKind.CLOUD_ACCOUNT
    assert account.identifiers[0].scheme == "k8s_cluster"
    assert account.identifiers[0].value == "kind-lykoi-prowler"
    assert resource.kind is EntityKind.WORKLOAD
    assert resource.identifiers[0].scheme == "k8s_uid"
    assert resource.display_name == "shop/web"
    assert isinstance(link, RelationshipRef) and link.kind.value == "belongs_to"


def test_cluster_wide_objects_are_named_without_a_namespace() -> None:
    names = {
        ref.display_name
        for record in records(K8S)
        for ref in connector().entities(record)
        if isinstance(ref, EntityRef) and ref.kind is not EntityKind.CLOUD_ACCOUNT
    }

    assert not any((name or "").startswith("cluster-wide/") for name in names)
    assert "shop/web" in names  # namespaced objects keep theirs


@pytest.mark.parametrize("path", [K8S, AWS_ACCOUNT])
def test_resource_data_is_never_kept(path: Path) -> None:
    raw = json.loads(path.read_text())
    assert any(r["resources"][0]["data"] for r in raw), "the fixture keeps some data to test this"

    for record in records(path):
        assert "data" not in record.data["resource"]  # type: ignore[operator]
        stored = json.dumps(record.data)
        # Identifiers only (ADR 0015): never a trust policy, a container spec or env.
        for secret in ("Statement", "PolicyArn", '"command"', '"env"', "user_data", '"labels"'):
            assert secret not in stored
        if record.kind == "fail":
            assert "data" not in dump(record)["resources"][0]


def _edges(path: Path) -> list[list[str]]:
    """Every relationship a report gives, by the entities' first identifier."""
    seen: set[tuple[str, ...]] = set()
    for record in records(path):
        for ref in connector().entities(record):
            if isinstance(ref, RelationshipRef):
                a, b = ref.source_entity, ref.target_entity
                seen.add(
                    (
                        ref.kind.value,
                        f"{a.kind.value}:{a.identifiers[0].value}",
                        f"{b.kind.value}:{b.identifiers[0].value}",
                    )
                )
    return [list(edge) for edge in sorted(seen)]


@pytest.mark.parametrize("path", [AWS_ACCOUNT, K8S])
def test_recorded_reports_keep_their_golden_graph(path: Path) -> None:
    """The graph each real report draws. If a change is intended, regenerate with
    LYKOI_UPDATE_GOLDEN=1 uv run pytest connectors/prowler and review the diff."""
    edges = _edges(path)
    golden = GOLDEN / path.name.replace(".ocsf.json", ".graph.json")
    if os.environ.get("LYKOI_UPDATE_GOLDEN"):
        golden.write_text(json.dumps(edges, indent=1) + "\n")
    assert edges == json.loads(golden.read_text())


def test_identity_reaches_three_hops_in_a_real_account() -> None:
    """A user can assume a role that holds a policy: account, user, role, policy."""
    arn = "arn:aws:iam::123456789012:"
    edges = {tuple(e) for e in _edges(AWS_ACCOUNT)}

    assert ("belongs_to", f"user:{arn}user/example-user-1", "cloud_account:123456789012") in edges
    assert (
        "can_assume",
        f"user:{arn}user/example-user-1",
        f"role:{arn}role/example-role-2",
    ) in edges
    assert (
        "has_policy",
        f"role:{arn}role/example-role-2",
        "policy:arn:aws:iam::aws:policy/SecurityAudit",
    ) in edges
    assert (
        "member_of",
        f"user:{arn}user/example-user-2",
        f"group:{arn}group/example-group-1",
    ) in edges


def test_a_trust_policy_names_accounts_users_and_roles_not_services() -> None:
    links, facts = graph._trust(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Principal": {
                        "AWS": [
                            "arn:aws:iam::210987654321:root",
                            "arn:aws:iam::123456789012:role/ci",
                        ],
                        "Service": "ec2.amazonaws.com",
                    },
                },
                {"Effect": "Allow", "Action": ["sts:AssumeRoleWithWebIdentity"], "Principal": "*"},
                {
                    "Effect": "Deny",
                    "Action": "sts:AssumeRole",
                    "Principal": {"AWS": "999999999999"},
                },
                {"Effect": "Allow", "Action": "s3:GetObject", "Principal": {"AWS": "888888888888"}},
            ]
        }
    )

    assert [(link[0], link[1]["kind"], link[1]["ids"][0][1]) for link in links] == [
        ("can_assume", "cloud_account", "210987654321"),
        ("can_assume", "role", "arn:aws:iam::123456789012:role/ci"),
    ]
    assert facts == {"trusted_services": ["ec2.amazonaws.com"], "trusted_by_anyone": True}


def _kinds(links: list[list[Any]]) -> set[tuple[str, str]]:
    def end(e: Any) -> str:
        return e if isinstance(e, str) else e["kind"]

    return {(link[0], f"{end(link[1])}>{end(link[2])}") for link in links}


def test_an_instance_links_its_addresses_network_and_firewall() -> None:
    """Shaped like Prowler 5.51's ec2 Instance model; the recorded account has none."""
    links, extra, _ = graph.aws(
        {
            "type": "AwsEc2Instance",
            "data": {
                "metadata": {
                    "id": "i-0abc",
                    "private_ip": "10.0.1.5",
                    "public_ip": "203.0.113.7",
                    "private_dns": "ip-10-0-1-5.ec2.internal",
                    "public_dns": "ec2-203-0-113-7.compute-1.amazonaws.com",
                    "security_groups": ["sg-0123"],
                    "subnet_id": "subnet-0aaa",
                    "user_data": "c2VjcmV0",
                    "instance_profile": {"Arn": "arn:aws:iam::123456789012:instance-profile/web"},
                }
            },
        },
        EntityKind.HOST,
        "us-east-1",
        "123456789012",
    )

    assert _kinds(links) == {
        ("has_ip", "self>ip"),
        ("protected_by", "self>cloud_resource"),
        ("in_network", "self>network"),
        ("resolves_to", "domain>ip"),
    }
    ips = sorted(link[2]["ids"][0][1] for link in links if link[0] == "has_ip")
    assert ips == ["203.0.113.7", "aws:subnet-0aaa|10.0.1.5"]  # private: in its subnet
    assert ["aws_instance_id", "i-0abc"] in extra and ["hostname", "ip-10-0-1-5"] in extra
    assert "c2VjcmV0" not in json.dumps([links, extra])
    # An instance profile names no role, so no runs_as is guessed.
    assert not any(link[0] == "runs_as" for link in links)


def test_a_load_balancer_is_reached_by_its_name() -> None:
    links, _, facts = graph.aws(
        {
            "type": "AwsElbv2LoadBalancer",
            "data": {
                "metadata": {
                    "dns": "Shop-123.eu-west-1.elb.amazonaws.com",
                    "scheme": "internet-facing",
                    "security_groups": ["sg-0123"],
                    "availability_zones": {"eu-west-1a": "subnet-0aaa"},
                    "listeners": {"arn:listener/1": {"port": 443, "protocol": "HTTPS"}},
                }
            },
        },
        EntityKind.SERVICE,
        "eu-west-1",
        "123456789012",
    )

    assert _kinds(links) == {
        ("resolves_to", "domain>self"),
        ("protected_by", "self>cloud_resource"),
        ("in_network", "self>network"),
    }
    assert facts == {"scheme": "internet-facing", "ports": [443]}


def test_a_pod_runs_on_its_node_as_its_account_with_its_image() -> None:
    links, _, _ = graph.kubernetes(
        {
            "data": {
                "metadata": {
                    "namespace": "shop",
                    "node_name": "worker-1",
                    "service_account": "web",
                    "pod_ip": "10.244.1.7",
                    "containers": {"web": {"image": "nginx:1.27", "env": [{"value": "secret"}]}},
                }
            }
        },
        EntityKind.WORKLOAD,
        "prod",
    )

    assert _kinds(links) == {
        ("runs_on", "self>host"),
        ("runs_as", "self>user"),
        ("has_ip", "self>ip"),
        ("runs_image", "self>container_image"),
    }
    assert "secret" not in json.dumps(links)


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


def aws_fail(check: str) -> RawRecord:
    return next(r for r in records(AWS_ACCOUNT) if r.kind == "fail" and r.data["check"] == check)


def test_a_real_aws_account_report() -> None:
    parsed = records(AWS_ACCOUNT)

    kinds = [r.kind for r in parsed]
    assert kinds.count("fail") == 56 and kinds.count("pass") == 42 and len(parsed) == 98


@pytest.mark.parametrize(
    "check",
    [
        "securityhub_enabled",  # ...:hub/unknown
        "guardduty_is_enabled",  # ...:detector/unknown
        "config_recorder_all_regions_enabled",  # ...:recorder, named after the account
        "bedrock_guardrails_configured",  # ...:guardrails
        "iam_root_hardware_mfa_enabled",  # the root user
    ],
)
def test_placeholder_arns_are_findings_on_the_account(check: str) -> None:
    (account,) = connector().entities(aws_fail(check))

    assert isinstance(account, EntityRef) and account.kind is EntityKind.CLOUD_ACCOUNT
    assert account.identifiers[0].scheme == "aws_account_id"
    assert account.identifiers[0].value == "123456789012"


def test_the_password_policy_is_the_accounts_not_a_resource() -> None:
    # This account fixed its password policy, so its report has no such FAIL to replay.
    from lykoi.connectors.prowler.connector import _names_a_resource

    arn = "arn:aws:iam:us-east-1:123456789012:password-policy"
    assert not _names_a_resource(arn, "123456789012", "AwsIamPolicy", "123456789012")


def test_a_finding_title_says_the_check_failed() -> None:
    finding = dump(aws_fail("iam_root_hardware_mfa_enabled"))

    assert finding["finding_info"]["title"] == (
        "Failed: Root account has a hardware MFA device enabled"
    )
    assert finding["compliance"]["checks"][0]["name"] == (
        "Root account has a hardware MFA device enabled"  # the check keeps its own name
    )


def test_an_iam_user_is_a_user_of_its_account() -> None:
    finding = aws_fail("iam_user_mfa_enabled_console_access")
    account, user, link, *_ = connector().entities(finding)

    assert isinstance(user, EntityRef) and user.kind is EntityKind.USER
    assert user.identifiers[0].scheme == "aws_arn"
    assert user.identifiers[0].value == "arn:aws:iam::123456789012:user/example-user-2"
    assert user.display_name == "example-user-2"
    assert isinstance(link, RelationshipRef) and link.target_entity == account
    assert dump(finding)["severity_id"] == 4


def test_attached_policy_checks_name_the_user_not_the_policy() -> None:
    _, user, *_ = connector().entities(aws_fail("iam_policy_attached_only_to_group_or_roles"))

    assert isinstance(user, EntityRef)
    assert user.display_name == "example-user-1"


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


def test_an_unused_default_security_group_joins_only_when_it_fails() -> None:
    from lykoi.connectors.prowler.connector import _graph

    group = {
        "uid": "arn:aws:ec2:eu-west-1:123456789012:security-group/sg-0123",
        "name": "sg-0123",
        "type": "AwsEc2SecurityGroup",
        "data": {"metadata": {"name": "default", "network_interfaces": []}},
    }
    passing = _graph(group, "aws", "123456789012", "eu-west-1", "PASS")
    failing = _graph(group, "aws", "123456789012", "eu-west-1", "FAIL")
    in_use = {**group, "data": {"metadata": {"name": "default", "network_interfaces": [{}]}}}

    assert passing == {"self": None, "links": []}  # one per VPC per region: noise
    assert isinstance(failing, dict) and failing["self"] is not None  # its finding needs it
    used = _graph(in_use, "aws", "123456789012", "eu-west-1", "PASS")
    assert isinstance(used, dict) and used["self"] is not None


def test_users_and_policies_carry_the_facts_rules_read() -> None:
    """MFA and administrator rights as facts of the graph, never as a check's name."""
    _, _, user_facts = graph.aws(
        {"type": "AwsIamUser", "data": {"metadata": {"mfa_devices": [], "console_access": True}}},
        EntityKind.USER,
        "us-east-1",
        "123456789012",
    )
    admin = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    read = {"Statement": [{"Effect": "Allow", "Action": ["s3:Get*"], "Resource": "*"}]}
    deny = {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}

    assert user_facts == {"mfa": False, "console": True}
    for document, expected in ((admin, True), (read, False), (deny, False)):
        _, _, facts = graph.aws(
            {"type": "AwsIamPolicy", "data": {"metadata": {"document": document}}},
            EntityKind.POLICY,
            "us-east-1",
            "123456789012",
        )
        assert facts == {"privileged": expected}
