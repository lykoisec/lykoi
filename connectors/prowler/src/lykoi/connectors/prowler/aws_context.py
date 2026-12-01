# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run Prowler, then add what Prowler does not report: the role each EC2 instance and
Lambda function runs as (ADR 0015).

Prowler's report names an instance's instance profile, never the role inside it, and a
function's role not at all. The managed runner runs this script with the Prowler
image's own Python, which ships boto3, so Lykoi adds no dependency:

    python -I aws_context.py --report results.ocsf.json [--role ARN [--external-id X]]
        [--region R ...] -- prowler aws ...
    python -I aws_context.py --check

The second form says whether the runner's own credentials work (RunnerSpec.check).

It makes three kinds of read-only calls with the credentials Prowler used, all in AWS's
SecurityAudit policy: ec2:DescribeInstances, iam:ListInstanceProfiles and
lambda:ListFunctions. It appends one record per instance or function that runs as a
role, shaped like a Prowler result of product "Lykoi", holding only ARNs and IDs. If a
call is refused, the scan still counts: the report just lacks those links.

Only the standard library at import time: this file runs outside Lykoi's environment.
"""

import argparse
import json
import subprocess
import sys
from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, datetime
from typing import Any

EVENT_CODE = "lykoi-aws-context"
PRODUCT = "Lykoi"


def _warn(message: str) -> None:
    print(f"lykoi-aws-context: {message}", file=sys.stderr)


def _pages(
    call: Callable[..., dict[str, Any]], key: str, returned: str, sent: str
) -> Iterator[Any]:
    """Every item of a paginated AWS list call: the page marker comes back as
    ``returned`` and goes in the next request as ``sent``."""
    params: dict[str, Any] = {}
    while True:
        page = call(**params)
        yield from page.get(key) or []
        marker = page.get(returned)
        if not marker:
            return
        params[sent] = marker


def _record(account: str, region: str, resource: dict[str, Any], now: str) -> dict[str, Any]:
    return {
        "metadata": {
            "event_code": EVENT_CODE,
            "product": {"name": PRODUCT, "vendor_name": PRODUCT},
        },
        "time_dt": now,
        "cloud": {"provider": "aws", "account": {"uid": account}, "region": region},
        "resources": [resource],
    }


def records(
    clients: Callable[[str, str], Any], account: str, partition: str, regions: Iterable[str]
) -> list[dict[str, Any]]:
    """The context records for these regions; ``clients(service, region)`` gives a boto3
    client. Each call that fails is skipped with a warning."""
    now = datetime.now(UTC).isoformat()
    roles_of: dict[str, list[str]] = {}
    try:
        iam = clients("iam", "us-east-1")
        for profile in _pages(iam.list_instance_profiles, "InstanceProfiles", "Marker", "Marker"):
            roles_of[str(profile.get("Arn", ""))] = [
                str(r["Arn"]) for r in profile.get("Roles") or [] if r.get("Arn")
            ]
    except Exception as error:
        _warn(f"iam:ListInstanceProfiles failed ({type(error).__name__}); instances get no role")
    found: list[dict[str, Any]] = []
    for region in regions:
        try:
            ec2 = clients("ec2", region)
            for reservation in _pages(
                ec2.describe_instances, "Reservations", "NextToken", "NextToken"
            ):
                for instance in reservation.get("Instances") or []:
                    profile = str((instance.get("IamInstanceProfile") or {}).get("Arn", ""))
                    roles = roles_of.get(profile) or []
                    ident = str(instance.get("InstanceId", ""))
                    if roles and ident.startswith("i-"):
                        arn = f"arn:{partition}:ec2:{region}:{account}:instance/{ident}"
                        found.append(
                            _record(
                                account,
                                region,
                                {
                                    "uid": arn,
                                    "name": ident,
                                    "type": "AwsEc2Instance",
                                    "region": region,
                                    "data": {"metadata": {"id": ident, "iam_roles": roles}},
                                },
                                now,
                            )
                        )
        except Exception as error:
            _warn(f"ec2:DescribeInstances failed in {region} ({type(error).__name__})")
        try:
            functions = clients("lambda", region)
            for function in _pages(functions.list_functions, "Functions", "NextMarker", "Marker"):
                arn, role = str(function.get("FunctionArn", "")), str(function.get("Role", ""))
                if arn and role:
                    found.append(
                        _record(
                            account,
                            region,
                            {
                                "uid": arn,
                                "name": str(function.get("FunctionName", "")),
                                "type": "AwsLambdaFunction",
                                "region": region,
                                "data": {"metadata": {"iam_roles": [role]}},
                            },
                            now,
                        )
                    )
        except Exception as error:
            _warn(f"lambda:ListFunctions failed in {region} ({type(error).__name__})")
    return found


def append(report: str, extra: list[dict[str, Any]]) -> None:
    """Add records to a json-ocsf report, a JSON array."""
    if not extra:
        return
    with open(report, encoding="utf-8") as stream:
        results = json.load(stream)
    if not isinstance(results, list):
        raise ValueError("The Prowler report is not a JSON array.")
    with open(report, "w", encoding="utf-8") as stream:
        json.dump(results + extra, stream)


def _session(role: str | None, external_id: str | None) -> Any:
    import boto3  # type: ignore[import-not-found]

    session = boto3.Session()
    if not role:
        return session
    params = {"RoleArn": role, "RoleSessionName": "lykoi-aws-context", "DurationSeconds": 3600}
    if external_id:
        params["ExternalId"] = external_id
    credentials = session.client("sts").assume_role(**params)["Credentials"]
    return boto3.Session(
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"],
    )


# What the runner shows in Lykoi when its credentials cannot scan, by botocore error name.
NO_CREDENTIALS = (
    "The Prowler runner has no AWS credentials. Give it a read-only role or mount a "
    "read-only profile (runners/README.md)."
)
REFUSED = (
    "AWS refused the Prowler runner's credentials ({error}): they may have expired or been deleted."
)
UNREACHABLE = "The Prowler runner cannot reach AWS ({error}). Check its network."


def check(identity: Callable[[], dict[str, Any]]) -> str | None:
    """Why the runner's own credentials cannot scan, or None when AWS knows them.

    ``identity`` is sts:GetCallerIdentity, which needs no permission and costs nothing.
    Run at the runner's start and then every few minutes, so Lykoi says so before the
    first scan fails, not after.
    """
    try:
        identity()
    except Exception as error:
        name = type(error).__name__
        if name in ("NoCredentialsError", "PartialCredentialsError"):
            return NO_CREDENTIALS
        if name == "ClientError":
            code = getattr(error, "response", {}).get("Error", {}).get("Code", name)
            return REFUSED.format(error=code)
        if name in ("EndpointConnectionError", "ConnectTimeoutError", "ReadTimeoutError"):
            return UNREACHABLE.format(error=name)
        return f"The Prowler runner cannot use its AWS credentials ({name})."
    return None


def main(argv: list[str]) -> int:
    if argv == ["--check"]:
        import boto3

        problem = check(lambda: boto3.Session().client("sts").get_caller_identity())
        if problem:
            print(problem, file=sys.stderr)
            return 1
        return 0
    parser = argparse.ArgumentParser(prog="aws_context")
    parser.add_argument("--report", required=True)
    parser.add_argument("--role")
    parser.add_argument("--external-id")
    parser.add_argument("--region", action="append", default=[])
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("no Prowler command after --")
    code = subprocess.run(command, check=False).returncode  # noqa: S603 - built by the connector
    if code != 0:
        return code
    try:
        session = _session(args.role, args.external_id)
        identity = session.client("sts").get_caller_identity()
        account, partition = str(identity["Account"]), str(identity["Arn"]).split(":")[1]
        regions = args.region or [
            r["RegionName"]
            for r in session.client("ec2", "us-east-1").describe_regions()["Regions"]
        ]
        extra = records(
            lambda service, region: session.client(service, region), account, partition, regions
        )
        append(args.report, extra)
    except Exception as error:
        _warn(f"no roles for instances and functions ({type(error).__name__}: {error})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
