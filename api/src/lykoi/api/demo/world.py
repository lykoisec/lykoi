# SPDX-License-Identifier: AGPL-3.0-or-later
"""The rest of the demo's world: the same company seen by Prowler, Nuclei and CISA KEV.

web-prod-03, the server Wazuh watches, is an EC2 instance (its agent reports the
instance ID) with a public address behind shop.example.com. Two of its CVEs are in
CISA KEV. The server runs as a role with AdministratorAccess, and in the same AWS
account a developer without MFA is in a group with it. Every record is shaped like the
tool's own output and goes through its connector, so the demo shows the paths and
incidents Lykoi finds across sources (ADR 0015, ADR 0017). Everything here is
invented, on documentation addresses (RFC 5737) and example.com names.
"""

import json
from datetime import datetime, timedelta
from typing import Any

from lykoi.api.demo.wazuh import BY_NAME, EC2_INSTANCE

ACCOUNT = "123456789012"
REGION = "eu-west-1"
INSTANCE_ID = EC2_INSTANCE
PUBLIC_IP = "203.0.113.10"
SHOP = "shop.example.com"
SUBNET = "subnet-0a1b2c3d4e5f60001"
WEB_SG = "sg-0a1b2c3d4e5f60002"

# The CVEs on web-prod-03 that CISA really lists, with the dates it added them.
KEV = [
    {"cveID": "CVE-2023-44487", "dateAdded": "2023-10-10", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2023-4911", "dateAdded": "2023-11-21", "knownRansomwareCampaignUse": "Unknown"},
]


def _arn(service: str, path: str, region: str = "") -> str:
    return f"arn:aws:{service}:{region}:{ACCOUNT}:{path}"


def _result(
    now: datetime,
    check: str,
    title: str,
    status: str,
    severity: str,
    resource: dict[str, Any],
    metadata: dict[str, Any],
) -> dict[str, Any]:
    """One result of `prowler aws --output-formats json-ocsf`, as Prowler 5 writes it."""
    return {
        "metadata": {"event_code": check, "product": {"name": "Prowler", "vendor_name": "Prowler"}},
        "finding_info": {
            "uid": f"prowler-aws-{check}-{ACCOUNT}-{resource['region']}-{resource['name']}",
            "title": title,
            "desc": f"Demo check: {title}.",
            "created_time_dt": now.isoformat(),
        },
        "status_code": status,
        "status_detail": f"{resource['name']}: {'fails' if status == 'FAIL' else 'passes'}.",
        "severity": severity,
        "time_dt": now.isoformat(),
        "cloud": {
            "provider": "aws",
            "account": {"uid": ACCOUNT, "name": "acme-production"},
            "region": resource["region"],
        },
        "remediation": {"desc": f"Make sure that {title[0].lower()}{title[1:]}.", "references": []},
        "unmapped": {"provider": "aws", "compliance": {"CIS-2.0": ["1.10"]}},
        "resources": [{**resource, "data": {"details": "", "metadata": metadata}}],
    }


def prowler_report(now: datetime) -> bytes:
    """The AWS account behind the demo company, scanned by Prowler an hour ago."""
    scanned = now - timedelta(hours=1)
    instance = {
        "uid": _arn("ec2", f"instance/{INSTANCE_ID}", REGION),
        "name": INSTANCE_ID,
        "type": "AwsEc2Instance",
        "region": REGION,
        "group": {"name": "ec2"},
    }
    instance_data = {
        "id": INSTANCE_ID,
        "private_ip": BY_NAME["web-prod-03"].ip,
        "public_ip": PUBLIC_IP,
        "private_dns": "ip-10-20-1-13.eu-west-1.compute.internal",
        "public_dns": "ec2-203-0-113-10.eu-west-1.compute.amazonaws.com",
        "security_groups": [WEB_SG],
        "subnet_id": SUBNET,
        "user_data": "never kept",
    }
    dev = {
        "uid": _arn("iam", "user/dev"),
        "name": "dev",
        "type": "AwsIamUser",
        "region": "us-east-1",
        "group": {"name": "iam"},
    }
    dev_data = {
        "arn": dev["uid"],
        "name": "dev",
        "mfa_devices": [],
        "console_access": True,
        "attached_policies": [],
    }
    admin_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
    admins = {
        "uid": _arn("iam", "group/Admins"),
        "name": "Admins",
        "type": "AwsIamGroup",
        "region": "us-east-1",
        "group": {"name": "iam"},
    }
    admins_data = {
        "arn": admins["uid"],
        "name": "Admins",
        "users": [{"arn": dev["uid"], "name": "dev"}],
        "attached_policies": [{"PolicyArn": admin_arn, "PolicyName": "AdministratorAccess"}],
    }
    policy = {
        "uid": admin_arn,
        "name": "AdministratorAccess",
        "type": "AwsIamPolicy",
        "region": "us-east-1",
        "group": {"name": "iam"},
    }
    policy_data = {
        "arn": admin_arn,
        "name": "AdministratorAccess",
        "document": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
        },
    }
    web_role = {
        "uid": _arn("iam", "role/web-prod"),
        "name": "web-prod",
        "type": "AwsIamRole",
        "region": "us-east-1",
        "group": {"name": "iam"},
    }
    web_role_data = {
        "arn": web_role["uid"],
        "name": "web-prod",
        "attached_policies": [{"PolicyArn": admin_arn, "PolicyName": "AdministratorAccess"}],
        "assume_role_policy": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "ec2.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }
            ],
        },
    }
    results = [
        _result(
            scanned,
            "iam_role_administratoraccess_policy",
            "IAM role does not have AdministratorAccess attached",
            "FAIL",
            "high",
            web_role,
            web_role_data,
        ),
        _result(
            scanned,
            "ec2_instance_port_ssh_exposed_to_internet",
            "EC2 instance does not expose SSH (22) to the internet",
            "FAIL",
            "high",
            instance,
            instance_data,
        ),
        _result(
            scanned,
            "ec2_instance_imdsv2_enabled",
            "EC2 instance requires IMDSv2",
            "PASS",
            "medium",
            instance,
            instance_data,
        ),
        _result(
            scanned,
            "iam_user_mfa_enabled_console_access",
            "IAM user with console access has MFA enabled",
            "FAIL",
            "high",
            dev,
            dev_data,
        ),
        _result(
            scanned,
            "iam_group_administrator_access_policy",
            "IAM group does not have AdministratorAccess attached",
            "FAIL",
            "high",
            admins,
            admins_data,
        ),
        _result(
            scanned,
            "iam_aws_attached_policy_no_administrative_privileges",
            "AWS-managed policy attached to identities grants no administrative privileges",
            "FAIL",
            "high",
            policy,
            policy_data,
        ),
    ]
    # What the managed runner adds after Prowler (aws_context.py): the instance's role.
    results.append(
        {
            "metadata": {
                "event_code": "lykoi-aws-context",
                "product": {"name": "Lykoi", "vendor_name": "Lykoi"},
            },
            "time_dt": scanned.isoformat(),
            "cloud": {"provider": "aws", "account": {"uid": ACCOUNT}, "region": REGION},
            "resources": [
                {
                    **instance,
                    "data": {"metadata": {"id": INSTANCE_ID, "iam_roles": [web_role["uid"]]}},
                }
            ],
        }
    )
    return json.dumps(results).encode()


def nuclei_results(now: datetime) -> bytes:
    """A Nuclei scan of the shop, from outside, this morning."""
    scanned = (now - timedelta(hours=3)).isoformat().replace("+00:00", "Z")
    base = {
        "type": "http",
        "host": SHOP,
        "port": "443",
        "scheme": "https",
        "url": f"https://{SHOP}",
        "ip": PUBLIC_IP,
        "timestamp": scanned,
    }
    lines = [
        {
            **base,
            "template-id": "tech-detect",
            "matched-at": f"https://{SHOP}",
            "info": {"name": "Wappalyzer Technology Detection", "severity": "info"},
        },
        {
            **base,
            "template-id": "CVE-2023-44487",
            "matched-at": f"https://{SHOP}",
            "info": {
                "name": "HTTP/2 Rapid Reset",
                "severity": "high",
                "description": "The HTTP/2 protocol allows a denial of service because request "
                "cancellation can reset many streams quickly.",
                "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2023-44487"],
                "classification": {"cve-id": ["cve-2023-44487"], "cvss-score": 7.5},
                "remediation": "Upgrade the web server to a release that limits stream resets.",
            },
        },
        {
            **base,
            "template-id": "exposed-admin-panel",
            "matched-at": f"https://{SHOP}/admin",
            "info": {
                "name": "Admin Panel Exposed",
                "severity": "medium",
                "description": "The shop's administration login is reachable from the internet.",
            },
        },
    ]
    return ("\n".join(json.dumps(line) for line in lines) + "\n").encode()


def kev_records() -> list[dict[str, Any]]:
    """KEV entries as the intel connector collects them."""
    return [
        {"cve": e["cveID"], "added": e["dateAdded"], "ransomware": e["knownRansomwareCampaignUse"]}
        for e in KEV
    ]
