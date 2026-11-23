# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a Prowler result says about the graph, read from the resource's data (ADR 0015).

Prowler's json-ocsf report holds each resource's model under ``resources[].data``:
an instance's addresses, subnet and security groups, a group's members, a role's
trust policy and attached policies, a pod's node, image and service account. It
also holds secrets: user data, environment variables, policy documents, tags.

This module reads that data while the report is parsed and returns only
identifiers and the relationships they name, as plain JSON for the stored record:

    {"self": NODE | None, "links": [[relationship, END, END], ...]}

where an END is a NODE, "self" (the resource) or "account" (its account or cluster),

and a NODE is ``{"kind": ..., "ids": [[scheme, value], ...], "name": ..., "type": ...}``.
Nothing else from the resource's data is kept.

What Prowler's data does not hold is not guessed: an instance profile names no
role, a function its execution role, a load balancer its targets.
"""

import re
from typing import Any

from lykoi.connectors.sdk import EntityKind, address_identifier, image_entity

Node = dict[str, Any]
Link = list[Any]

AWS_KINDS: dict[str, EntityKind] = {
    "AwsIamUser": EntityKind.USER,
    "AwsIamRole": EntityKind.ROLE,
    "AwsIamGroup": EntityKind.GROUP,
    "AwsEc2Instance": EntityKind.HOST,
    "AwsLambdaFunction": EntityKind.WORKLOAD,
    "AwsEcsService": EntityKind.WORKLOAD,
    "AwsEcsTaskDefinition": EntityKind.WORKLOAD,
    "AwsS3Bucket": EntityKind.DATA_STORE,
    "AwsRdsDbInstance": EntityKind.DATA_STORE,
    "AwsRdsDbCluster": EntityKind.DATA_STORE,
    "AwsDynamoDbTable": EntityKind.DATA_STORE,
    "AwsSqsQueue": EntityKind.DATA_STORE,
    "AwsEfsFileSystem": EntityKind.DATA_STORE,
    "AwsEc2Vpc": EntityKind.NETWORK,
    "AwsEc2Subnet": EntityKind.NETWORK,
    "AwsElbv2LoadBalancer": EntityKind.SERVICE,
    "AwsElbLoadBalancer": EntityKind.SERVICE,
}
K8S_KINDS: dict[str, EntityKind] = {
    "Pod": EntityKind.WORKLOAD,
    "KubernetesPod": EntityKind.WORKLOAD,
    "Deployment": EntityKind.WORKLOAD,
    "DaemonSet": EntityKind.WORKLOAD,
    "StatefulSet": EntityKind.WORKLOAD,
    "Node": EntityKind.HOST,
    "ClusterRole": EntityKind.ROLE,
    "Role": EntityKind.ROLE,
    "ServiceAccount": EntityKind.USER,
}

ARN = re.compile(r"^arn:(aws[a-z-]*):([a-z0-9-]+):([a-z0-9-]*):(\d{12}|aws)?:(.+)$")
ASSUME = re.compile(r"^(sts:(AssumeRole\w*|\*)|\*)$", re.IGNORECASE)


def _str(value: Any) -> str:
    return "" if value is None else str(value).strip()


def node(kind: EntityKind, ids: list[list[str]], name: str = "", type_: str = "") -> Node:
    return {"kind": kind.value, "ids": ids, "name": name, "type": type_}


def _arn_node(arn: str, kind: EntityKind, name: str = "", type_: str = "") -> Node | None:
    if not ARN.match(arn):
        return None
    return node(kind, [["aws_arn", arn]], name or arn.rsplit("/", 1)[-1], type_)


def _ec2_arn(region: str, account: str, what: str, ident: str) -> str:
    return f"arn:aws:ec2:{region}:{account}:{what}/{ident}"


def _list(value: Any) -> list[Any]:
    if value is None:
        return []
    return list(value) if isinstance(value, list | tuple | set) else [value]


# AWS


def _policies(metadata: dict[str, Any]) -> list[Link]:
    links: list[Link] = []
    for attached in _list(metadata.get("attached_policies")):
        if not isinstance(attached, dict):
            continue
        policy = _arn_node(
            _str(attached.get("PolicyArn")),
            EntityKind.POLICY,
            _str(attached.get("PolicyName")),
            "AwsIamPolicy",
        )
        if policy:
            links.append(["has_policy", "self", policy])
    return links


def _principal(value: str) -> Node | None:
    """An AWS principal of a trust policy, as the entity it names."""
    if re.fullmatch(r"\d{12}", value):
        return node(EntityKind.CLOUD_ACCOUNT, [["aws_account_id", value]], value)
    match = ARN.match(value)
    if not match:
        return None
    service, account, path = match.group(2), match.group(4) or "", match.group(5)
    if service != "iam" or not account:
        return None
    if path == "root":
        return node(EntityKind.CLOUD_ACCOUNT, [["aws_account_id", account]], account)
    if path.startswith("user/"):
        return node(EntityKind.USER, [["aws_arn", value]], path.rsplit("/", 1)[-1], "AwsIamUser")
    if path.startswith("role/"):
        return node(EntityKind.ROLE, [["aws_arn", value]], path.rsplit("/", 1)[-1], "AwsIamRole")
    return None  # an assumed-role session or a federated user: not a lasting principal


def privileged(document: Any) -> bool:
    """Whether a policy document allows every action on every resource: administrator
    rights, whatever the policy is called (AdministratorAccess, or one written by hand)."""
    if not isinstance(document, dict):
        return False
    for statement in _list(document.get("Statement")):
        if not isinstance(statement, dict) or _str(statement.get("Effect")) != "Allow":
            continue
        actions = {_str(a) for a in _list(statement.get("Action"))}
        resources = {_str(r) for r in _list(statement.get("Resource"))}
        if "*" in actions and "*" in resources:
            return True
    return False


def _trust(document: Any) -> tuple[list[Link], dict[str, Any]]:
    """Who may assume a role, from its trust policy. Service and federated principals
    are kept as names in attributes; they are not entities Lykoi tracks."""
    links: list[Link] = []
    services: set[str] = set()
    anyone = False
    if not isinstance(document, dict):
        return links, {}
    for statement in _list(document.get("Statement")):
        if not isinstance(statement, dict) or _str(statement.get("Effect")) != "Allow":
            continue
        if not any(ASSUME.match(_str(a)) for a in _list(statement.get("Action"))):
            continue
        principal = statement.get("Principal")
        if principal == "*":
            anyone = True
            continue
        if not isinstance(principal, dict):
            continue
        for value in _list(principal.get("AWS")):
            if _str(value) == "*":
                anyone = True
            elif (found := _principal(_str(value))) is not None:
                links.append(["can_assume", found, "self"])
        services.update(_str(s) for s in _list(principal.get("Service")) if _str(s))
    facts: dict[str, Any] = {}
    if services:
        facts["trusted_services"] = sorted(services)[:20]
    if anyone:
        facts["trusted_by_anyone"] = True
    return links, facts


def _addresses(values: list[Any], scope: str) -> list[Link]:
    links: list[Link] = []
    for value in values:
        identifier = address_identifier(value, scope)
        if identifier is not None:
            shown = identifier.value.rpartition("|")[2]
            links.append(
                [
                    "has_ip",
                    "self",
                    node(EntityKind.IP, [[identifier.scheme, identifier.value]], shown),
                ]
            )
    return links


def _security_groups(ids: list[Any], region: str, account: str) -> list[Link]:
    return [
        [
            "protected_by",
            "self",
            node(
                EntityKind.CLOUD_RESOURCE,
                [["aws_arn", _ec2_arn(region, account, "security-group", _str(sg))]],
                _str(sg),
                "AwsEc2SecurityGroup",
            ),
        ]
        for sg in ids
        if _str(sg).startswith("sg-")
    ]


def _subnet(subnet: str, region: str, account: str) -> Node:
    return node(
        EntityKind.NETWORK,
        [["aws_arn", _ec2_arn(region, account, "subnet", subnet)], ["network_id", f"aws:{subnet}"]],
        subnet,
        "AwsEc2Subnet",
    )


def _vpc(vpc: str, region: str, account: str, name: str = "") -> Node:
    return node(
        EntityKind.NETWORK,
        [["aws_arn", _ec2_arn(region, account, "vpc", vpc)], ["network_id", f"aws:{vpc}"]],
        name or vpc,
        "AwsEc2Vpc",
    )


def _instance(
    metadata: dict[str, Any], region: str, account: str
) -> tuple[list[Link], list[list[str]]]:
    # Private addresses are scoped to the subnet: every AWS resource reports its subnet,
    # an instance never its VPC, and an address lives in exactly one subnet (ADR 0015).
    subnet = _str(metadata.get("subnet_id"))
    scope = f"aws:{subnet}" if subnet else f"aws:{account}:{region}"
    links = _addresses(
        [
            metadata.get("private_ip"),
            metadata.get("public_ip"),
            *_list(metadata.get("ipv6_addresses")),
        ],
        scope,
    )
    links += _security_groups(_list(metadata.get("security_groups")), region, account)
    if subnet:
        links.append(["in_network", "self", _subnet(subnet, region, account)])
    public_dns = _str(metadata.get("public_dns")).lower()
    public_ip = _str(metadata.get("public_ip"))
    if public_dns and public_ip:
        ip = address_identifier(public_ip, scope)
        if ip is not None:
            links.append(
                [
                    "resolves_to",
                    node(EntityKind.DOMAIN, [["fqdn", public_dns]], public_dns),
                    node(EntityKind.IP, [[ip.scheme, ip.value]], public_ip),
                ]
            )
    extra: list[list[str]] = []
    if _str(metadata.get("id")).startswith("i-"):
        extra.append(["aws_instance_id", _str(metadata.get("id"))])
    private_dns = _str(metadata.get("private_dns")).lower()
    if private_dns:
        # A Wazuh agent on the instance is usually named after the first label:
        # a shared hostname is a merge suggestion a person confirms (ADR 0004).
        extra += [["fqdn", private_dns], ["hostname", private_dns.split(".")[0]]]
    return links, extra


def _vpcs(metadata: dict[str, Any], region: str, account: str) -> list[Link]:
    """A VPC record, or Prowler's account-wide record of every VPC: each VPC in use or
    made on purpose, with its subnets. Unused default VPCs, one per region, are noise."""
    vpcs = [metadata] if "id" in metadata else [v for v in metadata.values() if isinstance(v, dict)]
    links: list[Link] = []
    for vpc in vpcs:
        vpc_id = _str(vpc.get("id"))
        if not vpc_id.startswith("vpc-") or (vpc.get("default") and not vpc.get("in_use")):
            continue
        where = _str(vpc.get("region")) or region
        parent = _vpc(vpc_id, where, account, _str(vpc.get("name")))
        links.append(["belongs_to", parent, "account"])
        for subnet in _list(vpc.get("subnets")):
            subnet_id = _str(subnet.get("id") if isinstance(subnet, dict) else subnet)
            if subnet_id.startswith("subnet-"):
                links.append(["part_of", _subnet(subnet_id, where, account), parent])
    return links


def aws(
    resource: dict[str, Any], kind: EntityKind, region: str, account: str
) -> tuple[list[Link], list[list[str]], dict[str, Any]]:
    """Links, extra identifiers and facts for an AWS resource of this kind."""
    metadata = (resource.get("data") or {}).get("metadata")
    if not isinstance(metadata, dict):
        return [], [], {}
    type_ = _str(resource.get("type"))
    links: list[Link] = []
    extra: list[list[str]] = []
    facts: dict[str, Any] = {}
    if kind in (EntityKind.USER, EntityKind.ROLE, EntityKind.GROUP):
        links += _policies(metadata)
    # Facts rules read (ADR 0015): never a check's name, only what is true of the thing.
    if kind is EntityKind.USER and "mfa_devices" in metadata:
        facts["mfa"] = bool(metadata.get("mfa_devices"))
        facts["console"] = bool(metadata.get("console_access"))
    if kind is EntityKind.POLICY and "document" in metadata:
        facts["privileged"] = privileged(metadata.get("document"))
    if kind is EntityKind.ROLE:
        trust, trusted = _trust(metadata.get("assume_role_policy"))
        links += trust
        facts.update(trusted)
    if kind is EntityKind.GROUP:
        for user in _list(metadata.get("users")):
            if isinstance(user, dict) and (
                member := _arn_node(
                    _str(user.get("arn")), EntityKind.USER, _str(user.get("name")), "AwsIamUser"
                )
            ):
                links.append(["member_of", member, "self"])
    if kind is EntityKind.HOST:
        links, extra = _instance(metadata, region, account)
    if kind in (EntityKind.HOST, EntityKind.WORKLOAD):
        # The role an instance (through its instance profile) or a function runs as.
        for arn in _list(metadata.get("iam_roles")):
            if role := _arn_node(_str(arn), EntityKind.ROLE, type_="AwsIamRole"):
                links.append(["runs_as", "self", role])
    if kind in (EntityKind.WORKLOAD, EntityKind.DATA_STORE, EntityKind.SERVICE):
        links += _security_groups(_list(metadata.get("security_groups")), region, account)
        subnets = [
            *_list(metadata.get("subnet_ids")),
            *(metadata.get("availability_zones") or {}).values(),
        ]
        links += [
            ["in_network", "self", _subnet(_str(s), region, account)]
            for s in subnets
            if _str(s).startswith("subnet-")
        ]
    if type_ == "AwsElbv2LoadBalancer" or type_ == "AwsElbLoadBalancer":
        dns = _str(metadata.get("dns")).lower()
        if dns:
            links.append(["resolves_to", node(EntityKind.DOMAIN, [["fqdn", dns]], dns), "self"])
        facts["scheme"] = _str(metadata.get("scheme")) or None
        listeners = metadata.get("listeners") or {}
        if isinstance(listeners, dict):
            facts["ports"] = (
                sorted(
                    {
                        int(v["port"])
                        for v in listeners.values()
                        if isinstance(v, dict) and str(v.get("port", "")).isdigit()
                    }
                )[:20]
                or None
            )
    if kind is EntityKind.NETWORK and type_ == "AwsEc2Vpc":
        links += _vpcs(metadata, region, account)
    return links, extra, {k: v for k, v in facts.items() if v is not None}


# Kubernetes


def _sa(cluster: str, namespace: str, name: str) -> Node:
    return node(
        EntityKind.USER,
        [["source_object", f"k8s:{cluster}:serviceaccount:{namespace}/{name}"]],
        f"{namespace}/{name}",
        "ServiceAccount",
    )


def k8s_node(cluster: str, name: str) -> Node:
    return node(EntityKind.HOST, [["k8s_node", f"{cluster}/{name}"]], name, "Node")


def kubernetes(
    resource: dict[str, Any], kind: EntityKind, cluster: str
) -> tuple[list[Link], list[list[str]], dict[str, Any]]:
    """Links and extra identifiers for a Kubernetes object of this kind."""
    metadata = (resource.get("data") or {}).get("metadata")
    if not isinstance(metadata, dict):
        return [], [], {}
    scope = f"k8s:{cluster}"
    links: list[Link] = []
    extra: list[list[str]] = []
    if kind is EntityKind.WORKLOAD:
        namespace = _str(metadata.get("namespace"))
        node_name = _str(metadata.get("node_name"))
        if node_name:
            links.append(["runs_on", "self", k8s_node(cluster, node_name)])
        account = _str(metadata.get("service_account"))
        if account and namespace:
            links.append(["runs_as", "self", _sa(cluster, namespace, account)])
        if not metadata.get("host_network"):
            links += _addresses([metadata.get("pod_ip")], scope)
        for container in [
            *((metadata.get("containers") or {}).values()),
            *((metadata.get("init_containers") or {}).values()),
        ]:
            image = image_entity(container.get("image")) if isinstance(container, dict) else None
            if image is not None:
                ids = [[i.scheme, i.value] for i in image.identifiers]
                links.append(
                    [
                        "runs_image",
                        "self",
                        node(EntityKind.CONTAINER_IMAGE, ids, image.display_name or ""),
                    ]
                )
    if kind is EntityKind.HOST:
        name = _str(metadata.get("name"))
        if name:
            extra.append(["k8s_node", f"{cluster}/{name}"])
    return links, extra, {}
