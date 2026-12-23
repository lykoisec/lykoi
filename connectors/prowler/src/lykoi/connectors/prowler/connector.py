# SPDX-License-Identifier: AGPL-3.0-or-later
"""Parse Prowler json-ocsf reports and map them to Lykoi (ADR 0012)."""

import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from importlib.metadata import version as package_version
from typing import Any, BinaryIO, ClassVar

from py_ocsf_models.events.findings.activity_id import ActivityID
from py_ocsf_models.events.findings.compliance_finding import ComplianceFinding
from py_ocsf_models.events.findings.compliance_finding_type_id import ComplianceFindingTypeID
from py_ocsf_models.events.findings.severity_id import SeverityID
from py_ocsf_models.events.findings.status_id import StatusID
from py_ocsf_models.objects.check import Check
from py_ocsf_models.objects.compliance import Compliance
from py_ocsf_models.objects.compliance_status import StatusID as ComplianceStatusID
from py_ocsf_models.objects.finding_info import FindingInformation
from py_ocsf_models.objects.metadata import Metadata
from py_ocsf_models.objects.product import Product
from py_ocsf_models.objects.remediation import Remediation
from py_ocsf_models.objects.resource_details import ResourceDetails
from pydantic import BaseModel, JsonValue

from lykoi.connectors.prowler import aws_context, graph
from lykoi.connectors.prowler.managed import ProwlerJob, ProwlerSettings
from lykoi.connectors.sdk import (
    ConnectorInfo,
    EntityKind,
    EntityRef,
    Identifier,
    IdentifierScheme,
    ManagedSource,
    RawRecord,
    RelationshipKind,
    RelationshipRef,
    RunnerSpec,
    iter_json_array,
)

SUPPORTED = {"aws", "kubernetes"}
# Where Prowler runs AWS's global checks (IAM, the root user): the first look at an account.
FIRST_LOOK = "us-east-1"
REPORT_SUFFIX = ".ocsf.json"
# Where the runner image puts the context script, and the Prowler image's Python (with
# boto3) that runs it (runners/prowler/Dockerfile).
CONTEXT_PYTHON = "/home/prowler/.venv/bin/python"
CONTEXT_SCRIPT = "/opt/lykoi/aws_context.py"
SEVERITY = {
    "critical": SeverityID.Critical,
    "high": SeverityID.High,
    "medium": SeverityID.Medium,
    "low": SeverityID.Low,
    "informational": SeverityID.Informational,
}


def _str(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _provider(result: dict[str, Any]) -> str:
    unmapped = result.get("unmapped") or {}
    cloud = result.get("cloud") or {}
    return _str(unmapped.get("provider") or cloud.get("provider")).lower()


def _time(result: dict[str, Any]) -> datetime:
    text = _str(result.get("time_dt") or (result.get("finding_info") or {}).get("created_time_dt"))
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(UTC)
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)  # Prowler writes UTC


def _keep(result: dict[str, Any], provider: str) -> dict[str, JsonValue]:
    """What Lykoi keeps of one result: never the resource's data (specs, tags), only the
    identifiers and relationships ``graph`` reads from it (ADR 0015)."""
    info = result.get("finding_info") or {}
    cloud = result.get("cloud") or {}
    unmapped = result.get("unmapped") or {}
    resource = (result.get("resources") or [{}])[0] or {}
    remediation = result.get("remediation") or {}
    compliance = unmapped.get("compliance") or {}
    account = _str((cloud.get("account") or {}).get("uid") or unmapped.get("provider_uid"))
    region = _str(resource.get("region") or cloud.get("region"))
    return {
        "graph": _graph(resource, provider, account, region, _str(result.get("status_code"))),
        "provider": provider,
        "uid": _str(info.get("uid")),
        "check": _str((result.get("metadata") or {}).get("event_code"))
        or _str((info.get("analytic") or {}).get("uid")),
        "title": _str(info.get("title")),
        "desc": _str(info.get("desc")),
        "status_detail": _str(result.get("status_detail") or result.get("message")),
        "severity": _str(result.get("severity")).lower(),
        "risk": _str(result.get("risk_details")),
        "account": account,
        "account_name": _str((cloud.get("account") or {}).get("name")),
        "region": region,
        "resource": {
            "uid": _str(resource.get("uid")),
            "name": _str(resource.get("name")),
            "type": _str(resource.get("type")),
            "namespace": _str(resource.get("namespace")),
            "service": _str((resource.get("group") or {}).get("name")),
        },
        "remediation": _str(remediation.get("desc")),
        "references": list[JsonValue]([_str(r) for r in remediation.get("references") or []][:20]),
        "compliance": {
            _str(framework): list[JsonValue]([_str(r) for r in requirements or []][:50])
            for framework, requirements in list(compliance.items())[:100]
            if isinstance(requirements, list)
        },
    }


def _names_a_resource(uid: str, name: str, kind: str, account: str) -> bool:
    """Whether an AWS result is about a resource, or about the account in one region.

    Prowler gives account-level checks a placeholder ARN: ``...:hub/unknown`` when
    Security Hub is off, ``...:recorder`` named after the account when AWS Config is.
    Those are the account's findings, not resources of their own, and so are
    the root user's (``<root_account>``).
    """
    if not uid.startswith("arn:"):
        return False
    path = uid.split(":", 5)[-1]
    if (
        path == "unknown"
        or path.endswith("/unknown")
        or name in (account, "unknown", "<root_account>")
    ):
        return False
    return not (kind == "Other" and "/" not in path and ":" not in path)


def _unused_default(resource: dict[str, Any]) -> bool:
    """A default security group no interface uses: one per VPC per region, all alike.
    It joins the graph only if a check fails on it, so the graph shows what matters."""
    metadata = (resource.get("data") or {}).get("metadata") or {}
    return (
        _str(resource.get("type")) == "AwsEc2SecurityGroup"
        and isinstance(metadata, dict)
        and _str(metadata.get("name")) == "default"
        and not metadata.get("network_interfaces")
    )


def _graph(
    resource: dict[str, Any], provider: str, account: str, region: str, status: str = ""
) -> JsonValue:
    """The resource as a graph node, with its links (see ``graph``). None when the result
    is about the account rather than a resource of its own."""
    uid, name = _str(resource.get("uid")), _str(resource.get("name"))
    type_ = _str(resource.get("type"))
    if provider == "aws":
        if not _names_a_resource(uid, name, type_, account):
            # About the account, but its data may still name things: every VPC, for one.
            kind = graph.AWS_KINDS.get(type_, EntityKind.CLOUD_RESOURCE)
            links = (
                graph.aws(resource, kind, region, account)[0] if kind is EntityKind.NETWORK else []
            )
            return {"self": None, "links": list[JsonValue](links)}
        if status.upper() == "PASS" and _unused_default(resource):
            return {"self": None, "links": []}
        head = name.split("/")[0]
        if head and uid.endswith(f"/{head}"):
            name = head  # "user/Policy" in attached-policy checks: the user is the resource
        kind = graph.AWS_KINDS.get(type_, EntityKind.CLOUD_RESOURCE)
        if type_ == "AwsIamPolicy" and ":policy/" in uid:
            kind = EntityKind.POLICY  # Prowler also files the password policy under this type
        links, extra, facts = graph.aws(resource, kind, region, account)
        ids = [["aws_arn", uid], *extra]
    else:
        if not uid:
            return {"self": None, "links": []}
        kind = graph.K8S_KINDS.get(type_, EntityKind.CLOUD_RESOURCE)
        links, extra, facts = graph.kubernetes(resource, kind, account)
        ids = [["k8s_uid", uid], *extra]
    namespace = _str(resource.get("namespace"))
    if namespace == "cluster-wide":
        namespace = ""  # Prowler's word for objects in no namespace (ClusterRoles)
    shown = f"{namespace}/{name}" if namespace and name else name or uid
    self_node = graph.node(kind, ids, shown, type_)
    self_node["facts"] = {"type": type_ or None, "region": region or None, **facts}
    found: JsonValue = {"self": self_node, "links": list[JsonValue](links)}
    return found


# "... CRITICAL: NoCredentialsError[1432]: Unable to locate credentials"
CRITICAL = re.compile(r"CRITICAL:\s*(\w+?)(?:\[\d+\])?:\s*(.+)$")


def _ref(found: Any) -> EntityRef | None:
    """An entity reference from a stored graph node, or None if it is not one."""
    if not isinstance(found, dict):
        return None
    try:
        facts = found.get("facts") or {}
        return EntityRef(
            kind=EntityKind(found["kind"]),
            identifiers=tuple(
                Identifier.model_validate({"scheme": scheme, "value": value})
                for scheme, value in found.get("ids") or []
            ),
            display_name=_str(found.get("name"))[:512] or None,
            attributes={k: v for k, v in facts.items() if v is not None},
        )
    except (KeyError, ValueError):
        return None


class ProwlerConnector(ManagedSource):
    info: ClassVar[ConnectorInfo] = ConnectorInfo(
        name="prowler",
        version=package_version("lykoi-connector-prowler"),
        supported_source_versions=">=5.0,<6",
        display_name="Prowler",
        description="Cloud and Kubernetes posture checks, from Prowler json-ocsf reports.",
    )
    file_command: ClassVar[str] = (
        "prowler aws --output-formats json-ocsf --output-directory . --output-filename report"
    )
    config_model: ClassVar[type[BaseModel]] = ProwlerSettings
    # Managed runs scan AWS; Kubernetes reports are imported (ADR 0013).
    runner: ClassVar[RunnerSpec] = RunnerSpec(
        tool="prowler",
        version="5.54.0",
        params=ProwlerJob,
        env_prefixes=("AWS_",),
        output_suffix=REPORT_SUFFIX,
        wrapper=(CONTEXT_PYTHON, "-I", CONTEXT_SCRIPT),
        check=(CONTEXT_PYTHON, "-I", CONTEXT_SCRIPT, "--check"),
    )

    @classmethod
    def job_params(cls, settings: dict[str, Any]) -> list[BaseModel]:
        """Jobs that show results early (ADR 0013): one per listed region, so they run side
        by side; for the whole account, first a quick look at us-east-1, where Prowler runs
        the account-wide IAM checks, then everything. Findings from both are one set."""
        source = ProwlerSettings.model_validate(settings)
        common = {"role_arn": source.role_arn, "external_id": source.external_id}
        if source.regions:
            return [ProwlerJob(regions=[region], **common) for region in source.regions]
        return [ProwlerJob(regions=[FIRST_LOOK], **common), ProwlerJob(regions=None, **common)]

    @classmethod
    def failure_reason(cls, stderr: str) -> str:
        """Prowler's last CRITICAL line, without its file and module prefix."""
        found = [m for line in stderr.splitlines() if (m := CRITICAL.search(line.strip()))]
        if not found:
            return super().failure_reason(stderr)
        error, message = found[-1].groups()
        if error == "NoCredentialsError":
            return (
                "Prowler found no AWS credentials where the runner runs. Give the runner a "
                "read-only role or mount a read-only profile (runners/README.md)."
            )
        # Prowler often repeats the error's name inside its message.
        message = re.sub(rf"^{error}(?:\[\d+\])?:\s*", "", message.strip())
        if error == "AWSAssumeRoleError":
            detail = message.split(" - ", 1)[-1]
            return (
                f"The runner's credentials cannot assume the source's role: "
                f"{detail[:500].rstrip('. ')}. "
                "Check that the role trusts them, and the external ID if it asks for one."
            )
        return f"Prowler stopped: {error}: {message[:500]}"

    def wrapper_args(self, params: BaseModel, output: str) -> list[str]:
        """For aws_context.py, which runs Prowler and then adds the roles instances and
        functions run as: the report, and the same account and regions."""
        job = ProwlerJob.model_validate(params.model_dump())
        args = ["--report", f"{output}{REPORT_SUFFIX}"]
        if job.role_arn:
            args += ["--role", job.role_arn]
            if job.external_id:
                args += ["--external-id", job.external_id]
        for region in job.regions or []:
            args += ["--region", region]
        return args

    def build_argv(self, params: BaseModel, output: str) -> list[str]:
        job = ProwlerJob.model_validate(params.model_dump())
        directory, _, name = output.rpartition("/")
        argv = [
            "prowler",
            "aws",
            "--no-banner",
            "--ignore-exit-code-3",  # 3 means some checks failed: that is the report
            "--output-formats",
            "json-ocsf",
            "--output-directory",
            directory or ".",
            "--output-filename",
            name,
        ]
        if job.role_arn:
            argv += ["--role", job.role_arn]
            if job.external_id:
                argv += ["--external-id", job.external_id]
        if job.regions:
            argv += ["--region", *job.regions]
        return argv

    def parse(self, stream: BinaryIO) -> Iterator[RawRecord]:
        """A ``fail`` or ``pass`` record per result; MANUAL results are skipped.

        The report is untrusted: it is read as JSON only, one result at a time,
        and refused (ValueError) if it is not a Prowler report Lykoi supports.
        """
        for result in iter_json_array(stream):
            if not isinstance(result, dict):
                raise ValueError("This is not a Prowler json-ocsf report.")
            product = _str(((result.get("metadata") or {}).get("product") or {}).get("name"))
            code = _str((result.get("metadata") or {}).get("event_code"))
            if product == aws_context.PRODUCT and code == aws_context.EVENT_CODE:
                # What the runner adds (aws_context.py): links, never a finding.
                if _provider(result) == "aws":
                    yield RawRecord(
                        source="prowler",
                        kind="context",
                        observed_at=_time(result),
                        data=_keep(result, "aws"),
                    )
                continue
            if product.lower() != "prowler" or not (result.get("finding_info") or {}).get("uid"):
                raise ValueError("This is not a Prowler json-ocsf report.")
            provider = _provider(result)
            if provider == "iac":
                raise ValueError(
                    "Infrastructure as code reports are not supported yet: Lykoi tracks "
                    "deployed things. Upload a report of an AWS account or a Kubernetes cluster."
                )
            if provider not in SUPPORTED:
                raise ValueError(
                    f"Prowler reports for {provider or 'this provider'} are not supported yet. "
                    "Lykoi reads AWS and Kubernetes reports."
                )
            status = _str(result.get("status_code")).upper()
            if status not in ("FAIL", "PASS"):
                continue  # MANUAL: a person has to check it, nothing to store
            yield RawRecord(
                source="prowler",
                kind=status.lower(),
                observed_at=_time(result),
                data=_keep(result, provider),
            )

    def resolves(self, record: RawRecord) -> Iterable[str]:
        """A PASS resolves the FAIL of the same check on the same resource (ADR 0012)."""
        uid = _str(record.data.get("uid"))
        return [uid] if record.kind == "pass" and uid else []

    def entities(self, record: RawRecord) -> Iterable[EntityRef | RelationshipRef]:
        """The account, the resource and what its data links it to, for every result:
        a resource that passes every check is still part of the graph (ADR 0015).
        Linked entities appear only inside relationships, so findings attach to the
        resource and the account alone."""
        data: dict[str, Any] = record.data
        account = self._account(data)
        if account is None:
            return []
        refs: list[EntityRef | RelationshipRef] = [account]
        found = data.get("graph") or {}
        resource = _ref(found.get("self"))
        if resource is not None:
            refs.append(resource)
            # AWS-managed policies (arn:aws:iam::aws:policy/...) are checked in every
            # account but belong to none: they are reached through who holds them.
            if not any(i.value.startswith("arn:aws:iam::aws:") for i in resource.identifiers):
                refs.append(
                    RelationshipRef(
                        kind=RelationshipKind.BELONGS_TO,
                        source_entity=resource,
                        target_entity=account,
                    )
                )
        named = {"self": resource, "account": account}
        for kind, source, target in found.get("links") or []:
            ends = [
                named.get(end) if isinstance(end, str) else _ref(end) for end in (source, target)
            ]
            if ends[0] is None or ends[1] is None:
                continue
            try:
                refs.append(
                    RelationshipRef(
                        kind=RelationshipKind(kind), source_entity=ends[0], target_entity=ends[1]
                    )
                )
            except ValueError:
                continue  # a pair the model does not allow: never let it cost the finding
        return refs

    @staticmethod
    def _account(data: dict[str, Any]) -> EntityRef | None:
        uid = _str(data.get("account"))
        if not uid:
            return None
        scheme: IdentifierScheme = (
            "aws_account_id" if data.get("provider") == "aws" else "k8s_cluster"
        )
        return EntityRef(
            kind=EntityKind.CLOUD_ACCOUNT,
            identifiers=(Identifier(scheme=scheme, value=uid),),
            display_name=_str(data.get("account_name")) or uid,
        )

    def normalize(self, record: RawRecord) -> Iterable[BaseModel]:
        if record.kind != "fail":
            return []
        data: dict[str, Any] = record.data
        resource = data.get("resource") or {}
        check = _str(data.get("check"))
        frameworks: dict[str, list[str]] = data.get("compliance") or {}
        title = _str(data.get("title")) or check
        return [
            ComplianceFinding(
                metadata=Metadata(
                    product=Product(vendor_name="Prowler", name="Prowler"), log_provider="prowler"
                ),
                activity_id=ActivityID.Create,
                type_uid=ComplianceFindingTypeID.Create,
                severity_id=SEVERITY.get(_str(data.get("severity")), SeverityID.Unknown),
                status_id=StatusID.New,
                time=int(record.observed_at.timestamp() * 1000),
                time_dt=record.observed_at,
                finding_info=FindingInformation(
                    uid=_str(data.get("uid"))[:500],
                    # Prowler titles state what should be true ("Root account has a
                    # hardware MFA device enabled"); this finding says it is not.
                    title=f"Failed: {title}"[:1000],
                    desc=_str(data.get("desc")) or None,
                ),
                message=_str(data.get("status_detail")) or None,
                compliance=Compliance(
                    control=check,
                    status_id=ComplianceStatusID.Fail,
                    # The check is the problem, never one framework (ADR 0012).
                    checks=[Check(uid=check, name=title, status_id=ComplianceStatusID.Fail)],
                    standards=sorted(frameworks) or None,
                    requirements=[
                        f"{framework} {requirement}"
                        for framework, requirements in sorted(frameworks.items())
                        for requirement in requirements
                    ][:200]
                    or None,
                ),
                remediation=Remediation(
                    desc=_str(data.get("remediation")),
                    references=data.get("references") or None,
                )
                if data.get("remediation")
                else None,
                resources=[
                    ResourceDetails(
                        uid=_str(resource.get("uid")) or None,
                        name=_str(resource.get("name")) or None,
                        type=_str(resource.get("type")) or None,
                        namespace=_str(resource.get("namespace")) or None,
                        region=_str(data.get("region")) or None,
                    )
                ],
                unmapped={"risk_details": _str(data.get("risk"))} if data.get("risk") else None,
            )
        ]
