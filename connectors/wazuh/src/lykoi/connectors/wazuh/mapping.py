# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pure mapping from Wazuh records to OCSF findings and entity references.

Record kinds, as produced by ``WazuhConnector.collect``:

- ``agent``: one agent from the server API. Inventory only.
- ``port``: one listening port from syscollector, with ``agent_id`` and
  ``agent_name`` added. Inventory only.
- ``sca_check``: one failed SCA check, with ``agent_id``, ``agent_name`` and
  ``policy`` added. A Compliance Finding.
- ``vulnerability``: one document from the vulnerability states index. A
  Detection Finding with vulnerability details.
- ``alert``: one alert from ``wazuh-alerts-*``. A Detection Finding.

Everything in a record is untrusted: values are copied as text, never
interpreted.
"""

from collections.abc import Iterable
from datetime import datetime
from typing import Any

from py_ocsf_models.events.findings.activity_id import ActivityID
from py_ocsf_models.events.findings.compliance_finding import ComplianceFinding
from py_ocsf_models.events.findings.compliance_finding_type_id import ComplianceFindingTypeID
from py_ocsf_models.events.findings.detection_finding import DetectionFinding
from py_ocsf_models.events.findings.detection_finding_type_id import DetectionFindingTypeID
from py_ocsf_models.events.findings.severity_id import SeverityID
from py_ocsf_models.events.findings.status_id import StatusID
from py_ocsf_models.objects.affected_software_package import AffectedSoftwarePackage
from py_ocsf_models.objects.analytic import Analytic
from py_ocsf_models.objects.check import Check
from py_ocsf_models.objects.compliance import Compliance
from py_ocsf_models.objects.compliance_status import StatusID as ComplianceStatusID
from py_ocsf_models.objects.cve import CVE
from py_ocsf_models.objects.cvss import CVSSScore
from py_ocsf_models.objects.finding_info import FindingInformation
from py_ocsf_models.objects.metadata import Metadata
from py_ocsf_models.objects.mitre_attack import MITREAttack, SubTechnique, Technique
from py_ocsf_models.objects.observable import Observable
from py_ocsf_models.objects.observable import TypeID as ObservableType
from py_ocsf_models.objects.product import Product
from py_ocsf_models.objects.remediation import Remediation
from py_ocsf_models.objects.resource_details import ResourceDetails
from py_ocsf_models.objects.vulnerability_details import VulnerabilityDetails
from pydantic import BaseModel

from lykoi.connectors.sdk import (
    EntityKind,
    EntityRef,
    FindingRole,
    Identifier,
    RawRecord,
    RelationshipKind,
    RelationshipRef,
    ip_entity,
)

Ref = EntityRef | RelationshipRef


# OCSF analytic type_id 1: Rule.
ANALYTIC_RULE = 1


def _data(record: RawRecord) -> dict[str, Any]:
    """The payload as a plain dict: mapping only reads optional fields from it."""
    return record.data


def _metadata(record: RawRecord) -> Metadata:
    return Metadata(product=Product(vendor_name="Wazuh", name="Wazuh"), log_provider=record.source)


def _ms(moment: datetime) -> int:
    return int(moment.timestamp() * 1000)


def _str(value: Any) -> str:
    return "" if value is None else str(value)


# Severity


def alert_severity(level: int) -> SeverityID:
    """Wazuh rule levels (0-16) to OCSF severity."""
    if level >= 13:
        return SeverityID.Critical
    if level >= 10:
        return SeverityID.High
    if level >= 7:
        return SeverityID.Medium
    if level >= 3:
        return SeverityID.Low
    return SeverityID.Informational


_VULN_SEVERITY = {
    "critical": SeverityID.Critical,
    "high": SeverityID.High,
    "medium": SeverityID.Medium,
    "low": SeverityID.Low,
}


# Entities


def agent_identifier(instance: str, agent_id: str) -> Identifier:
    return Identifier(scheme="wazuh_agent", value=f"{instance}:{agent_id}")


def host_ref(instance: str, agent_id: str, agent_name: str | None, **extra: Any) -> EntityRef:
    identifiers = [agent_identifier(instance, agent_id)]
    if agent_name:
        identifiers.append(Identifier(scheme="hostname", value=agent_name))
    return EntityRef(
        kind=EntityKind.HOST, identifiers=tuple(identifiers), display_name=agent_name, **extra
    )


def _agent_entities(instance: str, data: dict[str, Any], scope: str) -> list[Ref]:
    os_info = data.get("os") or {}
    host = host_ref(
        instance,
        _str(data.get("id")),
        data.get("name"),
        attributes={
            "os": " ".join(filter(None, [_str(os_info.get("name")), _str(os_info.get("version"))]))
            or None,
            "platform": os_info.get("platform"),
            "arch": os_info.get("arch"),
            "wazuh_agent_version": data.get("version"),
            "wazuh_agent_status": data.get("status"),
            "groups": data.get("group"),
        },
    )
    refs: list[Ref] = [host]
    ip = ip_entity(data.get("ip"), scope)
    if ip is not None:
        refs += [
            ip,
            RelationshipRef(kind=RelationshipKind.HAS_IP, source_entity=host, target_entity=ip),
        ]
    return refs


def _port_entities(instance: str, data: dict[str, Any]) -> list[Ref]:
    agent_id = _str(data.get("agent_id"))
    port = (data.get("local") or {}).get("port")
    protocol = _str(data.get("protocol")) or "tcp"
    host = host_ref(instance, agent_id, data.get("agent_name"))
    process = _str(data.get("process")).strip() or None  # " " when Wazuh does not know
    service = EntityRef(
        kind=EntityKind.SERVICE,
        identifiers=(
            Identifier(
                scheme="source_object", value=f"wazuh:{instance}:{agent_id}:{protocol}/{port}"
            ),
            Identifier(scheme="endpoint", value=f"{data.get('agent_name')}:{port}/{protocol}"),
        ),
        display_name=f"{port}/{protocol}" + (f" ({process})" if process else ""),
        attributes={"port": port, "protocol": protocol, "process": process},
    )
    return [
        host,
        service,
        RelationshipRef(kind=RelationshipKind.EXPOSES, source_entity=host, target_entity=service),
    ]


def _user_ref(instance: str, agent_id: Any, name: Any, role: FindingRole = "affected") -> EntityRef:
    """An account on one agent's machine: accounts with one name on two machines are two."""
    return EntityRef(
        kind=EntityKind.USER,
        identifiers=(
            Identifier(scheme="source_object", value=f"wazuh:{instance}:{agent_id}:user:{name}"),
            Identifier(scheme="user_name", value=_str(name)),
        ),
        display_name=_str(name),
        role=role,
    )


def _alert_entities(instance: str, data: dict[str, Any], scope: str) -> list[Ref]:
    agent = data.get("agent") or {}
    host = host_ref(instance, _str(agent.get("id")), agent.get("name"))
    refs: list[Ref] = [host]
    fields = data.get("data") or {}
    source_ip = ip_entity(fields.get("srcip"), scope, role="actor")
    if source_ip is not None:
        refs.append(source_ip)
        target_ip = ip_entity(agent.get("ip"), scope)
        if target_ip is not None and target_ip.identifiers != source_ip.identifiers:
            refs.append(
                RelationshipRef(
                    kind=RelationshipKind.CONNECTED_TO,
                    source_entity=source_ip,
                    target_entity=target_ip,
                )
            )
    user = fields.get("dstuser")
    if user:
        account = _user_ref(instance, agent.get("id"), user, role="target")
        refs.append(account)
        rule = data.get("rule") or {}
        # A successful login: Wazuh's group for it, or MITRE T1078 (Valid Accounts), as
        # on rule 40112, failures followed by a success. Correlation reads it the same way.
        if "authentication_success" in (rule.get("groups") or []) or "T1078" in (
            (rule.get("mitre") or {}).get("id") or []
        ):
            refs.append(
                RelationshipRef(
                    kind=RelationshipKind.LOGGED_INTO, source_entity=account, target_entity=host
                )
            )
    return refs


def _inventory_entities(
    instance: str, record: RawRecord, data: dict[str, Any], scope: str
) -> list[Ref]:
    """What an agent reports about its machine (ADR 0015)."""
    agent_id, name = _str(data.get("agent_id")), data.get("agent_name")
    match record.kind:
        case "address":
            host = host_ref(instance, agent_id, name)
            ip = ip_entity(data.get("address"), scope)
            if ip is None:
                return [host]
            return [
                host,
                RelationshipRef(kind=RelationshipKind.HAS_IP, source_entity=host, target_entity=ip),
            ]
        case "os":
            hostname = _str(data.get("hostname")).lower()
            host = host_ref(
                instance, agent_id, name, attributes={"os": _str(data.get("os")) or None}
            )
            extra = (
                [Identifier(scheme="hostname", value=hostname.split(".")[0])] if hostname else []
            )
            if "." in hostname:
                extra.append(Identifier(scheme="fqdn", value=hostname))
            return [host.model_copy(update={"identifiers": (*host.identifiers, *extra)})]
        case "hardware":
            host = host_ref(instance, agent_id, name)
            instance_id = Identifier(
                scheme="aws_instance_id", value=_str(data.get("aws_instance_id"))
            )
            return [host.model_copy(update={"identifiers": (*host.identifiers, instance_id)})]
        case "account":
            if not data.get("logged_in"):
                return []
            host = host_ref(instance, agent_id, name)
            account = _user_ref(instance, agent_id, data.get("name"))
            return [
                RelationshipRef(
                    kind=RelationshipKind.LOGGED_INTO, source_entity=account, target_entity=host
                )
            ]
    return []


def entities(instance: str, record: RawRecord, scope: str | None = None) -> list[Ref]:
    """Entities and relationships of a record. ``scope`` is the network private addresses
    are identified in: the source's declared one, else this deployment (ADR 0015)."""
    data = _data(record)
    scope = scope or f"wazuh:{instance}"
    match record.kind:
        case "agent":
            return _agent_entities(instance, data, scope)
        case "port":
            return _port_entities(instance, data)
        case "sca_check":
            return [host_ref(instance, _str(data.get("agent_id")), data.get("agent_name"))]
        case "vulnerability":
            agent = data.get("agent") or {}
            return [host_ref(instance, _str(agent.get("id")), agent.get("name"))]
        case "alert":
            return _alert_entities(instance, data, scope)
        case "address" | "os" | "hardware" | "account":
            return _inventory_entities(instance, record, data, scope)
    return []


# Findings


def _resource(instance: str, agent_id: str, agent_name: Any) -> ResourceDetails:
    return ResourceDetails(
        uid=agent_identifier(instance, agent_id).value, name=_str(agent_name), type="host"
    )


def _sca_finding(instance: str, record: RawRecord) -> ComplianceFinding:
    data = _data(record)
    policy = data.get("policy") or {}
    agent_id = _str(data.get("agent_id"))
    uid = f"sca:{agent_id}:{policy.get('policy_id')}:{data.get('id')}"
    title = _str(data.get("title")) or f"SCA check {data.get('id')} failed"
    return ComplianceFinding(
        metadata=_metadata(record),
        activity_id=ActivityID.Create,
        type_uid=ComplianceFindingTypeID.Create,
        severity_id=SeverityID.Medium,
        status_id=StatusID.New,
        time=_ms(record.observed_at),
        time_dt=record.observed_at,
        finding_info=FindingInformation(
            uid=uid, title=title, desc=_str(data.get("description")) or None
        ),
        compliance=Compliance(
            standards=[_str(policy.get("name"))],
            control=_str(data.get("id")),
            status_id=ComplianceStatusID.Fail,
            checks=[
                Check(
                    uid=_str(data.get("id")),
                    name=title,
                    status_id=ComplianceStatusID.Fail,
                    standards=[_str(policy.get("policy_id"))],
                )
            ],
        ),
        remediation=Remediation(desc=_str(data.get("remediation")))
        if data.get("remediation")
        else None,
        resources=[_resource(instance, agent_id, data.get("agent_name"))],
        message=_str(data.get("rationale")) or None,
    )


def _vulnerability_finding(instance: str, record: RawRecord) -> DetectionFinding:
    data = _data(record)
    agent = data.get("agent") or {}
    package = data.get("package") or {}
    vuln = data.get("vulnerability") or {}
    score = vuln.get("score") or {}
    cve_id = _str(vuln.get("id"))
    title = f"{cve_id} in {package.get('name')} {package.get('version')}"
    uid = f"vuln:{agent.get('id')}:{cve_id}:{package.get('name')}:{package.get('version')}"
    references = [r.strip() for r in _str(vuln.get("reference")).split(",") if r.strip()]
    return DetectionFinding(
        metadata=_metadata(record),
        activity_id=ActivityID.Create,
        type_uid=DetectionFindingTypeID.Create,
        severity_id=_VULN_SEVERITY.get(_str(vuln.get("severity")).lower(), SeverityID.Unknown),
        status_id=StatusID.New,
        time=_ms(record.observed_at),
        time_dt=record.observed_at,
        finding_info=FindingInformation(
            uid=uid, title=title, desc=_str(vuln.get("description")) or None
        ),
        vulnerabilities=[
            VulnerabilityDetails(
                cve=CVE(
                    uid=cve_id,
                    cvss=[
                        CVSSScore(
                            base_score=float(score["base"]), version=_str(score.get("version"))
                        )
                    ]
                    if score.get("base") is not None
                    else None,
                ),
                affected_packages=[
                    AffectedSoftwarePackage(
                        name=_str(package.get("name")),
                        version=_str(package.get("version")),
                        architecture=package.get("architecture"),
                        type=package.get("type"),
                    )
                ],
                desc=_str(vuln.get("description")) or None,
                title=title,
                severity=_str(vuln.get("severity")) or None,
                references=references or None,
                vendor_name=_str((vuln.get("scanner") or {}).get("source")) or None,
            )
        ],
        resources=[_resource(instance, _str(agent.get("id")), agent.get("name"))],
    )


def attacks(mitre: dict[str, Any]) -> list[MITREAttack] | None:
    """Wazuh's rule.mitre (parallel lists of IDs and names) as OCSF ATT&CK objects.

    A sub-technique (T1098.004) also names its parent technique (T1098), so rules
    that match the technique match it too.
    """
    ids = [_str(i) for i in mitre.get("id") or [] if _str(i)]
    names = [_str(n) for n in mitre.get("technique") or []]
    found: list[MITREAttack] = []
    for index, uid in enumerate(ids):
        name = names[index] if index < len(names) and names[index] else uid
        parent, _, sub = uid.partition(".")
        found.append(
            MITREAttack(
                technique=Technique(uid=parent, name=name if not sub else parent),
                sub_technique=SubTechnique(uid=uid, name=name) if sub else None,
            )
        )
    return found or None


def _alert_finding(instance: str, record: RawRecord) -> DetectionFinding:
    data = _data(record)
    agent = data.get("agent") or {}
    rule = data.get("rule") or {}
    fields = data.get("data") or {}
    observables = []
    if fields.get("srcip"):
        observables.append(
            Observable(
                name="data.srcip", type_id=ObservableType.IP_Address, value=_str(fields["srcip"])
            )
        )
    for key in ("srcuser", "dstuser"):
        if fields.get(key):
            observables.append(
                Observable(
                    name=f"data.{key}", type_id=ObservableType.User_Name, value=_str(fields[key])
                )
            )
    mitre = rule.get("mitre") or {}
    return DetectionFinding(
        metadata=_metadata(record),
        activity_id=ActivityID.Create,
        type_uid=DetectionFindingTypeID.Create,
        severity_id=alert_severity(int(rule.get("level", 0))),
        status_id=StatusID.New,
        time=_ms(record.observed_at),
        time_dt=record.observed_at,
        finding_info=FindingInformation(
            uid=f"alert:{data.get('id')}",
            title=_str(rule.get("description")) or f"Wazuh rule {rule.get('id')}",
            types=[_str(g) for g in rule.get("groups") or []] or None,
            attacks=attacks(mitre),
            analytic=Analytic(
                uid=_str(rule.get("id")),
                name=_str(rule.get("description")) or f"Wazuh rule {rule.get('id')}",
                type="Rule",
                type_id=ANALYTIC_RULE,
            )
            if rule.get("id") is not None
            else None,
        ),
        message=_str(rule.get("description")) or None,
        raw_data=_str(data.get("full_log")) or None,
        observables=observables or None,
        resources=[_resource(instance, _str(agent.get("id")), agent.get("name"))],
        unmapped={
            "rule_id": rule.get("id"),
            "rule_level": rule.get("level"),
            "mitre_ids": mitre.get("id"),
            "location": data.get("location"),
        },
    )


def normalize(instance: str, record: RawRecord) -> Iterable[BaseModel]:
    match record.kind:
        case "sca_check":
            return [_sca_finding(instance, record)]
        case "vulnerability":
            return [_vulnerability_finding(instance, record)]
        case "alert":
            return [_alert_finding(instance, record)]
    return []  # agent and port records only feed entities
