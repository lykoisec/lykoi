# SPDX-License-Identifier: AGPL-3.0-or-later
"""Parse ``nuclei -jsonl`` output and map it to Lykoi (ADR 0016)."""

import json
import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from importlib.metadata import version as package_version
from typing import Any, BinaryIO, ClassVar
from urllib.parse import urlsplit

from py_ocsf_models.events.findings.activity_id import ActivityID
from py_ocsf_models.events.findings.detection_finding import DetectionFinding
from py_ocsf_models.events.findings.detection_finding_type_id import DetectionFindingTypeID
from py_ocsf_models.events.findings.severity_id import SeverityID
from py_ocsf_models.events.findings.status_id import StatusID
from py_ocsf_models.objects.analytic import Analytic
from py_ocsf_models.objects.cve import CVE
from py_ocsf_models.objects.cvss import CVSSScore
from py_ocsf_models.objects.finding_info import FindingInformation
from py_ocsf_models.objects.metadata import Metadata
from py_ocsf_models.objects.product import Product
from py_ocsf_models.objects.remediation import Remediation
from py_ocsf_models.objects.vulnerability_details import VulnerabilityDetails
from pydantic import BaseModel, JsonValue

from lykoi.connectors.nuclei.managed import NucleiJob, NucleiSettings
from lykoi.connectors.sdk import (
    ConnectorInfo,
    EntityKind,
    EntityRef,
    Identifier,
    ManagedSource,
    RawRecord,
    RelationshipKind,
    RelationshipRef,
    RunnerSpec,
    address_identifier,
    ip_entity,
)

SEVERITY = {
    "critical": SeverityID.Critical,
    "high": SeverityID.High,
    "medium": SeverityID.Medium,
    "low": SeverityID.Low,
    "unknown": SeverityID.Unknown,
}
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
MAX_RESULTS = 200_000
ANALYTIC_RULE = 1  # OCSF analytic type_id "Rule"
WEB = {"http", "headless"}


def _str(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _list(value: Any) -> list[str]:
    items = value if isinstance(value, list) else [value] if value else []
    return [_str(v) for v in items if _str(v)]


def _time(value: Any) -> datetime:
    """Nuclei writes nanoseconds; Python keeps microseconds."""
    text = _str(value)
    match = re.match(r"^(.*?\.\d{6})\d*(Z|[+-]\d\d:\d\d)$", text)
    if match:
        text = match.group(1) + match.group(2)
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(UTC)
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _keep(result: dict[str, Any]) -> dict[str, JsonValue]:
    """What Lykoi keeps of one match (ADR 0016): never the request, the response, the
    extracted results (they can be the secrets an exposure template found) or curl."""
    info = result.get("info") or {}
    classification = info.get("classification") or {}
    score = classification.get("cvss-score")
    return {
        "template": _str(result.get("template-id")),
        "name": _str(info.get("name")),
        "severity": _str(info.get("severity")).lower(),
        "description": _str(info.get("description")),
        "remediation": _str(info.get("remediation")),
        "references": list[JsonValue](_list(info.get("reference"))[:20]),
        "cves": list[JsonValue]([c.upper() for c in _list(classification.get("cve-id"))][:10]),
        "cwes": list[JsonValue](_list(classification.get("cwe-id"))[:10]),
        "cvss": float(score) if isinstance(score, int | float) else None,
        "type": _str(result.get("type")).lower(),
        "host": _str(result.get("host")),
        "port": _str(result.get("port")),
        "scheme": _str(result.get("scheme")).lower(),
        "url": _str(result.get("url")),
        "matched": _str(result.get("matched-at"))[:2048],
        "matcher": _str(result.get("matcher-name")),
        "ip": _str(result.get("ip")),
    }


# "[INF] Skipped shop.example.com:443 from target list as found unresponsive permanently:
# cause=\"no address found for host\" ..."
_UNRESPONSIVE = re.compile(
    r"Skipped (?P<target>\S+) from target list as found unresponsive"
    r"(?:[^\n]*?cause=\"(?P<cause>[^\"]{1,200})\")?"
)


class NucleiConnector(ManagedSource):
    info: ClassVar[ConnectorInfo] = ConnectorInfo(
        name="nuclei",
        version=package_version("lykoi-connector-nuclei"),
        supported_source_versions=">=3.0,<4",
        display_name="Nuclei",
        description="Exposures and vulnerabilities in web applications and services.",
    )
    # A scan is the whole state of the targets it names (ADR 0011, ADR 0016).
    full_state: ClassVar[bool] = True
    file_command: ClassVar[str] = (
        "nuclei -u TARGET -jsonl -o results.jsonl -omit-raw -no-interactsh "
        "-exclude-tags dos,fuzz,intrusive"
    )
    config_model: ClassVar[type[BaseModel]] = NucleiSettings
    runner: ClassVar[RunnerSpec] = RunnerSpec(
        tool="nuclei",
        version="3.11.1",
        params=NucleiJob,
        env_prefixes=(),
        silent_when_clean=True,  # -o writes nothing when no template matches
    )

    @classmethod
    def job_params(cls, settings: dict[str, Any]) -> list[BaseModel]:
        """One job per target (ADR 0016)."""
        return [NucleiJob(target=t) for t in NucleiSettings.model_validate(settings).targets]

    @classmethod
    def failure_reason(cls, stderr: str) -> str:
        """Nuclei's fatal line without its colour codes."""
        lines = [re.sub(r"\x1b\[[0-9;]*m", "", line).strip() for line in stderr.splitlines()]
        fatal = next((line for line in lines if line.startswith("[FTL]")), "")
        if fatal:
            return fatal.removeprefix("[FTL]").strip()[:1000]
        return super().failure_reason(stderr)

    def incomplete(self, params: BaseModel, stderr: str) -> str | None:
        """Nuclei drops a target it finds unresponsive, one failed name lookup is enough,
        and still exits 0 with what it found before: not a clean scan. Templates that
        probe other ports of the host are dropped too when those are closed: that is
        normal, so only the target's own host and port count."""
        wanted = {f"{host}:{port}" for host, port in self.reaches(params)}
        for line in stderr.splitlines():
            found = _UNRESPONSIVE.search(re.sub(r"\x1b\[[0-9;]*m", "", line))
            if found and found.group("target") in wanted:
                cause = found.group("cause") or "it stopped answering"
                return (
                    f"Nuclei stopped scanning {found.group('target')}: {cause}. The scan is "
                    "incomplete. Check that the runner resolves and reaches the target."
                )[:1000]
        return None

    def build_argv(self, params: BaseModel, output: str) -> list[str]:
        job = NucleiJob.model_validate(params.model_dump())
        return [
            "nuclei",
            "-jsonl",
            "-o",
            output,
            "-omit-raw",
            "-no-color",
            "-no-interactsh",  # nothing about the target leaves the network (ADR 0016)
            "-disable-update-check",
            # The resolver the runner's machine uses: names only internal DNS, Docker
            # or /etc/hosts know resolve, as for any other program there.
            "-system-resolvers",
            "-exclude-tags",
            "dos,fuzz,intrusive",
            "-rate-limit",
            "50",
            "-t",
            "/opt/nuclei-templates",  # the release pinned in the runner image
            "-u",
            job.target,
        ]

    def reaches(self, params: BaseModel) -> list[tuple[str, int]]:
        """The target's host and port: a URL's, or a bare host's (port 443 if none)."""
        target = NucleiJob.model_validate(params.model_dump()).target
        parts = urlsplit(target if "://" in target else f"//{target}")
        if not parts.hostname:
            return []
        default = 80 if parts.scheme == "http" else 443
        try:
            port = parts.port or default
        except ValueError:
            port = default
        return [(parts.hostname, port)]

    def parse(self, stream: BinaryIO) -> Iterator[RawRecord]:
        """One ``match`` record per line of ``-jsonl`` output.

        The file is untrusted: each line is parsed as JSON only, checked for the fields
        Lykoi needs, and the file is refused (ValueError) if it is not Nuclei output.
        """
        for count, line in enumerate(stream, start=1):
            if count > MAX_RESULTS:
                raise ValueError("The file holds more results than Lykoi accepts.")
            if not line.strip():
                continue
            try:
                result = json.loads(line)
            except (json.JSONDecodeError, UnicodeDecodeError) as error:
                raise ValueError("This is not Nuclei JSON Lines output (-jsonl).") from error
            if not isinstance(result, dict) or not result.get("template-id"):
                raise ValueError("This is not Nuclei JSON Lines output (-jsonl).")
            if not (result.get("matched-at") or result.get("host")):
                raise ValueError("A result names no target.")
            yield RawRecord(
                source="nuclei",
                kind="match",
                observed_at=_time(result.get("timestamp")),
                data=_keep(result),
            )

    def _scope(self) -> str:
        """The network private addresses are identified in (ADR 0015)."""
        config = self.config
        scope = config.network_scope if isinstance(config, NucleiSettings) else None
        return scope or "nuclei"

    def entities(self, record: RawRecord) -> list[EntityRef | RelationshipRef]:
        """The scanned thing the match is about, and what it reached it through:
        a web application served by a service at an address a domain resolves to."""
        data: dict[str, Any] = record.data
        target = _target(data, self._scope())
        if target is None:
            return []
        subject, links = target
        return [subject, *links]

    def normalize(self, record: RawRecord) -> Iterable[BaseModel]:
        """A finding for every match above ``info``; informational matches (technology
        detection, mostly) only name what was scanned."""
        data: dict[str, Any] = record.data
        if data.get("severity") in ("info", ""):
            return []
        return [_finding(record, data)]


def _origin(data: dict[str, Any]) -> str:
    """The web application's origin, from the matched URL or the scanned one."""
    for candidate in (data.get("matched"), data.get("url")):
        parts = urlsplit(_str(candidate))
        if parts.scheme in ("http", "https") and parts.hostname:
            return f"{parts.scheme}://{parts.netloc}"
    return ""


def _port(data: dict[str, Any], scheme: str) -> int | None:
    port = _str(data.get("port"))
    if port.isdigit() and 0 < int(port) < 65536:
        return int(port)
    return {"https": 443, "http": 80}.get(scheme)


def _target(
    data: dict[str, Any], scope: str
) -> tuple[EntityRef, list[EntityRef | RelationshipRef]] | None:
    host = _str(data.get("host")).lower().strip("[]")
    ip = ip_entity(data.get("ip") or host, scope)
    links: list[EntityRef | RelationshipRef] = []

    domain = None
    if host and address_identifier(host, scope) is None and "." in host:
        domain = EntityRef(
            kind=EntityKind.DOMAIN,
            identifiers=(Identifier(scheme="fqdn", value=host),),
            display_name=host,
        )
        if ip is not None:
            links.append(
                RelationshipRef(
                    kind=RelationshipKind.RESOLVES_TO, source_entity=domain, target_entity=ip
                )
            )

    scheme = _str(data.get("scheme")) or ("https" if _str(data.get("type")) == "ssl" else "")
    port = _port(data, scheme)
    service = None
    if ip is not None and port is not None:
        address = ip.identifiers[0]
        shown = address.value.rpartition("|")[2]
        endpoint = f"[{shown}]:{port}/tcp" if ":" in shown else f"{shown}:{port}/tcp"
        identifiers = [Identifier(scheme="endpoint", value=endpoint)]
        if address.scheme == "scoped_ip":  # a private endpoint is weak: name it in its network
            identifiers.insert(
                0, Identifier(scheme="source_object", value=f"nuclei:{address.value}:{port}/tcp")
            )
        service = EntityRef(
            kind=EntityKind.SERVICE,
            identifiers=tuple(identifiers),
            display_name=f"{shown}:{port}/tcp",
            attributes={"port": port, "protocol": "tcp"},
        )
        links.append(
            RelationshipRef(kind=RelationshipKind.HAS_IP, source_entity=service, target_entity=ip)
        )

    kind = _str(data.get("type"))
    origin = _origin(data)
    if kind in WEB and origin:
        app = EntityRef(
            kind=EntityKind.WEB_APP,
            identifiers=(Identifier(scheme="url_origin", value=origin),),
            display_name=origin,
        )
        if service is not None:
            links.append(
                RelationshipRef(
                    kind=RelationshipKind.SERVED_BY, source_entity=app, target_entity=service
                )
            )
        return app, links
    if kind == "dns" and domain is not None:
        return domain, links
    if service is not None:
        return service, links
    if domain is not None:
        return domain, links
    if ip is not None:
        return ip, links
    return None


def _finding(record: RawRecord, data: dict[str, Any]) -> DetectionFinding:
    template, name = _str(data.get("template")), _str(data.get("name"))
    cves = [c for c in data.get("cves") or [] if CVE_ID.match(_str(c))]
    score = data.get("cvss")
    where = _str(data.get("matched")) or _str(data.get("host"))
    matcher = _str(data.get("matcher"))
    uid = ":".join(["nuclei", template, matcher, where])
    references = [_str(r) for r in data.get("references") or []][:20] or None
    return DetectionFinding(
        metadata=Metadata(
            product=Product(vendor_name="ProjectDiscovery", name="Nuclei"), log_provider="nuclei"
        ),
        activity_id=ActivityID.Create,
        type_uid=DetectionFindingTypeID.Create,
        severity_id=SEVERITY.get(_str(data.get("severity")), SeverityID.Unknown),
        status_id=StatusID.New,
        time=int(record.observed_at.timestamp() * 1000),
        time_dt=record.observed_at,
        finding_info=FindingInformation(
            uid=uid[:500],
            title=(name or template)[:1000],
            desc=_str(data.get("description")) or None,
            # The template is the problem unless a CVE is (ADR 0009).
            analytic=Analytic(
                uid=template, name=name or template, type="Rule", type_id=ANALYTIC_RULE
            ),
        ),
        message=f"{name or template} at {where}"[:1000],
        # An exposure is a state, there until it is fixed (ADR 0010): described as a
        # vulnerability, with its CVE when it has one, so a later scan can resolve it.
        vulnerabilities=[
            VulnerabilityDetails(
                cve=CVE(
                    uid=cves[0],
                    cvss=[CVSSScore(base_score=float(score), version="3.1")]
                    if isinstance(score, int | float)
                    else None,
                )
                if cves
                else None,
                title=name or template,
                desc=_str(data.get("description")) or None,
                references=references,
            )
        ],
        remediation=Remediation(desc=_str(data.get("remediation")), references=references)
        if _str(data.get("remediation"))
        else None,
        unmapped={"template": template, "matched_at": where, "cwes": data.get("cwes")},
    )
