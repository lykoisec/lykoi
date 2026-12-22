# SPDX-License-Identifier: AGPL-3.0-or-later
"""Parse Trivy image reports and map them to OCSF and entities."""

import json
import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from importlib.metadata import version as package_version
from typing import Any, BinaryIO, ClassVar

from py_ocsf_models.events.findings.activity_id import ActivityID
from py_ocsf_models.events.findings.detection_finding import DetectionFinding
from py_ocsf_models.events.findings.detection_finding_type_id import DetectionFindingTypeID
from py_ocsf_models.events.findings.severity_id import SeverityID
from py_ocsf_models.events.findings.status_id import StatusID
from py_ocsf_models.objects.affected_software_package import AffectedSoftwarePackage
from py_ocsf_models.objects.cve import CVE
from py_ocsf_models.objects.cvss import CVSSScore
from py_ocsf_models.objects.finding_info import FindingInformation
from py_ocsf_models.objects.metadata import Metadata
from py_ocsf_models.objects.product import Product
from py_ocsf_models.objects.remediation import Remediation
from py_ocsf_models.objects.resource_details import ResourceDetails
from py_ocsf_models.objects.vulnerability_details import VulnerabilityDetails
from pydantic import BaseModel, JsonValue

from lykoi.connectors.sdk import (
    ConnectorInfo,
    EntityKind,
    EntityRef,
    Identifier,
    ManagedSource,
    RawRecord,
    RelationshipRef,
    RunnerSpec,
)
from lykoi.connectors.trivy.managed import TrivyJob, TrivySettings

SEVERITY = {
    "CRITICAL": SeverityID.Critical,
    "HIGH": SeverityID.High,
    "MEDIUM": SeverityID.Medium,
    "LOW": SeverityID.Low,
}
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
MAX_VULNERABILITIES = 200_000


def _str(value: Any) -> str:
    return "" if value is None else str(value)


def _time(value: Any) -> datetime:
    """Trivy writes nanoseconds; Python keeps microseconds."""
    text = _str(value)
    match = re.match(r"^(.*?\.\d{6})\d*(Z|[+-]\d\d:\d\d)$", text)
    if match:
        text = match.group(1) + match.group(2)
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(UTC)
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _digest(report: dict[str, Any]) -> str | None:
    """The image digest: the registry digest (repo@sha256:…) when there is one.

    A locally built image has none; its image ID identifies it instead. The two
    differ for the same image, so a local build and its pushed copy are two
    entities until a merge links them.
    """
    metadata = report.get("Metadata") or {}
    for candidate in [*(metadata.get("RepoDigests") or []), _str(report.get("ArtifactName"))]:
        found = DIGEST.search(_str(candidate))
        if found:
            return found.group(0)
    found = DIGEST.fullmatch(_str(metadata.get("ImageID")))
    return found.group(0) if found else None


def _is_path(name: str) -> bool:
    """``trivy image --input image.tar`` names the image by the archive's path."""
    return name.startswith(("/", "./", "../")) or name.endswith((".tar", ".tar.gz"))


def _name(report: dict[str, Any]) -> str:
    """The image name without its digest, for example python:3.12-slim-trixie."""
    metadata = report.get("Metadata") or {}
    for candidate in [report.get("ArtifactName"), *(metadata.get("RepoTags") or [])]:
        name = _str(candidate).split("@", 1)[0]
        if name and not _is_path(name):
            return name
    return ""


def image_ref(digest: str | None, name: str) -> EntityRef:
    identifiers = []
    if digest:
        identifiers.append(Identifier(scheme="image_digest", value=digest))
    if name:
        identifiers.append(Identifier(scheme="image_name", value=name))
    return EntityRef(
        kind=EntityKind.CONTAINER_IMAGE,
        identifiers=tuple(identifiers),
        display_name=name or digest,
    )


class TrivyConnector(ManagedSource):
    info: ClassVar[ConnectorInfo] = ConnectorInfo(
        name="trivy",
        version=package_version("lykoi-connector-trivy"),
        supported_source_versions=">=0.50,<1",
        display_name="Trivy",
        description="Vulnerabilities in container images, from Trivy image reports.",
    )
    full_state: ClassVar[bool] = True  # a report lists every vulnerability in its image
    file_command: ClassVar[str] = "trivy image --format json --output report.json IMAGE"
    config_model: ClassVar[type[BaseModel]] = TrivySettings
    runner: ClassVar[RunnerSpec] = RunnerSpec(
        tool="trivy", version="0.77.0", params=TrivyJob, env_prefixes=("TRIVY_",)
    )

    @classmethod
    def job_params(cls, settings: dict[str, Any]) -> list[BaseModel]:
        """One job per image (ADR 0013)."""
        return [TrivyJob(image=image) for image in TrivySettings.model_validate(settings).images]

    @classmethod
    def failure_reason(cls, stderr: str) -> str:
        """Trivy's FATAL line without its internals, and what the registry said."""
        lines = [line.strip() for line in stderr.splitlines() if line.strip()]
        fatal = next((line for line in lines if "FATAL" in line), "")
        if "unable to find the specified image" in fatal:
            image = re.search(r'unable to find the specified image "([^"]+)"', fatal)
            remote = next((line for line in lines if line.startswith("* remote error")), "")
            said = remote.rsplit(": ", 1)[-1] if remote else ""
            name = image.group(1) if image else "the image"
            return f"Trivy could not pull {name} from its registry" + (f": {said}" if said else ".")
        if fatal:
            return re.sub(r"^\S+\s+FATAL\s+", "", fatal)[:1000]
        return super().failure_reason(stderr)

    def build_argv(self, params: BaseModel, output: str) -> list[str]:
        job = TrivyJob.model_validate(params.model_dump())
        return [
            "trivy",
            "image",
            "--quiet",
            "--scanners",
            "vuln",
            "--format",
            "json",
            "--output",
            output,
            "--",
            job.image,
        ]

    def parse(self, stream: BinaryIO) -> Iterator[RawRecord]:
        """One ``image`` record, then one ``vulnerability`` record per finding.

        The report is untrusted: it is parsed as JSON only, checked for the fields
        Lykoi needs, and refused (ValueError) if it is not a Trivy image report.
        """
        try:
            report = json.load(stream)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise ValueError("This is not a JSON file.") from error
        if not isinstance(report, dict) or report.get("SchemaVersion") != 2:
            raise ValueError("This is not a Trivy JSON report (SchemaVersion 2).")
        if report.get("ArtifactType") != "container_image":
            raise ValueError("Only reports of trivy image are supported.")
        digest = _digest(report)
        name = _name(report)
        if not digest and not name:
            raise ValueError("The report names no image.")
        observed = _time(report.get("CreatedAt"))
        image: dict[str, JsonValue] = {"digest": digest, "name": name}
        yield RawRecord(
            source="trivy",
            kind="image",
            observed_at=observed,
            data={**image, "os": (report.get("Metadata") or {}).get("OS") or {}},
        )
        count = 0
        for result in report.get("Results") or []:
            if not isinstance(result, dict):
                continue
            for vulnerability in result.get("Vulnerabilities") or []:
                if not isinstance(vulnerability, dict):
                    continue
                count += 1
                if count > MAX_VULNERABILITIES:
                    raise ValueError("The report holds more vulnerabilities than Lykoi accepts.")
                yield RawRecord(
                    source="trivy",
                    kind="vulnerability",
                    observed_at=observed,
                    data={
                        "image": image,
                        "target": _str(result.get("Target")),
                        "type": _str(result.get("Type")),
                        "vulnerability": vulnerability,
                    },
                )

    def entities(self, record: RawRecord) -> Iterable[EntityRef | RelationshipRef]:
        image = record.data.get("image") if record.kind == "vulnerability" else record.data
        if not isinstance(image, dict):
            return []
        return [image_ref(_str(image.get("digest")) or None, _str(image.get("name")))]

    def normalize(self, record: RawRecord) -> Iterable[BaseModel]:
        if record.kind != "vulnerability":
            return []
        return [self._finding(record)]

    def _finding(self, record: RawRecord) -> DetectionFinding:
        data: dict[str, Any] = record.data
        image = data.get("image") or {}
        v: dict[str, Any] = data.get("vulnerability") or {}
        vid = _str(v.get("VulnerabilityID"))
        package, installed = _str(v.get("PkgName")), _str(v.get("InstalledVersion"))
        fixed = _str(v.get("FixedVersion"))
        aliases = [vid, *(_str(a) for a in v.get("VendorIDs") or [])]
        title = _str(v.get("Title")) or f"{vid} in {package} {installed}"
        scores = [
            CVSSScore(base_score=float(s["V3Score"]), version="3.1")
            for s in (v.get("CVSS") or {}).values()
            if isinstance(s, dict) and s.get("V3Score") is not None
        ][:1]
        uid = ":".join(
            [
                "trivy",
                _str(image.get("digest") or image.get("name")),
                vid,
                package,
                installed,
                _str(v.get("PkgPath")),
            ]
        )
        return DetectionFinding(
            metadata=Metadata(
                product=Product(vendor_name="Aqua Security", name="Trivy"), log_provider="trivy"
            ),
            activity_id=ActivityID.Create,
            type_uid=DetectionFindingTypeID.Create,
            severity_id=SEVERITY.get(_str(v.get("Severity")).upper(), SeverityID.Unknown),
            status_id=StatusID.New,
            time=int(record.observed_at.timestamp() * 1000),
            time_dt=record.observed_at,
            finding_info=FindingInformation(
                uid=uid[:500],
                title=f"{vid}: {title}"[:1000],
                desc=_str(v.get("Description")) or None,
            ),
            vulnerabilities=[
                VulnerabilityDetails(
                    cve=CVE(uid=vid, cvss=scores or None) if CVE_ID.match(vid) else None,
                    related_vulnerabilities=[a for a in aliases if a] or None,
                    affected_packages=[
                        AffectedSoftwarePackage(
                            name=package,
                            version=installed,
                            purl=_str((v.get("PkgIdentifier") or {}).get("PURL")) or None,
                            path=_str(v.get("PkgPath")) or None,
                            fixed_in_version=fixed or None,
                        )
                    ],
                    desc=_str(v.get("Description")) or None,
                    title=title,
                    severity=_str(v.get("Severity")) or None,
                    references=[_str(r) for r in v.get("References") or []][:20] or None,
                    vendor_name=_str((v.get("DataSource") or {}).get("Name")) or None,
                )
            ],
            remediation=Remediation(desc=f"Update {package} to {fixed} or later.")
            if fixed
            else None,
            resources=[
                ResourceDetails(
                    uid=_str(image.get("digest")) or _str(image.get("name")),
                    name=_str(image.get("name")),
                    type="container_image",
                )
            ],
        )
