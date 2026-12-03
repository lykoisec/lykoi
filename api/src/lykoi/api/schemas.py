# SPDX-License-Identifier: AGPL-3.0-or-later
"""Request and response models for /v1 (ADR 0004, 0005).

Fields typed ``Untrusted`` carry text that comes from a source and may have
been written by an attacker. The schema marks them with
``x-lykoi-untrusted: true``: clients escape them and never treat them as
instructions.
"""

import uuid
from datetime import date, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyAddress, SecretStr

from lykoi.connectors.sdk import EntityKind, IngestMode, RelationshipKind, Strength
from lykoi.core.schedule import Schedule

UNTRUSTED = {"x-lykoi-untrusted": True}

Untrusted = Annotated[str, Field(json_schema_extra=UNTRUSTED)]
UntrustedObject = Annotated[dict[str, Any], Field(json_schema_extra=UNTRUSTED)]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Page[T](Model):
    """One page of a list. Pass ``next_cursor`` as ``cursor`` for the next one."""

    items: list[T]
    next_cursor: str | None = None
    total: int | None = Field(
        default=None, ge=0, description="Items that match the filters, with `count=true` only."
    )


class Severity(StrEnum):
    """OCSF severity, by name."""

    UNKNOWN = "unknown"
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    FATAL = "fatal"
    OTHER = "other"


SEVERITY_BY_ID: dict[int, Severity] = {
    0: Severity.UNKNOWN,
    1: Severity.INFORMATIONAL,
    2: Severity.LOW,
    3: Severity.MEDIUM,
    4: Severity.HIGH,
    5: Severity.CRITICAL,
    6: Severity.FATAL,
    99: Severity.OTHER,
}
SEVERITY_ID = {name: number for number, name in SEVERITY_BY_ID.items()}

RiskDomain = Literal["endpoint", "cloud", "vulnerability", "identity", "network", "threat_intel"]


# Entities


class IdentifierOut(Model):
    scheme: str
    value: Untrusted
    strength: Strength


class EntitySummary(Model):
    id: uuid.UUID
    kind: EntityKind
    display_name: Untrusted | None = None
    risk_score: float = Field(ge=0, description="Sum of the entity's risk contributions.")
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    sources: list[str] = Field(description="Names of the sources that reported this entity.")
    open_findings: int = Field(
        default=0, ge=0, description="Open findings (new or in progress) that affect it."
    )
    worst_severity: Severity | None = Field(
        default=None, description="The worst severity among those open findings."
    )


class EntityFacets(Model):
    """Counts for the inventory's kind tabs, with the same filters as the list (gap G28)."""

    total: int = Field(ge=0)
    kinds: dict[EntityKind, int]


class RelationshipOut(Model):
    kind: RelationshipKind
    direction: Literal["outgoing", "incoming"]
    entity: EntitySummary
    first_seen: AwareDatetime
    last_seen: AwareDatetime


class GraphNode(EntitySummary):
    hop: int = Field(ge=0, description="Relationships between this entity and the graph's root.")


class GraphEdge(Model):
    source: uuid.UUID = Field(description="The entity the relationship goes from.")
    target: uuid.UUID = Field(description="The entity the relationship goes to.")
    kind: RelationshipKind
    first_seen: AwareDatetime
    last_seen: AwareDatetime


class EntityGraph(Model):
    root: uuid.UUID
    depth: int = Field(ge=1, le=3)
    nodes: list[GraphNode]
    edges: list[GraphEdge] = Field(description="Every relationship between two listed nodes.")
    truncated: bool = Field(
        description="More entities were in reach than the limit allowed. The worst were kept."
    )


class RiskContributionOut(Model):
    domain: RiskDomain
    points: float
    reason: Untrusted
    finding_id: uuid.UUID | None = None
    incident_id: uuid.UUID | None = None


class ExternalLinkOut(Model):
    """A page of a source's own tool, which the portal opens in a new tab (ADR 0020)."""

    label: str = Field(description="For example 'See in Wazuh'. Written by the connector.")
    url: str = Field(description="Built from the source's settings and a validated identifier.")
    source_name: str


class EntityDetail(EntitySummary):
    identifiers: list[IdentifierOut]
    external_links: list[ExternalLinkOut] = Field(
        default_factory=list, description="The entity in the tools that reported it."
    )
    attributes: UntrustedObject
    relationships: list[RelationshipOut]
    risk: list[RiskContributionOut] = Field(description="Why the risk score is what it is.")


class MergeRequest(Model):
    other_id: uuid.UUID = Field(description="Entity to merge into this one. It stops being listed.")


class MergeOut(Model):
    id: uuid.UUID
    survivor_id: uuid.UUID
    survivor_name: Untrusted | None = None
    merged_id: uuid.UUID
    merged_name: Untrusted | None = None
    reason: Literal["identifier", "manual", "adoption"] = Field(
        description="`identifier`: both held the same strong identifier. `manual`: a person. "
        "`adoption`: a reference with a strong identifier took over a placeholder that "
        "only had a name (ADR 0015)."
    )
    scheme: str | None = Field(default=None, description="The shared strong identifier, if any.")
    value: Untrusted | None = None
    token_id: uuid.UUID | None = Field(default=None, description="Who merged by hand.")
    merged_at: AwareDatetime
    undone_at: AwareDatetime | None = None


class MergeSuggestion(Model):
    """Another entity of the same kind sharing weak identifiers. A person decides (ADR 0004)."""

    entity: EntitySummary
    shared: list[IdentifierOut] = Field(description="The weak identifiers both hold.")


# Findings and incidents

FindingStatus = Literal["new", "in_progress", "suppressed", "resolved"]


class FindingEntityOut(Model):
    """An entity linked to a finding, and its part in it."""

    id: uuid.UUID
    kind: EntityKind
    display_name: Untrusted | None = None
    role: Literal["affected", "actor", "target"]


class FindingOut(Model):
    id: uuid.UUID
    time: AwareDatetime
    last_seen: AwareDatetime
    source_id: uuid.UUID | None = Field(description="None once the source has been deleted.")
    class_uid: int = Field(description="OCSF class.")
    category_uid: int = Field(description="OCSF category.")
    severity: Severity
    title: Untrusted
    problem_key: Untrusted = Field(description="The problem this finding is an instance of.")
    status: FindingStatus
    state: bool = Field(
        default=False,
        description="A state (a vulnerability present, a check failing) rather than an event.",
    )
    resolved_at: AwareDatetime | None = Field(
        default=None, description="When a collection stopped seeing it."
    )
    own_scan_job_id: uuid.UUID | None = Field(
        default=None,
        description="Set when it came from Lykoi's own scan, this run (ADR 0022): suppressed, "
        "it opens no incident and adds no risk.",
    )
    source_name: str | None = Field(default=None, description="None once the source is deleted.")
    entity_ids: list[uuid.UUID]
    entities: list[FindingEntityOut] = Field(description="The linked entities, with their role.")


class FindingDetail(FindingOut):
    ocsf: UntrustedObject = Field(description="The full OCSF record, as normalised.")
    external_links: list[ExternalLinkOut] = Field(
        default_factory=list, description="The finding's entities in the tool that reported it."
    )


class Exploitation(Model):
    """What threat intelligence knows about a CVE (ADR 0017)."""

    kev: bool = Field(description="In CISA's catalogue of known exploited vulnerabilities.")
    kev_added: date | None = Field(default=None, description="When CISA added it.")
    ransomware: bool = Field(description="Known to be used in ransomware campaigns.")
    epss: float | None = Field(
        default=None, ge=0, le=1, description="FIRST EPSS: chance of exploitation in 30 days."
    )
    epss_percentile: float | None = Field(default=None, ge=0, le=1)


class FindingGroupOut(Model):
    """One problem (a CVE, a check or a rule) and every finding that reports it."""

    key: Untrusted = Field(
        description=(
            "Stable problem key: `cve:<CVE>`, `<connector>:check:<standard>:<check>`, "
            "`<connector>:rule:<rule>` or `<connector>:finding:<uid>`."
        )
    )
    kind: Literal["vulnerability", "check", "rule", "finding"]
    title: Untrusted
    severity: Severity = Field(description="The worst severity among its findings.")
    findings: int = Field(ge=1, description="Findings in this problem that match the filters.")
    entities: int = Field(ge=0, description="Distinct affected entities.")
    entities_by_kind: dict[EntityKind, int] = Field(description="Affected entities per kind.")
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    sources: list[str] = Field(description="Names of the sources that reported it.")
    exploitation: Exploitation | None = Field(
        default=None,
        description="For a CVE: what threat intelligence sources know (ADR 0017).",
    )


class FindingGroupPage(Page[FindingGroupOut]):
    total: int = Field(ge=0, description="Problems that match every filter.")
    severity_counts: dict[Severity, int] = Field(
        description="Problems per worst severity, with every filter except severity."
    )


class FindingGroupDetail(FindingGroupOut):
    description: Untrusted | None = Field(
        default=None, description="From the source, for the most recent finding."
    )
    remediation: Untrusted | None = Field(
        default=None, description="From the source, for the most recent finding."
    )
    references: list[Untrusted] = Field(default_factory=list, description="Links from the source.")


class IncidentEntityOut(Model):
    """An entity in an incident and its part in it (gap G25)."""

    id: uuid.UUID
    kind: EntityKind
    name: Untrusted | None = None
    role: Literal["affected", "actor", "target"]


class IncidentOut(Model):
    id: uuid.UUID
    title: Untrusted
    severity: Severity
    status: Literal["open", "acknowledged", "resolved"]
    rule_id: str
    rule_name: str = Field(description="The correlation rule that leads the incident.")
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    findings: int = Field(ge=0, description="Findings the incident rests on.")
    sources: list[str] = Field(description="Names of the sources of those findings.")
    entity_ids: list[uuid.UUID]
    entities: list[IncidentEntityOut]


class ExplanationCondition(Model):
    name: str = Field(description="The rule condition this finding satisfies.")
    matched: Untrusted = Field(description="What matched, in words.")
    finding_id: uuid.UUID
    time: AwareDatetime
    title: Untrusted
    source: str | None = None
    severity: Severity | None = Field(
        default=None, description="The finding's severity, while the finding is kept."
    )
    exploitation: Exploitation | None = Field(
        default=None, description="For a vulnerability: whether it is exploited, and how likely."
    )


class ExplanationRule(Model):
    id: str
    name: str
    description: str


class PathStep(Model):
    """One relationship of the path a graph rule matched (ADR 0015)."""

    from_: Untrusted = Field(alias="from", serialization_alias="from")
    relationship: str
    to: Untrusted


class IncidentExplanation(Model):
    """Why Lykoi grouped these findings (gap G6): the rule, its window and what matched."""

    rule: ExplanationRule
    also_matched: list[ExplanationRule] = Field(
        description="Other rules of the same family the evidence also meets."
    )
    window_start: AwareDatetime
    window_end: AwareDatetime
    conditions: list[ExplanationCondition] = Field(description="In time order.")
    path: list[PathStep] = Field(
        default_factory=list,
        description="For rules over the graph: the relationships that make the match.",
    )


class ResolvedBy(Model):
    """What resolved an incident (gap G27)."""

    kind: Literal["token", "source", "quiet", "path"] = Field(
        description="`token`: a person or agent. `source`: a rescan no longer saw its findings. "
        "`quiet`: no new evidence for some days. `path`: the path a graph rule matched no "
        "longer exists."
    )
    token_id: uuid.UUID | None = None
    source_id: uuid.UUID | None = None
    job_id: uuid.UUID | None = None
    days: int | None = None
    detail: str | None = None


class IncidentDetail(IncidentOut):
    explanation: IncidentExplanation
    next_steps: list[str] = Field(description="What to do next, from the rules (gap G23).")
    resolved_at: AwareDatetime | None = None
    resolved_by: ResolvedBy | None = None
    finding_list: list[FindingOut] = Field(description="The findings, newest first.")


class IncidentUpdate(Model):
    status: Literal["open", "acknowledged", "resolved"]


class DomainPosture(Model):
    domain: RiskDomain
    score: float = Field(
        ge=0,
        le=100,
        description="Risk in this domain, 0 to 100, higher is worse: the mean domain risk of its "
        "ten riskiest entities, scaled to the domain's cap (ADR 0010).",
    )
    entities: int = Field(ge=0, description="Entities with risk in this domain.")
    open_findings: dict[Severity, int] = Field(
        description="Open findings in this domain, by severity."
    )
    covered: bool = Field(
        default=False,
        description="Whether a source covers this domain: it has findings or entities with "
        "risk here, or, for threat intelligence, a feed with indicators to match.",
    )


class PostureOut(Model):
    computed_at: AwareDatetime
    domains: list[DomainPosture]
    entities_above_70: int = Field(ge=0, description="Entities whose risk is above 70.")
    open_incidents: dict[Severity, int] = Field(description="Open incidents by severity.")


# Sources, imports and runners


class ConnectorOut(Model):
    name: str
    display_name: str = Field(description="Name to show people, for example Wazuh.")
    description: str = Field(description="One line on what the connector brings in.")
    version: str
    supported_source_versions: str
    modes: list[IngestMode]
    config_schema: dict[str, Any] = Field(description="JSON Schema of the connector's settings.")
    secrets_schema: dict[str, Any] = Field(
        description="JSON Schema of the connector's credentials."
    )
    import_command: str | None = Field(
        default=None, description="For Import: the command that writes a file it reads."
    )
    enrolment: bool = Field(
        default=False,
        description="Whether the tool has agents to enrol: GET /v1/sources/{id}/enrolment.",
    )
    max_upload_bytes: int | None = Field(
        default=None,
        description="For Import: the largest file the API accepts, as uploaded (gzip allowed).",
    )


class SourceProgress(Model):
    """The scans of a source that are under way, and the ones they started with."""

    done: int = Field(ge=0, description="Jobs of this round that have finished.")
    running: int = Field(ge=0)
    waiting: int = Field(ge=0, description="Jobs queued for a runner or the worker.")
    total: int = Field(ge=1)
    seconds_left: int | None = Field(
        default=None,
        ge=0,
        description="About how long until the last one finishes, from how long the same "
        "jobs took last time. None when Lykoi has never seen them finish.",
    )


class EnrolmentCommandOut(Model):
    platform: str
    language: Literal["sh", "powershell"]
    command: str = Field(description="May hold the enrolment password: a secret.")


class EnrolmentOut(Model):
    """How to add a machine to a source's tool, so its data reaches Lykoi (ADR 0020)."""

    commands: list[EnrolmentCommandOut]
    notes: list[str]


class SourceLive(Model):
    """A Connect source's live pass (ADR 0021): its events, read between collections."""

    every_seconds: int
    last_success_at: AwareDatetime | None = Field(
        default=None, description="Start of the last pass that worked."
    )
    error: Untrusted | None = Field(
        default=None, description="Why the last pass failed, until one works again."
    )


class SourceOut(Model):
    id: uuid.UUID
    connector: str
    name: str
    mode: IngestMode
    enabled: bool
    demo: bool = Field(
        default=False,
        description="Loaded by the demo: no tool behind it, never collected or scanned.",
    )
    status: Literal["unknown", "ok", "error"]
    status_detail: Untrusted | None = None
    schedule: Schedule
    last_run_at: AwareDatetime | None = None
    last_success_at: AwareDatetime | None = None
    findings_expire_at: AwareDatetime | None = Field(
        default=None,
        description="When the vulnerabilities and failed checks this source last reported start "
        "to be removed, unless it reports again: `LYKOI_RETENTION_UNCHECKED_DAYS` after its "
        "last successful run. Null before its first run, and for demo data, which never goes.",
    )
    config: dict[str, Any] = Field(description="Connector settings. Never contains credentials.")
    secrets_stored: bool = Field(
        description="Whether credentials are stored. They are never returned: send new ones "
        "to replace them."
    )
    live: SourceLive | None = Field(
        default=None, description="Set when the connector reads its events between collections."
    )
    progress: SourceProgress | None = Field(
        default=None, description="Set while scans or collections of this source are under way."
    )


class SourceCreate(Model):
    connector: str = Field(pattern=r"^[a-z][a-z0-9_-]{1,31}$")
    name: str = Field(min_length=1, max_length=100)
    mode: IngestMode
    config: dict[str, Any] = Field(
        default_factory=dict,
        description="Connector settings. Credentials go in `secrets`, never here.",
    )
    secrets: dict[str, str] | None = Field(
        default=None,
        description="Credentials, as the connector names them. Stored encrypted, never returned.",
        json_schema_extra={"writeOnly": True},
    )
    schedule: Schedule | None = Field(
        default=None,
        description="When to collect or scan (ADR 0021). Default: every 15 minutes for a "
        "connected tool, every 6 hours for a threat intelligence feed, every night at 03:00 "
        "UTC for a managed scan.",
    )


class SourceUpdate(Model):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    enabled: bool | None = None
    config: dict[str, Any] | None = None
    secrets: dict[str, str] | None = Field(
        default=None,
        description="Credentials to replace, by name. Those not sent keep their stored value.",
        json_schema_extra={"writeOnly": True},
    )
    schedule: Schedule | None = Field(
        default=None,
        description="A new schedule. A time of day starts at its next time, not at once.",
    )


class ConnectionTest(Model):
    ok: bool
    code: Literal[
        "ok",
        "unreachable",
        "tls",
        "auth",
        "permission",
        "version_unsupported",
        "invalid_response",
        "error",
        "not_applicable",
    ] = Field(
        description=(
            "What happened: `unreachable` (no answer), `tls` (certificate not verified), "
            "`auth` (credentials refused), `permission` (signed in but cannot read what Lykoi "
            "needs), `version_unsupported`, `invalid_response` (not the expected tool), `error`, "
            "or `not_applicable` (import sources have nothing to reach)."
        )
    )
    detail: Untrusted | None = Field(default=None, description="What failed and how to fix it.")
    source_version: Untrusted | None = Field(
        default=None, description="The version the source reported."
    )
    supported_source_versions: str = Field(
        description="Versions this connector supports, as a PEP 440 specifier."
    )


class JobResult(Model):
    """What a finished run did."""

    records: int = Field(ge=0, description="Records read from the source.")
    skipped: int = Field(ge=0, description="Records that could not be mapped and were skipped.")
    entities: int = Field(ge=0, description="Distinct entities seen.")
    findings_new: int = Field(ge=0)
    findings_updated: int = Field(ge=0)
    relationships: int = Field(ge=0)
    resolved: int = Field(
        default=0, ge=0, description="State findings this run no longer saw, now resolved."
    )


class IntelResult(Model):
    """What a finished run of a threat intelligence source did (ADR 0017)."""

    records: int = Field(ge=0, description="Records read from the feeds.")
    skipped: int = Field(ge=0, description="Records that could not be read and were skipped.")
    indicators: int = Field(ge=0, description="Indicators the source lists now.")
    cves: int = Field(ge=0, description="CVEs the source has facts about now.")
    matches: int = Field(ge=0, description="Indicators found on entities Lykoi knows.")
    resolved: int = Field(default=0, ge=0, description="Matches the feeds no longer list.")


class JobOut(Model):
    id: uuid.UUID
    source_id: uuid.UUID
    kind: Literal["collect", "import", "run"]
    status: Literal["queued", "running", "succeeded", "failed", "cancelled"]
    params: dict[str, Any]
    attempts: int = Field(ge=0, description="How many times a worker has started it.")
    created_at: AwareDatetime
    started_at: AwareDatetime | None = None
    finished_at: AwareDatetime | None = None
    error: Untrusted | None = None
    result: JobResult | IntelResult | None = Field(
        default=None, description="Set when the run succeeded."
    )


class JobStatusUpdate(Model):
    status: Literal["running", "failed"]
    error: str | None = Field(default=None, max_length=4000)
    addresses: list[IPvAnyAddress] = Field(
        default_factory=list,
        max_length=16,
        description="With `running`, before the first probe: the addresses the runner scans "
        "from, so Lykoi tells its own scan from an attack (ADR 0022).",
    )


class RunnerStateUpdate(Model):
    """What the runner's own check found (RunnerSpec.check), at start and every few minutes."""

    problem: str | None = Field(
        default=None,
        max_length=1000,
        description="Why the tool cannot work where the runner runs, such as missing cloud "
        "credentials. Null when it can.",
    )


class ImportOut(Model):
    id: uuid.UUID
    source_id: uuid.UUID
    status: Literal["received", "processing", "done", "failed"]
    filename: Untrusted
    sha256: str
    size_bytes: int
    records: int | None = None
    error: Untrusted | None = None
    created_at: AwareDatetime
    finished_at: AwareDatetime | None = None


# Tokens and audit


class Me(Model):
    """The caller's own token."""

    token_id: uuid.UUID
    name: str
    kind: Literal["user", "runner"]
    scopes: list[str]
    connector: str | None = Field(default=None, description="For runner tokens: the connector.")
    expires_at: AwareDatetime | None = Field(default=None, description="When the token expires.")
    session_ends_at: AwareDatetime | None = Field(
        default=None,
        description="With a portal session: when it ends if it is not used again.",
    )


class SessionCreate(Model):
    token: SecretStr = Field(
        description="A user token (`lykoi_…`). Exchanged for a session cookie and not kept.",
        json_schema_extra={"writeOnly": True},
    )


class TokenOut(Model):
    id: uuid.UUID
    name: str
    kind: Literal["user", "runner"]
    prefix: str = Field(description="First characters of the token, to recognise it.")
    scopes: list[str]
    connector: str | None = Field(
        default=None,
        description="For runner tokens: the connector whose sources it serves (ADR 0006).",
    )
    created_at: AwareDatetime
    expires_at: AwareDatetime | None = None
    last_used_at: AwareDatetime | None = None
    revoked_at: AwareDatetime | None = None


class TokenCreate(Model):
    """A user token. Runner tokens are created at install, on the server (ADR 0006)."""

    name: str = Field(min_length=1, max_length=100)
    kind: Literal["user"] = "user"
    scopes: list[str] = Field(min_length=1)
    expires_at: AwareDatetime | None = None


class TokenCreated(TokenOut):
    token: str = Field(description="The token itself. Shown only in this response: store it now.")


class RunnerOut(Model):
    """A managed-scanner runner, as Lykoi sees it through its token (ADR 0006, gap G15)."""

    connector: str
    state: Literal["connected", "not_running", "no_token"] = Field(
        description=(
            "`connected`: called the API recently. `not_running`: has a token but has not "
            "called lately. `no_token`: the connector runs scanners but no runner token exists."
        )
    )
    last_seen_at: AwareDatetime | None = Field(
        default=None, description="Last call from the runner. It polls for jobs while idle."
    )
    token_id: uuid.UUID | None = None
    token_name: str | None = None
    problem: str | None = Field(
        default=None,
        description="Why the runner's tool cannot work where it runs, from its own last "
        "check (missing or refused credentials). Null when it can, or it does not check.",
    )
    checked_at: AwareDatetime | None = Field(default=None, description="That last check.")


class AuditOut(Model):
    id: int
    at: datetime
    token_id: uuid.UUID | None = None
    token_name: str | None = None
    method: str
    route: str
    resource_id: str | None = None
    status: int
    outcome: Literal["allowed", "denied", "error"]
    client_ip: str | None = None
