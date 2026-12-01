# SPDX-License-Identifier: AGPL-3.0-or-later
"""The interfaces a Lykoi connector implements, one per ingest mode (ADR 0003).

Every connector subclasses :class:`Connector` and implements ``normalize`` and
``entities``. It then adds one or more modes by also subclassing:

- :class:`ApiSource` (Connect): ``collect`` reads the tool's API.
- :class:`FileSource` (Import): ``parse`` reads a results file the user pushed.
- :class:`ManagedSource` (Managed): a :class:`RunnerSpec` and ``build_argv``, so
  a Lykoi runner can execute the tool. Its output goes through ``parse``.

For example, a Prowler connector can be a ``FileSource`` and a
``ManagedSource``, and later also an ``ApiSource`` for Prowler App.
"""

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, BinaryIO, ClassVar, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, HttpUrl

from lykoi.connectors.sdk.models import (
    ConnectorInfo,
    EntityRef,
    Identifier,
    IngestMode,
    RawRecord,
    RelationshipRef,
)


class ExternalLink(BaseModel):
    """A page of the tool itself about an entity, which Lykoi links to and never embeds."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    label: str = Field(min_length=1, max_length=80, description="For example 'See in Wazuh'.")
    url: HttpUrl


class EnrolmentCommand(BaseModel):
    """How to install and enrol the tool's agent on one platform."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    platform: str = Field(min_length=1, max_length=80)
    language: Literal["sh", "powershell"] = Field(description="Where to paste it.")
    command: str = Field(min_length=1)


class Enrolment(BaseModel):
    """Commands that add a machine to the tool, so its data reaches Lykoi through it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    commands: tuple[EnrolmentCommand, ...]
    notes: tuple[str, ...] = ()
    """What the reader should know, written by the connector: missing settings, rights."""


class NoSettings(BaseModel):
    """For connectors without configuration or secrets."""

    model_config = ConfigDict(extra="forbid")


class Connector(ABC):
    """Base class for every connector.

    ``normalize`` and ``entities`` must be pure functions of the record, so they
    can be tested against recorded data without the source running.

    Connectors are read-only. Response actions belong to a separate, explicitly
    permissioned interface, not to this one. Each connector takes its own
    configuration in ``__init__``; secrets come from the environment or the
    Lykoi secret store, never from code.
    """

    info: ClassVar[ConnectorInfo]
    """Name, version and supported source versions. Every subclass sets it."""

    config_model: ClassVar[type[BaseModel]] = NoSettings
    """Pydantic model for the source's settings (URLs, options). Not secret."""

    secrets_model: ClassVar[type[BaseModel]] = NoSettings
    """Pydantic model for credentials. Lykoi stores them encrypted."""

    def __init__(self, config: BaseModel | None = None, secrets: BaseModel | None = None) -> None:
        self.config = config if config is not None else self.config_model()
        self.secrets = secrets if secrets is not None else self.secrets_model()

    @classmethod
    def build(cls, config: Mapping[str, Any], secrets: Mapping[str, Any] | None = None) -> Self:
        """Validate raw settings with the connector's models and create it."""
        return cls(
            cls.config_model.model_validate(config), cls.secrets_model.model_validate(secrets or {})
        )

    @abstractmethod
    def normalize(self, record: RawRecord) -> Iterable[BaseModel]:
        """Map one raw record to zero or more OCSF records (``py-ocsf-models`` classes).

        A record with no OCSF meaning (inventory that only feeds entities) maps
        to nothing.
        """

    @abstractmethod
    def entities(self, record: RawRecord) -> Iterable[EntityRef | RelationshipRef]:
        """Extract the entities and relationships one raw record reveals."""

    def resolves(self, record: RawRecord) -> Iterable[str]:
        """Finding keys (``finding_info.uid``) this record says are fixed, for example a
        passing check. The core resolves those findings of this source if open
        (ADR 0012). Most connectors say nothing: the default is none."""
        return ()

    @classmethod
    def links(cls, config: BaseModel, identifiers: Sequence[Identifier]) -> list[ExternalLink]:
        """Pages of the tool about the entity with these identifiers, from the source's
        settings alone (never its secrets). Most connectors have none."""
        return []

    def enrolment(self) -> Enrolment | None:
        """Commands that enrol a machine in the tool, if it has agents. They may carry a
        secret: the API serves them only to those who may change sources."""
        return None

    @classmethod
    def modes(cls) -> frozenset[IngestMode]:
        """The ingest modes this connector supports, from the classes it extends."""
        found: set[IngestMode] = set()
        if issubclass(cls, ApiSource):
            found.add(IngestMode.CONNECT)
        if issubclass(cls, FileSource):
            found.add(IngestMode.IMPORT)
        if issubclass(cls, ManagedSource):
            found.add(IngestMode.MANAGED)
        return frozenset(found)


CheckCode = Literal[
    "unreachable", "tls", "auth", "permission", "version_unsupported", "invalid_response", "error"
]
"""Why a connection check failed.

- ``unreachable``: no answer (DNS, refused, timeout).
- ``tls``: the certificate could not be verified.
- ``auth``: the credentials were refused.
- ``permission``: signed in, but not allowed to read what Lykoi needs.
- ``version_unsupported``: the source runs a version outside ``supported_source_versions``.
- ``invalid_response``: it answered, but not like the expected tool.
- ``error``: anything else.
"""


@dataclass(frozen=True)
class CheckResult:
    """A successful connection check."""

    detail: str
    """Short and human-readable, for example ``"Wazuh server API 4.14.9, indexer 2.19.4."``."""

    source_version: str | None = None
    """The tool's version, compared with ``ConnectorInfo.supported_source_versions``."""


class CheckFailed(Exception):
    """A connection check failed, with a code the portal can act on."""

    def __init__(self, code: CheckCode, message: str) -> None:
        super().__init__(message)
        self.code: CheckCode = code


class ApiSource(Connector):
    """Connect mode: Lykoi reads the tool's API."""

    full_state: ClassVar[bool] = False
    """True if every collection reads the whole state of the source (all vulnerabilities,
    all failing checks), so state findings it no longer reports can be resolved
    (ADR 0010). Leave False if collections can be partial."""

    async def check(self) -> CheckResult:
        """Check that the source is reachable and readable with these settings.

        Return the source version and a short detail. Raise :class:`CheckFailed`
        with the matching code and a message that says what to fix. Messages are
        shown to people: never put credentials in them.
        """
        raise NotImplementedError(f"{self.info.name} has no connection check")

    @abstractmethod
    def collect(self, *, since: datetime | None = None) -> AsyncIterator[RawRecord]:
        """Read records from the source. The only step that does network I/O.

        Implement it as an async generator (``async def`` with ``yield``).

        Args:
            since: Only return records observed at or after this time (UTC).
                ``None`` reads everything the source makes available.
        """

    live_seconds: ClassVar[int | None] = None
    """For a source of events that should reach correlation within a minute (Wazuh
    alerts): how often ``collect_live`` runs, between full collections (ADR 0021).
    ``None``: the source has no live pass."""

    def collect_live(self, *, since: datetime | None = None) -> AsyncIterator[RawRecord]:
        """Read only the events new since ``since``: a short, cheap read run every
        ``live_seconds``. Never state (inventory, vulnerabilities, checks): a live pass
        does not resolve anything, the full ``collect`` does."""
        raise NotImplementedError(f"{self.info.name} has no live pass")


class FileSource(Connector):
    """Import mode: parse a results file pushed to the Lykoi API."""

    full_state: ClassVar[bool] = False
    """True if each file is the whole state of the entities it names (one image, one
    account), so the state findings on those entities that a file no longer contains
    can be resolved, leaving other entities alone (ADR 0011)."""

    file_command: ClassVar[str] = ""
    """The command that writes a file this connector reads, shown next to the upload,
    for example ``trivy image --format json --output report.json IMAGE``."""

    @abstractmethod
    def parse(self, stream: BinaryIO) -> Iterator[RawRecord]:
        """Turn a results file into raw records, lazily.

        The file is untrusted: it may be malformed or hostile. Parse it with a
        strict parser, never evaluate it, and raise ``ValueError`` on content
        that is not in the expected format.
        """


@dataclass(frozen=True)
class RunnerSpec:
    """How a Lykoi runner executes a tool (ADR 0003, 0013).

    The runner image carries the tool at a pinned version. Parameters are typed:
    the runner validates them with ``params`` before ``build_argv`` turns them
    into an argument list. There is never a shell or free text.
    """

    tool: str
    """The tool's executable inside the runner image, for example ``"trivy"``."""

    version: str
    """The pinned tool version the runner image carries."""

    params: type[BaseModel]
    """Pydantic model for one job's parameters (one image, one account…)."""

    env_prefixes: tuple[str, ...] = ()
    """Environment variables the tool reads, by prefix (``"TRIVY_"``, ``"AWS_"``).

    The runner passes only these to the tool, plus a few basics such as ``PATH``
    and proxies. Credentials reach a tool this way, from where the runner runs
    (an instance role, a mounted profile), never from Lykoi.
    """

    output_suffix: str = ""
    """What the tool appends to the output path it is given, for tools that name
    their own files (Prowler writes ``<output>.ocsf.json``)."""

    silent_when_clean: bool = False
    """The tool leaves its file empty or unwritten when it finds nothing (Nuclei):
    exiting 0 then is a scan with no results, not a failure."""

    wrapper: tuple[str, ...] = ()
    """A fixed command in the runner image that runs the tool (given after ``--``) and
    then adds to its output, such as the Prowler runner's ``aws_context.py``. Its
    arguments come from ``ManagedSource.wrapper_args``. Without the wrapper's files in
    the image, the tool runs alone."""

    check: tuple[str, ...] = ()
    """A fixed command in the runner image that says whether the tool can work where the
    runner runs, such as whether its cloud credentials are accepted. Exit 0 means ready;
    otherwise the last line it prints is what Lykoi shows about the runner. The runner
    runs it when it starts and every few minutes, so a missing credential shows before a
    scan fails. Empty, or its files missing from the image: nothing is checked."""


class ManagedSource(FileSource):
    """Managed mode: a Lykoi runner executes the tool, then ``parse`` reads the output."""

    runner: ClassVar[RunnerSpec]

    @classmethod
    def job_params(cls, settings: dict[str, Any]) -> list[BaseModel]:
        """Split a managed source's settings (``config_model``) into one job per target.

        Each job produces one file. Return an empty list when there is nothing to
        run; the API then refuses the settings. The default is one job.
        """
        return [cls.runner.params.model_validate(settings)]

    @classmethod
    def failure_reason(cls, stderr: str) -> str:
        """What a person should read when the tool fails, from its error output.

        The default is the end of the output. Override it to keep the one line that
        says what went wrong, without the tool's internals.
        """
        return stderr.strip()[-1000:]

    def incomplete(self, params: BaseModel, stderr: str) -> str | None:
        """Why a run that exited 0 still did not cover its job, from the tool's stderr, or
        None. Such a run fails: reported as clean, it would also resolve what it never
        looked at. None by default."""
        return None

    @abstractmethod
    def build_argv(self, params: BaseModel, output: str) -> list[str]:
        """Build the tool's argument list from validated parameters.

        Return a list for direct execution, never a shell string, writing the
        results to ``output``. Put ``--`` before any target taken from the
        parameters, so a value can never become an option. ``params`` is an
        instance of ``runner.params``.
        """

    def wrapper_args(self, params: BaseModel, output: str) -> list[str]:
        """Arguments for ``runner.wrapper``, from the same validated parameters and output
        path as ``build_argv``. None by default."""
        return []

    def reaches(self, params: BaseModel) -> list[tuple[str, int]]:
        """The hosts and ports a job sends traffic to, for a scanner that probes them
        (Nuclei). The runner says which of its addresses it reaches them from, so Lykoi
        knows its own scan when another source sees it (ADR 0022). None by default:
        Prowler and Trivy only call APIs and registries."""
        return []
