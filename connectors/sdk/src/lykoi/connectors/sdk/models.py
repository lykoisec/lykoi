# SPDX-License-Identifier: AGPL-3.0-or-later
"""Data types exchanged between connectors and the Lykoi core (ADR 0004 and 0015)."""

import ipaddress
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal
from urllib.parse import urlsplit

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    ValidationInfo,
    field_validator,
    model_validator,
)


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class RawRecord(_Frozen):
    """One record exactly as read from a source, before normalisation.

    ``data`` is untrusted: it may contain text written by an attacker. Code
    must never execute it, render it as HTML or treat it as instructions.
    """

    source: str
    """Name of the connector that read the record, for example ``"wazuh"``."""

    kind: str
    """Type of record in the source's terms, for example ``"alert"`` or ``"agent"``."""

    observed_at: AwareDatetime
    """When the source observed the record. Always normalised to UTC."""

    data: dict[str, JsonValue]
    """The payload as returned by the source."""

    @field_validator("observed_at")
    @classmethod
    def _to_utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)


class EntityKind(StrEnum):
    """The kinds of entity Lykoi tracks (ADR 0015, which extends ADR 0004)."""

    HOST = "host"
    WORKLOAD = "workload"
    CONTAINER_IMAGE = "container_image"
    SERVICE = "service"
    WEB_APP = "web_app"
    DOMAIN = "domain"
    IP = "ip"
    NETWORK = "network"
    DATA_STORE = "data_store"
    USER = "user"
    GROUP = "group"
    ROLE = "role"
    POLICY = "policy"
    FILE = "file"
    CLOUD_ACCOUNT = "cloud_account"
    CLOUD_RESOURCE = "cloud_resource"


class Strength(StrEnum):
    """Whether an identifier can merge entities on its own (ADR 0004)."""

    STRONG = "strong"
    """Names exactly one real thing, everywhere and for a long time. Can merge."""

    WEAK = "weak"
    """Can repeat or change. Searchable and suggestive, never merges."""


IdentifierScheme = Literal[
    # Strong on every kind
    "aws_instance_id",
    "aws_arn",
    "aws_account_id",
    "azure_resource_id",
    "gcp_resource_name",
    "image_digest",
    "wazuh_agent",
    "ad_sid",
    "entra_object_id",
    "source_object",
    "k8s_cluster",
    "k8s_uid",
    "k8s_node",
    "network_id",
    "sha256",
    # Strong only on the kind they name (ADR 0015)
    "ip",
    "scoped_ip",
    "fqdn",
    "url_origin",
    "endpoint",
    # Weak
    "hostname",
    "mac",
    "image_name",
    "user_name",
    "email",
]

STRENGTH: dict[str, Strength] = {
    "aws_instance_id": Strength.STRONG,
    "aws_arn": Strength.STRONG,
    "aws_account_id": Strength.STRONG,
    "azure_resource_id": Strength.STRONG,
    "gcp_resource_name": Strength.STRONG,
    "image_digest": Strength.STRONG,
    "wazuh_agent": Strength.STRONG,
    "ad_sid": Strength.STRONG,
    "entra_object_id": Strength.STRONG,
    "source_object": Strength.STRONG,
    "k8s_cluster": Strength.STRONG,  # the context name: unique across clusters (ADR 0012)
    "k8s_uid": Strength.STRONG,  # a Kubernetes object's UID
    "k8s_node": Strength.STRONG,  # <cluster>/<node name>
    "network_id": Strength.STRONG,  # a network a source declares, such as aws:vpc-0abc
    "sha256": Strength.STRONG,
    "ip": Strength.WEAK,
    "scoped_ip": Strength.WEAK,
    "fqdn": Strength.WEAK,
    "url_origin": Strength.WEAK,
    "endpoint": Strength.WEAK,
    "hostname": Strength.WEAK,
    "mac": Strength.WEAK,
    "image_name": Strength.WEAK,
    "user_name": Strength.WEAK,
    "email": Strength.WEAK,
}
"""Strength of every scheme on kinds it does not name. Adding a scheme is a reviewed
SDK change. Use :func:`strength`, which knows the exceptions by kind."""

# Names that are the thing itself on one kind (ADR 0015): an FQDN is what a domain is,
# only a name a host happens to have.
_NAMES_KIND: dict[str, EntityKind] = {
    "ip": EntityKind.IP,
    "scoped_ip": EntityKind.IP,
    "fqdn": EntityKind.DOMAIN,
    "url_origin": EntityKind.WEB_APP,
}

REFERENCE_IDENTIFIERS: dict[EntityKind, frozenset[str]] = {
    EntityKind.CONTAINER_IMAGE: frozenset({"image_name"}),
}
"""Weak identifiers that may stand for an entity until a strong one arrives: a pod
names ``nginx:1.27`` before any source reports its digest (ADR 0015)."""

_CASE_INSENSITIVE = {"hostname", "fqdn", "mac", "email", "image_digest", "aws_instance_id"}
# Sources that list sockets per address family (Wazuh's tcp6) mean the same service.
_PROTOCOLS = {"tcp": "tcp", "udp": "udp", "sctp": "sctp", "tcp6": "tcp", "udp6": "udp"}


def _address(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    return ipaddress.ip_address(value.strip("[]"))


# Documentation ranges (RFC 5737, RFC 3849) stand for the internet in examples, demos and
# tests, and never appear in real traffic, so they count as global addresses.
_DOCUMENTATION = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


def is_global(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Whether an address is the same thing everywhere (ADR 0015)."""
    return address.is_global or any(
        address.version == n.version and address in n for n in _DOCUMENTATION
    )


def _host(address: str) -> str:
    """An address as it is written in an endpoint or URL: IPv6 in brackets."""
    try:
        parsed = _address(address)
    except ValueError:
        return address.lower().rstrip(".")
    return f"[{parsed}]" if parsed.version == 6 else str(parsed)


def _endpoint(value: str) -> str:
    rest, _, protocol = value.rpartition("/")
    address, _, port = rest.rpartition(":")
    if not address or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError("an endpoint is address:port/protocol")
    if protocol.lower() not in _PROTOCOLS:
        raise ValueError(f"unknown protocol {protocol!r}")
    return f"{_host(address)}:{int(port)}/{_PROTOCOLS[protocol.lower()]}"


def _url_origin(value: str) -> str:
    parts = urlsplit(value)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("a URL origin is http(s)://host[:port]")
    port = parts.port or (443 if scheme == "https" else 80)
    return f"{scheme}://{_host(parts.hostname)}:{port}"


def _image_name(value: str) -> str:
    """An image reference in Docker's canonical form, so ``nginx:1.27`` from a pod and
    ``docker.io/library/nginx:1.27`` from a scanner are one name: registry (docker.io
    when there is none), repository (``library/`` for official images) and tag
    (``latest`` when there is none). A digest suffix is not part of the name."""
    name = value.split("@", 1)[0]
    first, _, rest = name.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        registry, path = first.lower(), rest
    else:
        registry, path = "docker.io", name
    if registry == "docker.io" and "/" not in path:
        path = f"library/{path}"
    repository, _, tag = path.rpartition(":") if ":" in path.rsplit("/", 1)[-1] else (path, "", "")
    if not repository:
        raise ValueError("an image name has a repository")
    return f"{registry}/{repository.lower()}:{tag or 'latest'}"


def _scoped_ip(value: str) -> str:
    scope, separator, address = value.rpartition("|")
    if not separator or not scope.strip():
        raise ValueError("a scoped address is <scope>|<address>")
    parsed = _address(address)
    if is_global(parsed):
        raise ValueError("a global address is identified by ip, not scoped_ip")
    return f"{scope.strip()}|{parsed}"


class Identifier(_Frozen):
    """One way a source names an entity, as a ``(scheme, value)`` pair.

    Values are normalised so the same thing always compares equal: surrounding
    whitespace is removed, case-insensitive schemes are lowercased, addresses,
    endpoints and URL origins are written in one canonical form.
    """

    scheme: IdentifierScheme
    value: str = Field(min_length=1, max_length=2048)

    @field_validator("value")
    @classmethod
    def _normalise(cls, value: str, info: ValidationInfo) -> str:
        value = value.strip()
        if not value:
            raise ValueError("identifier value is empty")
        scheme = info.data.get("scheme")
        match scheme:
            case "ip":
                address = _address(value)
                if not is_global(address):
                    raise ValueError("a private address is identified by scoped_ip, in its network")
                return str(address)
            case "scoped_ip":
                return _scoped_ip(value)
            case "endpoint":
                return _endpoint(value)
            case "url_origin":
                return _url_origin(value)
            case "fqdn":
                return value.lower().rstrip(".")
            case "image_name":
                return _image_name(value)
            case "sha256":
                if len(value) != 64 or any(c not in "0123456789abcdefABCDEF" for c in value):
                    raise ValueError("a sha256 is 64 hexadecimal characters")
                return value.lower()
        if scheme in _CASE_INSENSITIVE:
            return value.lower()
        return value


def strength(kind: EntityKind, identifier: Identifier) -> Strength:
    """How much an identifier proves on an entity of this kind (ADR 0015)."""
    if _NAMES_KIND.get(identifier.scheme) is kind:
        return Strength.STRONG
    if identifier.scheme == "endpoint" and kind is EntityKind.SERVICE:
        address = identifier.value.rpartition(":")[0]
        try:
            return Strength.STRONG if is_global(_address(address)) else Strength.WEAK
        except ValueError:
            return Strength.WEAK  # a host name: they repeat across networks
    return STRENGTH[identifier.scheme]


def address_identifier(value: object, scope: str) -> Identifier | None:
    """The identifier of an address seen in ``scope``: ``ip`` when it is global,
    ``scoped_ip`` in that network otherwise. None for what names no network
    (loopback, link-local, unspecified, multicast) or is not an address."""
    try:
        address = _address(str(value).strip())
    except ValueError:
        return None
    if (
        address.is_loopback
        or address.is_link_local
        or address.is_unspecified
        or address.is_multicast
    ):
        return None
    if is_global(address):
        return Identifier(scheme="ip", value=str(address))
    return Identifier(scheme="scoped_ip", value=f"{scope}|{address}")


FindingRole = Literal["affected", "actor", "target"]


class EntityRef(_Frozen):
    """An entity as a source sees it. The core resolves it to a stored entity.

    Connectors never decide which stored entity a reference means: they only
    report what the source knows (ADR 0004).

    Identifier scheme ``source_object`` is for things that only exist inside
    one source and have no global ID, such as a listening port on a Wazuh
    agent: its value is ``<connector>:<instance>:<the source's own ID>``.
    """

    kind: EntityKind
    identifiers: tuple[Identifier, ...] = Field(min_length=1)
    display_name: str | None = Field(default=None, max_length=512)
    """Human-readable name, from source data, so untrusted."""

    attributes: dict[str, JsonValue] = Field(default_factory=dict)
    """Extra facts from the source (OS, region, image tag…). Untrusted."""

    role: FindingRole = "affected"
    """The entity's part in the findings of the same record: ``affected`` (the
    asset the finding is about), ``actor`` (who or what acted, such as an
    attacking IP) or ``target``."""

    def strength_of(self, identifier: Identifier) -> Strength:
        return strength(self.kind, identifier)

    @property
    def strong_identifiers(self) -> tuple[Identifier, ...]:
        return tuple(i for i in self.identifiers if self.strength_of(i) is Strength.STRONG)

    @property
    def reference_identifiers(self) -> tuple[Identifier, ...]:
        """Weak identifiers that may stand for this entity (ADR 0015)."""
        names = REFERENCE_IDENTIFIERS.get(self.kind, frozenset())
        return tuple(i for i in self.identifiers if i.scheme in names)


def image_entity(reference: object) -> EntityRef | None:
    """The ``container_image`` a reference such as ``nginx:1.27`` or
    ``ghcr.io/acme/web@sha256:…`` names: by digest when it has one, which is strong,
    and always by name, which a later reference with the digest adopts (ADR 0015)."""
    text = str(reference or "").strip()
    name, _, digest = text.partition("@")
    identifiers: list[Identifier] = []
    if digest.startswith("sha256:") and len(digest) == 71:
        identifiers.append(Identifier(scheme="image_digest", value=digest))
    # Pinned by digest alone, the name has no tag: it is not "latest", so it names nothing.
    tagged = ":" in name.rsplit("/", 1)[-1]
    if name and (tagged or not identifiers):
        identifiers.append(Identifier(scheme="image_name", value=name))
    if not identifiers:
        return None
    return EntityRef(
        kind=EntityKind.CONTAINER_IMAGE, identifiers=tuple(identifiers), display_name=name or digest
    )


def ip_entity(value: object, scope: str, role: FindingRole = "affected") -> EntityRef | None:
    """The ``ip`` entity for an address a source saw in ``scope`` (ADR 0015), or None
    when the value names no network. A private address keeps its scope as an attribute."""
    identifier = address_identifier(value, scope)
    if identifier is None:
        return None
    address = identifier.value.rpartition("|")[2]
    return EntityRef(
        kind=EntityKind.IP,
        identifiers=(identifier,),
        display_name=address,
        attributes={} if identifier.scheme == "ip" else {"scope": scope},
        role=role,
    )


class RelationshipKind(StrEnum):
    """Typed, directed relationships between entities (ADR 0015)."""

    BELONGS_TO = "belongs_to"
    HAS_IP = "has_ip"
    EXPOSES = "exposes"
    RUNS_ON = "runs_on"
    RUNS_IMAGE = "runs_image"
    RUNS_AS = "runs_as"
    RESOLVES_TO = "resolves_to"
    ROUTES_TO = "routes_to"
    SERVED_BY = "served_by"
    IN_NETWORK = "in_network"
    PROTECTED_BY = "protected_by"
    PART_OF = "part_of"
    MEMBER_OF = "member_of"
    HAS_ROLE = "has_role"
    CAN_ASSUME = "can_assume"
    HAS_POLICY = "has_policy"
    LOGGED_INTO = "logged_into"
    CONNECTED_TO = "connected_to"
    HAS_FILE = "has_file"


_K = EntityKind
_ANY = frozenset(_K)

RELATIONSHIP_PAIRS: dict[RelationshipKind, frozenset[tuple[EntityKind, EntityKind]]] = {
    kind: frozenset((a, b) for a in sources for b in targets)
    for kind, sources, targets in [
        (RelationshipKind.BELONGS_TO, _ANY, {_K.CLOUD_ACCOUNT}),
        (RelationshipKind.HAS_IP, {_K.HOST, _K.WORKLOAD, _K.SERVICE}, {_K.IP}),
        (RelationshipKind.EXPOSES, {_K.HOST, _K.WORKLOAD, _K.SERVICE}, {_K.SERVICE}),
        (RelationshipKind.RUNS_ON, {_K.WORKLOAD, _K.SERVICE}, {_K.HOST}),
        (RelationshipKind.RUNS_IMAGE, {_K.HOST, _K.WORKLOAD}, {_K.CONTAINER_IMAGE}),
        (RelationshipKind.RUNS_AS, {_K.HOST, _K.WORKLOAD, _K.SERVICE}, {_K.USER, _K.ROLE}),
        (RelationshipKind.RESOLVES_TO, {_K.DOMAIN}, {_K.IP, _K.SERVICE, _K.DOMAIN}),
        (RelationshipKind.ROUTES_TO, {_K.SERVICE}, {_K.HOST, _K.WORKLOAD, _K.SERVICE}),
        (RelationshipKind.SERVED_BY, {_K.WEB_APP}, {_K.SERVICE}),
        (
            RelationshipKind.IN_NETWORK,
            {_K.HOST, _K.WORKLOAD, _K.SERVICE, _K.DATA_STORE, _K.IP},
            {_K.NETWORK},
        ),
        (
            RelationshipKind.PROTECTED_BY,
            {_K.HOST, _K.WORKLOAD, _K.SERVICE, _K.DATA_STORE},
            {_K.CLOUD_RESOURCE},
        ),
        (RelationshipKind.MEMBER_OF, {_K.USER, _K.GROUP}, {_K.GROUP}),
        (RelationshipKind.HAS_ROLE, {_K.USER, _K.GROUP}, {_K.ROLE}),
        (
            RelationshipKind.CAN_ASSUME,
            {_K.USER, _K.ROLE, _K.CLOUD_ACCOUNT, _K.SERVICE},
            {_K.ROLE},
        ),
        (RelationshipKind.HAS_POLICY, {_K.USER, _K.GROUP, _K.ROLE}, {_K.POLICY}),
        (RelationshipKind.LOGGED_INTO, {_K.USER}, {_K.HOST, _K.WORKLOAD}),
        (RelationshipKind.CONNECTED_TO, {_K.IP}, {_K.IP, _K.SERVICE}),
        (RelationshipKind.HAS_FILE, {_K.HOST, _K.WORKLOAD, _K.CONTAINER_IMAGE}, {_K.FILE}),
    ]
} | {
    RelationshipKind.PART_OF: frozenset(
        {(_K.WORKLOAD, _K.WORKLOAD), (_K.NETWORK, _K.NETWORK), (_K.HOST, _K.WORKLOAD)}
    )
}
"""Which kinds each relationship may join, from and to (ADR 0015). Adding a pair is a
reviewed SDK change."""


class RelationshipRef(_Frozen):
    """A directed relationship between two entity references, of a pair ADR 0015 allows."""

    kind: RelationshipKind
    source_entity: EntityRef
    target_entity: EntityRef

    @model_validator(mode="after")
    def _valid_pair(self) -> "RelationshipRef":
        pair = (self.source_entity.kind, self.target_entity.kind)
        if pair not in RELATIONSHIP_PAIRS[self.kind]:
            raise ValueError(f"{self.kind} cannot join {pair[0]} to {pair[1]} (ADR 0015)")
        return self


class IngestMode(StrEnum):
    """How data reaches Lykoi (ADR 0003)."""

    CONNECT = "connect"
    """Lykoi reads the tool's API."""

    IMPORT = "import"
    """Results files are pushed to the Lykoi API."""

    MANAGED = "managed"
    """A Lykoi runner executes the tool and imports its results."""


class ConnectorInfo(_Frozen):
    """Static description of a connector."""

    name: str = Field(pattern=r"^[a-z][a-z0-9_-]{1,31}$")
    """Short, lowercase name, used as ``RawRecord.source``. For example ``"wazuh"``."""

    version: str
    """Version of the connector package."""

    supported_source_versions: str
    """Versions of the source tool the connector supports, as a PEP 440 specifier
    (for example ``">=4.8,<5"``)."""

    display_name: str = ""
    """Name to show people, for example ``"Wazuh"``. Defaults to ``name``."""

    description: str = ""
    """One line on what the connector brings into Lykoi."""
