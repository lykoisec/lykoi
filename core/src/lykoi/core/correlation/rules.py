# SPDX-License-Identifier: AGPL-3.0-or-later
"""The correlation rules (ADR 0010). Each one is plain code with recorded-data tests.

Rules match on ATT&CK techniques and the graph. "Access after brute force" is the base
of a family: persistence and a vulnerable host make the same incident more severe
instead of opening others.
"""

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from lykoi.connectors.sdk.attack import ACCOUNT_MANIPULATION, BRUTE_FORCE
from lykoi.core.correlation.evidence import (
    EntityRole,
    Evidence,
    exposed_services,
    indicator_matches,
    open_vulnerabilities,
    with_techniques,
)

HIGH = 4
CRITICAL = 5
MEDIUM = 3


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    description: str
    severity_id: int
    next_steps: tuple[str, ...]
    # Breaks ties between rules of the same severity in one family: higher leads.
    priority: int = 0


@dataclass(frozen=True)
class Condition:
    name: str
    matched: str
    evidence: Evidence


@dataclass
class Match:
    rule: Rule
    family: str
    host: EntityRole
    actor: EntityRole | None
    window_start: datetime
    window_end: datetime
    conditions: list[Condition] = field(default_factory=list)
    entities: dict[uuid.UUID, EntityRole] = field(default_factory=dict)
    path: list[tuple[str, str, str]] = field(default_factory=list)
    """For rules over the graph: the steps that make the match (source, relationship, target)."""

    def add(self, condition: Condition) -> None:
        self.conditions.append(condition)
        for entity in condition.evidence.entities:
            self.entities.setdefault(entity.id, entity)


ACCESS = Rule(
    id="lykoi.access-after-brute-force",
    name="Access after brute force",
    description=(
        "A successful login on a host from an address that tried to guess credentials on "
        "that same host in the hour before."
    ),
    severity_id=HIGH,
    next_steps=(
        "Check whether the login was expected; if not, disable the account and end its sessions.",
        "Block the source address at the perimeter.",
        "Change the password of the account that logged in.",
    ),
)
PERSISTENCE = Rule(
    id="lykoi.persistence-after-access",
    name="Persistence after access",
    description=(
        "After access that followed a brute force, accounts were created or changed, or SSH "
        "keys added, on the same host within the hour: the attacker may be making sure they "
        "can come back."
    ),
    severity_id=CRITICAL,
    next_steps=(
        "Isolate the host.",
        "Remove keys and accounts added since the login, then rotate the host's credentials.",
        "Collect evidence before rebuilding the host.",
    ),
    priority=2,  # someone acting on the host is more urgent than a known weakness
)
VULNERABLE = Rule(
    id="lykoi.access-to-vulnerable-host",
    name="Access to a vulnerable host",
    description=(
        "Access that followed a brute force landed on a host with an open High or Critical "
        "vulnerability, which the attacker may use to go further."
    ),
    severity_id=CRITICAL,
    next_steps=(
        "Patch the vulnerabilities listed below, starting with the most severe.",
        "Treat the host as compromised until the login is explained.",
    ),
    priority=1,
)
EXPOSED = Rule(
    id="lykoi.brute-force-on-exposed-service",
    name="Brute force on an exposed service",
    description=(
        "Repeated attempts to guess credentials against a host that exposes a listening "
        "service, with no successful access seen yet."
    ),
    severity_id=MEDIUM,
    next_steps=(
        "Limit who can reach the service, or put it behind a VPN.",
        "Make sure password logins are off where keys are used.",
    ),
)

KNOWN_THREAT = Rule(
    id="lykoi.access-from-known-threat",
    name="Access from a known malicious address",
    description=(
        "A successful login came from an address a threat intelligence feed lists as "
        "malicious (ADR 0017)."
    ),
    severity_id=CRITICAL,
    next_steps=(
        "Treat the account as compromised: disable it and end its sessions.",
        "Block the address, and look for other hosts it reached.",
    ),
    priority=1,
)
EXPLOITED_EXPOSED = Rule(
    id="lykoi.exploited-vulnerability-exposed",
    name="Exploited vulnerability exposed to the internet",
    description=(
        "Something the internet reaches has an open vulnerability that CISA lists as "
        "exploited in the wild, on it or in the image it runs."
    ),
    severity_id=CRITICAL,
    next_steps=(
        "Patch the vulnerability first: it is being exploited now.",
        "Until then, take it off the internet or put it behind a filter.",
        "Look for signs it was already exploited.",
    ),
)
ADMIN_WITHOUT_MFA = Rule(
    id="lykoi.admin-without-mfa",
    name="Administrator rights without MFA",
    description=(
        "An account that signs in without multi-factor authentication reaches "
        "administrator rights, directly, through a group or through a role it can assume."
    ),
    severity_id=CRITICAL,
    next_steps=(
        "Turn on MFA for the account.",
        "Remove administrator rights it does not need, or put them behind a role that "
        "asks for MFA.",
    ),
)
EXPOSED_ADMIN = Rule(
    id="lykoi.exposed-runs-as-admin",
    name="Exposed to the internet with administrator rights",
    description=(
        "Something the internet reaches runs as a role with administrator rights: "
        "whoever takes it over controls the account."
    ),
    severity_id=HIGH,
    next_steps=(
        "Give it a role with only the permissions it uses.",
        "Take it off the internet, or put it behind a load balancer or a filter.",
        "Require IMDSv2 on instances, so a web flaw cannot read the role's credentials.",
    ),
)

RULES = (
    ACCESS,
    PERSISTENCE,
    VULNERABLE,
    EXPOSED,
    KNOWN_THREAT,
    EXPLOITED_EXPOSED,
    ADMIN_WITHOUT_MFA,
    EXPOSED_ADMIN,
)
PATH_RULES = (EXPLOITED_EXPOSED, ADMIN_WITHOUT_MFA, EXPOSED_ADMIN)
WINDOW = timedelta(hours=1)
BRUTE_FORCE_MINIMUM = 3


def _one(entities: list[EntityRole]) -> EntityRole | None:
    return entities[0] if entities else None


async def access_after_brute_force(session: AsyncSession, login: Evidence) -> Match | None:
    """The family's base: login (T1078) from an address that brute forced the host."""
    host = _one(login.with_role("affected", "host"))
    actor = _one(login.with_role("actor", "ip"))
    if host is None or actor is None:
        return None
    start = login.finding_time - WINDOW
    tries = await with_techniques(
        session, BRUTE_FORCE, start=start, end=login.finding_time, affected=host.id, actor=actor.id
    )
    if not tries:
        return None
    match = Match(ACCESS, "access", host, actor, start, login.finding_time)
    for attempt in tries:
        if attempt.finding_id != login.finding_id:
            match.add(Condition("Brute force", f"Guessing credentials from {actor.name}", attempt))
    match.add(Condition("Access", f"Successful login from {actor.name}", login))
    return match


async def persistence_after_access(session: AsyncSession, base: Match) -> list[Condition]:
    changes = await with_techniques(
        session,
        ACCOUNT_MANIPULATION,
        start=base.window_end,
        end=base.window_end + WINDOW,
        affected=base.host.id,
    )
    return [
        Condition("Persistence", f"Accounts or keys created or changed: {c.title}", c)
        for c in changes
    ]


async def access_to_vulnerable_host(session: AsyncSession, base: Match) -> list[Condition]:
    found = await open_vulnerabilities(session, base.host.id, min_severity=HIGH)
    return [Condition("Vulnerable host", f"Open on the host: {v.title}", v) for v in found]


async def access_from_known_threat(session: AsyncSession, base: Match) -> list[Condition]:
    if base.actor is None:
        return []
    found = await indicator_matches(session, base.actor.id)
    return [Condition("Known threat", f"{base.actor.name} is listed: {f.title}", f) for f in found]


async def brute_force_on_exposed_service(
    session: AsyncSession,
    host: EntityRole,
    actor: EntityRole,
    tries: list[Evidence],
    *,
    continuing: bool = False,
) -> Match | None:
    """Repeated brute force against a host that exposes a service, without access. Tries
    that continue an open incident count however few they are."""
    if len(tries) < BRUTE_FORCE_MINIMUM and not continuing:
        return None
    services = await exposed_services(session, host.id)
    if not services:
        return None
    match = Match(
        EXPOSED, "brute-force", host, actor, tries[0].finding_time, tries[-1].finding_time
    )
    for attempt in tries:
        match.add(Condition("Brute force", f"Guessing credentials from {actor.name}", attempt))
    for service_id, name in services:
        match.entities.setdefault(service_id, EntityRole(service_id, "service", name, "target"))
    return match
