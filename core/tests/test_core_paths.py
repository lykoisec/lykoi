# SPDX-License-Identifier: AGPL-3.0-or-later
"""Rules over the graph and over intelligence: exposure, identity, known threats."""

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from lykoi.core.correlation import correlate
from lykoi.core.db.models import (
    CveIntel,
    Entity,
    EntityIdentifier,
    Finding,
    FindingEntity,
    Incident,
    IncidentFinding,
    Relationship,
    Source,
)

NOW = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)


def run[T](url: str, scenario: Callable[[AsyncSession], Awaitable[T]]) -> T:
    async def _go() -> T:
        engine = create_async_engine(url)
        try:
            async with async_sessionmaker(engine, expire_on_commit=False)() as session:
                return await scenario(session)
        finally:
            await engine.dispose()

    return asyncio.run(_go())


class World:
    """Entities, relationships and findings written straight to the tables."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self.source: uuid.UUID | None = None

    async def start(self) -> "World":
        source = Source(connector="wazuh", name="lab", mode="connect")
        self.session.add(source)
        await self.session.flush()
        self.source = source.id
        await self.session.execute(text("SELECT lykoi_ensure_findings_partition(:ts)"), {"ts": NOW})
        return self

    async def entity(self, kind: str, name: str, *ids: tuple[str, str], **facts: Any) -> uuid.UUID:
        entity = Entity(
            kind=kind, display_name=name, first_seen=NOW, last_seen=NOW, attributes=facts
        )
        self.session.add(entity)
        await self.session.flush()
        for scheme, value in ids:
            self.session.add(
                EntityIdentifier(
                    entity_id=entity.id,
                    scheme=scheme,
                    value=value,
                    strength="strong",
                    first_seen=NOW,
                    last_seen=NOW,
                )
            )
        return entity.id

    async def link(self, kind: str, source: uuid.UUID, target: uuid.UUID) -> None:
        self.session.add(
            Relationship(
                kind=kind, from_entity_id=source, to_entity_id=target, first_seen=NOW, last_seen=NOW
            )
        )
        await self.session.flush()

    async def finding(
        self,
        key: str,
        title: str,
        *links: tuple[uuid.UUID, str],
        time: datetime = NOW,
        technique: str | None = None,
        state: bool = True,
    ) -> uuid.UUID:
        ocsf: dict[str, Any] = {"finding_info": {"uid": title}}
        if technique:
            ocsf["finding_info"]["attacks"] = [{"technique": {"uid": technique}}]
        finding = Finding(
            id=uuid.uuid4(),
            time=time,
            source_id=self.source,
            dedup_key=title,
            class_uid=2004,
            category_uid=2,
            severity_id=4,
            title=title,
            problem_key=key,
            problem_title=title,
            status="new",
            ocsf=ocsf,
            last_seen=time,
            state=state,
        )
        self.session.add(finding)
        await self.session.flush()
        for entity_id, role in links:
            self.session.add(
                FindingEntity(
                    finding_id=finding.id, finding_time=time, entity_id=entity_id, role=role
                )
            )
        await self.session.flush()
        return finding.id


async def incidents(session: AsyncSession) -> list[tuple[str, str, str, Any]]:
    rows = await session.execute(
        select(Incident.rule_id, Incident.status, Incident.title, Incident.explanation).order_by(
            Incident.title
        )
    )
    return [(r, s, t, e) for r, s, t, e in rows]


def test_an_exploited_vulnerability_the_internet_reaches(fresh_database_url: str) -> None:
    async def scenario(session: AsyncSession) -> dict[str, Any]:
        world = await World(session).start()
        web = await world.entity("host", "web-prod-03", ("aws_instance_id", "i-0abc"))
        public = await world.entity("ip", "203.0.113.10", ("ip", "203.0.113.10"))
        shop = await world.entity("domain", "shop.example.com", ("fqdn", "shop.example.com"))
        inside = await world.entity("host", "db-01", ("aws_instance_id", "i-0def"))
        await world.link("has_ip", web, public)
        await world.link("resolves_to", shop, public)
        await world.finding(
            "cve:CVE-2026-111497", "CVE-2026-111497 in libbrotli1", (web, "affected")
        )
        await world.finding("cve:CVE-2026-111497", "CVE-2026-111497 on db-01", (inside, "affected"))
        session.add(
            CveIntel(cve="CVE-2026-111497", source_id=world.source, kev=True, collected_at=NOW)
        )
        await session.commit()
        await correlate(session, now=NOW)
        opened = await incidents(session)
        # The address goes away: nothing reaches the host from the internet any more.
        await session.execute(delete(Relationship).where(Relationship.kind == "has_ip"))
        await session.commit()
        await correlate(session, now=NOW + timedelta(hours=1))
        return {"opened": opened, "after": await incidents(session)}

    result = run(fresh_database_url, scenario)

    ((rule, status, title, explanation),) = result["opened"]  # db-01 is not exposed
    # The incident names what reaches the host, not only the host.
    assert sorted((e["name"], e["role"]) for e in explanation["entities"]) == [
        ("203.0.113.10", "target"),
        ("shop.example.com", "target"),
        ("web-prod-03", "affected"),
    ]
    assert rule == "lykoi.exploited-vulnerability-exposed" and status == "open"
    assert title == "Exploited vulnerability exposed to the internet: web-prod-03"
    assert explanation["path"] == [
        {"from": "shop.example.com", "relationship": "resolves to", "to": "203.0.113.10"},
        {"from": "web-prod-03", "relationship": "has IP", "to": "203.0.113.10"},
    ]
    ((_, after, _, _),) = result["after"]
    assert after == "resolved"


def test_an_account_without_mfa_that_reaches_admin(fresh_database_url: str) -> None:
    async def scenario(session: AsyncSession) -> dict[str, Any]:
        world = await World(session).start()
        dev = await world.entity("user", "dev", ("aws_arn", "arn:u/dev"), mfa=False, console=True)
        safe = await world.entity("user", "ops", ("aws_arn", "arn:u/ops"), mfa=True, console=True)
        bot = await world.entity("user", "ci", ("aws_arn", "arn:u/ci"), mfa=False, console=False)
        admins = await world.entity("group", "Admins", ("aws_arn", "arn:g/admins"))
        policy = await world.entity(
            "policy", "AdministratorAccess", ("aws_arn", "arn:p/admin"), privileged=True
        )
        for user in (dev, safe, bot):
            await world.link("member_of", user, admins)
        await world.link("has_policy", admins, policy)
        await session.commit()
        await correlate(session, now=NOW)
        opened = await incidents(session)
        await session.execute(
            update(Entity).where(Entity.id == dev).values(attributes={"mfa": True})
        )
        await session.commit()
        await correlate(session, now=NOW + timedelta(hours=1))
        return {"opened": opened, "after": await incidents(session)}

    result = run(fresh_database_url, scenario)

    # ops has MFA; ci cannot sign in to the console: only dev counts.
    ((rule, status, title, explanation),) = result["opened"]
    assert rule == "lykoi.admin-without-mfa" and status == "open"
    assert title == "Administrator rights without MFA: dev"
    assert explanation["path"] == [
        {"from": "dev", "relationship": "member of", "to": "Admins"},
        {"from": "Admins", "relationship": "has policy", "to": "AdministratorAccess"},
    ]
    assert [s for _, s, _, _ in result["after"]] == ["resolved"]  # MFA on: the path is gone


def test_a_login_from_an_address_a_feed_lists(fresh_database_url: str) -> None:
    async def scenario(session: AsyncSession) -> list[tuple[str, str, str, Any]]:
        world = await World(session).start()
        web = await world.entity("host", "web-prod-03", ("wazuh_agent", "lab:003"))
        attacker = await world.entity("ip", "203.0.113.45", ("ip", "203.0.113.45"))
        await world.finding(
            "wazuh:rule:5715",
            "sshd: authentication success.",
            (web, "affected"),
            (attacker, "actor"),
            technique="T1078",
            state=False,
        )
        await world.finding(
            "intel:rule:indicator:ThreatFox:Cobalt Strike C2",
            "Known malicious address: 203.0.113.45 (ThreatFox: Cobalt Strike C2)",
            (attacker, "affected"),
        )
        await session.commit()
        await correlate(session, now=NOW)
        return await incidents(session)

    ((rule, status, title, explanation),) = run(fresh_database_url, scenario)

    assert rule == "lykoi.access-from-known-threat" and status == "open"
    assert title == "Access from a known malicious address on web-prod-03"
    assert [c["name"] for c in explanation["conditions"]] == ["Access", "Known threat"]


def test_something_exposed_that_runs_as_an_administrator(fresh_database_url: str) -> None:
    async def scenario(session: AsyncSession) -> list[tuple[str, str, str, Any]]:
        world = await World(session).start()
        web = await world.entity("host", "web-prod-03", ("aws_instance_id", "i-0abc"))
        batch = await world.entity("host", "batch-01", ("aws_instance_id", "i-0def"))
        public = await world.entity("ip", "203.0.113.10", ("ip", "203.0.113.10"))
        role = await world.entity("role", "web-server", ("aws_arn", "arn:r/web"))
        policy = await world.entity(
            "policy", "AdministratorAccess", ("aws_arn", "arn:p/admin"), privileged=True
        )
        await world.link("has_ip", web, public)
        for host in (web, batch):  # batch-01 has the same role, but nothing reaches it
            await world.link("runs_as", host, role)
        await world.link("has_policy", role, policy)
        await session.commit()
        await correlate(session, now=NOW)
        return await incidents(session)

    ((rule, status, title, explanation),) = run(fresh_database_url, scenario)

    assert rule == "lykoi.exposed-runs-as-admin" and status == "open"
    assert title == "Exposed to the internet with administrator rights: web-prod-03"
    assert explanation["path"] == [
        {"from": "web-prod-03", "relationship": "has IP", "to": "203.0.113.10"},
        {"from": "web-prod-03", "relationship": "runs as", "to": "web-server"},
        {"from": "web-server", "relationship": "has policy", "to": "AdministratorAccess"},
    ]


def test_path_evidence_comes_from_the_path_whichever_source_saw_it(
    fresh_database_url: str,
) -> None:
    async def scenario(session: AsyncSession) -> dict[str, list[str]]:
        world = await World(session).start()
        web = await world.entity("host", "web-prod-03", ("aws_instance_id", "i-0abc"))
        account = await world.entity("cloud_account", "acme", ("aws_account_id", "1"))
        public = await world.entity("ip", "203.0.113.10", ("ip", "203.0.113.10"))
        port = await world.entity("service", "203.0.113.10:443/tcp", ("endpoint", "x:443"))
        shop = await world.entity("web_app", "https://shop.example.com", ("url_origin", "s"))
        role = await world.entity("role", "web-prod", ("aws_arn", "arn:r/web"))
        policy = await world.entity(
            "policy", "AdministratorAccess", ("aws_arn", "arn:p/admin"), privileged=True
        )
        await world.link("has_ip", web, public)
        await world.link("has_ip", port, public)
        await world.link("served_by", shop, port)
        await world.link("runs_as", web, role)
        await world.link("has_policy", role, policy)
        # The server's agent and a scan from outside see the same exploited CVE.
        await world.finding("cve:CVE-2023-44487", "CVE-2023-44487 in nginx", (web, "affected"))
        await world.finding("cve:CVE-2023-44487", "HTTP/2 Rapid Reset", (shop, "affected"))
        await world.finding("nuclei:rule:admin", "Admin Panel Exposed", (shop, "affected"))
        # The cloud says SSH is open to the world; the agent also reports noise.
        await world.finding(
            "prowler:check:ssh", "SSH exposed", (web, "affected"), (account, "affected")
        )
        await world.finding("wazuh:rule:31151", "Web server 400 errors", (web, "affected"))
        await world.finding("prowler:check:iam_role_admin", "Role is admin", (role, "affected"))
        session.add(
            CveIntel(cve="CVE-2023-44487", source_id=world.source, kev=True, collected_at=NOW)
        )
        await session.commit()
        await correlate(session, now=NOW)
        rows = await session.execute(
            select(Incident.rule_id, Finding.title)
            .join(IncidentFinding, IncidentFinding.incident_id == Incident.id)
            .join(Finding, Finding.id == IncidentFinding.finding_id)
        )
        found: dict[str, list[str]] = {}
        for rule, title in rows:
            found.setdefault(rule, []).append(title)
        return {rule: sorted(titles) for rule, titles in found.items()}

    found = run(fresh_database_url, scenario)

    assert found["lykoi.exploited-vulnerability-exposed"] == [
        "CVE-2023-44487 in nginx",
        "HTTP/2 Rapid Reset",
    ]
    # What exposes it and what makes it powerful, never the host's unrelated noise.
    assert found["lykoi.exposed-runs-as-admin"] == [
        "Admin Panel Exposed",
        "HTTP/2 Rapid Reset",
        "Role is admin",
        "SSH exposed",
    ]


def test_a_brute_force_across_the_hour_is_one_attack(fresh_database_url: str) -> None:
    """Three tries at 16:53, 16:57 and 17:01 used to fall into two clock hours, two and
    one, each under the minimum: the attack went unseen. A burst is what follows within
    the window. A later run that sees only a new try adds it to the same incident."""
    start = datetime(2026, 11, 23, 16, 53, tzinfo=UTC)

    async def scenario(session: AsyncSession) -> tuple[list[str], int]:
        world = await World(session).start()
        jump = await world.entity("host", "jump-01", ("wazuh_agent", "lab:005"))
        ssh = await world.entity("service", "22/tcp (sshd)", ("endpoint", "lab:005:22"))
        attacker = await world.entity("ip", "198.51.100.7", ("ip", "198.51.100.7"))
        await world.link("exposes", jump, ssh)
        for n in range(3):
            await world.finding(
                "wazuh:rule:5551",
                f"PAM: multiple failed logins ({n})",
                (jump, "affected"),
                (attacker, "actor"),
                time=start + timedelta(minutes=4 * n),
                technique="T1110",
                state=False,
            )
        await session.commit()
        await correlate(session, now=start + timedelta(hours=1))
        later = start + timedelta(minutes=12)
        await world.finding(
            "wazuh:rule:5551",
            "PAM: multiple failed logins (3)",
            (jump, "affected"),
            (attacker, "actor"),
            time=later,
            technique="T1110",
            state=False,
        )
        await session.commit()
        await correlate(session, since=later, now=start + timedelta(hours=2))
        titles = [t for _, _, t, _ in await incidents(session)]
        evidence = await session.scalar(select(func.count()).select_from(IncidentFinding))
        return titles, int(evidence or 0)

    titles, evidence = run(fresh_database_url, scenario)

    assert titles == ["Brute force on an exposed service on jump-01"]
    assert evidence == 4
