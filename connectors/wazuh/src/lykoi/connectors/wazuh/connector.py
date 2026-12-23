# SPDX-License-Identifier: AGPL-3.0-or-later
"""Wazuh connector (Connect mode). Read-only.

Reads agents, listening ports and failed SCA checks from the Wazuh server
API, and vulnerabilities and alerts from the Wazuh indexer. Tested against
Wazuh 4.14; the vulnerability states index exists since 4.8.
"""

import re
import ssl
from collections.abc import AsyncIterator, Iterable, Sequence
from datetime import UTC, datetime, timedelta
from importlib.metadata import version as package_version
from typing import Any, ClassVar, cast

import httpx
from pydantic import BaseModel

from lykoi.connectors.sdk import (
    CORRELATED_TECHNIQUES,
    ApiSource,
    CheckCode,
    CheckFailed,
    CheckResult,
    ConnectorInfo,
    Enrolment,
    EntityRef,
    ExternalLink,
    Identifier,
    RawRecord,
    RelationshipRef,
)
from lykoi.connectors.wazuh import enrolment, mapping
from lykoi.connectors.wazuh.client import WazuhClient, WazuhError
from lykoi.connectors.wazuh.config import WazuhConfig, WazuhSecrets

ALERTS_INDEX = "wazuh-alerts-4.x-*"
VULNERABILITIES_INDEX = "wazuh-states-vulnerabilities-*"
AWS_INSTANCE = re.compile(r"i-[0-9a-f]{8}(?:[0-9a-f]{9})?")
NO_LOGIN = {"nologin", "false", "sync", "halt", "shutdown", ""}
AGENT_FIELDS = ",".join(
    [
        *("id", "name", "ip", "status", "version", "group", "lastKeepAlive", "dateAdd", "manager"),
        *("os.name", "os.version", "os.platform", "os.arch"),
    ]
)
_FAR_FUTURE = datetime(9000, 1, 1, tzinfo=UTC)


def _host(error: httpx.RequestError) -> str:
    try:
        return error.request.url.netloc.decode()
    except RuntimeError:  # no request attached
        return "the source"


def _tls_failure(error: BaseException) -> bool:
    seen: BaseException | None = error
    while seen is not None:
        if isinstance(seen, ssl.SSLError) or "CERTIFICATE_VERIFY_FAILED" in str(seen):
            return True
        seen = seen.__cause__ or seen.__context__
    return False


def _explained(error: Exception) -> CheckFailed:
    """What went wrong talking to Wazuh, in words, with a code the portal can act on."""
    if isinstance(error, WazuhError):
        codes: dict[int, CheckCode] = {401: "auth", 403: "permission"}
        return CheckFailed(codes.get(error.status or 0, "invalid_response"), str(error))
    if isinstance(error, httpx.TimeoutException):
        return CheckFailed("unreachable", f"No answer from {_host(error)} in time.")
    if isinstance(error, httpx.ConnectError) and _tls_failure(error):
        return CheckFailed(
            "tls",
            f"The TLS certificate of {_host(error)} could not be verified. Paste the CA "
            "certificate, or turn off TLS verification in a lab.",
        )
    if isinstance(error, httpx.RequestError):
        return CheckFailed("unreachable", f"Could not connect to {_host(error)}.")
    return CheckFailed("error", str(error))


def _parse_time(value: Any, default: datetime) -> datetime:
    """Wazuh timestamps, which come as ``…Z``, ``…+00:00`` or ``…+0000``."""
    if not value:
        return default
    text = str(value).replace("Z", "+00:00")
    if len(text) > 5 and text[-5] in "+-" and text[-3] != ":":
        text = f"{text[:-2]}:{text[-2:]}"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return default
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return default if moment >= _FAR_FUTURE else moment  # the manager reports 9999-12-31


async def _single(client: WazuhClient, path: str) -> list[dict[str, Any]]:
    """An endpoint that answers one item and takes no paging (os, hardware)."""
    items = (await client.manager_get(path)).get("data", {}).get("affected_items", [])
    return [item for item in items if isinstance(item, dict)]


class WazuhConnector(ApiSource):
    """Reads from the Wazuh server API and indexer (Connect mode). Read-only."""

    info = ConnectorInfo(
        name="wazuh",
        version=package_version("lykoi-connector-wazuh"),
        supported_source_versions=">=4.8,<5",
        display_name="Wazuh",
        description="Agents, open ports, alerts, vulnerabilities and configuration checks.",
    )
    config_model: ClassVar[type[BaseModel]] = WazuhConfig
    secrets_model: ClassVar[type[BaseModel]] = WazuhSecrets

    @property
    def settings(self) -> WazuhConfig:
        return cast(WazuhConfig, self.config)

    @classmethod
    def links(cls, config: BaseModel, identifiers: Sequence[Identifier]) -> list[ExternalLink]:
        return enrolment.links(cast(WazuhConfig, config), identifiers)

    def enrolment(self) -> Enrolment | None:
        password = cast(WazuhSecrets, self.secrets).enrolment_password
        return enrolment.enrolment(self.settings, password.get_secret_value() if password else None)

    # Every collection reads all agents' failing SCA checks and all vulnerabilities.
    full_state: ClassVar[bool] = True

    transport: httpx.AsyncBaseTransport | None = None
    """Tests replace the network with a fake transport."""

    def _client(self) -> WazuhClient:
        return WazuhClient(self.settings, cast(WazuhSecrets, self.secrets), self.transport)

    async def check(self) -> CheckResult:
        try:
            async with self._client() as client:
                api, indexer = await client.versions()
                await client.manager_get("/agents", {"limit": 1, "select": "id"})
                await client.indexer_readable(ALERTS_INDEX)
                await client.indexer_readable(VULNERABILITIES_INDEX)
        except (WazuhError, httpx.TimeoutException, httpx.ConnectError) as error:
            raise _explained(error) from error
        version = api.removeprefix("v")
        detail = f"Wazuh server API {version}, indexer {indexer}."
        if not self.settings.verify_tls:
            detail += " TLS certificates are not verified."
        return CheckResult(detail=detail, source_version=version)

    async def collect(self, *, since: datetime | None = None) -> AsyncIterator[RawRecord]:
        # A collection that fails says why as the connection test does, not as Python does.
        try:
            async for record in self._collect(since):
                yield record
        except (WazuhError, httpx.TimeoutException, httpx.ConnectError) as error:
            raise _explained(error) from error

    async def _collect(self, since: datetime | None) -> AsyncIterator[RawRecord]:
        now = datetime.now(UTC)
        alerts_since = since or now - timedelta(hours=self.settings.initial_lookback_hours)
        async with self._client() as client:
            agents = [a async for a in client.manager_items("/agents", {"select": AGENT_FIELDS})]
            for agent in agents:
                yield self._record("agent", agent, _parse_time(agent.get("lastKeepAlive"), now))
            for agent in agents:
                async for record in self._agent_details(client, agent, now):
                    yield record
            async for hit in client.indexer_search(
                VULNERABILITIES_INDEX,
                {"match_all": {}},
                [{"agent.id": "asc"}, {"vulnerability.id": "asc"}, {"package.name": "asc"}],
            ):
                source = hit["_source"]
                detected = (source.get("vulnerability") or {}).get("detected_at")
                yield self._record("vulnerability", source, _parse_time(detected, now))
            async for record in self._alerts(client, alerts_since, now):
                yield record

    # Alerts every 30 s between full collections: a break-in reaches correlation within
    # a minute, while inventory and vulnerabilities stay on the source's schedule.
    live_seconds: ClassVar[int | None] = 30

    async def collect_live(self, *, since: datetime | None = None) -> AsyncIterator[RawRecord]:
        now = datetime.now(UTC)
        alerts_since = since or now - timedelta(hours=self.settings.initial_lookback_hours)
        try:
            async with self._client() as client:
                async for record in self._alerts(client, alerts_since, now):
                    yield record
        except (WazuhError, httpx.TimeoutException, httpx.ConnectError) as error:
            raise _explained(error) from error

    async def _alerts(
        self, client: WazuhClient, since: datetime, now: datetime
    ) -> AsyncIterator[RawRecord]:
        async for hit in client.indexer_search(
            ALERTS_INDEX, self.alert_query(since), [{"timestamp": "asc"}, {"id": "asc"}]
        ):
            source = hit["_source"]
            yield self._record("alert", source, _parse_time(source.get("timestamp"), now))

    def alert_query(self, since: datetime) -> dict[str, Any]:
        """Alerts since ``since`` at or above the minimum level, without ignored rules.

        Alerts with a technique correlation reads come whatever their level: a failed
        login is level 5 and a successful one level 3, and together they are a break-in.
        """
        wanted: list[dict[str, Any]] = [
            {"range": {"rule.level": {"gte": self.settings.min_alert_level}}},
            *({"prefix": {"rule.mitre.id": t}} for t in CORRELATED_TECHNIQUES),
        ]
        query: dict[str, Any] = {
            "bool": {
                "filter": [
                    {"range": {"timestamp": {"gte": since.isoformat()}}},
                    {"bool": {"should": wanted, "minimum_should_match": 1}},
                ]
            }
        }
        if self.settings.ignore_rule_ids:
            query["bool"]["must_not"] = [{"terms": {"rule.id": self.settings.ignore_rule_ids}}]
        return query

    async def _agent_details(
        self, client: WazuhClient, agent: dict[str, Any], now: datetime
    ) -> AsyncIterator[RawRecord]:
        agent_id = str(agent.get("id"))
        context = {"agent_id": agent_id, "agent_name": agent.get("name")}
        if agent.get("status") == "never_connected":
            return
        async for record in self._inventory(client, context, now):
            yield record
        async for port in client.manager_items(f"/syscollector/{agent_id}/ports"):
            if port.get("state") in (None, "listening"):  # UDP has no state
                yield self._record(
                    "port",
                    {**port, **context},
                    _parse_time((port.get("scan") or {}).get("time"), now),
                )
        async for policy in client.manager_items(f"/sca/{agent_id}"):
            policy_info = {"policy_id": policy.get("policy_id"), "name": policy.get("name")}
            scanned = _parse_time(policy.get("end_scan"), now)
            async for check in client.manager_items(
                f"/sca/{agent_id}/checks/{policy.get('policy_id')}", {"result": "failed"}
            ):
                yield self._record(
                    "sca_check", {**check, **context, "policy": policy_info}, scanned
                )

    async def _inventory(
        self, client: WazuhClient, context: dict[str, Any], now: datetime
    ) -> AsyncIterator[RawRecord]:
        """What the agent reports about its machine, reduced to what names something
        (ADR 0015): its addresses, host name, an AWS instance ID, and login accounts.
        Never password fields, processes or hardware details."""
        agent_id = context["agent_id"]

        def scanned(item: dict[str, Any]) -> datetime:
            return _parse_time((item.get("scan") or {}).get("time"), now)

        async for item in client.manager_items(f"/syscollector/{agent_id}/netaddr"):
            yield self._record(
                "address",
                {**context, "iface": item.get("iface"), "address": item.get("address")},
                scanned(item),
            )
        for item in await _single(client, f"/syscollector/{agent_id}/os"):
            os_info = item.get("os") or {}
            yield self._record(
                "os",
                {
                    **context,
                    "hostname": item.get("hostname"),
                    "os": " ".join(filter(None, [os_info.get("name"), os_info.get("version")])),
                },
                scanned(item),
            )
        for item in await _single(client, f"/syscollector/{agent_id}/hardware"):
            serial = str(item.get("board_serial") or "").strip()
            if AWS_INSTANCE.fullmatch(serial):  # EC2 reports its instance ID here
                yield self._record(
                    "hardware", {**context, "aws_instance_id": serial}, scanned(item)
                )
        async for item in client.manager_items(f"/syscollector/{agent_id}/users"):
            user = item.get("user") or {}
            shell = str(user.get("shell") or "")
            if not user.get("name") or shell.rsplit("/", 1)[-1] in NO_LOGIN:
                continue  # system accounts that cannot log in
            yield self._record(
                "account",
                {
                    **context,
                    "name": user.get("name"),
                    "logged_in": bool((item.get("login") or {}).get("status")),
                },
                scanned(item),
            )

    def _record(self, kind: str, data: dict[str, Any], observed_at: datetime) -> RawRecord:
        return RawRecord(source=self.info.name, kind=kind, observed_at=observed_at, data=data)

    def normalize(self, record: RawRecord) -> Iterable[BaseModel]:
        return mapping.normalize(self.settings.instance_id, record)

    def entities(self, record: RawRecord) -> Iterable[EntityRef | RelationshipRef]:
        return mapping.entities(self.settings.instance_id, record, self.settings.scope)
