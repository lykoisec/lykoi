# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only HTTP client for the Wazuh server API and the Wazuh indexer."""

import ssl
from collections.abc import AsyncIterator
from types import TracebackType
from typing import Any, Self

import httpx

from lykoi.connectors.wazuh.config import WazuhConfig, WazuhSecrets

JsonDict = dict[str, Any]


class WazuhError(RuntimeError):
    """Wazuh answered with an error. The message never contains credentials."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


def _verify(config: WazuhConfig) -> ssl.SSLContext | bool:
    if not config.verify_tls:
        return False
    if config.ca_cert_pem:
        return ssl.create_default_context(cadata=config.ca_cert_pem)
    return True


class WazuhClient:
    def __init__(
        self,
        config: WazuhConfig,
        secrets: WazuhSecrets,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._secrets = secrets
        self._manager = str(config.manager_url).rstrip("/")
        self._indexer = str(config.indexer_url).rstrip("/")
        self._http = httpx.AsyncClient(verify=_verify(config), timeout=30.0, transport=transport)
        self._token: str | None = None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self._http.aclose()

    # Server API

    async def _authenticate(self) -> str:
        response = await self._http.post(
            f"{self._manager}/security/user/authenticate",
            params={"raw": "true"},
            auth=(self._config.manager_username, self._secrets.manager_password.get_secret_value()),
        )
        if response.status_code != 200:
            raise WazuhError(
                f"The Wazuh server API refused the user {self._config.manager_username!r} "
                f"(HTTP {response.status_code}). Check the user name and password.",
                response.status_code,
            )
        return response.text.strip()

    async def manager_get(self, path: str, params: dict[str, Any] | None = None) -> JsonDict:
        for attempt in range(2):
            if self._token is None:
                self._token = await self._authenticate()
            response = await self._http.get(
                f"{self._manager}{path}",
                params=params,
                headers={"Authorization": f"Bearer {self._token}"},
            )
            if response.status_code == 401 and attempt == 0:
                self._token = None  # expired: authenticate again once
                continue
            if response.status_code != 200:
                raise WazuhError(
                    f"The Wazuh server API answered HTTP {response.status_code} on {path}.",
                    response.status_code,
                )
            body: JsonDict = response.json()
            if body.get("error", 0) not in (0, 2):  # 2: partial success, some items failed
                raise WazuhError(f"Wazuh server API {path} reported error {body.get('error')}.")
            return body
        raise WazuhError("Wazuh server API kept refusing the token.")

    async def manager_items(
        self, path: str, params: dict[str, Any] | None = None
    ) -> AsyncIterator[JsonDict]:
        """Every item of a paginated server API list."""
        offset = 0
        while True:
            body = await self.manager_get(
                path, {**(params or {}), "offset": offset, "limit": self._config.page_size}
            )
            data = body.get("data", {})
            items: list[JsonDict] = data.get("affected_items", [])
            for item in items:
                yield item
            offset += len(items)
            if not items or offset >= int(data.get("total_affected_items", 0)):
                return

    # Indexer

    async def indexer_search(
        self, index: str, query: JsonDict, sort: list[JsonDict]
    ) -> AsyncIterator[JsonDict]:
        """Every hit of a search, paginated with search_after on ``sort``."""
        after: list[Any] | None = None
        while True:
            body: JsonDict = {"size": self._config.page_size, "query": query, "sort": sort}
            if after is not None:
                body["search_after"] = after
            response = await self._http.post(
                f"{self._indexer}/{index}/_search",
                json=body,
                params={"ignore_unavailable": "true", "allow_no_indices": "true"},
                auth=(
                    self._config.indexer_username,
                    self._secrets.indexer_password.get_secret_value(),
                ),
            )
            if response.status_code != 200:
                raise WazuhError(
                    f"The Wazuh indexer answered HTTP {response.status_code} "
                    f"on a search of {index}.",
                    response.status_code,
                )
            hits: list[JsonDict] = response.json().get("hits", {}).get("hits", [])
            for hit in hits:
                yield hit
            if len(hits) < self._config.page_size:
                return
            after = hits[-1]["sort"]

    async def versions(self) -> tuple[str, str]:
        """(server API version, indexer version), to check the connection."""
        api = (await self.manager_get("/"))["data"].get("api_version", "unknown")
        response = await self._http.get(
            f"{self._indexer}/",
            auth=(self._config.indexer_username, self._secrets.indexer_password.get_secret_value()),
        )
        if response.status_code == 401:
            raise WazuhError(
                f"The Wazuh indexer refused the user {self._config.indexer_username!r} "
                "(HTTP 401). Check the user name and password.",
                401,
            )
        if response.status_code != 200:
            raise WazuhError(
                f"The Wazuh indexer answered HTTP {response.status_code}.", response.status_code
            )
        body = response.json()
        indexer = str(body.get("version", {}).get("number", "unknown"))
        # Wazuh's indexer runs with compatibility.override_main_response_version, for its
        # Filebeat: the root then claims 7.10.2. The node itself knows its real version.
        if indexer.startswith("7.10.") and "opensearch" in str(body.get("tagline", "")).lower():
            nodes = await self._http.get(
                f"{self._indexer}/_nodes/_local",
                params={"filter_path": "nodes.*.version"},
                auth=(
                    self._config.indexer_username,
                    self._secrets.indexer_password.get_secret_value(),
                ),
            )
            listed = (nodes.json().get("nodes") or {}) if nodes.status_code == 200 else {}
            found = [str(node["version"]) for node in listed.values() if node.get("version")]
            indexer = f"OpenSearch {found[0]}" if found else "OpenSearch"
        return str(api), indexer

    async def indexer_readable(self, index: str) -> None:
        """Raise unless the indexer user can search ``index``."""
        response = await self._http.post(
            f"{self._indexer}/{index}/_search",
            json={"size": 0},
            params={"ignore_unavailable": "true", "allow_no_indices": "true"},
            auth=(self._config.indexer_username, self._secrets.indexer_password.get_secret_value()),
        )
        if response.status_code != 200:
            raise WazuhError(
                f"The Wazuh indexer user {self._config.indexer_username!r} cannot read {index} "
                f"(HTTP {response.status_code}).",
                response.status_code,
            )
