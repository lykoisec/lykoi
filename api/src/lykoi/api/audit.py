# SPDX-License-Identifier: AGPL-3.0-or-later
"""Audit every /v1 request (ADR 0005).

Records who (token), what (method and route template), which resource, the
status and the outcome. Never request or response bodies. If the audit entry
cannot be written, the caller gets an error instead of an unaudited answer.

One request is not recorded: a runner asking for work and told there is none
(204). Each runner asks every few seconds, so these would be most of the log,
50,000 rows a day, and they say nothing. Claiming a job, and every refusal, is
recorded.
"""

import ipaddress
import logging

from fastapi import FastAPI, Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from lykoi.api.problems import problem_response
from lykoi.core.db.models import AuditEntry

log = logging.getLogger(__name__)


def _client_ip(request: Request) -> str | None:
    """The peer address, if it is an IP (test clients and sockets may not be)."""
    host = request.client.host if request.client else None
    try:
        return str(ipaddress.ip_address(host)) if host else None
    except ValueError:
        return None


def _outcome(status: int) -> str:
    if status in (401, 403):
        return "denied"
    if status >= 500:
        return "error"
    return "allowed"


# Routes whose answer with this status is not recorded: polling that found nothing.
QUIET = {"/v1/runner/jobs/next": 204}


class AuditMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        if not request.url.path.startswith("/v1/"):
            return response

        factory = request.app.state.sessionmaker
        if factory is None:
            return response  # no database: the route already answered 503

        route = request.scope.get("route")
        path = str(getattr(route, "path", "unmatched"))
        if QUIET.get(path) == response.status_code:
            return response
        principal = getattr(request.state, "principal", None)
        resource_id = next(
            (str(v) for k, v in request.path_params.items() if k == "id" or k.endswith("_id")), None
        )
        entry = AuditEntry(
            token_id=principal.token_id if principal else None,
            method=request.method,
            route=path,
            resource_id=resource_id,
            status=response.status_code,
            outcome=_outcome(response.status_code),
            client_ip=_client_ip(request),
        )
        try:
            async with factory() as session:
                session.add(entry)
                await session.commit()
        except Exception:
            log.exception("audit entry could not be written")
            return problem_response(503, "The request could not be audited, so it was refused.")
        return response


def install(app: FastAPI) -> None:
    app.add_middleware(AuditMiddleware)
