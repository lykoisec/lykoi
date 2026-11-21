# SPDX-License-Identifier: AGPL-3.0-or-later
"""RFC 9457 Problem Details for every error (ADR 0005)."""

from http import HTTPStatus
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException

PROBLEM_JSON = "application/problem+json"

# Fixed titles (RFC 9110 names): Python's HTTPStatus phrases change between
# versions (422 is "Unprocessable Entity" before 3.13), which would make the
# committed schema depend on the interpreter.
TITLES = {
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    409: "Conflict",
    413: "Content Too Large",
    422: "Unprocessable Content",
    500: "Internal Server Error",
    501: "Not Implemented",
    503: "Service Unavailable",
}


def title(status: int) -> str:
    return TITLES.get(status) or HTTPStatus(status).phrase


class Problem(BaseModel):
    """An error, as RFC 9457 Problem Details."""

    type: str = "about:blank"
    title: str
    status: int
    detail: str | None = None
    errors: list[dict[str, Any]] | None = None
    """Validation errors: location and message. Never echoes the submitted value."""


def problem_response(status: int, detail: str | None = None, **extra: Any) -> JSONResponse:
    body = Problem(title=title(status), status=status, detail=detail, **extra)
    return JSONResponse(
        body.model_dump(exclude_none=True), status_code=status, media_type=PROBLEM_JSON
    )


def not_implemented() -> HTTPException:
    """For routes that are designed but not built yet (ADR 0005)."""
    return HTTPException(501, "Designed but not implemented yet. See docs/ROADMAP.md.")


def install(app: FastAPI) -> None:
    # Starlette's class is the base: it also covers unmatched paths and wrong methods.
    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        response = problem_response(exc.status_code, str(exc.detail) if exc.detail else None)
        if exc.headers:
            response.headers.update(exc.headers)
        return response

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Only location and message: the submitted input may contain secrets.
        errors = [{"loc": list(e.get("loc", ())), "msg": e.get("msg", "")} for e in exc.errors()]
        return problem_response(422, "The request is not valid.", errors=errors)


ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    status: {
        "model": Problem,
        "content": {PROBLEM_JSON: {}},
        "description": title(status),
    }
    for status in (401, 403, 422, 501)
}
"""Error responses documented on every /v1 route."""
