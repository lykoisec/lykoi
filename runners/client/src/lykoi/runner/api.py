# SPDX-License-Identifier: AGPL-3.0-or-later
"""The runner's three calls to the Lykoi API, with the standard library only."""

import json
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen

TIMEOUT = 60
_CHUNK = 1024 * 1024


class ApiError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(f"HTTP {status}: {detail}")
        self.status = status


class RunnerApi:
    def __init__(self, base_url: str, token: str) -> None:
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("LYKOI_API_URL must start with http:// or https://")
        self.base = base_url.rstrip("/")
        self.headers = {"Authorization": f"Bearer {token}", "User-Agent": "lykoi-runner"}

    def _send(self, request: Request) -> tuple[int, bytes]:
        try:
            with urlopen(request, timeout=TIMEOUT) as response:  # noqa: S310 - http(s) checked
                return int(response.status), response.read()
        except HTTPError as error:
            body = error.read().decode("utf-8", "replace")
            try:
                detail = str(json.loads(body).get("detail") or body)
            except (ValueError, AttributeError):
                detail = body
            raise ApiError(error.code, detail[:500]) from None

    def _json(self, path: str, body: dict[str, Any] | None = None) -> tuple[int, Any]:
        data = json.dumps(body).encode() if body is not None else b""
        request = Request(  # noqa: S310 - the scheme is checked in __init__
            f"{self.base}{path}",
            data=data,
            method="POST",
            headers={**self.headers, "Content-Type": "application/json"},
        )
        status, raw = self._send(request)
        return status, json.loads(raw) if raw else None

    def next_job(self) -> dict[str, Any] | None:
        status, job = self._json("/v1/runner/jobs/next")
        return job if status == 200 else None

    def running(self, job_id: str, addresses: list[str] | None = None) -> None:
        body: dict[str, Any] = {"status": "running"}
        if addresses:
            body["addresses"] = addresses
        self._json(f"/v1/runner/jobs/{job_id}/status", body)

    def state(self, problem: str | None) -> None:
        """Say whether the tool can work here: None, or why not (RunnerSpec.check)."""
        self._json("/v1/runner/state", {"problem": problem[:1000] if problem else None})

    def failed(self, job_id: str, error: str) -> None:
        self._json(f"/v1/runner/jobs/{job_id}/status", {"status": "failed", "error": error[:4000]})

    def results(self, job_id: str, path: Path, filename: str) -> dict[str, Any]:
        """Stream the file as multipart form data, without loading it into memory."""
        boundary = uuid.uuid4().hex
        head = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode()
        tail = f"\r\n--{boundary}--\r\n".encode()

        def body() -> Iterator[bytes]:
            yield head
            with path.open("rb") as handle:
                while chunk := handle.read(_CHUNK):
                    yield chunk
            yield tail

        request = Request(  # noqa: S310 - the scheme is checked in __init__
            f"{self.base}/v1/runner/jobs/{job_id}/results",
            data=body(),
            method="POST",
            headers={
                **self.headers,
                "Content-Type": f"multipart/form-data; boundary={boundary}",
                "Content-Length": str(len(head) + path.stat().st_size + len(tail)),
            },
        )
        _, raw = self._send(request)
        return dict(json.loads(raw))
