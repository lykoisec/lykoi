# SPDX-License-Identifier: AGPL-3.0-or-later
"""Claim a run, run the tool, push the file (ADR 0013)."""

import gzip
import logging
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from importlib.metadata import entry_points
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ValidationError

from lykoi.connectors.sdk import ManagedSource
from lykoi.runner.api import ApiError, RunnerApi

log = logging.getLogger("lykoi.runner")

HEARTBEAT_SECONDS = 60.0
CHECK_SECONDS = 900.0  # how often the runner checks the tool can work here (credentials)
CHECK_TIMEOUT = 60.0


class JobTakenAway(Exception):
    """Lykoi no longer counts this run as this runner's: its lease ran out."""


# Only these reach the tool: never the runner's token or other LYKOI_ settings.
PASSED_ENV = ("PATH", "HOME", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE")


@dataclass(frozen=True)
class Settings:
    api_url: str
    connector: str
    token_file: Path
    poll_seconds: float = 5.0
    timeout_seconds: float = 1800.0
    work_dir: Path = Path(tempfile.gettempdir())
    concurrency: int = 1
    """Runs at once. Scans of different targets do not wait for each other, so the first
    results arrive sooner; each one is a process of the tool, so mind its memory."""

    @classmethod
    def from_env(cls) -> "Settings":
        connector = os.environ.get("LYKOI_RUNNER_CONNECTOR", "")
        if not connector:
            raise SystemExit("Set LYKOI_RUNNER_CONNECTOR, for example trivy.")
        return cls(
            api_url=os.environ.get("LYKOI_API_URL", "http://api:8000"),
            connector=connector,
            token_file=Path(os.environ.get("LYKOI_RUNNER_TOKEN_FILE", "/run/lykoi/runner-token")),
            poll_seconds=float(os.environ.get("LYKOI_RUNNER_POLL_SECONDS", "5")),
            timeout_seconds=float(os.environ.get("LYKOI_RUNNER_TIMEOUT_SECONDS", "1800")),
            work_dir=Path(os.environ.get("LYKOI_RUNNER_WORK_DIR", tempfile.gettempdir())),
            concurrency=_concurrency(os.environ.get("LYKOI_RUNNER_CONCURRENCY", "1")),
        )


MAX_CONCURRENCY = 16


def _concurrency(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise SystemExit("LYKOI_RUNNER_CONCURRENCY is a whole number, for example 3.") from None
    if not 1 <= number <= MAX_CONCURRENCY:
        raise SystemExit(f"LYKOI_RUNNER_CONCURRENCY is between 1 and {MAX_CONCURRENCY}.")
    return number


def load_connector(name: str) -> type[ManagedSource]:
    found = entry_points(group="lykoi.connectors", name=name)
    if not found:
        raise SystemExit(f"The {name} connector is not installed in this runner.")
    cls = next(iter(found)).load()
    if not isinstance(cls, type) or not issubclass(cls, ManagedSource):
        raise SystemExit(f"The {name} connector cannot run a tool.")
    return cls


def _tool_env(prefixes: tuple[str, ...]) -> dict[str, str]:
    return {
        key: value
        for key, value in os.environ.items()
        if key in PASSED_ENV or (prefixes and key.startswith(prefixes))
    }


def _tail(path: Path, limit: int = 2000) -> str:
    try:
        text = path.read_text("utf-8", "replace").strip()
    except OSError:
        return ""
    return text[-limit:]


class Runner:
    def __init__(self, settings: Settings, api: RunnerApi, cls: type[ManagedSource]) -> None:
        self.settings, self.api, self.cls = settings, api, cls
        self.connector = cls.build({}, None)
        self.stop = threading.Event()

    def run_forever(self) -> None:
        """Run ``concurrency`` slots, each claiming and running one job at a time."""
        log.info(
            "runner for %s started, %d at a time",
            self.settings.connector,
            self.settings.concurrency,
        )
        slots = [
            threading.Thread(target=self._slot, name=f"slot-{n}", daemon=True)
            for n in range(1, self.settings.concurrency)
        ]
        if self.cls.runner.check:
            threading.Thread(target=self._keep_checking, name="check", daemon=True).start()
        for slot in slots:
            slot.start()
        self._slot()
        for slot in slots:
            slot.join()
        log.info("runner stopped")

    def _slot(self) -> None:
        while not self.stop.is_set():
            try:
                ran = self.run_once()
            except (ApiError, OSError) as error:
                log.warning("cannot reach Lykoi: %s", error)
                ran = False
            if not ran:
                self.stop.wait(self.settings.poll_seconds)

    def _keep_checking(self) -> None:
        while not self.stop.is_set():
            try:
                self.check_once()
            except (ApiError, OSError) as error:
                log.warning("cannot tell Lykoi whether %s can run: %s", self.cls.runner.tool, error)
            self.stop.wait(CHECK_SECONDS)

    def check_once(self) -> str | None:
        """Run the connector's readiness check and tell Lykoi. Returns the problem."""
        argv = list(self.cls.runner.check)
        missing = [p for p in argv if p.startswith("/") and not Path(p).is_file()]
        if not argv or missing:
            return None  # nothing to check in this image
        try:
            done = subprocess.run(  # noqa: S603 - a fixed command from the connector
                argv,
                env=_tool_env(self.cls.runner.env_prefixes),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=CHECK_TIMEOUT,
                check=False,
            )
            lines = (done.stderr or done.stdout).strip().splitlines()
            problem = None if done.returncode == 0 else (lines[-1] if lines else "check failed")
        except subprocess.TimeoutExpired:
            problem = f"Checking whether {self.cls.runner.tool} can run took over a minute."
        if problem:
            log.warning("%s cannot run here: %s", self.cls.runner.tool, problem)
        self.api.state(problem)
        return problem

    def run_once(self) -> bool:
        """Claim and run one job. Returns whether there was one."""
        job = self.api.next_job()
        if job is None:
            return False
        job_id = str(job["id"])
        log.info("run %s claimed", job_id)
        try:
            error = self._run(job_id, job.get("params") or {})
        except JobTakenAway:
            log.warning("run %s is no longer this runner's: its scan was stopped", job_id)
            return True
        if error:
            log.warning("run %s failed: %s", job_id, error)
            self.api.failed(job_id, error)
        return True

    def _run(self, job_id: str, raw: dict[str, Any]) -> str | None:
        """Run the tool for one job and push its file. Returns the reason if it failed."""
        try:
            params = self.cls.runner.params.model_validate(raw)
        except ValidationError as error:
            return f"The run's parameters are not valid: {error.errors()[0].get('msg')}"
        workdir = Path(tempfile.mkdtemp(prefix="run-", dir=self.settings.work_dir))
        try:
            base = str(workdir / "results")
            argv = self.connector.build_argv(params, base)
            output = workdir / f"results{self.cls.runner.output_suffix}"
            if not argv or argv[0] != self.cls.runner.tool:
                return f"The connector built a command for {argv[:1]}, not {self.cls.runner.tool}."
            argv = self._wrapped(argv, params, base)
            addresses = own_addresses(self.connector.reaches(params))
            if addresses:  # before the first probe: Lykoi tells its scan from an attack
                try:
                    self.api.running(job_id, addresses)
                except ApiError as error:
                    if error.status == 404:
                        raise JobTakenAway(job_id) from error
                    log.warning("could not say where run %s scans from: %s", job_id, error)
            stderr = workdir / "stderr"
            with stderr.open("wb") as err:
                code = self._execute(job_id, argv, workdir, err)
            if code is None:
                return f"The scan took longer than {int(self.settings.timeout_seconds)} s."
            if code == 0:
                gap = self.connector.incomplete(params, _tail(stderr, 20000))
                if gap:
                    return gap
            empty = not output.is_file() or output.stat().st_size == 0
            if code == 0 and empty and self.cls.runner.silent_when_clean:
                output.touch()  # found nothing: an empty file says so
            elif code != 0 or empty:
                reason = self.cls.failure_reason(_tail(stderr, 20000)) or "no output"
                return f"{reason} ({self.cls.runner.tool} exited with code {code})"
            packed = workdir / "results.gz"
            with output.open("rb") as source, gzip.open(packed, "wb") as target:
                shutil.copyfileobj(source, target)
            pushed = self.api.results(job_id, packed, "results.json.gz")
            log.info("run %s pushed as import %s", job_id, pushed.get("id"))
            return None
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    def _wrapped(self, argv: list[str], params: BaseModel, base: str) -> list[str]:
        """The tool inside the connector's fixed wrapper, if the image ships it."""
        wrapper = self.cls.runner.wrapper
        if not wrapper:
            return argv
        missing = [p for p in wrapper if p.startswith("/") and not Path(p).is_file()]
        if missing:
            log.warning("%s runs alone: %s is not in this image", argv[0], ", ".join(missing))
            return argv
        return [*wrapper, *self.connector.wrapper_args(params, base), "--", *argv]

    def _execute(self, job_id: str, argv: list[str], cwd: Path, err: Any) -> int | None:
        """Run without a shell, beating every minute. None if it timed out."""
        process = subprocess.Popen(  # noqa: S603 - argv is a list built from validated params
            argv,
            cwd=cwd,
            env=_tool_env(self.cls.runner.env_prefixes),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=err,
        )
        deadline = time.monotonic() + self.settings.timeout_seconds
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                process.kill()
                process.wait()
                return None
            try:
                return process.wait(timeout=min(HEARTBEAT_SECONDS, remaining))
            except subprocess.TimeoutExpired:
                try:
                    self.api.running(job_id)
                except ApiError as error:
                    if error.status == 404:
                        # The lease ran out (the machine slept, Lykoi was unreachable) and
                        # the run went to another slot: two scans of one target must not run.
                        process.kill()
                        process.wait()
                        raise JobTakenAway(job_id) from error
                    log.warning("heartbeat for run %s failed: %s", job_id, error)
                except OSError as error:
                    log.warning("heartbeat for run %s failed: %s", job_id, error)


def own_addresses(targets: list[tuple[str, int]]) -> list[str]:
    """The local addresses this machine sends from to reach each target (ADR 0022).

    A UDP socket that is only connected chooses its route and source address without
    sending anything. Targets that do not resolve are left out: the scan says why.
    """
    found: dict[str, None] = {}
    for host, port in targets:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
        except (OSError, UnicodeError):
            continue
        for family, kind, proto, _, address in infos:
            try:
                with socket.socket(family, kind, proto) as probe:
                    probe.connect(address)
                    found[str(probe.getsockname()[0])] = None
            except OSError:
                continue
    return list(found)[:16]
