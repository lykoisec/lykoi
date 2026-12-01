# SPDX-License-Identifier: AGPL-3.0-or-later
"""The runner loop against a small fake of the runner API and a fake trivy binary."""

import dataclasses
import gzip
import json
import os
import stat
import sys
import threading
import time
from collections.abc import Iterator
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from lykoi.connectors.nuclei import NucleiConnector
from lykoi.connectors.prowler import ProwlerConnector
from lykoi.connectors.trivy import TrivyConnector
from lykoi.runner import Runner, RunnerApi, Settings, loop
from lykoi.runner.loop import load_connector, own_addresses

ROOT = Path(__file__).parents[3]
REPORT = ROOT / "connectors/trivy/tests/fixtures/python-3.12-slim-trixie.json"
PROWLER_REPORT = ROOT / "connectors/prowler/tests/fixtures/aws-account.ocsf.json"
TOKEN = "lykoi_test-runner-token"  # noqa: S105 - a test value, not a credential


class FakeApi:
    def __init__(self) -> None:
        self.jobs: list[dict[str, Any]] = []
        self.calls: list[tuple[str, Any]] = []
        self.pushed: bytes = b""
        self.taken_away = False  # the run's lease ran out and it went to another slot


def serve(fake: FakeApi) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            assert self.headers["Authorization"] == f"Bearer {TOKEN}"
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if self.path == "/v1/runner/jobs/next":
                fake.calls.append(("next", None))
                if not fake.jobs:
                    self.send_response(204)
                    self.end_headers()
                    return
                self._json(200, fake.jobs.pop(0))
            elif self.path.endswith("/status"):
                fake.calls.append(("status", json.loads(body)))
                statuses = sum(1 for kind, _ in fake.calls if kind == "status")
                if fake.taken_away and statuses > 1:
                    self._json(404, {"detail": "There is no running job with that ID."})
                    return
                self.send_response(204)
                self.end_headers()
            elif self.path == "/v1/runner/state":
                fake.calls.append(("state", json.loads(body)))
                self.send_response(204)
                self.end_headers()
            elif self.path.endswith("/results"):
                header = f"Content-Type: {self.headers['Content-Type']}\r\n\r\n".encode()
                message = BytesParser(policy=HTTP).parsebytes(header + body)
                (part,) = message.iter_parts()
                payload = part.get_payload(decode=True)
                assert isinstance(payload, bytes)
                fake.pushed = gzip.decompress(payload)
                fake.calls.append(("results", part.get_filename()))
                self._json(202, {"id": "import-1"})

        def _json(self, status: int, value: Any) -> None:
            raw = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def fake_trivy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A trivy that records its arguments and writes the recorded report, or fails."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "argv.json"
    script = bin_dir / "trivy"
    script.write_text(
        f"#!{sys.executable}\n"
        "import json, os, shutil, sys\n"
        f"json.dump(sys.argv[1:], open({str(log)!r}, 'w'))\n"
        "leaked = sorted(k for k in os.environ if k.startswith(('LYKOI', 'AWS_')))\n"
        f"json.dump(leaked, open({str(log)!r} + '.env', 'w'))\n"
        "if sys.argv[-1].startswith('slow'):\n"
        "    import time; time.sleep(1)\n"
        "if sys.argv[-1].startswith('missing'):\n"
        "    sys.stderr.write('FATAL unable to find the image\\n'); sys.exit(1)\n"
        "out = sys.argv[sys.argv.index('--output') + 1]\n"
        f"shutil.copy({str(REPORT)!r}, out)\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("LYKOI_SECRET_THAT_MUST_NOT_LEAK", "x")
    monkeypatch.setenv("AWS_PROFILE", "only-for-prowler")
    return log


@pytest.fixture
def fake_prowler(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A prowler that records its arguments and environment, then writes a report
    the way Prowler names it: <directory>/<filename>.ocsf.json."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "prowler-argv.json"
    script = bin_dir / "prowler"
    script.write_text(
        f"#!{sys.executable}\n"
        "import json, os, shutil, sys\n"
        f"json.dump(sys.argv[1:], open({str(log)!r}, 'w'))\n"
        "seen = sorted(k for k in os.environ if k.startswith(('LYKOI', 'AWS_', 'TRIVY_')))\n"
        f"json.dump(seen, open({str(log)!r} + '.env', 'w'))\n"
        "a = sys.argv\n"
        "out = os.path.join(a[a.index('--output-directory') + 1],"
        " a[a.index('--output-filename') + 1] + '.ocsf.json')\n"
        f"shutil.copy({str(PROWLER_REPORT)!r}, out)\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("LYKOI_SECRET_THAT_MUST_NOT_LEAK", "x")
    monkeypatch.setenv("AWS_PROFILE", "lykoi-readonly")
    monkeypatch.setenv("TRIVY_USERNAME", "not-for-prowler")
    return log


@pytest.fixture
def api() -> Iterator[tuple[FakeApi, RunnerApi]]:
    fake = FakeApi()
    server = serve(fake)
    yield fake, RunnerApi(f"http://127.0.0.1:{server.server_port}", TOKEN)
    server.shutdown()


def runner(
    client: RunnerApi,
    tmp_path: Path,
    timeout: float = 30,
    cls: Any = TrivyConnector,
    concurrency: int = 1,
) -> Runner:
    settings = Settings(
        api_url="unused",
        connector=cls.info.name,
        token_file=tmp_path / "token",
        timeout_seconds=timeout,
        work_dir=tmp_path,
        poll_seconds=0.1,
        concurrency=concurrency,
    )
    return Runner(settings, client, cls)


def test_a_run_executes_the_tool_and_pushes_its_file(
    api: tuple[FakeApi, RunnerApi], fake_trivy: Path, tmp_path: Path
) -> None:
    fake, client = api
    fake.jobs.append({"id": "job-1", "params": {"image": "python:3.12-slim-trixie"}})

    assert runner(client, tmp_path).run_once() is True

    argv = json.loads(fake_trivy.read_text())
    assert argv[0] == "image" and argv[-2:] == ["--", "python:3.12-slim-trixie"]
    # Neither Lykoi's variables nor another tool's credentials reach the tool.
    assert json.loads(Path(f"{fake_trivy}.env").read_text()) == []
    assert fake.pushed == REPORT.read_bytes()
    assert fake.calls[-1] == ("results", "results.json.gz")
    assert [p.name for p in tmp_path.iterdir() if p.name.startswith("run-")] == []  # cleaned


def test_a_prowler_run_gets_aws_credentials_and_finds_its_named_report(
    api: tuple[FakeApi, RunnerApi], fake_prowler: Path, tmp_path: Path
) -> None:
    fake, client = api
    fake.jobs.append({"id": "job-p", "params": {"regions": ["eu-west-1"]}})

    assert runner(client, tmp_path, cls=ProwlerConnector).run_once() is True

    argv = json.loads(fake_prowler.read_text())
    assert argv[0] == "aws" and argv[-2:] == ["--region", "eu-west-1"]
    assert json.loads(Path(f"{fake_prowler}.env").read_text()) == ["AWS_PROFILE"]
    assert fake.pushed == PROWLER_REPORT.read_bytes()


def test_a_prowler_run_goes_through_the_context_wrapper_when_the_image_has_it(
    api: tuple[FakeApi, RunnerApi],
    fake_prowler: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import dataclasses

    from lykoi.connectors.prowler import aws_context

    # The real wrapper script, run by this Python: no boto3 here, so it adds nothing.
    spec = dataclasses.replace(
        ProwlerConnector.runner, wrapper=(sys.executable, "-I", aws_context.__file__)
    )
    monkeypatch.setattr(ProwlerConnector, "runner", spec)
    fake, client = api
    fake.jobs.append({"id": "job-w", "params": {"regions": ["eu-west-1"]}})

    assert runner(client, tmp_path, cls=ProwlerConnector).run_once() is True

    assert json.loads(fake_prowler.read_text())[0] == "aws"  # Prowler ran inside it
    assert fake.pushed == PROWLER_REPORT.read_bytes()


def test_a_failing_tool_reports_why(
    api: tuple[FakeApi, RunnerApi], fake_trivy: Path, tmp_path: Path
) -> None:
    fake, client = api
    fake.jobs.append({"id": "job-2", "params": {"image": "missing:1"}})

    runner(client, tmp_path).run_once()

    kind, body = fake.calls[-1]
    assert kind == "status" and body["status"] == "failed"
    assert body["error"] == "FATAL unable to find the image (trivy exited with code 1)"


def silent_tool(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, touch: bool = False
) -> None:
    """A tool that exits 0 and writes nothing, as Nuclei does when nothing matches: no
    file, or with ``touch`` an empty one at the path after ``-o``."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / name
    body = "import sys; open(sys.argv[sys.argv.index('-o') + 1], 'w')\n" if touch else ""
    script.write_text(f"#!{sys.executable}\n{body}")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")


@pytest.mark.parametrize("touch", [False, True])
def test_a_clean_nuclei_scan_pushes_an_empty_file(
    api: tuple[FakeApi, RunnerApi], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, touch: bool
) -> None:
    silent_tool("nuclei", tmp_path, monkeypatch, touch=touch)
    fake, client = api
    fake.jobs.append({"id": "job-n", "params": {"target": "https://shop.example.com"}})

    runner(client, tmp_path, cls=NucleiConnector).run_once()

    assert fake.calls[-1] == ("results", "results.json.gz")
    assert fake.pushed == b""


def test_a_probing_scan_says_where_it_scans_from_before_it_starts(
    api: tuple[FakeApi, RunnerApi], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR 0022: Lykoi tells its own scan from an attack by the runner's address."""
    silent_tool("nuclei", tmp_path, monkeypatch)
    fake, client = api
    fake.jobs.append({"id": "job-a", "params": {"target": "http://127.0.0.1:8080"}})

    runner(client, tmp_path, cls=NucleiConnector).run_once()

    statuses = [body for kind, body in fake.calls if kind == "status"]
    assert statuses[0] == {"status": "running", "addresses": ["127.0.0.1"]}


def test_own_addresses_skips_what_does_not_resolve() -> None:
    assert own_addresses([("127.0.0.1", 443), ("no-such-host.invalid", 443)]) == ["127.0.0.1"]
    assert own_addresses([]) == []


def test_a_scan_that_dropped_its_target_fails_instead_of_looking_clean(
    api: tuple[FakeApi, RunnerApi], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "nuclei"
    script.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "sys.stderr.write('[INF] Skipped shop.example.com:443 from target list as found "
        'unresponsive permanently: cause="no address found for host"\\n\')\n'
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    fake, client = api
    fake.jobs.append({"id": "job-d", "params": {"target": "https://shop.example.com"}})

    runner(client, tmp_path, cls=NucleiConnector).run_once()

    kind, body = fake.calls[-1]
    assert kind == "status" and body["status"] == "failed"
    assert "Nuclei stopped scanning shop.example.com:443" in body["error"]


def test_no_output_is_still_a_failure_for_tools_that_always_write(
    api: tuple[FakeApi, RunnerApi], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    silent_tool("trivy", tmp_path, monkeypatch)
    fake, client = api
    fake.jobs.append({"id": "job-t", "params": {"image": "python:3.12-slim-trixie"}})

    runner(client, tmp_path).run_once()

    kind, body = fake.calls[-1]
    assert kind == "status" and body["error"] == "no output (trivy exited with code 0)"


def test_a_run_taken_away_stops_its_scan_and_reports_nothing(
    api: tuple[FakeApi, RunnerApi], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After the machine slept, the lease ran out and the run went to another slot: two
    scans of one target must not run, and the old one must not report on the run."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "nuclei"
    script.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(30)\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(loop, "HEARTBEAT_SECONDS", 0.2)
    fake, client = api
    fake.jobs.append({"id": "job-s", "params": {"target": "http://127.0.0.1:8080"}})
    fake.taken_away = True

    started = time.monotonic()
    assert runner(client, tmp_path, cls=NucleiConnector).run_once() is True

    assert time.monotonic() - started < 10  # stopped, not waited out
    assert [kind for kind, _ in fake.calls if kind == "results"] == []
    assert all(body.get("status") != "failed" for kind, body in fake.calls if kind == "status")


def test_the_runner_tells_lykoi_why_its_tool_cannot_work_here(
    api: tuple[FakeApi, RunnerApi], tmp_path: Path
) -> None:
    """Found on a clean install: a Prowler runner with no AWS credentials showed as
    connected, and only its first scan said otherwise."""
    script = tmp_path / "check"
    script.write_text(
        f"#!{sys.executable}\nimport sys\nprint('noise', file=sys.stderr)\n"
        "print('No AWS credentials here.', file=sys.stderr)\nsys.exit(1)\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)

    class Checked(NucleiConnector):
        runner = dataclasses.replace(NucleiConnector.runner, check=(str(script),))

    class Missing(NucleiConnector):
        runner = dataclasses.replace(NucleiConnector.runner, check=("/not/in/this/image",))

    fake, client = api
    problem = runner(client, tmp_path, cls=Checked).check_once()
    script.write_text(f"#!{sys.executable}\n")  # the credentials arrived
    fixed = runner(client, tmp_path, cls=Checked).check_once()
    skipped = runner(client, tmp_path, cls=Missing).check_once()

    assert (problem, fixed, skipped) == ("No AWS credentials here.", None, None)
    assert [body for kind, body in fake.calls if kind == "state"] == [
        {"problem": "No AWS credentials here."},
        {"problem": None},
    ]  # an image without the check says nothing


def test_parameters_are_checked_before_anything_runs(
    api: tuple[FakeApi, RunnerApi], fake_trivy: Path, tmp_path: Path
) -> None:
    fake, client = api
    fake.jobs.append({"id": "job-3", "params": {"image": "--output=/etc/passwd"}})

    runner(client, tmp_path).run_once()

    assert not fake_trivy.exists()  # the tool never ran
    kind, body = fake.calls[-1]
    assert kind == "status" and "not valid" in body["error"]


def test_no_job_means_nothing_runs(api: tuple[FakeApi, RunnerApi], tmp_path: Path) -> None:
    fake, client = api

    assert runner(client, tmp_path).run_once() is False
    assert fake.calls == [("next", None)]


def test_only_managed_connectors_load() -> None:
    assert load_connector("trivy") is TrivyConnector
    assert load_connector("prowler") is ProwlerConnector
    with pytest.raises(SystemExit, match="cannot run a tool"):
        load_connector("wazuh")
    with pytest.raises(SystemExit, match="not installed"):
        load_connector("nessus")


def test_slots_run_scans_at_the_same_time(
    api: tuple[FakeApi, RunnerApi], fake_trivy: Path, tmp_path: Path
) -> None:
    """Three one-second scans with three slots finish together, not one after another."""
    import threading
    import time

    fake, client = api
    for n in range(3):
        fake.jobs.append({"id": f"job-{n}", "params": {"image": f"slow-{n}:1"}})
    worker = runner(client, tmp_path, concurrency=3)
    started = time.monotonic()
    thread = threading.Thread(target=worker.run_forever)
    thread.start()
    deadline = started + 10
    while sum(1 for c in fake.calls if c[0] == "results") < 3 and time.monotonic() < deadline:
        time.sleep(0.05)
    elapsed = time.monotonic() - started
    worker.stop.set()
    thread.join(timeout=5)

    assert sum(1 for c in fake.calls if c[0] == "results") == 3
    assert elapsed < 2.5, f"took {elapsed:.1f} s: the slots ran one after another"


@pytest.mark.parametrize("value", ["0", "17", "three"])
def test_concurrency_is_a_small_whole_number(value: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LYKOI_RUNNER_CONNECTOR", "trivy")
    monkeypatch.setenv("LYKOI_RUNNER_CONCURRENCY", value)
    with pytest.raises(SystemExit):
        Settings.from_env()
