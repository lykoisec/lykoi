# SPDX-License-Identifier: AGPL-3.0-or-later
"""Start a runner: ``python -m lykoi.runner`` (settings from LYKOI_* variables)."""

import logging
import signal

from lykoi.runner.api import RunnerApi
from lykoi.runner.loop import Runner, Settings, load_connector


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = Settings.from_env()
    try:
        token = settings.token_file.read_text().strip()
    except OSError as error:
        raise SystemExit(
            f"Cannot read the runner token at {settings.token_file}: {error}"
        ) from None
    runner = Runner(
        settings, RunnerApi(settings.api_url, token), load_connector(settings.connector)
    )
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: runner.stop.set())
    runner.run_forever()


if __name__ == "__main__":
    main()
