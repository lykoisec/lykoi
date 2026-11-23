# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Lykoi runner client (ADR 0003, 0006, 0013).

One loop for every managed tool: claim a run through the public API, validate its
typed parameters with the connector's model, build the argument list with the
connector, run the tool without a shell, and push the file or report the failure.
"""

from lykoi.runner.api import RunnerApi
from lykoi.runner.loop import Runner, Settings

__all__ = ["Runner", "RunnerApi", "Settings"]
