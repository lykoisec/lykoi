# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Lykoi runner for Prowler (ADR 0013). Build from the repository root:
#   docker build -f runners/prowler/Dockerfile .
#
# Prowler's official image, pinned by digest, with the Lykoi runner client and the
# Prowler connector in a separate virtual environment. Prowler and its many
# dependencies stay exactly as upstream ships them. Bumping Prowler is a reviewed
# change together with ProwlerConnector.runner.version.
#
# AWS credentials come from where the runner runs (an instance or task role, or a
# read-only profile mounted at /home/lykoi/.aws), never from Lykoi.

FROM ghcr.io/astral-sh/uv:0.13.17@sha256:8378047194bd6f361220fb1a9af9cebb3f348ae967f2c7d5997d47fc3dd64fe9 AS uv

# Same Python (3.12) and Debian (trixie) as the Prowler image, so the environment
# built here runs there.
FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
COPY --from=uv /uv /usr/local/bin/uv
# UV_PYTHON overrides the repository's .python-version, which names the Python of the
# other images: this environment must match Prowler's.
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON=3.12
WORKDIR /src
COPY . .
# Only what the runner needs, at the versions in uv.lock: the client, the SDK and the
# Prowler connector. Never the API, the core or a database driver.
RUN uv venv /opt/lykoi/venv \
    && uv export --locked --no-dev --no-emit-workspace --no-hashes --package lykoi-runner -o /tmp/runner.txt \
    && uv export --locked --no-dev --no-emit-workspace --no-hashes --package lykoi-connector-prowler -o /tmp/prowler.txt \
    && VIRTUAL_ENV=/opt/lykoi/venv uv pip install --no-deps -r /tmp/runner.txt -r /tmp/prowler.txt \
    && VIRTUAL_ENV=/opt/lykoi/venv uv pip install --no-deps ./connectors/sdk ./connectors/prowler ./runners/client

FROM prowlercloud/prowler:5.55.0@sha256:04538c3d4e52f7ec31317ed4f6e3869ab497a0ab8145ec76c480b25a0ab4f86f
USER root
# The same user as the API and the other runners (10001), so it reads the runner token
# the API writes. Prowler's own environment stays as shipped; its home becomes
# readable so this user can run it.
RUN groupadd --system --gid 10001 lykoi \
    && useradd --system --uid 10001 --gid lykoi --home-dir /home/lykoi --create-home --shell /usr/sbin/nologin lykoi \
    && chmod 755 /home/prowler \
    && install -d -o lykoi -g lykoi /run/lykoi /work
COPY --from=build /opt/lykoi/venv /opt/lykoi/venv
# Run by Prowler's own Python after each scan: the roles instances and functions run as.
COPY --chmod=644 connectors/prowler/src/lykoi/connectors/prowler/aws_context.py /opt/lykoi/aws_context.py
# The runner's Python first; prowler is found in its own environment.
ENV PATH=/opt/lykoi/venv/bin:/home/prowler/.venv/bin:/usr/local/bin:/usr/bin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/lykoi \
    LYKOI_RUNNER_CONNECTOR=prowler \
    LYKOI_RUNNER_WORK_DIR=/work
USER lykoi:lykoi
ENTRYPOINT []
CMD ["python", "-m", "lykoi.runner"]
