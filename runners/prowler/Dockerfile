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

FROM ghcr.io/astral-sh/uv:0.13.12@sha256:9a080616fc96583cc7014041433121eec66b0e00d255a25b4d9ba81397716fbb AS uv

# Same Python (3.12) and Debian (trixie) as the Prowler image, so the environment
# built here runs there.
FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
WORKDIR /src
COPY . .
# Only what the runner needs, at the versions in uv.lock: the client, the SDK and the
# Prowler connector. Never the API, the core or a database driver.
RUN uv venv /opt/lykoi/venv \
    && uv export --locked --no-dev --no-emit-workspace --no-hashes --package lykoi-runner -o /tmp/runner.txt \
    && uv export --locked --no-dev --no-emit-workspace --no-hashes --package lykoi-connector-prowler -o /tmp/prowler.txt \
    && VIRTUAL_ENV=/opt/lykoi/venv uv pip install --no-deps -r /tmp/runner.txt -r /tmp/prowler.txt \
    && VIRTUAL_ENV=/opt/lykoi/venv uv pip install --no-deps ./connectors/sdk ./connectors/prowler ./runners/client

FROM prowlercloud/prowler:5.51.0@sha256:5231a5f55a62cf64ca7087abd157c43ab27d93075cceac2c70b28bbbf423d55b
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
