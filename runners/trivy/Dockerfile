# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Lykoi runner for Trivy (ADR 0013). Build from the repository root:
#   docker build -f runners/trivy/Dockerfile .
#
# Python with the Lykoi runner client and the Trivy connector, plus the trivy binary
# copied from its official image. Both images are pinned by digest; bumping Trivy is a
# reviewed change together with TrivyConnector.runner.version.

FROM ghcr.io/astral-sh/uv:0.13.16@sha256:492bbd8e3e2c99944a4c1d7b27710e89394d969552b744997797029223094c09 AS uv

FROM aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb AS trivy

FROM python:3.14-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
WORKDIR /src
COPY . .
# Only what the runner needs, at the versions in uv.lock: the client, the SDK and the
# Trivy connector. Never the API, the core or a database driver.
RUN uv venv /opt/lykoi/venv \
    && uv export --locked --no-dev --no-emit-workspace --no-hashes --package lykoi-runner -o /tmp/runner.txt \
    && uv export --locked --no-dev --no-emit-workspace --no-hashes --package lykoi-connector-trivy -o /tmp/trivy.txt \
    && VIRTUAL_ENV=/opt/lykoi/venv uv pip install --no-deps -r /tmp/runner.txt -r /tmp/trivy.txt \
    && VIRTUAL_ENV=/opt/lykoi/venv uv pip install --no-deps ./connectors/sdk ./connectors/trivy ./runners/client

FROM python:3.14-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e
RUN groupadd --system --gid 10001 lykoi \
    && useradd --system --uid 10001 --gid lykoi --home-dir /home/lykoi --create-home --shell /usr/sbin/nologin lykoi \
    && install -d -o lykoi -g lykoi /cache /run/lykoi
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=build /opt/lykoi/venv /opt/lykoi/venv
ENV PATH=/opt/lykoi/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/lykoi \
    LYKOI_RUNNER_CONNECTOR=trivy \
    TRIVY_CACHE_DIR=/cache \
    TRIVY_NO_PROGRESS=true
USER lykoi:lykoi
CMD ["python", "-m", "lykoi.runner"]
