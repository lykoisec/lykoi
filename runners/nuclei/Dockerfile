# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Lykoi runner for Nuclei (ADR 0013, ADR 0016). Build from the repository root:
#   docker build -f runners/nuclei/Dockerfile .
#
# Python with the Lykoi runner client and the Nuclei connector, the nuclei binary copied
# from its official image, and one release of nuclei-templates checked against its
# SHA-256. Everything is pinned; bumping Nuclei or the templates is a reviewed change
# together with NucleiConnector.runner.version.

ARG TEMPLATES_VERSION=10.5.2
ARG TEMPLATES_SHA256=016b7abbf931d4d1a851a5a568e44510dc61691dc8a5202e3b24e701515ec574

FROM ghcr.io/astral-sh/uv:0.12.12@sha256:73d2665b478d8fa2de1cf105c6841f8e9cb6b09e568fc7700440c09f8fcd7ac4 AS uv

FROM projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb AS nuclei

FROM python:3.12-slim-trixie@sha256:37fc60d303cb9294d3718b5b48998a0210bb1c73611c1399ef5eb7964c0536e5 AS templates
ARG TEMPLATES_VERSION
ARG TEMPLATES_SHA256
RUN python - <<PY
import hashlib, tarfile, urllib.request
url = "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${TEMPLATES_VERSION}.tar.gz"
data = urllib.request.urlopen(url, timeout=120).read()
if hashlib.sha256(data).hexdigest() != "${TEMPLATES_SHA256}":
    raise SystemExit("nuclei-templates checksum mismatch")
open("/tmp/t.tar.gz", "wb").write(data)
with tarfile.open("/tmp/t.tar.gz") as archive:
    archive.extractall("/tmp", filter="data")
PY
RUN mv /tmp/nuclei-templates-${TEMPLATES_VERSION} /opt/nuclei-templates

FROM python:3.12-slim-trixie@sha256:37fc60d303cb9294d3718b5b48998a0210bb1c73611c1399ef5eb7964c0536e5 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
WORKDIR /src
COPY . .
# Only what the runner needs, at the versions in uv.lock: the client, the SDK and the
# Nuclei connector. Never the API, the core or a database driver.
RUN uv venv /opt/lykoi/venv \
    && uv export --locked --no-dev --no-emit-workspace --no-hashes --package lykoi-runner -o /tmp/runner.txt \
    && uv export --locked --no-dev --no-emit-workspace --no-hashes --package lykoi-connector-nuclei -o /tmp/nuclei.txt \
    && VIRTUAL_ENV=/opt/lykoi/venv uv pip install --no-deps -r /tmp/runner.txt -r /tmp/nuclei.txt \
    && VIRTUAL_ENV=/opt/lykoi/venv uv pip install --no-deps ./connectors/sdk ./connectors/nuclei ./runners/client

FROM python:3.12-slim-trixie@sha256:37fc60d303cb9294d3718b5b48998a0210bb1c73611c1399ef5eb7964c0536e5
RUN groupadd --system --gid 10001 lykoi \
    && useradd --system --uid 10001 --gid lykoi --home-dir /home/lykoi --create-home --shell /usr/sbin/nologin lykoi \
    && install -d -o lykoi -g lykoi /run/lykoi
COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=templates /opt/nuclei-templates /opt/nuclei-templates
COPY --from=build /opt/lykoi/venv /opt/lykoi/venv
ENV PATH=/opt/lykoi/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/lykoi \
    LYKOI_RUNNER_CONNECTOR=nuclei
USER lykoi:lykoi
CMD ["python", "-m", "lykoi.runner"]
