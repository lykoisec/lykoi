# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Lykoi API image. Build from the repository root:
#   docker build -f api/Dockerfile .

FROM ghcr.io/astral-sh/uv:0.13.14@sha256:c27ad011934a5ce853963fef628d402706dac38f6621bf9ccdae416e8fb225e8 AS uv

# The portal: static files built with Node, served by the API (ADR 0007). No Node at run time.
# They are the same on every architecture, so they are built once, natively.
FROM --platform=$BUILDPLATFORM node:26-trixie-slim@sha256:abe7e5a82b61a8ef67b315b85497c9e65173387ccf2f4a029248184b8e020be5 AS portal
WORKDIR /src/portal
COPY portal/package.json portal/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY assets/brand /src/assets/brand
COPY portal/ ./
RUN npm run build

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/lykoi/venv
WORKDIR /src
COPY . .
# Every workspace package: the API, the core, the worker and the installed connectors,
# which the core discovers through their entry points.
RUN uv sync --locked --no-dev --no-editable

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
RUN groupadd --system --gid 10001 lykoi \
    && useradd --system --uid 10001 --gid lykoi --no-create-home --shell /usr/sbin/nologin lykoi \
    && install -d -o lykoi -g lykoi /run/lykoi
COPY --from=build /opt/lykoi/venv /opt/lykoi/venv
COPY --from=portal /src/portal/dist /opt/lykoi/portal
ENV PATH=/opt/lykoi/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER lykoi:lykoi
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]
CMD ["uvicorn", "lykoi.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
