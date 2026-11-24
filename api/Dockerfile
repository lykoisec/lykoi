# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Lykoi API image. Build from the repository root:
#   docker build -f api/Dockerfile .

FROM ghcr.io/astral-sh/uv:0.12.12@sha256:73d2665b478d8fa2de1cf105c6841f8e9cb6b09e568fc7700440c09f8fcd7ac4 AS uv

# The portal: static files built with Node, served by the API (ADR 0007). No Node at run time.
# They are the same on every architecture, so they are built once, natively.
FROM --platform=$BUILDPLATFORM node:26-trixie-slim@sha256:e6bedef217677b276c591795e169840edd9096dbf13f29df8ef8d1856b8820bc AS portal
WORKDIR /src/portal
COPY portal/package.json portal/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY assets/brand /src/assets/brand
COPY portal/ ./
RUN npm run build

FROM python:3.12-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS build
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

FROM python:3.12-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b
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
