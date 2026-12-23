---
title: Run a release
description: Use the signed images published for each version instead of building.
sidebar:
  order: 3
---

Each version tag publishes Lykoi's images to `ghcr.io/lykoisec`, for amd64 and arm64, signed
with Sigstore and with an SBOM and build provenance attached
([ADR 0019](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0019-release-images.md)).

## Choose the release

In `deploy/.env`:

```sh
LYKOI_IMAGE_REGISTRY=ghcr.io/lykoisec/
LYKOI_VERSION=0.1.1
```

## Check the signatures

With [cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```sh
cosign verify ghcr.io/lykoisec/lykoi-api:0.1.1 \
  --certificate-identity-regexp '^https://github.com/lykoisec/lykoi/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The signature proves the image was built by Lykoi's release workflow from a version tag.
Check each image you run the same way.

## Start it

```sh
docker compose -f deploy/docker-compose.yml --env-file deploy/.env pull
docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d
```

Add the same `--profile` options you use, and leave out `--build`. `./deploy/demo.sh` does
the same when `deploy/.env` names a registry.

## Read what an image contains

```sh
docker buildx imagetools inspect ghcr.io/lykoisec/lykoi-api:0.1.1 --format '{{ json .SBOM }}'
```
