---
title: Connect your Wazuh
description: Install Lykoi and add a Wazuh you already run as its first source.
sidebar:
  order: 2
---

This page installs Lykoi on one machine with Docker Compose and connects a Wazuh you already
run. For an estate without Wazuh, Lykoi can start one for you: see
[Bundled Wazuh](/install/bundled-wazuh/).

You need Docker with Compose, and `openssl`, on a machine that reaches your Wazuh server API
(port 55000) and indexer (port 9200).

## 1. Create the settings

```sh
git clone https://github.com/lykoisec/lykoi.git
cd lykoi
cp deploy/.env.example deploy/.env
```

In `deploy/.env`, change the database password, and set `LYKOI_SECRET_KEY` to a new key:

```sh
openssl rand -base64 32 | tr '+/' '-_'
```

:::caution[Keep the key safe]
`LYKOI_SECRET_KEY` encrypts the credentials of your sources. Without it, a restored backup
cannot read them.
:::

## 2. Start Lykoi

```sh
docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d --build
```

To use the signed images of a release instead of building, see
[Run a release](/install/release/).

## 3. Create the first token

Tokens are made on the server, and printed once:

```sh
docker compose -f deploy/docker-compose.yml --env-file deploy/.env exec api \
  python -m lykoi.api.admin create-token "first admin"
```

Open `http://127.0.0.1:8000` and sign in with it.

## 4. Add your Wazuh

In the portal, open **Sources**, add **Wazuh** and fill in the server API and indexer
addresses and their users. Use read-only users: [Wazuh](/sources/wazuh/#least-privilege)
lists the permissions they need. From the containers, a Wazuh on the same Docker Desktop host
is at `host.docker.internal`.

Lykoi checks the connection before it saves the source, then collects. Later collections
run every 15 minutes, and alerts arrive within a minute.

The same works through the API:

```sh
export TOKEN=lykoi_…
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  http://127.0.0.1:8000/v1/sources -d '{
    "connector": "wazuh", "name": "Wazuh", "mode": "connect",
    "config": {
      "manager_url": "https://host.docker.internal:55000",
      "indexer_url": "https://host.docker.internal:9200",
      "manager_username": "lykoi-read", "indexer_username": "lykoi-read"
    },
    "secrets": {"manager_password": "…", "indexer_password": "…"}
  }'
curl -s -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8000/v1/sources/<id>/test
curl -s -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8000/v1/sources/<id>/runs
```

The whole API is in the [API reference](/api/reference/), and every install serves it at
`http://127.0.0.1:8000/docs`.

## Next

- Add more sources: [Prowler](/sources/prowler/), [Trivy](/sources/trivy/),
  [Nuclei](/sources/nuclei/) and [threat intelligence](/sources/threat-intel/).
- [Back up and upgrade](/install/backup-upgrade/).

To stop Lykoi: `docker compose -f deploy/docker-compose.yml --env-file deploy/.env down`.
Add `-v` to delete the data as well.
