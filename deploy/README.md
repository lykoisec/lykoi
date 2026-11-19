# deploy

Files to run Lykoi.

## What is here today

`docker-compose.yml` starts PostgreSQL, applies the database migrations (the one-shot `migrate` service) and starts the Lykoi API, for local development. There is no demo data yet.

```sh
cp deploy/.env.example deploy/.env    # then change the passwords
docker compose -f deploy/docker-compose.yml --env-file deploy/.env up --build
curl http://127.0.0.1:8000/health
```

Ports are published on `127.0.0.1` only.

Every route except `/health` needs a token. Create the first one on the server; it is printed once:

```sh
docker compose -f deploy/docker-compose.yml --env-file deploy/.env exec api \
  python -m lykoi.api.admin create-token "first admin"
curl -H "Authorization: Bearer lykoi_…" http://127.0.0.1:8000/v1/me
```

## What will go here

- A Docker Compose setup that starts Lykoi with demo data in under 10 minutes. This is a release requirement.
- Demo data: realistic, recorded records from the supported sources, with nothing sensitive in them.
- Later, a Helm chart and signed container images with an SBOM.
