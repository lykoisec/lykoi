# deploy

Files to run Lykoi.

## What is here today

`docker-compose.yml` starts, for local development:

| Service | What it does |
| --- | --- |
| `postgres` | PostgreSQL 18, the only database |
| `migrate` | Applies the database migrations, then exits |
| `api` | The Lykoi API on `127.0.0.1:8000` |
| `worker` | Runs scheduled and on-demand collections from Connect sources |

Ports are published on `127.0.0.1` only. There is no demo data and no portal yet.

## Try it with a Wazuh you already run

1. Create `deploy/.env`. Change the database password, and set `LYKOI_SECRET_KEY` to the output of `uv run python -m lykoi.core.secrets generate-key`. It encrypts source credentials: keep it safe.

   ```sh
   cp deploy/.env.example deploy/.env
   ```

2. Start Lykoi:

   ```sh
   docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d --build
   ```

3. Create the first token on the server. It is printed once:

   ```sh
   docker compose -f deploy/docker-compose.yml --env-file deploy/.env exec api \
     python -m lykoi.api.admin create-token "first admin"
   export TOKEN=lykoi_…
   ```

4. Add your Wazuh as a source. From the containers, a Wazuh running on the same Docker Desktop host is at `host.docker.internal`. See `connectors/wazuh/README.md` for every setting and for read-only users.

   ```sh
   curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
     http://127.0.0.1:8000/v1/sources -d '{
       "connector": "wazuh", "name": "Wazuh", "mode": "connect",
       "config": {
         "manager_url": "https://host.docker.internal:55000",
         "indexer_url": "https://host.docker.internal:9200",
         "manager_username": "wazuh-wui", "indexer_username": "admin",
         "verify_tls": false
       },
       "secrets": {"manager_password": "…", "indexer_password": "…"}
     }'
   ```

5. Check the connection, then collect now instead of waiting for the schedule (every 15 minutes by default):

   ```sh
   curl -s -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8000/v1/sources/<id>/test
   curl -s -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8000/v1/sources/<id>/runs
   curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8000/v1/sources/<id>   # status and summary
   ```

6. Look at what Lykoi knows:

   ```sh
   curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8000/v1/entities?kind=host"
   curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8000/v1/entities/<id>"
   curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8000/v1/findings?severity=high"
   ```

   The whole API is described at `http://127.0.0.1:8000/docs`.

To stop: `docker compose -f deploy/docker-compose.yml --env-file deploy/.env down`. Add `-v` to delete the data as well.

## What will go here

- A demo profile that starts Lykoi with recorded demo data in under 10 minutes. This is a release requirement.
- The `full` profile with a single-node Wazuh wired to Lykoi (ADR 0003).
- Later, a Helm chart and signed container images with an SBOM.
