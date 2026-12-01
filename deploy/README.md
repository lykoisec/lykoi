# deploy

Files to run Lykoi.

## What is here today

`docker-compose.yml` starts, for local development:

| Service | What it does |
| --- | --- |
| `postgres` | PostgreSQL 18, the only database |
| `migrate` | Applies the database migrations, then exits |
| `api` | The Lykoi API and the portal on `127.0.0.1:8000` |
| `worker` | Runs collections from Connect sources, parses imported files and schedules managed scans |
| `runner-token-trivy` | Profile `runners`: keeps a valid token for the Trivy runner, then exits |
| `runner-trivy` | Profile `runners`: runs Trivy for managed Trivy sources ([ADR 0013](../docs/adr/0013-managed-runners-in-practice.md)) |
| `runner-token-prowler` | Profile `runners`: keeps a valid token for the Prowler runner, then exits |
| `runner-token-nuclei` | Profile `runners`: keeps a valid token for the Nuclei runner, then exits |
| `runner-nuclei` | Profile `runners`: runs Nuclei on the targets of managed Nuclei sources, with pinned templates and no interactsh ([ADR 0016](../docs/adr/0016-nuclei-scans.md)). It needs network access to those targets |
| `runner-prowler` | Profile `runners`: runs Prowler on AWS for managed Prowler sources, with credentials from where it runs ([ADR 0014](../docs/adr/0014-cloud-credentials-for-runners.md)) |
| `wazuh-certs`, `wazuh-indexer-security` | Profile `wazuh`: make the bundled Wazuh's certificates and indexer users, then exit ([ADR 0020](../docs/adr/0020-bundled-wazuh.md)) |
| `wazuh-indexer`, `wazuh-manager` | Profile `wazuh`: a single-node Wazuh 4.14. Agents connect on TCP 1514 and 1515 |
| `wazuh-setup` | Profile `wazuh`: makes Lykoi's read-only users in Wazuh and the `Wazuh` source, then exits |
| `wazuh-dashboard` | Profile `wazuh-dashboard`: Wazuh's own web interface on `127.0.0.1:5601` |

The `full` profile starts everything above except the demo and the Wazuh dashboard.

Ports are published on `127.0.0.1` only, except the Wazuh manager's agent ports. Runners publish none.

## Try it with demo data

The demo is an invented company seen by several tools at once: a Wazuh deployment with 46 hosts, an SSH brute force that succeeds on `web-prod-03`, CVE-2024-6387 on five hosts and more than 10,000 findings; its AWS account through Prowler, where `web-prod-03` is an EC2 instance with a public address that runs as a role with AdministratorAccess, and a developer without MFA is in a group with AdministratorAccess; a Nuclei scan of `shop.example.com`, which resolves to that address; and CISA KEV, which lists two of the server's CVEs. Lykoi joins them into one graph and opens the incidents that only show across sources: the attack on `web-prod-03`, an exploited vulnerability exposed to the internet, a server exposed to the internet with administrator rights, and administrator rights without MFA. There is also a source in error and a Prowler runner that is not running. Everything goes through the same connector and ingest code as real data. Hosts, people, addresses and events are made up (documentation addresses, example.com names); the CVEs, their KEV entries and the Wazuh rule IDs are real.

You need Docker with Compose, and openssl. From the root of a checkout:

```sh
./deploy/demo.sh
```

It writes `deploy/.env` with random secrets the first time, builds and starts Lykoi, loads the demo, and prints the address of the portal and a token. Open the address and paste the token. From a fresh checkout it took about two minutes on a laptop with a fast connection, most of it downloading and building the images (about 1.5 GB); a slower connection adds a few minutes.

On the overview, open "Persistence after access on `web-prod-03`": it shows why Lykoi grouped the signals from Wazuh, the vulnerabilities on the host, the entities and what to do next. Then the host itself, `web-prod-03`, and its graph, where Wazuh, AWS and the shop's scan meet. The demo's sources are tagged Demo data: Lykoi never tries to read them.

The demo loads only into an empty install, so it never mixes with real data. To start again, run the `down -v` the script prints, which deletes the demo data, and `./deploy/demo.sh` again. Never load it into an install you use.

## Try it with a bundled Wazuh

For an estate without Wazuh yet: Lykoi starts one, single node, and connects to it with read-only users ([ADR 0020](../docs/adr/0020-bundled-wazuh.md)). It needs about 3 GB of memory. With vulnerability detection on, which is the default, Docker also needs about 30 GB free while Wazuh first unpacks its CVE database, and about 16 GB after that. On a Linux host, the indexer needs `sudo sysctl -w vm.max_map_count=262144`; make it permanent in `/etc/sysctl.d/`.

1. Create `deploy/.env` as in step 1 below. Then set the four Wazuh passwords in it, and `LYKOI_WAZUH_AGENT_ADDRESS` to the address your machines reach this one at.
2. Start Lykoi with Wazuh, the runners and the MCP server:

   ```sh
   docker compose -f deploy/docker-compose.yml --env-file deploy/.env --profile full up -d --build
   ```

   `wazuh-setup` waits for Wazuh (a minute or two on the first start), then creates the `Wazuh` source: `docker compose … logs wazuh-setup` says so.
3. Create a token as in step 3 below and sign in to the portal. On the `Wazuh` source's page, **Add machines** shows the command for each platform. It installs the agent version of the bundled manager, checks the package is Wazuh's, and enrols the machine with the enrolment password. The machine appears in Lykoi after the next collection, every 15 minutes or with **Collect now**.
4. Optional: add `--profile wazuh-dashboard` to the command in step 2 for Wazuh's own web interface at `https://127.0.0.1:5601`. Sign in as `admin` with `WAZUH_INDEXER_PASSWORD`. Its certificate comes from the bundle's own CA, so the browser warns about it. Set `LYKOI_WAZUH_DASHBOARD_URL=https://127.0.0.1:5601` and start again: hosts and their findings in Lykoi then link to the agent's page there (**See in Wazuh**).

Passwords. The indexer reads `WAZUH_INDEXER_PASSWORD` and `WAZUH_DASHBOARD_PASSWORD` on its first start only. To change one later, change it through the indexer's security API as `admin` (`PUT /_plugins/_security/api/internalusers/<user>`), then in `deploy/.env`. The Wazuh API and enrolment passwords follow `deploy/.env` on every start. Lykoi's own users in Wazuh get new random passwords on every start.

Small machines. `WAZUH_VULNERABILITY_DETECTION=false` leaves out the CVE database, and with it host vulnerabilities. Alerts, configuration checks and inventory still arrive. `WAZUH_INDEXER_HEAP` sets the indexer's memory.

To start over, `down -v` removes Wazuh's data and certificates with the rest.

## Try it with a Wazuh you already run

1. Create `deploy/.env`. Change the database password, and set `LYKOI_SECRET_KEY` to a new key, for example the output of `openssl rand -base64 32 | tr '+/' '-_'`. It encrypts source credentials: keep it safe.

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

## Back up and upgrade

Everything Lykoi keeps is in PostgreSQL, and the credentials of sources are encrypted with `LYKOI_SECRET_KEY`: keep `deploy/.env` with the backup, or the restored credentials cannot be read. To back up, with Lykoi running:

```sh
docker compose -f deploy/docker-compose.yml --env-file deploy/.env exec -T postgres \
  sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' > lykoi.dump
```

To upgrade:

1. Read the release notes. A change marked breaking may need clients of the API changed.
2. Back up, as above.
3. Check out the new release, or set `LYKOI_VERSION` to it and check its signatures as below.
4. Run the same `up -d` with the same profiles, adding `--build` if you build from the checkout, or after a `pull`. The `migrate` service brings the database up to date before the API and the worker start; data, tokens, sources and incidents stay.
5. If the release notes say the problem grouping rules changed, recalculate the stored keys (ADR 0009):

   ```sh
   docker compose -f deploy/docker-compose.yml --env-file deploy/.env exec api python -m lykoi.core.problems recompute
   ```

To restore a backup into an empty install, start only `postgres` and run `pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner` in it, reading `lykoi.dump`, before starting the rest. The demo profile loads nothing into a database that already has sources.

## Let Lykoi scan images with Trivy

Start the runner with the rest of Lykoi:

```sh
docker compose -f deploy/docker-compose.yml --env-file deploy/.env --profile runners up -d
```

Then, in the portal, add Trivy, answer "No, let Lykoi run it" and list the images to scan, separated by commas. Lykoi queues one scan per image on the schedule you set, or at once with "Run now"; the runner pulls each image straight from its registry, scans it and sends the report back. A vulnerability that is gone from the next report of an image is resolved.

- The runner needs outbound access to the registries it scans and to `ghcr.io`, where Trivy's vulnerability database lives (kept in the `trivy-cache` volume). Public registries only for now.
- Its token is created on first start and kept in a volume only the runner mounts. To replace it: `docker compose ... run --rm runner-token-trivy python -m lykoi.api.admin rotate-runner-token trivy --output /run/lykoi/runner-token`, then restart `runner-trivy`.
- A scan stops after `LYKOI_RUNNER_TIMEOUT_SECONDS` (default 1800).

## Let Lykoi scan an AWS account with Prowler

The Prowler runner starts with the same `--profile runners`. It needs read-only AWS credentials from where it runs: an instance or task role on AWS, or a mounted profile elsewhere. Lykoi never stores them. `runners/README.md` shows both.

Then, in the portal, add Prowler and answer "No, let Lykoi run it". Leave the regions empty to scan every enabled region, or list some. To scan another account, give a read-only role there that the runner can assume. A finding is resolved when a later scan reports its check as PASS.

- A scan of every region takes a few minutes for a small account and longer for a large one. It stops after `LYKOI_PROWLER_TIMEOUT_SECONDS` (default 7200).
- Prowler only reads. AWS does not charge for these read calls.
- Kubernetes clusters are scanned by importing Prowler's reports (`prowler kubernetes`), not by the runner.

## Run a release instead of building

Each version tag publishes the images to `ghcr.io/lykoisec`, for amd64 and arm64, signed with Sigstore and with an SBOM and build provenance attached ([ADR 0019](../docs/adr/0019-release-images.md)). To use them, set in `deploy/.env`:

```sh
LYKOI_IMAGE_REGISTRY=ghcr.io/lykoisec/
LYKOI_VERSION=0.1.0
```

Check the signature before running them (needs [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)):

```sh
cosign verify ghcr.io/lykoisec/lykoi-api:0.1.0 \
  --certificate-identity-regexp '^https://github.com/lykoisec/lykoi/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Then `docker compose -f deploy/docker-compose.yml --env-file deploy/.env pull` and `up -d`, without `--build`. `./deploy/demo.sh` does the same when `deploy/.env` names a registry: it downloads the release instead of building. To read what an image contains: `docker buildx imagetools inspect ghcr.io/lykoisec/lykoi-api:0.1.0 --format '{{ json .SBOM }}'`. While the repository is private, `docker login ghcr.io` first with a GitHub token that has `read:packages`.

## Let AI agents ask Lykoi (MCP)

The MCP server lets an agent (Claude Code, Claude Desktop, Cursor…) read posture, incidents and assets with a read-only token. Make the token with `docker compose ... exec api python -m lykoi.api.admin create-token my-agent --mcp`. For an agent on another machine, start the HTTP server with `--profile mcp`; it listens on `127.0.0.1:8001`. `mcp/README.md` shows how to connect each kind of agent.

## What will go here

- Trivy and Kubernetes data in the demo scenario, and known-malicious addresses once an indicator feed is connected.
- The Prowler runner, and the `full` profile with a single-node Wazuh wired to Lykoi (ADR 0003).
- Later, a Helm chart.
