---
title: Bundled Wazuh
description: Let Lykoi start a single-node Wazuh, already connected, for an estate without one.
sidebar:
  order: 4
---

For an estate without Wazuh yet, Lykoi can start one: a single node, connected to Lykoi
with read-only users ([ADR 0020](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0020-bundled-wazuh.md)).

## What it needs

- About 3 GB of memory.
- With vulnerability detection on, the default, about 30 GB free in Docker while Wazuh
  first unpacks its CVE database, and about 16 GB after that.
- On a Linux host, the indexer needs `sudo sysctl -w vm.max_map_count=262144`. Make it
  permanent in `/etc/sysctl.d/`.

## Start it

1. Create `deploy/.env` as in [Connect your Wazuh](/start/first-install/#1-create-the-settings).
   Then set the four Wazuh passwords in it, and `LYKOI_WAZUH_AGENT_ADDRESS` to the address
   your machines reach this one at.
2. Start Lykoi with Wazuh, the runners and the MCP server:

   ```sh
   docker compose -f deploy/docker-compose.yml --env-file deploy/.env --profile full up -d --build
   ```

   `wazuh-setup` waits for Wazuh, a minute or two on the first start, then creates the
   `Wazuh` source. `docker compose … logs wazuh-setup` says so.
3. Create a token as in [Connect your Wazuh](/start/first-install/#3-create-the-first-token)
   and sign in to the portal.

## Add machines

On the `Wazuh` source's page, **Add machines** shows the command for Debian or Ubuntu,
Red Hat-family Linux, Windows and macOS. Each command installs the agent version of the
bundled manager, checks the package is Wazuh's, enrols the machine with the enrolment
password, and stops at the first failure.

The commands carry the enrolment password: share them as you would the password.

A machine appears in Lykoi after the next collection, every 15 minutes, or at once with
**Collect now**.

## Wazuh's own dashboard

Add `--profile wazuh-dashboard` to the command above for Wazuh's web interface at
`https://127.0.0.1:5601`. Sign in as `admin` with `WAZUH_INDEXER_PASSWORD`. Its certificate
comes from the bundle's own CA, so the browser warns about it.

Set `LYKOI_WAZUH_DASHBOARD_URL=https://127.0.0.1:5601` and start again: hosts and their
findings in Lykoi then link to the agent's page there (**See in Wazuh**).

## Passwords

- The indexer reads `WAZUH_INDEXER_PASSWORD` and `WAZUH_DASHBOARD_PASSWORD` on its first
  start only. To change one later, change it through the indexer's security API as `admin`
  (`PUT /_plugins/_security/api/internalusers/<user>`), then in `deploy/.env`.
- The Wazuh API and enrolment passwords follow `deploy/.env` on every start.
- Lykoi's own users in Wazuh get new random passwords on every start.

## Small machines

`WAZUH_VULNERABILITY_DETECTION=false` leaves out the CVE database, and with it host
vulnerabilities. Alerts, configuration checks and inventory still arrive.
`WAZUH_INDEXER_HEAP` sets the indexer's memory.

To start over, `down -v` removes Wazuh's data and certificates with the rest.
