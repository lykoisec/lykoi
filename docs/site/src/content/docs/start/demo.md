---
title: Try the demo
description: Start Lykoi with an invented company and see incidents that only show across tools.
sidebar:
  order: 1
---

The demo is an invented company seen by several tools at once. Everything goes through the
same connector and ingest code as real data.

## What it holds

- **Wazuh:** 46 hosts, an SSH brute force that succeeds on `web-prod-03`, CVE-2024-6387 on
  five hosts and more than 10,000 findings.
- **Prowler on AWS:** `web-prod-03` is an EC2 instance with a public address that runs as a
  role with `AdministratorAccess`, and a developer without MFA is in a group with
  `AdministratorAccess`.
- **Nuclei:** a scan of `shop.example.com`, which resolves to that public address.
- **CISA KEV:** lists two of the server's CVEs.
- A source in error and a Prowler runner that is not running, so you can see those states.

Lykoi joins them into one graph and opens the incidents that only show across sources: the
attack on `web-prod-03`, an exploited vulnerability exposed to the internet, a server exposed
to the internet with administrator rights, and administrator rights without MFA.

Hosts, people, addresses and events are made up (documentation addresses, `example.com`
names). The CVEs, their KEV entries and the Wazuh rule IDs are real.

## Start it

You need Docker with Compose, and `openssl`. From the root of a checkout:

```sh
git clone https://github.com/lykoisec/lykoi.git
cd lykoi
./deploy/demo.sh
```

The script writes `deploy/.env` with random secrets the first time, starts Lykoi, loads the
demo, and prints the address of the portal and a token. Open the address and paste the token.

From a fresh checkout it takes about two minutes on a laptop with a fast connection, most of
it downloading and building the images (about 1.5 GB). If `deploy/.env` names a published
release ([Run a release](/install/release/)), the script downloads it instead of building.

## Where to look

1. On the overview, open **Persistence after access on `web-prod-03`**. It shows why Lykoi
   grouped the signals from Wazuh, the vulnerabilities on the host, the entities and what to
   do next.
2. Open the host, `web-prod-03`, and its graph, where Wazuh, AWS and the shop's scan meet.

The demo's sources are tagged **Demo data**: Lykoi never tries to read them.

## Start again

The demo loads only into an empty install, so it never mixes with real data. To start again,
run the `down -v` command the script prints, which deletes the demo data, and run
`./deploy/demo.sh` again.

:::caution
Never load the demo into an install you use.
:::
