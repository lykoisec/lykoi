---
title: Inventory and graph
description: How Lykoi decides that two tools are talking about the same machine, and what links them.
sidebar:
  order: 2
---

Each tool has its own idea of what a host is. Wazuh knows agent 002, Prowler knows
`i-0a1b2c3d4e5f60003`, Nuclei knows `shop.example.com`. Lykoi keeps **one inventory** of
the things they describe, and links them as a graph.

## Entities

An entity is one real thing:

| Kind | Examples |
| --- | --- |
| Host | A machine, a VM, an EC2 instance, a Kubernetes node |
| Workload | A pod, a deployment, a Lambda function, an ECS service |
| Container image | `nginx:1.27`, by its digest |
| Service | Something listening: `10.0.1.5:22/tcp`, a load balancer |
| Web application | An origin: `https://shop.example.com:443` |
| Domain, IP, network | `shop.example.com`, `203.0.113.7`, a VPC or subnet |
| User, group, role, policy | An account, an IAM group, a role it can assume, `AdministratorAccess` |
| Data store, file | A bucket or database; a file by its SHA-256 |
| Cloud account, cloud resource | An AWS account or Kubernetes cluster; any other cloud object |

Vulnerabilities are not entities. They are findings on an entity.

## How two reports become one entity

Every entity has **identifiers**, and each kind of identifier is **strong** or **weak**:

- **Strong** identifiers name exactly one thing: an AWS instance ID or ARN, an image digest, a
  Wazuh agent (its manager plus its ID), a public IP address.
- **Weak** identifiers can repeat or change: a host name, a DNS name, a MAC address, an image
  tag, a user name.

When two reports share a strong identifier, they are the same entity, and Lykoi merges them.
The Wazuh agent on an EC2 instance reports the instance ID as its board serial, so the agent
and Prowler's instance become one host.

**Weak identifiers never merge anything.** Two hosts with the same host name stay two hosts,
and the entity's page suggests that they may be one: a person merges them with
**Merge with…**, or dismisses the suggestion. Every merge, automatic or by hand, is recorded
in the entity's history and can be undone ([ADR 0004](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0004-entity-model-and-resolution.md)).

### Private addresses

`10.0.1.5` in one network is not `10.0.1.5` in another. A private address belongs to the
network its source sees: an AWS subnet, a Kubernetes cluster, a Wazuh deployment. Two sources
that see the same network can say so with `network_scope`, and only then do their private
addresses meet. Public addresses are the same everywhere.

## Relationships

Sources also say how things relate. A relationship has a direction and a kind:

| Relationship | Example |
| --- | --- |
| `has_ip`, `resolves_to` | `web-prod-03` has `203.0.113.7`; `shop.example.com` resolves to it |
| `exposes`, `served_by`, `routes_to` | A host exposes `22/tcp`; a web application is served by a service |
| `runs_on`, `runs_image`, `runs_as` | A pod runs on a node and runs an image; an instance runs as a role |
| `in_network`, `protected_by`, `part_of` | An instance is in a subnet, protected by a security group; a subnet is part of a VPC |
| `member_of`, `has_role`, `can_assume`, `has_policy` | A user is in a group, which has `AdministratorAccess`; a user can assume a role |
| `logged_into`, `connected_to` | A user logged into a host; an address connected to it |
| `belongs_to`, `has_file` | A resource belongs to its account; a host has a file |

This is what lets Lykoi follow a path no single tool sees, for example
`shop.example.com` → `203.0.113.7` → `web-prod-03` → runs as a role → `AdministratorAccess`
([ADR 0015](https://github.com/lykoisec/lykoi/blob/main/docs/adr/0015-context-graph.md)).

Lykoi keeps only identifiers and the relationships they name. A pod's environment, an
instance's user data or a policy's text are read while parsing and then dropped.

## In the portal

**Inventory** lists every entity. An entity's page shows its identifiers, which sources
reported it, its risk and why, its open findings, and its graph, one to three hops away.
