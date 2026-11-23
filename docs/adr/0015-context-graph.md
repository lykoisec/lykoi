# 15. The context graph: entity kinds, relationships and identity for every source

Date: 2026-11-23

## Status

Accepted. Replaces the "Entity kinds" and "Relationships" sections of [ADR 0004](0004-entity-model-and-resolution.md) and extends its identifier rules. ADR 0004's resolution rules stay: strong identifiers merge, weak ones never do, every merge can be undone.

## Context

Lykoi's reason to exist is context: the alert on a host matters more when that host is an EC2 instance behind a public load balancer, running as a role that can administer the account. That needs a graph in which cloud, machines, web and identity meet, whichever tools reported them.

The graph Lykoi builds today cannot do that:

- **Too few kinds.** There is nowhere to put a DNS name, a web application, a pod or Lambda function, an IAM group, role or policy, a VPC or a bucket. Most of them end up as `cloud_resource`, or nowhere.
- **Too few relationships.** Seven kinds, and one source (Prowler) emits only `belongs_to`. A real AWS account draws as a star: every resource hangs off the account, and no path is longer than one hop.
- **Sources throw context away.** Prowler's OCSF output carries each resource's full model (an instance's addresses, DNS names, instance profile, security groups and subnet; a group's members; a role's trust policy and attached policies). The connector drops it, rightly, because it also holds user data, environment variables and tags. Prowler only creates entities from failed checks, so a role that passes every check, which may be the bridge between a user and an admin policy, never exists. The Wazuh connector reads agents, ports, configuration checks, vulnerabilities and alerts, but not the agent's network addresses, hardware, OS or logins.
- **References by name never meet.** A reference without a strong identifier always creates a new entity. A pod that runs `nginx:1.27`, a Nuclei scan of `shop.example.com` or an OpenCTI match on a URL can therefore never land on what other sources reported.
- **Private addresses collide.** `10.0.1.5` in two VPCs, or in a VPC and an office network, is today one entity, so two unrelated machines share an address node.

Every source Lykoi plans to read must fit the same model: Prowler, Wazuh, Trivy, Nuclei and OpenCTI now, and later Velociraptor, Zeek, Falco and BloodHound.

## Decision

### Entity kinds

| Kind | What it is | Strong identity | New |
| --- | --- | --- | --- |
| `host` | A machine: physical, virtual, a cloud instance, a Kubernetes node | `aws_instance_id`, `aws_arn`, `azure_resource_id`, `gcp_resource_name`, `wazuh_agent`, `k8s_node`, `ad_sid` | |
| `workload` | Compute that is not a machine: pod, deployment, ECS task or service, Lambda function, container | `aws_arn`, `k8s_uid`, `azure_resource_id`, `gcp_resource_name` | yes |
| `container_image` | A container image | `image_digest` | |
| `service` | Something that listens: a port on a host, a load balancer, a managed endpoint | `aws_arn`, `endpoint` (when its address is a global IP), `source_object` | |
| `web_app` | An HTTP application, by origin (`https://shop.example.com:443`) | `url_origin` | yes |
| `domain` | A DNS name | `fqdn` | yes |
| `ip` | An IP address | `ip` (global address), `scoped_ip` (private address in its network) | |
| `network` | A VPC, subnet, VNet or declared site network | `aws_arn`, `network_id` | yes |
| `data_store` | Where data lives: bucket, database, queue, file share | `aws_arn`, `azure_resource_id`, `gcp_resource_name` | yes |
| `user` | A person or a machine principal: IAM user, OS account, AD or Entra user, Kubernetes service account | `aws_arn`, `ad_sid`, `entra_object_id`, `k8s_uid`, `source_object` | |
| `group` | A set of principals: IAM, AD, Entra or Kubernetes group | `aws_arn`, `ad_sid`, `entra_object_id`, `source_object` | yes |
| `role` | A set of permissions a principal can take on: IAM role, Kubernetes Role or ClusterRole | `aws_arn`, `k8s_uid` | yes |
| `policy` | A permissions document attached to principals | `aws_arn` | yes |
| `file` | A file, by content | `sha256` | yes |
| `cloud_account` | An AWS account, Azure subscription, GCP project or Kubernetes cluster | `aws_account_id`, `k8s_cluster`, … | |
| `cloud_resource` | Any other cloud object: security group, key, certificate, alarm | `aws_arn`, `k8s_uid`, … | |

Each source maps its own types onto these kinds and keeps its type as an attribute (`type: AwsEc2Instance`). Vulnerabilities, misconfigurations and alerts stay findings (ADR 0004). Threat actors, malware and campaigns from OpenCTI are context of the findings that match them, never entities: Lykoi does not import a threat-intelligence graph.

### Relationships

Directed and typed. Each keeps `first_seen`, `last_seen` and the source that last reported it (ADR 0004).

| Kind | From → to | Meaning |
| --- | --- | --- |
| `belongs_to` | anything → `cloud_account` | lives in that account, subscription, project or cluster |
| `has_ip` | `host`, `workload`, `service` → `ip` | uses that address |
| `exposes` | `host`, `workload`, `service` → `service` | offers that listener (a host's port, a load balancer's listener) |
| `runs_on` | `workload`, `service` → `host` | is executed by that machine |
| `runs_image` | `host`, `workload` → `container_image` | runs a container of that image |
| `runs_as` | `host`, `workload`, `service` → `user`, `role` | acts with that identity (instance profile, function role, service account) |
| `resolves_to` | `domain` → `ip`, `service`, `domain` | DNS answer, alias or CNAME |
| `routes_to` | `service` → `host`, `workload`, `service` | forwards traffic to it (load balancer targets, Kubernetes Service) |
| `served_by` | `web_app` → `service` | the application answers on that listener |
| `in_network` | `host`, `workload`, `service`, `data_store`, `ip` → `network` | is placed in that VPC or subnet |
| `protected_by` | `host`, `workload`, `service`, `data_store` → `cloud_resource` | is filtered by that security group or firewall |
| `part_of` | `workload` → `workload`, `network` → `network`, `host` → `workload` | is a piece of a larger unit (pod of a deployment, subnet of a VPC, node of a node group) |
| `member_of` | `user`, `group` → `group` | is in that group |
| `has_role` | `user`, `group` → `role` | holds that role directly (a Kubernetes binding, an Entra role assignment) |
| `can_assume` | `user`, `role`, `cloud_account`, `service` → `role` | is allowed by the role's trust policy to take it on |
| `has_policy` | `user`, `group`, `role` → `policy` | has that policy attached |
| `logged_into` | `user` → `host`, `workload` | a session was seen |
| `connected_to` | `ip` → `ip`, `service` | traffic was seen |
| `has_file` | `host`, `workload`, `container_image` → `file` | the file is there |

The SDK validates every relationship against this table, so a connector cannot invent a pair. Adding a kind or a pair is a reviewed SDK change, like adding an identifier scheme.

### Identity depends on the kind

ADR 0004 gave each scheme one strength. Some names, though, are the thing itself on one kind and only a hint on another: `fqdn` is what a `domain` is, but only a name a `host` happens to have. Strength becomes a function of kind and scheme:

- `fqdn` is strong on `domain` and weak elsewhere.
- `url_origin` (scheme, lowercased host and port, nothing else) is strong on `web_app`.
- `endpoint` (`address:port/protocol`) is strong on `service` when the address is a global IP, and weak otherwise: private addresses and host names repeat across networks (`ip-10-0-1-5.ec2.internal` exists in every VPC that uses that range). A service seen by name reaches the rest of the graph through its `domain`.
- `ip` is strong on `ip` and weak elsewhere, as today.
- Every other scheme keeps its ADR 0004 strength on every kind.

New schemes: `scoped_ip`, `url_origin`, `endpoint` (replaces `service_endpoint`), `sha256`, `k8s_node` (cluster plus node name) and `network_id` (a declared site network).

### Private addresses live in a network

- A global address (Python's `ipaddress.is_global`, plus the documentation ranges of RFC 5737 and RFC 3849, which stand for the internet in examples and tests) is identified by `ip`, as today: one entity across the install.
- Any other address is identified by `scoped_ip`, `<scope>|<address>`, and keeps the scope as an attribute. Loopback and link-local addresses are dropped: they say nothing about the network.
- The scope is the network the source knows the address belongs to:
  - `aws:<subnet-id>` for an address read from an AWS instance or interface: every AWS resource reports its subnet, an instance does not report its VPC, and an address lives in exactly one subnet;
  - `k8s:<cluster>` for pod and node addresses;
  - otherwise, the source's own instance (`wazuh:<instance>`).
- A source may declare the network its machines are in (`network_scope`, for example `aws:subnet-0abc`). That joins its private addresses to the cloud's.
- Without a declaration, a Wazuh agent and an EC2 instance never share a private address node. They meet through the instance ID when the agent reports it, or through a merge suggestion on the hostname and the instance's private DNS name, which a person confirms.

### References by name: placeholders and adoption

A source often names something it cannot identify: a pod runs `nginx:1.27`, with no digest. The SDK declares a few **reference identifiers**, weak identifiers that may stand for an entity until a strong one arrives. For now there is one: `image_name` on `container_image`.

1. A reference with no strong identifier, but with a reference identifier that an existing entity of the same kind holds, resolves to that entity. When several hold it (a tag that moved), the most recently seen wins.
2. Otherwise it creates a **placeholder**: an entity with no strong identifier.
3. A reference with strong identifiers and no strong match **adopts** a placeholder of the same kind that holds one of its reference identifiers. The placeholder gets the strong identifiers instead of a duplicate being created.

An adoption is recorded in `entity_merges` with reason `adoption` and can be undone. Two entities that both hold strong identifiers are never merged by name: ADR 0004's rule stands, and hostnames, user names and e-mails stay suggestions.

### Everything seen is inventory

A source reports every entity and relationship it sees, not only those with findings. A role that passes every check is still the path from a user to an admin policy. Entities and relationships keep `last_seen`. One not seen for 7 days is stale (the graph draws it dashed), and it is never deleted by absence: a partial collection must not erase the graph.

### Sources extract identifiers, never data

Resource data from a source (Prowler's resource models, Kubernetes specs, a Wazuh agent's inventory) can hold secrets: user data, environment variables, tags, policy documents. A connector reads it while parsing and keeps only identifiers and the facts that name a relationship: ARNs, IDs, addresses, DNS names, ports, and the principals of a trust policy. Nothing else is stored, and each connector has a test that its stored records hold no resource data.

### How each source fits

| Source | Entities | Relationships |
| --- | --- | --- |
| Prowler, AWS | account, host (EC2), workload (Lambda, ECS), service (load balancers), domain, ip, network, data_store, user, group, role, policy, cloud_resource | `belongs_to`, `has_ip`, `in_network`, `part_of` (subnet of a VPC), `protected_by`, `resolves_to` (load balancer and instance names), `member_of`, `can_assume`, `has_policy`. Prowler's data names no instance profile's role, no function's role and no load balancer's targets. The managed runner adds `runs_as` for instances and functions with three read-only calls after the scan (2026-11-24); `routes_to` waits for a source that reads it |
| Prowler, Kubernetes | cluster, host (node), workload, container_image, user (service account), role, group | `belongs_to`, `runs_on`, `runs_image`, `runs_as`, `part_of`, `has_role`, `has_ip` |
| Wazuh | host, ip, service, user, file | `has_ip` (every interface), `exposes`, `logged_into`, `connected_to`, `has_file` |
| Trivy | container_image, host and workload (filesystem and Kubernetes modes) | `runs_image` |
| Nuclei | domain, ip, service, web_app | `resolves_to`, `served_by`, `exposes` |
| OpenCTI | none of its own: it enriches ip, domain, web_app and file entities with intelligence findings | none |
| Later: Zeek, Velociraptor, Falco, BloodHound | ip, domain, service, host, file, user, group | `connected_to`, `resolves_to`, `has_file`, `logged_into`, `member_of`, `has_role` |

BloodHound's privilege edges beyond these (`AdminTo`, `GenericAll`…) will come with its connector, through a change to this ADR.

### Storage and queries

Plain PostgreSQL tables, as ADR 0002 decided. The graph endpoint walks up to three hops and keeps the worst entities past its limit. Path rules in correlation read the same tables. Apache AGE or Neo4j stay the answer if attack-path queries outgrow that; that needs measurements, not a guess.

## Consequences

- Cloud, machines, web and identity can meet in one graph. A path such as `shop.example.com → load balancer → EC2 instance ← Wazuh agent`, or `instance → runs_as role → has_policy AdministratorAccess`, becomes something Lykoi can show and correlate on.
- The model grows from 7 kinds and 7 relationships to 16 and 19. The portal needs words and icons for each, and the inventory more tabs.
- A migration updates the kinds and relationships the database accepts, recalculates identifier strength by kind, and moves stored private addresses to `scoped_ip` in the scope of the source that reported them. `service_endpoint` identifiers become `endpoint`.
- Inventory grows: an AWS account adds an entity for every resource Prowler checks, not only those that fail. That is bounded by the account's size, and it is what the graph needs.
- Placeholders can be wrong in one way: a tag that moved after a pod started. The pod then points at the newest image of that tag until a source reports the digest. That is shown as a placeholder link, and it can be undone.
- Private addresses no longer join machines across networks by accident. They also stop joining them on purpose, unless the source declares its network or the instance ID is known.
- Connectors grow: each gains a mapping from its resource types to kinds and relationships, tested against recorded data with a golden file of the graph it produces.
