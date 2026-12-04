---
title: Inventory
description: Every host, address, user and resource your sources see, and what each entity page shows.
sidebar:
  order: 4
---

**Inventory** is everything your sources see, resolved into one list: when Wazuh and Prowler
both name the same server, it is one entity ([Inventory and graph](/concepts/graph/)). The
riskiest come first.

![The inventory in the demo: tabs by kind, a search box, and entities with their risk, worst finding, open findings and sources](../../../assets/portal/inventory.png)

Use the tabs to see one kind, and search by name, address, agent ID, ARN or any other
identifier.

## An entity

![The page of web-prod-03: its risk by domain, identifiers, a merge suggestion and its worst findings](../../../assets/portal/entity.png)

- **Risk:** the score and what each domain adds ([Risk that explains itself](/concepts/risk/)).
- **Identifiers:** every name the sources give it. **Strong** ones, such as an instance ID or
  an agent ID, merge entities on their own. **Weak** ones, such as a host name, only suggest it.
- **Findings:** its worst open findings. The rest are on each problem's page.
- **Relationships:** the graph around it, as a picture or a list, one to three hops away.
  Select a node to see it, and open it in full screen. `Esc` leaves.

## Merge two entities

When a weak identifier says two entities may be the same, the page shows **Needs a decision**:

- **Compare** opens the other entity, to check it first.
- **Merge into this host** joins them. A merge can be undone.
- **Not the same** stops the suggestion.

**Merge with…** joins two entities that no identifier links. Merging needs `incidents:write`.
