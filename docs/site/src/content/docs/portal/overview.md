---
title: Sign in and the overview
description: How to sign in to the portal, and what the overview shows first.
sidebar:
  order: 1
---

The portal is served by the API, at the address you installed Lykoi on: `http://127.0.0.1:8000`
by default. It is a client of the API like any other, so it shows only what your token's
scopes allow. A menu entry you cannot use is not shown.

## Sign in

Paste a user token and choose **Sign in**. The portal exchanges it for a session and forgets
it ([Authentication](/api/authentication/#portal-sessions)). The first token is made on the
server: see [Connect your Wazuh](/start/first-install/#3-create-the-first-token), or use the
one the [demo](/start/demo/) prints.

## The overview

![The overview of the demo: open incidents, critical findings, assets above 70 risk, sources working, the incidents to deal with first, findings by domain and the riskiest assets](../../../assets/portal/overview.png)

It answers what to deal with first:

- **The counts on top:** open incidents and how many are critical, critical findings, assets
  with a risk above 70, and how many sources work. A source in error is named here, and in the
  bar at the top of every page.
- **Deal with these first:** the most urgent open incidents.
- **Open findings by domain:** each domain's risk and open findings. A domain no source covers
  says so, instead of showing 0.
- **Riskiest assets:** the entities with the highest risk, and how many open findings each has.
- **Sources:** what each source did last.

## Everywhere

- **Search** at the top finds hosts, addresses, users, images and any identifier. Press `/`
  to go to it.
- Times read as "2 h ago". Hover or focus one to see the exact time, in UTC.
- Long values are cut in the middle, so the start and the end stay readable. Hover one to see
  it whole, and copy it with the button next to it.
- Text from your tools, such as alert messages and host names, is shown as text and never run
  ([Untrusted text](/api/conventions/#untrusted-text)).
