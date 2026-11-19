# 1. Record architecture decisions

Date: 2026-11-19

## Status

Accepted

## Context

Lykoi is built by one maintainer for now, with external contributors expected later. Decisions about the architecture, the stack and the repository layout need to survive beyond the conversation where they were made. New contributors, and coding agents working in the repository, need to know what was decided and why, so they do not undo it by accident or argue it again without new information.

## Decision

We record architecture decisions as Architecture Decision Records (ADRs), in the format described by Michael Nygard in [Documenting Architecture Decisions](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions).

- ADRs live in `docs/adr/`, named `NNNN-short-title.md` with a four-digit, sequential number.
- Each ADR has a title, a date, a status (Proposed, Accepted, Deprecated, or Superseded by ADR N), and the sections Context, Decision and Consequences.
- An accepted ADR is not rewritten. To change a decision, write a new ADR that supersedes it, and update the old one's status.
- A decision gets an ADR when it is hard to reverse or affects more than one component: the stack, storage, public interfaces, the repository layout, security boundaries, licensing.
- ADRs are written in English, like the rest of the repository.

## Consequences

- The reasons behind the architecture are kept in the repository, next to the code, and reviewed in pull requests.
- Changing the layout described in `CLAUDE.md` requires an ADR.
- Writing an ADR takes some time. The rule above keeps that cost for decisions that deserve it.
