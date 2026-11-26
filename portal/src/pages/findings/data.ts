// SPDX-License-Identifier: AGPL-3.0-or-later
import { useQuery } from "@tanstack/react-query";

import { api, unwrap, type Schemas } from "../../api/client";
import { kindCounts } from "../../components/EntityKind";

export type FindingEntity = Schemas["FindingEntityOut"];

export function useProblem(key: string) {
  return useQuery({
    queryKey: ["finding-group", key],
    queryFn: async () =>
      unwrap(await api.GET("/v1/findings/groups/{key}", { params: { path: { key } } })),
  });
}

export type AffectedStatus = "open" | "resolved" | "suppressed";
export type Affected = FindingEntity & { first: string; status: AffectedStatus };

const RANK: Record<AffectedStatus, number> = { open: 0, resolved: 1, suppressed: 2 };

/** Where a problem stands on one entity, from its findings there: open while any is
 * open, resolved once the tools stop seeing it, suppressed if a person said so. */
function standing(statuses: Set<string>): AffectedStatus {
  if (statuses.has("new") || statuses.has("in_progress")) return "open";
  if (statuses.has("resolved")) return "resolved";
  return "suppressed";
}

/** The entities a problem affects, from its findings (affected role only): open ones
 * first, then first seen first. */
export function affectedEntities(findings: Schemas["FindingOut"][]): Affected[] {
  const seen = new Map<string, { entity: FindingEntity; first: string; statuses: Set<string> }>();
  for (const finding of [...findings].reverse()) {
    for (const entity of finding.entities) {
      if (entity.role !== "affected") continue;
      const entry = seen.get(entity.id) ?? { entity, first: finding.time, statuses: new Set() };
      entry.statuses.add(finding.status);
      seen.set(entity.id, entry);
    }
  }
  return [...seen.values()]
    .map(({ entity, first, statuses }) => ({ ...entity, first, status: standing(statuses) }))
    .sort((a, b) => RANK[a.status] - RANK[b.status]);
}

export function useAffected(key: string) {
  return useQuery({
    queryKey: ["finding-group", key, "affected"],
    queryFn: async () => {
      const page = unwrap(
        await api.GET("/v1/findings", { params: { query: { problem_key: key, limit: 500 } } }),
      );
      return { entities: affectedEntities(page.items), complete: page.next_cursor === null };
    },
  });
}

export const STANDING_WORD: Record<AffectedStatus, string> = {
  open: "Open",
  resolved: "Resolved",
  suppressed: "Suppressed",
};

/** "Open on 1 image; resolved on 1 host". */
export function standingSummary(entities: Affected[]): string {
  const parts: string[] = [];
  for (const status of ["open", "resolved", "suppressed"] as const) {
    const counts: Partial<Record<Affected["kind"], number>> = {};
    for (const entity of entities.filter((e) => e.status === status)) {
      counts[entity.kind] = (counts[entity.kind] ?? 0) + 1;
    }
    if (Object.keys(counts).length > 0) parts.push(`${status} on ${kindCounts(counts)}`);
  }
  const text = parts.join("; ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}
