// SPDX-License-Identifier: AGPL-3.0-or-later
import { useQuery } from "@tanstack/react-query";

import { api, unwrap, type Schemas } from "../../api/client";

export type FindingEntity = Schemas["FindingEntityOut"];

export function useProblem(key: string) {
  return useQuery({
    queryKey: ["finding-group", key],
    queryFn: async () =>
      unwrap(await api.GET("/v1/findings/groups/{key}", { params: { path: { key } } })),
  });
}

/** The entities a problem affects, from its findings (affected role only), first seen first. */
export function useAffected(key: string) {
  return useQuery({
    queryKey: ["finding-group", key, "affected"],
    queryFn: async () => {
      const page = unwrap(
        await api.GET("/v1/findings", { params: { query: { problem_key: key, limit: 500 } } }),
      );
      const seen = new Map<string, FindingEntity & { first: string }>();
      for (const finding of [...page.items].reverse()) {
        for (const entity of finding.entities) {
          if (entity.role === "affected" && !seen.has(entity.id)) {
            seen.set(entity.id, { ...entity, first: finding.time });
          }
        }
      }
      return { entities: [...seen.values()], complete: page.next_cursor === null };
    },
  });
}
