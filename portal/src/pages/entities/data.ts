// SPDX-License-Identifier: AGPL-3.0-or-later
import { useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";

import { api, unwrap } from "../../api/client";
import { useToast } from "../../components/Feedback";
import { merge, type Merged } from "../../lib/graphLayout";

export function useEntity(id: string) {
  return useQuery({
    queryKey: ["entity", id],
    queryFn: async () =>
      unwrap(await api.GET("/v1/entities/{entity_id}", { params: { path: { entity_id: id } } })),
  });
}

async function graphOf(id: string, depth: number) {
  return unwrap(
    await api.GET("/v1/entities/{entity_id}/graph", {
      params: { path: { entity_id: id }, query: { depth } },
    }),
  );
}

/** The root's graph to ``depth`` hops, plus one hop around every expanded node. */
export function useEntityGraph(root: string, depth: number, expanded: string[]) {
  return useQueries({
    queries: [
      {
        queryKey: ["entity", root, "graph", depth],
        queryFn: () => graphOf(root, depth),
        // Changing the hops keeps the graph on screen until the new one arrives,
        // instead of a skeleton in its place. Another entity's graph is never kept.
        placeholderData: <T>(previous: T | undefined, query?: { queryKey: readonly unknown[] }) =>
          query?.queryKey[1] === root ? previous : undefined,
      },
      ...expanded.map((id) => ({
        queryKey: ["entity", id, "graph", 1],
        queryFn: () => graphOf(id, 1),
      })),
    ],
    combine: (results) => {
      const [first, ...more] = results;
      const answers = results.flatMap((r) => (r.data ? [r.data] : []));
      return {
        graph: first?.data ? merge(root, answers) : undefined,
        isPending: first?.isPending ?? true,
        error: first?.error ?? null,
        refetch: () => void first?.refetch(),
        expanding: more.some((r) => r.isFetching),
        expandError: more.find((r) => r.error)?.error ?? null,
      } satisfies {
        graph: Merged | undefined;
        isPending: boolean;
        error: Error | null;
        refetch: () => void;
        expanding: boolean;
        expandError: Error | null;
      };
    },
  });
}

export function useEntityFindings(id: string, enabled: boolean) {
  return useQuery({
    queryKey: ["entity", id, "findings"],
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/entities/{entity_id}/findings", {
          params: {
            path: { entity_id: id },
            query: { open: true, sort: "worst", limit: 5, count: true },
          },
        }),
      ),
    enabled,
  });
}

export function useMerges(id: string) {
  return useQuery({
    queryKey: ["entity", id, "merges"],
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/entities/{entity_id}/merges", { params: { path: { entity_id: id } } }),
      ),
  });
}

export function useSuggestions(id: string) {
  return useQuery({
    queryKey: ["entity", id, "suggestions"],
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/entities/{entity_id}/merge-suggestions", {
          params: { path: { entity_id: id } },
        }),
      ),
  });
}

function useEntityChange() {
  const queries = useQueryClient();
  const toast = useToast();
  return {
    done: (text: string) => {
      void queries.invalidateQueries({ queryKey: ["entity"] });
      void queries.invalidateQueries({ queryKey: ["entities"] });
      void queries.invalidateQueries({ queryKey: ["entity-facets"] });
      toast({ tone: "success", text });
    },
    failed: (text: string, error: Error) =>
      toast({ tone: "error", text: `${text} ${error.message}` }),
  };
}

export function useMerge(survivor: string) {
  const change = useEntityChange();
  return useMutation({
    mutationFn: async (other: string) =>
      unwrap(
        await api.POST("/v1/entities/{entity_id}/merges", {
          params: { path: { entity_id: survivor } },
          body: { other_id: other },
        }),
      ),
    onSuccess: () => change.done("Entities merged"),
    onError: (error) => change.failed("Couldn't merge the entities.", error),
  });
}

export function useUndoMerge() {
  const change = useEntityChange();
  return useMutation({
    mutationFn: async (mergeId: string) =>
      unwrap(
        await api.POST("/v1/entity-merges/{merge_id}/undo", {
          params: { path: { merge_id: mergeId } },
        }),
      ),
    onSuccess: () => change.done("Merge undone"),
    onError: (error) => change.failed("Couldn't undo the merge.", error),
  });
}

export function useDismiss(id: string) {
  const change = useEntityChange();
  return useMutation({
    mutationFn: async (other: string) =>
      unwrap(
        await api.POST("/v1/entities/{entity_id}/merge-suggestions/{other_id}/dismiss", {
          params: { path: { entity_id: id, other_id: other } },
        }),
      ),
    onSuccess: () => change.done("Suggestion dismissed"),
    onError: (error) => change.failed("Couldn't dismiss the suggestion.", error),
  });
}
