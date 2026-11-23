// SPDX-License-Identifier: AGPL-3.0-or-later
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api, unwrap } from "../../api/client";
import { useToast } from "../../components/Feedback";

export function useEntity(id: string) {
  return useQuery({
    queryKey: ["entity", id],
    queryFn: async () =>
      unwrap(await api.GET("/v1/entities/{entity_id}", { params: { path: { entity_id: id } } })),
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
