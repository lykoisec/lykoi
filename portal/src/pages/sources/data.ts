// SPDX-License-Identifier: AGPL-3.0-or-later
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api, unwrap, type Schemas } from "../../api/client";
import { useToast } from "../../components/Feedback";
import type { StatusKind } from "../../components/Status";

export function useSources(enabled = true) {
  return useQuery({
    queryKey: ["sources", "list"],
    queryFn: async () =>
      unwrap(await api.GET("/v1/sources", { params: { query: { limit: 500 } } })),
    enabled,
    refetchInterval: 30_000,
  });
}

export function useConnectors() {
  return useQuery({
    queryKey: ["connectors"],
    queryFn: async () => unwrap(await api.GET("/v1/connectors")),
    staleTime: 10 * 60_000,
  });
}

export function useRunners(enabled = true) {
  return useQuery({
    queryKey: ["runners"],
    queryFn: async () => unwrap(await api.GET("/v1/runners")),
    enabled,
    refetchInterval: 30_000,
  });
}

/** Open (new) findings reported by one source. */
export function useOpenFindings(sourceId: string, enabled = true) {
  return useQuery({
    queryKey: ["sources", sourceId, "open-findings"],
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/findings", {
          params: { query: { source_id: sourceId, status: "new", limit: 1, count: true } },
        }),
      ).total ?? 0,
    enabled,
  });
}

export function useCollectNow(sourceId: string) {
  const queries = useQueryClient();
  const toast = useToast();
  return useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST("/v1/sources/{source_id}/runs", {
          params: { path: { source_id: sourceId } },
        }),
      ),
    onSuccess: () => {
      void queries.invalidateQueries({ queryKey: ["sources"] });
      toast({ tone: "success", text: "Collection queued" });
    },
    onError: (error) =>
      toast({ tone: "error", text: `Couldn't queue a collection. ${error.message}` }),
  });
}

/** How a source's state reads in words (components board: icon plus word). */
export function sourceStatus(source: Schemas["SourceOut"]): { kind: StatusKind; detail?: string } {
  if (!source.enabled) return { kind: "paused" };
  if (source.status === "error")
    return { kind: "error", detail: source.status_detail ?? undefined };
  if (source.status === "ok") return { kind: source.mode === "import" ? "imported" : "connected" };
  return { kind: "not-set-up", detail: "Not checked yet" };
}

export const MODE_WORD: Record<Schemas["IngestMode"], string> = {
  connect: "Connect",
  import: "Import",
  managed: "Managed",
};
