// SPDX-License-Identifier: AGPL-3.0-or-later
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api, unwrap, type Schemas } from "../../api/client";
import { formatNumber, plural } from "../../lib/format";
import { useToast } from "../../components/Feedback";
import type { StatusKind } from "../../components/Status";

export function useSources(enabled = true) {
  return useQuery({
    queryKey: ["sources", "list"],
    queryFn: async () =>
      unwrap(await api.GET("/v1/sources", { params: { query: { limit: 500 } } })),
    enabled,
    refetchInterval: (query) =>
      refreshWhileBusy(Boolean(query.state.data?.items.some((s) => s.progress))),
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

/** Collect now (Connect) or run the scanner now (Managed: one run per target). */
export function useCollectNow(sourceId: string, managed = false) {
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
      toast({ tone: "success", text: managed ? "Scan queued" : "Collection queued" });
    },
    onError: (error) =>
      toast({
        tone: "error",
        text: `Couldn't queue ${managed ? "a scan" : "a collection"}. ${error.message}`,
      }),
  });
}

/** How a source's state reads in words (components board: icon plus word). */
/** "1 of 2 done, about 4 min left": how far a source's scans got. */
export function progressWords(progress: Schemas["SourceProgress"]): string {
  const done = `${formatNumber(progress.done)} of ${formatNumber(progress.total)} done`;
  const left = progress.seconds_left;
  if (left === null || left === undefined) return done;
  if (left < 60) return `${done}, less than a minute left`;
  return `${done}, about ${plural(Math.round(left / 60), "min", "min")} left`;
}

/** While a source has work under way, refresh often enough to watch it move. */
export function refreshWhileBusy(busy: boolean): number {
  return busy ? 5_000 : 30_000;
}

export function sourceStatus(source: Schemas["SourceOut"]): {
  kind: StatusKind;
  detail?: string;
  word?: string;
} {
  if (!source.enabled) return { kind: "paused" };
  if (source.progress) return { kind: "running", detail: progressWords(source.progress) };
  if (source.status === "error")
    return { kind: "error", detail: source.status_detail ?? undefined };
  if (source.status === "ok") {
    if (source.mode === "connect") return { kind: "connected" };
    // Lykoi ran the scan itself: nothing was imported by anyone.
    return source.mode === "managed" ? { kind: "imported", word: "Scanned" } : { kind: "imported" };
  }
  if (source.mode === "managed") return { kind: "ready", detail: "No scan yet" };
  // Saved, and nothing has run yet: it is set up, it just has not read anything.
  return {
    kind: "not-set-up",
    word: "Saved",
    detail: source.mode === "import" ? "No file yet" : "Not collected yet",
  };
}

export const MODE_WORD: Record<Schemas["IngestMode"], string> = {
  connect: "Connect",
  import: "Import",
  managed: "Managed",
};

/** The runner of a connector, if Lykoi knows it (ADR 0006): connected, not running, no token. */
export function useRunner(connector: string, enabled = true) {
  const runners = useRunners(enabled);
  return { ...runners, runner: runners.data?.find((r) => r.connector === connector) };
}
