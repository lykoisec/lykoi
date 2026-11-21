// SPDX-License-Identifier: AGPL-3.0-or-later
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api, unwrap, type Schemas } from "../../api/client";
import { useToast } from "../../components/Feedback";

export type Incident = Schemas["IncidentOut"];
export type IncidentDetail = Schemas["IncidentDetail"];
export type IncidentStatus = Incident["status"];

export const STATUS_WORD: Record<IncidentStatus, string> = {
  open: "Open",
  acknowledged: "Acknowledged",
  resolved: "Resolved",
};

export function useIncident(id: string | null) {
  return useQuery({
    queryKey: ["incident", id],
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/incidents/{incident_id}", {
          params: { path: { incident_id: id ?? "" } },
        }),
      ),
    enabled: id !== null,
  });
}

/** Acknowledge or resolve, with a toast that offers to undo (portal spec 4.4). */
export function useSetStatus() {
  const queries = useQueryClient();
  const toast = useToast();
  const mutation = useMutation({
    mutationFn: async ({
      id,
      status,
    }: {
      id: string;
      status: IncidentStatus;
      previous?: IncidentStatus;
    }) =>
      unwrap(
        await api.PATCH("/v1/incidents/{incident_id}", {
          params: { path: { incident_id: id } },
          body: { status },
        }),
      ),
    onSuccess: (_, { id, status, previous }) => {
      void queries.invalidateQueries({ queryKey: ["incidents"] });
      void queries.invalidateQueries({ queryKey: ["incident"] });
      void queries.invalidateQueries({ queryKey: ["posture"] });
      void queries.invalidateQueries({ queryKey: ["entity"] });
      const word =
        status === "resolved"
          ? "resolved"
          : status === "acknowledged"
            ? "acknowledged"
            : "reopened";
      toast({
        tone: "success",
        text: `Incident ${word}`,
        action: previous
          ? { label: "Undo", onAction: () => mutation.mutate({ id, status: previous }) }
          : undefined,
      });
    },
    onError: (error) =>
      toast({ tone: "error", text: `Couldn't change the incident. ${error.message}` }),
  });
  return mutation;
}
