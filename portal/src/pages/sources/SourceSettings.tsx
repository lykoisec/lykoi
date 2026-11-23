// SPDX-License-Identifier: AGPL-3.0-or-later
/** Source settings (portal spec 4.13): connection, collection, and deleting the source. */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";

import { api, unwrap } from "../../api/client";
import { hasScope, useMe } from "../../app/session";
import { LoadError, Loading, NoPermission } from "../../components/BlockState";
import { Button } from "../../components/Button";
import { ConfirmDialog, useToast } from "../../components/Feedback";
import { Checkbox, TextField } from "../../components/Fields";
import { ConnectForm } from "./ConnectForm";
import { ManagedForm } from "./ManagedForm";
import { useConnectors } from "./data";
import styles from "./Sources.module.css";

export function SourceSettings() {
  const id = useParams().sourceId ?? "";
  const me = useMe().data;
  const queries = useQueryClient();
  const toast = useToast();
  const navigate = useNavigate();
  const connectors = useConnectors();
  const source = useQuery({
    queryKey: ["sources", id],
    queryFn: async () =>
      unwrap(await api.GET("/v1/sources/{source_id}", { params: { path: { source_id: id } } })),
  });
  const [confirming, setConfirming] = useState(false);
  const [schedule, setSchedule] = useState<string | null>(null);

  const update = useMutation({
    mutationFn: async (body: { enabled?: boolean; schedule_minutes?: number }) =>
      unwrap(
        await api.PATCH("/v1/sources/{source_id}", { params: { path: { source_id: id } }, body }),
      ),
    onSuccess: () => {
      void queries.invalidateQueries({ queryKey: ["sources"] });
      toast({ tone: "success", text: "Collection settings saved" });
    },
    onError: (error) => toast({ tone: "error", text: `Couldn't save. ${error.message}` }),
  });
  const remove = useMutation({
    mutationFn: async () =>
      unwrap(await api.DELETE("/v1/sources/{source_id}", { params: { path: { source_id: id } } })),
    onSuccess: () => {
      void queries.invalidateQueries({ queryKey: ["sources"] });
      toast({ tone: "success", text: "Source deleted" });
      void navigate("/sources");
    },
    onError: (error) =>
      toast({ tone: "error", text: `Couldn't delete the source. ${error.message}` }),
  });

  if (!hasScope(me, "sources:write")) {
    return (
      <div className={styles.page}>
        <NoPermission what="source settings" scope="sources:write" />
      </div>
    );
  }
  if (source.isPending || connectors.isPending) {
    return (
      <div className={styles.page}>
        <Loading label="Loading the settings" rows={5} />
      </div>
    );
  }
  if (source.isError) {
    return (
      <div className={styles.page}>
        <LoadError what="the source" error={source.error} onRetry={() => void source.refetch()} />
      </div>
    );
  }
  const data = source.data;
  const connector = connectors.data?.find((c) => c.name === data.connector);
  const tool = connector?.display_name ?? data.connector;
  const minutes = schedule ?? String(data.schedule_minutes);

  return (
    <div className={`${styles.page} ${styles.narrow}`}>
      <Link to={`/sources/${id}`} className={styles.back}>
        Back to {data.name}
      </Link>
      <h1>{data.name} settings</h1>

      {data.mode !== "import" && (
        <section aria-labelledby="connection" className={styles.card}>
          <h2 id="connection">{data.mode === "managed" ? "What to scan" : "Connection"}</h2>
          {!connector ? (
            <p className={styles.muted}>
              The {data.connector} connector is not installed in this Lykoi.
            </p>
          ) : data.mode === "managed" ? (
            <ManagedForm connector={connector} source={data} submitLabel="Save changes" />
          ) : (
            <ConnectForm connector={connector} source={data} submitLabel="Save changes" />
          )}
        </section>
      )}

      {data.mode !== "import" && (
        <section aria-labelledby="collection" className={styles.card}>
          <h2 id="collection">{data.mode === "managed" ? "Schedule" : "Collection"}</h2>
          <Checkbox isSelected={data.enabled} onChange={(enabled) => update.mutate({ enabled })}>
            {data.mode === "managed" ? `Scan with ${tool}` : `Collect from ${tool}`}
          </Checkbox>
          <p className={styles.muted}>Turn off to pause without losing the configuration.</p>
          <form
            className={styles.inline}
            onSubmit={(event) => {
              event.preventDefault();
              update.mutate({ schedule_minutes: Number(minutes) });
            }}
          >
            <TextField
              label={data.mode === "managed" ? "Scan every (minutes)" : "Collect every (minutes)"}
              type="number"
              value={minutes}
              onChange={setSchedule}
              help="Between 5 and 1,440 minutes."
            />
            <Button type="submit" isWorking={update.isPending} workingLabel="Saving">
              Save schedule
            </Button>
          </form>
        </section>
      )}

      <section aria-labelledby="delete" className={styles.card}>
        <h2 id="delete">Delete this source</h2>
        <p className={styles.muted}>
          Lykoi stops reading {tool}. Findings and entities it already brought stay until retention
          removes them. Nothing changes in {tool} itself.
        </p>
        <Button variant="danger" onPress={() => setConfirming(true)}>
          Delete source
        </Button>
      </section>

      <ConfirmDialog
        isOpen={confirming}
        onOpenChange={setConfirming}
        title={`Delete ${data.name}?`}
        keepLabel="Keep source"
        confirmLabel="Delete source"
        workingLabel="Deleting"
        isWorking={remove.isPending}
        onConfirm={() => remove.mutate()}
      >
        Lykoi stops reading {tool} at once. What it already brought stays until retention. This
        cannot be undone.
      </ConfirmDialog>
    </div>
  );
}
