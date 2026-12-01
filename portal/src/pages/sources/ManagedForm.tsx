// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Let Lykoi run a scanner (portal spec 4.2, Managed; ADR 0013): the runner's state, what to
 * scan, then the first scan. The runner is started on the server; the page never holds a
 * runner token.
 */
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link } from "react-router";

import { api, unwrap, type Schemas } from "../../api/client";
import { Button } from "../../components/Button";
import { InlineAlert } from "../../components/Feedback";
import { TextField } from "../../components/Fields";
import { Status } from "../../components/Status";
import { TechnicalValue } from "../../components/TechnicalValue";
import { Time } from "../../components/Time";
import { useRunner } from "./data";
import { display, fieldsOf, parse, SchemaFields } from "./schemaForm";
import styles from "./Sources.module.css";

type Connector = Schemas["ConnectorOut"];
type Source = Schemas["SourceOut"];

export function RunnerState({ connector }: { connector: Connector }) {
  const { runner, refetch, isFetching } = useRunner(connector.name);
  if (runner?.state === "connected" && runner.problem) {
    // It answers, but its own check says a scan would fail: missing credentials, say.
    return (
      <InlineAlert
        title={`The ${connector.display_name} runner can't scan yet`}
        action={
          <Button onPress={() => void refetch()} isDisabled={isFetching}>
            Check again
          </Button>
        }
      >
        {runner.problem} Scans fail until it is fixed; the runner checks again every 15 minutes.
      </InlineAlert>
    );
  }
  if (runner?.state === "connected") {
    return (
      <p className={styles.runner}>
        <Status kind="connected" word={`${connector.display_name} runner connected`} />
        {runner.last_seen_at && (
          <span className={styles.muted}>
            Last heard <Time value={runner.last_seen_at} lower />
          </span>
        )}
      </p>
    );
  }
  const command = `docker compose --profile runners up -d runner-${connector.name}`;
  return (
    <InlineAlert
      tone="info"
      title={`The ${connector.display_name} runner isn't running`}
      action={
        <Button onPress={() => void refetch()} isDisabled={isFetching}>
          Check again
        </Button>
      }
    >
      Start it on the Lykoi server. Scans wait in the queue until it runs.
      <TechnicalValue value={command} max={200} />
    </InlineAlert>
  );
}

export function ManagedForm({
  connector,
  source,
  submitLabel,
  primary = true,
}: {
  connector: Connector;
  source?: Source;
  submitLabel: string;
  primary?: boolean;
}) {
  const queries = useQueryClient();
  // What to scan is the point of a managed source: every field shows, and each is
  // required unless the connector says empty is an answer (Prowler's regions: all).
  const fields = fieldsOf(connector.config_schema).map((field) => ({
    ...field,
    required: field.required || !field.nullable,
  }));
  const [name, setName] = useState(source?.name ?? connector.display_name);
  const [values, setValues] = useState<Record<string, string | boolean>>(() =>
    Object.fromEntries(fields.map((f) => [f.name, display(f, source?.config[f.name])])),
  );
  const [saved, setSaved] = useState<Source | undefined>(source);
  const [problem, setProblem] = useState<string | null>(null);

  const save = useMutation({
    mutationFn: async () => {
      const config: Record<string, unknown> = {};
      for (const field of fields) {
        const value = parse(field, values[field.name] ?? "");
        if (value !== undefined) config[field.name] = value;
      }
      return saved
        ? unwrap(
            await api.PATCH("/v1/sources/{source_id}", {
              params: { path: { source_id: saved.id } },
              body: { name, config },
            }),
          )
        : unwrap(
            await api.POST("/v1/sources", {
              body: {
                connector: connector.name,
                name,
                mode: "managed",
                config,
              },
            }),
          );
    },
    onSuccess: (result) => {
      setSaved(result);
      setProblem(null);
      void queries.invalidateQueries({ queryKey: ["sources"] });
    },
    onError: (error) => setProblem(error.message),
  });
  const run = useMutation({
    mutationFn: async (id: string) =>
      unwrap(
        await api.POST("/v1/sources/{source_id}/runs", { params: { path: { source_id: id } } }),
      ),
    onSuccess: () => void queries.invalidateQueries({ queryKey: ["sources"] }),
    onError: (error) => setProblem(error.message),
  });

  const submit = (event: FormEvent) => {
    event.preventDefault();
    save.mutate();
  };
  const justCreated = saved && !source;

  return (
    <form className={styles.form} onSubmit={submit}>
      <RunnerState connector={connector} />
      <TextField
        label="Name"
        value={name}
        onChange={setName}
        help="How this source appears in Lykoi."
      />
      <SchemaFields
        allInView
        fields={fields}
        values={values}
        onChange={(field, value) => setValues((all) => ({ ...all, [field]: value }))}
      />
      {problem && (
        <InlineAlert tone="danger" title="That didn't work">
          {problem}
        </InlineAlert>
      )}
      {justCreated ? (
        <div className={styles.formActions}>
          {run.isSuccess ? (
            <p className={styles.muted}>
              First scan queued. Follow it on <Link to={`/sources/${saved.id}`}>{saved.name}</Link>.
            </p>
          ) : (
            <Button
              variant={primary ? "primary" : "secondary"}
              onPress={() => run.mutate(saved.id)}
              isWorking={run.isPending}
              workingLabel="Queuing"
            >
              Run first scan now
            </Button>
          )}
        </div>
      ) : (
        <div className={styles.formActions}>
          <Button
            type="submit"
            variant={primary ? "primary" : "secondary"}
            isWorking={save.isPending}
            workingLabel="Saving"
          >
            {submitLabel}
          </Button>
          {saved && save.isSuccess && <span className={styles.muted}>Saved.</span>}
        </div>
      )}
    </form>
  );
}
