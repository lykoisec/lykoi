// SPDX-License-Identifier: AGPL-3.0-or-later
/** Connect a tool, or change how Lykoi reaches it: save, test, and collect the first time. */
import { useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { api, ApiError, unwrap, type Schemas } from "../../api/client";
import { Button } from "../../components/Button";
import { InlineAlert } from "../../components/Feedback";
import { TextField } from "../../components/Fields";
import { display, fieldsOf, parse, SchemaFields, splitFields, type FieldSpec } from "./schemaForm";
import styles from "./Sources.module.css";

export type Connector = Schemas["ConnectorOut"];
export type Source = Schemas["SourceOut"];
type Check = Schemas["ConnectionTest"];

const CHECK_TITLE: Record<Check["code"], (tool: string) => string> = {
  ok: (tool) => `Connected to ${tool}`,
  not_applicable: () => "Nothing to reach for an import source",
  unreachable: (tool) => `Lykoi couldn't reach ${tool}`,
  tls: () => "The TLS certificate couldn't be verified",
  auth: (tool) => `${tool} rejected the credentials`,
  permission: (tool) => `The ${tool} user can't read what Lykoi needs`,
  version_unsupported: (tool) => `This ${tool} version isn't supported`,
  invalid_response: (tool) => `That address doesn't answer like ${tool}`,
  error: () => "The connection test failed",
};

function initialValues(fields: FieldSpec[], source?: Source): Record<string, string | boolean> {
  const values: Record<string, string | boolean> = {};
  for (const field of fields) {
    const stored = source?.config[field.name];
    if (field.type === "boolean") {
      values[field.name] = typeof stored === "boolean" ? stored : field.default === true;
    } else if (field.type !== "secret") {
      values[field.name] = display(field, stored);
    }
  }
  return values;
}

export function ConnectForm({
  connector,
  source,
  submitLabel,
  onSaved,
  primary = true,
}: {
  connector: Connector;
  source?: Source;
  submitLabel: string;
  /** False when another action already holds the screen's one amber button (DESIGN.md). */
  primary?: boolean;
  onSaved?: (source: Source, check: Check) => void;
}) {
  const queries = useQueryClient();
  const configFields = fieldsOf(connector.config_schema);
  const secretFields = fieldsOf(connector.secrets_schema, true);
  const [name, setName] = useState(source?.name ?? connector.display_name);
  const [values, setValues] = useState(() => initialValues(configFields, source));
  const [secrets, setSecrets] = useState<Record<string, string | boolean>>({});
  const [saved, setSaved] = useState<Source | undefined>(source);
  const [check, setCheck] = useState<Check | null>(null);
  const [connected, setConnected] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [working, setWorking] = useState<"save" | "test" | null>(null);
  const tool = connector.display_name;

  const save = async (): Promise<Source> => {
    const config: Record<string, unknown> = {};
    for (const field of configFields) {
      const value = parse(field, values[field.name] ?? "");
      if (value !== undefined) config[field.name] = value;
    }
    const typed: Record<string, string> = {};
    for (const field of secretFields) {
      const value = secrets[field.name];
      if (typeof value === "string" && value) typed[field.name] = value;
    }
    const result = saved
      ? unwrap(
          await api.PATCH("/v1/sources/{source_id}", {
            params: { path: { source_id: saved.id } },
            body: { name, config, ...(Object.keys(typed).length ? { secrets: typed } : {}) },
          }),
        )
      : unwrap(
          await api.POST("/v1/sources", {
            body: {
              connector: connector.name,
              name,
              mode: "connect",
              config,
              secrets: typed,
            },
          }),
        );
    setSaved(result);
    setSecrets({}); // the page never keeps credentials once they are stored
    return result;
  };

  const run = async (collect: boolean) => {
    setWorking(collect ? "save" : "test");
    setProblem(null);
    setCheck(null);
    // Only the first good connection starts a collection; once connected, a click saves.
    const first = !connected;
    try {
      const stored = await save();
      const result = unwrap(
        await api.POST("/v1/sources/{source_id}/test", {
          params: { path: { source_id: stored.id } },
        }),
      );
      setCheck(result);
      if (result.ok && collect) setConnected(true); // a test alone connects nothing
      if (collect && result.ok && first) {
        unwrap(
          await api.POST("/v1/sources/{source_id}/runs", {
            params: { path: { source_id: stored.id } },
          }),
        );
      }
      void queries.invalidateQueries({ queryKey: ["sources"] });
      onSaved?.(stored, result);
    } catch (error) {
      setProblem(
        error instanceof ApiError
          ? (error.problem.detail ?? error.problem.title)
          : "Lykoi didn't answer. Check that the API is running.",
      );
    } finally {
      setWorking(null);
    }
  };

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    void run(true);
  };

  return (
    <form className={styles.form} onSubmit={submit}>
      {problem && <InlineAlert title="Lykoi couldn't save these settings">{problem}</InlineAlert>}
      {check && !check.ok && (
        <InlineAlert title={CHECK_TITLE[check.code](tool)}>
          {check.detail ?? "No detail was given."}
        </InlineAlert>
      )}
      {check?.ok && (
        <InlineAlert tone="info" title={CHECK_TITLE[check.code](tool)}>
          {check.detail ?? ""}
          {!source && " The first collection has started."}
        </InlineAlert>
      )}
      <TextField
        label="Name"
        value={name}
        onChange={setName}
        isRequired
        help="How this source appears in Lykoi."
      />
      <SchemaFields
        fields={configFields}
        values={values}
        onChange={(field, value) => setValues((current) => ({ ...current, [field]: value }))}
        beforeMore={
          <SchemaFields
            fields={splitFields(secretFields)[0]}
            values={secrets}
            secretsStored={saved?.secrets_stored ?? false}
            onChange={(field, value) => setSecrets((current) => ({ ...current, [field]: value }))}
          />
        }
        moreExtra={
          splitFields(secretFields)[1].length > 0 && (
            <SchemaFields
              fields={splitFields(secretFields)[1]}
              allInView
              values={secrets}
              secretsStored={saved?.secrets_stored ?? false}
              onChange={(field, value) => setSecrets((current) => ({ ...current, [field]: value }))}
            />
          )
        }
      />
      {secretFields.length > 0 && (
        <p className={styles.muted}>
          Lykoi only reads from {tool}: credentials that can only read are enough.
        </p>
      )}
      <div className={styles.formActions}>
        <Button
          type="submit"
          variant={primary ? "primary" : "strong"}
          isWorking={working === "save"}
          workingLabel="Saving and testing"
        >
          {connected && !source ? "Save changes" : submitLabel}
        </Button>
        <Button
          onPress={() => void run(false)}
          isWorking={working === "test"}
          workingLabel="Testing"
        >
          Test connection
        </Button>
      </div>
    </form>
  );
}
