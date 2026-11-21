// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Upload a results file (portal spec 4.2, Import): a drop area and "Choose file", the
 * command that writes the file, then one row per file from Importing to Imported.
 * Without a source yet, the first upload creates one (ADR 0011).
 */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Upload } from "lucide-react";
import { useEffect, useState } from "react";
import { DropZone, FileTrigger } from "react-aria-components";

import { api, unwrap, type Schemas } from "../../api/client";
import { Button } from "../../components/Button";
import { InlineAlert } from "../../components/Feedback";
import { Status } from "../../components/Status";
import { TechnicalValue } from "../../components/TechnicalValue";
import { formatBytes, plural } from "../../lib/format";
import styles from "./UploadResults.module.css";

type Connector = Schemas["ConnectorOut"];
type Imported = Schemas["ImportOut"];

function ImportRow({ id, onDone }: { id: string; onDone: (imported: Imported) => void }) {
  const imported = useQuery({
    queryKey: ["imports", id],
    queryFn: async () =>
      unwrap(await api.GET("/v1/imports/{import_id}", { params: { path: { import_id: id } } })),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status === "done" || status === "failed" ? false : 1500;
    },
    // Keep following a long import while the person looks at another tab.
    refetchIntervalInBackground: true,
  });
  const data = imported.data;
  const finished = data?.status === "done" || data?.status === "failed";
  useEffect(() => {
    if (data && finished) onDone(data);
  }, [data, finished, onDone]);
  if (!data) return null;
  return (
    <li className={styles.file}>
      <span className={styles.name}>{data.filename}</span>
      <span className={`${styles.muted} tabular`}>{formatBytes(data.size_bytes)}</span>
      <TechnicalValue value={`sha256:${data.sha256}`} max={24} />
      {data.status === "done" && (
        <Status kind="imported" word={`Imported, ${plural(data.records ?? 0, "record")}`} />
      )}
      {data.status === "failed" && <Status kind="error" word="Not imported" />}
      {!finished && <Status kind="importing" />}
      {data.status === "failed" && data.error && <p className={styles.error}>{data.error}</p>}
    </li>
  );
}

export function UploadResults({
  connector,
  sourceId,
  primary = true,
}: {
  connector: Connector;
  sourceId?: string;
  primary?: boolean;
}) {
  const queries = useQueryClient();
  const [target, setTarget] = useState(sourceId);
  const [imports, setImports] = useState<string[]>([]);
  const [problem, setProblem] = useState<string | null>(null);
  const max = connector.max_upload_bytes ?? null;

  const upload = useMutation({
    mutationFn: async (file: File) => {
      let id = target;
      if (!id) {
        const created = unwrap(
          await api.POST("/v1/sources", {
            body: {
              connector: connector.name,
              name: connector.display_name,
              mode: "import",
              config: {},
              schedule_minutes: 15,
            },
          }),
        );
        id = created.id;
        setTarget(id);
      }
      const form = new FormData();
      form.append("file", file);
      return unwrap(
        await api.POST("/v1/sources/{source_id}/imports", {
          params: { path: { source_id: id } },
          // openapi-fetch would send JSON; the endpoint takes multipart form data.
          body: form as never,
          bodySerializer: (body: unknown) => body as FormData,
        }),
      );
    },
    onSuccess: (imported) => {
      setImports((list) => [imported.id, ...list]);
      void queries.invalidateQueries({ queryKey: ["sources"] });
    },
    onError: (error) => setProblem(`Couldn't upload the file. ${error.message}`),
  });

  function choose(file: File | undefined) {
    if (!file) return;
    setProblem(null);
    if (max !== null && file.size > max) {
      setProblem(
        `${file.name} is ${formatBytes(file.size)}; Lykoi accepts up to ${formatBytes(max)}. Compress it with gzip, or raise LYKOI_IMPORT_MAX_BYTES on the server.`,
      );
      return;
    }
    upload.mutate(file);
  }

  return (
    <div className={styles.upload}>
      {connector.import_command && (
        <div className={styles.command}>
          <span className={styles.muted}>
            Run {connector.display_name}, then upload the file it writes:
          </span>
          <TechnicalValue value={connector.import_command} max={200} />
        </div>
      )}
      <DropZone
        className={styles.drop}
        aria-label={`Drop a ${connector.display_name} results file`}
        onDrop={(event) => {
          const item = event.items.find((i) => i.kind === "file");
          if (item && item.kind === "file") void item.getFile().then(choose);
        }}
      >
        <Upload aria-hidden size={20} strokeWidth={1.5} />
        <span>
          Drop the file here{max !== null && `, up to ${formatBytes(max)}`}. Gzip is fine.
        </span>
        <FileTrigger onSelect={(files) => choose(files ? Array.from(files)[0] : undefined)}>
          <Button
            variant={primary ? "primary" : "secondary"}
            isWorking={upload.isPending}
            workingLabel="Uploading"
          >
            Choose file
          </Button>
        </FileTrigger>
      </DropZone>
      {problem && (
        <InlineAlert title="The file was not uploaded" tone="danger">
          {problem}
        </InlineAlert>
      )}
      {imports.length > 0 && (
        <ul className={styles.files} aria-label="Uploaded files">
          {imports.map((id) => (
            <ImportRow
              key={id}
              id={id}
              onDone={() => {
                void queries.invalidateQueries({ queryKey: ["sources"] });
                void queries.invalidateQueries({ queryKey: ["findings"] });
                void queries.invalidateQueries({ queryKey: ["entities"] });
              }}
            />
          ))}
        </ul>
      )}
    </div>
  );
}
