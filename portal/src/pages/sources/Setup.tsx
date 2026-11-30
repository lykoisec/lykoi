// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * First-run setup (portal spec 4.2, decision D4): one accordion row per tool, one open at
 * a time. Only installed connectors get a row; tools still to come are named, not faked.
 */
import { useState } from "react";
import { Link, useParams } from "react-router";

import type { Schemas } from "../../api/client";
import { hasScope, useMe } from "../../app/session";
import { LoadError, Loading, NoPermission } from "../../components/BlockState";
import { Accordion, AccordionRow } from "../../components/AccordionRow";
import { RadioCards } from "../../components/Fields";
import { Button } from "../../components/Button";
import { Status } from "../../components/Status";
import { ConnectForm } from "./ConnectForm";
import { ManagedForm } from "./ManagedForm";
import { UploadResults } from "./UploadResults";
import { sourceStatus, useConnectors, useSources } from "./data";
import styles from "./Sources.module.css";

/** Tools on the way (ROADMAP F2, F3, F7): said plainly until their connectors exist. */
const COMING: Record<string, string> = {
  opencti: "MISP and OpenCTI (threat intelligence platforms)",
};

/** Where most people start: the tool they run, then scanners, then feeds. */
const FIRST = ["wazuh", "prowler", "trivy", "nuclei", "intel", "abusech"];

function rank(name: string): number {
  const at = FIRST.indexOf(name);
  return at === -1 ? FIRST.length : at;
}

export function Setup() {
  const me = useMe().data;
  const only = useParams().connector;
  const connectors = useConnectors();
  const sources = useSources(hasScope(me, "sources:read"));
  // undefined until the user picks a row: then the first one opens. null is a closed row.
  const [expanded, setExpanded] = useState<string | null | undefined>(only);
  // Rows whose tool is already set up, where the person asked to add another source.
  const [adding, setAdding] = useState<ReadonlySet<string>>(new Set());
  const [before, setBefore] = useState<ReadonlySet<string> | null>(null);

  if (!hasScope(me, "sources:write")) {
    return (
      <div className={styles.page}>
        <NoPermission what="source setup" scope="sources:write" />
      </div>
    );
  }
  if (connectors.isPending) {
    return (
      <div className={styles.page}>
        <Loading label="Loading connectors" rows={3} />
      </div>
    );
  }
  if (connectors.isError) {
    return (
      <div className={styles.page}>
        <LoadError
          what="connectors"
          error={connectors.error}
          onRetry={() => void connectors.refetch()}
        />
      </div>
    );
  }
  const list = (connectors.data ?? [])
    .filter((c) => !only || c.name === only)
    .sort((a, b) => rank(a.name) - rank(b.name) || a.name.localeCompare(b.name));
  const ready = (sources.data?.items ?? []).some((s) => s.status === "ok");
  // The first source still to set up opens; one already set up waits to be asked. What
  // was set up is read once, when the page opens: a source connected here keeps its form
  // and the confirmation in it.
  if (before === null && sources.data) {
    setBefore(new Set(sources.data.items.map((s) => s.connector)));
  }
  const configured = before ?? new Set<string>();
  const firstToDo = list.find((c) => !configured.has(c.name)) ?? list[0];
  const open = expanded === undefined ? (firstToDo?.name ?? null) : expanded;
  const installed = new Set((connectors.data ?? []).map((c) => c.name));
  const coming = Object.entries(COMING)
    .filter(([name]) => !installed.has(name))
    .map(([, words]) => words);

  return (
    <div className={`${styles.page} ${styles.narrow}`}>
      <header className={styles.headerRow}>
        <div>
          <h1>{only ? "Add a source" : "Set up your sources"}</h1>
          <p className={styles.muted}>
            Lykoi reads the tools you already run. One source is enough to start; add the rest
            whenever you like.
          </p>
        </div>
        {ready && !only && (
          <Link to="/findings" className={styles.primaryLink}>
            See what Lykoi found
          </Link>
        )}
      </header>

      <Accordion expanded={open} onExpandedChange={setExpanded}>
        {list.map((connector) => {
          const existing = (sources.data?.items ?? []).filter(
            (s) => s.connector === connector.name,
          );
          const current = existing[0];
          return (
            <AccordionRow
              key={connector.name}
              id={connector.name}
              name={connector.display_name}
              description={connector.description}
              status={
                current ? <Status {...sourceStatus(current)} /> : <Status kind="not-set-up" />
              }
            >
              {existing.length > 0 &&
              configured.has(connector.name) &&
              !adding.has(connector.name) ? (
                <Existing
                  sources={existing}
                  tool={connector.display_name}
                  onAdd={() => setAdding(new Set([...adding, connector.name]))}
                />
              ) : connector.modes.includes("connect") ? (
                <>
                  <p className={styles.muted}>
                    {hasSecrets(connector)
                      ? `Lykoi reads the ${connector.display_name} API. It never changes anything there.`
                      : `Lykoi downloads ${connector.display_name}: public data, no account needed.`}
                  </p>
                  <ConnectForm
                    connector={connector}
                    submitLabel={`Connect ${connector.display_name}`}
                    primary={!(ready && !only)}
                  />
                </>
              ) : connector.modes.includes("import") ? (
                <FileTool connector={connector} current={current} primary={!(ready && !only)} />
              ) : null}
            </AccordionRow>
          );
        })}
      </Accordion>

      {!only && (
        <p className={styles.muted}>
          {coming.length > 0 && `On the way: ${coming.join(", ")}. `}You can change all of this
          later in Sources.
        </p>
      )}
    </div>
  );
}

function hasSecrets(connector: Schemas["ConnectorOut"]): boolean {
  return (
    Object.keys((connector.secrets_schema as { properties?: object }).properties ?? {}).length > 0
  );
}

/** A tool already set up: where to change it, and adding another only when asked. */
function Existing({
  sources,
  tool,
  onAdd,
}: {
  sources: Schemas["SourceOut"][];
  tool: string;
  onAdd: () => void;
}) {
  return (
    <div className={styles.existing}>
      <ul className={styles.existingList}>
        {sources.map((source) => (
          <li key={source.id}>
            <Link to={`/sources/${source.id}`}>{source.name}</Link>
            <Status {...sourceStatus(source)} />
          </li>
        ))}
      </ul>
      <p className={styles.muted}>Change it from its page. Another {tool} is a new source.</p>
      <Button onPress={onAdd}>Add another {tool}</Button>
    </div>
  );
}

/** A tool that writes files: upload them, or (if it has a runner) let Lykoi run it. */
function FileTool({
  connector,
  current,
  primary,
}: {
  connector: Schemas["ConnectorOut"];
  current: Schemas["SourceOut"] | undefined;
  primary: boolean;
}) {
  const managed = connector.modes.includes("managed");
  const [how, setHow] = useState<string>(
    current?.mode === "import" || !managed ? "import" : "managed",
  );
  const tool = connector.display_name;
  return (
    <div className={styles.form}>
      {managed && (
        <RadioCards
          label={`Do you already run ${tool}?`}
          value={how}
          onChange={setHow}
          options={[
            {
              value: "managed",
              label: "No, let Lykoi run it",
              description: `Lykoi's ${tool} runner scans what you list, on a schedule.`,
            },
            {
              value: "import",
              label: "Yes, I'll upload its reports",
              description: "From here, a CI job or the CLI. Lykoi reads the files it writes.",
            },
          ]}
        />
      )}
      {how === "managed" && managed ? (
        <ManagedForm connector={connector} submitLabel={`Set up ${tool}`} primary={primary} />
      ) : (
        <>
          <p className={styles.muted}>
            Lykoi reads the results files {tool} writes. Upload one now; CI jobs and the CLI can
            send the next ones to the same source.
          </p>
          <UploadResults
            connector={connector}
            {...(current && current.mode === "import" ? { sourceId: current.id } : {})}
            primary={primary}
          />
        </>
      )}
    </div>
  );
}
