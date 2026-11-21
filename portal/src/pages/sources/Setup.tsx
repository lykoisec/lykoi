// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * First-run setup (portal spec 4.2, decision D4): one accordion row per tool, one open at
 * a time. Only installed connectors get a row; tools still to come are named, not faked.
 */
import { useState } from "react";
import { Link, useParams } from "react-router";

import { hasScope, useMe } from "../../app/session";
import { LoadError, Loading, NoPermission } from "../../components/BlockState";
import { Accordion, AccordionRow } from "../../components/AccordionRow";
import { Status } from "../../components/Status";
import { ConnectForm } from "./ConnectForm";
import { UploadResults } from "./UploadResults";
import { sourceStatus, useConnectors, useSources } from "./data";
import styles from "./Sources.module.css";

/** Tools on the way (ROADMAP F2, F3, F7): said plainly until their connectors exist. */
const COMING: Record<string, string> = {
  prowler: "Prowler (cloud posture)",
  opencti: "OpenCTI (threat intelligence)",
};

export function Setup() {
  const me = useMe().data;
  const only = useParams().connector;
  const connectors = useConnectors();
  const sources = useSources(hasScope(me, "sources:read"));
  const [expanded, setExpanded] = useState<string | null>(only ?? null);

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
  const list = (connectors.data ?? []).filter((c) => !only || c.name === only);
  const ready = (sources.data?.items ?? []).some((s) => s.status === "ok");
  const open = expanded ?? list[0]?.name ?? null;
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
              {connector.modes.includes("connect") ? (
                <>
                  <p className={styles.muted}>
                    Lykoi reads the {connector.display_name} API. It never changes anything there.
                    {existing.length > 0 &&
                      ` You already have ${existing.length === 1 ? "one source" : `${existing.length} sources`} for it; this adds another.`}
                  </p>
                  <ConnectForm
                    connector={connector}
                    submitLabel={`Connect ${connector.display_name}`}
                    primary={!(ready && !only)}
                  />
                </>
              ) : connector.modes.includes("import") ? (
                <>
                  <p className={styles.muted}>
                    Lykoi reads the results files {connector.display_name} writes. Upload one now;
                    CI jobs and the CLI can send the next ones to the same source.
                  </p>
                  <UploadResults
                    connector={connector}
                    {...(current && current.mode === "import" ? { sourceId: current.id } : {})}
                    primary={!(ready && !only)}
                  />
                </>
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
