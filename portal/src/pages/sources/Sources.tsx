// SPDX-License-Identifier: AGPL-3.0-or-later
/** Sources (portal spec 4.11): where Lykoi gets its data, errors first. */
import { Link } from "react-router";

import { hasScope, useMe } from "../../app/session";
import { Empty, LoadError, Loading, NoPermission } from "../../components/BlockState";
import { Button } from "../../components/Button";
import { Status } from "../../components/Status";
import { Time } from "../../components/Time";
import { formatNumber } from "../../lib/format";
import {
  MODE_WORD,
  sourceStatus,
  useCollectNow,
  useConnectors,
  useOpenFindings,
  useRunners,
  useSources,
} from "./data";
import type { Source } from "./ConnectForm";
import styles from "./Sources.module.css";

export function Sources() {
  const me = useMe().data;
  const canRead = hasScope(me, "sources:read");
  const canWrite = hasScope(me, "sources:write");
  const sources = useSources(canRead);
  const connectors = useConnectors();
  const runners = useRunners(canRead);

  if (!canRead) {
    return (
      <div className={styles.page}>
        <NoPermission what="sources" scope="sources:read" />
      </div>
    );
  }
  const tools = new Map(connectors.data?.map((c) => [c.name, c.display_name]));
  const items = [...(sources.data?.items ?? [])].sort(
    (a, b) =>
      Number(b.status === "error") - Number(a.status === "error") || a.name.localeCompare(b.name),
  );

  return (
    <div className={styles.page}>
      <header className={styles.headerRow}>
        <div>
          <h1>Sources</h1>
          <p className={styles.muted}>Where Lykoi gets its data. Errors first.</p>
        </div>
        {canWrite && (
          <Link to="/setup" className={styles.primaryLink}>
            Add source
          </Link>
        )}
      </header>

      {sources.isPending && <Loading label="Loading sources" rows={4} />}
      {sources.isError && (
        <LoadError what="sources" error={sources.error} onRetry={() => void sources.refetch()} />
      )}
      {sources.isSuccess && items.length === 0 && (
        <Empty
          title="Connect your first source"
          install
          action={canWrite ? <Link to="/setup">Set up your sources</Link> : undefined}
        >
          Nothing to show until a tool reports.
        </Empty>
      )}
      {items.length > 0 && (
        <table className={styles.table}>
          <thead>
            <tr>
              <th scope="col">Source</th>
              <th scope="col">Mode</th>
              <th scope="col">Status</th>
              <th scope="col">Last run</th>
              <th scope="col">Open findings</th>
              <th scope="col">
                <span className="visually-hidden">Action</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {items.map((source) => (
              <SourceRow
                key={source.id}
                source={source}
                tool={tools.get(source.connector) ?? source.connector}
                canWrite={canWrite}
                canReadFindings={hasScope(me, "findings:read")}
              />
            ))}
          </tbody>
        </table>
      )}

      {runners.data && runners.data.length > 0 && (
        <section aria-labelledby="runners" className={styles.section}>
          <h2 id="runners">Runners</h2>
          <ul className={styles.runners}>
            {runners.data.map((runner) => (
              <li key={runner.connector}>
                <span className={styles.runnerName}>
                  {tools.get(runner.connector) ?? runner.connector}
                </span>
                {runner.state === "connected" && runner.problem ? (
                  <Status kind="error" word="Can't scan" />
                ) : runner.state === "connected" ? (
                  <Status kind="connected" />
                ) : (
                  <Status kind="runner-offline" />
                )}
                <span className={styles.muted}>
                  {runner.state === "connected" && runner.problem}
                  {runner.state === "connected" && !runner.problem && runner.last_seen_at && (
                    <>
                      Last heartbeat <Time value={runner.last_seen_at} lower />.
                    </>
                  )}
                  {runner.state === "not_running" && (
                    <>
                      {runner.last_seen_at ? (
                        <>
                          Last heard from <Time value={runner.last_seen_at} lower />.{" "}
                        </>
                      ) : (
                        "Never started. "
                      )}
                      Start it with{" "}
                      <code>docker compose --profile runners up -d runner-{runner.connector}</code>.
                    </>
                  )}
                  {runner.state === "no_token" &&
                    "No runner token. It is created when Lykoi is installed."}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

function SourceRow({
  source,
  tool,
  canWrite,
  canReadFindings,
}: {
  source: Source;
  tool: string;
  canWrite: boolean;
  canReadFindings: boolean;
}) {
  const status = sourceStatus(source);
  const collect = useCollectNow(source.id, source.mode === "managed");
  const open = useOpenFindings(source.id, canReadFindings);
  return (
    <tr>
      <td>
        <Link to={`/sources/${source.id}`} className={styles.sourceName}>
          {source.name}
        </Link>
        <span className={styles.muted}>
          {tool}
          {source.demo && <span className={styles.demoTag}>Demo data</span>}
        </span>
      </td>
      <td>{MODE_WORD[source.mode]}</td>
      <td className={styles.statusCell}>
        <Status kind={status.kind} detail={status.detail} word={status.word} />
      </td>
      <td>
        {source.last_run_at ? (
          <Time value={source.last_run_at} />
        ) : (
          <span className={styles.muted}>Never</span>
        )}
      </td>
      <td className="tabular">{canReadFindings ? formatNumber(open.data ?? 0) : "Not shown"}</td>
      <td className={styles.action}>
        {canWrite &&
          !source.demo &&
          (source.status === "error" ? (
            <Link to={`/sources/${source.id}/settings`}>Fix</Link>
          ) : source.mode !== "import" ? (
            <Button
              onPress={() => collect.mutate()}
              isWorking={collect.isPending}
              workingLabel="Queuing"
            >
              {source.mode === "managed" ? "Run now" : "Collect now"}
            </Button>
          ) : source.mode === "import" ? (
            <Link to={`/sources/${source.id}#upload`}>Upload results</Link>
          ) : null)}
      </td>
    </tr>
  );
}
