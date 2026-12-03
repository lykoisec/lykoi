// SPDX-License-Identifier: AGPL-3.0-or-later
/** One source (portal spec 4.12): status, runs, what it adds and its configuration. */
import { useState } from "react";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router";

import { api, isMissing, unwrap, type Schemas } from "../../api/client";
import { hasScope, useMe } from "../../app/session";
import { LoadError, Loading, LoadMore } from "../../components/BlockState";
import { Button } from "../../components/Button";
import { InlineAlert } from "../../components/Feedback";
import { Status, type StatusKind } from "../../components/Status";
import { Time } from "../../components/Time";
import { formatNumber, plural } from "../../lib/format";
import { NotFound } from "../NotFound";
import {
  MODE_WORD,
  refreshWhileBusy,
  sourceStatus,
  useCollectNow,
  useConnectors,
  useOpenFindings,
} from "./data";
import { display, fieldsOf } from "./schemaForm";
import { RunnerState } from "./ManagedForm";
import { AddMachines } from "./AddMachines";
import { describeSchedule } from "./schedule";
import { UploadResults } from "./UploadResults";
import styles from "./Sources.module.css";

type Job = Schemas["JobOut"];

const JOB_STATUS: Record<Job["status"], { kind: StatusKind; word: string }> = {
  queued: { kind: "not-set-up", word: "Queued" },
  running: { kind: "running", word: "Running" },
  succeeded: { kind: "imported", word: "Succeeded" },
  failed: { kind: "error", word: "Failed" },
  cancelled: { kind: "skipped", word: "Cancelled" },
};

function duration(job: Job): string {
  if (!job.started_at || !job.finished_at) return "";
  const seconds = Math.max(
    0,
    (new Date(job.finished_at).getTime() - new Date(job.started_at).getTime()) / 1000,
  );
  return seconds < 60 ? `${Math.round(seconds)} s` : `${Math.round(seconds / 60)} min`;
}

/** What a run did, in words: an ingest's findings, or a feed's facts (ADR 0017). */
function summary(result: NonNullable<Schemas["JobOut"]["result"]>): string {
  if ("cves" in result) {
    return `${plural(result.cves, "CVE")} and ${plural(result.indicators, "indicator")} listed, ${plural(result.matches, "match", "matches")} on known entities`;
  }
  return `${plural(result.findings_new, "new finding")}, ${formatNumber(result.findings_updated)} updated, ${plural(result.entities, "entity", "entities")}`;
}

/** A certificate is pages of base64 nobody reads: say how many there are instead. */
function shortValue(text: string): string {
  const certificates = text.split("-----BEGIN CERTIFICATE-----").length - 1;
  if (!certificates) return text;
  return certificates === 1 ? "1 certificate (PEM)" : `${certificates} certificates (PEM)`;
}

const DAY_MS = 24 * 60 * 60 * 1000;
const EXPIRY_WARNING_DAYS = 7;

export function SourcePage() {
  const id = useParams().sourceId ?? "";
  const me = useMe().data;
  const canWrite = hasScope(me, "sources:write");
  const [now] = useState(() => Date.now());
  const source = useQuery({
    queryKey: ["sources", id],
    queryFn: async () =>
      unwrap(await api.GET("/v1/sources/{source_id}", { params: { path: { source_id: id } } })),
    refetchInterval: (query) => refreshWhileBusy(Boolean(query.state.data?.progress)),
  });
  const connectors = useConnectors();
  const collect = useCollectNow(id, source.data?.mode === "managed");
  const open = useOpenFindings(id, hasScope(me, "findings:read"));
  const entities = useQuery({
    queryKey: ["sources", id, "entities"],
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/entities", {
          params: { query: { source_id: id, limit: 1, count: true } },
        }),
      ).total ?? 0,
    enabled: hasScope(me, "entities:read"),
  });
  const runs = useInfiniteQuery({
    queryKey: ["sources", id, "runs"],
    queryFn: async ({ pageParam }) =>
      unwrap(
        await api.GET("/v1/sources/{source_id}/runs", {
          params: { path: { source_id: id }, query: { limit: 20, cursor: pageParam } },
        }),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    refetchInterval: () => refreshWhileBusy(Boolean(source.data?.progress)),
  });

  if (source.isPending) {
    return (
      <div className={styles.page}>
        <Loading label="Loading the source" rows={5} />
      </div>
    );
  }
  if (source.isError) {
    if (isMissing(source.error)) return <NotFound />;
    return (
      <div className={styles.page}>
        <LoadError what="the source" error={source.error} onRetry={() => void source.refetch()} />
      </div>
    );
  }
  const data = source.data;
  const connector = connectors.data?.find((c) => c.name === data.connector);
  const tool = connector?.display_name ?? data.connector;
  const status = sourceStatus(data);
  const jobs = runs.data?.pages.flatMap((page) => page.items) ?? [];
  const lastSuccess = data.last_success_at;
  // Retention removes what no scan has checked for a while (LYKOI_RETENTION_UNCHECKED_DAYS).
  const expireAt = data.findings_expire_at;
  const expiring = expireAt != null && Date.parse(expireAt) - now < EXPIRY_WARNING_DAYS * DAY_MS;
  const again =
    data.mode === "import"
      ? `Import a new ${tool} report`
      : data.mode === "managed"
        ? "Run a new scan"
        : `Collect from ${tool} again`;

  return (
    <div className={styles.page}>
      <Link to="/sources" className={styles.back}>
        Back to sources
      </Link>
      <header className={styles.headerRow}>
        <div className={styles.titleBlock}>
          <p className={styles.muted}>
            {tool}, {MODE_WORD[data.mode]}
            {data.demo && <span className={styles.demoTag}>Demo data</span>}
          </p>
          <h1>{data.name}</h1>
          <Status kind={status.kind} detail={status.detail} word={status.word} />
        </div>
        <div className={styles.formActions}>
          {canWrite && data.mode !== "import" && !data.demo && (
            <Button
              variant="primary"
              onPress={() => collect.mutate()}
              isWorking={collect.isPending}
              workingLabel="Queuing"
            >
              {data.mode === "managed" ? "Run now" : "Collect now"}
            </Button>
          )}
          {canWrite && (
            <Link to={`/sources/${id}/settings`} className={styles.secondaryLink}>
              Settings
            </Link>
          )}
        </div>
      </header>

      {data.status === "error" && (
        <InlineAlert
          title={
            data.mode === "connect"
              ? lastSuccess
                ? `${tool} stopped answering as expected`
                : `Lykoi could not read ${tool} yet`
              : `The last ${tool} ${data.mode === "managed" ? "scan" : "import"} failed`
          }
          action={
            canWrite &&
            data.mode !== "import" && (
              <Link to={`/sources/${id}/settings`} className={styles.secondaryLink}>
                {data.mode === "managed" ? "Check what to scan" : "Fix the connection"}
              </Link>
            )
          }
        >
          {data.status_detail ?? "The last run failed."}{" "}
          {lastSuccess ? (
            <>
              Nothing new has arrived since the last good run, <Time value={lastSuccess} lower />.
            </>
          ) : (
            "No run has succeeded yet."
          )}
        </InlineAlert>
      )}

      {expiring && expireAt && (
        <InlineAlert
          tone="info"
          title={
            Date.parse(expireAt) <= now
              ? "Findings from this source are being removed"
              : "Findings from this source will be removed soon"
          }
        >
          Lykoi keeps a vulnerability or a failed check for a limited time after a scan last saw it,
          so risk never rests on old data. Nothing has arrived since{" "}
          {lastSuccess ? <Time value={lastSuccess} lower /> : "the last run"}, and what it reported
          is removed from <Time value={expireAt} lower />. {again} to keep them up to date.
        </InlineAlert>
      )}

      <div className={styles.facts}>
        <div>
          <span className={styles.label}>Open findings</span>
          <span className={styles.big}>
            {open.data !== undefined ? formatNumber(open.data) : "Not shown"}
          </span>
        </div>
        <div>
          <span className={styles.label}>Entities it names</span>
          <span className={styles.big}>
            {entities.data !== undefined ? formatNumber(entities.data) : "Not shown"}
          </span>
        </div>
        <div>
          <span className={styles.label}>
            {data.mode === "import" ? "Receives" : data.mode === "managed" ? "Scans" : "Collects"}
          </span>
          <span className={styles.big}>
            {data.demo
              ? "Demo data, not collected"
              : data.mode === "import"
                ? "Uploaded files"
                : data.enabled
                  ? describeSchedule(data.schedule)
                  : "Paused"}
          </span>
          {data.live && data.enabled && !data.demo && <LiveLine live={data.live} />}
        </div>
        <div>
          <span className={styles.label}>Last good run</span>
          <span className={styles.big}>{lastSuccess ? <Time value={lastSuccess} /> : "Never"}</span>
        </div>
      </div>

      {data.mode === "managed" && connector && <RunnerState connector={connector} />}

      {data.mode === "import" && connector && canWrite && !data.demo && (
        <section aria-labelledby="upload-heading" className={styles.section} id="upload">
          <h2 id="upload-heading">Upload results</h2>
          <UploadResults connector={connector} sourceId={data.id} />
        </section>
      )}

      {connector?.enrolment && canWrite && !data.demo && (
        <section aria-labelledby="machines-heading" className={styles.section}>
          <h2 id="machines-heading">Add machines</h2>
          <AddMachines sourceId={data.id} tool={tool} />
        </section>
      )}

      <section aria-labelledby="runs" className={styles.section}>
        <h2 id="runs">Runs</h2>
        {runs.isPending && <Loading label="Loading runs" rows={3} />}
        {runs.isSuccess && jobs.length === 0 && <p className={styles.muted}>No run yet.</p>}
        {jobs.length > 0 && (
          <>
            <table className={styles.table}>
              <thead>
                <tr>
                  <th scope="col">Result</th>
                  <th scope="col">Started</th>
                  <th scope="col">Duration</th>
                  <th scope="col">Records</th>
                  <th scope="col">Note</th>
                </tr>
              </thead>
              <tbody>
                {jobs.map((job) => (
                  <tr key={job.id}>
                    <td>
                      <Status
                        kind={JOB_STATUS[job.status].kind}
                        word={JOB_STATUS[job.status].word}
                      />
                    </td>
                    <td>
                      <Time value={job.started_at ?? job.created_at} />
                    </td>
                    <td className="tabular">{duration(job)}</td>
                    <td className="tabular">
                      {job.result ? formatNumber(job.result.records) : ""}
                    </td>
                    <td className={styles.note}>
                      {job.error ??
                        (job.result ? summary(job.result) : JOB_STATUS[job.status].word)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <LoadMore
              shown={jobs.length}
              hasMore={Boolean(runs.hasNextPage)}
              isLoading={runs.isFetchingNextPage}
              onLoadMore={() => void runs.fetchNextPage()}
              page={20}
            />
          </>
        )}
      </section>

      {connector && (
        <section aria-labelledby="configuration" className={styles.section}>
          <h2 id="configuration">Configuration</h2>
          <dl className={styles.config}>
            {fieldsOf(connector.config_schema)
              .filter(
                (field) =>
                  data.config[field.name] !== undefined && data.config[field.name] !== null,
              )
              .map((field) => (
                <div key={field.name}>
                  <dt>{field.title}</dt>
                  <dd className={field.type === "boolean" ? "" : styles.mono}>
                    {field.type === "boolean"
                      ? data.config[field.name]
                        ? "Yes"
                        : "No"
                      : shortValue(display(field, data.config[field.name]))}
                  </dd>
                </div>
              ))}
            <div>
              <dt>Credentials</dt>
              <dd>{data.secrets_stored ? "Stored, never shown" : "None stored"}</dd>
            </div>
          </dl>
        </section>
      )}
    </div>
  );
}

/** Events read between collections (ADR 0021): how often, and whether the last pass worked. */
function LiveLine({ live }: { live: Schemas["SourceLive"] }) {
  if (live.error) {
    return (
      <span className={styles.liveError}>
        Alerts every {live.every_seconds} s are failing: {live.error}
      </span>
    );
  }
  return (
    <span className={styles.label}>
      Alerts every {live.every_seconds} s
      {live.last_success_at ? (
        <>
          , last read <Time value={live.last_success_at} lower />
        </>
      ) : (
        ", after the first collection"
      )}
    </span>
  );
}
