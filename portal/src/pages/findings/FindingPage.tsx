// SPDX-License-Identifier: AGPL-3.0-or-later
/** One finding as its source reported it, and its full OCSF record (portal spec 4.8). */
import { useQuery } from "@tanstack/react-query";
import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { Link, useParams } from "react-router";

import { api, unwrap } from "../../api/client";
import { LoadError, Loading } from "../../components/BlockState";
import { Button } from "../../components/Button";
import { KIND, KindIcon } from "../../components/EntityKind";
import { ExternalLinks } from "../../components/ExternalLinks";
import { InlineAlert } from "../../components/Feedback";
import { SeverityPill } from "../../components/SeverityPill";
import { Time } from "../../components/Time";
import { problemPath } from "./problem";
import styles from "./FindingPage.module.css";

const OCSF_CLASS: Record<number, string> = {
  2001: "Security Finding",
  2002: "Vulnerability Finding",
  2003: "Compliance Finding",
  2004: "Detection Finding",
  2005: "Incident Finding",
  2006: "Data Security Finding",
};
const STATUS_WORD = {
  new: "New",
  in_progress: "In progress",
  suppressed: "Suppressed",
  resolved: "Resolved",
};
const ROLE_WORD = { affected: "Affected", actor: "Actor", target: "Target" };

function text(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value : null;
}

export function FindingPage() {
  const id = useParams().findingId ?? "";
  const finding = useQuery({
    queryKey: ["finding", id],
    queryFn: async () =>
      unwrap(await api.GET("/v1/findings/{finding_id}", { params: { path: { finding_id: id } } })),
  });
  const [copied, setCopied] = useState(false);

  if (finding.isPending) {
    return (
      <div className={styles.page}>
        <Loading label="Loading the finding" rows={6} />
      </div>
    );
  }
  if (finding.isError) {
    return (
      <div className={styles.page}>
        <LoadError
          what="the finding"
          error={finding.error}
          onRetry={() => void finding.refetch()}
        />
      </div>
    );
  }
  const data = finding.data;
  const ocsf = data.ocsf;
  const info = (ocsf.finding_info ?? {}) as Record<string, unknown>;
  const raw = text(ocsf.raw_data);
  const json = JSON.stringify(ocsf, null, 2);

  return (
    <div className={styles.page}>
      <Link to={problemPath(data.problem_key)} className={styles.back}>
        Back to its problem
      </Link>
      <div className={styles.layout}>
        <div className={styles.main}>
          <header className={styles.header}>
            <p className={styles.meta}>
              <SeverityPill severity={data.severity} />
              <span>
                {STATUS_WORD[data.status]}. {data.source_name ?? "Deleted source"}
              </span>
            </p>
            <h1 className={styles.title}>{data.title}</h1>
            {(data.external_links ?? []).length > 0 && (
              <div className={styles.links}>
                <ExternalLinks links={data.external_links ?? []} />
              </div>
            )}
          </header>

          {data.own_scan_job_id && (
            <InlineAlert tone="info" title="Lykoi's own scan">
              This came from a scan Lykoi ran itself, from an address its scanner used during the
              run. It is suppressed: it opens no incident and adds no risk.
            </InlineAlert>
          )}

          <section aria-labelledby="reported" className={styles.section}>
            <h2 id="reported">What the source reported</h2>
            {raw ? (
              <pre className={styles.raw}>{raw}</pre>
            ) : (
              <p className={styles.muted}>The source sent no raw line for this finding.</p>
            )}
            <dl className={styles.facts}>
              <dt>Seen</dt>
              <dd>
                <Time value={data.time} absolute />
                {data.last_seen !== data.time && (
                  <>
                    {" "}
                    to <Time value={data.last_seen} absolute />
                  </>
                )}
              </dd>
              <dt>OCSF class</dt>
              <dd>
                {OCSF_CLASS[data.class_uid] ?? "Unknown class"} ({data.class_uid})
              </dd>
              <dt>Category</dt>
              <dd>
                {data.category_uid === 2 ? "Findings" : "Other"} ({data.category_uid})
              </dd>
              <dt>Source</dt>
              <dd>{data.source_name ?? "Deleted source"}</dd>
              <dt>Dedup key</dt>
              <dd className={styles.mono}>{text(info.uid) ?? "None"}</dd>
            </dl>
          </section>

          <section aria-labelledby="ocsf" className={styles.section}>
            <div className={styles.row}>
              <h2 id="ocsf">Full OCSF record</h2>
              <Button
                icon={
                  copied ? (
                    <Check size={16} strokeWidth={1.5} />
                  ) : (
                    <Copy size={16} strokeWidth={1.5} />
                  )
                }
                onPress={() => {
                  void navigator.clipboard.writeText(json).then(() => {
                    setCopied(true);
                    window.setTimeout(() => setCopied(false), 2000);
                  });
                }}
              >
                {copied ? "Copied" : "Copy JSON"}
              </Button>
            </div>
            {/* Escaped by React: it is text, never markup. A scrolling box must take focus
                so keyboard users can scroll it (WCAG 2.1.1). */}
            {/* eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex */}
            <pre className={styles.json} tabIndex={0} aria-label="Full OCSF record as JSON">
              {json}
            </pre>
            <p className={styles.muted}>
              Shown as text, never rendered. Fields can contain attacker-written content.
            </p>
          </section>
        </div>

        <aside className={styles.side} aria-label="Context">
          <section className={styles.section}>
            <h2 className={styles.sideTitle}>Entities</h2>
            <ul className={styles.entities}>
              {data.entities.map((entity) => (
                <li key={`${entity.id}-${entity.role}`}>
                  <KindIcon kind={entity.kind} />
                  <span className={styles.entityText}>
                    <Link to={`/entities/${entity.id}`} className={styles.mono}>
                      {entity.display_name ?? entity.id}
                    </Link>
                    <span className={styles.muted}>
                      {ROLE_WORD[entity.role]}, {KIND[entity.kind].one}
                    </span>
                  </span>
                </li>
              ))}
            </ul>
          </section>
          <section className={styles.section}>
            <h2 className={styles.sideTitle}>Where it counts</h2>
            <p className={styles.muted}>
              {"The pages of its entities show the risk it adds and any incident it is part of."}
            </p>
          </section>
          <section className={styles.section}>
            <h2 className={styles.sideTitle}>Status</h2>
            <p className={styles.muted}>
              Findings follow their source. To close this one, resolve it in{" "}
              {data.source_name ?? "its source"}.
            </p>
          </section>
        </aside>
      </div>
    </div>
  );
}
