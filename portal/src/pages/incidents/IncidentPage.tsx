// SPDX-License-Identifier: AGPL-3.0-or-later
/** One incident (portal spec 4.5): why Lykoi grouped it, what forms it, what to do next. */
import { useState } from "react";
import { Link, useParams } from "react-router";

import { ApiError } from "../../api/client";
import { hasScope, useMe } from "../../app/session";
import { LoadError, Loading } from "../../components/BlockState";
import { Button } from "../../components/Button";
import { KindIcon, KIND } from "../../components/EntityKind";
import { SeverityPill } from "../../components/SeverityPill";
import { TechnicalValue } from "../../components/TechnicalValue";
import { Time } from "../../components/Time";
import { plural } from "../../lib/format";
import { NotFound } from "../NotFound";
import { Explanation, SEVERITY_RANK } from "./Explanation";
import { STATUS_WORD, useIncident, useSetStatus, type IncidentDetail } from "./data";
import styles from "./IncidentPage.module.css";

const FINDINGS_SHOWN = 10;

const PLANNED = [
  "Isolate host (v0.3)",
  "Block IP (v0.3)",
  "Collect evidence (v0.3)",
  "Propose a fix as a pull request (later)",
];

function resolvedText(data: IncidentDetail): string | null {
  const by = data.resolved_by;
  if (!by) return null;
  if (by.kind === "token") return "Resolved by a person.";
  if (by.kind === "source") return "Resolved on its own: the next scan no longer saw its findings.";
  if (by.kind === "path") return "Resolved on its own: the path that made it no longer exists.";
  // An attack closes on its activity; what it pointed to and is still open says so.
  const still = by.detail ? ` ${by.detail}` : "";
  return `Resolved on its own: no new activity for ${by.days ?? 7} days.${still}`;
}

export function IncidentPage() {
  const id = useParams().incidentId ?? "";
  const me = useMe().data;
  const incident = useIncident(id);
  const setStatus = useSetStatus();
  const canWrite = hasScope(me, "incidents:write");
  const [allFindings, setAllFindings] = useState(false);

  if (incident.isPending) {
    return (
      <div className={styles.page}>
        <Loading label="Loading the incident" rows={6} />
      </div>
    );
  }
  if (incident.isError) {
    if (incident.error instanceof ApiError && incident.error.status === 404) return <NotFound />;
    return (
      <div className={styles.page}>
        <LoadError
          what="the incident"
          error={incident.error}
          onRetry={() => void incident.refetch()}
        />
      </div>
    );
  }
  const data = incident.data;
  const explanation = data.explanation;
  // Worst first, so the few shown are the ones to read.
  const ranked = [...data.finding_list].sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.time.localeCompare(a.time),
  );
  const formed = allFindings ? ranked : ranked.slice(0, FINDINGS_SHOWN);
  return (
    <div className={styles.page}>
      <Link to="/incidents" className={styles.back}>
        Back to incidents
      </Link>
      <header className={styles.header}>
        <p className={styles.meta}>
          <SeverityPill severity={data.severity} />
          <span>
            {STATUS_WORD[data.status]}, last seen <Time value={data.last_seen} lower />
          </span>
        </p>
        <div className={styles.titleRow}>
          <h1 className={styles.title}>{data.title}</h1>
          {canWrite && data.status !== "resolved" && (
            <div className={styles.actions}>
              {data.status === "open" && (
                <Button
                  variant="primary"
                  onPress={() =>
                    setStatus.mutate({ id: data.id, status: "acknowledged", previous: "open" })
                  }
                >
                  Acknowledge incident
                </Button>
              )}
              <Button
                onPress={() =>
                  setStatus.mutate({ id: data.id, status: "resolved", previous: data.status })
                }
              >
                Resolve incident
              </Button>
            </div>
          )}
          {canWrite && data.status === "resolved" && (
            <Button
              onPress={() =>
                setStatus.mutate({ id: data.id, status: "open", previous: "resolved" })
              }
            >
              Reopen incident
            </Button>
          )}
        </div>
        <p className={styles.muted}>
          {resolvedText(data) ??
            "Lykoi also resolves it on its own when the next scans no longer see its findings, and says which scan did."}
        </p>
      </header>

      <div className={styles.columns}>
        <div className={styles.main}>
          <section aria-labelledby="why" className={styles.card}>
            <h2 id="why">Why Lykoi grouped this</h2>
            <p>
              Rule <code>{explanation.rule.id}</code>: {explanation.rule.description}
            </p>
            {explanation.also_matched.length > 0 && (
              <p className={styles.muted}>
                The same evidence also meets:{" "}
                {explanation.also_matched.map((r) => r.name).join(", ")}.
              </p>
            )}
            {(explanation.path ?? []).length > 0 && (
              <>
                <h3 className={styles.subTitle}>The path</h3>
                <ol className={styles.path}>
                  {(explanation.path ?? []).map((step, index) => (
                    <li key={index}>
                      <code>{step.from}</code> {step.relationship} <code>{step.to}</code>
                    </li>
                  ))}
                </ol>
              </>
            )}
            <Explanation conditions={explanation.conditions} />
          </section>

          <section aria-labelledby="formed" className={styles.card}>
            <h2 id="formed">Findings that form it</h2>
            <p className={styles.muted}>
              {plural(data.findings, "finding")} from {plural(data.sources.length, "source")}. Text
              from logs is shown as plain text, never as HTML or active links.
            </p>
            <ul className={styles.findings}>
              {formed.map((finding) => (
                <li key={finding.id}>
                  <SeverityPill severity={finding.severity} />
                  <Link to={`/findings/${finding.id}`} className={styles.findingTitle}>
                    {finding.title}
                  </Link>
                  <span className={styles.muted}>{finding.source_name ?? "Deleted source"}</span>
                  <Time value={finding.time} />
                </li>
              ))}
            </ul>
            {data.finding_list.length > FINDINGS_SHOWN && (
              <Button variant="quiet" onPress={() => setAllFindings(!allFindings)}>
                {allFindings ? "Show fewer" : `Show all ${data.finding_list.length}`}
              </Button>
            )}
          </section>

          <section aria-labelledby="next" className={styles.card}>
            <h2 id="next">What to do next</h2>
            <ol className={styles.steps}>
              {data.next_steps.map((step) => (
                <li key={step}>{step}</li>
              ))}
            </ol>
            <p className={styles.muted}>Planned response actions: {PLANNED.join(", ")}.</p>
          </section>
        </div>

        <aside className={styles.side} aria-label="Incident details">
          <section className={styles.card}>
            <h2>Entities</h2>
            <ul className={styles.entities}>
              {data.entities.map((entity) => (
                <li key={`${entity.id}-${entity.role}`}>
                  <KindIcon kind={entity.kind} />
                  <span className={styles.entityText}>
                    <Link to={`/entities/${entity.id}`} className={styles.mono}>
                      {entity.name ?? entity.id}
                    </Link>
                    <span className={styles.muted}>
                      {entity.role.charAt(0).toUpperCase() + entity.role.slice(1)},{" "}
                      {KIND[entity.kind].one}
                    </span>
                  </span>
                </li>
              ))}
            </ul>
          </section>
          <section className={styles.card}>
            <h2>Details</h2>
            <dl className={styles.facts}>
              <dt>Status</dt>
              <dd>{STATUS_WORD[data.status]}</dd>
              <dt>First seen</dt>
              <dd>
                <Time value={data.first_seen} absolute />
              </dd>
              <dt>Last seen</dt>
              <dd>
                <Time value={data.last_seen} absolute />
              </dd>
              {data.resolved_at && (
                <>
                  <dt>Resolved</dt>
                  <dd>
                    <Time value={data.resolved_at} absolute />
                  </dd>
                </>
              )}
              <dt>ID</dt>
              <dd>
                <TechnicalValue value={data.id} max={18} />
              </dd>
            </dl>
          </section>
        </aside>
      </div>
    </div>
  );
}
