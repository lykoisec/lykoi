// SPDX-License-Identifier: AGPL-3.0-or-later
/** The incident queue (portal spec 4.4): list and detail panel, most severe first. */
import { useInfiniteQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef } from "react";
import { Link, useNavigate } from "react-router";

import { api, unwrap } from "../../api/client";
import { useShortcut } from "../../app/keyboard";
import { hasScope, useMe } from "../../app/session";
import { Empty, LoadError, Loading, LoadMore, NoPermission } from "../../components/BlockState";
import { Button } from "../../components/Button";
import { KindIcon } from "../../components/EntityKind";
import { MenuChip, SeverityChip } from "../../components/Filters";
import { SeverityPill, type Severity } from "../../components/SeverityPill";
import { DetailPanel, SplitView } from "../../components/SplitView";
import { Time } from "../../components/Time";
import { plural } from "../../lib/format";
import { useUrlState } from "../../lib/url";
import { STATUS_WORD, useIncident, useSetStatus, type Incident, type IncidentStatus } from "./data";
import styles from "./Incidents.module.css";

const STATUSES = [
  { id: "open", label: "Open" },
  { id: "acknowledged", label: "Acknowledged" },
  { id: "resolved", label: "Resolved" },
];
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export function Incidents() {
  const me = useMe().data;
  const url = useUrlState();
  const navigate = useNavigate();
  const canRead = hasScope(me, "incidents:read");
  const statuses = (
    url.getAll("status").length ? url.getAll("status") : ["open", "acknowledged"]
  ) as IncidentStatus[];
  const severities = url.getAll("severity") as Severity[];
  const selected = url.get("selected") || null;

  const incidents = useInfiniteQuery({
    queryKey: ["incidents", { statuses, severities }],
    queryFn: async ({ pageParam }) =>
      unwrap(
        await api.GET("/v1/incidents", {
          params: {
            query: {
              status: statuses,
              severity: severities.length ? severities : undefined,
              limit: 50,
              cursor: pageParam,
              count: pageParam === undefined,
            },
          },
        }),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled: canRead,
  });
  const items = useMemo(
    () => incidents.data?.pages.flatMap((p) => p.items) ?? [],
    [incidents.data],
  );
  const index = items.findIndex((i) => i.id === selected);
  const position = useRef(index);
  useEffect(() => {
    position.current = index;
  }, [index]);
  const move = useCallback(
    (step: number) => {
      const target = Math.min(items.length - 1, Math.max(0, position.current + step));
      const next = items[target];
      if (next) {
        position.current = target;
        url.set({ selected: next.id });
        document.getElementById(`incident-${next.id}`)?.focus();
      }
    },
    [items, url],
  );
  useShortcut(
    "j",
    useCallback(() => move(1), [move]),
  );
  useShortcut(
    "k",
    useCallback(() => move(-1), [move]),
  );

  if (!canRead) {
    return (
      <div className={styles.page}>
        <NoPermission what="incidents" scope="incidents:read" />
      </div>
    );
  }
  const total = incidents.data?.pages[0]?.total;
  return (
    <SplitView
      list={
        <div className={styles.content}>
          <header className={styles.header}>
            <h1>Incidents</h1>
            {total !== undefined && total !== null && (
              <p className={styles.muted}>
                {plural(total, "incident")}{" "}
                {statuses.map((s) => STATUS_WORD[s].toLowerCase()).join(" or ")}
              </p>
            )}
          </header>
          <div className={styles.filters}>
            <MenuChip
              label="Status"
              options={STATUSES}
              selected={new Set(statuses)}
              onChange={(next) => url.set({ status: [...next], selected: null })}
            />
            {SEVERITIES.map((severity) => (
              <SeverityChip
                key={severity}
                severity={severity}
                selected={severities.includes(severity)}
                onChange={(on) =>
                  url.set({
                    severity: on
                      ? [...severities, severity]
                      : severities.filter((s) => s !== severity),
                    selected: null,
                  })
                }
              />
            ))}
          </div>
          {incidents.isPending && <Loading label="Loading incidents" rows={5} />}
          {incidents.isError && (
            <LoadError
              what="incidents"
              error={incidents.error}
              onRetry={() => void incidents.refetch()}
            />
          )}
          {incidents.isSuccess && items.length === 0 && (
            <Empty
              title="No incidents right now"
              action={<Button onPress={() => void navigate("/findings")}>See open findings</Button>}
            >
              Lykoi opens one when signals from different sources match a rule.
            </Empty>
          )}
          {items.length > 0 && (
            <>
              <div className={styles.table}>
                <div aria-hidden className={`${styles.row} ${styles.head}`}>
                  <span>Severity</span>
                  <span>Incident</span>
                  <span>Sources</span>
                  <span>Status</span>
                  <span>Last seen</span>
                </div>
                <ul aria-label="Incidents" className={styles.rows}>
                  {items.map((incident) => (
                    <li key={incident.id}>
                      <IncidentRow
                        incident={incident}
                        selected={incident.id === selected}
                        params={url.params}
                      />
                    </li>
                  ))}
                </ul>
              </div>
              <LoadMore
                shown={items.length}
                total={total}
                hasMore={Boolean(incidents.hasNextPage)}
                isLoading={incidents.isFetchingNextPage}
                onLoadMore={() => void incidents.fetchNextPage()}
              />
            </>
          )}
        </div>
      }
      panel={
        selected ? (
          <DetailPanel label="Incident" onClose={() => url.set({ selected: null })}>
            <IncidentPanel id={selected} />
          </DetailPanel>
        ) : undefined
      }
    />
  );
}

function IncidentRow({
  incident,
  selected,
  params,
}: {
  incident: Incident;
  selected: boolean;
  params: URLSearchParams;
}) {
  const navigate = useNavigate();
  const next = new URLSearchParams(params);
  next.set("selected", incident.id);
  return (
    <Link
      id={`incident-${incident.id}`}
      to={`?${next.toString()}`}
      replace
      className={`${styles.row} ${styles.link} ${selected ? styles.selected : ""} ${incident.status === "resolved" ? styles.dimmed : ""}`}
      aria-current={selected ? "true" : undefined}
      onKeyDown={(event) => {
        if (event.key === "Enter" && selected) {
          event.preventDefault();
          void navigate(`/incidents/${incident.id}`);
        }
      }}
    >
      <span>
        <SeverityPill severity={incident.severity} />
      </span>
      <span className={styles.title}>{incident.title}</span>
      <span className={styles.muted}>{incident.sources.join(", ")}</span>
      <span>{STATUS_WORD[incident.status]}</span>
      <span>
        <Time value={incident.last_seen} inline />
      </span>
    </Link>
  );
}

/** The panel: why, who, and the one amber action (portal spec 4.4). */
export function IncidentPanel({ id }: { id: string }) {
  const me = useMe().data;
  const incident = useIncident(id);
  const setStatus = useSetStatus();
  const canWrite = hasScope(me, "incidents:write");
  if (incident.isPending) return <Loading label="Loading the incident" rows={3} />;
  if (incident.isError) return <LoadError what="the incident" error={incident.error} />;
  const data = incident.data;
  return (
    <div className={styles.panel}>
      <p className={styles.meta}>
        <SeverityPill severity={data.severity} />
        <span>{STATUS_WORD[data.status]}</span>
      </p>
      <h2 className={styles.panelTitle}>{data.title}</h2>
      <section className={styles.section}>
        <h3 className={styles.label}>Why Lykoi grouped this</h3>
        <p className={styles.text}>{data.explanation.rule.description}</p>
        <p className={styles.muted}>
          {plural(data.explanation.conditions.length, "matched condition")} from{" "}
          {data.sources.join(", ")}.
        </p>
      </section>
      <section className={styles.section}>
        <h3 className={styles.label}>Entities</h3>
        <ul className={styles.entities}>
          {data.entities.map((entity) => (
            <li key={`${entity.id}-${entity.role}`}>
              <KindIcon kind={entity.kind} />
              <Link to={`/entities/${entity.id}`} className={styles.mono}>
                {entity.name ?? entity.id}
              </Link>
              <span className={styles.muted}>{entity.role}</span>
            </li>
          ))}
        </ul>
      </section>
      <dl className={styles.facts}>
        <dt>Findings</dt>
        <dd>{data.findings}</dd>
        <dt>First seen</dt>
        <dd>
          <Time value={data.first_seen} />
        </dd>
        <dt>Last seen</dt>
        <dd>
          <Time value={data.last_seen} />
        </dd>
      </dl>
      <div className={styles.actions}>
        {canWrite && data.status === "open" && (
          <Button
            variant="primary"
            onPress={() =>
              setStatus.mutate({ id: data.id, status: "acknowledged", previous: "open" })
            }
            isWorking={setStatus.isPending}
            workingLabel="Acknowledging"
          >
            Acknowledge incident
          </Button>
        )}
        {canWrite && data.status !== "resolved" && (
          <Button
            onPress={() =>
              setStatus.mutate({ id: data.id, status: "resolved", previous: data.status })
            }
          >
            Resolve incident
          </Button>
        )}
        <Link to={`/incidents/${data.id}`} className={styles.secondaryLink}>
          Open incident
        </Link>
      </div>
      <p className={styles.muted}>Response actions such as isolating a host arrive in v0.3.</p>
    </div>
  );
}
