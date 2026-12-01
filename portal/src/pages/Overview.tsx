// SPDX-License-Identifier: AGPL-3.0-or-later
/** Overview (portal spec 4.3, direction A): the queue first, with a strip of counts on top. */
import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Link } from "react-router";

import { api, unwrap, type Schemas } from "../api/client";
import { hasScope, useMe } from "../app/session";
import { Empty, LoadError, Loading, NoPermission } from "../components/BlockState";
import { KIND } from "../components/EntityKind";
import { SeverityPill } from "../components/SeverityPill";
import { Status } from "../components/Status";
import { Time } from "../components/Time";
import { formatNumber, plural, truncateMiddle } from "../lib/format";
import { sourceStatus, useSources } from "./sources/data";
import styles from "./Overview.module.css";

const DOMAIN_WORD: Record<Schemas["DomainPosture"]["domain"], string> = {
  endpoint: "Endpoint",
  cloud: "Cloud",
  vulnerability: "Vulnerability",
  identity: "Identity",
  network: "Network",
  threat_intel: "Threat intelligence",
};

function Block({
  title,
  scope,
  link,
  children,
}: {
  title: string;
  scope: string;
  link?: ReactNode;
  children: ReactNode;
}) {
  const me = useMe().data;
  return (
    <section aria-label={title} className={styles.block}>
      <div className={styles.blockHead}>
        <h2>{title}</h2>
        {link}
      </div>
      {hasScope(me, scope) ? children : <NoPermission what={title.toLowerCase()} scope={scope} />}
    </section>
  );
}

function usePosture(enabled: boolean) {
  return useQuery({
    queryKey: ["posture"],
    queryFn: async () => unwrap(await api.GET("/v1/posture")),
    enabled,
    refetchInterval: 60_000,
  });
}

function Tiles() {
  const me = useMe().data;
  const posture = usePosture(hasScope(me, "posture:read"));
  const sources = useSources(hasScope(me, "sources:read"));
  const critical = useQuery({
    queryKey: ["findings", "critical-count"],
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/findings", {
          params: { query: { severity: ["critical"], status: "new", limit: 1, count: true } },
        }),
      ).total ?? 0,
    enabled: hasScope(me, "findings:read"),
  });
  const incidents = posture.data?.open_incidents ?? {};
  const open = Object.values(incidents).reduce((a, b) => a + (b ?? 0), 0);
  const items = (sources.data?.items ?? []).filter((s) => s.enabled);
  const working = items.filter((s) => s.status === "ok").length;
  const failing = items.find((s) => s.status === "error");
  return (
    <div className={styles.tiles}>
      <Tile label="Open incidents" value={posture.data ? formatNumber(open) : "–"}>
        {(incidents.critical ?? 0) > 0 && (
          <SeverityPill severity="critical" count={incidents.critical} />
        )}
      </Tile>
      <Tile
        label="Critical findings"
        value={critical.data !== undefined ? formatNumber(critical.data) : "–"}
      />
      <Tile
        label="Assets above 70 risk"
        value={posture.data ? formatNumber(posture.data.entities_above_70) : "–"}
      />
      <Tile label="Sources working" value={sources.data ? `${working} of ${items.length}` : "–"}>
        {failing && <span className={styles.danger}>{failing.name}: in error</span>}
      </Tile>
    </div>
  );
}

function Tile({ label, value, children }: { label: string; value: string; children?: ReactNode }) {
  return (
    <div className={styles.tile}>
      <span className={styles.label}>{label}</span>
      <span className={`${styles.value} tabular`}>{value}</span>
      {children}
    </div>
  );
}

function DealWithThese() {
  const incidents = useQuery({
    queryKey: ["incidents", "top"],
    queryFn: async () =>
      unwrap(await api.GET("/v1/incidents", { params: { query: { limit: 5 } } })),
  });
  if (incidents.isPending) return <Loading label="Loading incidents" rows={3} />;
  if (incidents.isError) return <LoadError what="incidents" error={incidents.error} />;
  if (incidents.data.items.length === 0) {
    return (
      <Empty title="No open incidents">
        Lykoi opens one when signals from different sources match a rule. None do right now.
      </Empty>
    );
  }
  return (
    <ul className={styles.list}>
      {incidents.data.items.map((incident) => (
        <li key={incident.id}>
          <SeverityPill severity={incident.severity} />
          <span className={styles.itemText}>
            <Link to={`/incidents/${incident.id}`}>{incident.title}</Link>
            <span className={styles.muted}>
              {incident.rule_name}, {plural(incident.findings, "finding")} from{" "}
              {incident.sources.join(", ")}
            </span>
          </span>
          <Time value={incident.last_seen} />
        </li>
      ))}
    </ul>
  );
}

function RiskiestAssets() {
  const entities = useQuery({
    queryKey: ["entities", "riskiest"],
    queryFn: async () =>
      unwrap(await api.GET("/v1/entities", { params: { query: { sort: "risk", limit: 5 } } })),
  });
  if (entities.isPending) return <Loading label="Loading the riskiest assets" rows={3} />;
  if (entities.isError) return <LoadError what="assets" error={entities.error} />;
  const risky = entities.data.items.filter((e) => e.risk_score > 0);
  if (risky.length === 0) {
    return (
      <Empty title="Nothing carries risk yet">
        Risk appears once sources report open findings.
      </Empty>
    );
  }
  return (
    <ul className={styles.list}>
      {risky.map((entity) => (
        <li key={entity.id}>
          <span className={`${styles.risk} tabular`}>
            {formatNumber(Math.round(entity.risk_score))}
          </span>
          <span className={styles.itemText}>
            <Link
              to={`/entities/${entity.id}`}
              className={styles.mono}
              title={entity.display_name ?? entity.id}
            >
              {truncateMiddle(entity.display_name ?? entity.id, 36)}
            </Link>
            <span className={styles.muted}>
              {KIND[entity.kind].one}, {plural(entity.open_findings ?? 0, "open finding")}
            </span>
          </span>
          <span className={styles.bar} aria-hidden>
            <span style={{ width: `${Math.min(100, entity.risk_score)}%` }} />
          </span>
        </li>
      ))}
    </ul>
  );
}

function Domains() {
  const posture = usePosture(true);
  const me = useMe().data;
  const sources = useSources(hasScope(me, "sources:read"));
  // KEV and EPSS weigh CVEs; only an indicator feed spots malicious addresses.
  const cveFeedsOnly = (sources.data?.items ?? []).some(
    (s) => s.enabled && s.connector === "intel",
  );
  if (posture.isPending) return <Loading label="Loading posture" rows={4} />;
  if (posture.isError) return <LoadError what="posture" error={posture.error} />;
  return (
    <>
      <ul className={styles.domains}>
        {posture.data.domains.map((domain) => {
          const counts = domain.open_findings;
          const critical = (counts.critical ?? 0) + (counts.fatal ?? 0);
          const high = counts.high ?? 0;
          const total = Object.values(counts).reduce((a, b) => a + (b ?? 0), 0);
          return (
            <li key={domain.domain}>
              <span className={styles.domainName}>{DOMAIN_WORD[domain.domain]}</span>
              {!domain.covered ? (
                <span className={styles.muted}>
                  {domain.domain === "threat_intel" && cveFeedsOnly
                    ? "CVE feeds only: abuse.ch adds malicious addresses"
                    : "No source covers this yet"}
                </span>
              ) : total === 0 && domain.entities === 0 ? (
                <span className={styles.muted}>Nothing open</span>
              ) : (
                <>
                  <span className="tabular">
                    Risk {formatNumber(Math.round(domain.score))}, {plural(total, "open finding")}
                  </span>
                  <span
                    className={styles.stack}
                    role="img"
                    aria-label={`${critical} critical, ${high} high, ${total - critical - high} other`}
                  >
                    <span className={styles.critical} style={{ flexGrow: critical }} />
                    <span className={styles.high} style={{ flexGrow: high }} />
                    <span className={styles.rest} style={{ flexGrow: total - critical - high }} />
                  </span>
                </>
              )}
            </li>
          );
        })}
      </ul>
      <p className={styles.caption}>
        A domain&rsquo;s risk counts only what that domain adds to its ten riskiest assets. An
        asset&rsquo;s own risk adds up all its domains.
      </p>
    </>
  );
}

function SourcesCard() {
  const sources = useSources(true);
  if (sources.isPending) return <Loading label="Loading sources" rows={2} />;
  if (sources.isError) return <LoadError what="sources" error={sources.error} />;
  return (
    <ul className={styles.list}>
      {sources.data.items.map((source) => (
        <li key={source.id}>
          <Status kind={sourceStatus(source).kind} word={sourceStatus(source).word} />
          <Link to={`/sources/${source.id}`}>{source.name}</Link>
          <span className={styles.muted}>
            {source.last_run_at ? <Time value={source.last_run_at} /> : "Not run yet"}
          </span>
        </li>
      ))}
    </ul>
  );
}

export function Overview() {
  return (
    <div className={styles.page}>
      <header>
        <h1>Overview</h1>
        <p className={styles.muted}>
          What to deal with first, and how each part of the estate is doing.
        </p>
      </header>
      <Tiles />
      <div className={styles.columns}>
        <div className={styles.column}>
          <Block
            title="Deal with these first"
            scope="incidents:read"
            link={<Link to="/incidents">All incidents</Link>}
          >
            <DealWithThese />
          </Block>
          <Block
            title="Riskiest assets"
            scope="entities:read"
            link={<Link to="/entities">Inventory</Link>}
          >
            <RiskiestAssets />
          </Block>
        </div>
        <div className={styles.column}>
          <Block
            title="Open findings by domain"
            scope="posture:read"
            link={<Link to="/findings">Findings</Link>}
          >
            <Domains />
          </Block>
          <Block title="Sources" scope="sources:read" link={<Link to="/sources">Sources</Link>}>
            <SourcesCard />
          </Block>
        </div>
      </div>
    </div>
  );
}
