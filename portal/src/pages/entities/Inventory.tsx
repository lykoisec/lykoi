// SPDX-License-Identifier: AGPL-3.0-or-later
/** Inventory (portal spec 4.9): every entity the sources see, resolved into one list. */
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Link } from "react-router";

import { api, unwrap, type Schemas } from "../../api/client";
import { hasScope, useMe } from "../../app/session";
import { Empty, LoadError, Loading, LoadMore, NoPermission } from "../../components/BlockState";
import { KIND, KindIcon, type EntityKind } from "../../components/EntityKind";
import { SeverityPill } from "../../components/SeverityPill";
import { Time } from "../../components/Time";
import { formatNumber, truncateMiddle } from "../../lib/format";
import { useUrlState } from "../../lib/url";
import styles from "./Inventory.module.css";

type Entity = Schemas["EntitySummary"];

const KIND_ORDER: EntityKind[] = [
  "host",
  "ip",
  "user",
  "service",
  "cloud_account",
  "cloud_resource",
  "container_image",
];

function capitalised(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function Inventory() {
  const me = useMe().data;
  const url = useUrlState();
  const kind = url.get("kind") as EntityKind | "";
  const q = url.get("q");
  const canRead = hasScope(me, "entities:read");

  const facets = useQuery({
    queryKey: ["entity-facets", { q }],
    queryFn: async () =>
      unwrap(await api.GET("/v1/entities/facets", { params: { query: { q: q || undefined } } })),
    enabled: canRead,
  });
  const entities = useInfiniteQuery({
    queryKey: ["entities", { kind, q }],
    queryFn: async ({ pageParam }) =>
      unwrap(
        await api.GET("/v1/entities", {
          params: {
            query: {
              kind: kind || undefined,
              q: q || undefined,
              sort: "risk",
              limit: 50,
              cursor: pageParam,
            },
          },
        }),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled: canRead,
  });

  if (!canRead) {
    return (
      <div className={styles.page}>
        <NoPermission what="the inventory" scope="entities:read" />
      </div>
    );
  }

  const items = entities.data?.pages.flatMap((page) => page.items) ?? [];
  const total = kind ? facets.data?.kinds[kind] : facets.data?.total;

  return (
    <div className={styles.page}>
      <header className={styles.header}>
        <h1>Inventory</h1>
        <p className={styles.lead}>
          Everything your sources see, resolved into one list. Highest risk first.
        </p>
      </header>

      <p className={styles.note}>
        Risk scores and coverage gaps (cloud instances with no agent, images running with a critical
        CVE) arrive with correlation and the Prowler and Trivy connectors. Until then every risk is
        0.
      </p>

      <nav aria-label="Entity kinds" className={styles.tabs}>
        <KindTab
          label="All"
          count={facets.data?.total}
          current={!kind}
          to={tabUrl(url.params, null)}
        />
        {KIND_ORDER.filter((k) => facets.data?.kinds[k]).map((k) => (
          <KindTab
            key={k}
            label={capitalised(KIND[k].other)}
            count={facets.data?.kinds[k]}
            current={kind === k}
            to={tabUrl(url.params, k)}
          />
        ))}
      </nav>

      <form
        role="search"
        aria-label="Inventory"
        className={styles.search}
        onSubmit={(event) => {
          event.preventDefault();
          const value = new FormData(event.currentTarget).get("q");
          url.set({ q: typeof value === "string" ? value.trim() : null });
        }}
      >
        <label className="visually-hidden" htmlFor="inventory-search">
          Search names and identifiers
        </label>
        <input
          key={q}
          id="inventory-search"
          name="q"
          type="search"
          defaultValue={q}
          placeholder="Name, IP, agent ID, ARN or any identifier"
          autoComplete="off"
        />
      </form>

      {entities.isPending && <Loading label="Loading the inventory" rows={8} />}
      {entities.isError && (
        <LoadError
          what="the inventory"
          error={entities.error}
          onRetry={() => void entities.refetch()}
        />
      )}
      {entities.isSuccess && items.length === 0 && (
        <Empty title={q ? "Nothing matches" : "No entities yet"} install={!q}>
          {q
            ? `No entity has a name or identifier containing "${q}".`
            : "Entities appear when a source reports hosts, IPs, users or images."}
        </Empty>
      )}
      {items.length > 0 && (
        <>
          <div className={styles.table}>
            <div aria-hidden className={`${styles.row} ${styles.head}`}>
              <span>Entity</span>
              <span>Kind</span>
              <span className={styles.number}>Risk</span>
              <span>Worst finding</span>
              <span className={styles.number}>Open findings</span>
              <span>Seen by</span>
              <span>Last seen</span>
            </div>
            <ul aria-label="Entities" className={styles.rows}>
              {items.map((entity) => (
                <li key={entity.id}>
                  <EntityRow entity={entity} />
                </li>
              ))}
            </ul>
          </div>
          <LoadMore
            shown={items.length}
            total={total}
            hasMore={Boolean(entities.hasNextPage)}
            isLoading={entities.isFetchingNextPage}
            onLoadMore={() => void entities.fetchNextPage()}
          />
        </>
      )}
    </div>
  );
}

function tabUrl(params: URLSearchParams, kind: EntityKind | null): string {
  const next = new URLSearchParams(params);
  if (kind) next.set("kind", kind);
  else next.delete("kind");
  const query = next.toString();
  return query ? `?${query}` : "?";
}

function KindTab({
  label,
  count,
  current,
  to,
}: {
  label: string;
  count: number | undefined;
  current: boolean;
  to: string;
}) {
  return (
    <Link
      to={to}
      replace
      className={`${styles.tab} ${current ? styles.current : ""}`}
      aria-current={current ? "page" : undefined}
    >
      {label}
      {count !== undefined && <span className={styles.count}>{formatNumber(count)}</span>}
    </Link>
  );
}

function EntityRow({ entity }: { entity: Entity }) {
  const name = entity.display_name ?? entity.id;
  return (
    <Link to={`/entities/${entity.id}`} className={`${styles.row} ${styles.link}`}>
      <span className={styles.name}>
        <KindIcon kind={entity.kind} />
        <span className={styles.mono} title={name}>
          {truncateMiddle(name, 40)}
        </span>
      </span>
      <span>{capitalised(KIND[entity.kind].one)}</span>
      <span className={`${styles.number} tabular`}>
        {formatNumber(Math.round(entity.risk_score))}
      </span>
      <span>
        {entity.worst_severity ? (
          <SeverityPill severity={entity.worst_severity} />
        ) : (
          <span className={styles.muted}>None</span>
        )}
      </span>
      <span className={`${styles.number} tabular`}>{formatNumber(entity.open_findings ?? 0)}</span>
      <span className={styles.sources}>{entity.sources.join(", ") || "None"}</span>
      <span>
        <Time value={entity.last_seen} inline />
      </span>
    </Link>
  );
}
