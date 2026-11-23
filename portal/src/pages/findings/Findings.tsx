// SPDX-License-Identifier: AGPL-3.0-or-later
/** Findings grouped by problem (portal spec 4.6, decision D7). */
import { Exploitation } from "../../components/Exploitation";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef } from "react";
import { Link, useNavigate } from "react-router";

import { api, unwrap, type Schemas } from "../../api/client";
import { useShortcut } from "../../app/keyboard";
import { hasScope, useMe } from "../../app/session";
import { Empty, LoadError, Loading, LoadMore, NoPermission } from "../../components/BlockState";
import { Button } from "../../components/Button";
import { kindCounts, KIND, type EntityKind } from "../../components/EntityKind";
import { MenuChip, Segmented, SeverityChip } from "../../components/Filters";
import { SeverityPill, type Severity } from "../../components/SeverityPill";
import { DetailPanel, SplitView } from "../../components/SplitView";
import { Time } from "../../components/Time";
import { formatNumber, plural } from "../../lib/format";
import { useUrlState } from "../../lib/url";
import { ProblemPanel } from "./ProblemPanel";
import { problemId, problemPath, type Group } from "./problem";
import styles from "./Findings.module.css";

const DEFAULT_PERIOD = { id: "7d", label: "7 days", hours: 24 * 7 };
const PERIODS = [
  { id: "24h", label: "24 hours", hours: 24 },
  DEFAULT_PERIOD,
  { id: "30d", label: "30 days", hours: 24 * 30 },
];

function capitalised(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}
const STATUSES = [
  { id: "open", label: "Open" },
  { id: "suppressed", label: "Suppressed" },
  { id: "resolved", label: "Resolved" },
];
const CHIP_SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

function statusQuery(selected: string[]): Schemas["FindingOut"]["status"][] {
  const statuses: Schemas["FindingOut"]["status"][] = [];
  if (selected.includes("open")) statuses.push("new", "in_progress");
  if (selected.includes("suppressed")) statuses.push("suppressed");
  if (selected.includes("resolved")) statuses.push("resolved");
  return statuses;
}

/** Since when, rounded to the hour so the query key (and cache) is stable for a while. */
function since(hours: number): string {
  const now = new Date();
  now.setUTCMinutes(0, 0, 0);
  return new Date(now.getTime() - hours * 3600_000).toISOString();
}

export function Findings() {
  const me = useMe().data;
  const url = useUrlState();
  const navigate = useNavigate();

  const period = PERIODS.find((p) => p.id === url.get("period")) ?? DEFAULT_PERIOD;
  const statuses = url.getAll("status").length ? url.getAll("status") : ["open"];
  const severities = url.getAll("severity") as Severity[];
  const sourceId = url.get("source");
  const entityKind = url.get("kind") as EntityKind | "";
  const q = url.get("q");
  const selected = url.get("selected");

  // TanStack Query compares keys by value, so a fresh object each render is fine.
  const query = {
    since: since(period.hours),
    status: statusQuery(statuses),
    severity: severities.length ? severities : undefined,
    source_id: sourceId || undefined,
    entity_kind: entityKind || undefined,
    q: q || undefined,
  };

  const groups = useInfiniteQuery({
    queryKey: ["finding-groups", query],
    queryFn: async ({ pageParam }) =>
      unwrap(
        await api.GET("/v1/findings/groups", {
          params: { query: { ...query, limit: 50, cursor: pageParam } },
        }),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled: hasScope(me, "findings:read"),
  });
  const sources = useQuery({
    queryKey: ["sources", "names"],
    queryFn: async () =>
      unwrap(await api.GET("/v1/sources", { params: { query: { limit: 500 } } })),
    enabled: hasScope(me, "sources:read"),
  });

  const items = useMemo(
    () => groups.data?.pages.flatMap((page) => page.items) ?? [],
    [groups.data],
  );
  const first = groups.data?.pages[0];
  const total = first?.total ?? 0;
  const counts = first?.severity_counts;
  const index = items.findIndex((g) => g.key === selected);

  const select = useCallback((key: string | null) => url.set({ selected: key }), [url]);

  // J and K move through the list, Enter opens the selected problem (portal spec, section 3).
  // The position lives in a ref too: the URL updates a moment later, and quick presses
  // must not read a stale one.
  const position = useRef(index);
  useEffect(() => {
    position.current = index;
  }, [index]);
  const move = useCallback(
    (step: number) => {
      if (!items.length) return;
      const target = Math.min(items.length - 1, Math.max(0, position.current + step));
      const next = items[target];
      if (next) {
        position.current = target;
        select(next.key);
        document.getElementById(`problem-${next.key}`)?.focus();
      }
    },
    [items, select],
  );
  useShortcut(
    "j",
    useCallback(() => move(1), [move]),
  );
  useShortcut(
    "k",
    useCallback(() => move(-1), [move]),
  );

  if (!hasScope(me, "findings:read")) {
    return (
      <div className={styles.page}>
        <NoPermission what="findings" scope="findings:read" />
      </div>
    );
  }

  const current = index >= 0 ? items[index] : undefined;
  const findingsTotal = items.reduce((sum, g) => sum + g.findings, 0);

  return (
    <SplitView
      list={
        <div className={styles.content}>
          <header className={styles.header}>
            <h1>Findings</h1>
            {first && (
              <p className={styles.lead}>
                {plural(total, "problem")} in the last {period.label}, grouped by CVE, check or
                rule. Worst first, then the most entities.
                {!first.next_cursor && ` ${plural(findingsTotal, "finding")} in all.`}
              </p>
            )}
          </header>

          <div className={styles.filters}>
            <Segmented
              label="Period"
              value={period.id}
              onChange={(value) =>
                url.set({ period: value === "7d" ? null : value, selected: null })
              }
              options={PERIODS}
            />
            <div className={styles.chips}>
              {CHIP_SEVERITIES.map((severity) => (
                <SeverityChip
                  key={severity}
                  severity={severity}
                  count={counts?.[severity]}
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
              <span className={styles.divider} aria-hidden />
              <MenuChip
                label="Status"
                options={STATUSES}
                selected={new Set(statuses)}
                onChange={(next) =>
                  url.set({
                    status: [...next].length === 1 && next.has("open") ? null : [...next],
                    selected: null,
                  })
                }
              />
              {sources.data && (
                <MenuChip
                  label="Source"
                  options={sources.data.items.map((s) => ({ id: s.id, label: s.name }))}
                  selected={new Set(sourceId ? [sourceId] : [])}
                  onChange={(next) =>
                    url.set({ source: [...next].filter((id) => id !== sourceId)[0] ?? null })
                  }
                />
              )}
              <MenuChip
                label="Entity kind"
                options={(Object.keys(KIND) as EntityKind[]).map((kind) => ({
                  id: kind,
                  label: capitalised(KIND[kind].other),
                }))}
                selected={new Set(entityKind ? [entityKind] : [])}
                onChange={(next) =>
                  url.set({ kind: [...next].filter((k) => k !== entityKind)[0] ?? null })
                }
              />
            </div>
            <form
              role="search"
              aria-label="Findings"
              className={styles.search}
              onSubmit={(event) => {
                event.preventDefault();
                const value = new FormData(event.currentTarget).get("q");
                url.set({ q: typeof value === "string" ? value.trim() : null, selected: null });
              }}
            >
              <label className="visually-hidden" htmlFor="findings-search">
                Search by title, CVE, rule or check ID
              </label>
              <input
                id="findings-search"
                name="q"
                type="search"
                defaultValue={q}
                placeholder="Title, CVE, rule or check ID"
                autoComplete="off"
              />
            </form>
          </div>

          {groups.isPending && <Loading label="Loading findings" rows={8} />}
          {groups.isError && (
            <LoadError what="findings" error={groups.error} onRetry={() => void groups.refetch()} />
          )}
          {groups.isSuccess && items.length === 0 && (
            <Empty
              title="No problems match"
              action={<Button onPress={() => void navigate("/findings")}>Clear the filters</Button>}
            >
              Nothing open was reported in the last {period.label} with these filters.
            </Empty>
          )}
          {items.length > 0 && (
            <>
              <div className={styles.table}>
                {/* Column labels for sighted users; each row link reads as one sentence. */}
                <div aria-hidden className={`${styles.row} ${styles.head}`}>
                  <span>Worst</span>
                  <span>Problem</span>
                  <span>Affected</span>
                  <span className={styles.number}>Occurrences</span>
                  <span>Seen</span>
                </div>
                <ul aria-label="Problems" className={styles.rows}>
                  {items.map((group) => (
                    <li key={group.key}>
                      <ProblemRow
                        group={group}
                        selected={group.key === selected}
                        to={`?${withSelected(url.params, group.key)}`}
                      />
                    </li>
                  ))}
                </ul>
              </div>
              <LoadMore
                shown={items.length}
                total={total}
                hasMore={Boolean(groups.hasNextPage)}
                isLoading={groups.isFetchingNextPage}
                onLoadMore={() => void groups.fetchNextPage()}
              />
            </>
          )}
        </div>
      }
      panel={
        current ? (
          <DetailPanel label="Problem" onClose={() => select(null)}>
            <ProblemPanel group={current} />
          </DetailPanel>
        ) : undefined
      }
    />
  );
}

function withSelected(params: URLSearchParams, key: string): string {
  const next = new URLSearchParams(params);
  next.set("selected", key);
  return next.toString();
}

function ProblemRow({ group, selected, to }: { group: Group; selected: boolean; to: string }) {
  const id = problemId(group);
  const navigate = useNavigate();
  return (
    <Link
      id={`problem-${group.key}`}
      to={to}
      replace
      className={`${styles.row} ${styles.link} ${selected ? styles.selected : ""}`}
      aria-current={selected ? "true" : undefined}
      onKeyDown={(event) => {
        if (event.key === "Enter" && selected) {
          event.preventDefault();
          void navigate(problemPath(group.key));
        }
      }}
    >
      <span>
        <SeverityPill severity={group.severity} />
      </span>
      <span className={styles.problem}>
        <span className={styles.title}>{group.title}</span>
        <span className={styles.sub}>
          <Exploitation facts={group.exploitation} compact /> {group.sources.join(", ")}
          {id && id !== group.title && (
            <>
              {group.sources.length ? ", " : ""}
              <code>{id}</code>
            </>
          )}
        </span>
      </span>
      <span>{kindCounts(group.entities_by_kind)}</span>
      <span className={`${styles.number} tabular`}>
        {formatNumber(group.findings)}
        <span className="visually-hidden">
          {group.findings === 1 ? " occurrence" : " occurrences"}
        </span>
      </span>
      <span className={styles.seen}>
        <span>
          Last: <Time value={group.last_seen} inline />
        </span>
        <span className={styles.sub}>
          First: <Time value={group.first_seen} inline />
        </span>
      </span>
    </Link>
  );
}
