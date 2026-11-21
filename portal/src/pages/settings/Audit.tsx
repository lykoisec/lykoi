// SPDX-License-Identifier: AGPL-3.0-or-later
/** Audit log (portal spec 4.15): every API call, who made it and what happened. */
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { CircleAlert } from "lucide-react";

import { api, unwrap, type Schemas } from "../../api/client";
import { hasScope, useMe } from "../../app/session";
import { Empty, LoadError, Loading, LoadMore, NoPermission } from "../../components/BlockState";
import { MenuChip, Segmented } from "../../components/Filters";
import { Time } from "../../components/Time";
import { truncateMiddle } from "../../lib/format";
import { useUrlState } from "../../lib/url";
import { SettingsTabs } from "./SettingsTabs";
import styles from "./Settings.module.css";

type Outcome = Schemas["AuditOut"]["outcome"];
const OUTCOME_WORD: Record<Outcome, string> = {
  allowed: "Allowed",
  denied: "Denied",
  error: "Error",
};
const PERIODS = [
  { id: "24h", label: "24 hours", hours: 24 },
  { id: "7d", label: "7 days", hours: 24 * 7 },
  { id: "30d", label: "30 days", hours: 24 * 30 },
];

function since(hours: number): string {
  const now = new Date();
  now.setUTCSeconds(0, 0);
  return new Date(now.getTime() - hours * 3600_000).toISOString();
}

export function Audit() {
  const me = useMe().data;
  const url = useUrlState();
  const period = PERIODS.find((p) => p.id === url.get("period")) ?? PERIODS[0];
  const outcome = url.get("outcome") as Outcome | "";
  const tokenId = url.get("token");
  const canRead = hasScope(me, "audit:read");
  const tokens = useQuery({
    queryKey: ["tokens", "names"],
    queryFn: async () => unwrap(await api.GET("/v1/tokens", { params: { query: { limit: 500 } } })),
    enabled: hasScope(me, "tokens:admin"),
  });
  const entries = useInfiniteQuery({
    queryKey: ["audit", { period: period?.id, outcome, tokenId }],
    queryFn: async ({ pageParam }) =>
      unwrap(
        await api.GET("/v1/audit", {
          params: {
            query: {
              since: since(period?.hours ?? 24),
              outcome: outcome || undefined,
              token_id: tokenId || undefined,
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
        <SettingsTabs />
        <NoPermission what="the audit log" scope="audit:read" />
      </div>
    );
  }
  const items = entries.data?.pages.flatMap((page) => page.items) ?? [];
  return (
    <div className={styles.page}>
      <SettingsTabs />
      <h1>Audit log</h1>
      <p className={styles.lead}>
        Every API call: from the portal, the CLI, agents through MCP and the runners. Lykoi records
        who, what and the result, never request bodies or data, because they can hold secrets or
        attacker text.
      </p>
      <div className={styles.filters}>
        {tokens.data && (
          <MenuChip
            label="Token"
            options={tokens.data.items.map((t) => ({ id: t.id, label: t.name }))}
            selected={new Set(tokenId ? [tokenId] : [])}
            onChange={(next) =>
              url.set({ token: [...next].filter((id) => id !== tokenId)[0] ?? null })
            }
          />
        )}
        <MenuChip
          label="Outcome"
          options={(Object.keys(OUTCOME_WORD) as Outcome[]).map((id) => ({
            id,
            label: OUTCOME_WORD[id],
          }))}
          selected={new Set(outcome ? [outcome] : [])}
          onChange={(next) =>
            url.set({ outcome: [...next].filter((o) => o !== outcome)[0] ?? null })
          }
        />
        <Segmented
          label="Period"
          value={period?.id ?? "24h"}
          onChange={(value) => url.set({ period: value === "24h" ? null : value })}
          options={PERIODS}
        />
      </div>
      {entries.isPending && <Loading label="Loading the audit log" rows={6} />}
      {entries.isError && (
        <LoadError
          what="the audit log"
          error={entries.error}
          onRetry={() => void entries.refetch()}
        />
      )}
      {entries.isSuccess && items.length === 0 && (
        <Empty title="No calls match">
          Nothing was recorded in the last {period?.label} with these filters.
        </Empty>
      )}
      {items.length > 0 && (
        <>
          <table className={styles.table}>
            <thead>
              <tr>
                <th scope="col">Time</th>
                <th scope="col">Token</th>
                <th scope="col">Method</th>
                <th scope="col">Route</th>
                <th scope="col">Resource</th>
                <th scope="col">Status</th>
                <th scope="col">Outcome</th>
              </tr>
            </thead>
            <tbody>
              {items.map((entry) => (
                <tr key={entry.id}>
                  <td>
                    <Time value={entry.at} />
                  </td>
                  <td>
                    {entry.token_name ?? <span className={styles.muted}>No valid token</span>}
                  </td>
                  <td>
                    <code>{entry.method}</code>
                  </td>
                  <td>
                    <code>{entry.route}</code>
                  </td>
                  <td>
                    {entry.resource_id ? (
                      <code title={entry.resource_id}>{truncateMiddle(entry.resource_id, 14)}</code>
                    ) : (
                      <span className={styles.muted}>None</span>
                    )}
                  </td>
                  <td className="tabular">{entry.status}</td>
                  <td>
                    {entry.outcome === "allowed" ? (
                      "Allowed"
                    ) : (
                      <span className={styles.danger}>
                        <CircleAlert aria-hidden size={14} strokeWidth={1.5} />
                        {OUTCOME_WORD[entry.outcome]}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <LoadMore
            shown={items.length}
            hasMore={Boolean(entries.hasNextPage)}
            isLoading={entries.isFetchingNextPage}
            onLoadMore={() => void entries.fetchNextPage()}
          />
        </>
      )}
    </div>
  );
}
