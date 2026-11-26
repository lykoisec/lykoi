// SPDX-License-Identifier: AGPL-3.0-or-later
/** One problem: what it is, how to fix it, what it affects and every source finding (spec 4.7). */
import { Exploitation } from "../../components/Exploitation";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams } from "react-router";

import { api, unwrap } from "../../api/client";
import { hasScope, useMe } from "../../app/session";
import { Empty, LoadError, Loading, LoadMore } from "../../components/BlockState";
import { KIND, KindIcon, kindCounts } from "../../components/EntityKind";
import { Segmented } from "../../components/Filters";
import { SeverityPill } from "../../components/SeverityPill";
import { Time } from "../../components/Time";
import { SourceText } from "../../components/SourceText";
import { plural } from "../../lib/format";
import { STANDING_WORD, standingSummary, useAffected, useProblem } from "./data";
import { problemId } from "./problem";
import { References } from "./ProblemPanel";
import styles from "./ProblemPage.module.css";

const STATUS_WORD = {
  new: "New",
  in_progress: "In progress",
  suppressed: "Suppressed",
  resolved: "Resolved",
};

export function ProblemPage() {
  const key = useParams()["*"] ?? "";
  const problem = useProblem(key);
  const affected = useAffected(key);
  const [source, setSource] = useState("all");
  const me = useMe().data;
  const allSources = useQuery({
    queryKey: ["sources", "names"],
    queryFn: async () =>
      unwrap(await api.GET("/v1/sources", { params: { query: { limit: 500 } } })),
    enabled: hasScope(me, "sources:read"),
  });

  const findings = useInfiniteQuery({
    queryKey: ["findings", { problem_key: key, source }],
    queryFn: async ({ pageParam }) =>
      unwrap(
        await api.GET("/v1/findings", {
          params: {
            query: {
              problem_key: key,
              source_id: source === "all" ? undefined : source,
              limit: 50,
              cursor: pageParam,
              count: pageParam === undefined,
            },
          },
        }),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });

  if (problem.isPending) {
    return (
      <div className={styles.page}>
        <Loading label="Loading the problem" rows={6} />
      </div>
    );
  }
  if (problem.isError) {
    return (
      <div className={styles.page}>
        <LoadError
          what="the problem"
          error={problem.error}
          onRetry={() => void problem.refetch()}
        />
      </div>
    );
  }
  const group = problem.data;
  const id = problemId(group);
  const items = findings.data?.pages.flatMap((page) => page.items) ?? [];
  // The problem's sources by name, matched to their IDs for the filter.
  const sources = (allSources.data?.items ?? [])
    .filter((s) => group.sources.includes(s.name))
    .map((s) => [s.id, s.name] as const);

  return (
    <div className={styles.page}>
      <Link to="/findings" className={styles.back}>
        Back to findings
      </Link>
      <header className={styles.header}>
        <p className={styles.meta}>
          <SeverityPill severity={group.severity} />
          <span>
            {group.sources.join(" and ")}
            {id && id !== group.title && (
              <>
                , <code>{id}</code>
              </>
            )}
            . {plural(group.findings, "finding")} on {kindCounts(group.entities_by_kind)}, first
            seen <Time value={group.first_seen} lower />
          </span>
        </p>
        <h1 className={styles.title}>{group.title}</h1>
        <Exploitation facts={group.exploitation} />
      </header>

      <div className={styles.cards}>
        <section className={styles.card}>
          <h2 className={styles.cardTitle}>What it is</h2>
          <SourceText text={group.description ?? "The source gave no description."} />
        </section>
        <section className={styles.card}>
          <h2 className={styles.cardTitle}>Why it matters here</h2>
          <p className={styles.muted}>
            {
              "It adds risk to each affected entity; their pages show how much, and any incident it is part of."
            }
          </p>
        </section>
        <section className={styles.card}>
          <h2 className={styles.cardTitle}>How to fix it</h2>
          <SourceText text={group.remediation ?? "The source gave no fix. Check its references."} />
          <References references={group.references ?? []} />
        </section>
      </div>

      <section aria-labelledby="affected" className={styles.section}>
        <h2 id="affected">Affected entities</h2>
        <p className={styles.muted}>
          {affected.data
            ? standingSummary(affected.data.entities)
            : kindCounts(group.entities_by_kind)}
          .
        </p>
        {affected.isPending && <Loading label="Loading affected entities" rows={3} />}
        {affected.data && (
          <table className={styles.table}>
            <thead>
              <tr>
                <th scope="col">Entity</th>
                <th scope="col">Kind</th>
                <th scope="col">Here</th>
                <th scope="col">First seen here</th>
              </tr>
            </thead>
            <tbody>
              {affected.data.entities.map((entity) => (
                <tr key={entity.id}>
                  <td>
                    <span className={styles.entity}>
                      <KindIcon kind={entity.kind} />
                      <Link to={`/entities/${entity.id}`} className={styles.mono}>
                        {entity.display_name ?? entity.id}
                      </Link>
                    </span>
                  </td>
                  <td>{KIND[entity.kind].one}</td>
                  <td>{STANDING_WORD[entity.status]}</td>
                  <td>
                    <Time value={entity.first} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {affected.data && !affected.data.complete && (
          <p className={styles.muted}>Showing the entities of the latest 500 findings.</p>
        )}
      </section>

      <section aria-labelledby="source-findings" className={styles.section}>
        <h2 id="source-findings">Source findings</h2>
        <p className={styles.muted}>
          Every finding Lykoi grouped into this problem, as each tool reported it.
        </p>
        {sources.length > 1 && (
          <Segmented
            label="Source"
            value={source}
            onChange={setSource}
            options={[
              { id: "all", label: "All" },
              ...sources.map(([sid, name]) => ({ id: sid, label: name })),
            ]}
          />
        )}
        {findings.isPending && <Loading label="Loading source findings" rows={5} />}
        {findings.isError && (
          <LoadError
            what="source findings"
            error={findings.error}
            onRetry={() => void findings.refetch()}
          />
        )}
        {findings.isSuccess && items.length === 0 && (
          <Empty title="No findings from this source">Pick another source above.</Empty>
        )}
        {items.length > 0 && (
          <>
            <table className={styles.table}>
              <thead>
                <tr>
                  <th scope="col">Severity</th>
                  <th scope="col">Source</th>
                  <th scope="col">As the source names it</th>
                  <th scope="col">Entity</th>
                  <th scope="col">Status</th>
                  <th scope="col">Seen</th>
                </tr>
              </thead>
              <tbody>
                {items.map((finding) => {
                  const entity = finding.entities.find((e) => e.role === "affected");
                  return (
                    <tr key={finding.id}>
                      <td>
                        <SeverityPill severity={finding.severity} />
                      </td>
                      <td>{finding.source_name ?? "Deleted source"}</td>
                      <td>
                        <Link to={`/findings/${finding.id}`}>{finding.title}</Link>
                      </td>
                      <td className={styles.mono}>{entity?.display_name ?? "None"}</td>
                      <td>{STATUS_WORD[finding.status]}</td>
                      <td>
                        <Time value={finding.last_seen} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            <LoadMore
              shown={items.length}
              total={findings.data?.pages[0]?.total}
              hasMore={Boolean(findings.hasNextPage)}
              isLoading={findings.isFetchingNextPage}
              onLoadMore={() => void findings.fetchNextPage()}
            />
          </>
        )}
      </section>

      <section className={styles.planned}>
        <h2 className={styles.cardTitle}>Ignore this rule</h2>
        <p className={styles.muted}>
          Planned: hide this problem with a reason and an expiry, recorded in the audit log. It
          needs the API to let findings be suppressed first.
        </p>
      </section>
    </div>
  );
}
