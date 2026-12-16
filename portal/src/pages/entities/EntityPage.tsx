// SPDX-License-Identifier: AGPL-3.0-or-later
/** Entity 360 (portal spec 4.10, decision D8): one page with everything about one entity. */
import { useQuery } from "@tanstack/react-query";
import { Maximize2, Minimize2, Network, Table } from "lucide-react";
import { useLayoutEffect, useState } from "react";
import { Dialog, Heading, Modal, ModalOverlay } from "react-aria-components";
import { Link, useNavigate, useParams } from "react-router";

import { api, isMissing, unwrap, type Schemas } from "../../api/client";
import { hasScope, useMe } from "../../app/session";
import { LoadError, Loading } from "../../components/BlockState";
import { Button } from "../../components/Button";
import { KIND, KindIcon } from "../../components/EntityKind";
import { InlineAlert } from "../../components/Feedback";
import { TextField } from "../../components/Fields";
import { Segmented } from "../../components/Filters";
import { Graph, RELATIONSHIP_WORD } from "../../components/Graph";
import { RiskBreakdown } from "../../components/RiskBreakdown";
import { SeverityPill } from "../../components/SeverityPill";
import { ExternalLinks } from "../../components/ExternalLinks";
import { TechnicalValue } from "../../components/TechnicalValue";
import { Time } from "../../components/Time";
import { formatNumber, plural } from "../../lib/format";
import { useUrlState } from "../../lib/url";
import {
  useDismiss,
  useEntity,
  useEntityFindings,
  useMerge,
  useMerges,
  useSuggestions,
  useUndoMerge,
} from "./data";
import styles from "./EntityPage.module.css";
import NotFoundPage from "./EntityNotFound";

type Detail = Schemas["EntityDetail"];

const DOMAIN_WORD: Record<Schemas["RiskContributionOut"]["domain"], string> = {
  endpoint: "Endpoint",
  cloud: "Cloud",
  vulnerability: "Vulnerability",
  identity: "Identity",
  network: "Network",
  threat_intel: "Threat intelligence",
};

function capitalised(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function EntityPage() {
  const id = useParams().entityId ?? "";
  const entity = useEntity(id);
  const url = useUrlState();

  if (entity.isPending) {
    return (
      <div className={styles.page}>
        <Loading label="Loading the entity" rows={6} />
      </div>
    );
  }
  if (entity.isError) {
    if (isMissing(entity.error)) {
      return <NotFoundPage />;
    }
    return (
      <div className={styles.page}>
        <LoadError what="the entity" error={entity.error} onRetry={() => void entity.refetch()} />
      </div>
    );
  }
  if (url.get("view") === "graph") {
    return <FullScreenGraph entity={entity.data} />;
  }
  return <Dossier entity={entity.data} requestedId={id} />;
}

function Dossier({ entity, requestedId }: { entity: Detail; requestedId: string }) {
  const me = useMe().data;
  const canWrite = hasScope(me, "incidents:write");
  const name = entity.display_name ?? entity.id;
  const [merging, setMerging] = useState(false);

  return (
    <div className={styles.page}>
      <Link to="/entities" className={styles.back}>
        Back to inventory
      </Link>
      {requestedId !== entity.id && <MergedBanner requestedId={requestedId} entity={entity} />}

      <header className={styles.header}>
        <p className={styles.meta}>
          <KindIcon kind={entity.kind} /> {capitalised(KIND[entity.kind].one)}.{" "}
          {entity.sources.length
            ? `Seen by ${entity.sources.join(", ")}.`
            : "No source names it now."}{" "}
          First seen <Time value={entity.first_seen} lower />, last seen{" "}
          <Time value={entity.last_seen} lower />
        </p>
        <div className={styles.titleRow}>
          <h1 className={styles.title}>
            <TechnicalValue value={name} max={60} />
          </h1>
          <div className={styles.titleActions}>
            <ExternalLinks links={entity.external_links ?? []} />
            {canWrite && <Button onPress={() => setMerging(true)}>Merge with…</Button>}
          </div>
        </div>
      </header>

      <div className={styles.columns}>
        <div className={styles.left}>
          <section aria-labelledby="risk" className={styles.card}>
            <h2 id="risk" className={styles.cardTitle}>
              Risk
            </h2>
            <RiskBreakdown
              score={entity.risk_score}
              lines={Object.entries(
                entity.risk.reduce<Record<string, number>>((sums, c) => {
                  sums[c.domain] = (sums[c.domain] ?? 0) + c.points;
                  return sums;
                }, {}),
              ).map(([domain, points]) => ({
                label: DOMAIN_WORD[domain as keyof typeof DOMAIN_WORD],
                points,
              }))}
            />
          </section>
          <section aria-labelledby="identifiers" className={styles.card}>
            <h2 id="identifiers" className={styles.cardTitle}>
              Identifiers
            </h2>
            <p className={styles.muted}>Strong ones merge entities; weak ones only suggest it.</p>
            <ul className={styles.identifiers}>
              {entity.identifiers.map((identifier) => (
                <li key={`${identifier.scheme}:${identifier.value}`}>
                  <span className={styles.scheme}>{identifier.scheme}</span>
                  <TechnicalValue value={identifier.value} max={34} />
                  <span className={identifier.strength === "strong" ? styles.strong : styles.weak}>
                    {identifier.strength === "strong" ? "Strong" : "Weak"}
                  </span>
                </li>
              ))}
            </ul>
          </section>
        </div>

        <div className={styles.right}>
          <Suggestions entity={entity} canWrite={canWrite} />
          <Findings entity={entity} />
          <Relationships entity={entity} />
          <MergeHistory entity={entity} canWrite={canWrite} />
        </div>
      </div>
      {merging && <MergeDialog entity={entity} onClose={() => setMerging(false)} />}
    </div>
  );
}

function MergedBanner({ requestedId, entity }: { requestedId: string; entity: Detail }) {
  const merges = useMerges(requestedId);
  const undo = useUndoMerge();
  const navigate = useNavigate();
  const merge = merges.data?.find((m) => m.merged_id === requestedId && !m.undone_at);
  return (
    <InlineAlert
      tone="info"
      title={`The entity at this address was merged into ${entity.display_name ?? entity.id}`}
      action={
        merge && (
          <Button
            onPress={() =>
              undo.mutate(merge.id, { onSuccess: () => void navigate(`/entities/${requestedId}`) })
            }
            isWorking={undo.isPending}
            workingLabel="Undoing merge"
          >
            Undo merge
          </Button>
        )
      }
    >
      {merge
        ? merge.reason === "identifier"
          ? `Both held the strong identifier ${merge.scheme}, so Lykoi merged them.`
          : "Someone merged them by hand."
        : "This page shows the entity it became."}
    </InlineAlert>
  );
}

function Suggestions({ entity, canWrite }: { entity: Detail; canWrite: boolean }) {
  const suggestions = useSuggestions(entity.id);
  const merge = useMerge(entity.id);
  const dismiss = useDismiss(entity.id);
  if (!suggestions.data?.length) return null;
  return (
    <section aria-labelledby="decision" className={`${styles.card} ${styles.decision}`}>
      <h2 id="decision" className={styles.cardTitle}>
        Needs a decision
      </h2>
      {suggestions.data.map((s) => (
        <div key={s.entity.id} className={styles.suggestion}>
          <p>
            Possibly the same {KIND[entity.kind].one}:{" "}
            <Link to={`/entities/${s.entity.id}`} className={styles.mono}>
              {s.entity.display_name ?? s.entity.id}
            </Link>{" "}
            shares {s.shared.map((i) => `${i.scheme} ${i.value}`).join(", ")} with this one. Weak
            identifiers never merge on their own.
          </p>
          {canWrite && (
            <div className={styles.actions}>
              <Link to={`/entities/${s.entity.id}`}>Compare</Link>
              <Button
                variant="strong"
                onPress={() => merge.mutate(s.entity.id)}
                isWorking={merge.isPending && merge.variables === s.entity.id}
                workingLabel="Merging"
              >
                Merge into this {KIND[entity.kind].one}
              </Button>
              <Button
                variant="quiet"
                onPress={() => dismiss.mutate(s.entity.id)}
                isWorking={dismiss.isPending && dismiss.variables === s.entity.id}
                workingLabel="Dismissing"
              >
                Not the same
              </Button>
            </div>
          )}
        </div>
      ))}
    </section>
  );
}

function Findings({ entity }: { entity: Detail }) {
  const me = useMe().data;
  const canRead = hasScope(me, "findings:read");
  const findings = useEntityFindings(entity.id, canRead);
  return (
    <section aria-labelledby="findings" className={styles.card}>
      <h2 id="findings" className={styles.cardTitle}>
        Findings
      </h2>
      {!canRead && (
        <p className={styles.muted}>{"This token can’t read findings (findings:read)."}</p>
      )}
      {canRead && (
        <p className={styles.muted}>
          {entity.open_findings
            ? `${plural(entity.open_findings, "open finding")}, the worst ${entity.worst_severity ?? "unknown"}.`
            : "No open findings."}
        </p>
      )}
      {findings.data && findings.data.items.length > 0 && (
        <ul className={styles.findings}>
          {findings.data.items.map((finding) => (
            <li key={finding.id}>
              <SeverityPill severity={finding.severity} />
              <Link to={`/findings/${finding.id}`} className={styles.findingTitle}>
                {finding.title}
              </Link>
              <span className={styles.muted}>{finding.source_name ?? "Deleted source"}</span>
              <Time value={finding.last_seen} />
            </li>
          ))}
        </ul>
      )}
      {findings.data?.total !== undefined &&
        findings.data.total !== null &&
        findings.data.total > 5 && (
          <p className={styles.muted}>
            The worst 5 of {formatNumber(findings.data.total)}. The rest are on each problem page.
          </p>
        )}
    </section>
  );
}

function Relationships({ entity }: { entity: Detail }) {
  const url = useUrlState();
  const view = url.get("graph") === "list" ? "list" : "graph";
  const depth = hopsOf(url.get("hops"));
  return (
    <section aria-labelledby="relationships" className={styles.card}>
      <div className={styles.cardHead}>
        <h2 id="relationships" className={styles.cardTitle}>
          Relationships
        </h2>
        <div className={styles.toolbar}>
          <Segmented
            label="Relationships view"
            value={view}
            onChange={(value) => url.set({ graph: value === "list" ? "list" : null })}
            options={[
              { id: "graph", label: "Graph" },
              { id: "list", label: "List" },
            ]}
          />
          {view === "graph" && <Hops value={depth} onChange={(hops) => url.set({ hops })} />}
          <Link
            to={depth > 1 ? `?view=graph&hops=${String(depth)}` : "?view=graph"}
            className={styles.toolLink}
          >
            <Maximize2 aria-hidden size={16} strokeWidth={1.5} />
            Full screen
          </Link>
        </div>
      </div>
      {entity.relationships.length === 0 ? (
        <p className={styles.muted}>No source reports a relationship for this entity yet.</p>
      ) : view === "list" ? (
        <RelationshipTable entity={entity} />
      ) : (
        <>
          {/* A new depth starts a new picture: nothing expanded, fitted to the view. */}
          <Graph key={`${entity.id}-${String(depth)}`} root={entity} depth={depth} />
          <Legend />
        </>
      )}
    </section>
  );
}

const HOPS = ["1", "2", "3"];

function hopsOf(value: string | null): number {
  return value && HOPS.includes(value) ? Number(value) : 1;
}

function Hops({ value, onChange }: { value: number; onChange: (hops: string | null) => void }) {
  return (
    <Segmented
      label="Hops from this entity"
      value={String(value)}
      onChange={(hops) => onChange(hops === "1" ? null : hops)}
      options={HOPS.map((h) => ({ id: h, label: h === "1" ? "1 hop" : `${h} hops` }))}
    />
  );
}

function Legend() {
  return (
    <p className={styles.legend}>
      <Network aria-hidden size={14} strokeWidth={1.5} /> Circle colour and the word under the name:
      worst open finding. Grey circle: no open findings. Dashed line: not seen for 7 days or more.
    </p>
  );
}

function RelationshipTable({ entity }: { entity: Detail }) {
  return (
    <table className={styles.table}>
      <thead>
        <tr>
          <th scope="col">Entity</th>
          <th scope="col">Kind</th>
          <th scope="col">Link</th>
          <th scope="col">Worst finding</th>
          <th scope="col">Last seen</th>
        </tr>
      </thead>
      <tbody>
        {entity.relationships.map((r) => (
          <tr key={`${r.entity.id}-${r.kind}-${r.direction}`}>
            <td>
              <Link to={`/entities/${r.entity.id}`} className={styles.mono}>
                {r.entity.display_name ?? r.entity.id}
              </Link>
            </td>
            <td>{capitalised(KIND[r.entity.kind].one)}</td>
            <td>
              {r.direction === "outgoing" ? "" : "← "}
              {RELATIONSHIP_WORD[r.kind]}
            </td>
            <td>
              {r.entity.worst_severity ? (
                <SeverityPill severity={r.entity.worst_severity} />
              ) : (
                "None"
              )}
            </td>
            <td>
              <Time value={r.last_seen} />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function MergeHistory({ entity, canWrite }: { entity: Detail; canWrite: boolean }) {
  const merges = useMerges(entity.id);
  const undo = useUndoMerge();
  if (!merges.data?.length) return null;
  return (
    <section aria-labelledby="merges" className={styles.card}>
      <h2 id="merges" className={styles.cardTitle}>
        Merge history
      </h2>
      <ul className={styles.merges}>
        {merges.data.map((merge) => (
          <li key={merge.id}>
            <span>
              <span className={styles.mono}>{merge.merged_name ?? merge.merged_id}</span> merged
              into <span className={styles.mono}>{merge.survivor_name ?? merge.survivor_id}</span>{" "}
              {merge.reason === "identifier"
                ? `(shared ${merge.scheme ?? "strong identifier"})`
                : "(by hand)"}
              , <Time value={merge.merged_at} />
              {merge.undone_at && (
                <>
                  . Undone <Time value={merge.undone_at} />
                </>
              )}
            </span>
            {canWrite && !merge.undone_at && (
              <Button
                variant="secondary"
                onPress={() => undo.mutate(merge.id)}
                isWorking={undo.isPending && undo.variables === merge.id}
                workingLabel="Undoing merge"
              >
                Undo merge
              </Button>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}

function MergeDialog({ entity, onClose }: { entity: Detail; onClose: () => void }) {
  const [q, setQ] = useState("");
  const merge = useMerge(entity.id);
  const results = useQuery({
    queryKey: ["entities", "merge-search", entity.kind, q],
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/entities", {
          params: { query: { kind: entity.kind, q, sort: "last_seen", limit: 10 } },
        }),
      ),
    enabled: q.trim().length > 1,
  });
  const others = results.data?.items.filter((e) => e.id !== entity.id) ?? [];
  const kind = KIND[entity.kind].one;
  return (
    <ModalOverlay
      isOpen
      isDismissable
      onOpenChange={(open) => !open && onClose()}
      className={styles.overlay}
    >
      <Modal className={styles.modal}>
        <Dialog className={styles.dialog}>
          <Heading slot="title" className={styles.cardTitle}>
            Merge another {kind} into {entity.display_name ?? "this one"}
          </Heading>
          <p className={styles.muted}>
            Its identifiers, relationships and findings move here. The merge is recorded and can be
            undone.
          </p>
          {/* React Aria's dialog moves focus into it on open; no autoFocus needed. */}
          <TextField label={`Find the ${kind}`} value={q} onChange={setQ} mono />
          <ul className={styles.results}>
            {others.map((other) => (
              <li key={other.id}>
                <span className={styles.mono}>{other.display_name ?? other.id}</span>
                <span className={styles.muted}>{other.sources.join(", ")}</span>
                <Button
                  variant="strong"
                  onPress={() => merge.mutate(other.id, { onSuccess: onClose })}
                  isWorking={merge.isPending && merge.variables === other.id}
                  workingLabel="Merging"
                >
                  Merge it here
                </Button>
              </li>
            ))}
            {results.isSuccess && others.length === 0 && (
              <li className={styles.muted}>No other {kind} matches.</li>
            )}
          </ul>
          <div className={styles.actions}>
            <Button onPress={onClose}>Cancel</Button>
          </div>
        </Dialog>
      </Modal>
    </ModalOverlay>
  );
}

function FullScreenGraph({ entity }: { entity: Detail }) {
  const url = useUrlState();
  const depth = hopsOf(url.get("hops"));
  const navigate = useNavigate();
  const name = entity.display_name ?? entity.id;
  // A layout effect, so Esc works from the first frame the full screen is visible.
  useLayoutEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") void navigate(`/entities/${entity.id}`);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [navigate, entity.id]);
  return (
    <div className={styles.full}>
      <div className={styles.fullHead}>
        <h1 className={styles.cardTitle}>Relationships of {name}</h1>
        <div className={styles.toolbar}>
          <Hops value={depth} onChange={(hops) => url.set({ hops })} />
          <Button
            icon={<Minimize2 size={16} strokeWidth={1.5} />}
            onPress={() => void navigate(`/entities/${entity.id}`)}
          >
            Exit full screen
          </Button>
        </div>
      </div>
      <Graph key={`${entity.id}-${String(depth)}`} root={entity} depth={depth} tall />
      <Legend />
      <Link to={`/entities/${entity.id}?graph=list`} className={styles.toolLink}>
        <Table aria-hidden size={16} strokeWidth={1.5} /> Same data as a list
      </Link>
    </div>
  );
}
