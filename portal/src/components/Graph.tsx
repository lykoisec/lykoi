// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Relationships around one entity (portal spec D9): columns by kind, left to right,
 * what reaches it, the entity, what it runs or exposes. Edges are plain SVG; nodes are
 * real buttons, so the graph works with the keyboard and screen readers. No force
 * simulation: the same data always draws the same picture.
 */
import { useMemo, useState } from "react";

import type { Schemas } from "../api/client";
import { formatNumber, truncateMiddle } from "../lib/format";
import { KIND, KindIcon, type EntityKind } from "./EntityKind";
import { SEVERITY_WORD, type SeverityWord } from "./SeverityPill";
import styles from "./Graph.module.css";

export type Relationship = Schemas["RelationshipOut"];
type Summary = Schemas["EntitySummary"];

export const RELATIONSHIP_WORD: Record<Schemas["RelationshipKind"], string> = {
  has_ip: "has IP",
  runs_on: "runs on",
  runs_image: "runs image",
  belongs_to: "belongs to",
  exposes: "exposes",
  logged_into: "logged into",
  connected_to: "connected to",
};

/** Column order, left to right. */
const COLUMN_ORDER: EntityKind[] = [
  "user",
  "ip",
  "host",
  "container_image",
  "service",
  "cloud_account",
  "cloud_resource",
];

const PER_COLUMN = 6;
/** Room for one node: its circle, name and worst severity (about 88px) plus a gap. */
const SLOT = 96;
/** Space above and below the nodes' plane, for the first and last labels. */
const PLANE_INSET = 40;

interface Node {
  entity: Summary;
  relationship: Relationship;
  x: number;
  y: number;
}

interface Group {
  kind: EntityKind;
  hidden: number;
  x: number;
  y: number;
}

const WORSE_FIRST: SeverityWord[] = ["Critical", "High", "Medium", "Low", "Info", "Unknown"];

/** Lower is worse: a column shows its worst neighbours, so a critical is never in "+N more". */
function badness(entity: Summary): number {
  const word = entity.worst_severity ? SEVERITY_WORD[entity.worst_severity] : null;
  return word ? WORSE_FIRST.indexOf(word) : WORSE_FIRST.length;
}

function layout(relationships: Relationship[]) {
  const byKind = new Map<EntityKind, Relationship[]>();
  for (const r of relationships) {
    const list = byKind.get(r.entity.kind) ?? [];
    list.push(r);
    byKind.set(r.entity.kind, list);
  }
  const kinds = COLUMN_ORDER.filter((k) => byKind.has(k));
  // The centre sits between incoming and outgoing columns.
  const columns = kinds.length + 1;
  const centreIndex = Math.ceil(kinds.length / 2);
  const nodes: Node[] = [];
  const groups: Group[] = [];
  let mostSlots = 1;
  kinds.forEach((kind, i) => {
    const column = i < centreIndex ? i : i + 1;
    const x = ((column + 0.5) / columns) * 100;
    const list = (byKind.get(kind) ?? []).sort(
      (a, b) =>
        badness(a.entity) - badness(b.entity) ||
        (b.entity.open_findings ?? 0) - (a.entity.open_findings ?? 0),
    );
    const shown = list.slice(0, PER_COLUMN);
    const slots = shown.length + (list.length > PER_COLUMN ? 1 : 0);
    mostSlots = Math.max(mostSlots, slots);
    shown.forEach((relationship, j) => {
      nodes.push({ entity: relationship.entity, relationship, x, y: ((j + 0.5) / slots) * 100 });
    });
    if (list.length > PER_COLUMN) {
      groups.push({ kind, hidden: list.length - PER_COLUMN, x, y: ((slots - 0.5) / slots) * 100 });
    }
  });
  return {
    nodes,
    groups,
    centre: { x: ((centreIndex + 0.5) / columns) * 100, y: 50 },
    // Grow with the longest column, so nodes never cover each other's labels.
    minHeight: mostSlots * SLOT + PLANE_INSET,
  };
}

function tone(severity: Summary["worst_severity"]): string {
  if (!severity) return styles.none ?? "";
  const word = SEVERITY_WORD[severity];
  return styles[word.toLowerCase()] ?? styles.none ?? "";
}

export function Graph({
  centre,
  relationships,
  selected,
  onSelect,
  tall = false,
}: {
  centre: Summary;
  relationships: Relationship[];
  selected: string | null;
  onSelect: (id: string) => void;
  tall?: boolean;
}) {
  const {
    nodes,
    groups,
    centre: c,
    minHeight,
  } = useMemo(() => layout(relationships), [relationships]);
  // Read the clock once per mount, for "not seen for 7 days" edges.
  const [now] = useState(() => Date.now());
  return (
    <div className={`${styles.graph} ${tall ? styles.tall : ""}`} style={{ minHeight }}>
      <div className={styles.plane}>
        <svg className={styles.edges} viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden>
          {nodes.map((node) => {
            const stale = now - new Date(node.relationship.last_seen).getTime() > 7 * 24 * 3600_000;
            return (
              <line
                key={`${node.entity.id}-${node.relationship.kind}`}
                x1={c.x}
                y1={c.y}
                x2={node.x}
                y2={node.y}
                className={stale ? styles.stale : styles.edge}
                vectorEffect="non-scaling-stroke"
              />
            );
          })}
        </svg>
        <NodeButton
          entity={centre}
          x={c.x}
          y={c.y}
          isCentre
          isSelected={selected === centre.id}
          onPress={() => onSelect(centre.id)}
        />
        {nodes.map((node) => (
          <NodeButton
            key={`${node.entity.id}-${node.relationship.kind}`}
            entity={node.entity}
            x={node.x}
            y={node.y}
            link={RELATIONSHIP_WORD[node.relationship.kind]}
            isSelected={selected === node.entity.id}
            onPress={() => onSelect(node.entity.id)}
          />
        ))}
        {groups.map((group) => (
          <span
            key={group.kind}
            className={styles.group}
            style={{ left: `${group.x}%`, top: `${group.y}%` }}
          >
            <span className={styles.groupCircle}>+{formatNumber(group.hidden)}</span>
            <span className={styles.label}>more {KIND[group.kind].other}</span>
          </span>
        ))}
      </div>
    </div>
  );
}

function NodeButton({
  entity,
  x,
  y,
  link,
  isCentre = false,
  isSelected,
  onPress,
}: {
  entity: Summary;
  x: number;
  y: number;
  link?: string;
  isCentre?: boolean;
  isSelected: boolean;
  onPress: () => void;
}) {
  const name = entity.display_name ?? entity.id;
  const severity = entity.worst_severity ? SEVERITY_WORD[entity.worst_severity] : null;
  const shown = truncateMiddle(name, 22);
  // The node's own text is its accessible name, so it always matches what is shown;
  // the rest is added for screen readers only.
  const extra = [
    KIND[entity.kind].one,
    shown !== name ? name : null,
    link ?? "this entity",
    severity ? "worst open finding" : "no open findings",
  ]
    .filter(Boolean)
    .join(", ");
  return (
    <button
      type="button"
      className={`${styles.node} ${isCentre ? styles.centre : ""} ${isSelected ? styles.selected : ""}`}
      style={{ left: `${x}%`, top: `${y}%` }}
      aria-pressed={isSelected}
      onClick={onPress}
    >
      <span className={`${styles.circle} ${tone(entity.worst_severity)}`} aria-hidden>
        <KindIcon kind={entity.kind} size={isCentre ? 22 : 18} />
      </span>
      <span className={styles.label}>{shown}</span>
      {severity && <span className={styles.word}> {severity}</span>}
      <span className="visually-hidden">, {extra}</span>
    </button>
  );
}
