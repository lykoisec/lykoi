// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Relationships around one entity (portal spec D9), as far as the chosen hops reach,
 * plus one hop around every node the user expands. Drag to move, scroll or use the
 * buttons to zoom. Selecting a node shows it in the side panel; its page opens in a
 * new tab. Positions come from lib/graphLayout: rings by hop, no force simulation.
 */
import "@xyflow/react/dist/base.css";

import {
  Controls,
  Handle,
  Position,
  ReactFlow,
  useNodesState,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import { ExternalLink, Network } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router";

import type { Schemas } from "../api/client";
import { formatNumber, plural, truncateMiddle } from "../lib/format";
import { layout, type GraphEdge, type GraphNode } from "../lib/graphLayout";
import { useEntityGraph } from "../pages/entities/data";
import { LoadError, Loading } from "./BlockState";
import { Button } from "./Button";
import { KIND, KindIcon } from "./EntityKind";
import { InlineAlert } from "./Feedback";
import { SEVERITY_WORD, SeverityPill } from "./SeverityPill";
import { Time } from "./Time";
import styles from "./Graph.module.css";

export const RELATIONSHIP_WORD: Record<Schemas["RelationshipKind"], string> = {
  belongs_to: "belongs to",
  has_ip: "has IP",
  exposes: "exposes",
  runs_on: "runs on",
  runs_image: "runs image",
  runs_as: "runs as",
  resolves_to: "resolves to",
  routes_to: "routes to",
  served_by: "served by",
  in_network: "in network",
  protected_by: "protected by",
  part_of: "part of",
  member_of: "member of",
  has_role: "has role",
  can_assume: "can assume",
  has_policy: "has policy",
  logged_into: "logged into",
  connected_to: "connected to",
  has_file: "has file",
};

const STALE_MS = 7 * 24 * 3600_000;

type NodeData = { entity: GraphNode; isRoot: boolean };
type FlowNode = Node<NodeData, "entity">;

function tone(severity: GraphNode["worst_severity"]): string {
  if (!severity) return styles.none ?? "";
  return styles[SEVERITY_WORD[severity].toLowerCase()] ?? styles.none ?? "";
}

function name(entity: Pick<GraphNode, "display_name" | "id">): string {
  return entity.display_name ?? entity.id;
}

function EntityNode({ data, selected }: NodeProps<FlowNode>) {
  const { entity, isRoot } = data;
  const severity = entity.worst_severity ? SEVERITY_WORD[entity.worst_severity] : null;
  const full = name(entity);
  const shown = truncateMiddle(full, 22);
  // The node's own text is its accessible name, so it always matches what is shown;
  // the rest is added for screen readers only.
  const extra = [
    KIND[entity.kind].one,
    shown !== full ? full : null,
    isRoot ? "this entity" : `${plural(entity.hop, "hop")} away`,
    severity ? "worst open finding" : "no open findings",
  ]
    .filter(Boolean)
    .join(", ");
  return (
    <div
      className={`${styles.node} ${isRoot ? styles.centre : ""} ${selected ? styles.selected : ""}`}
    >
      <span className={`${styles.circle} ${tone(entity.worst_severity)}`} aria-hidden>
        <KindIcon kind={entity.kind} size={isRoot ? 22 : 18} />
        {/* Edges join circle centres; the handles are only anchors. */}
        <Handle
          type="target"
          position={Position.Top}
          className={styles.anchor}
          isConnectable={false}
        />
        <Handle
          type="source"
          position={Position.Top}
          className={styles.anchor}
          isConnectable={false}
        />
      </span>
      <span className={styles.label}>{shown}</span>
      {severity && <span className={styles.word}> {severity}</span>}
      <span className="visually-hidden">, {extra}</span>
    </div>
  );
}

const NODE_TYPES = { entity: EntityNode };

export function Graph({
  root,
  depth,
  tall = false,
}: {
  root: Schemas["EntitySummary"];
  depth: number;
  tall?: boolean;
}) {
  const [expanded, setExpanded] = useState<string[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  // Read the clock once per mount, for "not seen for 7 days" edges.
  const [now] = useState(() => Date.now());
  const result = useEntityGraph(root.id, depth, expanded);
  const graph = result.graph;

  // React Flow owns which node is selected; the side panel only follows it. Placing
  // nodes never depends on the selection, so selecting cannot set off a re-layout.
  const placed = useMemo(() => {
    if (!graph) return [] as FlowNode[];
    const byId = new Map(graph.nodes.map((n) => [n.id, n]));
    return layout(root.id, graph).flatMap((p) => {
      const entity = byId.get(p.id);
      if (!entity) return [];
      const isRoot = p.id === root.id;
      return [
        {
          id: p.id,
          type: "entity",
          position: { x: p.x, y: p.y },
          data: { entity, isRoot },
          ariaRole: "button",
        } satisfies FlowNode,
      ];
    });
  }, [graph, root.id]);

  const edges = useMemo(() => {
    if (!graph) return [] as Edge[];
    const byId = new Map(graph.nodes.map((n) => [n.id, n]));
    return graph.edges.map((e): Edge => {
      const touches = e.source === selected || e.target === selected;
      const stale = now - new Date(e.last_seen).getTime() > STALE_MS;
      return {
        id: `${e.kind}|${e.source}|${e.target}`,
        source: e.source,
        target: e.target,
        type: "straight",
        className: `${stale ? styles.stale : styles.edge} ${touches ? styles.near : ""}`,
        label: touches ? RELATIONSHIP_WORD[e.kind] : undefined,
        focusable: false,
        selectable: false,
        ariaLabel: `${name(byId.get(e.source) ?? root)} ${RELATIONSHIP_WORD[e.kind]} ${name(byId.get(e.target) ?? root)}`,
      };
    });
  }, [graph, root, selected, now]);

  const [nodes, setNodes, onNodesChange] = useNodesState<FlowNode>([]);
  // When the graph grows, keep where the user dragged a node and what is selected.
  useEffect(() => {
    setNodes((current) => {
      const before = new Map(current.map((n) => [n.id, n]));
      return placed.map((n) => {
        const old = before.get(n.id);
        return old ? { ...n, position: old.position, selected: old.selected } : n;
      });
    });
  }, [placed, setNodes]);
  // aria-pressed tells screen readers which node the panel shows.
  useEffect(() => {
    setNodes((current) =>
      current.map((n) =>
        n.domAttributes?.["aria-pressed"] === (n.id === selected)
          ? n
          : { ...n, domAttributes: { "aria-pressed": n.id === selected } },
      ),
    );
  }, [placed, selected, setNodes]);
  // React Flow asks for a stable callback here.
  const onSelectionChange = useCallback(({ nodes: chosen }: { nodes: Node[] }) => {
    setSelected(chosen[0]?.id ?? null);
  }, []);

  if (result.isPending) {
    return <Loading label="Loading the graph" rows={3} />;
  }
  if (result.error || !graph) {
    return <LoadError what="the graph" error={result.error} onRetry={result.refetch} />;
  }

  const focus = graph.nodes.find((n) => n.id === selected) ?? null;
  return (
    <div className={`${styles.layout} ${tall ? styles.tall : ""}`}>
      <div className={styles.graph}>
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={NODE_TYPES}
          onNodesChange={onNodesChange}
          // A click, or Enter or Space on a focused node, selects it.
          onSelectionChange={onSelectionChange}
          nodeOrigin={[0.5, 0.2]}
          fitView
          fitViewOptions={{ padding: 0.15, maxZoom: 1.2 }}
          minZoom={0.1}
          maxZoom={2}
          nodesConnectable={false}
          edgesFocusable={false}
          deleteKeyCode={null}
          selectionKeyCode={null}
          multiSelectionKeyCode={null}
          ariaLabelConfig={{
            "node.a11yDescription.default":
              "Press Enter or Space to show this entity in the side panel.",
          }}
          aria-label={`Relationships of ${name(graph.nodes[0] ?? { ...root, hop: 0 })}`}
        >
          <Controls showInteractive={false} className={styles.controls} />
        </ReactFlow>
      </div>
      <aside className={styles.panel} aria-label="Selected entity">
        <p className={styles.count}>
          {plural(graph.nodes.length, "entity", "entities")},{" "}
          {plural(graph.edges.length, "relationship")}
        </p>
        {graph.truncated && (
          <InlineAlert tone="info" title="Not every entity is drawn">
            More are in reach than the graph holds, so it keeps the worst. Use fewer hops, or show
            the relationships of single entities.
          </InlineAlert>
        )}
        {result.expandError && (
          <InlineAlert title="Couldn't load more relationships.">
            {result.expandError.message}
          </InlineAlert>
        )}
        {focus ? (
          <Selected
            entity={focus}
            isRoot={focus.id === root.id}
            edges={graph.edges}
            names={new Map(graph.nodes.map((n) => [n.id, name(n)]))}
            isExpanded={expanded.includes(focus.id)}
            isExpanding={result.expanding}
            onExpand={() => setExpanded((list) => [...list, focus.id])}
          />
        ) : (
          <p className={styles.hint}>
            <Network aria-hidden size={16} strokeWidth={1.5} /> Select an entity to see it here.
            Drag to move around; scroll or use the buttons to zoom.
          </p>
        )}
      </aside>
    </div>
  );
}

const SHOWN_LINKS = 6;

function Selected({
  entity,
  isRoot,
  edges,
  names,
  isExpanded,
  isExpanding,
  onExpand,
}: {
  entity: GraphNode;
  isRoot: boolean;
  edges: GraphEdge[];
  names: Map<string, string>;
  isExpanded: boolean;
  isExpanding: boolean;
  onExpand: () => void;
}) {
  const links = edges.filter((e) => e.source === entity.id || e.target === entity.id);
  return (
    <div className={styles.selectedInfo}>
      <p className={styles.kind}>
        <KindIcon kind={entity.kind} /> {KIND[entity.kind].one}
        {isRoot ? ", this entity" : `, ${plural(entity.hop, "hop")} away`}
      </p>
      <h3 className={styles.name}>{name(entity)}</h3>
      <p className={styles.findings}>
        {entity.worst_severity ? (
          <>
            <SeverityPill severity={entity.worst_severity} />{" "}
            {plural(entity.open_findings ?? 0, "open finding")}
          </>
        ) : (
          "No open findings"
        )}
      </p>
      <dl className={styles.facts}>
        <dt>Risk score</dt>
        <dd className="tabular">{formatNumber(entity.risk_score)}</dd>
        <dt>Sources</dt>
        <dd>{entity.sources.length ? entity.sources.join(", ") : "None"}</dd>
        <dt>Last seen</dt>
        <dd>
          <Time value={entity.last_seen} />
        </dd>
      </dl>
      {links.length > 0 && (
        <ul className={styles.links}>
          {links.slice(0, SHOWN_LINKS).map((e) => {
            const outgoing = e.source === entity.id;
            const other = names.get(outgoing ? e.target : e.source) ?? "";
            return (
              <li key={`${e.kind}|${e.source}|${e.target}`}>
                {outgoing ? (
                  <>
                    {RELATIONSHIP_WORD[e.kind]} <span className={styles.mono}>{other}</span>
                  </>
                ) : (
                  <>
                    <span className={styles.mono}>{other}</span> {RELATIONSHIP_WORD[e.kind]} it
                  </>
                )}
              </li>
            );
          })}
          {links.length > SHOWN_LINKS && (
            <li className={styles.more}>
              and {formatNumber(links.length - SHOWN_LINKS)} more in the graph
            </li>
          )}
        </ul>
      )}
      <div className={styles.actions}>
        {!isRoot && (
          <Button onPress={onExpand} isDisabled={isExpanded}>
            {!isExpanded
              ? "Show its relationships"
              : isExpanding
                ? "Loading relationships"
                : `All ${plural(links.length, "relationship")} shown`}
          </Button>
        )}
        <Link
          to={`/entities/${entity.id}`}
          target="_blank"
          rel="noopener noreferrer"
          className={styles.open}
        >
          <ExternalLink aria-hidden size={16} strokeWidth={1.5} />
          Open details in a new tab
        </Link>
      </div>
    </div>
  );
}
