// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The entity graph's data and picture, kept pure so it is tested without a browser.
 * Graphs from the API (the root's, then one per expanded node) are merged, hops are
 * counted again from the root, and nodes are laid out in rings: the root in the
 * centre, one ring per hop, each node next to the one that brought it in. No force
 * simulation: the same data always draws the same picture.
 */
import type { Schemas } from "../api/client";
import { SEVERITY_WORD, type SeverityWord } from "../components/SeverityPill";

export type GraphNode = Schemas["GraphNode"];
export type GraphEdge = Schemas["GraphEdge"];
export interface Merged {
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated: boolean;
}

const KIND_ORDER: GraphNode["kind"][] = [
  "user",
  "ip",
  "host",
  "container_image",
  "service",
  "cloud_account",
  "cloud_resource",
];
const WORSE_FIRST: SeverityWord[] = ["Critical", "High", "Medium", "Low", "Info", "Unknown"];

/** Lower is worse, so the worst nodes of a ring sit together and are found first. */
export function badness(node: Pick<GraphNode, "worst_severity">): number {
  const word = node.worst_severity ? SEVERITY_WORD[node.worst_severity] : null;
  return word ? WORSE_FIRST.indexOf(word) : WORSE_FIRST.length;
}

function edgeKey(edge: GraphEdge): string {
  return `${edge.kind}|${edge.source}|${edge.target}`;
}

/** One graph from several answers; hops are counted from ``root`` over every edge. */
export function merge(root: string, graphs: Schemas["EntityGraph"][]): Merged {
  const nodes = new Map<string, GraphNode>();
  const edges = new Map<string, GraphEdge>();
  for (const graph of graphs) {
    for (const node of graph.nodes) nodes.set(node.id, node);
    for (const edge of graph.edges) edges.set(edgeKey(edge), edge);
  }
  const neighbours = new Map<string, string[]>();
  for (const edge of edges.values()) {
    if (!nodes.has(edge.source) || !nodes.has(edge.target)) continue;
    neighbours.set(edge.source, [...(neighbours.get(edge.source) ?? []), edge.target]);
    neighbours.set(edge.target, [...(neighbours.get(edge.target) ?? []), edge.source]);
  }
  const hops = new Map<string, number>([[root, 0]]);
  let frontier = [root];
  while (frontier.length) {
    const next: string[] = [];
    for (const id of frontier) {
      for (const other of neighbours.get(id) ?? []) {
        if (!hops.has(other)) {
          hops.set(other, (hops.get(id) ?? 0) + 1);
          next.push(other);
        }
      }
    }
    frontier = next;
  }
  return {
    // A node nothing joins to the root any more is left out.
    nodes: [...nodes.values()]
      .filter((n) => hops.has(n.id))
      .map((n) => ({ ...n, hop: hops.get(n.id) ?? 0 })),
    edges: [...edges.values()].filter((e) => hops.has(e.source) && hops.has(e.target)),
    truncated: graphs.some((g) => g.truncated),
  };
}

/** Room along a ring for one node and its label. */
const ARC = 170;
/** Distance between rings when they are not crowded. */
const RING = 240;

export interface Placed {
  id: string;
  x: number;
  y: number;
}

/** Positions for every node, with the root at (0, 0). */
export function layout(root: string, graph: Merged): Placed[] {
  const byHop = new Map<number, GraphNode[]>();
  for (const node of graph.nodes) {
    byHop.set(node.hop, [...(byHop.get(node.hop) ?? []), node]);
  }
  const neighbours = new Map<string, string[]>();
  for (const edge of graph.edges) {
    neighbours.set(edge.source, [...(neighbours.get(edge.source) ?? []), edge.target]);
    neighbours.set(edge.target, [...(neighbours.get(edge.target) ?? []), edge.source]);
  }
  const angle = new Map<string, number>([[root, 0]]);
  const placed: Placed[] = [{ id: root, x: 0, y: 0 }];
  let radius = 0;
  const hops = [...byHop.keys()].filter((h) => h > 0).sort((a, b) => a - b);
  for (const hop of hops) {
    const ring = byHop.get(hop) ?? [];
    // Each node follows the inner node that brought it in, then kind, then the worst.
    const parentAngle = (node: GraphNode) =>
      Math.min(
        ...(neighbours.get(node.id) ?? [])
          .map((other) => angle.get(other))
          .filter((a): a is number => a !== undefined),
        Number.POSITIVE_INFINITY,
      );
    const sorted = [...ring].sort(
      (a, b) =>
        parentAngle(a) - parentAngle(b) ||
        KIND_ORDER.indexOf(a.kind) - KIND_ORDER.indexOf(b.kind) ||
        badness(a) - badness(b) ||
        (b.open_findings ?? 0) - (a.open_findings ?? 0) ||
        a.id.localeCompare(b.id),
    );
    radius = Math.max(radius + RING, (sorted.length * ARC) / (2 * Math.PI));
    sorted.forEach((node, i) => {
      // Start at the top and go clockwise.
      const a = (i / sorted.length) * 2 * Math.PI;
      angle.set(node.id, a);
      placed.push({
        id: node.id,
        x: Math.round(radius * Math.sin(a)),
        y: Math.round(-radius * Math.cos(a)),
      });
    });
  }
  return placed;
}
