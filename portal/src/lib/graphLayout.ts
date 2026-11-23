// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The entity graph's data and picture, kept pure so it is tested without a browser.
 * Graphs from the API (the root's, then one per expanded node) are merged, hops are
 * counted again from the root, plain members of a container are grouped, and Dagre
 * lays the rest out in layers, left to right, the way the relationships go. No force
 * simulation: the same data always draws the same picture.
 */
import dagre from "@dagrejs/dagre";

import type { Schemas } from "../api/client";
import { KIND_ORDER } from "../components/EntityKind";
import { SEVERITY_WORD, type SeverityWord } from "../components/SeverityPill";

export type GraphNode = Schemas["GraphNode"];
export type GraphEdge = Schemas["GraphEdge"];
export interface Merged {
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated: boolean;
}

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

/** Relationships that say where something lives, not what it does: drawn faint, and
 * never what decides how the graph reads. */
export const CONTAINMENT = new Set<GraphEdge["kind"]>(["belongs_to", "part_of"]);
/** Leaves that only belong to one container group from this many; other leaves (fifty
 * addresses that connected to one host) from GROUP_OTHERS, so a host's ports stay apart. */
const GROUP_FROM = 4;
const GROUP_OTHERS = 12;

export interface Group {
  id: string;
  /** The one entity every member is joined to, and how. */
  container: string;
  kind: GraphNode["kind"];
  relationship: GraphEdge["kind"];
  /** Whether the members are the relationship's source (they belong to, connect to). */
  outward: boolean;
  members: GraphNode[];
}

export interface Drawn {
  nodes: GraphNode[];
  groups: Group[];
  edges: GraphEdge[];
}

/**
 * What to draw. A leaf, an entity whose only relationship joins it to one other, joins
 * its kind's group there: "+34 cloud resources" in an account, "+52 IPs" that connected
 * to a host. Groups open on request. Everything on a path stays its own node.
 */
export function group(root: string, graph: Merged, open: ReadonlySet<string> = new Set()): Drawn {
  const edgesOf = new Map<string, GraphEdge[]>();
  for (const edge of graph.edges) {
    for (const end of [edge.source, edge.target]) {
      edgesOf.set(end, [...(edgesOf.get(end) ?? []), edge]);
    }
  }
  const candidates = new Map<string, GraphNode[]>();
  for (const node of graph.nodes) {
    const only = edgesOf.get(node.id) ?? [];
    if (node.id === root || only.length !== 1 || !only[0]) continue;
    const edge = only[0];
    const outward = edge.source === node.id;
    const other = outward ? edge.target : edge.source;
    const key = `group:${other}:${node.kind}:${edge.kind}:${outward ? "out" : "in"}`;
    candidates.set(key, [...(candidates.get(key) ?? []), node]);
  }
  const groups: Group[] = [];
  const grouped = new Map<string, string>();
  for (const [id, members] of [...candidates].sort(([a], [b]) => a.localeCompare(b))) {
    const [, container = "", kind, relationship, way] = id.split(":");
    const threshold = CONTAINMENT.has(relationship as GraphEdge["kind"])
      ? GROUP_FROM
      : GROUP_OTHERS;
    if (members.length < threshold || open.has(id) || !kind || !relationship) continue;
    groups.push({
      id,
      container,
      kind: kind as GraphNode["kind"],
      relationship: relationship as GraphEdge["kind"],
      outward: way === "out",
      members,
    });
    for (const member of members) grouped.set(member.id, id);
  }
  const edges = graph.edges.filter((e) => !grouped.has(e.source) && !grouped.has(e.target));
  for (const g of groups) {
    edges.push({
      source: g.outward ? g.id : g.container,
      target: g.outward ? g.container : g.id,
      kind: g.relationship,
      first_seen: g.members[0]?.first_seen ?? "",
      last_seen: g.members.reduce((a, m) => (m.last_seen > a ? m.last_seen : a), ""),
    });
  }
  return { nodes: graph.nodes.filter((n) => !grouped.has(n.id)), groups, edges };
}

/** Room for one node: its circle, name and severity word. */
const WIDTH = 160;
const HEIGHT = 84;

export interface Placed {
  id: string;
  x: number;
  y: number;
}

/**
 * Positions, with the root at (0, 0): layers left to right in the direction the
 * relationships go (a user, the role it can assume, that role's policy), containers
 * before what they hold. Ordered input, so the same data always draws the same picture.
 */
export function layout(root: string, drawn: Drawn): Placed[] {
  const g = new dagre.graphlib.Graph();
  g.setGraph({ rankdir: "LR", nodesep: 20, ranksep: 140, marginx: 0, marginy: 0 });
  g.setDefaultEdgeLabel(() => ({}));
  const nodes = [...drawn.nodes].sort(
    (a, b) =>
      Number(b.id === root) - Number(a.id === root) ||
      KIND_ORDER.indexOf(a.kind) - KIND_ORDER.indexOf(b.kind) ||
      badness(a) - badness(b) ||
      (b.open_findings ?? 0) - (a.open_findings ?? 0) ||
      a.id.localeCompare(b.id),
  );
  for (const node of nodes) g.setNode(node.id, { width: WIDTH, height: HEIGHT });
  for (const grp of drawn.groups) g.setNode(grp.id, { width: WIDTH, height: HEIGHT });
  const edges = [...drawn.edges].sort((a, b) =>
    `${a.kind}|${a.source}|${a.target}`.localeCompare(`${b.kind}|${b.source}|${b.target}`),
  );
  for (const edge of edges) {
    if (!g.hasNode(edge.source) || !g.hasNode(edge.target)) continue;
    // A container comes before what it holds; other relationships go their own way.
    const [from, to] = CONTAINMENT.has(edge.kind)
      ? [edge.target, edge.source]
      : [edge.source, edge.target];
    g.setEdge(from, to, { weight: CONTAINMENT.has(edge.kind) ? 1 : 4, minlen: 1 });
  }
  dagre.layout(g);
  const origin = g.node(root) ?? { x: 0, y: 0 };
  return g.nodes().map((id) => {
    const at = g.node(id);
    return { id, x: Math.round(at.x - origin.x), y: Math.round(at.y - origin.y) };
  });
}
