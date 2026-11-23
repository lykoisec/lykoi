// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { layout, merge, type GraphEdge, type GraphNode } from "./graphLayout";

const AT = "2026-11-21T11:00:00Z";

function node(id: string, extra: Partial<GraphNode> = {}): GraphNode {
  return {
    id,
    kind: "cloud_resource",
    display_name: id,
    risk_score: 0,
    first_seen: AT,
    last_seen: AT,
    sources: [],
    open_findings: 0,
    hop: 0,
    ...extra,
  };
}

function edge(source: string, target: string): GraphEdge {
  return { source, target, kind: "belongs_to", first_seen: AT, last_seen: AT };
}

const ROOT = { root: "a", depth: 1, truncated: false };

describe("entity graph", () => {
  it("merges an expanded node's neighbours and counts hops from the root", () => {
    const first = { ...ROOT, nodes: [node("a"), node("b", { hop: 1 })], edges: [edge("b", "a")] };
    // Expanding b: its own answer counts hops from b.
    const fromB = {
      ...ROOT,
      root: "b",
      nodes: [node("b"), node("a", { hop: 1 }), node("c", { hop: 1 })],
      edges: [edge("b", "a"), edge("c", "b")],
    };

    const merged = merge("a", [first, fromB]);

    expect(Object.fromEntries(merged.nodes.map((n) => [n.id, n.hop]))).toEqual({
      a: 0,
      b: 1,
      c: 2,
    });
    expect(merged.edges).toHaveLength(2); // the edge both answers hold is drawn once
  });

  it("says when any answer left entities out", () => {
    const merged = merge("a", [{ ...ROOT, nodes: [node("a")], edges: [], truncated: true }]);
    expect(merged.truncated).toBe(true);
  });

  it("puts the root in the centre and keeps every node clear of the others", () => {
    const ring = Array.from({ length: 45 }, (_, i) => node(`r${String(i)}`, { hop: 1 }));
    const graph = merge("a", [
      { ...ROOT, nodes: [node("a"), ...ring], edges: ring.map((n) => edge(n.id, "a")) },
    ]);

    const placed = layout("a", graph);

    expect(placed[0]).toEqual({ id: "a", x: 0, y: 0 });
    expect(placed).toHaveLength(46);
    for (const [i, p] of placed.entries()) {
      for (const q of placed.slice(i + 1)) {
        expect(Math.hypot(p.x - q.x, p.y - q.y)).toBeGreaterThan(140);
      }
    }
  });

  it("draws the same picture for the same data, whatever order it came in", () => {
    const nodes = [node("a"), node("b", { hop: 1 }), node("c", { hop: 1 })];
    const edges = [edge("b", "a"), edge("c", "a")];
    const one = layout("a", merge("a", [{ ...ROOT, nodes, edges }]));
    const other = layout(
      "a",
      merge("a", [{ ...ROOT, nodes: [...nodes].reverse(), edges: [...edges].reverse() }]),
    );
    expect(new Map(one.map((p) => [p.id, p]))).toEqual(new Map(other.map((p) => [p.id, p])));
  });

  it("puts the worst nodes of a ring first", () => {
    const graph = merge("a", [
      {
        ...ROOT,
        nodes: [
          node("a"),
          node("quiet", { hop: 1 }),
          node("bad", { hop: 1, worst_severity: "critical", open_findings: 1 }),
        ],
        edges: [edge("quiet", "a"), edge("bad", "a")],
      },
    ]);
    expect(layout("a", graph)[1]?.id).toBe("bad");
  });
});
