// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { group, layout, merge, type GraphEdge, type GraphNode } from "./graphLayout";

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

  // An account with six plain security groups and a user who can assume an admin role.
  function account() {
    const plain = Array.from({ length: 6 }, (_, i) =>
      node(`sg${String(i)}`, { hop: 1, kind: "cloud_resource" }),
    );
    const nodes = [
      node("acct", { kind: "cloud_account" }),
      ...plain,
      node("user", { hop: 1, kind: "user" }),
      node("role", { hop: 1, kind: "role" }),
      node("admin", { hop: 2, kind: "policy", worst_severity: "critical" }),
    ];
    const edges = [
      ...plain.map((n) => edge(n.id, "acct")),
      edge("user", "acct"),
      edge("role", "acct"),
      { ...edge("user", "role"), kind: "can_assume" as const },
      { ...edge("role", "admin"), kind: "has_policy" as const },
    ];
    return merge("acct", [{ ...ROOT, root: "acct", nodes, edges }]);
  }

  it("groups what only belongs to a container, and opens a group on request", () => {
    const drawn = group("acct", account());

    expect(drawn.groups.map((g) => [g.kind, g.members.length])).toEqual([["cloud_resource", 6]]);
    expect(drawn.nodes.map((n) => n.id).sort()).toEqual(["acct", "admin", "role", "user"]);
    expect(drawn.edges.some((e) => e.source === drawn.groups[0]?.id)).toBe(true);

    const opened = group("acct", account(), new Set([drawn.groups[0]?.id ?? ""]));
    expect(opened.groups).toEqual([]);
    expect(opened.nodes).toHaveLength(10);
  });

  it("lays a path out left to right, the way its relationships go", () => {
    const at = new Map(layout("acct", group("acct", account())).map((p) => [p.id, p]));

    expect(at.get("acct")).toEqual({ id: "acct", x: 0, y: 0 });
    const x = (id: string) => at.get(id)?.x ?? Number.NaN;
    expect(x("acct")).toBeLessThan(x("user"));
    expect(x("user")).toBeLessThan(x("role"));
    expect(x("role")).toBeLessThan(x("admin"));
  });

  it("keeps every node clear of the others", () => {
    const ring = Array.from({ length: 45 }, (_, i) => node(`r${String(i)}`, { hop: 1 }));
    const graph = merge("a", [
      {
        ...ROOT,
        nodes: [node("a"), ...ring],
        edges: ring.map((n) => ({ ...edge("a", n.id), kind: "exposes" as const })),
      },
    ]);
    const placed = layout("a", group("a", graph));

    expect(placed).toHaveLength(46);
    for (const [i, p] of placed.entries()) {
      for (const q of placed.slice(i + 1)) {
        const apart = Math.abs(p.x - q.x) >= 160 || Math.abs(p.y - q.y) >= 84;
        expect(apart, `${p.id} and ${q.id} overlap`).toBe(true);
      }
    }
  });

  it("draws the same picture for the same data, whatever order it came in", () => {
    const one = layout("acct", group("acct", account()));
    const data = account();
    const reversed = {
      ...data,
      nodes: [...data.nodes].reverse(),
      edges: [...data.edges].reverse(),
    };
    const other = layout("acct", group("acct", reversed));
    const byId = (ps: { id: string }[]) => new Map(ps.map((p) => [p.id, p]));
    expect(byId(other)).toEqual(byId(one));
  });
});
